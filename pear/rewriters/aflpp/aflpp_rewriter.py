# pyright: reportAttributeAccessIssue=false

import os
import json
import uuid
import random
import shutil
import pathlib
import logging
import argparse
import textwrap
import tempfile
import importlib

from collections import OrderedDict
from functools import partial
from typing import Optional, Dict

import gtirb
from gtirb_rewriting import (
    Pass,
    Patch,
    X86Syntax,
    Constraints,
    PassManager,
    BlockPosition,
    SingleBlockScope,
)
import gtirb_rewriting._auxdata as _auxdata
from gtirb_rewriting.scopes import _SpecificLocationScope
from gtirb_capstone.instructions import GtirbInstructionDecoder
from capstone.x86_const import (
    X86_OP_MEM, X86_OP_REG, X86_OP_IMM, X86_REG_RBP, X86_REG_RSP
)

from ... import utils
from ... import DUMMY_LIB_NAME
from ...utils import run_cmd, get_codeblock_to_address_mappings, align_section, is_pie
from ...arch_utils.linux_utils import LinuxUtils, LinuxX64Utils, LinuxARM64Utils, SwitchData
from ...arch_utils.windows_utils import (WindowsUtils, WindowsX64Utils, WindowsX86Utils)

from ..rewriter import Rewriter

log = logging.getLogger(__name__)

AFL_TRACE_FUNC = '__afl_trace'
REG_BACKUP_LABEL = '__reg_backup'
PERS_FUNC_BACKUP_LABEL = '__persistent_ret_backup'
PERS_FIRST_PASS_LABEL = '__first_pass'

class AFLPlusPlusRewriter(Rewriter):
    """
    This class implements AFL++ instrumentation on x64 Linux binaries.
    """
    @staticmethod
    def get_description():
        return textwrap.dedent('''\
            Add AFL++ instrumentation to 64-bit Linux binaries.
            By default, starts fuzzing at binary entrypoint. To select a better location,
            use --deferred-fuzz-address/--deferred-fuzz-function.

            By default, a new binary will be spun up for every test. To repeatedly call one
            function for each fuzzing test, see the persistent mode flags. 

            By default, AFL++ relies on file IO to send testcases. To use shared memory to
            send testcases instead, use the sharedmem flags. In most cases, the sharedmem
            call location should be the same as the deferred fuzz / persistent mode
            location.

            See the tests within PeAR for AFL++ rewriter for example usage.
        ''')

    @classmethod
    def build_parser(cls, parser: argparse._SubParsersAction):
        parser = parser.add_parser(cls.name(),
                                   description=cls.get_description(),
                                   formatter_class=argparse.RawTextHelpFormatter,
                                   help='Add AFL++ instrumentation')

        def is_hex_address(loc):
            try:
                return int(loc, 16)
            except ValueError:
                parser.error(f'Can\'t parse "{loc}" as address, please provide hex address (e.g. 0x75a0)')

        def path_exists(f):
            if not pathlib.Path(f).exists():
                parser.error(f'File "{f}" not found')
            else:
                return f

        # Inlined tracing (no point in allowing the option, it is slower)
        # parser.add_argument(
        #     '--inlined-tracing', default=False, action='store_true', required=False,
        #     help=textwrap.dedent('''\
        #         Use inline tracing. Makes binary bigger and a bit slower. Don't
        #         use this. Default: false
        #     ''')
        # )

        # never zero counters
        parser.add_argument(
            '--never-zero', default=False, action='store_true', required=False,
            help=textwrap.dedent('''\
                If set, counters will be set to 1 when overflowed (instead of 
                zero, which AFL sees as no coverage has been achieved on that
                tuple). Default: False
            ''')
        )

        # Deferred initialisation
        parser.add_argument(
            '--deferred-fuzz-address', required=False, type=is_hex_address,
            help="Address to start fuzzing test runs (i.e initialise forkserver)"
        )
        parser.add_argument(
            '--deferred-fuzz-function', required=False,
            help="Function to start fuzzing test runs (i.e initialise forkserver)"
        )

        # Persistent mode
        parser.add_argument(
            '--persistent-mode-address', required=False, type=is_hex_address,
            help='Address of function for persistent mode (repeatedly called for each fuzzing test).'
        )
        parser.add_argument(
            '--persistent-mode-function', required=False,
            help='Function for persistent mode (repeatedly called for each fuzzing test)'
        )
        parser.add_argument(
            '--persistent-mode-count', type=int, default=10000, required=False,
            help="Number of times to call function before forking a new test binary. Default: 10000"
        )

        # Sharedmem fuzzing
        parser.add_argument(
            '--sharedmem-call-address', required=False, type=is_hex_address,
            help="Address to insert a call to the sharedmem hook"
        )
        parser.add_argument(
            '--sharedmem-call-function', required=False,
            help="Function to insert a call to the sharedmem hook (at func start)"
        )
        parser.add_argument(
            '--sharedmem-obj', required=False, type=path_exists,
            help="Object containing sharedmem hook. Should be output of: gcc -c custom_hook.c"
        )
        parser.add_argument(
            '--sharedmem-hook-func-name', required=False,
            default='__pear_sharedmem_hook',
            help="Name of function to be called as sharedmem hook. Default: '__pear_sharedmem_hook'"
        )

        # cmp and string splitting
        parser.add_argument(
            '--laf-mode', default=False, action='store_true', required=False,
            help="Enable comparison instruction and string comparison splitting."
        )

    @staticmethod
    def name():
        return 'AFL++'

    def __init__(self, ir: gtirb.IR, args: argparse.Namespace,
                 mappings: OrderedDict[int, uuid.UUID], dry_run: bool):
        assert len(ir.modules) == 1, "Only support 1 module"

        self.ir = ir
        self.dry_run = dry_run
        self.module = ir.modules[0]
        self.addr_cb_map = mappings

        # self.inline: bool = args.inlined_tracing
        self.inline: bool = False
        self.never_zero: bool = args.never_zero

        self.pers_mode_cnt: int | None = args.persistent_mode_count
        self.shmem_hook_name: str | None = args.sharedmem_hook_func_name
        self.shmem_hook_obj: str | None = args.sharedmem_obj
        if self.shmem_hook_obj:
            with tempfile.TemporaryDirectory() as tmp:
                symbols = utils.get_symbols_from_file(self.shmem_hook_obj, tmp)
            assert self.shmem_hook_name in symbols, f"Could not find symbol {self.shmem_hook_name} in object {self.shmem_hook_obj}!"

        self.def_fuzz_addr: int | None = args.deferred_fuzz_address
        self.pers_mode_addr: int | None = args.persistent_mode_address
        self.shmem_call_addr: int | None  = args.sharedmem_call_address

        self.deferred_fuzz_function: str | None = args.deferred_fuzz_function
        self.persistent_mode_function: str | None = args.persistent_mode_function
        self.sharedmem_call_function: str | None = args.sharedmem_call_function

        self.laf_mode: bool = args.laf_mode


    def rewrite(self) -> gtirb.IR:
        if self.shmem_hook_name:
            utils.add_symbols_to_ir([self.shmem_hook_name], self.ir)

        pre_passes = [
            AddAFLPlusPlusDataPass(
                is_persistent=bool(self.pers_mode_addr or self.persistent_mode_function),
                is_deferred=bool(self.def_fuzz_addr or self.deferred_fuzz_function),
                is_sharedmem_fuzzing=bool(self.shmem_call_addr or self.sharedmem_call_function)),
        ]

        if self.laf_mode:
            pre_passes += [
                AddAFLPlusPlusComparisonInsPass(),
                AddAFLPlusPlusComparisonFuncPass(),
            ]

        for p in pre_passes:
            manager = PassManager()
            manager.add(p)
            manager.run(self.ir)

        # Rehydrate before main pass
        fresh_mappings = utils.get_codeblock_to_address_mappings(self.ir.modules[0])
        self.addr_cb_map = OrderedDict((v, k) for k, v in fresh_mappings.items())

        # moved from init to avoid reading stale addresses after pre passes run
        module = self.ir.modules[0]
        for f_id, entryBlocks in module.aux_data["functionEntries"].data.items():
            name_sym = module.aux_data["functionNames"].data[f_id]
            e = next(iter(entryBlocks)) # changed from .pop as that is destructive
            if name_sym.name == self.deferred_fuzz_function:
                self.def_fuzz_addr = e.address
            if name_sym.name == self.persistent_mode_function:
                self.pers_mode_addr = e.address
            if name_sym.name == self.sharedmem_call_function:
                self.shmem_call_addr = e.address

        manager = PassManager()
        manager.add(AddAFLPlusPlusPass(
            self.inline,
            self.never_zero,
            self.addr_cb_map,
            self.def_fuzz_addr,
            self.pers_mode_addr,
            self.pers_mode_cnt,
            self.shmem_call_addr,
            self.shmem_hook_name
        ))
        manager.run(self.ir)

        return self.ir

    def generate(self, output: str, working_dir: str, *args,
                 gen_assembly: Optional[bool]=False,
                 gen_binary: Optional[bool]=False,
                 switch_data: Optional[list[SwitchData]]=None,
                 **kwargs):
        # build instrumentation object
        folder_name = 'instrumentation'
        orig_src = importlib.resources.files(__package__) / folder_name
        build_dir = os.path.join(working_dir, folder_name)
        shutil.copytree(orig_src, build_dir, dirs_exist_ok=True)
        obj_src_path = os.path.join(build_dir, 'afl-instrumentation.c')
        static_obj_fname = 'instrumentation.o'
        static_obj_path = os.path.join(working_dir, static_obj_fname)
        cmd = ['gcc', '-c', '-O3']
        # Add -fPIC if the target binary is PIE (use -fPIC instead of -fPIE for ld compatibility)
        if is_pie(self.module):
            cmd.append('-fPIC')
        cmd.extend(['-o', static_obj_path, obj_src_path])
        run_cmd(cmd)

        if self.dry_run:
            raise NotImplementedError
        symbols = utils.get_symbols_from_file(static_obj_path, working_dir)
        if self.shmem_hook_obj:
            symbols += utils.get_symbols_from_file(self.shmem_hook_obj, working_dir)
        utils.add_symbols_to_ir(symbols, self.ir)

        to_link = [static_obj_fname]
        if self.shmem_hook_obj:
            hook = os.path.basename(self.shmem_hook_obj)
            shutil.copyfile(self.shmem_hook_obj, os.path.join(working_dir, hook))
            to_link.append(hook)

        LinuxUtils.generate(output, working_dir, self.ir,
                            gen_assembly=gen_assembly,
                            gen_binary=gen_binary, obj_link=to_link,
                            switch_data=switch_data)

class AddAFLPlusPlusDataPass(Pass):
    """
    Add data (global variables) needed for AFL instrumentation to binary
    """
    def __init__(self, is_persistent=False, is_deferred=False, is_sharedmem_fuzzing=False):
        super().__init__()
        self.is_persistent = is_persistent
        self.is_deferred = is_deferred
        self.is_sharedmem_fuzzing = is_sharedmem_fuzzing

    def begin_module(self, module, functions, rewriting_ctx):
        # AFL searches the binaries for these signatures
        persistent_mode_sig = ""
        if self.is_persistent:
            persistent_mode_sig = """
                .PERSISTENT_MODE_SIGNATURE:
                    .string "##SIG_AFL_PERSISTENT##"
                    .space 9
            """

        deferred_initialisation_sig = ""
        if self.is_deferred:
            deferred_initialisation_sig = """
                .DEFERRED_INITIALISATION_SIGNATURE:
                    .string "##SIG_AFL_DEFER_FORKSRV##"
                    .space 6
            """

        # Symbol provided by instrumentation object (initialised to dummy map)
        rewriting_ctx.get_or_insert_extern_symbol('__afl_area_ptr', DUMMY_LIB_NAME)

        rewriting_ctx.register_insert(
            SingleBlockScope(module.entry_point, BlockPosition.ENTRY),
            Patch.from_function(lambda _:f'''
                # GTIRB patches must have at least one basic block
                nop

                .data
                # Globals used by instrumentation object and patches
                #   tracing
                .globl __afl_prev_loc
                __afl_prev_loc:   .quad 0

                #   shared memory fuzzing
                .globl __afl_sharedmem_fuzzing
                __afl_sharedmem_fuzzing: .quad {1 if self.is_sharedmem_fuzzing else 0}
                .globl __afl_fuzz_len
                __afl_fuzz_len: .quad 0
                .globl __afl_fuzz_ptr
                __afl_fuzz_ptr: .quad 0

                .globl __afl_is_persistent
                __afl_is_persistent: .byte {1 if self.is_persistent else 0}
                .space 7

                # Data used by persistent mode patch / sharedmem hook
                {REG_BACKUP_LABEL}: .space 0x170
                {PERS_FUNC_BACKUP_LABEL}: .quad 0
                {PERS_FIRST_PASS_LABEL}: .byte 1
                .space 7

                .rodata
                .space 16
                # Signatures used by afl-fuzz to detect features
                {persistent_mode_sig}
                {deferred_initialisation_sig}
            ''', Constraints(x86_syntax=X86Syntax.INTEL))
        )

        align_section(module, '.data', balign=16)
        align_section(module, '.rodata', balign=16)

class AddAFLPlusPlusPass(Pass):
    """
    Add AFL++ instrumentation to x64 binaries.
    """
    def __init__(self, inline_tracing: bool, never_zero: bool,
                 addr_cb_map: OrderedDict[int, uuid.UUID],
                 def_fuzz_addr: Optional[int],
                 pers_mode_addr: Optional[int],
                 pers_mode_cnt: Optional[int],
                 shmem_call_addr: Optional[int],
                 shmem_hook_name: Optional[str]
                 ):
        super().__init__()
        self.inline_tracing = inline_tracing
        self.never_zero = never_zero
        self.addr_cb_map: OrderedDict[int, uuid.UUID] = addr_cb_map
        self.init_forkserver: int = def_fuzz_addr
        self.pers_mode: int = pers_mode_addr
        self.pers_mode_cnt: int = pers_mode_cnt
        self.shmem_call_addr: int = shmem_call_addr
        self.shmem_hook_name: str = shmem_hook_name
        if not def_fuzz_addr:
            log.warning("No deferred fuzzing location; initialising at program entrypoint."
                        " For faster fuzzing, specify an initialisation point.")

    @staticmethod
    def trace_asm(block_id: int, inline: bool, never_zero: bool = False) -> str:
        '''
        Tracing asm.
        :param inline: should the trace be inlined
        :param never_zero: if inlined, should counter wrap to 1 instead of 0
        :param block_id: unique ID of block patch is being generated for
        '''
        trace = f'call {AFL_TRACE_FUNC}'
        if inline:
            trace = AddAFLPlusPlusPass.tracing_asm(inline=True, never_zero=never_zero)
        return f'''
            # Using lea + mov as it might be faster than consecutive pushes
            # Subtract stack past red-zone (keep it unmodified)
            # red zone = 128 = 0x80. we push two registers, so sub 0x90
            lea rsp,[rsp-0x90]
            mov qword ptr [rsp], rcx
            mov qword ptr [rsp+0x8], rax # rax clobbered by lahf inside func

            mov rcx, {hex(block_id)}
            {trace}

            mov rax, qword ptr [rsp+0x8]
            mov rcx, qword ptr [rsp]
            lea rsp, [rsp+0x90]
        '''

    @staticmethod
    def trace_func_asm(never_zero: bool = False) -> str:
        return AddAFLPlusPlusPass.tracing_asm(inline=False, never_zero=never_zero)

    @staticmethod
    def tracing_asm(inline: bool = False, never_zero: bool = False) -> str:
        '''
        Tracing code
        Heavily inspired via afl-as assembly patches.
        Small tweak to remove rdx dependency (makes it very slightly faster)
        See insp here: https://github.com/mirrorer/afl/blob/master/afl-as.h
        :param inline: if not inline, will add ret at end
        :param never_zero: if counters should wrap to 1 instead of 0
        '''
        inc_counter = 'inc byte ptr [rcx]'
        if never_zero:
            inc_counter = textwrap.dedent('''\
                add byte ptr [rcx], 0x1
                adc byte ptr [rcx], 0x0 # map[index] = 1 on overflow
            ''')
        ret = '' if inline else 'ret'
        return f'''
            # Store flags on stack (faster than pushf)
            lahf
            seto al
            
            xor rcx, qword ptr [rip + __afl_prev_loc]       # rcx = curr_loc ^ prev_loc 
            xor qword ptr [rip + __afl_prev_loc], rcx       # prev_loc = curr_loc
            shr qword ptr [rip + __afl_prev_loc], 1         # prev_loc = curr_loc >> 1
            add rcx, qword ptr [rip + __afl_area_ptr]       # rcx = __afl_area_ptr[curr_loc ^ prev_loc]
            {inc_counter}                                   # __afl_area_ptr[curr_loc ^ prev_loc]++
            
            # Return
            add al,0x7f
            sahf
            {ret}
        '''

    def call_sharedmem_hook(self):
        '''
        Call sharedmem hook after stack alignment
        '''
        return f'''
            # stack align
            mov     rcx, rsp
            lea     rsp, [rsp - 0x80]
            and     rsp, 0xfffffffffffffff0
            push    rcx
            push    rcx

            # arg 1: saved registers
            lea rdi, [rip+{REG_BACKUP_LABEL}]

            # arg 2: testcase pointer
            mov rsi, [rip+__afl_fuzz_ptr]

            # arg 3: testcase length
            mov rax, [rip+__afl_fuzz_len]
            mov edx, [rax]
            call {self.shmem_hook_name}

            pop     rcx
            mov     rsp, rcx
        '''

    def persistent_patch(self, call_shmem_hook: bool=False) -> Patch:
        '''
        Patch to insert in front of a function to repeatedly fuzz it.
        '''
        backup_regs = LinuxX64Utils.backup_registers(REG_BACKUP_LABEL)
        restore_regs = LinuxX64Utils.restore_registers(REG_BACKUP_LABEL)
        sharedmem_hook_call = ''
        if call_shmem_hook:
            sharedmem_hook_call = self.call_sharedmem_hook()

        persistent_mode_patch = Patch.from_function(lambda _: f'''
            # Backup all original registers
            {backup_regs}

            # Start of persistent loop
            .Lsetup_loop:

            movzx eax, BYTE PTR {PERS_FIRST_PASS_LABEL}[rip]
            test al, al
            je .Lnot_first_pass
            # On first pass, save and overwrite legitimate return address
            pop rax
            mov QWORD PTR [rip+{PERS_FUNC_BACKUP_LABEL}], rax
            mov BYTE PTR [rip+{PERS_FIRST_PASS_LABEL}], 0

            .Lnot_first_pass:
            # On subsequent passes, we push return address on stack to
            # emulate function call
            lea rax, [rip+.Lsetup_loop]
            push rax

            # Check whether to continue loop or not
            mov     rcx, rsp
            lea     rsp, [rsp - 0x80]
            and     rsp, 0xfffffffffffffff0
            push    rcx
            push    rcx

            mov edi, {hex(self.pers_mode_cnt)}
            call __afl_persistent_loop

            pop     rcx
            mov     rsp, rcx
           
            test eax,eax
            jne .Lstart_func

            # To break loop, restore original return address, restore registers and ret
            mov rax, QWORD PTR [rip+{PERS_FUNC_BACKUP_LABEL}]
            lea rsp,[rsp+0x8]
            push rax

            {restore_regs}
            ret

            .Lstart_func:
            # Before starting loop, call sharedmem hook if needed and restore registers
            {sharedmem_hook_call}
            {restore_regs}
        ''', Constraints(x86_syntax=X86Syntax.INTEL))
        return persistent_mode_patch

    def begin_module(self, module, functions, rewriting_ctx):
        assert module.entry_point != None, "cannot find entrypoint"

        if not self.init_forkserver:
            self.init_forkserver = module.entry_point.address

        rewriting_ctx.get_or_insert_extern_symbol('__afl_setup', DUMMY_LIB_NAME)
        rewriting_ctx.get_or_insert_extern_symbol('__afl_start_forkserver', DUMMY_LIB_NAME)
        rewriting_ctx.get_or_insert_extern_symbol('__afl_persistent_loop', DUMMY_LIB_NAME)

        # Call AFL setup at entrypoint
        # This attaches to AFL shared memory and does other init stuff
        rewriting_ctx.register_insert(
            SingleBlockScope(module.entry_point, BlockPosition.ENTRY),
            Patch.from_function(
                lambda _: LinuxX64Utils.call_function('__afl_setup'),
                Constraints(x86_syntax=X86Syntax.INTEL)
            )
        )

        # Init forkserver
        utils.insert_patch_at_address(
            self.init_forkserver,
            Patch.from_function(
                lambda _: LinuxX64Utils.call_function('__afl_start_forkserver'),
                Constraints(x86_syntax=X86Syntax.INTEL)
            ),
            self.addr_cb_map,
            rewriting_ctx
        )

        # Insert trace function
        if not self.inline_tracing:
            rewriting_ctx.register_insert_function(
                AFL_TRACE_FUNC,
                Patch.from_function(
                    partial (
                        lambda nz, _: AddAFLPlusPlusPass.trace_func_asm(nz),
                    self.never_zero),
                    Constraints(x86_syntax=X86Syntax.INTEL)
                )
            )

        # Insert tracing at each each basic block
        instr_count = 0
        for func in functions:
            blocks = utils.get_basic_blocks(func)
            for blocklist in blocks:
                block_id = random.getrandbits(16)
                # create trace patch
                rewriting_ctx.register_insert(
                    SingleBlockScope(blocklist[0], BlockPosition.ENTRY),
                    Patch.from_function(
                        partial(
                            lambda id, it, nz, _: AddAFLPlusPlusPass.trace_asm(id, it, nz),
                        block_id, self.inline_tracing, self.never_zero),
                        Constraints(x86_syntax=X86Syntax.INTEL)
                    )
                )
                instr_count += 1

        call_shm_hook_in_pers = self.shmem_call_addr and self.shmem_call_addr == self.pers_mode

        # Add persistent mode patch + sharedmem hook if required
        if self.pers_mode:
            utils.insert_patch_at_address(
                self.pers_mode,
                self.persistent_patch(call_shmem_hook=call_shm_hook_in_pers),
                self.addr_cb_map,
                rewriting_ctx
            )

        if self.shmem_call_addr and not call_shm_hook_in_pers:
            # sharedmem hook is not being used with persistent mode
            # insert it seperately
            utils.insert_patch_at_address(
                self.shmem_call_addr,
                Patch.from_function(lambda _: f'''
                    {LinuxX64Utils.backup_registers(REG_BACKUP_LABEL)}
                    {self.call_sharedmem_hook()}
                    {LinuxX64Utils.restore_registers(REG_BACKUP_LABEL)}
                ''', Constraints(x86_syntax=X86Syntax.INTEL)),
                self.addr_cb_map,
                rewriting_ctx
            )

        in_info = ' inline ' if self.inline_tracing else ' '
        log.info(f"Adding{in_info}tracing code to {instr_count} locations ...")

class AddAFLPlusPlusComparisonInsPass(Pass):
    """
    Split multi-byte comparison instructions to improve AFL++ coverage performance.
    """
    def __init__(self):
        super().__init__()
        self.decoder = None  # requires module.isa, assigned in begin_module

    def begin_module(self, module, functions, rewriting_ctx):
        self.decoder = GtirbInstructionDecoder(module.isa)
        self.module = module

        # Build a symbol name to gtirb.Symbol map for jump target resolution
        self.sym_map: dict[str, gtirb.Symbol] = {
            sym.name: sym for sym in module.symbols
        }

        patch_count = 0
        for func in functions:
            blocks = utils.get_basic_blocks(func)
            for blocklist in blocks:
                for block in blocklist:
                    block_data = self._find_interesting_block_data(block)
                    if block_data is None:
                        continue
                    patch = self._build_patch(block_data)
                    if patch is None:
                        continue

                    cmp_insn  = block_data['cmp']
                    jcc_insn  = block_data['jump']

                    offset_in_block = cmp_insn.address - block.address
                    replacement_len = (jcc_insn.address + jcc_insn.size) - cmp_insn.address

                    scope = _SpecificLocationScope(
                        block              = block,
                        offset             = offset_in_block,
                        replacement_length = replacement_len,
                    )
                    rewriting_ctx.register_insert(scope, patch)
                    patch_count += 1

        log.info(f"Splitting {patch_count} comparisons ...")

    def _find_interesting_block_data(self, block: gtirb.CodeBlock) -> Optional[dict]:
        '''
        Checks if a block contains an interesting cmp and a conditional jump,
        and resolves the jump's taken target to a symbol name.
        :param block: basic block to check
        :returns: dictionary with keys 'cmp' (instruction), 'jump' (instruction) and
            'jump_target' (str, symbol name of taken branch target)
        '''
        cmp  = None
        jump = None
        for instruction in self.decoder.get_instructions(block):
            if self._is_conditional_jump(instruction):
                jump = instruction
                break
            if self._is_qualifying_cmp(instruction):
                cmp = instruction

        if not (cmp and jump):
            return None

        # cmp and jump must be adjacent otherwise another instruction may set the flags
        if cmp.address + cmp.size != jump.address:
            return None

        # TODO remove instrumentation of comparison for the return value of functions

        # Skip single-byte memory comparisons
        op_size = self._get_mem_operand_size(cmp)
        if op_size is not None and op_size <= 1:
            return None

        # Skip single-byte reg reg comparisons
        if self._is_cmp_reg_reg(cmp):
            reg_op_size = self._get_reg_operand_size(cmp)
            if reg_op_size is not None and reg_op_size <= 1:
                return None

        # Skip single-byte immediate comparisons
        immediate = self._get_immediate(cmp)
        if immediate is not None and immediate <= 0xFF:
            return None

        # Skip comparisons against symbolic/relocated immediates
        if immediate is not None and self._has_symbolic_immediate(cmp):
            return None

        taken_target = self._resolve_taken_target(block)
        if taken_target is None:
            return None

        return {
            'cmp':         cmp,
            'jump':        jump,
            'jump_target': taken_target,
        }

    def _resolve_taken_target(self, block: gtirb.CodeBlock) -> Optional[str]:
        '''
        Follow outgoing CFG edges from a block to find taken branch target
        :param block: basic block to check
        :returns: 'sym.name' (str) which is the symbol name of the target as a string, or None
        '''
        for edge in block.outgoing_edges:
            if edge.label.type == gtirb.EdgeType.Branch and edge.label.conditional:
                target_block = edge.target
                for sym in target_block.references:
                    return sym.name
        return None

    def _is_qualifying_cmp(self, instruction) -> bool:
        '''
        Is the given comparison of a type we care about
        '''
        return (self._is_cmp_mem_reg(instruction) or
                self._is_cmp_reg_mem(instruction) or
                self._is_cmp_mem_imm(instruction) or
                self._is_cmp_reg_imm(instruction) or
                self._is_cmp_reg_reg(instruction))

    def _is_cmp_mem_reg(self, instruction) -> bool:
        if instruction.mnemonic != 'cmp':
            return False
        ops = instruction.operands
        return (len(ops) == 2 and
                ops[0].type == X86_OP_MEM and
                ops[1].type == X86_OP_REG)

    def _is_cmp_reg_mem(self, instruction) -> bool:
        if instruction.mnemonic != 'cmp':
            return False
        ops = instruction.operands
        return (len(ops) == 2 and
                ops[0].type == X86_OP_REG and
                ops[1].type == X86_OP_MEM)

    def _is_cmp_mem_imm(self, instruction) -> bool:
        if instruction.mnemonic != 'cmp':
            return False
        ops = instruction.operands
        return (len(ops) == 2 and
                ops[0].type == X86_OP_MEM and
                ops[1].type == X86_OP_IMM)

    def _is_cmp_reg_imm(self, instruction) -> bool:
        if instruction.mnemonic != 'cmp':
            return False
        ops = instruction.operands
        return (len(ops) == 2 and
                ops[0].type == X86_OP_REG and
                ops[1].type == X86_OP_IMM)

    def _is_cmp_reg_reg(self, instruction) -> bool:
        if instruction.mnemonic != 'cmp':
            return False
        ops = instruction.operands
        return (len(ops) == 2 and
                ops[0].type == X86_OP_REG and
                ops[1].type == X86_OP_REG)

    def _is_conditional_jump(self, instruction) -> bool:
        return instruction.mnemonic in {
            'je', 'jne',
        }

    def _build_patch(self, block_data: dict) -> Optional[Patch]:
        '''
        Calls the relevant patch builder based on the comparison type.
        :param block_data: dict output by _find_interesting_block_data
        :returns: A Patch to be registered by GTIRB, or None
        '''
        cmp_insn     = block_data['cmp']
        jump_target  = block_data['jump_target']
        jcc_mnemonic = block_data['jump'].mnemonic

        if self._is_cmp_mem_reg(cmp_insn) or self._is_cmp_reg_mem(cmp_insn):
            mem_info = self._get_mem_info(cmp_insn)
            op_size  = self._get_mem_operand_size(cmp_insn)
            register = self._get_reg_operand(cmp_insn)
            if mem_info is None or op_size is None or register is None:
                return None
            return self._build_mem_reg_patch(mem_info['base'], mem_info['disp'], op_size, register,
                                     jump_target, jcc_mnemonic, cmp_insn,
                                     index=mem_info['index'], scale=mem_info['scale'])

        elif self._is_cmp_mem_imm(cmp_insn):
            stack_off = self._get_stack_offset(cmp_insn)
            op_size   = self._get_mem_operand_size(cmp_insn)
            immediate = self._get_immediate(cmp_insn)
            if stack_off is None or op_size is None or immediate is None:
                return None
            base, disp = stack_off
            return self._build_mem_imm_patch(base, disp, op_size, immediate,
                                             jump_target, jcc_mnemonic, cmp_insn)

        elif self._is_cmp_reg_imm(cmp_insn):
            register  = self._get_reg_operand(cmp_insn)
            immediate = self._get_immediate(cmp_insn)
            op_size   = self._get_reg_operand_size(cmp_insn)
            if register is None or immediate is None or op_size is None:
                return None
            return self._build_reg_imm_patch(register, immediate, op_size,
                                             jump_target, jcc_mnemonic, cmp_insn)

        elif self._is_cmp_reg_reg(cmp_insn):
            regs = self._get_all_reg_operands(cmp_insn)
            if len(regs) == 2 and regs[0].lower() == regs[1].lower():
                return None
            op_size = self._get_reg_operand_size(cmp_insn)
            if len(regs) != 2 or op_size is None:
                return None
            return self._build_reg_reg_patch(regs[0], regs[1], op_size,
                                            jump_target, jcc_mnemonic, cmp_insn)

        return None

    def _get_stack_offset(self, instruction) -> Optional[tuple[str, int]]:
        '''
        Get mem base and displacement from a comparison instruction
        '''
        for op in instruction.operands:
            if op.type == X86_OP_MEM and op.mem.index == 0:
                if op.mem.base == X86_REG_RBP:
                    return 'rbp', op.mem.disp
                if op.mem.base == X86_REG_RSP:
                    return 'rsp', op.mem.disp
        return None

    def _get_mem_operand_size(self, instruction) -> Optional[int]:
        '''
        Get memory operand size in bytes
        '''
        for op in instruction.operands:
            if op.type == X86_OP_MEM:
                return op.size
        return None

    def _get_reg_operand_size(self, instruction) -> Optional[int]:
        '''
        Get size of the first reg operand
        '''
        for op in instruction.operands:
            if op.type == X86_OP_REG:
                return op.size
        return None

    def _get_immediate(self, instruction) -> Optional[int]:
        '''
        Get the immediate operand from an instruction
        '''
        for op in instruction.operands:
            if op.type == X86_OP_IMM:
                return op.imm
        return None

    def _get_reg_operand(self, instruction) -> Optional[str]:
        '''
        Get first register operand from an instruction
        '''
        for op in instruction.operands:
            if op.type == X86_OP_REG:
                return instruction.reg_name(op.reg)
        return None

    def _get_all_reg_operands(self, instruction) -> list[str]:
        '''
        Get all register operands from an instruction
        '''
        return [
            instruction.reg_name(op.reg)
            for op in instruction.operands
            if op.type == X86_OP_REG
        ]

    def _get_mem_info(self, instruction) -> Optional[dict]:
        '''
        Get base, displacement, and index register + scale for a memory operand
        '''
        for op in instruction.operands:
            if op.type == X86_OP_MEM and op.mem.base in (X86_REG_RBP, X86_REG_RSP):
                index_reg = None
                if op.mem.index != 0:
                    index_reg = instruction.reg_name(op.mem.index)
                return {
                    'base': 'rbp' if op.mem.base == X86_REG_RBP else 'rsp',
                    'disp': op.mem.disp,
                    'index': index_reg,
                    'scale': op.mem.scale,
                }
        return None

    def _has_symbolic_immediate(self, instruction) -> bool:
        '''
        :returns: True if any byte in the encoding of this instruction keys a symbolic
        expression. For example the if the immediate is a relocated symbol address, splitting
        this means we hard code garbage.
        '''
        for bi in self.module.byte_intervals:
            if bi.address is None:
                continue
            if not (bi.address <= instruction.address < bi.address + bi.size):
                continue
            start = instruction.address - bi.address
            for offset in range(start, start + instruction.size):
                if offset in bi.symbolic_expressions:
                    return True
        return False

    def _build_mem_reg_patch(self, base: str, mem_disp: int, op_size: int, register: str,
                      jump_target: str, jcc_mnemonic: str, cmp_insn,
                      index: Optional[str] = None, scale: int = 1) -> Optional[Patch]:
        '''
        Patch for cmp mem, reg / cmp reg, mem patterns.
        Spill a scratch reg (and pointer reg for rsp relative addressing) below
        red zone instead of push / pop so rsp stays stable.
        :param base: rbp or rsp
        :param mem_disp: displacement of mem operand
        :param op_size: size of the mem operand
        :param register: reg operand
        :param jump_target: symbolic name of the conditional jump target
        :param jcc_mnemonic: mnemonic of the conditional jump
        :param index: SIB index register
        :param scale: SIB scale
        :returns: a working patch :) or None :(
        '''
        uid      = uuid.uuid4().hex[:8]
        fail_lbl = f".Lfail_{uid}"
        end_lbl  = f".Lend_{uid}"

        reg_64 = self._to_64bit(register)
        if reg_64 is None:
            return None

        # Pick a scratch register that is not the compared register itself
        # or the SIB index register
        scratch = next(
            (r for r in ('rax', 'rcx', 'rdx') if r != reg_64 and (index is None or self._to_64bit(index) != r)),
            None
        )
        if scratch is None:
            # should not be reachable
            return None
        scratch_lo, scratch_hi = self._SCRATCH_BYTE_NAMES[scratch]

        ptr_reg = None
        if base == 'rsp':
            ptr_reg = next(
                (r for r in ('r10', 'r11') if r != reg_64 and (index is None or self._to_64bit(index) != r) and r != scratch),
                None
            )
            if ptr_reg is None:
                # should not happen
                return None

        lines = []

        lines.append("lea rsp, [rsp - 0x90]")
        lines.append(f"mov QWORD PTR [rsp], {scratch}")

        if base == 'rsp':
            lines.append(f"mov QWORD PTR [rsp+8], {ptr_reg}")
            # original_rsp == current rsp + 0x90
            idx_term = f" + {index}*{scale}" if index else ""
            if mem_disp == 0:
                disp_term = ""
            elif mem_disp > 0:
                disp_term = f" + {mem_disp}"
            else:
                disp_term = f" - {-mem_disp}"
            lines.append(f"lea {ptr_reg}, [rsp + 0x90{disp_term}{idx_term}]")

        # get rsp back early if rsp is the operand
        if reg_64 == 'rsp':
            lines.append(f"lea {scratch}, [rsp + 0x90]")
        else:
            lines.append(f"mov {scratch}, {reg_64}")

        for idx in range(op_size):
            is_last  = idx == op_size - 1

            if base == 'rbp':
                addr = self._fmt_stack_addr('rbp', mem_disp + idx, index, scale)
            else:
                addr = self._fmt_ptr_addr(ptr_reg, idx)

            lines.append("")
            # extended registers force a REX prefix, these instructions cannot address
            # high byte registers, so in this patch we compare the low byte and shift
            # everything down.
            lines.append(f"cmp BYTE PTR {addr}, {scratch_lo}")

            if not is_last:
                lines.append(f"jne {fail_lbl}")
                lines.append(f"shr {scratch}, 8")
            else:
                lines.append(f"jne {fail_lbl}")
                # restore scratch (+ ptr_reg) and rsp, then handle success
                lines.append(f"mov {scratch}, QWORD PTR [rsp]")
                if base == 'rsp':
                    lines.append(f"mov {ptr_reg}, QWORD PTR [rsp+8]")
                lines.append("lea rsp, [rsp + 0x90]")
                lines.extend(self._success_jump(jcc_mnemonic, jump_target))
                lines.append(f"jmp {end_lbl}")

        lines.append("")

        # restore scratch (+ ptr_reg) and rsp before jumping to fail target
        lines.append(f"{fail_lbl}:")
        lines.append(f"mov {scratch}, QWORD PTR [rsp]")
        if base == 'rsp':
            lines.append(f"mov {ptr_reg}, QWORD PTR [rsp+8]")
        lines.append("lea rsp, [rsp + 0x90]")
        lines.extend(self._fail_jump(jcc_mnemonic, jump_target, cmp_insn))

        lines.append("")
        lines.append(f"{end_lbl}:")

        return self._make_patch(lines)

    def _build_mem_imm_patch(self, base: str, mem_disp: int, op_size: int, immediate: int,
                          jump_target: str, jcc_mnemonic: str, cmp_insn) -> Optional[Patch]:
        '''
        Patch for cmp mem, imm patterns.
        No regs get loaded or modified so both operands can be addressed directly
        :param base: rbp or rsp
        :param mem_disp: displacement of mem operand
        :param op_size: size of the mem operand
        :param immediate: immediate operand
        :param jump_target: symbolic name of the conditional jump target
        :param jcc_mnemonic: mnemonic of the conditional jump
        :returns: a working patch :) or None :(
        '''
        byte_vals = self._bytes_of(immediate, op_size)
        uid       = uuid.uuid4().hex[:8]
        fail_lbl  = f".Lfail_{uid}"
        end_lbl   = f".Lend_{uid}"

        lines = []

        for idx, byte_val in enumerate(byte_vals):
            is_last = idx == len(byte_vals) - 1
            addr = self._fmt_stack_addr(base, mem_disp + idx)

            lines.append("")
            lines.append(f"cmp BYTE PTR {addr}, 0x{byte_val:02X}")

            if not is_last:
                lines.append(f"jne {fail_lbl}")
            else:
                lines.append(f"jne {fail_lbl}")
                lines.extend(self._success_jump(jcc_mnemonic, jump_target))
                lines.append(f"jmp {end_lbl}")

        lines.append("")
        lines.append(f"{fail_lbl}:")
        lines.extend(self._fail_jump(jcc_mnemonic, jump_target, cmp_insn))

        lines.append("")
        lines.append(f"{end_lbl}:")

        return self._make_patch(lines)

    def _build_reg_imm_patch(self, register: str, immediate: int, op_size: int,
                          jump_target: str, jcc_mnemonic: str, cmp_insn) -> Optional[Patch]:
        '''
        Patch for cmp reg, imm patterns
        Spill rax below red zone instead of push / pop so rsp stays stable.
        :param register: reg operand
        :param immediate: immediate operand
        :param op_size: size of the mem operand
        :param jump_target: symbolic name of the conditional jump target
        :param jcc_mnemonic: mnemonic of the conditional jump
        :returns: a working patch :) or None :(
        '''
        byte_vals = self._bytes_of(immediate, op_size)
        uid       = uuid.uuid4().hex[:8]
        fail_lbl  = f".Lfail_{uid}"
        end_lbl   = f".Lend_{uid}"

        reg_64 = self._to_64bit(register)
        if reg_64 is None:
            return None

        lines = []

        # Spill rax below the red zone
        lines.append("lea rsp, [rsp - 0x90]")
        lines.append("mov QWORD PTR [rsp], rax")

        if reg_64 == 'rsp':
            lines.append("lea rax, [rsp + 0x90]")
        else:
            lines.append(f"mov rax, {reg_64}")

        for idx, byte_val in enumerate(byte_vals):
            is_last  = idx == len(byte_vals) - 1
            byte_reg = "al" if idx % 2 == 0 else "ah"

            lines.append("")
            lines.append(f"cmp {byte_reg}, 0x{byte_val:02X}")

            if not is_last:
                lines.append(f"jne {fail_lbl}")
                if idx % 2 == 1 and idx + 1 < len(byte_vals):
                    lines.append("shr rax, 16")
            else:
                # restore rax and rsp and throw to success
                lines.append(f"jne {fail_lbl}")
                lines.append("mov rax, QWORD PTR [rsp]")
                lines.append("lea rsp, [rsp + 0x90]")
                lines.extend(self._success_jump(jcc_mnemonic, jump_target))
                lines.append(f"jmp {end_lbl}")

        lines.append("")

        # restore rax and rsp before jumping to fail target
        lines.append(f"{fail_lbl}:")
        lines.append("mov rax, QWORD PTR [rsp]")
        lines.append("lea rsp, [rsp + 0x90]")
        lines.extend(self._fail_jump(jcc_mnemonic, jump_target, cmp_insn))

        lines.append("")
        lines.append(f"{end_lbl}:")

        return self._make_patch(lines)

    def _build_reg_reg_patch(self, reg1: str, reg2: str, op_size: int,
                        jump_target: str, jcc_mnemonic: str, cmp_insn) -> Optional[Patch]:
        '''
        Patch for cmp reg, reg patterns
        Spill rax and rbx below red zone instead of push / pop so rsp stays stable.
        Each operand gets put into a scratch location before being loaded into rax/rbx
        in case either operand is rax or rbx. rsp is special case because its value
        changes once the frame is adjusted.
        :param reg1: first register operand
        :param reg2: second register operand
        :param op_size: size of the mem operand
        :param jump_target: symbolic name of the conditional jump target
        :param jcc_mnemonic: mnemonic of the conditional jump
        :returns: a working patch :) or None :(
        '''
        uid      = uuid.uuid4().hex[:8]
        fail_lbl = f".Lfail_{uid}"
        end_lbl  = f".Lend_{uid}"

        reg1_64 = self._to_64bit(reg1)
        reg2_64 = self._to_64bit(reg2)
        if reg1_64 is None or reg2_64 is None:
            return None

        lines = []

        # Spill rax and rbx below the red zone
        lines.append("lea rsp, [rsp - 0xa0]")
        lines.append("mov QWORD PTR [rsp],   rax")
        lines.append("mov QWORD PTR [rsp+8], rbx")

        # rax/rbx are free to use as scratch
        if reg1_64 == 'rsp':
            lines.append("lea rax, [rsp + 0xa0]")
            lines.append("mov QWORD PTR [rsp+16], rax")
        else:
            lines.append(f"mov QWORD PTR [rsp+16], {reg1_64}")

        if reg2_64 == 'rsp':
            lines.append("lea rbx, [rsp + 0xa0]")
            lines.append("mov QWORD PTR [rsp+24], rbx")
        else:
            lines.append(f"mov QWORD PTR [rsp+24], {reg2_64}")

        lines.append("mov rax, QWORD PTR [rsp+16]")
        lines.append("mov rbx, QWORD PTR [rsp+24]")

        # single byte regs get skipped so can probably delete this safely
        # align high-byte registers into the low-byte
        if self._is_high_byte_reg(reg1):
            lines.append("shr rax, 8")
        if self._is_high_byte_reg(reg2):
            lines.append("shr rbx, 8")

        for idx in range(op_size):
            is_last   = idx == op_size - 1
            byte_reg1 = "al" if idx % 2 == 0 else "ah"
            byte_reg2 = "bl" if idx % 2 == 0 else "bh"

            lines.append("")
            lines.append(f"cmp {byte_reg1}, {byte_reg2}")

            if not is_last:
                lines.append(f"jne {fail_lbl}")
                if idx % 2 == 1 and idx + 1 < op_size:
                    lines.append("shr rax, 16")
                    lines.append("shr rbx, 16")
            else:
                lines.append(f"jne {fail_lbl}")
                lines.append("mov rax, QWORD PTR [rsp]")
                lines.append("mov rbx, QWORD PTR [rsp+8]")
                lines.append("lea rsp, [rsp + 0xa0]")
                lines.extend(self._success_jump(jcc_mnemonic, jump_target))
                lines.append(f"jmp {end_lbl}")

        lines.append("")
        lines.append(f"{fail_lbl}:")
        lines.append("mov rax, QWORD PTR [rsp]")
        lines.append("mov rbx, QWORD PTR [rsp+8]")
        lines.append("lea rsp, [rsp + 0xa0]")
        lines.extend(self._fail_jump(jcc_mnemonic, jump_target, cmp_insn))

        lines.append("")
        lines.append(f"{end_lbl}:")

        return self._make_patch(lines)

    def _fail_jump(self, jcc_mnemonic: str, target: str, cmp_insn) -> str:
        '''
        Get jump instruction that would go to the fail target.
        '''
        out = [f"cmp {cmp_insn.op_str}"]
        if jcc_mnemonic in ('jne', 'jnz'):
            out.append(f"jne {target}")
        return out

    def _success_jump(self, jcc_mnemonic: str, target: str) -> list[str]:
        '''
        Get the jump instruction that would go to the success target
        '''
        if jcc_mnemonic in ('je', 'jz'):
            return [f"jmp {target}"]
        else:
            return [] # fall through for jne

    def _make_patch(self, lines: list[str]) -> Patch:
        uid = uuid.uuid4().hex[:8]
        asm = "\n".join(line for line in lines if not line.startswith(";"))
        return Patch.from_function(
            lambda ctx: asm,
            constraints = Constraints(x86_syntax=X86Syntax.INTEL)
        )

    @staticmethod
    def _fmt_stack_addr(base_reg: str, disp: int, index: Optional[str] = None, scale: int = 1) -> str:
        if disp == 0:
            disp_term = ""
        elif disp > 0:
            disp_term = f" + {disp}"
        else:
            disp_term = f" - {-disp}"
        if index is not None:
            return f"[{base_reg}{disp_term} + {index}*{scale}]"
        return f"[{base_reg}{disp_term}]"

    @staticmethod
    def _fmt_ptr_addr(ptr_reg: str, idx: int) -> str:
        # ptr_reg already holds the effective address of byte 0
        if idx == 0:
            return f"[{ptr_reg}]"
        return f"[{ptr_reg} + {idx}]"

    @staticmethod
    def _bytes_of(constant: int, size: int) -> list[int]:
        '''
        Get little-endian list of a constant
        '''
        return [(constant >> (i * 8)) & 0xFF for i in range(size)]

    @staticmethod
    def _is_high_byte_reg(reg: str) -> bool:
        '''
        High byte registers need an extra shift right in comparison loops
        this should probably be removed eventually, single byte comparisons
        are ignored anyways
        '''
        return reg.lower() in ('ah', 'bh', 'ch', 'dh')

    _REG_TO_64 = {
        # 64-bit
        'rax': 'rax', 'rbx': 'rbx', 'rcx': 'rcx', 'rdx': 'rdx',
        'rsi': 'rsi', 'rdi': 'rdi', 'rbp': 'rbp', 'rsp': 'rsp',
        'r8':  'r8',  'r9':  'r9',  'r10': 'r10', 'r11': 'r11',
        'r12': 'r12', 'r13': 'r13', 'r14': 'r14', 'r15': 'r15',
        # 32-bit
        'eax': 'rax', 'ebx': 'rbx', 'ecx': 'rcx', 'edx': 'rdx',
        'esi': 'rsi', 'edi': 'rdi', 'ebp': 'rbp', 'esp': 'rsp',
        'r8d': 'r8',  'r9d': 'r9',  'r10d':'r10', 'r11d':'r11',
        'r12d':'r12', 'r13d':'r13', 'r14d':'r14', 'r15d':'r15',
        # 16-bit
        'ax':  'rax', 'bx':  'rbx', 'cx':  'rcx', 'dx':  'rdx',
        'si':  'rsi', 'di':  'rdi', 'bp':  'rbp', 'sp':  'rsp',
        'r8w': 'r8',  'r9w': 'r9',  'r10w':'r10', 'r11w':'r11',
        'r12w':'r12', 'r13w':'r13', 'r14w':'r14', 'r15w':'r15',
        # 8-bit
        'al':  'rax', 'bl':  'rbx', 'cl':  'rcx', 'dl':  'rdx',
        'ah':  'rax', 'bh':  'rbx', 'ch':  'rcx', 'dh':  'rdx',
        'sil': 'rsi', 'dil': 'rdi', 'bpl': 'rbp', 'spl': 'rsp',
        'r8b': 'r8',  'r9b': 'r9',  'r10b':'r10', 'r11b':'r11',
        'r12b':'r12', 'r13b':'r13', 'r14b':'r14', 'r15b':'r15',
    }

    def _to_64bit(self, reg: str) -> Optional[str]:
        return self._REG_TO_64.get(reg.lower())

    _SCRATCH_BYTE_NAMES = {
        'rax': ('al', 'ah'),
        'rcx': ('cl', 'ch'),
        'rdx': ('dl', 'dh'),
    }

class AddAFLPlusPlusComparisonFuncPass(Pass):
    '''
    Replace calls to strcmp variants with tracing instrumentation inserted after each
    byte comparison
    '''
    def __init__(self):
        super().__init__()
        self.decoder = None
        self.patch_builders = {
            'strcmp':      self._build_strcmp_patch,
            'memcmp':      self._build_memcmp_patch,
            'strncmp':     self._build_strncmp_patch,
            'strcasecmp':  self._build_strcasecmp_patch,
            'strncasecmp': self._build_strncasecmp_patch,
        }

    def begin_module(self, module, functions, rewriting_ctx):
        self.decoder = GtirbInstructionDecoder(module.isa)

        target_functions = ('strcmp', 'memcmp', 'strncmp', 'strcasecmp', 'strncasecmp')
        proxy_blocks = {name: None for name in target_functions}

        # Find the proxy blocks
        for sym in module.symbols:
            if sym.name in proxy_blocks and isinstance(sym.referent, gtirb.ProxyBlock):
                proxy_blocks[sym.name] = sym.referent

        if not any(proxy_blocks.values()):
            log.info("No comparison functions found, skipping comparison func pass")
            return

        proxy_to_name = {
            proxy: name for name, proxy in proxy_blocks.items() if proxy is not None
        }

        patch_count = 0
        for func in functions:
            blocks = utils.get_basic_blocks(func)
            for blocklist in blocks:
                for block in blocklist:
                    for instruction in self.decoder.get_instructions(block):
                        call_type = self._get_comparison_call_type(instruction, module, proxy_to_name)
                        if call_type is None:
                            continue

                        builder = self.patch_builders.get(call_type)
                        if builder is None:
                            continue

                        call_site_seed = random.getrandbits(16)
                        patch = builder(call_site_seed)

                        offset_in_block = instruction.address - block.address
                        scope = _SpecificLocationScope(
                            block=block,
                            offset=offset_in_block,
                            replacement_length=instruction.size,
                        )
                        rewriting_ctx.register_insert(scope, patch)
                        patch_count += 1

        log.info(f"Replacing {patch_count} comparison function calls with inline instrumented loops ...")

    def _get_comparison_call_type(self, instruction, module: gtirb.Module,
                                  proxy_to_name: Dict[gtirb.ProxyBlock, str]) -> Optional[str]:
        '''
        Use symbolic expressions on the byte interval to resolve the call target, walk CFG edges
        to find which of the target function proxy blocks made the call.
        '''
        if instruction.mnemonic != 'call':
            return None

        for bi in module.byte_intervals:
            if bi.address is None:
                continue
            if not (bi.address <= instruction.address < bi.address + bi.size):
                continue

            offset = (instruction.address - bi.address) + 1
            sym_expr = bi.symbolic_expressions.get(offset)
            if sym_expr is None:
                continue

            if isinstance(sym_expr, gtirb.SymAddrConst):
                target_block = sym_expr.symbol.referent
                if isinstance(target_block, gtirb.CodeBlock):
                    for edge in target_block.outgoing_edges:
                        name = proxy_to_name.get(edge.target)
                        if name is not None:
                            return name
        return None

    def _build_trace_asm(self, seed: int, index_reg: str = 'r10') -> str:
        '''
        Return tracing asm for a comparison step with a uniqual tuple per call site per depth.
        Assumes the relevant builder safely handles rcx.
        '''
        # updated to add a mask so rcx does not go outside of 64kb map
        return f"""
            mov rcx, {hex(seed)}
            xor rcx, {index_reg}
            and rcx, 0xFFFF
            {AddAFLPlusPlusPass.tracing_asm(inline=True)}
        """

    def _build_strcmp_patch(self, call_site_seed: int) -> Patch:
        uid          = uuid.uuid4().hex[:8]
        loop_lbl     = f".Lstrcmp_loop_{uid}"
        equal_lbl    = f".Lstrcmp_equal_{uid}"
        mismatch_lbl = f".Lstrcmp_mismatch_{uid}"
        done_lbl     = f".Lstrcmp_done_{uid}"

        trace = self._build_trace_asm(call_site_seed)

        asm = f"""
            lea rsp, [rsp - 0xc0]
            mov QWORD PTR [rsp],    rax
            mov QWORD PTR [rsp+8],  rcx
            mov QWORD PTR [rsp+16], rdi
            mov QWORD PTR [rsp+24], rsi
            mov QWORD PTR [rsp+32], r10
            mov QWORD PTR [rsp+40], rbx

            xor r10, r10

            {loop_lbl}:
            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            {trace}

            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            cmp al, bl
            jne {mismatch_lbl}
            test al, al
            jz  {equal_lbl}

            inc r10
            jmp {loop_lbl}

            {equal_lbl}:
            xor eax, eax
            jmp {done_lbl}

            {mismatch_lbl}:
            movzx eax, al
            movzx ebx, bl
            sub eax, ebx

            {done_lbl}:
            mov rcx, QWORD PTR [rsp+8]
            mov rdi, QWORD PTR [rsp+16]
            mov rsi, QWORD PTR [rsp+24]
            mov r10, QWORD PTR [rsp+32]
            mov rbx, QWORD PTR [rsp+40]
            lea rsp, [rsp + 0xc0]
        """

        return Patch.from_function(
            lambda ctx: asm,
            constraints=Constraints(x86_syntax=X86Syntax.INTEL)
        )

    def _build_memcmp_patch(self, call_site_seed: int) -> Patch:
        uid          = uuid.uuid4().hex[:8]
        loop_lbl     = f".Lmemcmp_loop_{uid}"
        equal_lbl    = f".Lmemcmp_equal_{uid}"
        mismatch_lbl = f".Lmemcmp_mismatch_{uid}"
        done_lbl     = f".Lmemcmp_done_{uid}"

        trace = self._build_trace_asm(call_site_seed)

        asm = f"""
            lea rsp, [rsp - 0xc0]
            mov QWORD PTR [rsp],    rax
            mov QWORD PTR [rsp+8],  rcx
            mov QWORD PTR [rsp+16], rdi
            mov QWORD PTR [rsp+24], rsi
            mov QWORD PTR [rsp+32], r10
            mov QWORD PTR [rsp+40], rbx
            mov QWORD PTR [rsp+48], rdx

            # If n=0, return 0 immediately
            test rdx, rdx
            jz {equal_lbl}

            xor r10, r10

            {loop_lbl}:
            # Check if we've compared n bytes
            cmp r10, QWORD PTR [rsp+48]
            jae {equal_lbl}

            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            {trace}

            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            cmp al, bl
            jne {mismatch_lbl}

            inc r10
            jmp {loop_lbl}

            {equal_lbl}:
            xor eax, eax
            jmp {done_lbl}

            {mismatch_lbl}:
            movzx eax, al
            movzx ebx, bl
            sub eax, ebx

            {done_lbl}:
            mov rcx, QWORD PTR [rsp+8]
            mov rdi, QWORD PTR [rsp+16]
            mov rsi, QWORD PTR [rsp+24]
            mov r10, QWORD PTR [rsp+32]
            mov rbx, QWORD PTR [rsp+40]
            mov rdx, QWORD PTR [rsp+48]
            lea rsp, [rsp + 0xc0]
        """

        return Patch.from_function(
            lambda ctx: asm,
            constraints=Constraints(x86_syntax=X86Syntax.INTEL)
        )

    def _build_strncmp_patch(self, call_site_seed: int) -> Patch:
        uid          = uuid.uuid4().hex[:8]
        loop_lbl     = f".Lstrncmp_loop_{uid}"
        equal_lbl    = f".Lstrncmp_equal_{uid}"
        mismatch_lbl = f".Lstrncmp_mismatch_{uid}"
        done_lbl     = f".Lstrncmp_done_{uid}"

        trace = self._build_trace_asm(call_site_seed)

        asm = f"""
            lea rsp, [rsp - 0xc0]
            mov QWORD PTR [rsp],    rax
            mov QWORD PTR [rsp+8],  rcx
            mov QWORD PTR [rsp+16], rdi
            mov QWORD PTR [rsp+24], rsi
            mov QWORD PTR [rsp+32], r10
            mov QWORD PTR [rsp+40], rbx
            mov QWORD PTR [rsp+48], rdx

            test rdx, rdx
            jz {equal_lbl}

            xor r10, r10

            {loop_lbl}:
            cmp r10, QWORD PTR [rsp+48]
            jae {equal_lbl}

            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            {trace}

            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            cmp al, bl
            jne {mismatch_lbl}
            test al, al
            jz  {equal_lbl}

            inc r10
            jmp {loop_lbl}

            {equal_lbl}:
            xor eax, eax
            jmp {done_lbl}

            {mismatch_lbl}:
            movzx eax, al
            movzx ebx, bl
            sub eax, ebx

            {done_lbl}:
            mov rcx, QWORD PTR [rsp+8]
            mov rdi, QWORD PTR [rsp+16]
            mov rsi, QWORD PTR [rsp+24]
            mov r10, QWORD PTR [rsp+32]
            mov rbx, QWORD PTR [rsp+40]
            mov rdx, QWORD PTR [rsp+48]
            lea rsp, [rsp + 0xc0]
        """

        return Patch.from_function(
            lambda ctx: asm,
            constraints=Constraints(x86_syntax=X86Syntax.INTEL)
        )

    def _build_strcasecmp_patch(self, call_site_seed: int) -> Patch:
        uid          = uuid.uuid4().hex[:8]
        loop_lbl     = f".Lstrcasecmp_loop_{uid}"
        equal_lbl    = f".Lstrcasecmp_equal_{uid}"
        mismatch_lbl = f".Lstrcasecmp_mismatch_{uid}"
        done_lbl     = f".Lstrcasecmp_done_{uid}"
        skip_a_lbl   = f".Lstrcasecmp_skipa_{uid}"
        skip_b_lbl   = f".Lstrcasecmp_skipb_{uid}"

        trace = self._build_trace_asm(call_site_seed)

        asm = f"""
            lea rsp, [rsp - 0xc0]
            mov QWORD PTR [rsp],    rax
            mov QWORD PTR [rsp+8],  rcx
            mov QWORD PTR [rsp+16], rdi
            mov QWORD PTR [rsp+24], rsi
            mov QWORD PTR [rsp+32], r10
            mov QWORD PTR [rsp+40], rbx

            xor r10, r10

            {loop_lbl}:
            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            {trace}

            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            cmp al, 'A'
            jl {skip_a_lbl}
            cmp al, 'Z'
            jg {skip_a_lbl}
            or al, 0x20
            {skip_a_lbl}:

            cmp bl, 'A'
            jl {skip_b_lbl}
            cmp bl, 'Z'
            jg {skip_b_lbl}
            or bl, 0x20
            {skip_b_lbl}:

            cmp al, bl
            jne {mismatch_lbl}
            test al, al
            jz  {equal_lbl}

            inc r10
            jmp {loop_lbl}

            {equal_lbl}:
            xor eax, eax
            jmp {done_lbl}

            {mismatch_lbl}:
            movzx eax, al
            movzx ebx, bl
            sub eax, ebx

            {done_lbl}:
            mov rcx, QWORD PTR [rsp+8]
            mov rdi, QWORD PTR [rsp+16]
            mov rsi, QWORD PTR [rsp+24]
            mov r10, QWORD PTR [rsp+32]
            mov rbx, QWORD PTR [rsp+40]
            lea rsp, [rsp + 0xc0]
        """

        return Patch.from_function(
            lambda ctx: asm,
            constraints=Constraints(x86_syntax=X86Syntax.INTEL)
        )

    def _build_strncasecmp_patch(self, call_site_seed: int) -> Patch:
        uid          = uuid.uuid4().hex[:8]
        loop_lbl     = f".Lstrncasecmp_loop_{uid}"
        equal_lbl    = f".Lstrncasecmp_equal_{uid}"
        mismatch_lbl = f".Lstrncasecmp_mismatch_{uid}"
        done_lbl     = f".Lstrncasecmp_done_{uid}"
        skip_a_lbl   = f".Lstrncasecmp_skipa_{uid}"
        skip_b_lbl   = f".Lstrncasecmp_skipb_{uid}"

        trace = self._build_trace_asm(call_site_seed)

        asm = f"""
            lea rsp, [rsp - 0xc0]
            mov QWORD PTR [rsp],    rax
            mov QWORD PTR [rsp+8],  rcx
            mov QWORD PTR [rsp+16], rdi
            mov QWORD PTR [rsp+24], rsi
            mov QWORD PTR [rsp+32], r10
            mov QWORD PTR [rsp+40], rbx
            mov QWORD PTR [rsp+48], rdx

            test rdx, rdx
            jz {equal_lbl}

            xor r10, r10

            {loop_lbl}:
            cmp r10, QWORD PTR [rsp+48]
            jae {equal_lbl}

            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            {trace}

            movzx rax, BYTE PTR [rdi + r10]
            movzx rbx, BYTE PTR [rsi + r10]

            cmp al, 'A'
            jl {skip_a_lbl}
            cmp al, 'Z'
            jg {skip_a_lbl}
            or al, 0x20
            {skip_a_lbl}:

            cmp bl, 'A'
            jl {skip_b_lbl}
            cmp bl, 'Z'
            jg {skip_b_lbl}
            or bl, 0x20
            {skip_b_lbl}:

            cmp al, bl
            jne {mismatch_lbl}
            test al, al
            jz  {equal_lbl}

            inc r10
            jmp {loop_lbl}

            {equal_lbl}:
            xor eax, eax
            jmp {done_lbl}

            {mismatch_lbl}:
            movzx eax, al
            movzx ebx, bl
            sub eax, ebx

            {done_lbl}:
            mov rcx, QWORD PTR [rsp+8]
            mov rdi, QWORD PTR [rsp+16]
            mov rsi, QWORD PTR [rsp+24]
            mov r10, QWORD PTR [rsp+32]
            mov rbx, QWORD PTR [rsp+40]
            mov rdx, QWORD PTR [rsp+48]
            lea rsp, [rsp + 0xc0]
        """

        return Patch.from_function(
            lambda ctx: asm,
            constraints=Constraints(x86_syntax=X86Syntax.INTEL)
        )
