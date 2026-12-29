# pyright: reportAttributeAccessIssue=false

"""
Passes that split comparisons into single bytes (--laf-mode and --laf-ranges), so that AFL++
gets feedback on partial matches. Named after the laf-intel LLVM passes, which do the same at compile time.
"""

import re
import uuid
import random
import logging

from typing import Optional, Dict

import gtirb
from gtirb_rewriting import Pass, Patch, X86Syntax, Constraints
from gtirb_rewriting.scopes import _SpecificLocationScope
from gtirb_capstone.instructions import GtirbInstructionDecoder
from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

from ... import utils

log = logging.getLogger(__name__)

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
        :returns: dictionary with keys 'cmp' (instruction), 'jump' (instruction),
            'jump_target' (str, symbol name of taken branch target) and 'disp_symbol'
            (str, what the displacement of the memory operand refers to, or None)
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

        # Skip single-byte comparisons
        op_size = self._get_mem_operand_size(cmp) or self._get_reg_operand_size(cmp)
        if op_size is None or op_size <= 1:
            return None

        # Skip immediates that fit in a byte. Negative ones don't: they are sign
        # extended, e.g. -1 is FF FF FF FF.
        immediate = self._get_immediate(cmp)
        if immediate is not None and 0 <= immediate <= 0xFF:
            return None

        # Relocated addresses are symbolic, as they change when code or data moves:
        #
        #   cmp dword ptr [rbp + table], edi    (symbolic displacement)
        #     Split. The patch only reads from this address, so it can refer to
        #     the table by its symbol (see _fmt_symbol).
        #
        #   cmp rax, offset table               (symbolic immediate)
        #     Skip. The patch would compare with each byte of the address, but
        #     those aren't known until the binary is linked again.
        symbolic = self._get_symbolic_operands(cmp)
        disp_expr = symbolic.pop('disp', None)
        disp_symbol = self._fmt_symbol(disp_expr) if disp_expr is not None else None
        if symbolic or (disp_expr is not None and disp_symbol is None):
            return None

        taken_target = self._resolve_taken_target(block)
        if taken_target is None:
            return None

        return {
            'cmp':         cmp,
            'jump':        jump,
            'jump_target': taken_target,
            'disp_symbol': disp_symbol,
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
                # Skip at_end symbols: they label the address just past the
                # block, so jumping to one would skip the whole target block.
                # The patch refers to the symbol by name, so it must be unique
                # (static functions can share a name). references is unordered,
                # so sort to pick deterministically.
                names = sorted(sym.name for sym in target_block.references
                               if not sym.at_end and self._has_unique_name(sym))
                return names[0] if names else None
        return None

    def _has_unique_name(self, symbol: gtirb.Symbol) -> bool:
        '''
        Can patches refer to this symbol by name?
        '''
        return all(sym is symbol for sym in symbol.module.symbols_named(symbol.name))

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
        disp_symbol  = block_data.get('disp_symbol')

        if self._is_cmp_mem_reg(cmp_insn) or self._is_cmp_reg_mem(cmp_insn):
            mem_info = self._get_mem_info(cmp_insn, disp_symbol)
            op_size  = self._get_mem_operand_size(cmp_insn)
            register = self._get_reg_operand(cmp_insn)
            if mem_info is None or op_size is None or register is None:
                return None
            return self._build_mem_reg_patch(mem_info, op_size, register,
                                             jump_target, jcc_mnemonic, cmp_insn)

        elif self._is_cmp_mem_imm(cmp_insn):
            mem_info  = self._get_mem_info(cmp_insn, disp_symbol)
            op_size   = self._get_mem_operand_size(cmp_insn)
            immediate = self._get_immediate(cmp_insn)
            if mem_info is None or op_size is None or immediate is None:
                return None
            return self._build_mem_imm_patch(mem_info, op_size, immediate,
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

    def _get_mem_info(self, instruction, disp_symbol: Optional[str] = None) -> Optional[dict]:
        '''
        Get the parts of a memory operand's address
        :param disp_symbol: what the displacement refers to if it is symbolic (see _fmt_symbol)
        :returns: dictionary with keys 'base', 'index' (str or None), 'scale', 'disp' (int) and
            'symbol' (str or None), or None if the patches can't address this operand
        '''
        for op in instruction.operands:
            if op.type != X86_OP_MEM:
                continue
            # fs/gs relative (thread local) or 32-bit addresses
            if op.mem.segment != 0 or instruction.addr_size != 8:
                return None
            base  = instruction.reg_name(op.mem.base) if op.mem.base != 0 else None
            index = instruction.reg_name(op.mem.index) if op.mem.index != 0 else None
            # Without a register, the number in the instruction is the whole address, or its
            # distance from this instruction (rip). If we have no symbol for it, we can't tell
            # where that is once code and data move, so don't split.
            if disp_symbol is None and (base == 'rip' or (base is None and index is None)):
                return None
            # rsp moves while the patch runs, so its address is computed up front
            if disp_symbol is not None and base == 'rsp':
                return None
            return {
                'base': base,
                'index': index,
                'scale': op.mem.scale,
                # the symbol stands for the whole displacement
                'disp': 0 if disp_symbol is not None else op.mem.disp,
                'symbol': disp_symbol,
            }
        return None

    def _get_symbolic_operands(self, instruction) -> dict[str, gtirb.SymbolicExpression]:
        '''
        Find which operands of an instruction are symbolic, e.g. relocated addresses. Their
        values change when code or data moves, so patches must not hard code them.
        :returns: symbolic expressions by where they are in the encoding: 'disp' for the
            displacement, 'other' for anything else (the immediate)
        '''
        found = {}
        for bi in self.module.byte_intervals:
            if bi.address is None:
                continue
            if not (bi.address <= instruction.address < bi.address + bi.size):
                continue
            start = instruction.address - bi.address
            for offset in range(instruction.size):
                expr = bi.symbolic_expressions.get(start + offset)
                if expr is not None:
                    is_disp = instruction.disp_size > 0 and offset == instruction.disp_offset
                    found['disp' if is_disp else 'other'] = expr
        return found

    def _fmt_symbol(self, expr: gtirb.SymbolicExpression) -> Optional[str]:
        '''
        Get assembly that refers to a relocated address by name instead of by number.

        For example, the original binary has a table at 0x404020 and this comparison, where
        rbp is an index into the table and not a frame pointer:

            cmp dword ptr [rbp + 0x404020], edi

        ddisasm works out that 0x404020 is the address of the table, and stores that with
        the instruction as a symbolic expression (symbol "table", offset 0). We add code and
        data to the binary, so the table moves, say to 0x405270. The original instruction
        follows it, because its address is filled in from the symbolic expression when the
        binary is reassembled.

        A patch is new code that we write as text. If we copy the number into it, it is just
        a number that nobody updates, and the patch reads whatever is at 0x404020 now:

            cmp byte ptr [rbp + 0x404020], cl

        So we write the symbol, and its address is filled in like that of the original:

            cmp byte ptr [rbp + "table" + 0], cl

        with "table" + 1 for the next byte, and so on. This doesn't depend on what is in the
        table or how wide its entries are: the size is that of the comparison we replace, so
        the patch reads exactly the same bytes.

        :param expr: symbolic expression of a memory operand's displacement
        :returns: e.g. '"table" + 8', or None if we can't refer to the address by name. The
            comparison must not be split then.
        '''
        # Only a plain symbol + offset. Attributes mean that the instruction doesn't use the
        # symbol's own address, but e.g. that of its GOT entry or a thread local offset.
        if not isinstance(expr, gtirb.SymAddrConst) or expr.attributes:
            return None
        # The symbol must be for something in this binary, and as the assembler looks it up
        # by name, no other symbol may have the same one.
        if not isinstance(expr.symbol.referent, gtirb.ByteBlock) or not self._has_unique_name(expr.symbol):
            return None
        # Quoted, as names like offset or r8 mean something else in Intel syntax.
        sign = '-' if expr.offset < 0 else '+'
        return f'"{expr.symbol.name}" {sign} {abs(expr.offset)}'

    def _build_mem_reg_patch(self, mem: dict, op_size: int, register: str,
                      jump_target: str, jcc_mnemonic: str, cmp_insn) -> Optional[Patch]:
        '''
        Patch for cmp mem, reg / cmp reg, mem patterns.
        Spill a scratch reg (and pointer reg for rsp relative addressing) below
        red zone instead of push / pop so rsp stays stable.
        :param mem: mem operand, from _get_mem_info
        :param op_size: size of the mem operand
        :param register: reg operand
        :param jump_target: symbolic name of the conditional jump target
        :param jcc_mnemonic: mnemonic of the conditional jump
        :returns: a working patch :) or None :(
        '''
        uid      = uuid.uuid4().hex[:8]
        fail_lbl = f".Lfail_{uid}"
        end_lbl  = f".Lend_{uid}"

        reg_64 = self._to_64bit(register)
        if reg_64 is None:
            return None

        # Pick a scratch register that is not the compared register itself
        # or part of the address
        base, index = mem['base'], mem['index']
        scratch = next(r for r in ('rax', 'rcx', 'rdx', 'rbx') if r not in (reg_64, base, index))
        scratch_lo, scratch_hi = self._SCRATCH_BYTE_NAMES[scratch]

        ptr_reg = None
        if base == 'rsp':
            ptr_reg = next(r for r in ('r10', 'r11', 'r9') if r not in (reg_64, index))

        lines = []

        lines.append("lea rsp, [rsp - 0x90]")
        lines.append(f"mov QWORD PTR [rsp], {scratch}")

        if base == 'rsp':
            lines.append(f"mov QWORD PTR [rsp+8], {ptr_reg}")
            # original_rsp == current rsp + 0x90
            lines.append(f"lea {ptr_reg}, {self._fmt_addr(mem, 0x90)}")

        # get rsp back early if rsp is the operand
        if reg_64 == 'rsp':
            lines.append(f"lea {scratch}, [rsp + 0x90]")
        else:
            lines.append(f"mov {scratch}, {reg_64}")

        for idx in range(op_size):
            is_last  = idx == op_size - 1

            if base == 'rsp':
                addr = self._fmt_ptr_addr(ptr_reg, idx)
            else:
                addr = self._fmt_addr(mem, idx)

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
        lines.extend(self._fail_jump(jcc_mnemonic, jump_target, cmp_insn, mem))

        lines.append("")
        lines.append(f"{end_lbl}:")

        return self._make_patch(lines)

    def _build_mem_imm_patch(self, mem: dict, op_size: int, immediate: int,
                          jump_target: str, jcc_mnemonic: str, cmp_insn) -> Optional[Patch]:
        '''
        Patch for cmp mem, imm patterns.
        No regs get loaded or modified so both operands can be addressed directly
        :param mem: mem operand, from _get_mem_info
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
            addr = self._fmt_addr(mem, idx)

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
        lines.extend(self._fail_jump(jcc_mnemonic, jump_target, cmp_insn, mem))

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
            # reg2 may be rax, so restore its original value before storing it
            lines.append("mov rax, QWORD PTR [rsp]")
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

    def _fail_jump(self, jcc_mnemonic: str, target: str, cmp_insn, mem: Optional[dict] = None) -> list[str]:
        '''
        Get jump instruction that would go to the fail target.
        :param mem: mem operand of cmp_insn if it has one, from _get_mem_info
        '''
        ops = cmp_insn.op_str
        if mem is not None and mem['symbol'] is not None:
            # op_str has the original address
            ops = re.sub(r'\[.*\]', lambda _: self._fmt_addr(mem), ops)
        out = [f"cmp {ops}"]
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
    def _fmt_addr(mem: dict, offset: int = 0) -> str:
        '''
        Get assembly for a mem operand's address (see _get_mem_info) plus an offset
        '''
        terms = [mem['base']] if mem['base'] is not None else []
        if mem['index'] is not None:
            terms.append(f"{mem['index']}*{mem['scale']}")
        if mem['symbol'] is not None:
            terms.append(mem['symbol'])
        disp = mem['disp'] + offset
        return f"[{' + '.join(terms)} {'-' if disp < 0 else '+'} {abs(disp)}]"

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
        'rbx': ('bl', 'bh'),
    }

class AddAFLPlusPlusComparisonRangePass(AddAFLPlusPlusComparisonInsPass):
    """
    Give AFL++ feedback on greater/less-than comparisons: before the comparison, compare
    the operands byte by byte from the top and stop at the first difference. Each leading
    byte in common reaches a new block, i.e. new coverage as the operands get closer.

    The comparison and its jump stay as they are, so neither the flags nor the jump target
    are affected. Signed comparisons need nothing special: operands with different signs
    already differ in the top byte.
    """
    RANGE_JUMPS = {'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle'}

    # 64, 32 and 16-bit names of the scratch registers
    _SCRATCH_NAMES = {r: {8: r, 4: f'e{r[1:]}', 2: r[1:]} for r in ('rax', 'rcx', 'rdx')}

    def begin_module(self, module, functions, rewriting_ctx):
        self.decoder = GtirbInstructionDecoder(module.isa)
        self.module = module

        patch_count = 0
        for func in functions:
            for block in func.get_all_blocks():
                found = self._find_range_comparison(block)
                if found is None:
                    continue
                cmp_insn, disp_symbol = found
                patch = self._build_range_patch(cmp_insn, disp_symbol)
                if patch is None:
                    continue
                rewriting_ctx.register_insert(
                    _SpecificLocationScope(block=block, offset=cmp_insn.address - block.address,
                                           replacement_length=0),
                    patch)
                patch_count += 1

        log.info(f"Adding feedback to {patch_count} greater/less-than comparisons ...")

    def _find_range_comparison(self, block: gtirb.CodeBlock) -> Optional[tuple]:
        '''
        Checks if a block ends in a multi-byte cmp and a greater/less-than jump
        :returns: the cmp and what its displacement refers to if that is symbolic, or None
        '''
        instructions = list(self.decoder.get_instructions(block))
        if len(instructions) < 2 or instructions[-1].mnemonic not in self.RANGE_JUMPS:
            return None
        cmp_insn = instructions[-2]
        if not self._is_qualifying_cmp(cmp_insn):
            return None

        op_size = self._get_mem_operand_size(cmp_insn) or self._get_reg_operand_size(cmp_insn)
        if op_size is None or op_size <= 1:
            return None

        symbolic = self._get_symbolic_operands(cmp_insn)
        disp_expr = symbolic.pop('disp', None)
        disp_symbol = self._fmt_symbol(disp_expr) if disp_expr is not None else None
        if symbolic or (disp_expr is not None and disp_symbol is None):
            return None
        return cmp_insn, disp_symbol

    def _build_range_patch(self, cmp_insn, disp_symbol: Optional[str] = None) -> Optional[Patch]:
        '''
        Patch to insert before a cmp of any form
        :param disp_symbol: what the displacement refers to if it is symbolic
        :returns: a patch that preserves everything but the flags, which the cmp overwrites,
            or None
        '''
        op_size   = self._get_mem_operand_size(cmp_insn) or self._get_reg_operand_size(cmp_insn)
        immediate = self._get_immediate(cmp_insn)
        regs      = [self._to_64bit(r) for r in self._get_all_reg_operands(cmp_insn)]
        has_mem   = self._get_mem_operand_size(cmp_insn) is not None
        mem       = self._get_mem_info(cmp_insn, disp_symbol) if has_mem else None
        if None in regs or (has_mem and mem is None) or (len(regs) == 2 and regs[0] == regs[1]):
            return None

        # Values to compare. The memory operand is loaded first, while the registers in its
        # address are intact, and not into the register it is compared with.
        values = ([mem] if has_mem else []) + regs
        first  = next(r for r in self._SCRATCH_NAMES if r != values[-1])
        second = next(r for r in self._SCRATCH_NAMES if r != first)

        lines = [
            "lea rsp, [rsp - 0x90]", # below the red zone
            f"mov QWORD PTR [rsp], {first}",
            f"mov QWORD PTR [rsp+8], {second}",
        ]
        for scratch, value in zip((first, second), values):
            if value is mem:
                # original_rsp == current rsp + 0x90
                addr = self._fmt_addr(mem, 0x90 if mem['base'] == 'rsp' else 0)
                ptr = {8: 'QWORD', 4: 'DWORD', 2: 'WORD'}[op_size]
                lines.append(f"mov {self._SCRATCH_NAMES[scratch][op_size]}, {ptr} PTR {addr}")
            elif value == 'rsp':
                lines.append(f"lea {scratch}, [rsp + 0x90]")
            elif value != scratch:
                lines.append(f"mov {scratch}, {value}")

        done_lbl = f".Lrange_done_{uuid.uuid4().hex[:8]}"
        # The lowest byte is left to the cmp itself
        for idx in range(op_size - 1, 0, -1):
            # rotate the next byte from the top into the lowest one
            lines.append(f"rol {self._SCRATCH_NAMES[first][op_size]}, 8")
            if immediate is None:
                lines.append(f"rol {self._SCRATCH_NAMES[second][op_size]}, 8")
                other = self._SCRATCH_BYTE_NAMES[second][0]
            else:
                other = hex(self._bytes_of(immediate, op_size)[idx])
            lines.append(f"cmp {self._SCRATCH_BYTE_NAMES[first][0]}, {other}")
            lines.append(f"jne {done_lbl}")

        lines += [
            # its own block, so that a match in the last byte compared is visible too
            "nop",
            f"{done_lbl}:",
            f"mov {first}, QWORD PTR [rsp]",
            f"mov {second}, QWORD PTR [rsp+8]",
            "lea rsp, [rsp + 0x90]",
        ]
        return self._make_patch(lines)

class AddAFLPlusPlusComparisonFuncPass(Pass):
    '''
    Replace calls to strcmp variants with tracing instrumentation inserted after each
    byte comparison
    '''
    def __init__(self, tracing_asm: str):
        '''
        :param tracing_asm: inline assembly that records coverage for the ID in rcx
        '''
        super().__init__()
        self.tracing_asm = tracing_asm
        self.decoder = None
        self.patch_builders = {
            'strcmp':      self._build_strcmp_patch,
            'memcmp':      self._build_memcmp_patch,
            'bcmp':        self._build_memcmp_patch,
            'strncmp':     self._build_strncmp_patch,
            'strcasecmp':  self._build_strcasecmp_patch,
            'strncasecmp': self._build_strncasecmp_patch,
        }

    def begin_module(self, module, functions, rewriting_ctx):
        self.decoder = GtirbInstructionDecoder(module.isa)

        proxy_blocks = {name: None for name in self.patch_builders}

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
            {self.tracing_asm}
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
