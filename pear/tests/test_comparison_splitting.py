import os
import re
import sys
import pytest
import importlib

from ..utils import run_cmd
from .conftest import linux_only, get_gen_binary_from_pear_output

TEST_DIR = importlib.resources.files(__package__) / 'test_comparison_splitting'
MAGIC = b'CaSe\xe9End'

def build_program(build_dir: str, pie: bool) -> str:
    """Compile the sample program."""
    bin_path = os.path.join(build_dir, 'comparisons')
    flags = ['-pie', '-fPIE'] if pie else ['-no-pie', '-fno-pie']
    # -fno-builtin stops gcc from inlining the string functions
    run_cmd(['gcc', '-O0', '-fno-builtin', *flags, '-o', bin_path,
             str(TEST_DIR / 'main.c'), str(TEST_DIR / 'compare.S')])
    return bin_path

def instrument_program(bin_path: str, out_dir: str, ir_cache: bool, extra_args: list[str]) -> tuple:
    """Instrument the binary with the AFL++ rewriter and return its location and PeAR's output."""
    ir_cache_arg = ['--ir-cache', ir_cache] if ir_cache else []
    pear_cmd = [sys.executable, '-m', 'pear'] + ir_cache_arg + \
        ['--input-binary', bin_path, '--output-dir', out_dir, '--gen-binary', 'AFL++'] + extra_args
    out, _ = run_cmd(pear_cmd)
    return get_gen_binary_from_pear_output(out), out.decode()

@linux_only
@pytest.mark.parametrize('pie', [True, False], ids=['pie', 'no-pie'])
def test_comparison_splitting(tmp_path_factory: pytest.TempPathFactory, ir_cache: bool, pie: bool):
    """The program must give the same results after splitting its comparisons."""
    build_dir = tmp_path_factory.mktemp('build')
    out_dir = tmp_path_factory.mktemp('out')
    bin_path = build_program(str(build_dir), pie)
    split, log = instrument_program(bin_path, str(out_dir), ir_cache, ['--laf-mode'])

    # each function in compare.S has two comparisons, main.c has two and calls six string functions
    split_count = int(re.search(r'Splitting (\d+) comparisons', log).group(1))
    assert split_count >= (20 if pie else 22), 'not all comparisons were split'
    assert 'Replacing 6 comparison function calls' in log

    inputs = [MAGIC, MAGIC.swapcase(), b'\xfe\xff\xff\xff....', b'\x00' * 8, b'\xff' * 8]
    # change each byte of the magic value in turn: end the string there, smaller, larger
    for i in range(len(MAGIC)):
        for byte in (b'\x00', b'\x01', b'\xf0'):
            inputs.append(MAGIC[:i] + byte + MAGIC[i + 1:])

    input_file = build_dir / 'input'
    for data in inputs:
        input_file.write_bytes(data)
        expected, _ = run_cmd([bin_path, str(input_file)])
        out, r = run_cmd([split, str(input_file)])
        assert out == expected and r == 0, f'different result for input {data}'

@linux_only
def test_comparison_splitting_exceptions(tmp_path_factory: pytest.TempPathFactory, ir_cache: bool):
    """Split comparisons must jump to the right place in code with exception handlers."""
    build_dir = tmp_path_factory.mktemp('build')
    out_dir = tmp_path_factory.mktemp('out')
    bin_path = str(build_dir / 'exceptions')
    run_cmd(['g++', '-std=c++17', '-O0', '-o', bin_path, str(TEST_DIR / 'exceptions.cpp')])
    split, _ = instrument_program(bin_path, str(out_dir), ir_cache, ['--laf-mode'])

    for value in ['0', '65536143', '65536152']:
        expected, _ = run_cmd([bin_path, value])
        out, r = run_cmd([split, value])
        assert out == expected and r == 0, f'different result for {value}'

@linux_only
def test_comparison_splitting_coverage(tmp_path_factory: pytest.TempPathFactory, ir_cache: bool):
    """Each correct byte of the magic value must give AFL++ new coverage."""
    build_dir = tmp_path_factory.mktemp('build')
    out_dir = tmp_path_factory.mktemp('out')
    bin_path = build_program(str(build_dir), pie=True)
    split, _ = instrument_program(bin_path, str(out_dir), ir_cache, ['--laf-mode'])

    input_file, map_file = build_dir / 'input', build_dir / 'map'
    seen = set()
    for i in range(len(MAGIC) + 1):
        input_file.write_bytes(MAGIC[:i] + b'.' * (len(MAGIC) - i))
        run_cmd(['afl-showmap', '-q', '-o', str(map_file), '--', split, str(input_file)])
        coverage = set(map_file.read_text().split())
        assert coverage - seen, f'no new coverage with {i} correct bytes'
        seen |= coverage

@linux_only
@pytest.mark.parametrize('extra_args', [[], ['--laf-mode']], ids=['plain', 'laf-mode'])
def test_fuzz_address(tmp_path_factory: pytest.TempPathFactory, ir_cache: bool, extra_args: list[str]):
    """Addresses given to PeAR are those of the original binary, although the code moves."""
    build_dir = tmp_path_factory.mktemp('build')
    out_dir = tmp_path_factory.mktemp('out')
    bin_path = build_program(str(build_dir), pie=True)

    symbols, _ = run_cmd(['nm', bin_path])
    address = next('0x' + l.split()[0] for l in symbols.decode().splitlines() if l.endswith(' T heap_reg'))
    inst, _ = instrument_program(bin_path, str(out_dir), ir_cache, extra_args + ['--deferred-fuzz-address', address])

    asm, _ = run_cmd(['objdump', '-d', '--disassemble=heap_reg', inst])
    assert b'<__afl_start_forkserver>' in asm, 'forkserver not started at the given address'

@linux_only
def test_range_splitting(tmp_path_factory: pytest.TempPathFactory, ir_cache: bool):
    """Same results with --laf-ranges, and new coverage for each leading byte of the limit."""
    build_dir = tmp_path_factory.mktemp('build')
    out_dir = tmp_path_factory.mktemp('out')
    bin_path = str(build_dir / 'ranges')
    run_cmd(['gcc', '-O0', '-o', bin_path, str(TEST_DIR / 'ranges.c')])
    split, log = instrument_program(bin_path, str(out_dir), ir_cache, ['--laf-ranges'])
    assert 'Adding feedback to 8 greater/less-than comparisons' in log

    # all of these are above the limit, so only the feedback tells them apart
    getting_closer = ['7fffffff', '12ffffff', '1234ffff', '123456ff']
    for value in getting_closer + ['0', '12345677', '12345678', '12345679', '80000000', 'ffffffff']:
        expected, _ = run_cmd([bin_path, value])
        out, r = run_cmd([split, value])
        assert out == expected and r == 0, f'different result for {value}'

    seen = set()
    for value in getting_closer:
        run_cmd(['afl-showmap', '-q', '-o', str(build_dir / 'map'), '--', split, value])
        coverage = set((build_dir / 'map').read_text().split())
        assert coverage - seen, f'no new coverage for {value}'
        seen |= coverage
