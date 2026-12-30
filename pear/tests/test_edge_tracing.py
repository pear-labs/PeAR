import pytest
import importlib

from ..utils import run_cmd
from .conftest import linux_only
from .test_comparison_splitting import instrument_program

TEST_DIR = importlib.resources.files(__package__) / 'test_edge_tracing'

# Options to instrument the program with, and whether its coverage should be
# stable, i.e. the same each time it runs. --laf-mode is tested too, as it replaces
# calls to memcmp with a loop that has its own copy of the tracing code.
@linux_only
@pytest.mark.parametrize('extra_args,stable', [
    ([], True), # multi-thread is the default for programs that use glibc
    (['--laf-mode'], True),
    (['--edge-tracing', 'multi-thread-mini'], True),
    (['--edge-tracing', 'multi-thread-mini', '--laf-mode'], True),
    # single-thread is known to be wrong for programs with several threads. We check
    # that it is, as this shows that the test can detect the problem. If it was
    # stable as well, the test would pass no matter what the other modes do.
    (['--edge-tracing', 'single-thread'], False),
], ids=['multi', 'multi-laf', 'mini', 'mini-laf', 'single'])
def test_thread_coverage(tmp_path_factory: pytest.TempPathFactory, ir_cache: bool,
                         extra_args: list[str], stable: bool):
    """
    Threads running at the same time must not record edges between each other's blocks.

    To record an edge, the tracing code needs to know which block ran before the
    current one. Say that thread 1 runs the blocks A -> B, and at the same time
    thread 2 runs X -> Y. If both threads store their previous block in the same
    place, this can happen:

        thread 1 runs A     previous block = A
        thread 2 runs X     previous block = X, and records the edge A -> X
        thread 1 runs B     previous block = B, and records the edge X -> B

    The program never goes from A to X or from X to B. Which of these false edges are
    recorded depends on the exact timing of the threads, so it is different each time
    the program runs. AFL++ would think that it has found new coverage.

    The test uses this: threads.c has no input and always does exactly the same, so
    its edges must be the same in each run. If they are not, the threads got mixed up.
    """
    build_dir = tmp_path_factory.mktemp('build')
    out_dir = tmp_path_factory.mktemp('out')
    bin_path = str(build_dir / 'threads')

    # Build the program. It starts two threads that run different loops at the same
    # time, for long enough that they get in each other's way many times.
    # -fno-builtin stops gcc from replacing the calls to memcmp with its own code, as
    # --laf-mode would then have nothing to replace.
    run_cmd(['gcc', '-O0', '-fno-builtin', '-pthread', '-o', bin_path, str(TEST_DIR / 'threads.c')])

    # Instrument it. AFL++ counts how often each edge is taken in a single byte, which
    # goes back to 0 after 255. These loops run millions of times, so a counter could
    # be at 0 in the end by chance, as if the edge had never been taken. --never-zero
    # makes it skip the 0.
    inst, _ = instrument_program(bin_path, str(out_dir), ir_cache, ['--never-zero'] + extra_args)

    # Check that the program still works. It prints what the two threads have counted:
    # one the odd numbers below 5,000,000 and the other the multiples of three, and
    # both add one for each of their 5,000 calls to memcmp.
    out, r = run_cmd([inst])
    assert out == b'2505000 1671667\n' and r == 0

    # Run it 10 times and collect the edges of each run. afl-showmap runs a program
    # like afl-fuzz does, and writes its edges to a file. With -e it leaves out how
    # often each was taken, as two threads that count the same edge at the same time
    # can miss one. The edges of a run are a single string here, and a set keeps equal
    # strings only once, so its size is the number of runs that were different.
    map_file = build_dir / 'map'
    different_maps = set()
    for _ in range(10):
        run_cmd(['afl-showmap', '-q', '-e', '-o', str(map_file), '--', inst])
        different_maps.add(map_file.read_text())

    if stable:
        assert len(different_maps) == 1, \
            f'{len(different_maps)} different coverage maps in 10 runs, so threads were mixed up'
    else:
        assert len(different_maps) > 1, \
            'single-thread gave the same coverage in all 10 runs, so this test detects nothing'

@linux_only
@pytest.mark.parametrize('edge_tracing', ['multi-thread', 'multi-thread-mini', 'single-thread'])
def test_short_jump(tmp_path_factory: pytest.TempPathFactory, ir_cache: bool, edge_tracing: str):
    """
    The tracing code must be short enough for a loop instruction to reach over it.

    `loop target` subtracts 1 from rcx, and jumps to the target if rcx isn't 0 yet. It
    stores the distance in a single byte, so it can only jump 128 bytes back. Most
    other jumps have a longer form that the assembler uses if needed, but loop doesn't.

    We add tracing code in front of every block, also to those between the loop
    instruction and its target. If it is too long, the program can't be assembled
    anymore. This happened with OpenSSL, which has such loops.
    """
    build_dir = tmp_path_factory.mktemp('build')
    out_dir = tmp_path_factory.mktemp('out')
    bin_path = str(build_dir / 'short_jump')

    # Build the program. It is written in assembly, as compilers hardly ever use loop.
    run_cmd(['gcc', '-o', bin_path, str(TEST_DIR / 'short_jump.S')])

    # Instrument it. This is the actual test: it fails if the tracing code is too long.
    inst, _ = instrument_program(bin_path, str(out_dir), ir_cache, ['--edge-tracing', edge_tracing])

    # Check that the program still works. It prints how often the loop ran. The tracing
    # code uses rcx too, so this would be wrong if it didn't restore it.
    out, r = run_cmd([inst])
    assert out == b'5\n' and r == 0
