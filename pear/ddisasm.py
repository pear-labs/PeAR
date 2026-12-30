"""Wrapper around ddisasm"""

import os
import shutil
import logging
import hashlib
from typing import Optional

from .utils import run_cmd, check_executables_exist

log = logging.getLogger(__name__)

def md5(fname: str) -> str:
    """
    Calculate md5 checksum of file.

    :param fname: path of file to checksum
    :returns: checksum of file
    """
    hash_md5 = hashlib.md5()
    with open(fname, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_md5.update(chunk)
    return hash_md5.hexdigest()


def ddisasm(binary: str, output: str, ir_cache: Optional[str]=None,
            hints: Optional[str]=None, hide: Optional[bool]=False,
            threads: int=1):
    """
    Generate GTIRB IR of binary using ddisasm. Use cache if specified.

    :param binary: File location of input binary
    :param output: File location of output IR
    :param ir_cache: Location of IR cache
    :param hints: Hints file to pass to ddisasm
    :param hide: True to hide output
    :param threads: Number of threads for ddisasm to use
    """

    cache_fname = None
    if ir_cache:
        # cache is structured as folder of GTIRB IR files.
        # the names of these files include the md5 checksums of the binaries they
        # were disassembled from.
        basename = os.path.basename(binary)
        cache_fname = f"{basename}.{md5(binary)}.gtirb"
        for entry in os.listdir(ir_cache):
            if entry == cache_fname:
                # found. copy cached IR to output location
                log.info("Found IR in cache")
                if hints:
                    log.warning("ir cache does not cache hints file, remove cached ir if hints have changed.")
                shutil.copy(os.path.join(ir_cache, entry), output)
                return

    # disassemble binary
    assert check_executables_exist(['ddisasm']), "ddisasm not found"
    cmd = ["ddisasm", binary]
    if hints:
        cmd += ["--hints", hints]
    if threads != 1:
        cmd += ["-j", str(threads)]
    cmd += ["--ir", output]
    run_cmd(cmd, should_print=not hide)
    if hints:
        log.warning("ir cache does not cache hints file, remove cached ir if hints change.")

    assert os.path.isfile(output), "ddisasm failed to produce output IR"

    # store in cache
    if ir_cache:
        assert cache_fname is not None
        # copy, then rename, so that a PeAR running at the same time never finds
        # half a file
        cache_path = os.path.join(ir_cache, cache_fname)
        tmp_path = f"{cache_path}.{os.getpid()}.tmp"
        shutil.copy(output, tmp_path)
        os.replace(tmp_path, cache_path)
        log.info("Added IR to cache")
