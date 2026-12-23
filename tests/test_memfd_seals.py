import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.skipif(sys.platform != "linux", reason="Linux memfd sealing required")
def test_server_can_seal_memfds_without_python_seal_constants():
    source = Path(__file__).resolve().parents[1] / "src"
    command = """
import errno
import fcntl
import os
import sys

for name in (
    'F_ADD_SEALS', 'F_GET_SEALS', 'F_SEAL_SEAL', 'F_SEAL_SHRINK',
    'F_SEAL_GROW', 'F_SEAL_WRITE',
):
    if hasattr(fcntl, name):
        delattr(fcntl, name)

sys.path.insert(0, sys.argv[1])
from the_hive import server
from the_hive.memfd_seals import IMMUTABLE_SEALS, read_seals, seal_immutable

assert callable(server.main_cli)
descriptor = os.memfd_create('seal-abi-test', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
try:
    assert read_seals(descriptor) == 0
    os.write(descriptor, b'test')
    seal_immutable(descriptor)
    assert read_seals(descriptor) == IMMUTABLE_SEALS == 0x000F
    for operation in (
        lambda: os.pwrite(descriptor, b'x', 0),
        lambda: os.ftruncate(descriptor, 3),
        lambda: os.ftruncate(descriptor, 5),
    ):
        try:
            operation()
        except OSError as error:
            assert error.errno == errno.EPERM
        else:
            raise AssertionError('The kernel accepted a change to the sealed file')
finally:
    os.close(descriptor)
"""
    completed = subprocess.run(
        [sys.executable, "-B", "-c", command, str(source)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
