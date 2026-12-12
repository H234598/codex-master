"""Boot-owner observations and the temporary credential for the v1 relay."""

from collections.abc import Iterator
from contextlib import contextmanager
import json
import os
import re
import stat
import subprocess
from time import monotonic_ns

from the_hive.fleet_agent_stdio_v2 import _require_directory
from the_hive.fleet_home_broker_protocol import DirectoryIdentity
from the_hive.fleet_home_broker_system import DIRECTORY_PATH
from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem
from the_hive.fleet_openai_canary_proxy import CanaryProxyError
from the_hive.fleet_openai_canary_relay_service import (
    OpenAICanaryRelayBinding,
    _BOOT_ID,
    _BOOT_ID_PATH,
    encode_openai_canary_relay_binding,
)

_NAMESPACE_UNIT = "the-hive-v1-openai-namespace.service"
_CREDENTIAL_SOURCE = "v1-openai-relay.json"
_MESSAGE = re.compile(r"HIVE_V1_AGENT_NAMESPACE=([1-9][0-9]{0,19})", re.ASCII)
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_OUTPUT_LIMIT = 8192


def _namespace_cookie(output: bytes, boot_id: str, invocation_id: str) -> int:
    boot = boot_id.replace("-", "")
    try:
        (line,) = output.splitlines()
        fields = json.loads(line)
        message = fields["MESSAGE"]
        if (
            fields["_BOOT_ID"] != boot
            or fields["_SYSTEMD_INVOCATION_ID"] != invocation_id
            or fields["_SYSTEMD_UNIT"] != _NAMESPACE_UNIT
            or fields["_TRANSPORT"] != "stdout"
            or type(message) is not str
        ):
            raise ValueError
        match = _MESSAGE.fullmatch(message)
        if match is None or int(match[1]) >= 2**64:
            raise ValueError
        return int(match[1])
    except (ValueError, KeyError, TypeError, RecursionError):
        raise CanaryProxyError("relay_boot_witness_invalid") from None


def read_openai_canary_namespace_witness(
    *, boot_id: str, invocation_id: str, deadline_ns: int
) -> int:
    """Read the stdout record for precisely the PID1-attested Boot invocation."""
    if (
        os.geteuid() != 0
        or type(boot_id) is not str
        or _BOOT_ID.fullmatch(boot_id) is None
        or type(invocation_id) is not str
        or _INVOCATION_ID.fullmatch(invocation_id) is None
        or invocation_id == "0" * 32
        or type(deadline_ns) is not int
        or not 1 <= deadline_ns < 2**63
    ):
        raise CanaryProxyError("relay_boot_witness_invalid")
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise CanaryProxyError("relay_boot_witness_expired")
    try:
        if _BOOT_ID_PATH.read_text(encoding="ascii") != boot_id + "\n":
            raise CanaryProxyError("relay_boot_witness_invalid")
        result = subprocess.run(
            (
                "/usr/bin/journalctl",
                "--system",
                "--quiet",
                "--no-pager",
                "--lines=2",
                "--output=json",
                "--output-fields=MESSAGE,_BOOT_ID,_SYSTEMD_INVOCATION_ID,_SYSTEMD_UNIT,_TRANSPORT",
                f"_BOOT_ID={boot_id.replace('-', '')}",
                f"_SYSTEMD_INVOCATION_ID={invocation_id}",
                f"_SYSTEMD_UNIT={_NAMESPACE_UNIT}",
                "_TRANSPORT=stdout",
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
            close_fds=True,
            check=True,
            timeout=remaining / 10**9,
        )
    except (OSError, subprocess.SubprocessError):
        raise CanaryProxyError("relay_boot_witness_unavailable") from None
    if len(result.stdout) > _OUTPUT_LIMIT or deadline_ns <= monotonic_ns():
        raise CanaryProxyError("relay_boot_witness_unavailable")
    return _namespace_cookie(result.stdout, boot_id, invocation_id)


def _is_credential(parent: int, name: str, opened: os.stat_result) -> bool:
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino)


def _remove_credential(parent: int, staged: str, descriptor: int) -> None:
    opened = os.fstat(descriptor)
    if opened.st_nlink != 1:
        raise CanaryProxyError("relay_boot_credential_changed")
    for name in (_CREDENTIAL_SOURCE, staged):
        if _is_credential(parent, name, opened):
            os.unlink(name, dir_fd=parent)
            os.fsync(parent)
            return
    raise CanaryProxyError("relay_boot_credential_changed")


@contextmanager
def lease_openai_canary_relay_credential(
    binding: OpenAICanaryRelayBinding, directory: DirectoryIdentity, group_id: int
) -> Iterator[None]:
    """Publish the Boot binding only until the authorized relay is ready.

    The existing Boot owner calls this after qualification, while it owns the
    activation scope and before starting the relay. Leaving the lease removes
    the source before the owner can start the agent. PID1 retains its read-only
    credential copy for that invocation.
    """
    raw = encode_openai_canary_relay_binding(binding)
    if (
        os.geteuid() != 0
        or type(directory) is not DirectoryIdentity
        or type(group_id) is not int
        or group_id <= 0
        or binding.deadline_ns <= monotonic_ns()
    ):
        raise CanaryProxyError("relay_boot_credential_unavailable")
    staged = f".v1-openai-relay.{binding.activation_id}.prepare"
    parent = descriptor = None
    try:
        parent = os.open(
            DIRECTORY_PATH, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        _require_directory(DIRECTORY_PATH, parent, directory, 0, group_id)
        descriptor = os.open(
            staged,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o400,
            dir_fd=parent,
        )
        os.fchmod(descriptor, 0o400)
        info = os.fstat(descriptor)
        if (
            info.st_uid != 0
            or info.st_nlink != 1
            or not stat.S_ISREG(info.st_mode)
            or os.write(descriptor, raw) != len(raw)
        ):
            raise CanaryProxyError("relay_boot_credential_unavailable")
        os.fsync(descriptor)
        if os.pread(descriptor, len(raw) + 1, 0) != raw:
            raise CanaryProxyError("relay_boot_credential_unavailable")
        _require_directory(DIRECTORY_PATH, parent, directory, 0, group_id)
        LocalFleetHomeV2Filesystem().rename_noreplace_at(
            parent, staged, _CREDENTIAL_SOURCE
        )
        os.fsync(parent)
        if not _is_credential(parent, _CREDENTIAL_SOURCE, info):
            raise CanaryProxyError("relay_boot_credential_changed")
        _require_directory(DIRECTORY_PATH, parent, directory, 0, group_id)
        if binding.deadline_ns <= monotonic_ns():
            raise CanaryProxyError("relay_boot_credential_expired")
        yield
    finally:
        try:
            if descriptor is not None and parent is not None:
                _remove_credential(parent, staged, descriptor)
        finally:
            try:
                if descriptor is not None:
                    os.close(descriptor)
            finally:
                if parent is not None:
                    os.close(parent)
