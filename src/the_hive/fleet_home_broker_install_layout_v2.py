"""Prepare the fixed local filesystem and group prerequisites for V2."""

from collections.abc import Callable
from contextlib import ExitStack
import grp
import os
from time import monotonic_ns

from the_hive.fleet_control_release_v2 import _BROKER_SYSUSERS, _BROKER_TMPFILES
from the_hive.fleet_home_broker_install_stage_v2 import (
    _DIRECTORY_FLAGS,
    _InstallStageError,
    _StageTree,
    _identity,
    _install_child,
    _open_at,
    _require_directory,
    _require_host_asset_directory,
)
from the_hive.fleet_home_broker_protocol import agent_unit_name_for_mcs
from the_hive.fleet_root_system_commands import _run_system_command


_OWNER = (0, 0)
_GROUP = b"the-hive-broker"
_GROUP_RULE = "g the-hive-broker -"
_RUNTIME_DIRECTORY = ("/run/the-hive-home-broker", 0o750, True)
_LAYOUT_CONFIG_NAME = "the-hive-home-broker-v2.conf"
_DIRECTORIES = (
    ("/etc/the-hive", 0o755, False),
    ("/etc/the-hive/home-broker", 0o755, False),
    _RUNTIME_DIRECTORY,
    ("/var/lib/codex-master-home-broker", 0o700, False),
)


def _directory_rule(path: str, mode: int, broker_group: bool) -> str:
    group = _GROUP.decode("ascii") if broker_group else "root"
    return f"d {path} {mode:04o} root {group} -"


def _require_layout_rules(tree: _StageTree) -> None:
    rules = {
        _BROKER_SYSUSERS: (_GROUP_RULE,),
        _BROKER_TMPFILES: (_directory_rule(*_RUNTIME_DIRECTORY),),
    }
    for path, lines in rules.items():
        *parent, name = path.split("/")
        item = tree.get(tuple(parent), {}).get(name)
        if (
            item is None
            or item.mode != 0o644
            or item.data != ("\n".join(lines) + "\n").encode("ascii")
        ):
            raise _InstallStageError("host_layout_rules_unverified")


def _broker_gid() -> int | None:
    deadline = monotonic_ns() + 10_000_000_000
    rows = _run_system_command(deadline, ("/usr/bin/getent", "-s", "files", "group"))
    entries = [line.split(b":") for line in rows.splitlines()]
    named = [entry for entry in entries if entry[0] == _GROUP]
    name = _GROUP.decode("ascii")
    try:
        effective = grp.getgrnam(name)
    except KeyError:
        if not named:
            return None
        raise _InstallStageError("host_layout_group_conflict") from None
    if len(named) != 1 or len(named[0]) != 4:
        raise _InstallStageError("host_layout_group_conflict")
    _, _, number, members = named[0]
    if not number.isdigit() or not 0 < int(number) < 2**31 or members:
        raise _InstallStageError("host_layout_group_conflict")
    passwd = _run_system_command(deadline, ("/usr/bin/getent", "-s", "files", "passwd"))
    if sum(len(entry) == 4 and entry[2] == number for entry in entries) != 1 or any(
        line.split(b":")[3:4] == [number] for line in passwd.splitlines()
    ):
        raise _InstallStageError("host_layout_group_conflict")
    gid = int(number)
    try:
        reverse = grp.getgrgid(gid)
    except KeyError:
        raise _InstallStageError("host_layout_group_conflict") from None
    if any(
        (entry.gr_name, entry.gr_gid, entry.gr_mem) != (name, gid, [])
        for entry in (effective, reverse)
    ):
        raise _InstallStageError("host_layout_group_conflict")
    return gid


def _layout_directory(root: int, path: str, mode: int, group: int | None) -> bool:
    with ExitStack() as lease:
        parent = root
        *ancestors, name = path.removeprefix("/").split("/")
        try:
            for component in ancestors:
                parent = lease.enter_context(
                    _open_at(parent, component, _DIRECTORY_FLAGS)
                )
                _require_host_asset_directory(parent, _OWNER)
            directory = lease.enter_context(_open_at(parent, name, _DIRECTORY_FLAGS))
        except FileNotFoundError:
            return False
        if group is None:
            raise _InstallStageError("host_layout_group_conflict")
        identity = _identity(os.fstat(directory))
        _require_directory(directory, (0, group), identity, mode)
        if _identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != identity:
            raise _InstallStageError("host_layout_directory_unverified")
        return True


def _drop_in_directory(canary_mcs_pair: str) -> str:
    return "/etc/systemd/system/" + agent_unit_name_for_mcs(canary_mcs_pair) + ".d"


def _require_unshadowed_layout(root: int) -> None:
    for prefix in (("etc",), ("run",), ("usr", "local", "lib")):
        for kind in ("sysusers.d", "tmpfiles.d"):
            with ExitStack() as lease:
                parent = root
                try:
                    for part in (*prefix, kind):
                        parent = lease.enter_context(
                            _open_at(parent, part, _DIRECTORY_FLAGS)
                        )
                        _require_host_asset_directory(parent, _OWNER)
                    os.stat(_LAYOUT_CONFIG_NAME, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise _InstallStageError("host_layout_boot_rule_shadowed")


def _require_effective_layout_rules(root: int) -> None:
    _require_unshadowed_layout(root)
    deadline = monotonic_ns() + 15_000_000_000
    for tool, directory, rule in (
        ("systemd-sysusers", "sysusers.d", _GROUP_RULE),
        (
            "systemd-tmpfiles",
            "tmpfiles.d",
            _directory_rule(*_RUNTIME_DIRECTORY),
        ),
    ):
        raw = _run_system_command(
            deadline,
            (f"/usr/bin/{tool}", "--tldr"),
            output_limit=256 * 1024,
        )
        header = f"# /usr/lib/{directory}/{_LAYOUT_CONFIG_NAME}".encode("ascii")
        own_config = False
        own_rules = []
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith(b"#"):
                own_config = stripped == header
                continue
            if own_config:
                own_rules.append(stripped)
            elif directory == "sysusers.d":
                field = stripped.split(maxsplit=2)[1:2]
                if field and field[0].strip(b"\"'") == _GROUP:
                    raise _InstallStageError("host_layout_boot_rule_conflict")
        if own_rules != [rule.encode("ascii")]:
            raise _InstallStageError("host_layout_boot_rule_unverified")

    # Let tmpfiles normalize escapes, specifiers and redundant separators.
    runtime = _RUNTIME_DIRECTORY[0]
    diagnostic = _run_system_command(
        deadline,
        ("/usr/bin/systemd-tmpfiles", "--create", "--dry-run", f"--prefix={runtime}"),
        output_limit=256 * 1024,
        systemd_diagnostics=True,
    )
    suffix = f' matches include prefix "{runtime}".'.encode("ascii")
    selected = [line for line in diagnostic.splitlines() if line.endswith(suffix)]
    expected = f'Entry "{runtime}"'.encode("ascii") + suffix
    if selected != [expected]:
        raise _InstallStageError("host_layout_boot_rule_conflict")


def _require_host_layout(root: int, canary_mcs_pair: str) -> None:
    group = _broker_gid()
    entries = (
        *_DIRECTORIES,
        ("/var/empty", 0o755, False),
        (_drop_in_directory(canary_mcs_pair), 0o755, False),
    )
    if group is None or not all(
        _layout_directory(root, path, mode, group if broker_group else 0)
        for path, mode, broker_group in entries
    ):
        raise _InstallStageError("host_layout_prerequisites_missing")


def _provision_host_layout(
    root: int,
    tree: _StageTree,
    canary_mcs_pair: str,
    require_masks: Callable[[], None],
) -> None:
    _require_layout_rules(tree)
    _require_unshadowed_layout(root)
    if not _layout_directory(root, "/var/empty", 0o755, 0):
        raise _InstallStageError("host_layout_prerequisites_missing")
    group = _broker_gid()
    pending = tuple(
        _directory_rule(path, mode, broker_group)
        for path, mode, broker_group in _DIRECTORIES
        if not _layout_directory(root, path, mode, group if broker_group else 0)
    )
    drop_in = _drop_in_directory(canary_mcs_pair)
    _layout_directory(root, drop_in, 0o755, 0)
    if group is None:
        require_masks()
        _run_system_command(
            monotonic_ns() + 20_000_000_000,
            ("/usr/bin/systemd-sysusers", "--inline", _GROUP_RULE),
        )
        if _broker_gid() is None:
            raise _InstallStageError("host_layout_group_unverified")
    if pending:
        require_masks()
        _run_system_command(
            monotonic_ns() + 20_000_000_000,
            ("/usr/bin/systemd-tmpfiles", "--create", "--inline", *pending),
        )
    require_masks()
    with (
        _open_at(root, "etc", _DIRECTORY_FLAGS) as etc,
        _open_at(etc, "systemd", _DIRECTORY_FLAGS) as systemd,
        _open_at(systemd, "system", _DIRECTORY_FLAGS) as parent,
    ):
        for path in (etc, systemd, parent):
            _require_host_asset_directory(path, _OWNER)
        with _install_child(parent, drop_in.rsplit("/", 1)[1], 0o755, _OWNER):
            pass
    _require_host_layout(root, canary_mcs_pair)
