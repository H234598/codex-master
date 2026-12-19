import ast
from dataclasses import fields, replace
from hashlib import sha256
import importlib
import os
from pathlib import Path
from types import SimpleNamespace
import traceback

import pytest

from the_hive.fleet_home_broker_client import AttestedAgentStart, AttestedHome
from the_hive.fleet_home_broker_identity import BrokerIdentity
from the_hive.fleet_home_broker_linux import FdStat
from the_hive.fleet_home_broker_protocol import (
    AgentStartCodexSelection,
    B2aRecoveryPhase,
    BindingExpectation,
    BrokerCheckpoint,
    BrokerObjectState,
    BrokerObservation,
    BrokerRegistryState,
    BrokerReply,
    BrokerResultCode,
    CANONICAL_AGENT_HOME,
    CHPB_PROTOCOL,
    ChpbMessageKind,
    ChpbTransactionOperation,
    DirectoryIdentity,
    HomeAttestation,
    PolicyBinding,
    PrincipalBinding,
    TransactionBinding,
    TransactionStatus,
    agent_unit_name_for_mcs,
)

from test_fleet_home_broker_client import agent_start_envelope, agent_start_expectation


launcher = importlib.import_module("the_hive.fleet_agent_launcher")

SCM_FD = 31
PARENT_FD = 41
PATH_FD = 51
REQUEST_ID = "a" * 32
TRANSACTION_ID = "b" * 32
STORE_UUID = "c" * 32
PROJECTION_DIGEST = "d" * 64
MANIFEST_DIGEST = "e" * 64
EXECUTABLE_FINGERPRINT = "f" * 64
PRINCIPAL = PrincipalBinding("agent_one", 7, 9, 17, 29, "1" * 32, "c1,c2", 11)
EXPECTED = BindingExpectation("agent_one", 7, 9, 13, PROJECTION_DIGEST, 11)
IDENTITY = BrokerIdentity(
    "agent_one",
    7,
    "c1,c2",
    "slot-snapshot",
    13,
    PROJECTION_DIGEST,
    EXECUTABLE_FINGERPRINT,
    11,
)
BINDING = TransactionBinding(
    ChpbTransactionOperation.PROVISION,
    TRANSACTION_ID,
    STORE_UUID,
    PRINCIPAL,
    PolicyBinding(13, PROJECTION_DIGEST),
)
DIRECTORY = DirectoryIdentity(17, 31, 0o40700)
OBSERVATION = BrokerObservation(
    BrokerObjectState.FINAL_COMPLETE,
    BrokerRegistryState.CURRENT,
    0,
)
TRANSACTION = TransactionStatus(
    BINDING,
    B2aRecoveryPhase.COMMITTED,
    BrokerCheckpoint.COMMITTED,
    OBSERVATION,
    1,
    BrokerResultCode.COMMITTED,
)
ATTESTATION = HomeAttestation(
    BINDING,
    CANONICAL_AGENT_HOME,
    DIRECTORY,
    MANIFEST_DIGEST,
    PRINCIPAL.mcs_pair,
)
REPLY = BrokerReply(
    CHPB_PROTOCOL,
    ChpbMessageKind.REPLY,
    REQUEST_ID,
    BrokerResultCode.OK,
    TRANSACTION,
    ATTESTATION,
)
HOME = AttestedHome(SCM_FD, REPLY, ATTESTATION)
EXECUTABLE = launcher.ExecutablePin("/usr/libexec/codex-agent", EXECUTABLE_FINGERPRINT)
ENVIRONMENT = {
    "CODEX_HOME": "/tmp/foreign-codex",
    "HOME": "/tmp/foreign-home",
    "GEMINI_CLI_HOME": "/tmp/foreign-gemini",
    "PATH": "/usr/bin",
    "KEEP": "value",
}
EXPECTED_ENVIRONMENT = tuple(
    sorted(
        {
            **ENVIRONMENT,
            "CODEX_HOME": CANONICAL_AGENT_HOME,
            "HOME": CANONICAL_AGENT_HOME,
            "GEMINI_CLI_HOME": CANONICAL_AGENT_HOME,
        }.items()
    )
)


class FakeOperations:
    def __init__(
        self,
        *,
        parent_fd=PARENT_FD,
        path_fd=PATH_FD,
        stats=None,
        observed_fingerprint=EXECUTABLE_FINGERPRINT,
        errors=None,
    ):
        self.parent_fd = parent_fd
        self.path_fd = path_fd
        self.stats = stats or {
            SCM_FD: FdStat(DIRECTORY.dev, DIRECTORY.ino, DIRECTORY.mode, 1000, 1000),
            PATH_FD: FdStat(DIRECTORY.dev, DIRECTORY.ino, DIRECTORY.mode, 1000, 1000),
        }
        self.observed_fingerprint = observed_fingerprint
        self.errors = errors or {}
        self.calls = []
        self.closed = []

    def _raise(self, operation):
        error = self.errors.get(operation)
        if error is not None:
            raise error

    def open_agent_parent(self):
        self.calls.append(("open_agent_parent",))
        self._raise("open_agent_parent")
        return self.parent_fd

    def openat2(self, parent_fd, child_name, flags, resolve):
        self.calls.append(("openat2", parent_fd, child_name, flags, resolve))
        self._raise("openat2")
        return self.path_fd

    def fstat(self, fd):
        self.calls.append(("fstat", fd))
        self._raise(f"fstat:{fd}")
        self._raise("fstat")
        return self.stats[fd]

    def close(self, fd):
        self.calls.append(("close", fd))
        self.closed.append(fd)
        self._raise(f"close:{fd}")
        self._raise("close")

    def executable_fingerprint(self, path):
        self.calls.append(("executable_fingerprint", path))
        self._raise("executable_fingerprint")
        return self.observed_fingerprint


def prepare(
    *,
    home=HOME,
    expected_principal=PRINCIPAL,
    expected=EXPECTED,
    identity=IDENTITY,
    executable=EXECUTABLE,
    environment=ENVIRONMENT,
    operations=None,
):
    operations = operations or FakeOperations()
    result = launcher.prepare_agent_launch(
        home,
        expected_principal,
        expected,
        identity,
        executable,
        environment,
        operations,
    )
    return result, operations


def assert_rejected(**kwargs):
    operations = kwargs.pop("operations", None) or FakeOperations()
    with pytest.raises(launcher.LauncherError):
        prepare(operations=operations, **kwargs)
    return operations


def home_from_reply(reply):
    return replace(HOME, reply=reply, attestation=reply.attestation)


def stats_for_home(home):
    directory = home.attestation.directory
    stat = FdStat(directory.dev, directory.ino, directory.mode, 1000, 1000)
    return {SCM_FD: stat, PATH_FD: stat}


def test_public_api_types_are_frozen_and_slotted():
    for type_ in (launcher.ExecutablePin, launcher.AgentLaunchPlan):
        assert getattr(type_, "__dataclass_params__").frozen
        assert getattr(type_, "__slots__")
    assert tuple(field.name for field in fields(launcher.ExecutablePin)) == (
        "path",
        "fingerprint",
    )
    assert tuple(field.name for field in fields(launcher.AgentLaunchPlan)) == (
        "executable",
        "environment",
        "home_fd",
    )


def test_public_error_and_operations_protocol_are_minimal():
    assert issubclass(launcher.LauncherError, ValueError)
    assert {
        "open_agent_parent",
        "openat2",
        "fstat",
        "close",
        "executable_fingerprint",
    } <= set(launcher.LauncherOperations.__dict__)


@pytest.mark.parametrize(
    ("argument", "value"),
    (
        ("home", object()),
        ("expected_principal", object()),
        ("expected", object()),
        ("identity", object()),
        ("executable", object()),
    ),
)
def test_invalid_input_types_reject_before_any_operation(argument, value):
    operations = FakeOperations()
    arguments = {argument: value}

    with pytest.raises(launcher.LauncherError):
        prepare(operations=operations, **arguments)

    if argument == "home":
        assert operations.calls == []
        assert operations.closed == []
    else:
        assert operations.calls == [("close", SCM_FD)]
        assert operations.closed == [SCM_FD]


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("agent_id", "other_agent"),
        ("manifest_generation", 8),
        ("unit_generation", 10),
        ("policy_generation", 14),
        ("projection_digest", "0" * 64),
        ("fencing_epoch", 12),
    ),
)
def test_binding_expectation_drift_rejects_before_open(field, value):
    operations = FakeOperations()
    expected = replace(EXPECTED, **{field: value})

    assert_rejected(expected=expected, operations=operations)

    assert operations.calls == [("close", SCM_FD)]
    assert operations.closed == [SCM_FD]


@pytest.mark.parametrize(
    "expected_principal",
    (
        replace(PRINCIPAL, agent_id="other_agent"),
        replace(PRINCIPAL, manifest_generation=8),
        replace(PRINCIPAL, unit_generation=10),
        replace(PRINCIPAL, mcs_pair="c2,c3"),
        replace(PRINCIPAL, fencing_epoch=12),
    ),
)
def test_principal_or_identity_drift_rejects_before_open(expected_principal):
    operations = FakeOperations()

    assert_rejected(expected_principal=expected_principal, operations=operations)

    assert operations.calls == [("close", SCM_FD)]
    assert operations.closed == [SCM_FD]


@pytest.mark.parametrize(
    "identity",
    (
        replace(IDENTITY, agent_id="other_agent"),
        replace(IDENTITY, manifest_generation=8),
        replace(IDENTITY, mcs_pair="c2,c3"),
        replace(IDENTITY, policy_generation=14),
        replace(IDENTITY, projection_digest="0" * 64),
        replace(IDENTITY, fencing_epoch=12),
    ),
)
def test_broker_identity_drift_rejects_before_open(identity):
    operations = FakeOperations()

    assert_rejected(identity=identity, operations=operations)

    assert operations.calls == [("close", SCM_FD)]
    assert operations.closed == [SCM_FD]


def test_attestation_binding_and_path_drift_reject_before_open():
    drifted_binding = replace(
        BINDING, principal=replace(PRINCIPAL, agent_id="other_agent")
    )
    drifted_attestation = replace(
        ATTESTATION,
        binding=drifted_binding,
        canonical_path="/run/other-home",
    )
    home = replace(HOME, attestation=drifted_attestation)
    operations = FakeOperations()

    assert_rejected(home=home, operations=operations)

    assert operations.calls == [("close", SCM_FD)]
    assert operations.closed == [SCM_FD]


def test_reply_and_attestation_are_revalidated_before_fd_open():
    bad_directory = replace(DIRECTORY, mode=0o40701)
    bad_transaction = replace(TRANSACTION, terminal_result=None)
    bad_status = replace(TRANSACTION, population_total=0)
    cases = (
        home_from_reply(replace(REPLY, protocol="CHPB/1")),
        home_from_reply(replace(REPLY, transaction=bad_transaction)),
        home_from_reply(
            replace(REPLY, attestation=replace(ATTESTATION, directory=bad_directory))
        ),
        home_from_reply(
            replace(
                REPLY, attestation=replace(ATTESTATION, manifest_digest="not-a-digest")
            )
        ),
        home_from_reply(
            replace(REPLY, attestation=replace(ATTESTATION, mcs_pair="not-mcs"))
        ),
        home_from_reply(replace(REPLY, request_id="not-a-digest")),
        home_from_reply(replace(REPLY, transaction=bad_status)),
    )

    for home in cases:
        operations = FakeOperations(stats=stats_for_home(home))
        assert_rejected(home=home, operations=operations)
        assert operations.calls == [("close", SCM_FD)]
        assert operations.closed == [SCM_FD]


def test_openat2_uses_pinned_parent_and_exact_contract():
    operations = FakeOperations()

    _, operations = prepare(operations=operations)

    assert operations.calls[:2] == [
        ("open_agent_parent",),
        (
            "openat2",
            PARENT_FD,
            "home",
            0o10000000 | 0o200000 | 0o400000 | 0o2000000,
            0x08 | 0x04 | 0x02,
        ),
    ]


@pytest.mark.parametrize(
    ("fd", "field"),
    (
        (SCM_FD, "dev"),
        (SCM_FD, "ino"),
        (SCM_FD, "mode"),
        (PATH_FD, "dev"),
        (PATH_FD, "ino"),
        (PATH_FD, "mode"),
    ),
)
def test_scm_and_path_stats_must_match_attestation(fd, field):
    stats = {
        SCM_FD: FdStat(DIRECTORY.dev, DIRECTORY.ino, DIRECTORY.mode, 1000, 1000),
        PATH_FD: FdStat(DIRECTORY.dev, DIRECTORY.ino, DIRECTORY.mode, 1000, 1000),
    }
    original = stats[fd]
    stats[fd] = replace(original, **{field: getattr(original, field) + 1})
    operations = FakeOperations(stats=stats)

    assert_rejected(operations=operations)

    assert operations.closed == [SCM_FD, PATH_FD, PARENT_FD]


@pytest.mark.parametrize(
    "operation",
    ("openat2", "fstat", "executable_fingerprint"),
)
def test_every_failure_closes_scm_parent_and_unusable_path(operation):
    errors = {operation: OSError(operation)}
    operations = FakeOperations(errors=errors)

    assert_rejected(operations=operations)

    if operation == "openat2":
        assert operations.closed == [SCM_FD, PARENT_FD]
    else:
        assert operations.closed == [SCM_FD, PATH_FD, PARENT_FD]


def test_parent_open_failure_still_closes_consumed_scm_fd():
    operations = FakeOperations(errors={"open_agent_parent": OSError("parent")})

    assert_rejected(operations=operations)

    assert operations.closed == [SCM_FD]


@pytest.mark.parametrize("close_fd", (SCM_FD, PATH_FD, PARENT_FD))
def test_close_error_on_failure_still_attempts_every_known_fd(close_fd):
    operations = FakeOperations(
        errors={"executable_fingerprint": OSError("fingerprint")}
    )
    operations.errors[f"close:{close_fd}"] = OSError("close")

    assert_rejected(operations=operations)

    assert sorted(operations.closed) == sorted((SCM_FD, PATH_FD, PARENT_FD))


@pytest.mark.parametrize("close_fd", (SCM_FD, PARENT_FD))
def test_close_error_on_success_attempts_path_before_rejecting(close_fd):
    operations = FakeOperations()
    operations.errors[f"close:{close_fd}"] = OSError("close")

    with pytest.raises(launcher.LauncherError):
        prepare(operations=operations)

    assert sorted(operations.closed) == sorted((SCM_FD, PATH_FD, PARENT_FD))


@pytest.mark.parametrize(
    "path",
    (
        "relative/agent",
        "/usr/libexec/../agent",
        "/usr/./libexec/agent",
        "/usr//libexec/agent",
        "/usr/libexec/agent/",
        "/proc/self/fd/7",
        "/usr/libexec/agent\\name",
        "/usr/libexec/agent\x00name",
    ),
)
def test_executable_path_must_be_canonical_before_open(path):
    operations = FakeOperations()

    assert_rejected(
        executable=launcher.ExecutablePin(path, EXECUTABLE_FINGERPRINT),
        operations=operations,
    )

    assert operations.calls == [("close", SCM_FD)]
    assert operations.closed == [SCM_FD]


def test_executable_pin_must_match_identity_before_open():
    operations = FakeOperations()

    assert_rejected(
        executable=launcher.ExecutablePin("/usr/libexec/codex-agent", "0" * 64),
        operations=operations,
    )

    assert operations.calls == [("close", SCM_FD)]
    assert operations.closed == [SCM_FD]


def test_observed_executable_fingerprint_must_match_pin_and_identity():
    operations = FakeOperations(observed_fingerprint="0" * 64)

    assert_rejected(operations=operations)

    assert operations.closed == [SCM_FD, PATH_FD, PARENT_FD]


def test_environment_is_copied_and_only_three_home_values_are_replaced():
    environment = dict(ENVIRONMENT)

    result, operations = prepare(environment=environment)

    assert result.environment == EXPECTED_ENVIRONMENT
    assert type(result.environment) is tuple
    assert result.environment is not environment
    assert environment == ENVIRONMENT
    environment["KEEP"] = "mutated-after-return"
    assert result.environment == EXPECTED_ENVIRONMENT
    with pytest.raises(TypeError):
        result.environment[0] = ("MUTATED", "value")
    assert operations.closed == [SCM_FD, PARENT_FD]


def test_success_returns_plan_with_open_path_fd_only():
    result, operations = prepare()

    assert result == launcher.AgentLaunchPlan(
        EXECUTABLE,
        EXPECTED_ENVIRONMENT,
        PATH_FD,
    )
    assert type(result.environment) is tuple
    assert result.home_fd == PATH_FD
    assert operations.closed == [SCM_FD, PARENT_FD]


def test_launcher_source_has_no_forbidden_transport_process_or_start_surface():
    source_path = Path(launcher.__file__)
    source = source_path.read_text()
    tree = ast.parse(source)
    lowered = source.lower()
    for token in (
        "socket",
        "recvmsg",
        "sendmsg",
        "/proc/",
        "subprocess",
        "os.environ",
    ):
        assert token not in lowered

    forbidden_modules = {"socket", "subprocess", "server"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(
                alias.name.split(".")[0] not in forbidden_modules
                for alias in node.names
            )
        elif isinstance(node, ast.ImportFrom):
            assert node.module is None or node.module.split(".")[
                0
            ] not in forbidden_modules | {"os"}
        elif (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
        ):
            assert node.attr.startswith("O_") or node.attr in {
                "open",
                "fstat",
                "pread",
                "close",
                "getuid",
                "geteuid",
                "getgid",
                "getegid",
                "get_inheritable",
                "stat_result",
            }


class _NativeV2FixtureOS:
    """Use native descriptor operations inside a private fixture root."""

    def __init__(self, root, root_owned, borrowed_home):
        self.root = root
        self.root_owned = root_owned
        self.borrowed_home = borrowed_home
        self.opened = []
        self.closed = []
        self.projection_ids = None
        self.alias_name = None

    def __getattr__(self, name):
        return getattr(os, name)

    def open(self, name, flags, *, dir_fd=None):
        assert flags & os.O_NOFOLLOW
        assert flags & os.O_CLOEXEC
        if name == self.alias_name:
            return self.borrowed_home
        if name == "/":
            assert dir_fd is None
            name = self.root
        else:
            assert dir_fd is not None and "/" not in name
        fd = os.open(name, flags, dir_fd=dir_fd)
        self.opened.append((fd, name, flags))
        return fd

    def fstat(self, fd):
        observed = os.fstat(fd)
        identity = (observed.st_dev, observed.st_ino)
        if fd == self.borrowed_home:
            ids = (65534, 65534)
        elif identity in self.root_owned:
            ids = (0, 0)
        elif self.projection_ids is not None:
            ids = self.projection_ids
        else:
            return observed
        return SimpleNamespace(
            **{
                key: getattr(observed, key)
                for key in (
                    "st_dev",
                    "st_ino",
                    "st_mode",
                    "st_size",
                    "st_mtime_ns",
                    "st_ctime_ns",
                    "st_nlink",
                )
            },
            st_uid=ids[0],
            st_gid=ids[1],
        )

    def close(self, fd):
        self.closed.append(fd)
        assert fd != self.borrowed_home
        os.close(fd)


def _path_identity(path):
    observed = path.stat()
    return observed.st_dev, observed.st_ino


@pytest.fixture
def native_v2_launch(tmp_path, monkeypatch):
    root = tmp_path / "private-root"
    home_path = root / "var/lib/private/the-hive-agent-c1,c2"
    program_path = root / "usr/libexec/the-hive/codex-entry"
    home_path.mkdir(parents=True, mode=0o700)
    program_path.parent.mkdir(parents=True, mode=0o755)
    program_path.write_bytes(Path("/usr/bin/true").read_bytes())
    program_path.chmod(0o555)
    program_digest = sha256(program_path.read_bytes()).hexdigest()
    borrowed = os.open(home_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        directories = (
            program_path.parent,
            program_path.parent.parent,
            root / "usr",
            root,
        )
        fixture_os = _NativeV2FixtureOS(
            root,
            {_path_identity(path) for path in (*directories, program_path)},
            borrowed,
        )
        monkeypatch.setattr(launcher, "os", fixture_os)
        # Native storage and descriptors remain real; only the Unit's UID/GID
        # and root ownership of the fixture package are simulated.
        uid, gid = os.geteuid(), os.getegid()
        if uid == 0 or gid == 0:
            uid, gid = 61273, 61273
            fixture_os.getuid = fixture_os.geteuid = lambda: uid
            fixture_os.getgid = fixture_os.getegid = lambda: gid
            fixture_os.projection_ids = (uid, gid)
        directory = DirectoryIdentity(
            *_path_identity(home_path), home_path.stat().st_mode
        )
        template = agent_start_envelope()
        executable = replace(
            template.executable,
            path="/usr/libexec/the-hive/codex-entry",
            fingerprint=program_digest,
        )
        envelope = replace(
            template,
            executable=executable,
            identity=replace(template.identity, executable_fingerprint=program_digest),
            home_preparation=replace(template.home_preparation, directory=directory),
        )
        expected = replace(
            agent_start_expectation(), executable=executable, home_directory=directory
        )
        yield SimpleNamespace(
            attested=AttestedAgentStart(borrowed, envelope),
            expected=expected,
            pins=launcher._AgentStartLocalPins(uid, gid, 0o555),
            fixture_os=fixture_os,
            program_path=program_path,
            home_path=home_path,
            root=root,
        )
    finally:
        os.close(borrowed)


def _prepare_v2(fixture):
    return launcher._prepare_agent_start_launch(
        fixture.expected, fixture.attested, pins=fixture.pins
    )


def _assert_only_borrow_remains(fixture):
    assert os.fstat(fixture.attested.fd).st_ino == fixture.expected.home_directory.ino
    opened = [fd for fd, *_ in fixture.fixture_os.opened]
    assert sorted(fixture.fixture_os.closed) == sorted(opened)
    assert fixture.attested.fd not in fixture.fixture_os.closed
    for fd in set(opened):
        with pytest.raises(OSError):
            os.fstat(fd)


def test_v2_launcher_projects_the_bound_worker_luna_arguments(native_v2_launch):
    fixture = native_v2_launch
    envelope = fixture.attested.envelope
    worker = "dw-" + "a" * 32
    fixture.attested = replace(
        fixture.attested,
        envelope=replace(
            envelope,
            principal=replace(envelope.principal, agent_id=worker),
            expected=replace(envelope.expected, agent_id=worker),
            identity=replace(envelope.identity, agent_id=worker),
            codex_selection=AgentStartCodexSelection("gpt-6-luna", "low"),
        ),
    )
    with _prepare_v2(fixture) as plan:
        assert plan.argv[2:6] == ("-c", 'model="gpt-6-luna"', "-c", 'model_reasoning_effort="low"')
    _assert_only_borrow_remains(fixture)


@pytest.mark.parametrize("model", ("gpt-6-sol", "gpt-6.2-sol"))
@pytest.mark.parametrize("reasoning", ["low", "medium", "high", "xhigh"])
def test_v2_launcher_holds_owned_program_and_mapped_home_with_fixed_arguments(
    native_v2_launch,
    model,
    reasoning,
):
    fixture = native_v2_launch
    fixture.attested = replace(
        fixture.attested,
        envelope=replace(
            fixture.attested.envelope,
            codex_selection=AgentStartCodexSelection(model, reasoning),
        ),
    )
    with _prepare_v2(fixture) as plan:
        assert plan.argv == (
            fixture.expected.executable.path,
            "--no-daemon",
            "-c",
            f'model="{model}"',
            "-c",
            f'model_reasoning_effort="{reasoning}"',
            "-c",
            'cli_auth_credentials_store="file"',
            "-c",
            'features.code_mode={enabled=false,'
            'direct_only_tool_namespaces=["functions","mcp__the_hive_worker_order"]}',
            "-c",
            "features.code_mode_only=false",
            "app-server",
            "--listen",
            "stdio://",
        )
        assert plan.environment == (
            ("CODEX_HOME", "/var/lib/private/the-hive-agent-c1,c2"),
            ("GEMINI_CLI_HOME", "/var/lib/private/the-hive-agent-c1,c2"),
            ("HOME", "/var/lib/private/the-hive-agent-c1,c2"),
            ("PATH", "/usr/bin:/bin"),
        )
        assert len({plan.home_fd, plan.executable_fd, fixture.attested.fd}) == 3
        assert not os.get_inheritable(plan.executable_fd)
        assert not os.get_inheritable(plan.home_fd)
        assert os.pread(plan.executable_fd, 4, 0) == b"\x7fELF"
        assert os.fstat(plan.executable_fd).st_ino == fixture.program_path.stat().st_ino
        assert os.fstat(plan.home_fd).st_ino == os.fstat(fixture.attested.fd).st_ino
        assert any(
            name == "the-hive-agent-c1,c2" and flags & os.O_DIRECTORY
            for _, name, flags in fixture.fixture_os.opened
        )
    _assert_only_borrow_remains(fixture)


@pytest.mark.parametrize(
    "change",
    [
        {"invocation_id": "e" * 32},
        {"cgroup_ino": 71},
        {"mcs_pair": "c1,c3", "unit_name": agent_unit_name_for_mcs("c1,c3")},
    ],
)
def test_v2_launcher_denies_stale_independent_binding_before_open(
    native_v2_launch, change
):
    fixture = native_v2_launch
    fixture.expected = replace(fixture.expected, **change)
    with (
        pytest.raises(launcher.LauncherError, match="binding drifted"),
        _prepare_v2(fixture),
    ):
        pytest.fail("stale launch was planned")
    assert fixture.fixture_os.opened == []
    assert os.fstat(fixture.attested.fd)


@pytest.mark.parametrize("variation", ["uid", "gid", "mode", "ino", "dev"])
def test_v2_launcher_denies_projected_home_owner_or_identity_drift(
    native_v2_launch, variation
):
    fixture = native_v2_launch
    if variation in {"uid", "gid"}:
        uid, gid = fixture.pins.uid, fixture.pins.gid
        fixture.fixture_os.projection_ids = (
            uid + (variation == "uid"),
            gid + (variation == "gid"),
        )
    else:
        fstat = fixture.fixture_os.fstat

        def drift(fd):
            observed = fstat(fd)
            if (
                fd != fixture.attested.fd
                and observed.st_ino == fixture.expected.home_directory.ino
            ):
                info = (
                    vars(observed).copy()
                    if isinstance(observed, SimpleNamespace)
                    else {
                        key: getattr(observed, key)
                        for key in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")
                    }
                )
                field = "st_" + variation
                info[field] += 1
                return SimpleNamespace(**info)
            return observed

        fixture.fixture_os.fstat = drift
    with (
        pytest.raises(launcher.LauncherError, match="projected Home identity drifted"),
        _prepare_v2(fixture),
    ):
        pytest.fail("stale Home was planned")
    _assert_only_borrow_remains(fixture)


def test_v2_launcher_compares_the_verified_dynamic_ids_with_its_actual_ids(
    native_v2_launch,
):
    fixture = native_v2_launch
    fixture.pins = replace(fixture.pins, uid=fixture.pins.uid + 1)
    with (
        pytest.raises(launcher.LauncherError, match="DynamicUser identity"),
        _prepare_v2(fixture),
    ):
        pytest.fail("the wrong local DynamicUser entered the plan")
    assert not fixture.fixture_os.opened
    assert os.fstat(fixture.attested.fd)


@pytest.mark.parametrize("target", ["home", "home-parent", "program", "program-parent"])
def test_v2_launcher_rejects_symlink_in_every_path_kind(native_v2_launch, target):
    fixture = native_v2_launch
    original = {
        "home": fixture.home_path,
        "home-parent": fixture.home_path.parent,
        "program": fixture.program_path,
        "program-parent": fixture.program_path.parent,
    }[target]
    moved = original.with_name(original.name + "-preserved")
    original.rename(moved)
    original.symlink_to(moved)
    with pytest.raises(launcher.LauncherError), _prepare_v2(fixture):
        pytest.fail("a symlink reached the launch plan")
    assert os.fstat(fixture.attested.fd).st_ino == fixture.expected.home_directory.ino
    assert sorted(fixture.fixture_os.closed) == sorted(
        fd for fd, *_ in fixture.fixture_os.opened
    )


@pytest.mark.parametrize("change", ["parent-mode", "file-mode", "file-owner", "digest"])
def test_v2_launcher_rejects_program_owner_mode_or_content_drift(
    native_v2_launch, change
):
    fixture = native_v2_launch
    if change == "parent-mode":
        fixture.program_path.parent.chmod(0o775)
    elif change == "file-mode":
        fixture.program_path.chmod(0o755)
    elif change == "file-owner":
        fixture.fixture_os.root_owned.remove(_path_identity(fixture.program_path))
        if os.geteuid() == 0:
            pytest.skip("native unprivileged owner fixture requires a non-root test")
    else:
        data = fixture.program_path.read_bytes()
        fixture.program_path.chmod(0o700)
        fixture.program_path.write_bytes(data + b"changed")
        fixture.program_path.chmod(0o555)
    with (
        pytest.raises(launcher.LauncherError, match="executable"),
        _prepare_v2(fixture),
    ):
        pytest.fail("a changed executable reached the plan")
    _assert_only_borrow_remains(fixture)


@pytest.mark.parametrize("format", ["script", "foreign-arch", "header-only"])
def test_v2_launcher_rejects_even_pinned_non_native_program(native_v2_launch, format):
    fixture = native_v2_launch
    data = fixture.program_path.read_bytes()
    content = {
        "script": b"#!/usr/bin/true\n",
        "foreign-arch": data[:18] + b"\0\0" + data[20:],
        "header-only": data[:64],
    }[format]
    fixture.program_path.chmod(0o700)
    fixture.program_path.write_bytes(content)
    fixture.program_path.chmod(0o555)
    fingerprint = sha256(content).hexdigest()
    executable = replace(fixture.expected.executable, fingerprint=fingerprint)
    fixture.expected = replace(fixture.expected, executable=executable)
    envelope = fixture.attested.envelope
    fixture.attested = replace(
        fixture.attested,
        envelope=replace(
            envelope,
            executable=executable,
            identity=replace(envelope.identity, executable_fingerprint=fingerprint),
        ),
    )
    with (
        pytest.raises(launcher.LauncherError, match="native ELF"),
        _prepare_v2(fixture),
    ):
        pytest.fail("a non-native program reached the plan")
    _assert_only_borrow_remains(fixture)


@pytest.mark.parametrize("bad", ["model", "effort", "environment"])
def test_v2_launcher_refuses_unapproved_launch_values_before_open(
    native_v2_launch, bad
):
    fixture = native_v2_launch
    envelope = fixture.attested.envelope
    if bad == "environment":
        envelope = replace(
            envelope,
            environment=replace(
                envelope.environment,
                values=envelope.environment.values + (("PATH", "/tmp"),),
            ),
        )
    else:
        change = (
            {"model": "gpt-6.1-terra"}
            if bad == "model"
            else {"reasoning": "low;invalid"}
        )
        envelope = replace(
            envelope, codex_selection=replace(envelope.codex_selection, **change)
        )
    fixture.attested = replace(fixture.attested, envelope=envelope)
    with pytest.raises(launcher.LauncherError), _prepare_v2(fixture):
        pytest.fail("arbitrary launch values reached the plan")
    assert not fixture.fixture_os.opened
    assert os.fstat(fixture.attested.fd)


def test_v2_launcher_leaves_borrowed_home_open_on_alias_or_interruption(
    native_v2_launch,
):
    fixture = native_v2_launch
    fixture.fixture_os.alias_name = "the-hive-agent-c1,c2"
    with (
        pytest.raises(launcher.LauncherError, match="opened descriptor is invalid"),
        _prepare_v2(fixture),
    ):
        pytest.fail("an aliased Home reached the plan")
    _assert_only_borrow_remains(fixture)

    fixture.fixture_os.alias_name = None
    interruption = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt) as caught, _prepare_v2(fixture):
        raise interruption
    assert caught.value is interruption
    _assert_only_borrow_remains(fixture)


def test_v2_launcher_rechecks_borrowed_home_after_reading_the_program(native_v2_launch):
    fixture = native_v2_launch
    fstat = fixture.fixture_os.fstat
    home_checks = 0

    def stale_on_second_check(fd):
        nonlocal home_checks
        observed = fstat(fd)
        if fd == fixture.attested.fd:
            home_checks += 1
            if home_checks == 2:
                observed.st_ino += 1
        return observed

    fixture.fixture_os.fstat = stale_on_second_check
    with (
        pytest.raises(launcher.LauncherError, match="SCM Home identity drifted"),
        _prepare_v2(fixture),
    ):
        pytest.fail("the stale borrowed Home reached the plan")
    assert home_checks == 2
    _assert_only_borrow_remains(fixture)


def test_v2_launcher_refuses_program_stat_drift_on_held_fd(native_v2_launch):
    fixture = native_v2_launch
    fstat = fixture.fixture_os.fstat
    program_inode = fixture.program_path.stat().st_ino
    program_checks = 0

    def stale_after_digest(fd):
        nonlocal program_checks
        observed = fstat(fd)
        if observed.st_ino == program_inode:
            program_checks += 1
            if program_checks == 2:
                observed.st_ctime_ns += 1
        return observed

    fixture.fixture_os.fstat = stale_after_digest
    with (
        pytest.raises(launcher.LauncherError, match="executable pin drifted"),
        _prepare_v2(fixture),
    ):
        pytest.fail("the stale executable reached the plan")
    assert program_checks == 2
    _assert_only_borrow_remains(fixture)


def test_v2_launcher_repr_omits_local_pins_and_launch_contents(native_v2_launch):
    fixture = native_v2_launch
    with _prepare_v2(fixture) as plan:
        assert fixture.expected.executable.path not in repr(plan)
        assert "/var/lib/private/" not in repr(plan)
        assert "home_fd" not in repr(plan)
        assert "uid" not in repr(fixture.pins)


def test_v2_launcher_does_not_display_failed_preparation_path(native_v2_launch):
    fixture = native_v2_launch
    private_path = str(fixture.program_path)

    def fail_open(*_args, **_kwargs):
        raise OSError(13, "private fd 149", private_path)

    fixture.fixture_os.open = fail_open
    with pytest.raises(launcher.LauncherError) as caught, _prepare_v2(fixture):
        pytest.fail("failed native open reached the launch plan")
    display = "".join(traceback.format_exception(caught.value))
    assert private_path not in display
    assert "private fd 149" not in display
    assert "agent start launch attestation failed" in display
    _assert_only_borrow_remains(fixture)


@pytest.mark.parametrize("recorded", [False, True])
def test_v2_launcher_closes_new_fd_if_reservation_is_interrupted(
    native_v2_launch, recorded
):
    fixture = native_v2_launch
    borrowed = fixture.attested.fd
    failure = MemoryError() if not recorded else KeyboardInterrupt()

    class FailedReservation(set):
        def add(self, fd):
            if recorded:
                super().add(fd)
            raise failure

    reserved = FailedReservation({borrowed})
    flags = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    with (
        pytest.raises(type(failure)) as caught,
        launcher._lease_v2_fd("/", flags, reserved),
    ):
        pytest.fail("interrupted reservation reached the lease")
    assert caught.value is failure
    assert reserved == {borrowed}
    _assert_only_borrow_remains(fixture)


def test_v2_launcher_preserves_caller_exception_after_yield(native_v2_launch):
    fixture = native_v2_launch
    caller_error = PermissionError(13, "caller detail", "/caller/path")
    with pytest.raises(PermissionError) as caught, _prepare_v2(fixture):
        raise caller_error
    assert caught.value is caller_error
    assert "/caller/path" in "".join(traceback.format_exception(caught.value))
    _assert_only_borrow_remains(fixture)
