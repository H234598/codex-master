"""Prepare evidence only for the already-qualified GPT1/Sol Gateway request."""

from contextlib import suppress
from datetime import UTC, datetime
from hashlib import sha256
import os
from pathlib import Path
import pwd
import shutil
import signal
import stat
import subprocess
from time import monotonic_ns, sleep

from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketError
from the_hive.fleet_registry import is_dynamic_teamlead_sol_model
from the_hive.usage_snapshot import (
    ONE_HOUR_MODEL_EVIDENCE_PRODUCER,
    UsageEvidenceV2,
    current_account_quota,
    find_model_invocability,
    read_usage_evidence_v2,
)

# Codex Usage e4ff93cd verifies proofs without taking a writable account lock.
_CLI_RELEASE = ".local/share/codex-usage/hive-start-cli-f5369547"
_CLI_PACKAGE_SHA256 = "f53695477b4a5340c658132ed29b2e2a5cbaf29c2740f3d60b308209231fd860"
_PUBLISHER = "codex-usage.service"
_PUBLISHER_WAIT_SECONDS = 270
_HOURLY_PROBE = "the-hive-hive-hourly-probe.service"
_CODEX_CLI = "/usr/local/bin/codex"
_GATEWAY_PATH = "/usr/local/bin:/usr/bin:/bin"
_VERIFY_SECONDS = 10
_ACCOUNT = "GPT1"
LEGACY_START_SOL_MODEL = "gpt-6-sol"
BOOT_START_EVIDENCE_SOL_MODELS = frozenset({LEGACY_START_SOL_MODEL, "gpt-6.2-sol"})


def read_probe_gate() -> dict:
    # The sealed Root operator needs this module's evidence constants only.
    from the_hive.hive.hourly_probe import read_probe_gate as read_gate

    return read_gate()


def _snapshot(model_id: str) -> tuple[UsageEvidenceV2, bool]:
    now = datetime.now(UTC)
    evidence = read_usage_evidence_v2(clock=lambda: now)
    if evidence.status == "busy":
        raise GatewaySocketError("start_usage_busy")
    authorities = [
        item for item in evidence.pool_authorities if item.account_id == _ACCOUNT
    ]
    if (
        current_account_quota(evidence, account_id=_ACCOUNT, now=now) is None
        or len(authorities) != 1
        or authorities[0].provider != "openai"
        or authorities[0].hive_available is not True
        or "sol" not in authorities[0].allowed_model_families
        or evidence.model_invocability.status not in {"unattested", "stale", "complete"}
    ):
        raise GatewaySocketError("start_usage_unavailable")
    capability = find_model_invocability(
        evidence, account_id=_ACCOUNT, model_id=model_id, runner_id="codex_cli", now=now
    )
    if capability is not None and not (
        capability.catalog_visible
        and capability.meter_visible
        and capability.runner_invocable
        and capability.supported_in_api
    ):
        raise GatewaySocketError("start_model_unavailable")
    return evidence, capability is not None


def _snapshot_for_start(model_id: str, deadline_ns: int) -> tuple[UsageEvidenceV2, bool]:
    # A running publisher can briefly own the current-generation lock.
    # Retry only that read within the caller's budget, without starting a unit.
    retry_until = min(deadline_ns, monotonic_ns() + _VERIFY_SECONDS * 10**9)
    while True:
        try:
            return _snapshot(model_id)
        except GatewaySocketError as error:
            remaining = (retry_until - monotonic_ns()) / 10**9
            if str(error) != "start_usage_busy" or remaining <= 0:
                raise
            sleep(min(0.1, remaining))
            if monotonic_ns() >= retry_until:
                raise


def _usage_python(home: Path) -> Path:
    release = home / _CLI_RELEASE
    info = release.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o700
        or info.st_uid != os.geteuid()
        or release.resolve(strict=True) != release
    ):
        raise GatewaySocketError("start_usage_cli_unavailable")
    site = release / "lib/python3.15/site-packages"
    if any(site.glob("*.pth")):
        raise GatewaySocketError("start_usage_cli_unavailable")
    package = site / "codex_usage"
    digest = sha256()
    for path in sorted(package.rglob("*.py")):
        if path.resolve(strict=True) != path:
            raise GatewaySocketError("start_usage_cli_unavailable")
        digest.update(str(path.relative_to(package)).encode() + b"\0")
        digest.update(sha256(path.read_bytes()).digest())
    if digest.hexdigest() != _CLI_PACKAGE_SHA256:
        raise GatewaySocketError("start_usage_cli_unavailable")
    python = release / "bin/python"
    if python.resolve(strict=True) != Path("/usr/bin/python3.15"):
        raise GatewaySocketError("start_usage_cli_unavailable")
    return python


def _run(
    arguments: list[str], home: Path, deadline_ns: int, maximum_seconds: int,
    *, check_resume_account: bool = False,
) -> None:
    remaining = (deadline_ns - monotonic_ns()) / 10**9
    if remaining <= 1:
        raise GatewaySocketError("start_evidence_deadline")
    with subprocess.Popen(
        arguments,
        cwd=home,
        env={
            "HOME": str(home),
            "PATH": _GATEWAY_PATH,
            "XDG_RUNTIME_DIR": f"/run/user/{os.geteuid()}",
        },
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if check_resume_account else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        try:
            timeout = min(maximum_seconds, remaining - 1)
            if check_resume_account:
                # The pinned verify-only command checks the account and quota before
                # it reports whether a recent model invocation exists.
                output, _ = process.communicate(timeout=timeout)
                status = process.returncode
                if (status, output.strip()) in (
                    (0, b'{"status": "reused"}'),
                    (2, b'{"status": "proof_unavailable"}'),
                ):
                    return
                raise subprocess.CalledProcessError(status, arguments)
            status = process.wait(timeout=timeout)
        except BaseException:
            if process.returncode is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            raise
        if status:
            raise subprocess.CalledProcessError(status, arguments)


def _start_user_unit(unit: str, home: Path, deadline_ns: int) -> None:
    maximum_seconds = _PUBLISHER_WAIT_SECONDS
    if unit == _HOURLY_PROBE:
        from the_hive.hive.hourly_probe import (
            RUNTIME_IMAGE_PROBE_SERVICE_TIMEOUT_SECONDS,
        )

        maximum_seconds = RUNTIME_IMAGE_PROBE_SERVICE_TIMEOUT_SECONDS + 2
    _run(
        ["/usr/bin/systemctl", "--user", "start", unit],
        home,
        deadline_ns,
        maximum_seconds,
    )


def refresh_hourly_probe(home: Path, deadline_ns: int) -> None:
    """Refresh the existing service observation within a start request's budget."""
    with suppress(subprocess.CalledProcessError):
        _start_user_unit(_HOURLY_PROBE, home, deadline_ns - 15 * 10**9)


def _check_usage_evidence(
    home: Path,
    deadline_ns: int,
    request_id: str,
    model_id: str,
    backend_account_sha256: str | None,
    *,
    verify_only: bool = False,
    check_resume_account: bool = False,
) -> None:
    python = _usage_python(home)
    if not verify_only and shutil.which("codex", path=_GATEWAY_PATH) != _CODEX_CLI:
        raise GatewaySocketError("start_codex_cli_unavailable")
    arguments = [
        str(python),
        "-IB",
        "-X",
        "pycache_prefix=/dev/null",
        "-c",
        "from codex_usage.cli import main; raise SystemExit(main())",
        "prepare-hive-start-evidence",
        "--request-id",
        request_id,
        "--model",
        model_id,
    ]
    if backend_account_sha256 is not None:
        arguments.extend(["--backend-account-sha256", backend_account_sha256])
    if verify_only:
        arguments.append("--verify-only")
    if check_resume_account:
        _run(
            arguments, home, deadline_ns, _VERIFY_SECONDS, check_resume_account=True,
        )
    else:
        _run(arguments, home, deadline_ns, _VERIFY_SECONDS if verify_only else 90)


def _probe_and_publish(
    home: Path,
    deadline_ns: int,
    request_id: str,
    model_id: str,
    backend_account_sha256: str | None,
) -> None:
    _check_usage_evidence(
        home, deadline_ns - 30 * 10**9, request_id, model_id, backend_account_sha256
    )
    publish_deadline = deadline_ns - 15 * 10**9
    _start_user_unit(_PUBLISHER, home, publish_deadline)
    if _snapshot_for_start(model_id, publish_deadline)[1]:
        return
    # The first start may have joined a timer job that read before the probe.
    _start_user_unit(_PUBLISHER, home, publish_deadline)
    if not _snapshot_for_start(model_id, publish_deadline)[1]:
        raise GatewaySocketError("start_model_evidence_unpublished")


def prepare_start_model_evidence(
    request_id: str,
    deadline_ns: int,
    *,
    model_id: str = LEGACY_START_SOL_MODEL,
    backend_account_sha256: str | None = None,
    verify_only: bool = False,
    check_resume_account: bool = False,
) -> None:
    if check_resume_account and not verify_only:
        raise GatewaySocketError("start_model_unavailable")
    if not is_dynamic_teamlead_sol_model(model_id) or (
        backend_account_sha256 is None
        and model_id not in BOOT_START_EVIDENCE_SOL_MODELS
    ):
        raise GatewaySocketError("start_model_unavailable")
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    if verify_only:
        if backend_account_sha256 is None:
            raise GatewaySocketError("start_model_unavailable")
        _check_usage_evidence(
            home,
            deadline_ns,
            request_id,
            model_id,
            backend_account_sha256,
            verify_only=True,
            check_resume_account=check_resume_account,
        )
        return
    gate = read_probe_gate()
    if gate["reason_code"] in {"probe_stale", "probe_red"}:
        # A release transition can leave an older failed sample. Recheck once
        # for this request before deciding whether it may use model evidence.
        # A failed check can still publish the current blocking reason.
        refresh_hourly_probe(home, deadline_ns)
        gate = read_probe_gate()
    if (
        gate["allowed"] is not True
        and gate["reason_code"] != "probe_model_evidence_required"
    ):
        raise GatewaySocketError("start_probe_unavailable")
    evidence, ready = _snapshot_for_start(model_id, deadline_ns)
    gate = read_probe_gate()
    if (
        gate["allowed"] is not True
        and gate["reason_code"] != "probe_model_evidence_required"
    ):
        raise GatewaySocketError("start_probe_unavailable")
    if not ready:
        if evidence.producer_release_id != ONE_HOUR_MODEL_EVIDENCE_PRODUCER:
            raise GatewaySocketError("start_usage_producer_unavailable")
        if deadline_ns - monotonic_ns() <= 65 * 10**9:
            raise GatewaySocketError("start_evidence_deadline")
        _probe_and_publish(
            home, deadline_ns, request_id, model_id, backend_account_sha256
        )
    if not ready or gate["allowed"] is not True:
        verify_reserve_ns = (
            (_VERIFY_SECONDS + 1) * 10**9 if backend_account_sha256 is not None else 0
        )
        _start_user_unit(_HOURLY_PROBE, home, deadline_ns - verify_reserve_ns)
        if (
            not _snapshot_for_start(model_id, deadline_ns - verify_reserve_ns)[1]
            or read_probe_gate()["allowed"] is not True
        ):
            raise GatewaySocketError("start_probe_unavailable")
    if backend_account_sha256 is not None:
        _check_usage_evidence(
            home,
            deadline_ns,
            request_id,
            model_id,
            backend_account_sha256,
            verify_only=True,
        )
