"""Private, one-shot Home FD handoff for a future Control2 composition.

The preparation owner, dispatcher and post-start observers supply authority.
The already framed AgentStart claim supplies reply correlation.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass
from enum import Enum, auto
import os
from threading import TIMEOUT_MAX, Event, Lock, current_thread, main_thread
from typing import Protocol

from the_hive.fleet_control_release_v2 import ControlReleaseSpecV2
from the_hive.fleet_home_broker_identity import BrokerIdentity
from the_hive.fleet_home_broker_linux import (
    AgentStartPeerObservation,
    FdStat,
    PidfdIdentity,
    _validate_directory_identity,
    _validate_pidfd_identity,
)
from the_hive.fleet_home_broker_protocol import (
    CHPB_PROTOCOL,
    MAX_CHPB_GENERATION,
    AgentStartClaim,
    AgentStartCodexSelection,
    AgentStartEnvelope,
    AgentStartExecutablePin,
    AgentStartGeminiSelection,
    AgentStartHomePreparation,
    BindingExpectation,
    ChpbMessageKind,
    DirectoryIdentity,
    PrincipalBinding,
    _agent_start_environment_for_mcs,
    _digest,
    _validate_executable_pin,
    agent_start_home_path_for_mcs,
    agent_unit_name_for_mcs,
    encode_chpb_message,
    validate_agent_start_selection,
    validate_chpb_message,
    validate_principal_binding,
)

from the_hive.fleet_registry import _DYNAMIC_WORKER_PRINCIPAL_ID_RE, _RUNTIME_PRINCIPAL_ID_RE


_MAX_POSIX_ID = 2**32 - 2
_STATE_DIRECTORY_BACKING_ID = 65534


class PendingStartError(ValueError):
    """The record could not be prepared, advanced, claimed or cleaned up."""


@dataclass(frozen=True, slots=True, repr=False)
class PendingStartBinding:
    """Trusted start selection and reference to its pre-opened Home preparation.

    The preparation owner issues the reference and pins the authorized Home
    backing owner and selection. The composition supplies the current trusted
    binding at claim.
    It cannot be obtained by substituting the new principal into an old WAL
    transaction or HomeAttestation.
    """

    release: ControlReleaseSpecV2
    snapshot_generation: int
    logical_principal_id: str
    identity: BrokerIdentity
    home: DirectoryIdentity
    preparation_ref: str
    backing_uid: int
    backing_gid: int
    executable: AgentStartExecutablePin
    codex_selection: AgentStartCodexSelection | None
    gemini_selection: AgentStartGeminiSelection | None = None


@dataclass(frozen=True, slots=True, repr=False)
class Pid1PreStart:
    """PID 1 observation of the exact unit before StartUnit submission.

    The observer normalizes an absent prior invocation to None and supplies
    the observation time in the dispatcher's monotonic clock domain.
    """

    unit_name: str
    active_state: str
    prior_invocation_id: str | None
    observed_at_ns: int


@dataclass(frozen=True, slots=True, repr=False)
class Pid1PostStart:
    """Independent PID 1 evidence of the process invocation and its cgroup.

    started_at_ns is the observed start of this invocation in the same
    monotonic clock domain, not the unit's transition to active or job success.
    The observer must bind the unit generation, cgroup identity, assigned
    runtime UID/GID and main process identity to that invocation using an
    independent trusted source.
    The separate peer observation comes from the claimant's pidfd-associated
    process, credentials and security label.
    """

    unit_name: str
    invocation_id: str
    cgroup_dev: int
    cgroup_ino: int
    unit_generation: int
    started_at_ns: int
    agent_uid: int
    agent_gid: int
    main_process: PidfdIdentity


class PendingStartOperations(Protocol):
    def monotonic_ns(self) -> int: ...

    def fstat(self, fd: int) -> FdStat: ...

    def close(self, fd: int) -> None: ...


class PendingStartSender(Protocol):
    def send_agent_start(
        self, payload: bytes, home_fd: int, *, deadline_ns: int
    ) -> int:
        """Send one packet by the deadline, borrowing the Home FD until return.

        Use the FD only during this call. The record closes it. Send at most
        once and return the packet byte count.
        """
        ...


class _Phase(Enum):
    PREPARED = auto()
    SUBMITTED = auto()
    CLAIMING = auto()
    CANCELLED = auto()
    SENDING = auto()
    TERMINAL = auto()


def _is_bounded(value: object, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _is_timestamp(value: object) -> bool:
    return type(value) is int and value >= 0


def _clock(operations: PendingStartOperations) -> int:
    try:
        now = operations.monotonic_ns()
    except Exception:
        raise PendingStartError("pending_start_clock_failed") from None
    if not _is_timestamp(now):
        raise PendingStartError("pending_start_clock_invalid")
    return now


def _require_home(
    operations: PendingStartOperations, fd: int, binding: PendingStartBinding
) -> None:
    try:
        observed = operations.fstat(fd)
        if type(observed) is not FdStat:
            raise PendingStartError("pending_start_home_stat_invalid")
        directory = _validate_directory_identity(
            DirectoryIdentity(observed.dev, observed.ino, observed.mode)
        )
    except Exception:
        raise PendingStartError("pending_start_home_unverified") from None
    if (
        directory != binding.home
        or type(observed.uid) is not int
        or observed.uid != binding.backing_uid
        or type(observed.gid) is not int
        or observed.gid != binding.backing_gid
    ):
        raise PendingStartError("pending_start_home_changed")


def _close(operations: PendingStartOperations, fd: int) -> None:
    try:
        operations.close(fd)
    except Exception:
        # Never retry: Linux may already have released and reused the number.
        raise PendingStartError("pending_start_close_failed") from None


def _prepare_unit(binding: PendingStartBinding, pre: Pid1PreStart) -> str:
    if (
        type(binding) is not PendingStartBinding
        or type(binding.release) is not ControlReleaseSpecV2
        or type(binding.identity) is not BrokerIdentity
        or type(binding.logical_principal_id) is not str
        or not (
            _RUNTIME_PRINCIPAL_ID_RE.fullmatch(binding.logical_principal_id)
            or _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(binding.logical_principal_id)
        )
        or binding.logical_principal_id != binding.identity.agent_id
        or not _is_bounded(binding.snapshot_generation, 1, MAX_CHPB_GENERATION)
        or not _is_bounded(binding.backing_uid, 0, _MAX_POSIX_ID)
        or not _is_bounded(binding.backing_gid, 0, _MAX_POSIX_ID)
    ):
        raise PendingStartError("pending_start_binding_invalid")
    try:
        unit_name = agent_unit_name_for_mcs(binding.identity.mcs_pair)
        _validate_directory_identity(binding.home)
        _digest(binding.preparation_ref, 64)
        _validate_executable_pin(binding.executable)
        validate_agent_start_selection(
            binding.codex_selection, binding.gemini_selection, principal_id=binding.logical_principal_id,
        )
        if type(pre) is Pid1PreStart and pre.prior_invocation_id is not None:
            _digest(pre.prior_invocation_id, 32)
    except ValueError:
        raise PendingStartError("pending_start_preparation_invalid") from None
    if (
        binding.executable.path == binding.release.launcher_path
        or binding.executable.fingerprint != binding.identity.executable_fingerprint
    ):
        raise PendingStartError("pending_start_executable_binding_invalid")
    if (
        type(pre) is not Pid1PreStart
        or type(pre.unit_name) is not str
        or pre.unit_name != unit_name
        or type(pre.active_state) is not str
        or pre.active_state != "inactive"
        or not _is_timestamp(pre.observed_at_ns)
        or pre.prior_invocation_id == "0" * 32
    ):
        raise PendingStartError("pending_start_pre_state_invalid")
    return unit_name


def _principal_for(
    binding: PendingStartBinding, post: Pid1PostStart
) -> PrincipalBinding:
    identity = binding.identity
    try:
        return validate_principal_binding(
            PrincipalBinding(
                agent_id=binding.logical_principal_id,
                manifest_generation=identity.manifest_generation,
                unit_generation=post.unit_generation,
                cgroup_dev=post.cgroup_dev,
                cgroup_ino=post.cgroup_ino,
                invocation_id=post.invocation_id,
                mcs_pair=identity.mcs_pair,
                fencing_epoch=identity.fencing_epoch,
            )
        )
    except ValueError:
        raise PendingStartError("pending_start_pid1_binding_invalid") from None


def _require_peer(
    peer: AgentStartPeerObservation,
    post: Pid1PostStart,
    principal: PrincipalBinding,
) -> None:
    if (
        type(peer) is not AgentStartPeerObservation
        or not _is_bounded(peer.pid, 1, 2**31 - 1)
        or not _is_bounded(peer.start_time, 1, 2**64 - 1)
        or peer.pid != post.main_process.pid
        or peer.start_time != post.main_process.start_time
        or type(peer.uid) is not int
        or peer.uid != post.agent_uid
        or type(peer.gid) is not int
        or peer.gid != post.agent_gid
        or type(peer.cgroup_dev) is not int
        or peer.cgroup_dev != principal.cgroup_dev
        or type(peer.cgroup_ino) is not int
        or peer.cgroup_ino != principal.cgroup_ino
        or type(peer.service_generation) is not int
        or peer.service_generation != principal.unit_generation
        or type(peer.unit_name) is not str
        or peer.unit_name != post.unit_name
        or type(peer.invocation_id) is not str
        or peer.invocation_id != principal.invocation_id
        or type(peer.mcs_pair) is not str
        or peer.mcs_pair != principal.mcs_pair
        or type(peer.selinux_context) is not str
        or peer.selinux_context
        != f"system_u:system_r:the_hive_agent_t:s0:{principal.mcs_pair}"
    ):
        raise PendingStartError("pending_start_peer_mismatch")


class PendingStart:
    """Prepared before dispatch. The composition owns the record's lifetime."""

    def __init__(
        self,
        binding: PendingStartBinding,
        pre: Pid1PreStart,
        home_fd: int,
        *,
        deadline_ns: int,
        operations: PendingStartOperations,
    ) -> None:
        """Adopt a valid FD number immediately, closing it on any failed prepare.

        The trusted owner supplies an exclusive descriptor and a deadline in
        the operations clock domain. No duplicate or open occurs here.
        """

        if type(home_fd) is not int or home_fd < 0:
            raise PendingStartError("pending_start_fd_invalid")
        try:
            self._initialize(binding, pre, home_fd, deadline_ns, operations)
        except BaseException:
            _close(operations, home_fd)
            raise

    def _initialize(
        self,
        binding: PendingStartBinding,
        pre: Pid1PreStart,
        home_fd: int,
        deadline_ns: int,
        operations: PendingStartOperations,
    ) -> None:
        unit_name = _prepare_unit(binding, pre)
        if not _is_timestamp(deadline_ns):
            raise PendingStartError("pending_start_deadline_invalid")
        now = _clock(operations)
        if not pre.observed_at_ns <= now < deadline_ns:
            raise PendingStartError("pending_start_prepare_timing_invalid")
        _require_home(operations, home_fd, binding)
        prepared_at_ns = _clock(operations)
        if not now <= prepared_at_ns < deadline_ns:
            raise PendingStartError("pending_start_prepare_timing_invalid")
        self._binding = binding
        self._pre = pre
        self._unit_name = unit_name
        self._home_fd: int | None = home_fd
        self._deadline_ns = deadline_ns
        self._prepared_at_ns = prepared_at_ns
        self._operations = operations
        self._lock = Lock()
        self._submission_resolved = Event()
        self._state: tuple[_Phase, object | None] = (_Phase.PREPARED, None)
        self._submitted_at_ns: int | None = None
        self._effect_guard: Callable[[], AbstractContextManager[None]] = nullcontext

    @staticmethod
    @contextmanager
    def _from_prepared_state_directory(
        binding: PendingStartBinding,
        pre: Pid1PreStart,
        parent_fd: int,
        parent_identity: DirectoryIdentity,
        *,
        deadline_ns: int,
        operations: PendingStartOperations,
        effect_guard: Callable[[], AbstractContextManager[None]] = nullcontext,
    ) -> Iterator[PendingStart]:
        """Keep the prepared Home and start record in one worker-owned context.

        The parent is borrowed from the privileged install owner. Use a worker
        that stops cooperatively. Exiting aborts any uncommitted handoff, while
        a claim that already owns the descriptor finishes its own cleanup.
        The Root effect guard only covers the nonblocking StartUnit handoff
        and the decision to enter SENDING, while the record lock is held.
        """

        if current_thread() is main_thread():
            raise PendingStartError("pending_start_state_directory_worker_required")
        _prepare_unit(binding, pre)
        if (
            binding.backing_uid != _STATE_DIRECTORY_BACKING_ID
            or binding.backing_gid != _STATE_DIRECTORY_BACKING_ID
            or type(parent_fd) is not int
            or parent_fd < 0
            or type(parent_identity) is not DirectoryIdentity
            or binding.home.dev != parent_identity.dev
        ):
            raise PendingStartError("pending_start_state_directory_binding_invalid")
        try:
            parent = operations.fstat(parent_fd)
            if type(parent) is not FdStat:
                raise ValueError
            observed = _validate_directory_identity(
                DirectoryIdentity(parent.dev, parent.ino, parent.mode)
            )
            expected = _validate_directory_identity(parent_identity)
        except Exception:
            raise PendingStartError(
                "pending_start_state_directory_parent_unverified"
            ) from None
        if (
            observed != expected
            or type(parent.uid) is not int
            or parent.uid != 0
            or type(parent.gid) is not int
            or parent.gid != 0
        ):
            raise PendingStartError("pending_start_state_directory_parent_changed")

        home_path = agent_start_home_path_for_mcs(binding.identity.mcs_pair)
        name = home_path.rsplit("/", 1)[-1]
        record = PendingStart.__new__(PendingStart)
        home_fd = None
        prepared = False
        try:
            try:
                home_fd = os.open(
                    name,
                    os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=parent_fd,
                )
            except (AttributeError, OSError):
                raise PendingStartError(
                    "pending_start_state_directory_open_failed"
                ) from None
            record._initialize(binding, pre, home_fd, deadline_ns, operations)
            prepared = True
            record._effect_guard = effect_guard
            yield record
        finally:
            if prepared:
                record.abort()
            elif home_fd is not None:
                _close(operations, home_fd)

    def __copy__(self):
        raise TypeError("pending start is not copyable")

    def __deepcopy__(self, _memo):
        raise TypeError("pending start is not copyable")

    def __reduce_ex__(self, _protocol):
        raise TypeError("pending start is not serializable")

    @property
    def unit_name(self) -> str:
        return self._unit_name

    def _cancel_locked(self, attempt: object) -> bool:
        phase, owner = self._state
        if phase is _Phase.CLAIMING:
            self._state = (_Phase.CANCELLED, owner)
            return True
        if phase in (_Phase.PREPARED, _Phase.SUBMITTED):
            self._state = (_Phase.CANCELLED, attempt)
            self._submission_resolved.set()
            return True
        return False

    def _finish_attempt(
        self, attempt: object, failure: BaseException | None = None
    ) -> None:
        # Cancellation preserves the attempt's token until its owner closes the FD.
        if self._state[1] is not attempt:
            return
        try:
            if self._home_fd is not None:
                _close(self._operations, self._home_fd)
        except BaseException:
            if failure is None:
                raise
            BaseException.add_note(failure, "pending start Home FD cleanup failed")
        finally:
            with self._lock:
                self._home_fd = None
                self._state = (_Phase.TERMINAL, None)

    def _dispatch_start(
        self, unit_name: str, *, ready: Callable[[], bool], handoff: Callable[[], bool]
    ) -> None:
        """Gate the exclusive transport's single nonblocking StartUnit handoff."""

        attempt = object()
        failure = None
        try:
            with self._lock:
                if self._state[0] is not _Phase.PREPARED:
                    self._cancel_locked(attempt)
                    raise PendingStartError("pending_start_submission_phase")
                try:
                    with self._effect_guard():
                        if (
                            type(unit_name) is not str
                            or unit_name != self._unit_name
                            or ready() is not True
                        ):
                            raise PendingStartError("pending_start_submission_invalid")
                        submitted_at_ns = _clock(self._operations)
                        if (
                            not self._prepared_at_ns
                            <= submitted_at_ns
                            < self._deadline_ns
                        ):
                            raise PendingStartError("pending_start_submission_invalid")
                        if handoff() is not True:
                            raise PendingStartError(
                                "pending_start_submission_unconfirmed"
                            )
                        now = _clock(self._operations)
                        if not submitted_at_ns <= now < self._deadline_ns:
                            raise PendingStartError("pending_start_submission_invalid")
                        self._submitted_at_ns = submitted_at_ns
                        self._state = (_Phase.SUBMITTED, None)
                        self._submission_resolved.set()
                except BaseException:
                    self._cancel_locked(attempt)
                    raise
        except BaseException as exc:
            failure = exc
            raise
        finally:
            self._finish_attempt(attempt, failure)

    def wait_for_submission(self, *, deadline_ns: int) -> int:
        """Wait on the dedicated listener worker before observing PID1.

        The caller supplies an absolute deadline in the same monotonic clock
        domain. Timing out does not consume a preparation.
        """
        if not _is_timestamp(deadline_ns):
            raise PendingStartError("pending_start_deadline_invalid")
        deadline_ns = min(deadline_ns, self._deadline_ns)
        remaining = deadline_ns - _clock(self._operations)
        if remaining <= 0 or not self._submission_resolved.wait(
            min(remaining, int(TIMEOUT_MAX) * 1_000_000_000) / 1_000_000_000
        ):
            raise PendingStartError("pending_start_submission_timeout")
        with self._lock:
            return self._require_submitted_locked(deadline_ns)

    def _require_submitted_locked(self, deadline_ns: int) -> int:
        if _clock(self._operations) >= deadline_ns:
            raise PendingStartError("pending_start_submission_timeout")
        if self._state[0] is not _Phase.SUBMITTED or self._submitted_at_ns is None:
            raise PendingStartError("pending_start_submission_unavailable")
        return self._submitted_at_ns

    @contextmanager
    def _lease_submitted_accept(self, *, deadline_ns: int) -> Iterator[None]:
        """Hold submission and Root authority for one nonblocking accept."""
        if not _is_timestamp(deadline_ns):
            raise PendingStartError("pending_start_deadline_invalid")
        with self._lock, self._effect_guard():
            self._require_submitted_locked(min(deadline_ns, self._deadline_ns))
            yield

    def claim(
        self,
        request: AgentStartClaim,
        current: PendingStartBinding,
        post: Pid1PostStart,
        peer: AgentStartPeerObservation,
        sender: PendingStartSender,
    ) -> AgentStartEnvelope:
        """Validate one claim and send a single reply with the record-owned FD."""

        attempt = object()
        failure = None
        try:
            with self._lock:
                phase = self._state[0]
                if phase is _Phase.SENDING:
                    raise PendingStartError("pending_start_send_committed")
                if phase is not _Phase.SUBMITTED:
                    self._cancel_locked(attempt)
                    raise PendingStartError("pending_start_claim_phase")
                self._state = (_Phase.CLAIMING, attempt)
                fd = self._home_fd
                submitted_at_ns = self._submitted_at_ns
            if fd is None or submitted_at_ns is None:
                raise PendingStartError("pending_start_claim_phase")
            if type(request) is not AgentStartClaim:
                raise PendingStartError("pending_start_claim_invalid")
            try:
                validate_chpb_message(request)
            except ValueError:
                raise PendingStartError("pending_start_claim_invalid") from None
            now = _clock(self._operations)
            if now >= self._deadline_ns:
                raise PendingStartError("pending_start_expired")
            # Validate nested types before equality (bools compare as ints).
            _prepare_unit(current, self._pre)
            if current != self._binding:
                raise PendingStartError("pending_start_binding_changed")
            if (
                type(post) is not Pid1PostStart
                or type(post.unit_name) is not str
                or post.unit_name != self._unit_name
                or not _is_bounded(post.agent_uid, 1, _MAX_POSIX_ID)
                or not _is_bounded(post.agent_gid, 1, _MAX_POSIX_ID)
                or not _is_timestamp(post.started_at_ns)
                or not submitted_at_ns < post.started_at_ns <= now
            ):
                raise PendingStartError("pending_start_pid1_observation_invalid")
            try:
                _validate_pidfd_identity(post.main_process)
            except ValueError:
                raise PendingStartError(
                    "pending_start_pid1_observation_invalid"
                ) from None
            principal = _principal_for(self._binding, post)
            if principal.invocation_id in ("0" * 32, self._pre.prior_invocation_id):
                raise PendingStartError("pending_start_invocation_stale")
            _require_peer(peer, post, principal)
            _require_home(self._operations, fd, self._binding)
            result = self._envelope(request, current, principal)
            try:
                payload = encode_chpb_message(result)
            except ValueError:
                raise PendingStartError("pending_start_envelope_invalid") from None
            with self._lock, self._effect_guard():
                if _clock(self._operations) >= self._deadline_ns:
                    raise PendingStartError("pending_start_expired")
                if self._state != (_Phase.CLAIMING, attempt):
                    raise PendingStartError("pending_start_claim_cancelled")
                self._state = (_Phase.SENDING, attempt)
            try:
                sent = sender.send_agent_start(
                    payload, fd, deadline_ns=self._deadline_ns
                )
            except Exception as exc:
                raise PendingStartError("pending_start_send_outcome_unknown") from exc
            if type(sent) is not int or sent != len(payload):
                raise PendingStartError("pending_start_send_outcome_unknown")
            return result
        except BaseException as exc:
            failure = exc
            raise
        finally:
            self._finish_attempt(attempt, failure)

    def _envelope(
        self,
        request: AgentStartClaim,
        current: PendingStartBinding,
        principal: PrincipalBinding,
    ) -> AgentStartEnvelope:
        identity = current.identity
        return AgentStartEnvelope(
            protocol=CHPB_PROTOCOL,
            kind=ChpbMessageKind.AGENT_START_ENVELOPE,
            request_id=request.request_id,
            release=current.release,
            release_payload_version=current.release.payload_version,
            snapshot_generation=current.snapshot_generation,
            principal=principal,
            expected=BindingExpectation(
                principal.agent_id,
                principal.manifest_generation,
                principal.unit_generation,
                identity.policy_generation,
                identity.projection_digest,
                principal.fencing_epoch,
            ),
            unit_name=self._unit_name,
            identity=identity,
            executable=current.executable,
            environment=_agent_start_environment_for_mcs(principal.mcs_pair),
            home_preparation=AgentStartHomePreparation(
                current.home, current.preparation_ref
            ),
            codex_selection=current.codex_selection,
            gemini_selection=current.gemini_selection,
        )

    def _invalidate_transport(self) -> object | None:
        """Revoke authorization and give the transport any unused Home to close."""
        attempt = object()
        with self._lock:
            # An in-progress claim keeps its token and remains responsible for close.
            self._cancel_locked(attempt)
            if self._state[1] is attempt:
                return attempt
        return None

    def _cancel(self) -> bool:
        attempt = object()
        try:
            with self._lock:
                return self._cancel_locked(attempt)
        finally:
            self._finish_attempt(attempt)

    def abort(self) -> None:
        """Request cancellation before the send gate."""

        self._cancel()

    def disconnect(self) -> None:
        """Terminate after loss of the claimant or the owning start connection."""

        self.abort()

    def expire(self) -> bool:
        """Report whether an elapsed deadline cancelled an uncommitted attempt."""

        try:
            now = _clock(self._operations)
        except BaseException:
            self.abort()
            raise
        return now >= self._deadline_ns and self._cancel()
