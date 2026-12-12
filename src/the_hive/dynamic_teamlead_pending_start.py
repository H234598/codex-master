"""Private, one-shot Home FD handoff for a future Control2 composition.

Only the trusted preparation owner, dispatcher and post-start observers supply
these values. Nothing in this module accepts MCP or CHPB request fields.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
from threading import Lock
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
    MAX_CHPB_GENERATION,
    DirectoryIdentity,
    PrincipalBinding,
    _digest,
    agent_unit_name_for_mcs,
    validate_principal_binding,
)

from the_hive.fleet_registry import _RUNTIME_PRINCIPAL_ID_RE


_MAX_POSIX_ID = 2**32 - 2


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


@dataclass(frozen=True, slots=True, repr=False)
class ClaimedStart:
    """The sender owns home_fd from a successful claim onward."""

    binding: PendingStartBinding
    unit_name: str
    principal: PrincipalBinding
    home_fd: int


class PendingStartOperations(Protocol):
    def monotonic_ns(self) -> int: ...

    def fstat(self, fd: int) -> FdStat: ...

    def close(self, fd: int) -> None: ...


class _Phase(Enum):
    PREPARED = auto()
    SUBMITTED = auto()
    CLAIMING = auto()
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
        or _RUNTIME_PRINCIPAL_ID_RE.fullmatch(binding.logical_principal_id) is None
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
        if type(pre) is Pid1PreStart and pre.prior_invocation_id is not None:
            _digest(pre.prior_invocation_id, 32)
    except ValueError:
        raise PendingStartError("pending_start_preparation_invalid") from None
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
            self._phase = _Phase.PREPARED
            self._submitted_at_ns: int | None = None
        except BaseException:
            _close(operations, home_fd)
            raise

    def __copy__(self):
        raise TypeError("pending start is not copyable")

    def __deepcopy__(self, _memo):
        raise TypeError("pending start is not copyable")

    def __reduce_ex__(self, _protocol):
        raise TypeError("pending start is not serializable")

    @property
    def unit_name(self) -> str:
        return self._unit_name

    def _terminate_locked(self) -> int | None:
        self._phase = _Phase.TERMINAL
        fd = self._home_fd
        self._home_fd = None
        return fd

    def mark_submitted(self, unit_name: str, *, submitted_at_ns: int) -> None:
        """Record actual StartUnit submission from the trusted send boundary.

        The dispatcher calls immediately once the message has been submitted
        to PID 1, without waiting for the reply or job. A local queue event
        cannot supply this timestamp.
        """

        try:
            now = _clock(self._operations)
            if (
                type(unit_name) is not str
                or unit_name != self._unit_name
                or not _is_timestamp(submitted_at_ns)
                or not self._prepared_at_ns <= submitted_at_ns <= now
                or now >= self._deadline_ns
            ):
                raise PendingStartError("pending_start_submission_invalid")
        except BaseException:
            self.abort()
            raise
        with self._lock:
            if self._phase is _Phase.PREPARED:
                self._submitted_at_ns = submitted_at_ns
                self._phase = _Phase.SUBMITTED
                return
            fd = self._terminate_locked()
        if fd is not None:
            _close(self._operations, fd)
        raise PendingStartError("pending_start_submission_phase")

    def _begin_claim(self) -> tuple[int, int]:
        with self._lock:
            fd = self._home_fd
            submitted_at_ns = self._submitted_at_ns
            if (
                self._phase is _Phase.SUBMITTED
                and fd is not None
                and submitted_at_ns is not None
            ):
                # The claim thread borrows no shared descriptor. It owns this
                # FD until it either closes it or hands it to the sender.
                self._home_fd = None
                self._phase = _Phase.CLAIMING
                return fd, submitted_at_ns
            fd = self._terminate_locked()
        if fd is not None:
            _close(self._operations, fd)
        raise PendingStartError("pending_start_claim_phase")

    def claim(
        self,
        current: PendingStartBinding,
        post: Pid1PostStart,
        peer: AgentStartPeerObservation,
    ) -> ClaimedStart:
        """Claim once against the current trusted selection and two observations."""

        fd, submitted_at_ns = self._begin_claim()
        try:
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
            result = ClaimedStart(self._binding, self._unit_name, principal, fd)
            if _clock(self._operations) >= self._deadline_ns:
                raise PendingStartError("pending_start_expired")
            with self._lock:
                if self._phase is not _Phase.CLAIMING:
                    raise PendingStartError("pending_start_claim_cancelled")
                self._phase = _Phase.TERMINAL
        except BaseException:
            with self._lock:
                self._phase = _Phase.TERMINAL
            _close(self._operations, fd)
            raise
        return result

    def abort(self) -> None:
        """Terminate and close, or leave cleanup to the in-flight claim thread."""

        with self._lock:
            fd = self._terminate_locked()
        if fd is not None:
            _close(self._operations, fd)

    def disconnect(self) -> None:
        """Terminate after loss of the claimant or the owning start connection."""

        self.abort()

    def expire(self) -> bool:
        """Terminate if the caller-provided deadline has elapsed."""

        try:
            now = _clock(self._operations)
        except BaseException:
            self.abort()
            raise
        if now < self._deadline_ns:
            return False
        self.abort()
        return True
