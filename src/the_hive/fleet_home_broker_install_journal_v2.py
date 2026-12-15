"""Private one-shot activation section for the broker's V2 install owner."""

from __future__ import annotations

import json
import os
import re
from _thread import LockType
from collections.abc import Callable
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path, PurePosixPath
from threading import Lock

from the_hive.fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    encode_control_release_v2,
)
from the_hive.fleet_registry import _RUNTIME_PRINCIPAL_ID_RE, MAX_GENERATION
from the_hive.hive.state import HiveStateStore


_JOURNAL = PurePosixPath("install-journal-v2.json")
_MAX_JOURNAL_BYTES = 4096
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ACTIVATION_ID = re.compile(r"[0-9a-f]{32}")
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class _InstallActivationError(ValueError):
    """Sparse failure of the existing install journal."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class _InstallJournalOwner:
    """Preverified owner and pinned directories of the existing install state."""

    uid: int
    root_identity: tuple[int, int]
    lock_identity: tuple[int, int]


@dataclass(frozen=True, slots=True)
class _V1ActivationBinding:
    """Immutable selection supplied by the existing privileged install/boot owner."""

    activation_id: str
    boot_id: str
    release: ControlReleaseSpecV2
    host_generation: int
    registry_generation: int
    registry_sha256: str
    principal_id: str
    preparation_sha256: str | None = None


@dataclass(frozen=True, slots=True, init=False)
class _V1ActivationConsumption:
    """Issued only for this process's confirmed transition. Never recovered."""

    owner: _InstallJournalOwner
    binding: _V1ActivationBinding
    approved_sha256: str
    consumed_sha256: str
    _issued_pid: int = field(init=False, repr=False, compare=False)
    _claim_lock: LockType = field(init=False, repr=False, compare=False)
    _claimed: bool = field(init=False, repr=False, compare=False)
    _relay_preparation_used: bool = field(init=False, repr=False, compare=False)
    _gateway_preparation_used: bool = field(init=False, repr=False, compare=False)

    def __reduce_ex__(self, _protocol: int) -> object:
        raise TypeError("activation consumption receipt is non-transferable")

    def __copy__(self) -> object:
        raise TypeError("activation consumption receipt is non-transferable")

    def __deepcopy__(self, _memo: object) -> object:
        raise TypeError("activation consumption receipt is non-transferable")


def _unclaimed_receipt(receipt: object) -> tuple[_V1ActivationBinding, LockType]:
    if type(receipt) is not _V1ActivationConsumption:
        raise _InstallActivationError("install_activation_receipt_invalid")
    # Check process identity before touching the inherited lock: after fork it
    # may have been held by a thread that no longer exists in the child.
    if getattr(receipt, "_issued_pid", None) != os.getpid():
        raise _InstallActivationError("install_activation_receipt_invalid")
    guard = getattr(receipt, "_claim_lock", None)
    binding = getattr(receipt, "binding", None)
    if (
        type(guard) is not LockType
        or type(binding) is not _V1ActivationBinding
        or getattr(receipt, "_claimed", None) is not False
    ):
        raise _InstallActivationError("install_activation_receipt_invalid")
    return binding, guard


def _claim_activation_receipt(receipt: object) -> _V1ActivationBinding:
    """Atomically claim an issued, same-process receipt exactly once."""
    binding, guard = _unclaimed_receipt(receipt)
    with guard:
        if getattr(receipt, "_claimed", None) is not False:
            raise _InstallActivationError("install_activation_receipt_invalid")
        object.__setattr__(receipt, "_claimed", True)
    return binding


def _reserve_relay_preparation(receipt: object) -> _V1ActivationBinding:
    """Reserve one relay preparation before the same receipt is claimed."""
    binding, guard = _unclaimed_receipt(receipt)
    with guard:
        if (
            getattr(receipt, "_claimed", None) is not False
            or getattr(receipt, "_relay_preparation_used", None) is not False
        ):
            raise _InstallActivationError("install_activation_receipt_invalid")
        object.__setattr__(receipt, "_relay_preparation_used", True)
    return binding


def _reserve_gateway_preparation(receipt: object) -> _V1ActivationBinding:
    """Reserve one Gateway preparation before the same approval is armed."""
    binding, guard = _unclaimed_receipt(receipt)
    with guard:
        if (
            getattr(receipt, "_claimed", None) is not False
            or getattr(receipt, "_gateway_preparation_used", None) is not False
        ):
            raise _InstallActivationError("install_activation_receipt_invalid")
        object.__setattr__(receipt, "_gateway_preparation_used", True)
        return binding


def _valid_identity(identity: object) -> bool:
    return (
        type(identity) is tuple
        and len(identity) == 2
        and all(type(value) is int and 0 <= value < 2**64 for value in identity)
        and identity[1] > 0
    )


def _validate_owner(owner: _InstallJournalOwner) -> None:
    if (
        type(owner) is not _InstallJournalOwner
        or type(owner.uid) is not int
        or owner.uid != os.geteuid()
        or not _valid_identity(owner.root_identity)
        or not _valid_identity(owner.lock_identity)
    ):
        raise _InstallActivationError("install_activation_owner_unavailable")


def _activation_journal_bytes(
    owner: _InstallJournalOwner, binding: _V1ActivationBinding, *, consumed: bool
) -> bytes:
    """Describe the exact approved or spent bytes for the same selection."""
    _validate_owner(owner)
    if type(binding) is not _V1ActivationBinding or type(consumed) is not bool:
        raise _InstallActivationError("install_activation_binding_invalid")
    for value, pattern in (
        (binding.activation_id, _ACTIVATION_ID),
        (binding.boot_id, _BOOT_ID),
        (binding.registry_sha256, _SHA256),
        (binding.principal_id, _RUNTIME_PRINCIPAL_ID_RE),
    ):
        if type(value) is not str or pattern.fullmatch(value) is None:
            raise _InstallActivationError("install_activation_binding_invalid")
    for generation in (binding.host_generation, binding.registry_generation):
        if type(generation) is not int or not 1 <= generation <= MAX_GENERATION:
            raise _InstallActivationError("install_activation_binding_invalid")
    preparation = binding.preparation_sha256
    if preparation is not None and (
        type(preparation) is not str or _SHA256.fullmatch(preparation) is None
    ):
        raise _InstallActivationError("install_activation_binding_invalid")
    try:
        release_sha256 = sha256(encode_control_release_v2(binding.release)).hexdigest()
    except ValueError:
        raise _InstallActivationError("install_activation_binding_invalid") from None
    document = {
        "schema_version": 2,
        "owner": {
            "uid": owner.uid,
            "root_identity": owner.root_identity,
            "lock_identity": owner.lock_identity,
        },
        "activation": {
            "status": "consumed" if consumed else "approved",
            "canary": "v1",
            "activation_id": binding.activation_id,
            "boot_id": binding.boot_id,
            "release_sha256": release_sha256,
            "host_generation": binding.host_generation,
            "registry_generation": binding.registry_generation,
            "registry_sha256": binding.registry_sha256,
            "principal_id": binding.principal_id,
        },
    }
    if preparation is not None:
        document["activation"]["preparation_sha256"] = preparation
    return (
        json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False)
        + "\n"
    ).encode("ascii")


class _V2InstallActivationJournal:
    """Consume one approval in the existing private install state.

    The install owner independently verifies the binding and approves the
    exact journal digest. This store relies on that approval and the shared
    owner lock. An external rollback witness must guard against restoring
    older state or reissuing an activation after a host/boot change.
    """

    def __init__(self, root: Path, *, owner: _InstallJournalOwner) -> None:
        _validate_owner(owner)
        try:
            state = HiveStateStore(root, create=False)
        except (OSError, ValueError):
            raise _InstallActivationError(
                "install_activation_owner_unavailable"
            ) from None
        if state._root_identity != owner.root_identity:
            raise _InstallActivationError("install_activation_owner_unavailable")
        self._state = state
        self._owner = owner

    def _read_bytes(self) -> bytes:
        return self._state._read_private_bytes_locked(
            _JOURNAL, max_bytes=_MAX_JOURNAL_BYTES
        )

    def _approval_write_lock(self, *, held: bool):
        if held:
            return self._state._borrow_existing_exclusive(self._owner.lock_identity)
        return self._state.existing_pinned_locked(
            self._owner.lock_identity, exclusive=True
        )

    def publish_initial_approval(
        self, binding: _V1ActivationBinding, *, expected_approved_sha256: str,
        _lock_held: bool = False,
        _before_publication: Callable[[], None] | None = None,
    ) -> None:
        """Publish the install owner's independently approved first activation."""
        approved = _activation_journal_bytes(self._owner, binding, consumed=False)
        if (
            binding.preparation_sha256 is None
            or type(expected_approved_sha256) is not str
            or sha256(approved).hexdigest() != expected_approved_sha256
        ):
            raise _InstallActivationError("install_activation_approval_mismatch")
        writing = False
        try:
            with self._approval_write_lock(held=_lock_held):
                with self._state._private_parent(_JOURNAL) as (parent, name):
                    try:
                        os.stat(name, dir_fd=parent, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise _InstallActivationError(
                            "install_activation_journal_exists"
                        )
                self._state._verify_held_existing_locks()
                writing = True
                self._state._replace_private_bytes_locked(
                    _JOURNAL, approved, create_only=True, before_create=_before_publication
                )
                if self._read_bytes() != approved:
                    raise _InstallActivationError(
                        "install_activation_write_unconfirmed"
                    )
        except (OSError, ValueError) as exc:
            if writing:
                raise _InstallActivationError(
                    "install_activation_write_unconfirmed"
                ) from None
            if type(exc) is _InstallActivationError:
                raise
            raise _InstallActivationError(
                "install_activation_owner_unavailable"
            ) from None

    def read_approved_binding(
        self,
        release: ControlReleaseSpecV2,
        *,
        boot_id: str,
        expected_approved_sha256: str,
    ) -> _V1ActivationBinding:
        """Recover the approved selection for Boot without consuming it."""
        return self._read_activation_binding(
            release, boot_id=boot_id, expected_approved_sha256=expected_approved_sha256,
            consumed=False,
        )

    def read_consumed_preparation(
        self, release: ControlReleaseSpecV2, *, boot_id: str, expected_approved_sha256: str,
    ) -> _V1ActivationBinding:
        """Recover the asset preparation without issuing activation authority."""
        return self._read_activation_binding(
            release, boot_id=boot_id, expected_approved_sha256=expected_approved_sha256,
            consumed=True,
        )

    def _read_activation_binding(
        self, release: ControlReleaseSpecV2, *, boot_id: str,
        expected_approved_sha256: str, consumed: bool,
    ) -> _V1ActivationBinding:
        try:
            if (
                type(boot_id) is not str
                or _BOOT_ID.fullmatch(boot_id) is None
                or type(expected_approved_sha256) is not str
                or _SHA256.fullmatch(expected_approved_sha256) is None
            ):
                raise ValueError
            with self._state.existing_pinned_locked(self._owner.lock_identity):
                raw = self._read_bytes()
                activation = json.loads(raw)["activation"]
                binding = _V1ActivationBinding(
                    activation["activation_id"],
                    boot_id,
                    release,
                    activation["host_generation"],
                    activation["registry_generation"],
                    activation["registry_sha256"],
                    activation["principal_id"],
                    activation.get("preparation_sha256"),
                )
                approved = _activation_journal_bytes(self._owner, binding, consumed=False)
                expected = (
                    _activation_journal_bytes(self._owner, binding, consumed=True)
                    if consumed else approved
                )
                if expected != raw or sha256(approved).hexdigest() != expected_approved_sha256:
                    raise ValueError
                return binding
        except (OSError, KeyError, TypeError, ValueError, RecursionError):
            raise _InstallActivationError(
                "install_activation_approval_mismatch"
            ) from None

    def confirm_durable_approval(
        self, binding: _V1ActivationBinding, *, expected_approved_sha256: str,
        _lock_held: bool = False,
    ) -> tuple[int, int]:
        """Confirm the same unconsumed journal and flush any interrupted rename."""
        approved = _activation_journal_bytes(self._owner, binding, consumed=False)
        if binding.preparation_sha256 is None or (
            sha256(approved).hexdigest() != expected_approved_sha256
        ):
            raise _InstallActivationError("install_activation_approval_mismatch")
        try:
            with self._approval_write_lock(held=_lock_held):
                if self._read_bytes() != approved:
                    raise _InstallActivationError("install_activation_approval_mismatch")
                if self._state._read_private_bytes_locked(
                    _JOURNAL, max_bytes=_MAX_JOURNAL_BYTES, sync=True
                ) != approved:
                    raise _InstallActivationError("install_activation_approval_mismatch")
                with self._state._private_parent(_JOURNAL) as (parent, name):
                    observed = os.stat(name, dir_fd=parent, follow_symlinks=False)
                self._state._verify_held_existing_locks()
                return observed.st_dev, observed.st_ino
        except (OSError, ValueError) as exc:
            if type(exc) is _InstallActivationError:
                raise
            raise _InstallActivationError("install_activation_write_unconfirmed") from None

    def consume(
        self, binding: _V1ActivationBinding, *, expected_approved_sha256: str
    ) -> _V1ActivationConsumption:
        approved = _activation_journal_bytes(self._owner, binding, consumed=False)
        if (
            type(expected_approved_sha256) is not str
            or expected_approved_sha256 != sha256(approved).hexdigest()
        ):
            raise _InstallActivationError("install_activation_approval_mismatch")
        consumed = _activation_journal_bytes(self._owner, binding, consumed=True)
        writing = False
        try:
            with self._state.existing_pinned_locked(
                self._owner.lock_identity, exclusive=True
            ):
                stored = self._read_bytes()
                if stored == consumed:
                    raise _InstallActivationError("install_activation_already_consumed")
                if stored != approved:
                    raise _InstallActivationError(
                        "install_activation_approval_mismatch"
                    )

                self._state._verify_held_existing_locks()
                writing = True
                self._state.replace_private_bytes(_JOURNAL, consumed)
                if self._read_bytes() != consumed:
                    raise _InstallActivationError(
                        "install_activation_write_unconfirmed"
                    )
        except Exception as exc:
            if writing:
                raise _InstallActivationError(
                    "install_activation_write_unconfirmed"
                ) from None
            if type(exc) is _InstallActivationError:
                raise
            raise _InstallActivationError(
                "install_activation_owner_unavailable"
            ) from None

        # The store confirmed file and parent persistence, exact readback, and
        # revalidated the original lock during exit. Only this call can issue.
        receipt = object.__new__(_V1ActivationConsumption)
        object.__setattr__(receipt, "owner", self._owner)
        object.__setattr__(receipt, "binding", binding)
        object.__setattr__(receipt, "approved_sha256", expected_approved_sha256)
        object.__setattr__(receipt, "consumed_sha256", sha256(consumed).hexdigest())
        object.__setattr__(receipt, "_issued_pid", os.getpid())
        object.__setattr__(receipt, "_claim_lock", Lock())
        object.__setattr__(receipt, "_claimed", False)
        object.__setattr__(receipt, "_relay_preparation_used", False)
        object.__setattr__(receipt, "_gateway_preparation_used", False)
        return receipt
