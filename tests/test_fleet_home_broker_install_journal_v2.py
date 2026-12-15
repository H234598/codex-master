from contextlib import closing, contextmanager
import copy
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
import json
import multiprocessing
import os
from pathlib import Path
import pickle
import stat

import pytest

from the_hive import fleet_home_broker_install_journal_v2 as journal
from the_hive.fleet_control_release_v2 import encode_control_release_v2
from test_fleet_control_release_v2 import SPEC


BINDING = journal._V1ActivationBinding(
    activation_id="1" * 32,
    boot_id="12345678-4321-1234-4321-123456789abc",
    release=SPEC,
    host_generation=7,
    registry_generation=460,
    registry_sha256="b" * 64,
    principal_id="tl-" + "c" * 32,
)


def _identity(path: Path) -> tuple[int, int]:
    info = path.stat()
    return info.st_dev, info.st_ino


def _write_private(path: Path, raw: bytes) -> None:
    path.write_bytes(raw)
    path.chmod(0o600)


@pytest.fixture
def prepared_install(tmp_path):
    root = tmp_path / "existing-private-install-state"
    root.mkdir(mode=0o700)
    lock = root / ".hive-state.lock"
    _write_private(lock, b"")
    owner = journal._InstallJournalOwner(os.geteuid(), _identity(root), _identity(lock))
    path = root / journal._JOURNAL
    approved = journal._activation_journal_bytes(owner, BINDING, consumed=False)
    _write_private(path, approved)
    return root, owner, path, approved


def _consume(root, owner, approved, binding=BINDING):
    store = journal._V2InstallActivationJournal(root, owner=owner)
    return store.consume(binding, expected_approved_sha256=sha256(approved).hexdigest())


def _consume_in_process(root, owner, approved, outcomes, gate=None):
    if gate is not None:
        gate.wait(5)
    try:
        receipt = _consume(root, owner, approved)
        outcomes.put(("issued", receipt.consumed_sha256))
    except journal._InstallActivationError as exc:
        outcomes.put(("denied", exc.code))


def _exit_after_durable_replace(root, owner, approved):
    store = journal._V2InstallActivationJournal(root, owner=owner)
    read = store._read_bytes

    def exit_after_confirmation():
        current = read()
        if current != approved:
            os._exit(71)
        return current

    store._read_bytes = exit_after_confirmation
    store.consume(BINDING, expected_approved_sha256=sha256(approved).hexdigest())


def _assert_restarted_process_denied(root, owner, approved):
    context = multiprocessing.get_context("spawn")
    with closing(context.Queue()) as outcomes:
        process = context.Process(
            target=_consume_in_process, args=(root, owner, approved, outcomes)
        )
        process.start()
        try:
            assert outcomes.get(timeout=5) == (
                "denied",
                "install_activation_already_consumed",
            )
            process.join(5)
            assert process.exitcode == 0
        finally:
            if process.is_alive():
                process.kill()
                process.join()
            process.close()


def test_install_owner_publishes_only_the_first_digest_bound_approval(prepared_install):
    root, owner, path, _ = prepared_install
    path.unlink()
    binding = replace(BINDING, preparation_sha256="d" * 64)
    approved = journal._activation_journal_bytes(owner, binding, consumed=False)
    approval_hash = sha256(approved).hexdigest()
    store = journal._V2InstallActivationJournal(root, owner=owner)

    for rejected, digest in (
        (binding, "e" * 64),
        (
            BINDING,
            sha256(
                journal._activation_journal_bytes(owner, BINDING, consumed=False)
            ).hexdigest(),
        ),
    ):
        with pytest.raises(
            journal._InstallActivationError,
            match="install_activation_approval_mismatch",
        ):
            store.publish_initial_approval(rejected, expected_approved_sha256=digest)
        assert not path.exists()

    store.publish_initial_approval(binding, expected_approved_sha256=approval_hash)
    assert path.read_bytes() == approved
    assert path.stat().st_mode & 0o777 == 0o600
    receipt = store.consume(binding, expected_approved_sha256=approval_hash)
    consumed = path.read_bytes()
    with pytest.raises(
        journal._InstallActivationError, match="install_activation_journal_exists"
    ):
        store.publish_initial_approval(binding, expected_approved_sha256=approval_hash)
    assert path.read_bytes() == consumed
    assert sha256(consumed).hexdigest() == receipt.consumed_sha256


def test_approval_rechecks_the_source_after_stage_fsync(prepared_install, monkeypatch):
    root, owner, path, _ = prepared_install
    path.unlink()
    binding = replace(BINDING, preparation_sha256="d" * 64)
    approved = journal._activation_journal_bytes(owner, binding, consumed=False)
    store = journal._V2InstallActivationJournal(root, owner=owner)
    original_sync = os.fsync
    changed = False

    def sync(fd):
        nonlocal changed
        original_sync(fd)
        if stat.S_ISREG(os.fstat(fd).st_mode):
            changed = True

    def verify_source():
        if changed:
            raise RuntimeError("legacy source changed during journal staging")

    monkeypatch.setattr(os, "fsync", sync)
    with pytest.raises(RuntimeError, match="legacy source changed"):
        store.publish_initial_approval(
            binding,
            expected_approved_sha256=sha256(approved).hexdigest(),
            _before_publication=verify_source,
        )
    assert changed
    assert not path.exists()
    assert not tuple(root.glob(f".{path.name}.*"))


def test_durable_confirmation_recovers_the_same_journal_after_a_failed_parent_sync(
    prepared_install, monkeypatch
):
    root, owner, path, _ = prepared_install
    path.unlink()
    binding = replace(BINDING, preparation_sha256="d" * 64)
    approved = journal._activation_journal_bytes(owner, binding, consumed=False)
    digest = sha256(approved).hexdigest()
    store = journal._V2InstallActivationJournal(root, owner=owner)
    real_sync = os.fsync
    synced = []
    fail_parent = True

    def sync(fd):
        nonlocal fail_parent
        info = os.fstat(fd)
        identity = info.st_dev, info.st_ino
        synced.append(identity)
        if identity == owner.root_identity and fail_parent:
            fail_parent = False
            raise OSError("interrupted parent flush")
        real_sync(fd)

    monkeypatch.setattr(os, "fsync", sync)
    with pytest.raises(journal._InstallActivationError, match="write_unconfirmed"):
        store.publish_initial_approval(binding, expected_approved_sha256=digest)
    assert path.read_bytes() == approved
    journal_identity = _identity(path)

    synced.clear()
    assert store.confirm_durable_approval(
        binding, expected_approved_sha256=digest
    ) == journal_identity
    assert synced == [journal_identity, owner.root_identity]
    assert _identity(path) == journal_identity

    store.consume(binding, expected_approved_sha256=digest)
    with pytest.raises(journal._InstallActivationError, match="approval_mismatch"):
        store.confirm_durable_approval(binding, expected_approved_sha256=digest)


def test_install_owner_borrows_only_the_held_pinned_exclusive_lock(prepared_install):
    root, owner, path, _ = prepared_install
    path.unlink()
    binding = replace(BINDING, preparation_sha256="d" * 64)
    approved = journal._activation_journal_bytes(owner, binding, consumed=False)
    digest = sha256(approved).hexdigest()
    store = journal._V2InstallActivationJournal(root, owner=owner)
    args = {"expected_approved_sha256": digest, "_lock_held": True}

    with pytest.raises(journal._InstallActivationError, match="owner_unavailable"):
        store.publish_initial_approval(binding, **args)
    with store._state.existing_pinned_locked(owner.lock_identity):
        with pytest.raises(journal._InstallActivationError, match="owner_unavailable"):
            store.publish_initial_approval(binding, **args)
    assert not path.exists()

    with store._state.existing_pinned_locked(owner.lock_identity, exclusive=True):
        store.publish_initial_approval(binding, **args)
        assert store.confirm_durable_approval(binding, **args) == _identity(path)
    assert path.read_bytes() == approved


def test_v2_install_owner_consumes_exact_prepared_activation_once(prepared_install):
    root, owner, path, approved = prepared_install
    receipt = _consume(root, owner, approved)
    current = path.read_bytes()
    pending_document = json.loads(approved)
    consumed_document = json.loads(current)
    assert pending_document["activation"]["canary"] == "v1"
    assert (
        pending_document["activation"]["release_sha256"]
        == sha256(encode_control_release_v2(SPEC)).hexdigest()
    )
    assert pending_document["activation"]["status"] == "approved"
    pending_document["activation"]["status"] = "consumed"
    assert consumed_document == pending_document
    assert receipt.owner is owner and receipt.binding is BINDING
    assert receipt.approved_sha256 == sha256(approved).hexdigest()
    assert receipt.consumed_sha256 == sha256(current).hexdigest()
    assert path.stat().st_mode & 0o777 == 0o600
    assert set(root.iterdir()) == {path, root / ".hive-state.lock"}
    with pytest.raises(FrozenInstanceError):
        receipt.binding = replace(BINDING, host_generation=8)
    with pytest.raises(TypeError, match="non-transferable"):
        copy.copy(receipt)
    with pytest.raises(TypeError, match="non-transferable"):
        pickle.dumps(receipt)
    _assert_restarted_process_denied(root, owner, approved)


def test_two_processes_contending_for_same_owner_pin_see_only_one_receipt(
    prepared_install,
):
    root, owner, path, approved = prepared_install
    context = multiprocessing.get_context("spawn")
    gate = context.Barrier(3)
    with closing(context.Queue()) as outcomes:
        workers = [
            context.Process(
                target=_consume_in_process,
                args=(root, owner, approved, outcomes, gate),
            )
            for _ in range(2)
        ]
        for worker in workers:
            worker.start()
        try:
            gate.wait(5)
            observed = sorted(outcomes.get(timeout=5) for _ in workers)
            assert observed == [
                ("denied", "install_activation_already_consumed"),
                ("issued", sha256(path.read_bytes()).hexdigest()),
            ]
            for worker in workers:
                worker.join(5)
                assert worker.exitcode == 0
        finally:
            for worker in workers:
                if worker.is_alive():
                    worker.kill()
                    worker.join()
                worker.close()


def test_boot_rereads_only_the_current_exact_approval_without_consuming(
    prepared_install,
):
    root, owner, path, approved = prepared_install
    store = journal._V2InstallActivationJournal(root, owner=owner)
    pin = sha256(approved).hexdigest()
    before = path.stat()
    read = store.read_approved_binding
    selection = read(SPEC, boot_id=BINDING.boot_id, expected_approved_sha256=pin)
    assert selection == BINDING and selection.release is SPEC
    assert path.read_bytes() == approved and path.stat().st_ino == before.st_ino
    with pytest.raises(journal._InstallActivationError, match="approval_mismatch"):
        store.read_consumed_preparation(SPEC, boot_id=BINDING.boot_id, expected_approved_sha256=pin)
    for release, boot_id, digest in (
        (replace(SPEC, payload_version="0.99"), BINDING.boot_id, pin),
        (SPEC, "22345678-4321-1234-4321-123456789abc", pin),
        (SPEC, BINDING.boot_id, "c" * 64),
    ):
        with pytest.raises(journal._InstallActivationError, match="approval_mismatch"):
            read(release, boot_id=boot_id, expected_approved_sha256=digest)

    receipt = store.consume(selection, expected_approved_sha256=pin)
    consumed = path.read_bytes()
    assert store.read_consumed_preparation(
        SPEC, boot_id=BINDING.boot_id, expected_approved_sha256=pin,
    ) == BINDING
    assert path.read_bytes() == consumed
    for digest in (pin, receipt.consumed_sha256):
        with pytest.raises(journal._InstallActivationError, match="approval_mismatch"):
            read(SPEC, boot_id=BINDING.boot_id, expected_approved_sha256=digest)
    with pytest.raises(journal._InstallActivationError, match="approval_mismatch"):
        store.read_consumed_preparation(
            SPEC, boot_id=BINDING.boot_id, expected_approved_sha256=receipt.consumed_sha256,
        )


def test_activation_binds_the_exact_boot_preparation_bytes(prepared_install):
    root, owner, path, _ = prepared_install
    prepared = replace(BINDING, preparation_sha256="d" * 64)
    approved = journal._activation_journal_bytes(owner, prepared, consumed=False)
    _write_private(path, approved)
    digest = sha256(approved).hexdigest()
    store = journal._V2InstallActivationJournal(root, owner=owner)
    assert (
        store.read_approved_binding(
            SPEC, boot_id=prepared.boot_id, expected_approved_sha256=digest
        )
        == prepared
    )
    with pytest.raises(journal._InstallActivationError, match="approval_mismatch"):
        store.consume(
            replace(prepared, preparation_sha256="e" * 64),
            expected_approved_sha256=digest,
        )
    assert path.read_bytes() == approved
    receipt = store.consume(prepared, expected_approved_sha256=digest)
    assert receipt.binding.preparation_sha256 == "d" * 64


def test_gateway_reserves_once_under_the_same_openai_activation(prepared_install):
    root, owner, _path, approved = prepared_install
    receipt = _consume(root, owner, approved)
    assert journal._reserve_gateway_preparation(receipt) is BINDING
    assert journal._reserve_relay_preparation(receipt) is BINDING
    with pytest.raises(journal._InstallActivationError, match="receipt_invalid"):
        journal._reserve_gateway_preparation(receipt)
    assert journal._claim_activation_receipt(receipt) is BINDING


@pytest.mark.parametrize(
    "change",
    [
        {"activation_id": "2" * 32},
        {"boot_id": "22345678-4321-1234-4321-123456789abc"},
        {"release": replace(SPEC, payload_version="0.99")},
        {"host_generation": 8},
        {"registry_generation": 461},
        {"registry_sha256": "e" * 64},
        {"principal_id": "tl-" + "d" * 32},
    ],
)
def test_same_lock_rejects_drift_in_every_independently_verified_binding(
    prepared_install, change
):
    root, owner, path, approved = prepared_install
    changed = replace(BINDING, **change)
    independently_changed_bytes = journal._activation_journal_bytes(
        owner, changed, consumed=False
    )
    before = path.stat()
    with pytest.raises(journal._InstallActivationError, match="approval_mismatch"):
        _consume(root, owner, independently_changed_bytes, changed)
    assert path.read_bytes() == approved and path.stat().st_ino == before.st_ino


@pytest.mark.parametrize(
    "bad",
    [
        {"host_generation": True},
        {"registry_generation": 0},
        {"activation_id": "A" * 32},
        {"boot_id": "12345678432112344321123456789abc"},
        {"registry_sha256": "not a digest"},
        {"principal_id": "v1"},
    ],
)
def test_invalid_selection_never_publishes(prepared_install, bad):
    root, owner, path, approved = prepared_install
    before = path.stat()
    with pytest.raises(journal._InstallActivationError, match="binding_invalid"):
        _consume(root, owner, approved, replace(BINDING, **bad))
    assert path.read_bytes() == approved and path.stat().st_ino == before.st_ino


@pytest.mark.parametrize("kind", ["whitespace", "duplicate", "owner", "status"])
def test_tampered_persisted_bytes_fail_in_place(prepared_install, kind):
    root, owner, path, approved = prepared_install
    tampered = {
        "whitespace": b" " + approved,
        "duplicate": b'{"schema_version":2,' + approved[1:],
        "owner": approved.replace(
            f'"uid":{owner.uid}'.encode(), f'"uid":{owner.uid + 1}'.encode()
        ),
        "status": approved.replace(b'"status":"approved"', b'"status":"pending"'),
    }[kind]
    assert tampered != approved
    _write_private(path, tampered)
    before = path.stat()
    with pytest.raises(journal._InstallActivationError, match="approval_mismatch"):
        _consume(root, owner, approved)
    with pytest.raises(journal._InstallActivationError, match="approval_mismatch"):
        _consume(root, owner, tampered)
    assert path.read_bytes() == tampered and path.stat().st_ino == before.st_ino


@pytest.mark.parametrize(
    "kind",
    [
        "missing",
        "wrong-mode",
        "symlink",
        "hardlink",
        "missing-lock",
        "wrong-lock-inode",
        "linked-root",
        "wrong-root-inode",
        "wrong-uid",
    ],
)
def test_missing_or_untrusted_owner_state_has_no_initialization_or_repair(
    prepared_install,
    tmp_path,
    kind,
):
    root, owner, path, approved = prepared_install
    original_root = root
    lock = root / ".hive-state.lock"
    if kind == "missing":
        path.unlink()
    elif kind == "wrong-mode":
        path.chmod(0o644)
    elif kind in {"symlink", "hardlink"}:
        path.unlink()
        target = tmp_path / "other-state"
        _write_private(target, approved)
        if kind == "symlink":
            path.symlink_to(target)
        else:
            path.hardlink_to(target)
    elif kind in {"missing-lock", "wrong-lock-inode"}:
        lock.rename(tmp_path / "old-lock")
        if kind == "wrong-lock-inode":
            _write_private(lock, b"")
    elif kind in {"linked-root", "wrong-root-inode"}:
        root = tmp_path / "other-root"
        if kind == "linked-root":
            root.symlink_to(original_root, target_is_directory=True)
        else:
            root.mkdir(mode=0o700)
    else:
        owner = replace(owner, uid=owner.uid + 1)

    existing = {entry.name: entry.lstat() for entry in original_root.iterdir()}
    with pytest.raises(journal._InstallActivationError, match="owner_unavailable"):
        _consume(root, owner, approved)
    assert {
        entry.name: entry.lstat() for entry in original_root.iterdir()
    }.keys() == existing.keys()
    for name, info in existing.items():
        current = (original_root / name).lstat()
        assert (current.st_ino, current.st_mode, current.st_size) == (
            info.st_ino,
            info.st_mode,
            info.st_size,
        )
    if kind in {"symlink", "hardlink"}:
        assert target.read_bytes() == approved


@pytest.mark.parametrize("failure", ["parent-fsync", "readback", "lock-exit"])
def test_unconfirmed_return_after_replace_cannot_reissue_on_restart(
    prepared_install,
    monkeypatch,
    failure,
):
    root, owner, path, approved = prepared_install
    store = journal._V2InstallActivationJournal(root, owner=owner)
    with monkeypatch.context() as local:
        if failure == "parent-fsync":
            sync = os.fsync

            def failed_directory_sync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("injected post-rename sync failure")
                return sync(fd)

            local.setattr(os, "fsync", failed_directory_sync)
        elif failure == "readback":
            read_current = store._read_bytes

            def fail_readback():
                current = read_current()
                if current != approved:
                    raise OSError("injected post-rename readback failure")
                return current

            local.setattr(store, "_read_bytes", fail_readback)
        else:
            pinned = store._state.existing_pinned_locked

            @contextmanager
            def fail_exit(*args, **kwargs):
                with pinned(*args, **kwargs) as held:
                    yield held
                raise OSError("injected post-confirmation exit failure")

            local.setattr(store._state, "existing_pinned_locked", fail_exit)
        with pytest.raises(journal._InstallActivationError, match="write_unconfirmed"):
            store.consume(
                BINDING, expected_approved_sha256=sha256(approved).hexdigest()
            )
    assert path.read_bytes() == journal._activation_journal_bytes(
        owner, BINDING, consumed=True
    )
    _assert_restarted_process_denied(root, owner, approved)


def test_error_before_rename_never_consumes_or_retries_automatically(
    prepared_install,
    monkeypatch,
):
    root, owner, path, approved = prepared_install
    before = path.stat()
    with monkeypatch.context() as local:
        attempts = 0

        def failed_first_sync(_fd):
            nonlocal attempts
            attempts += 1
            raise OSError("injected temporary-file sync failure")

        local.setattr(os, "fsync", failed_first_sync)
        with pytest.raises(journal._InstallActivationError, match="write_unconfirmed"):
            _consume(root, owner, approved)
        assert attempts == 1
    assert path.read_bytes() == approved and path.stat().st_ino == before.st_ino
    assert set(root.iterdir()) == {path, root / ".hive-state.lock"}


def test_owner_pin_lost_after_approval_read_blocks_publication(
    prepared_install, monkeypatch
):
    root, owner, path, approved = prepared_install
    store = journal._V2InstallActivationJournal(root, owner=owner)
    read = store._read_bytes

    def change_lock_after_read():
        current = read()
        lock = root / ".hive-state.lock"
        lock.rename(root / "retained-original-lock")
        _write_private(lock, b"")
        return current

    monkeypatch.setattr(store, "_read_bytes", change_lock_after_read)
    before = path.stat()
    with pytest.raises(journal._InstallActivationError, match="owner_unavailable"):
        store.consume(BINDING, expected_approved_sha256=sha256(approved).hexdigest())
    assert path.read_bytes() == approved and path.stat().st_ino == before.st_ino


def test_actual_process_exit_after_durable_replace_leaves_no_reissuable_token(
    prepared_install,
):
    root, owner, path, approved = prepared_install
    context = multiprocessing.get_context("spawn")
    process = context.Process(
        target=_exit_after_durable_replace, args=(root, owner, approved)
    )
    process.start()
    try:
        process.join(5)
        assert process.exitcode == 71
    finally:
        if process.is_alive():
            process.kill()
            process.join()
        process.close()
    assert path.read_bytes() == journal._activation_journal_bytes(
        owner, BINDING, consumed=True
    )
    _assert_restarted_process_denied(root, owner, approved)


def test_activation_receipt_claim_is_exact_one_shot_and_nontransferable(
    prepared_install,
):
    root, owner, _path, approved = prepared_install
    receipt = _consume(root, owner, approved)
    assert journal._claim_activation_receipt(receipt) is receipt.binding
    with pytest.raises(journal._InstallActivationError) as caught:
        journal._claim_activation_receipt(receipt)
    assert caught.value.code == "install_activation_receipt_invalid"
    with pytest.raises(TypeError):
        copy.copy(receipt)
    with pytest.raises(TypeError):
        copy.deepcopy(receipt)
    forged = object.__new__(journal._V1ActivationConsumption)
    with pytest.raises(journal._InstallActivationError) as caught:
        journal._claim_activation_receipt(forged)
    assert caught.value.code == "install_activation_receipt_invalid"


def test_relay_preparation_uses_existing_receipt_only_once(prepared_install):
    root, owner, _path, approved = prepared_install
    receipt = _consume(root, owner, approved)
    assert journal._reserve_relay_preparation(receipt) is receipt.binding
    with pytest.raises(journal._InstallActivationError) as caught:
        journal._reserve_relay_preparation(receipt)
    assert caught.value.code == "install_activation_receipt_invalid"
    assert journal._claim_activation_receipt(receipt) is receipt.binding
    with pytest.raises(journal._InstallActivationError) as caught:
        journal._reserve_relay_preparation(receipt)
    assert caught.value.code == "install_activation_receipt_invalid"


def _claim_in_fork(receipt, outcomes):
    try:
        journal._claim_activation_receipt(receipt)
        outcomes.put("issued")
    except journal._InstallActivationError as exc:
        outcomes.put(exc.code)


def test_activation_receipt_from_parent_process_is_denied_in_fork(prepared_install):
    root, owner, _path, approved = prepared_install
    receipt = _consume(root, owner, approved)
    context = multiprocessing.get_context("fork")
    with closing(context.Queue()) as outcomes:
        receipt._claim_lock.acquire()
        process = context.Process(target=_claim_in_fork, args=(receipt, outcomes))
        process.start()
        try:
            assert outcomes.get(timeout=2) == "install_activation_receipt_invalid"
            process.join(2)
            assert process.exitcode == 0
        finally:
            receipt._claim_lock.release()
            if process.is_alive():
                process.kill()
                process.join()
            process.close()
