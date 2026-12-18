from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import json
import os
import re
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Callable

import pytest

import the_hive.codex_usage_credential_authority as authority_module
from the_hive.codex_usage_credential_authority import (
    CodexUsageCredentialAuthority,
    CredentialAuthorityError,
    MAX_AUTH_BYTES,
    ProfileCredentialBinding,
    validate_openai_auth_json,
)
from the_hive.queen_runtime import QueenRuntimeError, QueenRuntimeHomeManager


PROFILE_ID = "profile.one"
PROVIDER = "openai_chatgpt"
GENERATION = 9
AUTH_BYTES = b"synthetic-credential-generation-one"
REPLACEMENT_AUTH_BYTES = b"synthetic-credential-generation-two"
KEY_BYTES = bytes(range(1, 33))


def _private_directory(path: Path) -> None:
    path.mkdir(mode=0o700)
    path.chmod(0o700)


def _private_file(path: Path, value: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, value)
    finally:
        os.close(fd)
    path.chmod(0o600)


def _authority_layout(tmp_path: Path) -> tuple[Path, Path, Path]:
    profiles_root = tmp_path / "profiles"
    _private_directory(profiles_root)
    profile_root = profiles_root / PROFILE_ID
    _private_directory(profile_root)
    codex_home = profile_root / "codex-home"
    _private_directory(codex_home)
    auth_path = codex_home / "auth.json"
    _private_file(auth_path, AUTH_BYTES)
    key_path = tmp_path / "binding.key"
    _private_file(key_path, KEY_BYTES)
    return profiles_root, key_path, auth_path


def _open_authority(profiles_root: Path, key_path: Path):
    root_fd = os.open(
        profiles_root,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    key_fd = os.open(key_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        authority = CodexUsageCredentialAuthority(
            root_fd,
            key_fd,
            expected_uid=os.getuid(),
            expected_gid=os.getgid(),
        )
    finally:
        os.close(key_fd)
        os.close(root_fd)
    return authority


def _digest(value: bytes) -> bytes:
    return hashlib.sha256(value).digest()


def _fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def test_validate_openai_auth_json_returns_canonical_bytes_without_identity_dto() -> (
    None
):
    raw = b'{"tokens":{"refresh_token":"r","account_id":"acct-one","access_token":"a"},"auth_mode":"chatgpt"}'

    assert validate_openai_auth_json(raw, expected_account_id="acct-one") == (
        b'{"auth_mode":"chatgpt","tokens":{"access_token":"a","account_id":"acct-one","refresh_token":"r"}}\n'
    )


def test_validate_openai_auth_json_rejects_identity_mismatch_sparsely() -> None:
    raw = b'{"tokens":{"account_id":"acct-two","access_token":"secret-marker"},"auth_mode":"chatgpt"}'

    with pytest.raises(CredentialAuthorityError) as raised:
        validate_openai_auth_json(raw, expected_account_id="acct-one")

    assert raised.value.code == "credential_identity_mismatch"
    rendered = repr(raised.value) + str(raised.value)
    if any(value in rendered for value in ("acct-one", "acct-two", "secret-marker")):
        pytest.fail("private value exposed", pytrace=False)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"auth_mode":"chatgpt","tokens":{"account_id":"acct-one","account_id":"acct-one","access_token":"a"}}',
        b'{"auth_mode":"chatgpt","tokens":{"account_id":"acct-one","access_token":"a"},"extra":NaN}',
        b'{"auth_mode":"chatgpt","tokens":{"account_id":"acct-one","access_token":"a"},"extra":999999999999999999999999999999999999}',
        b'{"auth_mode":"chatgpt","tokens":{"account_id":"acct-one"}}',
        b'{"auth_mode":"api","tokens":{"account_id":"acct-one","access_token":"a"}}',
        b'{"auth_mode":"chatgpt","tokens":{"account_id":"acct-one","access_token":"\\ud800"}}',
        b"\xff",
    ],
)
def test_validate_openai_auth_json_rejects_noncanonical_or_unsafe_shapes(
    raw: bytes,
) -> None:
    with pytest.raises(CredentialAuthorityError, match="invalid_auth_json"):
        validate_openai_auth_json(raw, expected_account_id="acct-one")


def test_validate_openai_auth_json_rejects_oversized_input() -> None:
    with pytest.raises(CredentialAuthorityError, match="invalid_auth_json"):
        validate_openai_auth_json(
            b"{" + b"x" * (MAX_AUTH_BYTES + 1), expected_account_id="acct-one"
        )


def test_validate_openai_auth_json_rejects_deep_and_canonical_oversize() -> None:
    deep = (
        b'{"auth_mode":"chatgpt","tokens":{"account_id":"acct-one",'
        b'"access_token":"a"},"extra":' + b"[" * 2000 + b"0" + b"]" * 2000 + b"}"
    )
    expanded = json.dumps(
        {
            "auth_mode": "chatgpt",
            "tokens": {
                "account_id": "acct-one",
                "access_token": "é" * 300_000,
            },
        },
        ensure_ascii=False,
    ).encode("utf-8")

    for raw in (deep, expanded):
        with pytest.raises(CredentialAuthorityError, match="invalid_auth_json"):
            validate_openai_auth_json(raw, expected_account_id="acct-one")


def _assert_error_without_fd_leak(
    authority: CodexUsageCredentialAuthority,
    operation: Callable[[], object],
) -> CredentialAuthorityError:
    before = _fd_count()
    with pytest.raises(CredentialAuthorityError) as raised:
        operation()
    assert _fd_count() == before
    return raised.value


def _assert_constructor_error_without_fd_leak(
    profiles_root: Path,
    key_path: Path,
    *,
    expected_uid: int | None = None,
    expected_gid: int | None = None,
) -> None:
    before = _fd_count()
    root_fd = os.open(
        profiles_root,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    key_fd = os.open(key_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    authority = None
    try:
        with pytest.raises(CredentialAuthorityError):
            authority = CodexUsageCredentialAuthority(
                root_fd,
                key_fd,
                expected_uid=os.getuid() if expected_uid is None else expected_uid,
                expected_gid=os.getgid() if expected_gid is None else expected_gid,
            )
    finally:
        if authority is not None:
            authority.close()
        os.close(key_fd)
        os.close(root_fd)
    assert _fd_count() == before


def test_attest_and_project_bind_one_real_pinned_credential_fd(tmp_path: Path) -> None:
    profiles_root, key_path, auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    projection_fd = None
    try:
        first = authority.attest(PROFILE_ID)
        second = authority.attest(PROFILE_ID)

        assert first == second
        assert first.profile_id == PROFILE_ID
        assert re.fullmatch(r"hmac-sha256:[0-9a-f]{64}", first.binding_id)

        projection = authority.project(
            PROFILE_ID,
            first.binding_id,
            GENERATION,
            PROVIDER,
        )
        assert projection.profile_id == PROFILE_ID
        assert projection.binding_id == first.binding_id
        assert projection.generation == GENERATION
        assert projection.provider == PROVIDER
        assert type(projection.fds) is tuple
        assert len(projection.fds) == 1
        projection_fd = projection.fds[0]
        assert type(projection_fd) is int
        assert os.lseek(projection_fd, 0, os.SEEK_CUR) == 0
        assert hmac.compare_digest(
            _digest(os.read(projection_fd, 4096)), _digest(AUTH_BYTES)
        )

        replaced_path = auth_path.with_suffix(".replaced")
        auth_path.rename(replaced_path)
        _private_file(auth_path, REPLACEMENT_AUTH_BYTES)
        os.lseek(projection_fd, 0, os.SEEK_SET)
        assert hmac.compare_digest(
            _digest(os.read(projection_fd, 4096)), _digest(AUTH_BYTES)
        )
    finally:
        if projection_fd is not None:
            os.close(projection_fd)
        authority.close()


def test_profile_binding_is_frozen_slotted_and_redacted(tmp_path: Path) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    try:
        binding = authority.attest(PROFILE_ID)
        assert type(binding) is ProfileCredentialBinding
        assert hasattr(ProfileCredentialBinding, "__slots__")
        with pytest.raises(FrozenInstanceError):
            binding.profile_id = "other"  # type: ignore[misc]
        rendered = repr(binding) + str(binding)
        assert PROFILE_ID not in rendered
        assert binding.binding_id not in rendered
    finally:
        authority.close()


@pytest.mark.parametrize(
    "profile_id",
    [
        "",
        ".",
        "..",
        "/absolute",
        "relative/child",
        "relative\\child",
        " leading",
        "trailing ",
        "two words",
        "line\nbreak",
        "nul\x00byte",
        "ä",
        "a" * 129,
        True,
        1,
        None,
    ],
)
def test_invalid_profile_ids_fail_before_open_without_fd_leak(
    tmp_path: Path, profile_id: object
) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    try:
        _assert_error_without_fd_leak(authority, lambda: authority.attest(profile_id))  # type: ignore[arg-type]
    finally:
        authority.close()


@pytest.mark.parametrize("component", ["profile", "codex-home", "auth.json"])
def test_symlink_at_each_named_component_fails_closed_without_fd_leak(
    tmp_path: Path, component: str
) -> None:
    profiles_root, key_path, auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    profile_path = profiles_root / PROFILE_ID
    home_path = profile_path / "codex-home"
    target = {"profile": profile_path, "codex-home": home_path, "auth.json": auth_path}[
        component
    ]
    backup = target.with_name(target.name + ".real")
    target.rename(backup)
    target.symlink_to(backup, target_is_directory=backup.is_dir())
    try:
        _assert_error_without_fd_leak(authority, lambda: authority.attest(PROFILE_ID))
    finally:
        authority.close()


@pytest.mark.parametrize("component", ["profiles", "profile", "codex-home"])
def test_non_private_directory_mode_fails_closed_without_fd_leak(
    tmp_path: Path, component: str
) -> None:
    profiles_root, key_path, auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    target = {
        "profiles": profiles_root,
        "profile": profiles_root / PROFILE_ID,
        "codex-home": auth_path.parent,
    }[component]
    target.chmod(0o755)
    try:
        _assert_error_without_fd_leak(authority, lambda: authority.attest(PROFILE_ID))
    finally:
        authority.close()


@pytest.mark.parametrize("kind", ["mode", "hardlink", "empty", "oversized"])
def test_unsafe_binding_key_fails_at_construction_without_fd_leak(
    tmp_path: Path, kind: str
) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    if kind == "mode":
        key_path.chmod(0o640)
    elif kind == "hardlink":
        os.link(key_path, tmp_path / "binding-key-link")
    elif kind == "empty":
        key_path.write_bytes(b"")
        key_path.chmod(0o600)
    else:
        key_path.write_bytes(b"k" * (1024 * 1024 + 1))
        key_path.chmod(0o600)
    _assert_constructor_error_without_fd_leak(profiles_root, key_path)


def test_non_regular_binding_key_fails_at_construction_without_fd_leak(
    tmp_path: Path,
) -> None:
    profiles_root, _key_path, _auth_path = _authority_layout(tmp_path)
    key_directory = tmp_path / "key-directory"
    _private_directory(key_directory)
    before = _fd_count()
    root_fd = os.open(profiles_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    key_fd = os.open(key_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with pytest.raises(CredentialAuthorityError):
            CodexUsageCredentialAuthority(
                root_fd,
                key_fd,
                expected_uid=os.getuid(),
                expected_gid=os.getgid(),
            )
    finally:
        os.close(key_fd)
        os.close(root_fd)
    assert _fd_count() == before


@pytest.mark.parametrize("component", ["profiles-root", "binding-key"])
def test_symlink_fd_at_constructor_boundary_fails_without_fd_leak(
    tmp_path: Path, component: str
) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    root_link = tmp_path / "profiles-link"
    key_link = tmp_path / "key-link"
    root_link.symlink_to(profiles_root, target_is_directory=True)
    key_link.symlink_to(key_path)
    before = _fd_count()
    root_fd = os.open(
        root_link if component == "profiles-root" else profiles_root,
        os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    key_fd = os.open(
        key_link if component == "binding-key" else key_path,
        os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    try:
        with pytest.raises(CredentialAuthorityError):
            CodexUsageCredentialAuthority(
                root_fd,
                key_fd,
                expected_uid=os.getuid(),
                expected_gid=os.getgid(),
            )
    finally:
        os.close(key_fd)
        os.close(root_fd)
    assert _fd_count() == before


def test_invalid_binding_key_fd_closes_duplicated_root_fd(tmp_path: Path) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    root_fd = os.open(profiles_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    invalid_key_fd = os.open(key_path, os.O_RDONLY | os.O_CLOEXEC)
    os.close(invalid_key_fd)
    before = _fd_count()
    try:
        with pytest.raises(CredentialAuthorityError):
            CodexUsageCredentialAuthority(
                root_fd,
                invalid_key_fd,
                expected_uid=os.getuid(),
                expected_gid=os.getgid(),
            )
        assert _fd_count() == before
    finally:
        os.close(root_fd)
    assert _fd_count() == before - 1


@pytest.mark.parametrize("owner_field", ["uid", "gid"])
def test_wrong_expected_owner_fails_at_construction_without_fd_leak(
    tmp_path: Path, owner_field: str
) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    wrong_uid = os.getuid() + 1 if os.getuid() < 2**32 - 1 else os.getuid() - 1
    wrong_gid = os.getgid() + 1 if os.getgid() < 2**32 - 1 else os.getgid() - 1
    _assert_constructor_error_without_fd_leak(
        profiles_root,
        key_path,
        expected_uid=wrong_uid if owner_field == "uid" else os.getuid(),
        expected_gid=wrong_gid if owner_field == "gid" else os.getgid(),
    )


@pytest.mark.parametrize(
    "kind", ["mode", "hardlink", "empty", "oversized", "directory"]
)
def test_unsafe_auth_file_fails_closed_without_fd_leak(
    tmp_path: Path, kind: str
) -> None:
    profiles_root, key_path, auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    if kind == "mode":
        auth_path.chmod(0o640)
    elif kind == "hardlink":
        os.link(auth_path, tmp_path / "auth-link")
    elif kind == "empty":
        auth_path.write_bytes(b"")
        auth_path.chmod(0o600)
    elif kind == "oversized":
        auth_path.write_bytes(b"a" * (1024 * 1024 + 1))
        auth_path.chmod(0o600)
    else:
        backup = auth_path.with_suffix(".regular")
        auth_path.rename(backup)
        _private_directory(auth_path)
    try:
        _assert_error_without_fd_leak(authority, lambda: authority.attest(PROFILE_ID))
    finally:
        authority.close()


@pytest.mark.parametrize(
    "field,value",
    [
        ("binding_id", "hmac-sha256:" + "0" * 64),
        ("binding_id", "sha256:" + "0" * 64),
        ("binding_id", "hmac-sha256:" + "A" * 64),
        ("provider", "openai_api"),
        ("provider", True),
        ("generation", 0),
        ("generation", -1),
        ("generation", True),
        ("generation", 2**63),
    ],
)
def test_invalid_projection_request_fails_without_fd_leak(
    tmp_path: Path, field: str, value: object
) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    binding = authority.attest(PROFILE_ID)
    values: dict[str, object] = {
        "profile_id": PROFILE_ID,
        "binding_id": binding.binding_id,
        "generation": GENERATION,
        "provider": PROVIDER,
    }
    values[field] = value
    try:
        _assert_error_without_fd_leak(
            authority,
            lambda: authority.project(**values),  # type: ignore[arg-type]
        )
    finally:
        authority.close()


def test_auth_replacement_after_attest_mismatches_without_fd_leak(
    tmp_path: Path,
) -> None:
    profiles_root, key_path, auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    binding = authority.attest(PROFILE_ID)
    old_path = auth_path.with_suffix(".old")
    auth_path.rename(old_path)
    _private_file(auth_path, REPLACEMENT_AUTH_BYTES)
    try:
        _assert_error_without_fd_leak(
            authority,
            lambda: authority.project(
                PROFILE_ID, binding.binding_id, GENERATION, PROVIDER
            ),
        )
    finally:
        authority.close()


def test_key_replacement_during_read_fails_closed_without_fd_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    initial_key = key_path.stat()
    real_pread = authority_module.os.pread
    real_metadata = authority_module._file_metadata
    replaced = False

    def metadata_with_coarse_timestamps(info, *args):
        if (info.st_dev, info.st_ino) == (initial_key.st_dev, initial_key.st_ino):
            return real_metadata(initial_key, *args)
        return real_metadata(info, *args)

    def replacing_pread(fd: int, length: int, offset: int) -> bytes:
        nonlocal replaced
        value = real_pread(fd, length, offset)
        if not replaced and os.fstat(fd).st_ino == initial_key.st_ino:
            replaced = True
            replacement_fd = os.open(key_path, os.O_WRONLY | os.O_TRUNC)
            try:
                os.write(replacement_fd, b"r" * len(KEY_BYTES))
            finally:
                os.close(replacement_fd)
        return value

    monkeypatch.setattr(authority_module, "_file_metadata", metadata_with_coarse_timestamps)
    monkeypatch.setattr(authority_module.os, "pread", replacing_pread)
    try:
        _assert_error_without_fd_leak(authority, lambda: authority.attest(PROFILE_ID))
        assert replaced
    finally:
        authority.close()


def test_auth_rename_at_final_offset_boundary_fails_closed_without_fd_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profiles_root, key_path, auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    binding = authority.attest(PROFILE_ID)
    auth_inode = auth_path.stat().st_ino
    real_lseek = authority_module.os.lseek
    renamed = False

    def renaming_lseek(fd: int, offset: int, whence: int) -> int:
        nonlocal renamed
        if not renamed and os.fstat(fd).st_ino == auth_inode:
            renamed = True
            auth_path.rename(auth_path.with_suffix(".race-old"))
            _private_file(auth_path, REPLACEMENT_AUTH_BYTES)
        return real_lseek(fd, offset, whence)

    monkeypatch.setattr(authority_module.os, "lseek", renaming_lseek)
    before = _fd_count()
    projection = None
    try:
        with pytest.raises(CredentialAuthorityError):
            projection = authority.project(
                PROFILE_ID, binding.binding_id, GENERATION, PROVIDER
            )
    finally:
        if projection is not None:
            os.close(projection.fds[0])
        authority.close()
    assert renamed
    assert _fd_count() == before - 2


def test_projection_construction_failure_is_sparse_and_closes_owned_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_fd_count = _fd_count()
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    binding = authority.attest(PROFILE_ID)
    synthetic_message = "synthetic-secret-like projection constructor failure"

    def fail_projection_construction(*_args: object) -> None:
        raise RuntimeError(synthetic_message)

    monkeypatch.setattr(
        authority_module, "CredentialProjection", fail_projection_construction
    )
    before_project = _fd_count()
    error = None
    try:
        try:
            authority.project(PROFILE_ID, binding.binding_id, GENERATION, PROVIDER)
        except Exception as caught:
            error = caught

        assert (type(error), _fd_count() - before_project) == (
            CredentialAuthorityError,
            0,
        )
        assert isinstance(error, CredentialAuthorityError)
        assert error.code == "credential_projection_failed"
        rendered = repr(error) + str(error)
        assert synthetic_message not in rendered
        assert PROFILE_ID not in rendered
        assert binding.binding_id not in rendered
        assert AUTH_BYTES.decode("ascii") not in rendered
        assert KEY_BYTES.hex() not in rendered
    finally:
        authority.close()
    assert _fd_count() == original_fd_count


def test_errors_and_binding_rendering_do_not_expose_sensitive_values(
    tmp_path: Path,
) -> None:
    profiles_root, key_path, auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    binding = authority.attest(PROFILE_ID)
    try:
        error = _assert_error_without_fd_leak(
            authority,
            lambda: authority.project(
                PROFILE_ID, "hmac-sha256:" + "0" * 64, GENERATION, PROVIDER
            ),
        )
        rendered = repr(error) + str(error) + repr(binding) + str(binding)
        assert binding.binding_id not in rendered
        assert str(profiles_root) not in rendered
        assert str(auth_path) not in rendered
        assert AUTH_BYTES.decode("ascii") not in rendered
        assert KEY_BYTES.hex() not in rendered
    finally:
        authority.close()


def test_close_is_idempotent_and_later_operations_fail_without_fd_leak(
    tmp_path: Path,
) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    before = _fd_count()
    authority = _open_authority(profiles_root, key_path)
    assert _fd_count() == before + 2
    authority.close()
    authority.close()
    assert _fd_count() == before
    _assert_error_without_fd_leak(authority, lambda: authority.attest(PROFILE_ID))
    _assert_error_without_fd_leak(
        authority,
        lambda: authority.project(
            PROFILE_ID, "hmac-sha256:" + "0" * 64, GENERATION, PROVIDER
        ),
    )


def test_authority_close_does_not_close_transferred_projection_fd(
    tmp_path: Path,
) -> None:
    profiles_root, key_path, _auth_path = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    binding = authority.attest(PROFILE_ID)
    projection = authority.project(PROFILE_ID, binding.binding_id, GENERATION, PROVIDER)
    projection_fd = projection.fds[0]
    authority.close()
    try:
        assert os.lseek(projection_fd, 0, os.SEEK_CUR) == 0
        assert hmac.compare_digest(
            _digest(os.read(projection_fd, 4096)), _digest(AUTH_BYTES)
        )
    finally:
        os.close(projection_fd)


def _openai_fixture(
    backend_id: str,
    *,
    can_refresh: bool = True,
    mode: str = "chatgpt",
    api_key: str | None = None,
) -> bytes:
    tokens = {"account_id": backend_id, "access_token": "fixture-access-token"}
    if can_refresh:
        tokens["refresh_token"] = "fixture-refresh-token"
    return json.dumps(
        {"tokens": tokens, "auth_mode": mode, "OPENAI_API_KEY": api_key}, indent=2
    ).encode()


def _add_batch_profile(profiles_root: Path, profile_id: str, auth_bytes: bytes) -> Path:
    profile = profiles_root / profile_id
    _private_directory(profile)
    home = profile / "codex-home"
    _private_directory(home)
    auth = home / "auth.json"
    _private_file(auth, auth_bytes)
    return auth


def _batch_entry(fleet_ref, profile_id, backend_id, canary):
    return authority_module._OpenAIProfileQualificationInput(
        fleet_ref, profile_id, backend_id, canary
    )


def test_missing_signing_library_fails_as_unverified(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.rsa", None)
    with pytest.raises(CredentialAuthorityError, match="credential_openai_signing_keys_unverified"):
        authority_module._OpenAIAccessTokenVerifier(-1)


def test_nested_signing_keys_fail_as_unverified(tmp_path, monkeypatch):
    import sys

    depth = sys.getrecursionlimit() + 10
    keys = tmp_path / "openai-signing-keys.json"
    _private_file(keys, b'{"keys":' + b"[" * depth + b"0" + b"]" * depth + b"}")
    file_metadata = authority_module._file_metadata
    monkeypatch.setattr(
        authority_module,
        "_file_metadata",
        lambda info, uid, gid, maximum: file_metadata(info, os.getuid(), os.getgid(), maximum),
    )

    with keys.open("rb") as descriptor:
        with pytest.raises(CredentialAuthorityError, match="credential_openai_signing_keys_unverified"):
            authority_module._OpenAIAccessTokenVerifier(descriptor.fileno())


def test_renewal_uses_the_signed_access_token_account(tmp_path, monkeypatch):
    from dataclasses import replace
    from time import time

    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    issuer = "https://auth.openai.com"
    audience = "https://api.openai.com/v1"
    metadata_claim = "https://api.openai.com/auth"
    owner_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    foreign_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(owner_key.public_key()))
    jwk.update(kid="test-openai-key", use="sig", alg="RS256")
    keys = tmp_path / "openai-signing-keys.json"
    _private_file(keys, json.dumps({"keys": [jwk]}).encode())
    actual_layout = authority_module._file_metadata

    def key_layout(info, uid, gid, maximum):
        assert (uid, gid, maximum) == (0, 0, 65536)
        return actual_layout(info, os.getuid(), os.getgid(), maximum)

    monkeypatch.setattr(authority_module, "_file_metadata", key_layout)
    with keys.open("rb") as descriptor:
        verifier = authority_module._OpenAIAccessTokenVerifier(descriptor.fileno())

    now = int(time())
    claims = {
        "iss": issuer, "aud": audience, "sub": "fixture-user", "iat": now - 1, "exp": now + 60,
        metadata_claim: {"chatgpt_account_id": "expected-account"},
    }
    entry = replace(_batch_entry("fleet-first", PROFILE_ID, "expected-account", False), access_verifier=verifier)

    def qualify(changes, signer=owner_key, **headers):
        document = json.loads(_openai_fixture("expected-account"))
        document["tokens"]["access_token"] = jwt.encode(
            claims | changes, signer, algorithm="RS256", headers={"kid": "test-openai-key", **headers},
        )
        return authority_module._qualify_openai_profile_auth(json.dumps(document).encode(), entry)

    assert qualify({})["tokens"]["account_id"] == "expected-account"
    for changed, signer, headers in (
        ({metadata_claim: {"chatgpt_account_id": "different-account"}}, owner_key, {}),
        ({"iss": "https://different-issuer.invalid"}, owner_key, {}),
        ({"aud": "https://different-audience.invalid"}, owner_key, {}),
        ({"exp": now - 1}, owner_key, {}),
        ({}, foreign_key, {}),
        ({}, owner_key, {"jku": "https://different-key-owner.invalid"}),
    ):
        with pytest.raises(CredentialAuthorityError, match="credential_openai_token_account_unverified"):
            qualify(changed, signer, **headers)


def test_queen_access_uses_only_the_bound_profile_and_cleans_up_on_process_failure(tmp_path, monkeypatch):
    profiles_root, key_path, _ = _authority_layout(tmp_path)
    source_document = json.loads(_openai_fixture("fixture-queen-gpt1"))
    source_document["last_refresh"] = "2026-12-15T05:10:00Z"
    source_document["tokens"]["id_token"] = "fixture-id-token"
    raw = json.dumps(source_document).encode()
    profile_auth = _add_batch_profile(profiles_root, "GPT1", raw)
    owner = QueenRuntimeHomeManager(root=tmp_path / "Queens", state_root=tmp_path / "state")
    home = owner.materialize(
        principal_id="queen-1", repository_id="repo", lease_id="lease", fence="fence",
        generation=1, profile_id="GPT1",
    )
    qualification = _batch_entry("5", "GPT1", "fixture-queen-gpt1", False)
    auth_file = home.codex_home / "auth.json"
    with closing(_open_authority(profiles_root, key_path)) as authority:
        binding = authority.attest("GPT1")
        with pytest.raises(CredentialAuthorityError, match="invalid_credential_qualification"):
            authority._qualify_openai_profile_batch((qualification,))
        invalid_pool = _batch_entry("5/invalid", "GPT1", "fixture-queen-gpt1", False)
        with pytest.raises(CredentialAuthorityError, match="invalid_credential_qualification"):
            with owner.lease_access(home, authority, invalid_pool, binding.binding_id):
                pytest.fail("unexpected credential lease")
        wrong_profile = _batch_entry("fleet-first", "GPT2", "fixture-queen-gpt1", False)
        with pytest.raises(QueenRuntimeError, match="queen_runtime_profile_mismatch"):
            with owner.lease_access(home, authority, wrong_profile, binding.binding_id):
                pytest.fail("unexpected credential lease")
        wrong_account = _batch_entry("fleet-first", "GPT1", "other-account", False)
        with pytest.raises(CredentialAuthorityError, match="credential_identity_mismatch"):
            with owner.lease_access(home, authority, wrong_account, binding.binding_id):
                pytest.fail("unexpected credential lease")

        with pytest.raises(RuntimeError, match="process ended"):
            with owner.lease_access(home, authority, qualification, binding.binding_id) as lease:
                assert lease.profile == binding
                assert auth_file.stat().st_mode & 0o777 == 0o400
                stage = json.loads(auth_file.read_bytes())
                assert stage["tokens"]["account_id"] == "fixture-queen-gpt1"
                assert stage["tokens"]["access_token"] == "fixture-access-token"
                assert stage["tokens"]["refresh_token"] == ""
                with pytest.raises(CredentialAuthorityError, match="credential_stage_unverified"):
                    with owner.lease_access(home, authority, qualification, binding.binding_id):
                        pytest.fail("overwrote a live credential lease")
                assert owner.release(home)["reason"] == "queen_runtime_outputs_require_preservation"
                raise RuntimeError("process ended")
        assert not list(home.codex_home.iterdir())
        link = os.link

        def link_until_interrupt(*args, **kwargs):
            link(*args, **kwargs)
            raise KeyboardInterrupt

        with monkeypatch.context() as patched:
            patched.setattr(os, "link", link_until_interrupt)
            with pytest.raises(KeyboardInterrupt):
                with owner.lease_access(home, authority, qualification, binding.binding_id):
                    pytest.fail("delivered an interrupted credential lease")
        assert not list(home.codex_home.iterdir())
        assert profile_auth.read_bytes() == raw
    assert owner.release(home)["released"]


def test_operator_qualifies_distinct_openai_profiles_using_one_raw_read_per_file(
    tmp_path, monkeypatch
):
    profiles_root, key_path, first = _authority_layout(tmp_path)
    first_document = json.loads(_openai_fixture("fixture-backend-first"))
    first_document["tokens"].update(
        login_owner_id="completed-login",
        oauth_provenance={"issuer": "https://auth.openai.com", "client_id": "fixture-client"},
    )
    first_raw = json.dumps(first_document).encode()
    second_raw = _openai_fixture(
        "fixture-backend-second", can_refresh=False, mode="oauth"
    )
    first.write_bytes(first_raw)
    second = _add_batch_profile(profiles_root, "profile.two", second_raw)
    entries = (
        _batch_entry("fleet-first", PROFILE_ID, "fixture-backend-first", True),
        _batch_entry("fleet-second", "profile.two", "fixture-backend-second", False),
    )
    authority = _open_authority(profiles_root, key_path)
    native_pread = authority_module.os.pread
    auth_inodes = {first.stat().st_ino, second.stat().st_ino}
    reads = []

    def recording_read(fd, length, offset):
        inode = os.fstat(fd).st_ino
        if inode in auth_inodes:
            reads.append(inode)
        return native_pread(fd, length, offset)

    monkeypatch.setattr(authority_module.os, "pread", recording_read)
    try:
        before = _fd_count()
        results = authority._qualify_openai_profile_batch(entries)
        assert _fd_count() == before
        assert reads == [first.stat().st_ino, second.stat().st_ino]
        assert results == (
            ("fleet-first", authority.attest(PROFILE_ID)),
            ("fleet-second", authority.attest("profile.two")),
        )
        for (_, binding), raw in zip(results, (first_raw, second_raw), strict=True):
            profile = binding.profile_id.encode()
            digest = hmac.new(
                KEY_BYTES,
                b"codex-master/codex-usage-credential-binding/v1\x00"
                + len(profile).to_bytes(2, "big")
                + profile
                + raw,
                hashlib.sha256,
            ).hexdigest()
            assert type(binding) is ProfileCredentialBinding
            assert binding.binding_id == f"hmac-sha256:{digest}"
        assert "fixture-backend" not in repr(results)
        assert "fixture-access-token" not in repr(results)
        with pytest.raises(CredentialAuthorityError, match="invalid_auth_json"):
            validate_openai_auth_json(first_raw, expected_account_id="fixture-backend-first")
    finally:
        authority.close()


@pytest.mark.parametrize(
    "metadata",
    [
        {"login_owner_id": []},
        {"oauth_provenance": {"issuer": "https://auth.openai.com"}},
        {"oauth_provenance": {"issuer": "https://auth.openai.com", "client_id": False}},
        {"unknown_login_field": "fixture-value"},
    ],
)
def test_operator_rejects_malformed_or_unknown_profile_login_metadata(tmp_path, metadata):
    profiles_root, key_path, auth = _authority_layout(tmp_path)
    document = json.loads(_openai_fixture("fixture-backend-first"))
    document["tokens"].update(metadata)
    auth.write_bytes(json.dumps(document).encode())
    authority = _open_authority(profiles_root, key_path)
    entry = _batch_entry("fleet-first", PROFILE_ID, "fixture-backend-first", True)
    try:
        with pytest.raises(CredentialAuthorityError, match="invalid_auth_json"):
            authority._qualify_openai_profile_batch((entry,))
    finally:
        authority.close()


@pytest.mark.parametrize(
    "change",
    [
        "wrong_backend",
        "duplicate_actual_backend",
        "missing_refresh",
        "blank_refresh",
        "api_mixed",
        "api_mode",
        "oauth_canary",
    ],
)
def test_operator_denies_unqualified_openai_auth_without_leaking(tmp_path, change):
    profiles_root, key_path, first = _authority_layout(tmp_path)
    first.write_bytes(_openai_fixture("fixture-backend-first"))
    second_id = (
        "fixture-backend-first"
        if change == "duplicate_actual_backend"
        else "fixture-backend-second"
    )
    raw = _openai_fixture(
        second_id,
        can_refresh=change != "missing_refresh",
        mode={"api_mode": "api", "oauth_canary": "oauth"}.get(change, "chatgpt"),
        api_key="fixture-explicit-key" if change == "api_mixed" else None,
    )
    if change == "blank_refresh":
        raw = raw.replace(b"fixture-refresh-token", b"   ")
    _add_batch_profile(profiles_root, "profile.two", raw)
    entries = (
        _batch_entry("fleet-first", PROFILE_ID, "fixture-backend-first", False),
        _batch_entry(
            "fleet-second",
            "profile.two",
            "fixture-backend-wrong"
            if change == "wrong_backend"
            else "fixture-backend-second",
            change != "api_mixed",
        ),
    )
    authority = _open_authority(profiles_root, key_path)
    try:
        error = _assert_error_without_fd_leak(
            authority, lambda: authority._qualify_openai_profile_batch(entries)
        )
        assert (
            error.code
            == {
                "wrong_backend": "credential_identity_mismatch",
                "duplicate_actual_backend": "credential_identity_mismatch",
                "missing_refresh": "credential_canary_not_refreshable",
                "blank_refresh": "credential_canary_not_refreshable",
                "api_mixed": "credential_api_key_not_qualified",
                "api_mode": "invalid_auth_json",
                "oauth_canary": "credential_canary_not_refreshable",
            }[change]
        )
        assert "fixture-backend" not in repr(error) + str(error)
        assert "fixture-access-token" not in repr(error) + str(error)
        assert "fixture-explicit-key" not in repr(error) + str(error)
    finally:
        authority.close()


@pytest.mark.parametrize(
    "defect",
    [
        "fleet",
        "profile",
        "backend",
        "ref-shape",
        "profile-shape",
        "backend-shape",
        "canary-shape",
        "batch-shape",
        "row-shape",
        "batch-limit",
        "batch-empty",
        "multiple-canaries",
    ],
)
def test_operator_rejects_ambiguous_or_malformed_batch_before_credential_read(
    tmp_path, monkeypatch, defect
):
    profiles_root, key_path, _ = _authority_layout(tmp_path)
    authority = _open_authority(profiles_root, key_path)
    first = _batch_entry("fleet-first", PROFILE_ID, "fixture-backend-first", True)
    second = _batch_entry(
        {"fleet": "fleet-first", "ref-shape": "../fleet"}.get(defect, "fleet-second"),
        {"profile": PROFILE_ID, "profile-shape": "../profile"}.get(
            defect, "profile.two"
        ),
        {"backend": "fixture-backend-first", "backend-shape": "bad identity"}.get(
            defect, "fixture-backend-second"
        ),
        1 if defect == "canary-shape" else defect == "multiple-canaries",
    )
    entries = (first, second)
    if defect == "batch-shape":
        entries = list(entries)
    elif defect == "row-shape":
        entries = (first, object())
    elif defect == "batch-limit":
        entries = (
            first,
            *(
                _batch_entry(
                    f"fleet-{index}", f"profile.{index}", f"backend-{index}", False
                )
                for index in range(64)
            ),
        )
    elif defect == "batch-empty":
        entries = ()

    def forbidden_read(*_args):
        pytest.fail("unvalidated batch attempted to read credential data")

    monkeypatch.setattr(authority_module.os, "pread", forbidden_read)
    try:
        _assert_error_without_fd_leak(
            authority, lambda: authority._qualify_openai_profile_batch(entries)
        )
    finally:
        authority.close()


def test_operator_batch_keeps_fd_pinned_until_final_auth_identity_check(
    tmp_path, monkeypatch
):
    profiles_root, key_path, auth = _authority_layout(tmp_path)
    raw = _openai_fixture("fixture-backend-first")
    auth.write_bytes(raw)
    authority = _open_authority(profiles_root, key_path)
    auth_inode = auth.stat().st_ino
    real_lseek = authority_module.os.lseek
    replaced = False

    def replace_before_recheck(fd, offset, whence):
        nonlocal replaced
        if not replaced and os.fstat(fd).st_ino == auth_inode:
            auth.rename(auth.with_suffix(".original"))
            _private_file(auth, raw)
            replaced = True
        return real_lseek(fd, offset, whence)

    monkeypatch.setattr(authority_module.os, "lseek", replace_before_recheck)
    try:
        error = _assert_error_without_fd_leak(
            authority,
            lambda: authority._qualify_openai_profile_batch(
                (
                    _batch_entry(
                        "fleet-first", PROFILE_ID, "fixture-backend-first", True
                    ),
                )
            ),
        )
        assert replaced and error.code == "credential_layout_drifted"
    finally:
        authority.close()


def test_operator_qualification_keeps_public_binding_and_admin_ingress_contracts(
    tmp_path,
):
    profiles_root, key_path, auth = _authority_layout(tmp_path)
    mixed = _openai_fixture(
        "fixture-backend-first", can_refresh=False, api_key="fixture-explicit-key"
    )
    auth.write_bytes(mixed)
    authority = _open_authority(profiles_root, key_path)
    try:
        assert validate_openai_auth_json(
            mixed, expected_account_id="fixture-backend-first"
        )
        binding = authority.attest(PROFILE_ID)
        fd = authority.project(
            PROFILE_ID, binding.binding_id, GENERATION, PROVIDER
        ).fds[0]
        try:
            assert os.read(fd, len(mixed)) == mixed
        finally:
            os.close(fd)
        _assert_error_without_fd_leak(
            authority,
            lambda: authority._qualify_openai_profile_batch(
                (
                    _batch_entry(
                        "fleet-first", PROFILE_ID, "fixture-backend-first", True
                    ),
                )
            ),
        )
    finally:
        authority.close()


def test_read_only_operator_batch_may_omit_active_canary(tmp_path):
    profiles_root, key_path, auth = _authority_layout(tmp_path)
    auth.write_bytes(_openai_fixture("fixture-backend-first", can_refresh=False))
    authority = _open_authority(profiles_root, key_path)
    try:
        assert authority._qualify_openai_profile_batch(
            (_batch_entry("fleet-first", PROFILE_ID, "fixture-backend-first", False),)
        ) == (("fleet-first", authority.attest(PROFILE_ID)),)
    finally:
        authority.close()


def test_v1_auth_stage_requires_gpt1_and_exact_pinned_source_and_destination(
    tmp_path, monkeypatch
):
    profiles_root, key_path, _ = _authority_layout(tmp_path)
    source_document = json.loads(_openai_fixture("fixture-backend-first"))
    source_document["last_refresh"] = "2026-12-12T20:20:00Z"
    source_document["tokens"].update(
        id_token="fixture-id-token",
        login_owner_id="completed-login",
        oauth_provenance={"issuer": "https://auth.openai.com", "client_id": "fixture-client"},
    )
    raw = json.dumps(source_document).encode()
    source = _add_batch_profile(profiles_root, "GPT1", raw)
    worker_source = _add_batch_profile(profiles_root, "GPT2", raw)
    authority = _open_authority(profiles_root, key_path)
    stage = tmp_path / "stage"
    _private_directory(stage)
    stage_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    metadata = os.fstat(stage_fd)
    identity = authority_module.DirectoryIdentity(
        metadata.st_dev, metadata.st_ino, metadata.st_mode
    )
    backing_id = authority_module._STATE_DIRECTORY_BACKING_ID
    directory_metadata = authority_module._directory_metadata
    write_file_at = authority_module.LocalFleetHomeV2Filesystem.lease_written_file_at

    def directory_with_test_backing_ids(value, uid, gid):
        if (value.st_dev, value.st_ino) == (identity.dev, identity.ino):
            assert (uid, gid) == (backing_id, backing_id)
            return directory_metadata(value, metadata.st_uid, metadata.st_gid)
        return directory_metadata(value, uid, gid)

    def write_with_test_backing_ids(filesystem, parent, name, data, mode, uid, gid):
        assert (uid, gid) == (backing_id, backing_id)
        return write_file_at(
            filesystem, parent, name, data, mode, metadata.st_uid, metadata.st_gid
        )

    monkeypatch.setattr(
        authority_module, "_directory_metadata", directory_with_test_backing_ids
    )
    monkeypatch.setattr(
        authority_module.LocalFleetHomeV2Filesystem,
        "lease_written_file_at",
        write_with_test_backing_ids,
    )
    monkeypatch.setattr(authority_module.os, "geteuid", lambda: 0)
    entry = _batch_entry("fleet-first", "GPT1", "fixture-backend-first", True)
    expected = authority.attest("GPT1")
    projected = stage / "auth.json"
    mcs_pair = "c17,c83"
    labels = {}

    def test_auth_getxattr(fd, key):
        assert key == "security.selinux"
        status = os.fstat(fd)
        return labels[(status.st_dev, status.st_ino)]

    def test_auth_setxattr(fd, key, value):
        assert key == "security.selinux"
        status = os.fstat(fd)
        labels[status.st_dev, status.st_ino] = value

    monkeypatch.setattr(authority_module.os, "getxattr", test_auth_getxattr)
    monkeypatch.setattr(authority_module.os, "setxattr", test_auth_setxattr)
    try:
        with pytest.raises(
            CredentialAuthorityError, match="invalid_credential_qualification"
        ):
            authority.materialize_v1_canary_auth(
                _batch_entry("fleet-first", PROFILE_ID, "fixture-backend-first", True),
                expected.binding_id,
                stage_fd,
                identity,
                mcs_pair=mcs_pair,
            )
        with pytest.raises(
            CredentialAuthorityError, match="invalid_credential_qualification"
        ):
            authority.materialize_v1_canary_auth(
                entry, expected.binding_id, stage_fd, identity, mcs_pair="s0"
            )
        with pytest.raises(
            CredentialAuthorityError, match="credential_stage_unverified"
        ):
            authority.materialize_v1_canary_auth(
                entry,
                expected.binding_id,
                stage_fd,
                authority_module.DirectoryIdentity(
                    metadata.st_dev, metadata.st_ino + 1, metadata.st_mode
                ),
                mcs_pair=mcs_pair,
            )
        with pytest.raises(
            CredentialAuthorityError, match="credential_binding_mismatch"
        ):
            authority.materialize_v1_canary_auth(
                entry, "hmac-sha256:" + "0" * 64, stage_fd, identity, mcs_pair=mcs_pair
            )
        aliased = json.loads(raw)
        aliased["tokens"]["id_token"] = aliased["tokens"]["refresh_token"]
        source.write_bytes(json.dumps(aliased).encode())
        with pytest.raises(
            CredentialAuthorityError, match="credential_canary_refresh_token_aliased"
        ):
            authority.materialize_v1_canary_auth(
                entry,
                authority.attest("GPT1").binding_id,
                stage_fd,
                identity,
                mcs_pair=mcs_pair,
            )
        source.write_bytes(raw)
        assert not projected.exists()

        foreign = tmp_path / "foreign"
        _private_directory(foreign)
        foreign_fd = os.open(foreign, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        original_fd = os.dup(stage_fd)
        bind_source = CodexUsageCredentialAuthority._binding_and_fd

        def reassign_borrowed_descriptor(owner, profile):
            binding_and_fd = bind_source(owner, profile)
            os.dup2(foreign_fd, stage_fd)
            return binding_and_fd

        try:
            with monkeypatch.context() as descriptor_race:
                descriptor_race.setattr(
                    CodexUsageCredentialAuthority,
                    "_binding_and_fd",
                    reassign_borrowed_descriptor,
                )
                staged = authority.materialize_v1_canary_auth(
                    entry, expected.binding_id, stage_fd, identity, mcs_pair=mcs_pair
                )
                assert staged.profile == expected
                assert staged.home == identity
                assert staged.mcs_pair == mcs_pair
                assert (
                    staged.auth_sha256
                    == hashlib.sha256(projected.read_bytes()).hexdigest()
                )
                assert (
                    staged.account_sha256
                    == hashlib.sha256(b"fixture-backend-first").hexdigest()
                )
        finally:
            os.dup2(original_fd, stage_fd)
            os.close(original_fd)
            os.close(foreign_fd)
        assert not (foreign / "auth.json").exists()
        projected_metadata = projected.stat()
        assert projected_metadata.st_mode & 0o777 == 0o400
        assert labels[projected_metadata.st_dev, projected_metadata.st_ino] == (
            b"system_u:object_r:the_hive_v1_gpt1_auth_t:s0:c17,c83\0"
        )
        assert (projected_metadata.st_uid, projected_metadata.st_gid) == (
            metadata.st_uid,
            metadata.st_gid,
        )
        assert source.read_bytes() == raw
        source_document["tokens"]["refresh_token"] = ""
        del source_document["tokens"]["login_owner_id"]
        del source_document["tokens"]["oauth_provenance"]
        assert json.loads(projected.read_bytes()) == source_document
        with pytest.raises(
            CredentialAuthorityError, match="credential_stage_unverified"
        ):
            authority.materialize_v1_canary_auth(
                entry, expected.binding_id, stage_fd, identity, mcs_pair=mcs_pair
            )
        assert projected.stat().st_ino == projected_metadata.st_ino

        projected.unlink()
        worker_profile = authority.attest("GPT2")
        worker_entry = _batch_entry("fleet-worker", "GPT2", "fixture-backend-first", False)
        with pytest.raises(
            CredentialAuthorityError, match="invalid_credential_qualification"
        ):
            authority._materialize_worker_auth(
                worker_entry, expected, stage_fd, identity, mcs_pair=mcs_pair,
            )
        assert not projected.exists()
        staged_worker = authority._materialize_worker_auth(
            worker_entry, worker_profile, stage_fd, identity, mcs_pair=mcs_pair,
        )
        assert staged_worker.profile == worker_profile
        assert staged_worker.home == identity
        assert json.loads(projected.read_bytes()) == source_document
        assert worker_source.read_bytes() == raw
        projected.unlink()

        displaced = stage / "displaced"
        sync_directory = authority_module.LocalFleetHomeV2Filesystem.fsync_directory

        def reassign_named_file(parent):
            projected.rename(displaced)
            _private_file(projected, b"foreign fixture")
            sync_directory(parent)

        with monkeypatch.context() as file_race:
            file_race.setattr(
                authority_module.LocalFleetHomeV2Filesystem,
                "fsync_directory",
                staticmethod(reassign_named_file),
            )
            with pytest.raises(
                CredentialAuthorityError, match="credential_stage_unverified"
            ):
                authority.materialize_v1_canary_auth(
                    entry, expected.binding_id, stage_fd, identity, mcs_pair=mcs_pair
                )
        assert projected.read_bytes() == b"foreign fixture"
        assert json.loads(displaced.read_bytes()) == source_document
    finally:
        os.close(stage_fd)
        authority.close()


def test_operator_requires_exact_credential_authority():
    class Subclass(CodexUsageCredentialAuthority):
        pass

    unsupported = object.__new__(Subclass)
    entries = (_batch_entry("fleet-first", PROFILE_ID, "fixture-backend-first", False),)
    with pytest.raises(
        CredentialAuthorityError, match="invalid_credential_qualification"
    ):
        unsupported._qualify_openai_profile_batch(entries)


def test_operator_accepts_the_maximum_number_of_distinct_fleet_accounts(tmp_path):
    profiles_root, key_path, auth = _authority_layout(tmp_path)
    auth.write_bytes(_openai_fixture("fixture-backend-first"))
    entries = [_batch_entry("fleet-first", PROFILE_ID, "fixture-backend-first", True)]
    for index in range(63):
        profile_id = f"profile.{index}"
        backend_id = f"fixture-backend-{index}"
        _add_batch_profile(
            profiles_root, profile_id, _openai_fixture(backend_id, can_refresh=False)
        )
        entries.append(_batch_entry(f"fleet-{index}", profile_id, backend_id, False))
    authority = _open_authority(profiles_root, key_path)
    try:
        before = _fd_count()
        results = authority._qualify_openai_profile_batch(tuple(entries))
        assert _fd_count() == before
        assert tuple(ref for ref, _ in results) == tuple(
            entry.fleet_account_ref for entry in entries
        )
    finally:
        authority.close()
