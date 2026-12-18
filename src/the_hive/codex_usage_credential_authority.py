"""FD-pinned credential authority for Codex Usage profiles."""

from __future__ import annotations

from base64 import b64decode
from collections.abc import Iterator
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from threading import RLock
from time import time
from typing import NoReturn

from the_hive.fleet_home_broker_protocol import (
    DirectoryIdentity,
    MAX_CHPB_GENERATION,
    agent_unit_name_for_mcs,
)
from the_hive.fleet_home_broker_runtime import CredentialProjection
from the_hive.fleet_home_v2_cutover import (
    FleetHomeV2CutoverError,
    LocalFleetHomeV2Filesystem,
)
from the_hive.fleet_registry import MAX_ACCOUNTS, _ACCOUNT_ID_RE as _FLEET_ACCOUNT_ID_RE
from the_hive.usage_snapshot import AUTHORITY_POOL_ID_RE


MAX_AUTH_BYTES = 1024 * 1024
MAX_BINDING_KEY_BYTES = 1024 * 1024

_BINDING_DOMAIN = b"codex-master/codex-usage-credential-binding/v1\x00"
_PROFILE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_BINDING_ID_RE = re.compile(r"hmac-sha256:[0-9a-f]{64}\Z")
_PROVIDER = "openai_chatgpt"
_STATE_DIRECTORY_BACKING_ID = 65534
_AUTH_FIELDS = frozenset({"OPENAI_API_KEY", "auth_mode", "last_refresh", "tokens"})
_TOKEN_FIELDS = frozenset({"access_token", "account_id", "id_token", "refresh_token"})
_PROFILE_LOGIN_FIELDS = frozenset({"login_owner_id", "oauth_provenance"})
_ACCOUNT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}\Z")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
_OPENAI_TOKEN_ISSUER = "https://auth.openai.com"
_OPENAI_TOKEN_AUDIENCE = "https://api.openai.com/v1"
_OPENAI_TOKEN_AUTH_CLAIM = "https://api.openai.com/auth"


class CredentialAuthorityError(ValueError):
    """Sparse failure at the credential authority trust boundary."""

    __slots__ = ("code",)

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ProfileCredentialBinding:
    profile_id: str
    binding_id: str

    def __repr__(self) -> str:
        return "ProfileCredentialBinding(<redacted>)"

    def __str__(self) -> str:
        return repr(self)


@dataclass(frozen=True, slots=True, repr=False)
class _StagedV1CanaryAuth:
    """The owner-attested access-only auth already written into this Home."""

    profile: ProfileCredentialBinding
    home: DirectoryIdentity
    mcs_pair: str
    auth_sha256: str
    account_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class QueenAccessLease:
    profile: ProfileCredentialBinding
    home: DirectoryIdentity
    auth_fingerprint: tuple[int, ...]


@dataclass(frozen=True, slots=True, repr=False)
class _OpenAIProfileQualificationInput:
    """One immutable mapping confirmed by the operator's trusted owner."""

    fleet_account_ref: str
    profile_id: str
    expected_backend_account_id: str
    active_canary: bool
    access_verifier: _OpenAIAccessTokenVerifier | None = None


class _OpenAIAccessTokenVerifier:
    """Verify signed OpenAI account claims with the Root owner's public keys."""

    def __init__(self, jwks_fd: int) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

            metadata = _file_metadata(os.fstat(jwks_fd), 0, 0, 65536)
            raw = os.pread(jwks_fd, metadata[6] + 1, 0)
            if len(raw) != metadata[6] or _file_metadata(os.fstat(jwks_fd), 0, 0, 65536) != metadata:
                raise ValueError
            document = json.loads(raw, object_pairs_hook=_json_object)
            entries = document["keys"]
            if set(document) != {"keys"} or type(entries) is not list or not 1 <= len(entries) <= 32:
                raise ValueError
            keys = {}
            for entry in entries:
                kid = entry["kid"]
                if (
                    not isinstance(kid, str) or not kid or kid in keys
                    or (entry["kty"], entry["alg"], entry["use"]) != ("RSA", "RS256", "sig")
                ):
                    raise ValueError
                public = RSAPublicNumbers(*(
                    int.from_bytes(_decode_base64url(entry[name]), "big") for name in ("e", "n")
                )).public_key()
                if public.key_size < 2048:
                    raise ValueError
                keys[kid] = public
        except (ImportError, KeyError, OSError, RecursionError, TypeError, ValueError):
            _fail("credential_openai_signing_keys_unverified")
        self._keys = keys

    def verify(self, token: str, expected_backend_account_id: str) -> None:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        try:
            encoded_header, encoded_claims, encoded_signature = token.split(".")
            header = json.loads(_decode_base64url(encoded_header), object_pairs_hook=_json_object)
            if header.get("alg") != "RS256" or header.keys() & {"crit", "jku", "jwk", "x5u", "x5c"}:
                raise ValueError
            key = self._keys[header["kid"]]
            key.verify(
                _decode_base64url(encoded_signature), f"{encoded_header}.{encoded_claims}".encode("ascii"),
                padding.PKCS1v15(), hashes.SHA256(),
            )
            claims = json.loads(_decode_base64url(encoded_claims), object_pairs_hook=_json_object)
            issued, expires = claims["iat"], claims["exp"]
            not_before = claims.get("nbf", issued)
            now = time()
            account = claims[_OPENAI_TOKEN_AUTH_CLAIM]["chatgpt_account_id"]
            if (
                claims["iss"] != _OPENAI_TOKEN_ISSUER
                or claims["aud"] not in (_OPENAI_TOKEN_AUDIENCE, [_OPENAI_TOKEN_AUDIENCE])
                or not isinstance(claims["sub"], str) or not claims["sub"]
                or any(type(value) is not int for value in (issued, not_before, expires))
                or not (issued <= now < expires and not_before <= now)
                or not isinstance(account, str) or not hmac.compare_digest(account, expected_backend_account_id)
            ):
                raise ValueError
        except (AttributeError, InvalidSignature, KeyError, TypeError, ValueError):
            _fail("credential_openai_token_account_unverified")


def _decode_base64url(value: str) -> bytes:
    if re.fullmatch(r"[A-Za-z0-9_-]+", value) is None:
        raise ValueError
    return b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def _fail(code: str) -> NoReturn:
    raise CredentialAuthorityError(code) from None


def _queen_auth_identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _unlink_queen_auth(parent: int, credential: int, name: str, *, require_match: bool = True) -> None:
    try:
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    if _queen_auth_identity(current) != _queen_auth_identity(os.fstat(credential)):
        if require_match:
            _fail("credential_stage_unverified")
        return
    os.unlink(name, dir_fd=parent)


def _remove_queen_auth(
    parent: int | None, credential: int | None, temporary: str, installed: bool,
) -> None:
    if parent is None or credential is None:
        return
    try:
        _unlink_queen_auth(parent, credential, "auth.json", require_match=installed)
    finally:
        _unlink_queen_auth(parent, credential, temporary)
        os.fsync(parent)


def _v1_gpt1_auth_context(mcs_pair: str) -> bytes:
    agent_unit_name_for_mcs(mcs_pair)
    return f"system_u:object_r:the_hive_v1_gpt1_auth_t:s0:{mcs_pair}".encode("ascii")


def _has_v1_gpt1_auth_context(descriptor: int, mcs_pair: str) -> bool:
    return os.getxattr(descriptor, "security.selinux").rstrip(
        b"\0"
    ) == _v1_gpt1_auth_context(mcs_pair)


def _fd(value: object) -> int:
    if type(value) is not int or value < 0:
        _fail("invalid_authority_configuration")
    return value


def _owner(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 2**32 - 1:
        _fail("invalid_authority_configuration")
    return value


def _profile_id(value: object) -> str:
    if type(value) is not str or _PROFILE_ID_RE.fullmatch(value) is None:
        _fail("invalid_profile_id")
    return value


def _binding_id(value: object) -> str:
    if type(value) is not str or _BINDING_ID_RE.fullmatch(value) is None:
        _fail("invalid_credential_binding")
    return value


def _generation(value: object) -> int:
    if type(value) is not int or not 1 <= value <= MAX_CHPB_GENERATION:
        _fail("invalid_projection_request")
    return value


def _provider(value: object) -> str:
    if type(value) is not str or value != _PROVIDER:
        _fail("invalid_projection_request")
    return value


def _metadata(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_uid,
        value.st_gid,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _directory_metadata(value: os.stat_result, uid: int, gid: int) -> tuple[int, ...]:
    if (
        not stat.S_ISDIR(value.st_mode)
        or stat.S_IMODE(value.st_mode) != 0o700
        or value.st_uid != uid
        or value.st_gid != gid
    ):
        _fail("unsafe_credential_layout")
    return _metadata(value)


def _file_metadata(
    value: os.stat_result,
    uid: int,
    gid: int,
    maximum: int,
) -> tuple[int, ...]:
    if (
        not stat.S_ISREG(value.st_mode)
        or stat.S_IMODE(value.st_mode) != 0o600
        or value.st_uid != uid
        or value.st_gid != gid
        or value.st_nlink != 1
        or not 1 <= value.st_size <= maximum
    ):
        _fail("unsafe_credential_layout")
    return _metadata(value)


def _close(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail("invalid_auth_json")
        result[key] = value
    return result


def _reject_json_number(_value: str) -> NoReturn:
    _fail("invalid_auth_json")


def _auth_text(value: object, *, maximum: int) -> str:
    if type(value) is not str or not value:
        _fail("invalid_auth_json")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        _fail("invalid_auth_json")
    if len(encoded) > maximum or any(
        ord(character) < 32 or ord(character) == 127 for character in value
    ):
        _fail("invalid_auth_json")
    return value


def validate_openai_auth_json(
    value: bytes | bytearray, *, expected_account_id: str
) -> bytes:
    """Validate account identity and return bounded canonical credential JSON."""

    return _validate_openai_auth_json(
        value, expected_account_id=expected_account_id, profile_source=False
    )


def _validate_profile_login_metadata(tokens: dict[str, object]) -> None:
    login_owner = tokens.pop("login_owner_id", None)
    if login_owner is not None:
        _auth_text(login_owner, maximum=256)
    provenance = tokens.pop("oauth_provenance", None)
    if provenance is not None:
        if type(provenance) is not dict or set(provenance) != {"issuer", "client_id"}:
            _fail("invalid_auth_json")
        _auth_text(provenance["issuer"], maximum=512)
        _auth_text(provenance["client_id"], maximum=256)


def _validate_openai_auth_json(
    value: bytes | bytearray, *, expected_account_id: str, profile_source: bool
) -> bytes:
    if (
        type(value) not in {bytes, bytearray}
        or not 1 <= len(value) <= MAX_AUTH_BYTES
        or type(expected_account_id) is not str
        or _ACCOUNT_ID_RE.fullmatch(expected_account_id) is None
    ):
        _fail("invalid_auth_json")
    try:
        document = json.loads(
            value.decode("utf-8"),
            object_pairs_hook=_json_object,
            parse_constant=_reject_json_number,
            parse_float=_reject_json_number,
            parse_int=_reject_json_number,
        )
    except CredentialAuthorityError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        _fail("invalid_auth_json")
    if (
        type(document) is not dict
        or not {"auth_mode", "tokens"}.issubset(document)
        or not set(document).issubset(_AUTH_FIELDS)
        or document["auth_mode"] not in {"chatgpt", "oauth"}
        or type(document["tokens"]) is not dict
    ):
        _fail("invalid_auth_json")
    tokens = document["tokens"]
    allowed_tokens = _TOKEN_FIELDS | _PROFILE_LOGIN_FIELDS if profile_source else _TOKEN_FIELDS
    if not {"access_token", "account_id"}.issubset(tokens) or not set(tokens) <= allowed_tokens:
        _fail("invalid_auth_json")
    if profile_source:
        _validate_profile_login_metadata(tokens)
    account_id = _auth_text(tokens["account_id"], maximum=256)
    if _ACCOUNT_ID_RE.fullmatch(account_id) is None:
        _fail("invalid_auth_json")
    _auth_text(tokens["access_token"], maximum=MAX_AUTH_BYTES)
    for name in ("id_token", "refresh_token"):
        if name in tokens:
            _auth_text(tokens[name], maximum=MAX_AUTH_BYTES)
    if "last_refresh" in document:
        _auth_text(document["last_refresh"], maximum=128)
    api_key = document.get("OPENAI_API_KEY")
    if api_key is not None:
        _auth_text(api_key, maximum=MAX_AUTH_BYTES)
    if not hmac.compare_digest(account_id, expected_account_id):
        _fail("credential_identity_mismatch")
    canonical = (
        json.dumps(
            document,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("ascii")
    if len(canonical) > MAX_AUTH_BYTES:
        _fail("invalid_auth_json")
    return canonical


def _validate_openai_profile_batch(
    entries: tuple[_OpenAIProfileQualificationInput, ...],
    *,
    account_ref_pattern: re.Pattern[str] = _FLEET_ACCOUNT_ID_RE,
) -> None:
    if type(entries) is not tuple or not 1 <= len(entries) <= MAX_ACCOUNTS:
        _fail("invalid_credential_qualification")

    fleet_refs: set[str] = set()
    profile_ids: set[str] = set()
    backend_ids: set[str] = set()
    has_active_canary = False
    for entry in entries:
        if (
            type(entry) is not _OpenAIProfileQualificationInput
            or type(entry.fleet_account_ref) is not str
            or account_ref_pattern.fullmatch(entry.fleet_account_ref) is None
            or type(entry.expected_backend_account_id) is not str
            or _ACCOUNT_ID_RE.fullmatch(entry.expected_backend_account_id) is None
            or type(entry.active_canary) is not bool
            or (entry.access_verifier is not None and type(entry.access_verifier) is not _OpenAIAccessTokenVerifier)
        ):
            _fail("invalid_credential_qualification")
        profile_id = _profile_id(entry.profile_id)
        if (
            entry.fleet_account_ref in fleet_refs
            or profile_id in profile_ids
            or entry.expected_backend_account_id in backend_ids
            or (has_active_canary and entry.active_canary)
        ):
            _fail("ambiguous_credential_qualification")
        fleet_refs.add(entry.fleet_account_ref)
        profile_ids.add(profile_id)
        backend_ids.add(entry.expected_backend_account_id)
        has_active_canary = has_active_canary or entry.active_canary


def _qualify_openai_profile_auth(
    auth_bytes: bytes, entry: _OpenAIProfileQualificationInput
) -> dict[str, object]:
    # Keep Codex's login metadata with its profile owner. The HMAC still binds
    # the complete, untouched bytes from the profile descriptor.
    document = json.loads(
        _validate_openai_auth_json(
            auth_bytes, expected_account_id=entry.expected_backend_account_id,
            profile_source=True,
        )
    )
    if document.get("OPENAI_API_KEY") is not None:
        _fail("credential_api_key_not_qualified")
    if entry.active_canary and (
        document["auth_mode"] != "chatgpt"
        or not document["tokens"].get("refresh_token", "").strip()
    ):
        _fail("credential_canary_not_refreshable")
    if entry.access_verifier is not None:
        entry.access_verifier.verify(document["tokens"]["access_token"], entry.expected_backend_account_id)
    return document


class CodexUsageCredentialAuthority:
    """Bind and project one canonical profile from already-open trusted FDs."""

    __slots__ = (
        "_binding_key_fd",
        "_closed",
        "_expected_gid",
        "_expected_uid",
        "_lock",
        "_profiles_root_fd",
        "_profiles_root_metadata",
    )

    def __init__(
        self,
        profiles_root_fd: int,
        binding_key_fd: int,
        *,
        expected_uid: int,
        expected_gid: int,
    ) -> None:
        profiles_root_fd = _fd(profiles_root_fd)
        binding_key_fd = _fd(binding_key_fd)
        expected_uid = _owner(expected_uid)
        expected_gid = _owner(expected_gid)
        root_copy = None
        key_copy = None
        try:
            root_copy = os.dup(profiles_root_fd)
            key_copy = os.dup(binding_key_fd)
            os.set_inheritable(root_copy, False)
            os.set_inheritable(key_copy, False)
            root_metadata = _directory_metadata(
                os.fstat(root_copy), expected_uid, expected_gid
            )
            _file_metadata(
                os.fstat(key_copy),
                expected_uid,
                expected_gid,
                MAX_BINDING_KEY_BYTES,
            )
        except CredentialAuthorityError:
            _close(key_copy)
            _close(root_copy)
            raise
        except Exception:
            _close(key_copy)
            _close(root_copy)
            _fail("invalid_authority_configuration")
        self._profiles_root_fd = root_copy
        self._binding_key_fd = key_copy
        self._expected_uid = expected_uid
        self._expected_gid = expected_gid
        self._profiles_root_metadata = root_metadata
        self._closed = False
        self._lock = RLock()

    def _require_open(self) -> None:
        if self._closed:
            _fail("credential_authority_closed")

    def _validate_root(self) -> None:
        observed = _directory_metadata(
            os.fstat(self._profiles_root_fd),
            self._expected_uid,
            self._expected_gid,
        )
        if observed != self._profiles_root_metadata:
            _fail("credential_layout_drifted")

    def _open_directory(self, parent_fd: int, name: str) -> tuple[int, tuple[int, ...]]:
        try:
            fd = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent_fd)
        except Exception:
            _fail("credential_unavailable")
        try:
            observed = _directory_metadata(
                os.fstat(fd), self._expected_uid, self._expected_gid
            )
            named = _directory_metadata(
                os.stat(name, dir_fd=parent_fd, follow_symlinks=False),
                self._expected_uid,
                self._expected_gid,
            )
            if named != observed:
                _fail("credential_layout_drifted")
            return fd, observed
        except CredentialAuthorityError:
            _close(fd)
            raise
        except Exception:
            _close(fd)
            _fail("credential_unavailable")

    def _read_key(self) -> bytes:
        try:
            before = _file_metadata(
                os.fstat(self._binding_key_fd),
                self._expected_uid,
                self._expected_gid,
                MAX_BINDING_KEY_BYTES,
            )
            value = os.pread(self._binding_key_fd, MAX_BINDING_KEY_BYTES + 1, 0)
            # A same-size rewrite can share the previous file timestamps.
            confirmed = os.pread(self._binding_key_fd, MAX_BINDING_KEY_BYTES + 1, 0)
            after = _file_metadata(
                os.fstat(self._binding_key_fd),
                self._expected_uid,
                self._expected_gid,
                MAX_BINDING_KEY_BYTES,
            )
        except CredentialAuthorityError:
            raise
        except Exception:
            _fail("credential_unavailable")
        if (
            before != after
            or len(value) != before[6]
            or not hmac.compare_digest(value, confirmed)
        ):
            _fail("credential_layout_drifted")
        return value

    def _binding_and_fd(
        self,
        profile_id: str,
        *,
        qualification: _OpenAIProfileQualificationInput | None = None,
    ) -> tuple[str, int]:
        profile_fd = None
        home_fd = None
        auth_fd = None
        try:
            self._validate_root()
            profile_fd, profile_metadata = self._open_directory(
                self._profiles_root_fd, profile_id
            )
            home_fd, home_metadata = self._open_directory(profile_fd, "codex-home")
            try:
                auth_fd = os.open("auth.json", _FILE_FLAGS, dir_fd=home_fd)
            except Exception:
                _fail("credential_unavailable")
            auth_metadata = _file_metadata(
                os.fstat(auth_fd),
                self._expected_uid,
                self._expected_gid,
                MAX_AUTH_BYTES,
            )
            auth_bytes = os.pread(auth_fd, MAX_AUTH_BYTES + 1, 0)
            if len(auth_bytes) != auth_metadata[6]:
                _fail("credential_layout_drifted")
            if qualification is not None:
                _qualify_openai_profile_auth(auth_bytes, qualification)
            binding_id = self._current_binding_id(profile_id, auth_bytes)

            os.lseek(auth_fd, 0, os.SEEK_SET)
            self._validate_root()
            if (
                _directory_metadata(
                    os.fstat(profile_fd), self._expected_uid, self._expected_gid
                )
                != profile_metadata
                or _directory_metadata(
                    os.stat(
                        profile_id,
                        dir_fd=self._profiles_root_fd,
                        follow_symlinks=False,
                    ),
                    self._expected_uid,
                    self._expected_gid,
                )
                != profile_metadata
            ):
                _fail("credential_layout_drifted")
            if (
                _directory_metadata(
                    os.fstat(home_fd), self._expected_uid, self._expected_gid
                )
                != home_metadata
                or _directory_metadata(
                    os.stat("codex-home", dir_fd=profile_fd, follow_symlinks=False),
                    self._expected_uid,
                    self._expected_gid,
                )
                != home_metadata
            ):
                _fail("credential_layout_drifted")
            if (
                _file_metadata(
                    os.fstat(auth_fd),
                    self._expected_uid,
                    self._expected_gid,
                    MAX_AUTH_BYTES,
                )
                != auth_metadata
                or _file_metadata(
                    os.stat("auth.json", dir_fd=home_fd, follow_symlinks=False),
                    self._expected_uid,
                    self._expected_gid,
                    MAX_AUTH_BYTES,
                )
                != auth_metadata
            ):
                _fail("credential_layout_drifted")
            result_fd = auth_fd
            auth_fd = None
            return binding_id, result_fd
        except CredentialAuthorityError:
            raise
        except Exception:
            _fail("credential_unavailable")
        finally:
            _close(auth_fd)
            _close(home_fd)
            _close(profile_fd)

    def _current_binding_id(self, profile_id: str, auth_bytes: bytes) -> str:
        profile = profile_id.encode("ascii")
        digest = hmac.new(
            self._read_key(),
            _BINDING_DOMAIN + len(profile).to_bytes(2, "big") + profile + auth_bytes,
            hashlib.sha256,
        ).hexdigest()
        return f"hmac-sha256:{digest}"

    def _qualify_openai_profile_batch(
        self, entries: tuple[_OpenAIProfileQualificationInput, ...]
    ) -> tuple[tuple[str, ProfileCredentialBinding], ...]:
        """Qualify the owner's fixed mapping and return ordinary bindings only."""

        if type(self) is not CodexUsageCredentialAuthority:
            _fail("invalid_credential_qualification")
        _validate_openai_profile_batch(entries)
        with self._lock:
            self._require_open()
            results = []
            for entry in entries:
                binding_id, auth_fd = self._binding_and_fd(
                    entry.profile_id, qualification=entry
                )
                _close(auth_fd)
                results.append(
                    (
                        entry.fleet_account_ref,
                        ProfileCredentialBinding(entry.profile_id, binding_id),
                    )
                )
            return tuple(results)

    def attest(self, profile_id: str) -> ProfileCredentialBinding:
        with self._lock:
            self._require_open()
            profile_id = _profile_id(profile_id)
            binding_id, auth_fd = self._binding_and_fd(profile_id)
            _close(auth_fd)
            return ProfileCredentialBinding(profile_id, binding_id)

    def project(
        self,
        profile_id: str,
        binding_id: str,
        generation: int,
        provider: str,
    ) -> CredentialProjection:
        with self._lock:
            self._require_open()
            profile_id = _profile_id(profile_id)
            binding_id = _binding_id(binding_id)
            generation = _generation(generation)
            provider = _provider(provider)
            observed_binding, auth_fd = self._binding_and_fd(profile_id)
            if not hmac.compare_digest(observed_binding, binding_id):
                _close(auth_fd)
                _fail("credential_binding_mismatch")
            try:
                projection = CredentialProjection(
                    profile_id,
                    binding_id,
                    generation,
                    provider,
                    (auth_fd,),
                )
            except Exception:
                _close(auth_fd)
                _fail("credential_projection_failed")
            return projection

    def materialize_v1_canary_auth(
        self,
        qualification: _OpenAIProfileQualificationInput,
        expected_binding: str,
        home_fd: int,
        home_identity: DirectoryIdentity,
        *,
        mcs_pair: str,
    ) -> _StagedV1CanaryAuth:
        """Stage GPT1 access without refresh authority in the caller's exclusive Home stage."""
        _validate_openai_profile_batch((qualification,))
        if qualification.profile_id != "GPT1" or qualification.active_canary is not True:
            _fail("invalid_credential_qualification")
        return self._materialize_managed_auth(
            qualification, expected_binding, home_fd, home_identity, mcs_pair=mcs_pair,
        )

    def _materialize_worker_auth(
        self,
        qualification: _OpenAIProfileQualificationInput,
        profile: ProfileCredentialBinding,
        home_fd: int,
        home_identity: DirectoryIdentity,
        *,
        mcs_pair: str,
    ) -> _StagedV1CanaryAuth:
        """Stage access for the profile selected by the Worker account owner."""
        _validate_openai_profile_batch((qualification,))
        if (
            type(profile) is not ProfileCredentialBinding
            or qualification.profile_id != profile.profile_id
        ):
            _fail("invalid_credential_qualification")
        return self._materialize_managed_auth(
            qualification, profile.binding_id, home_fd, home_identity, mcs_pair=mcs_pair,
        )

    def _materialize_managed_auth(
        self,
        qualification: _OpenAIProfileQualificationInput,
        expected_binding: str,
        home_fd: int,
        home_identity: DirectoryIdentity,
        *,
        mcs_pair: str,
    ) -> _StagedV1CanaryAuth:
        expected_binding = _binding_id(expected_binding)
        if (
            type(self) is not CodexUsageCredentialAuthority
            or os.geteuid() != 0
            or type(home_identity) is not DirectoryIdentity
        ):
            _fail("invalid_credential_qualification")
        try:
            auth_context = _v1_gpt1_auth_context(mcs_pair)
        except ValueError:
            _fail("invalid_credential_qualification")
        home_fd = _fd(home_fd)
        with self._lock:
            self._require_open()
            stage_fd = None
            try:
                backing_id = _STATE_DIRECTORY_BACKING_ID
                stage_fd = os.open(
                    ".",
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=home_fd,
                )
                home = _directory_metadata(os.fstat(stage_fd), backing_id, backing_id)
                if DirectoryIdentity(home[0], home[1], home[2]) != home_identity:
                    _fail("credential_stage_unverified")
                projected = self._managed_access_only_auth(qualification, expected_binding)
                filesystem = LocalFleetHomeV2Filesystem()
                with filesystem.lease_written_file_at(
                    stage_fd, "auth.json", projected, 0o400, backing_id, backing_id
                ) as written:
                    os.setxattr(written, "security.selinux", auth_context + b"\0")
                    os.fsync(written)
                    expected_file = filesystem.identity_from_stat(os.fstat(written))
                    filesystem.fsync_directory(stage_fd)
                    readback = os.open(
                        "auth.json",
                        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                        dir_fd=stage_fd,
                    )
                    try:
                        if (
                            filesystem.identity_from_stat(os.fstat(readback))
                            != expected_file
                            or os.pread(readback, len(projected) + 1, 0) != projected
                            or not _has_v1_gpt1_auth_context(readback, mcs_pair)
                            or filesystem.identity_at(stage_fd, "auth.json")
                            != expected_file
                        ):
                            _fail("credential_stage_unverified")
                    finally:
                        os.close(readback)
                return _StagedV1CanaryAuth(
                    ProfileCredentialBinding(qualification.profile_id, expected_binding),
                    home_identity,
                    mcs_pair,
                    hashlib.sha256(projected).hexdigest(),
                    hashlib.sha256(
                        qualification.expected_backend_account_id.encode("ascii")
                    ).hexdigest(),
                )
            except (OSError, FleetHomeV2CutoverError):
                _fail("credential_stage_unverified")
            finally:
                _close(stage_fd)

    def _managed_access_only_auth(
        self, qualification: _OpenAIProfileQualificationInput, expected_binding: str,
    ) -> bytes:
        binding, descriptor = self._binding_and_fd(qualification.profile_id)
        try:
            metadata = _file_metadata(
                os.fstat(descriptor), self._expected_uid, self._expected_gid, MAX_AUTH_BYTES,
            )
            auth = os.pread(descriptor, MAX_AUTH_BYTES + 1, 0)
            if (
                len(auth) != metadata[6]
                or not hmac.compare_digest(binding, expected_binding)
                or not hmac.compare_digest(
                    self._current_binding_id(qualification.profile_id, auth), expected_binding,
                )
                or _metadata(os.fstat(descriptor)) != metadata
            ):
                _fail("credential_binding_mismatch")
        finally:
            _close(descriptor)
        document = _qualify_openai_profile_auth(auth, qualification)
        tokens = document["tokens"]
        last_refresh = document.get("last_refresh")
        if (
            document["auth_mode"] != "chatgpt"
            or type(tokens) is not dict
            or not tokens.get("id_token")
            or not tokens.get("refresh_token")
            or not last_refresh
        ):
            _fail("credential_canary_managed_auth_incomplete")
        retained = {name: tokens[name] for name in ("access_token", "account_id", "id_token")}
        if any(tokens["refresh_token"] in value for value in (*retained.values(), last_refresh)):
            _fail("credential_canary_refresh_token_aliased")
        # Codex expects the field even when refresh stays with the profile owner.
        retained["refresh_token"] = ""
        managed_auth = {
            "auth_mode": "chatgpt", "OPENAI_API_KEY": None,
            "last_refresh": last_refresh, "tokens": retained,
        }
        return (json.dumps(managed_auth, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")

    @contextmanager
    def lease_queen_access(
        self, qualification: _OpenAIProfileQualificationInput, expected_binding: str,
        home_fd: int, home_identity: DirectoryIdentity,
    ) -> Iterator[QueenAccessLease]:
        """Publish access-only auth in the pinned Home for the owner's process lifetime."""
        _validate_openai_profile_batch(
            (qualification,), account_ref_pattern=AUTHORITY_POOL_ID_RE
        )
        expected_binding = _binding_id(expected_binding)
        if type(self) is not CodexUsageCredentialAuthority or type(home_identity) is not DirectoryIdentity:
            _fail("credential_stage_unverified")
        home_fd = _fd(home_fd)
        stage_fd = secret_fd = None
        temporary = f".queen-auth-{secrets.token_hex(16)}.tmp"
        installed = False
        try:
            stage_fd = os.open(".", _DIRECTORY_FLAGS, dir_fd=home_fd)
            home = _directory_metadata(os.fstat(stage_fd), self._expected_uid, self._expected_gid)
            if DirectoryIdentity(home[0], home[1], home[2]) != home_identity:
                _fail("credential_stage_unverified")
            with self._lock:
                self._require_open()
                data = self._managed_access_only_auth(qualification, expected_binding)
            secret_fd = os.open(
                temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o400, dir_fd=stage_fd,
            )
            os.fchmod(secret_fd, 0o400)
            os.fchown(secret_fd, self._expected_uid, self._expected_gid)
            payload = memoryview(data)
            while payload:
                written = os.write(secret_fd, payload)
                if written <= 0:
                    _fail("credential_stage_unverified")
                payload = payload[written:]
            os.fsync(secret_fd)
            os.link(temporary, "auth.json", src_dir_fd=stage_fd, dst_dir_fd=stage_fd,
                    follow_symlinks=False)
            installed = True
            _unlink_queen_auth(stage_fd, secret_fd, temporary)
            os.fsync(stage_fd)
            opened = os.fstat(secret_fd)
            named = os.stat("auth.json", dir_fd=stage_fd, follow_symlinks=False)
            if (
                _queen_auth_identity(opened) != _queen_auth_identity(named)
                or opened.st_nlink != 1
                or opened.st_size != len(data)
                or (opened.st_uid, opened.st_gid, stat.S_IMODE(opened.st_mode))
                != (self._expected_uid, self._expected_gid, 0o400)
                or _directory_metadata(os.fstat(stage_fd), self._expected_uid, self._expected_gid)[:6]
                != home[:6]
            ):
                _fail("credential_stage_unverified")
            del data, payload
        except BaseException as exc:
            try:
                _remove_queen_auth(stage_fd, secret_fd, temporary, installed)
            finally:
                _close(secret_fd)
                _close(stage_fd)
            if not isinstance(exc, Exception) or isinstance(exc, CredentialAuthorityError):
                raise
            _fail("credential_stage_unverified")

        try:
            yield QueenAccessLease(
                ProfileCredentialBinding(qualification.profile_id, expected_binding), home_identity,
                _metadata(opened),
            )
        finally:
            try:
                _remove_queen_auth(stage_fd, secret_fd, temporary, installed)
            finally:
                _close(secret_fd)
                _close(stage_fd)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            _close(self._binding_key_fd)
            _close(self._profiles_root_fd)


__all__ = (
    "CodexUsageCredentialAuthority",
    "CredentialAuthorityError",
    "MAX_AUTH_BYTES",
    "MAX_BINDING_KEY_BYTES",
    "ProfileCredentialBinding",
    "QueenAccessLease",
    "validate_openai_auth_json",
)
