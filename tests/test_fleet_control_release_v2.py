from __future__ import annotations

import ast
import copy
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, fields, is_dataclass
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import pickle
import runpy
import stat
import subprocess
import sys
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

import pytest

from the_hive import fleet_control_release_v2
from the_hive.fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    ControlReleaseV2Error,
    ReleasePayloadDigestV2,
    decode_control_release_v2,
    encode_control_release_v2,
)


def test_payload_digest_post_init_validates_role_and_digest() -> None:
    payload = ReleasePayloadDigestV2("python_runtime", "a" * 64)
    assert payload.role == "python_runtime"
    with pytest.raises(ControlReleaseV2Error, match="invalid_control_release_v2"):
        ReleasePayloadDigestV2("unknown", "a" * 64)


ROLES = (
    "python_runtime",
    "root_helpers",
    "selinux_policy",
    "systemd_units",
)
ABI = {
    "broker_protocol": "CHPB/2",
    "system_bus_interface": "org.the_hive.HomeBrokerControl2",
    "system_bus_method": "StartDynamicTeamlead",
    "agent_unit_template": "the-hive-agent@.service",
    "launcher_path": "/usr/libexec/the-hive-agent-launcher",
}
FIXTURES = {role: f"{role}-bundle\n".encode("ascii") for role in ROLES}


def _payloads(fixtures: dict[str, bytes] = FIXTURES):
    return tuple(
        ReleasePayloadDigestV2(role, hashlib.sha256(fixtures[role]).hexdigest())
        for role in ROLES
    )


def _spec(fixtures: dict[str, bytes] = FIXTURES, **changes):
    values = {
        "schema_version": 2,
        "payload_version": "0.10.5",
        "payloads": _payloads(fixtures),
        **ABI,
    }
    values.update(changes)
    return ControlReleaseSpecV2(**values)


SPEC = _spec()
GOLDEN_BYTES = (
    b'{"schema_version":2,"payload_version":"0.10.5","payloads":'
    b'[{"role":"python_runtime","sha256":"'
    + hashlib.sha256(FIXTURES["python_runtime"]).hexdigest().encode("ascii")
    + b'"},{"role":"root_helpers","sha256":"'
    + hashlib.sha256(FIXTURES["root_helpers"]).hexdigest().encode("ascii")
    + b'"},{"role":"selinux_policy","sha256":"'
    + hashlib.sha256(FIXTURES["selinux_policy"]).hexdigest().encode("ascii")
    + b'"},{"role":"systemd_units","sha256":"'
    + hashlib.sha256(FIXTURES["systemd_units"]).hexdigest().encode("ascii")
    + b'"}],"broker_protocol":"CHPB/2",'
    b'"system_bus_interface":"org.the_hive.HomeBrokerControl2",'
    b'"system_bus_method":"StartDynamicTeamlead",'
    b'"agent_unit_template":"the-hive-agent@.service",'
    b'"launcher_path":"/usr/libexec/the-hive-agent-launcher"}\n'
)


def _document() -> dict[str, object]:
    return json.loads(GOLDEN_BYTES.decode("utf-8"))


def _document_bytes(document: dict[str, object]) -> bytes:
    return (
        json.dumps(
            document, ensure_ascii=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        + b"\n"
    )


def test_public_models_are_exact_frozen_slots_and_have_fixed_fields() -> None:
    assert is_dataclass(ReleasePayloadDigestV2)
    assert is_dataclass(ControlReleaseSpecV2)
    assert getattr(ReleasePayloadDigestV2, "__dataclass_params__").frozen
    assert getattr(ControlReleaseSpecV2, "__dataclass_params__").frozen
    assert hasattr(ReleasePayloadDigestV2, "__slots__")
    assert hasattr(ControlReleaseSpecV2, "__slots__")
    assert not hasattr(SPEC, "__dict__")
    assert not hasattr(SPEC.payloads[0], "__dict__")
    assert tuple(field.name for field in fields(ControlReleaseSpecV2)) == (
        "schema_version",
        "payload_version",
        "payloads",
        "broker_protocol",
        "system_bus_interface",
        "system_bus_method",
        "agent_unit_template",
        "launcher_path",
    )
    assert tuple(item.role for item in SPEC.payloads) == ROLES
    assert not hasattr(SPEC, "selinux_policy_sha256")

    with pytest.raises(FrozenInstanceError):
        SPEC.schema_version = 3
    with pytest.raises(FrozenInstanceError):
        SPEC.payloads[0].sha256 = "a" * 64
    with pytest.raises(AttributeError):
        SPEC.payloads.append(SPEC.payloads[0])


@pytest.mark.parametrize(
    ("role", "digest"),
    [
        (None, "a" * 64),
        (1, "a" * 64),
        ("unknown", "a" * 64),
        ("python_runtime", None),
        ("python_runtime", b"a" * 64),
        ("python_runtime", "A" * 64),
        ("python_runtime", "a" * 63),
        ("python_runtime", "a" * 65),
        ("python_runtime", "g" * 64),
    ],
)
def test_payload_digest_rejects_wrong_exact_types_roles_and_sha256(
    role: object, digest: object
) -> None:
    with pytest.raises(ValueError):
        ReleasePayloadDigestV2(role, digest)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", True),
        ("schema_version", 2.0),
        ("schema_version", "2"),
        ("payload_version", None),
        ("payload_version", []),
        ("payload_version", ""),
        ("payload_version", " 0.10.5"),
        ("broker_protocol", None),
        ("broker_protocol", []),
        ("system_bus_interface", None),
        ("system_bus_interface", {}),
        ("system_bus_method", None),
        ("system_bus_method", 1),
        ("agent_unit_template", None),
        ("agent_unit_template", ("the-hive-agent@.service",)),
        ("launcher_path", None),
        ("launcher_path", {"path": "/usr/libexec/the-hive-agent-launcher"}),
    ],
)
def test_spec_rejects_wrong_exact_types_and_abi_values(
    field: str, value: object
) -> None:
    values = {
        "schema_version": 2,
        "payload_version": "0.10.5",
        "payloads": _payloads(),
        **ABI,
    }
    values[field] = value
    with pytest.raises(ValueError):
        ControlReleaseSpecV2(**values)


@pytest.mark.parametrize(
    "payloads",
    [list(_payloads()), {"payloads": _payloads()}, "payloads", iter(_payloads())],
)
def test_spec_rejects_collection_substitutes(payloads: object) -> None:
    with pytest.raises(ValueError):
        _spec(payloads=payloads)


@pytest.mark.parametrize(
    "payloads",
    [
        (),
        (ReleasePayloadDigestV2("python_runtime", "a" * 64),),
        (
            ReleasePayloadDigestV2("python_runtime", "a" * 64),
            ReleasePayloadDigestV2("python_runtime", "b" * 64),
            ReleasePayloadDigestV2("selinux_policy", "c" * 64),
            ReleasePayloadDigestV2("systemd_units", "d" * 64),
        ),
        tuple(reversed(_payloads())),
        (object(), object(), object(), object()),
    ],
)
def test_spec_rejects_wrong_payload_entries_roles_and_order(payloads: object) -> None:
    with pytest.raises(ValueError):
        _spec(payloads=payloads)


def test_encode_is_canonical_and_decoder_round_trips_only_that_bytes_form() -> None:
    assert encode_control_release_v2(SPEC) == GOLDEN_BYTES
    assert encode_control_release_v2(SPEC).endswith(b"\n")
    assert not encode_control_release_v2(SPEC)[:-1].endswith(b"\n")
    decoded = decode_control_release_v2(GOLDEN_BYTES, "0.10.5")
    assert decoded == SPEC
    assert encode_control_release_v2(decoded) == GOLDEN_BYTES


@pytest.mark.parametrize("raw", [GOLDEN_BYTES[:-1], GOLDEN_BYTES + b"\n"])
def test_decoder_rejects_wrong_trailing_linefeed(raw: bytes) -> None:
    with pytest.raises(ValueError):
        decode_control_release_v2(raw, expected_payload_version="0.10.5")


@pytest.mark.parametrize(
    "raw", ["bytes", bytearray(GOLDEN_BYTES), memoryview(GOLDEN_BYTES), None]
)
def test_decoder_requires_exact_bytes_input(raw: object) -> None:
    with pytest.raises(ValueError):
        decode_control_release_v2(raw, expected_payload_version="0.10.5")


@pytest.mark.parametrize(
    "raw",
    [
        GOLDEN_BYTES.replace(b",", b", ", 1),
        json.dumps(
            json.loads(GOLDEN_BYTES.decode("utf-8")),
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        + b"\n",
        GOLDEN_BYTES.replace(b'"schema_version":2', b'"schema_version":2.0', 1),
        GOLDEN_BYTES.replace(
            b'"role":"python_runtime"', b'"role": "python_runtime"', 1
        ),
    ],
)
def test_decoder_rejects_noncanonical_json_bytes(raw: bytes) -> None:
    with pytest.raises(ValueError):
        decode_control_release_v2(raw, expected_payload_version="0.10.5")


@pytest.mark.parametrize(
    "raw",
    [
        b"{\xff}\n",
        GOLDEN_BYTES.replace(
            b'"payload_version":"0.10.5"', b'"payload_version":NaN', 1
        ),
        GOLDEN_BYTES.replace(
            b'"payload_version":"0.10.5"', b'"payload_version":Infinity', 1
        ),
        GOLDEN_BYTES.replace(
            b'"schema_version":2,', b'"schema_version":2,"schema_version":2,', 1
        ),
        GOLDEN_BYTES.replace(
            b'"role":"python_runtime",',
            b'"role":"python_runtime","role":"python_runtime",',
            1,
        ),
    ],
)
def test_decoder_rejects_invalid_utf8_constants_and_duplicate_keys(raw: bytes) -> None:
    with pytest.raises(ValueError):
        decode_control_release_v2(raw, expected_payload_version="0.10.5")


@pytest.mark.parametrize(
    "document",
    [
        {**_document(), "unknown": 1},
        {key: value for key, value in _document().items() if key != "payloads"},
        {**_document(), "selinux_policy_sha256": "a" * 64},
        {**_document(), "schema_version": True},
        {**_document(), "schema_version": 1},
        {**_document(), "payload_version": "0.10.4"},
        {**_document(), "payload_version": []},
        {**_document(), "broker_protocol": "CHPB/1"},
        {**_document(), "system_bus_interface": "wrong"},
        {**_document(), "system_bus_method": "wrong"},
        {**_document(), "agent_unit_template": "wrong"},
        {**_document(), "launcher_path": "wrong"},
        {**_document(), "payloads": {}},
        {**_document(), "payloads": "payloads"},
        {
            **_document(),
            "payloads": _document()["payloads"][:-1],
        },
        {
            **_document(),
            "payloads": list(reversed(_document()["payloads"])),
        },
        {
            **_document(),
            "payloads": [
                *_document()["payloads"],
                {"role": "extra", "sha256": "a" * 64},
            ],
        },
        {
            **_document(),
            "payloads": [
                {**_document()["payloads"][0], "sha256": "A" * 64},
                *_document()["payloads"][1:],
            ],
        },
        {
            **_document(),
            "payloads": [
                {**_document()["payloads"][0], "extra": 1},
                *_document()["payloads"][1:],
            ],
        },
        {
            **_document(),
            "payloads": [
                {"sha256": _document()["payloads"][0]["sha256"]},
                *_document()["payloads"][1:],
            ],
        },
    ],
)
def test_decoder_rejects_schema_abi_version_role_and_field_drift(
    document: dict[str, object],
) -> None:
    with pytest.raises(ValueError):
        decode_control_release_v2(
            _document_bytes(document), expected_payload_version="0.10.5"
        )


def test_decoder_requires_caller_payload_version_and_rejects_v1_bytes() -> None:
    with pytest.raises(ValueError):
        decode_control_release_v2(GOLDEN_BYTES, expected_payload_version=True)
    with pytest.raises(ValueError):
        decode_control_release_v2(GOLDEN_BYTES, expected_payload_version="0.10.4")
    v1 = (
        b'{"format":"codex-master-home-broker-manifest-v1",'
        b'"payload_version":"0.10.5","payload_entries":[]}\n'
    )
    with pytest.raises(ValueError):
        decode_control_release_v2(v1, expected_payload_version="0.10.5")


def test_encoder_rejects_non_spec_values() -> None:
    for value in ({}, [], "spec", iter(()), object()):
        with pytest.raises(ValueError):
            encode_control_release_v2(value)


def test_copy_deepcopy_pickle_and_mutation_cannot_change_immutable_graph() -> None:
    clones = (copy.copy(SPEC), copy.deepcopy(SPEC), pickle.loads(pickle.dumps(SPEC)))
    for clone in clones:
        assert clone == SPEC
        assert type(clone.payloads) is tuple
        assert all(type(item) is ReleasePayloadDigestV2 for item in clone.payloads)
        assert hash(clone) == hash(SPEC)

    with pytest.raises(FrozenInstanceError):
        clones[0].payload_version = "0.10.6"
    with pytest.raises(FrozenInstanceError):
        clones[0].payloads[0].role = "root_helpers"


def test_in_memory_bundle_bytes_drive_deterministic_selected_role_digest_and_spec() -> (
    None
):
    same = _spec()
    assert same == _spec()
    assert encode_control_release_v2(same) == encode_control_release_v2(SPEC)

    changed_fixtures = dict(FIXTURES)
    changed_fixtures["selinux_policy"] += b"x"
    changed = _spec(changed_fixtures)
    assert changed.payloads[2].sha256 != SPEC.payloads[2].sha256
    assert tuple(
        item.sha256 for item in changed.payloads[:2] + changed.payloads[3:]
    ) == tuple(item.sha256 for item in SPEC.payloads[:2] + SPEC.payloads[3:])
    assert encode_control_release_v2(changed) != GOLDEN_BYTES


def test_project_version_is_test_only_build_input() -> None:
    import tomllib

    pyproject = Path(__file__).parents[1] / "pyproject.toml"
    document = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    assert document["project"]["version"] == "0.10.5"
    assert (
        _spec(payload_version=document["project"]["version"]).payload_version
        == "0.10.5"
    )


UNIT_MEMBERS = (
    ("systemd/system/the-hive-agent@.service", b"[Service]\n"),
    ("systemd/system/the-hive-home-broker.service", b"[Unit]\n[Service]\n"),
    ("systemd/system/the-hive-home-broker.socket", b"[Socket]\n"),
)


def _systemd_fixture(change=None, *, entries=UNIT_MEMBERS):
    if change == "order":
        entries = entries[::-1]
    elif change == "extra_path":
        entries = (*entries, ("systemd/system/replacement.service", b"fixture"))
    elif change == "missing":
        entries = entries[:-1]

    output = BytesIO()
    with ZipFile(output, "w", allowZip64=change == "zip64") as archive:
        for index, (path, data) in enumerate(entries):
            info = ZipInfo(path)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = ZIP_STORED
            if index == 0:
                if change == "member_extra":
                    info.extra = b"\xfe\xca\x00\x00"
                elif change == "member_comment":
                    info.comment = b"fixture"
                elif change == "mode":
                    info.external_attr = 0o100755 << 16
                elif change == "symlink":
                    info.external_attr = 0o120777 << 16
                elif change == "compression":
                    info.compress_type = ZIP_DEFLATED
                elif change == "time":
                    info.date_time = (2026, 12, 12, 8, 0, 0)
                elif change == "zip64":
                    with archive.open(info, "w", force_zip64=True) as writer:
                        writer.write(data)
                    continue
            archive.writestr(info, data)
        if change == "archive_comment":
            archive.comment = b"fixture"

    raw = output.getvalue()
    if change == "trailing":
        return raw + b"fixture"
    if change == "prefix":
        return b"fixture" + raw
    if change == "crc":
        return raw.replace(b"[Socket]", b"[socket]", 1)
    return raw


def test_systemd_payload_verifies_raw_role_and_exact_member_evidence():
    raw = _systemd_fixture()
    spec = _spec({**FIXTURES, "systemd_units": raw})
    members = fleet_control_release_v2.verify_systemd_units_payload(spec, raw)
    assert tuple((item.relative_path, item.sha256, item.mode) for item in members) == (
        tuple(
            (path, hashlib.sha256(data).hexdigest(), 0o644)
            for path, data in UNIT_MEMBERS
        )
    )
    with pytest.raises(FrozenInstanceError):
        members[0].mode = 0o600
    with pytest.raises(ControlReleaseV2Error):
        fleet_control_release_v2.verify_systemd_units_payload(SPEC, raw)
    with pytest.raises(ControlReleaseV2Error):
        fleet_control_release_v2.verify_systemd_units_payload(spec, bytearray(raw))


@pytest.mark.parametrize(
    "change",
    [
        "order",
        "extra_path",
        "missing",
        "member_extra",
        "member_comment",
        "mode",
        "symlink",
        "compression",
        "time",
        "zip64",
        "archive_comment",
        "trailing",
        "prefix",
        "crc",
    ],
)
def test_systemd_payload_denies_noncanonical_archives_even_with_matching_role_sha(
    change,
):
    raw = _systemd_fixture(change)
    spec = _spec({**FIXTURES, "systemd_units": raw})
    with pytest.raises(ControlReleaseV2Error, match="invalid_control_release_v2"):
        fleet_control_release_v2.verify_systemd_units_payload(spec, raw)


def test_production_module_imports_only_pure_stdlib_and_has_no_io_surface() -> None:
    module_path = Path(
        __import__(
            "the_hive.fleet_control_release_v2"
        ).fleet_control_release_v2.__file__
    )
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    imported = {
        node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
    } | {
        alias.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert imported <= {"__future__", "dataclasses", "hashlib", "io", "json", "zipfile"}
    forbidden_calls = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert forbidden_calls.isdisjoint(
        {"open", "read", "write", "read_bytes", "read_text", "Path", "connect"}
    )


def _release_sources():
    # Deliberately tiny synthetic fixture. The approved installed closure and
    # compiler output are separate owner inputs.
    return {
        "python_runtime": (
            ("src/the_hive/sub/package.py", 0o644, b"\n"),
            ("src/the_hive/__init__.py", 0o644, b""),
            ("bin/the-hive-home-broker", 0o755, b"#!/usr/bin/python3\n"),
        ),
        "root_helpers": (
            ("systemd/libexec/the_hive_bootstrap.py", 0o644, b"# fixture\n"),
            ("systemd/libexec/the-hive-home-broker", 0o755, b"fixture 1\n"),
            ("systemd/libexec/the-hive-broker-verify", 0o755, b"fixture 2\n"),
            ("systemd/libexec/the-hive-agent-launcher", 0o755, b"fixture 3\n"),
        ),
        "selinux_policy": (
            ("systemd/selinux/the_hive_home_broker.te", 0o644, b"TE fixture\n"),
            ("systemd/selinux/the_hive_home_broker.fc", 0o644, b"FC fixture\n"),
            ("systemd/selinux/the_hive_home_broker.pp", 0o644, b"opaque PP fixture\n"),
        ),
        "systemd_units": tuple((path, 0o644, data) for path, data in UNIT_MEMBERS),
    }


def _producer_inputs(entries):
    return {
        role: tuple(
            fleet_control_release_v2.ReleasePayloadSourceV2(*item) for item in members
        )
        for role, members in entries.items()
    }


def _approved_members(entries):
    return {
        role: tuple(
            fleet_control_release_v2.ReleasePayloadMemberV2(
                path, hashlib.sha256(data).hexdigest(), mode
            )
            for path, mode, data in members
        )
        for role, members in entries.items()
    }


def _offline_build(entries, approved=None):
    if approved is None:
        approved = _approved_members(entries)
    return fleet_control_release_v2.build_control_release_v2(
        "0.10.5", _producer_inputs(entries), approved
    )


def _reference_role_zip(entries):
    output = BytesIO()
    with ZipFile(output, "w", allowZip64=False) as archive:
        for path, mode, data in sorted(entries):
            member = ZipInfo(path, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = (0o100000 | mode) << 16
            archive.writestr(member, data, compress_type=ZIP_STORED)
    return output.getvalue()


def test_offline_build_produces_four_canonical_bundles_and_manifest():
    sources = _release_sources()
    approved = _approved_members(sources)
    built = _offline_build(sources, approved)
    reversed_sources = {role: sources[role][::-1] for role in reversed(sources)}
    reversed_approval = {role: approved[role][::-1] for role in reversed(approved)}
    assert _offline_build(reversed_sources, reversed_approval) == built
    assert tuple(item.role for item in built.bundles) == ROLES
    assert tuple(item.filename for item in built.bundles) == (
        "codex-master-control-v2-python-runtime.zip",
        "codex-master-control-v2-root-helpers.zip",
        "codex-master-control-v2-selinux-policy.zip",
        "codex-master-control-v2-systemd-units.zip",
    )
    role_bytes = {item.role: item.raw for item in built.bundles}
    assert role_bytes == {
        role: _reference_role_zip(entries) for role, entries in sources.items()
    }
    assert built.manifest == encode_control_release_v2(_spec(role_bytes))
    assert decode_control_release_v2(built.manifest, "0.10.5") == built.spec
    assert role_bytes["systemd_units"] == _systemd_fixture()
    assert (
        fleet_control_release_v2.verify_systemd_units_payload(
            built.spec, role_bytes["systemd_units"]
        )[0].relative_path
        == UNIT_MEMBERS[0][0]
    )
    for role, raw in role_bytes.items():
        verified = fleet_control_release_v2.verify_control_release_payload_v2(
            built.spec, role, raw, approved[role][::-1]
        )
        assert verified == tuple(
            sorted(approved[role], key=lambda item: item.relative_path)
        )
        with pytest.raises(FrozenInstanceError):
            verified[0].mode = 0o600


def test_host_asset_install_checks_all_existing_files_before_publishing(tmp_path):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    root = tmp_path / "host"
    target_dir = root / "usr" / "libexec"
    target_dir.mkdir(parents=True, mode=0o755)
    member = stage.ReleasePayloadSourceV2("helper", 0o555, b"verified contents")
    assets = tuple(
        stage._ControlReleaseHostAsset(f"/usr/libexec/{name}", member)
        for name in ("agent", "broker")
    )
    agent, broker = (target_dir / name for name in ("agent", "broker"))
    broker.write_bytes(b"foreign contents!")
    broker.chmod(0o555)
    owner = (os.geteuid(), os.getegid())
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with pytest.raises(stage._InstallStageError):
            stage._install_host_asset_projection(root_fd, assets, owner)
        assert not agent.exists()
        assert broker.read_bytes() == b"foreign contents!"

        broker.unlink()
        (installed,) = stage._install_host_asset_projection(root_fd, assets[:1], owner)
        result = stage._install_host_asset_projection(root_fd, assets, owner)
        assert result[0] == installed
        assert stage._install_host_asset_projection(root_fd, assets, owner) == result
        assert set(target_dir.iterdir()) == {agent, broker}
    finally:
        os.close(root_fd)


def test_host_asset_install_retry_flushes_an_existing_published_name(
    tmp_path, monkeypatch
):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    member = stage.ReleasePayloadSourceV2("broker", 0o555, b"verified contents")
    asset = stage._ControlReleaseHostAsset("/broker", member)
    target = tmp_path / "broker"
    owner = (os.geteuid(), os.getegid())
    fsync = os.fsync
    flush_attempts = []

    def interrupt_first_parent_flush(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            flush_attempts.append(target.stat().st_ino)
            if len(flush_attempts) == 1:
                raise OSError("simulated directory flush failure after rename")
        fsync(fd)

    monkeypatch.setattr(stage.os, "fsync", interrupt_first_parent_flush)
    root_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with pytest.raises(
            stage._InstallStageError, match="release_host_assets_unverified"
        ):
            stage._install_host_asset_projection(root_fd, (asset,), owner)
        (installed,) = stage._install_host_asset_projection(root_fd, (asset,), owner)
        assert flush_attempts == [installed.identity[1], installed.identity[1]]
        assert target.read_bytes() == member.data
    finally:
        os.close(root_fd)


@pytest.mark.parametrize("interrupt", [None, "publication", "rollback"])
def test_host_asset_recovery_removes_only_the_files_owned_by_the_install(
    tmp_path, monkeypatch, interrupt
):
    from the_hive import fleet_home_broker_install_host_v2 as host_install
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    root = tmp_path / "host"
    target = root / "usr" / "libexec"
    target.mkdir(parents=True, mode=0o755)
    inherited, first, last = (target / name for name in ("inherited", "first", "last"))
    member = stage.ReleasePayloadSourceV2("helper", 0o555, b"verified contents")
    inherited.write_bytes(member.data)
    inherited.chmod(member.mode)
    original = inherited.stat()
    assets = tuple(
        stage._ControlReleaseHostAsset("/usr/libexec/" + path.name, member)
        for path in (inherited, first, last)
    )
    saved_rename = stage.LocalFleetHomeV2Filesystem.rename_noreplace_at

    def interrupt_last(filesystem, parent, temporary, name):
        if name == last.name:
            raise OSError("interrupted publication")
        saved_rename(filesystem, parent, temporary, name)

    with _release_stage(tmp_path / "journal") as (journal_fd, _):
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            options = {"expected_manifest_sha256": "e" * 64}
            args = (root_fd, journal_fd, assets, (os.geteuid(), os.getegid()))
            if interrupt == "publication":
                with monkeypatch.context() as patch:
                    patch.setattr(
                        stage.LocalFleetHomeV2Filesystem,
                        "rename_noreplace_at",
                        interrupt_last,
                    )
                    with pytest.raises(stage._InstallStageError):
                        host_install._host_asset_transaction(*args, **options)
                assert first.exists() and not last.exists()
            else:
                assert len(host_install._host_asset_transaction(*args, **options)) == 3
                assert first.exists() and last.exists()
            if interrupt == "rollback":
                sync = os.fsync

                def interrupt_rollback(fd):
                    if os.fstat(fd).st_ino == target.stat().st_ino and not last.exists():
                        raise OSError("interrupted rollback after quarantine rename")
                    sync(fd)

                with monkeypatch.context() as patch:
                    patch.setattr(os, "fsync", interrupt_rollback)
                    with pytest.raises(OSError, match="after quarantine rename"):
                        host_install._host_asset_transaction(
                            *args, rollback=True, **options
                        )
                assert not last.exists() and len(list(target.glob("*.rollback"))) == 1
            host_install._host_asset_transaction(*args, rollback=True, **options)
            fsyncs = []
            sync = os.fsync

            def note_fsync(fd):
                fsyncs.append(fd)
                sync(fd)

            with monkeypatch.context() as patch:
                patch.setattr(os, "fsync", note_fsync)
                host_install._host_asset_transaction(*args, rollback=True, **options)
            assert fsyncs == [journal_fd]
            assert not first.exists() and not last.exists()
            assert not list(target.glob("*.rollback"))
            assert inherited.stat().st_ino == original.st_ino
            assert inherited.read_bytes() == member.data
        finally:
            os.close(root_fd)


def test_host_asset_recovery_preserves_replaced_identical_inode_and_other_files(tmp_path):
    from the_hive import fleet_home_broker_install_host_v2 as host_install
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    root = tmp_path / "host"
    root.mkdir(mode=0o755)
    member = stage.ReleasePayloadSourceV2("helper", 0o555, b"verified contents")
    assets = tuple(stage._ControlReleaseHostAsset("/" + name, member) for name in ("a", "b"))
    with _release_stage(tmp_path / "journal") as (journal_fd, _):
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            owner = (os.geteuid(), os.getegid())
            options = {"expected_manifest_sha256": "e" * 64}
            result = host_install._host_asset_transaction(
                root_fd, journal_fd, assets, owner, **options
            )
            a, b = root / "a", root / "b"
            replacement = root / "replacement"
            replacement.write_bytes(member.data)
            replacement.chmod(member.mode)
            replacement.replace(b)
            fresh_inode = b.stat().st_ino
            assert fresh_inode != result[1].identity[1]
            with pytest.raises(stage._InstallStageError, match="host_asset_recovery_conflict"):
                host_install._host_asset_transaction(
                    root_fd, journal_fd, assets, owner, rollback=True, **options
                )
            assert a.stat().st_ino == result[0].identity[1]
            assert b.stat().st_ino == fresh_inode
        finally:
            os.close(root_fd)


@pytest.mark.parametrize(
    "blocked", [None, "active", "still_loaded", "job", "instance", "worker_active", "worker_job"],
)
def test_host_asset_install_checks_effective_systemd_masks_and_job_set(
    monkeypatch, blocked
):
    from the_hive import fleet_home_broker_install_host_v2 as host_install

    def manager(_deadline, operation, *args):
        if operation == "show":
            return "\n\n".join(
                f"Id={unit}\nLoadState=masked\nActiveState=inactive\nSubState=dead"
                for unit in args[2:]
            ).encode()
        if operation == "list-units" and blocked == "active":
            return b"the-hive-home-broker.socket masked active listening Broker Socket\n"
        if operation == "list-units" and blocked == "still_loaded":
            return b"the-hive-agent@other.service loaded inactive dead Previously loaded\n"
        if operation == "list-units" and blocked == "worker_active":
            assert "the-hive-worker-openai-relay@*.socket" in args
            return rb"the-hive-worker-openai-relay@c1\x2cc9.socket loaded active listening Worker" + b"\n"
        if operation == "list-jobs" and blocked == "job":
            return b"42 the-hive-home-broker.socket start waiting\n"
        if operation == "list-jobs" and blocked == "worker_job":
            assert "the-hive-worker-openai-relay@*.service" in args
            return rb"42 the-hive-worker-openai-relay@c1\x2cc9.service start waiting" + b"\n"
        if operation == "list-unit-files" and blocked == "instance":
            return b"the-hive-agent@c1.service enabled enabled\n"
        return b""

    monkeypatch.setattr(host_install, "_systemctl", manager)
    if blocked is None:
        host_install._check_systemd_inactivity("c1,c9")
    else:
        with pytest.raises(host_install._InstallStageError):
            host_install._check_systemd_inactivity("c1,c9")


def test_complete_canary_profiles_are_bound_to_the_same_systemd_role(tmp_path):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    base = _release_sources()
    sources = _release_sources()
    sources["root_helpers"] += (
        ("systemd/libexec/the-hive-control-gateway", 0o755, b"gateway test helper"),
        ("systemd/libexec/the-hive-v1-openai-relay", 0o755, b"relay test helper"),
    )
    sources["systemd_units"] += tuple(
        (path, 0o644, path.encode("ascii"))
        for path in (
            "systemd/system/the-hive-control-gateway.service",
            "systemd/system/the-hive-control-gateway.socket",
            "systemd/system/the-hive-v1-openai-relay.socket",
            "systemd/system/the-hive-v1-openai-relay.service",
            "systemd/system/the-hive-v1-openai-namespace.service",
            "systemd/openai-canary/agent.conf",
            "systemd/openai-canary/openai-gpt1-requirements.toml",
            "systemd/dbus-1/system.d/org.the_hive.HomeBrokerControl.conf",
            fleet_control_release_v2._BROKER_SYSUSERS,
            fleet_control_release_v2._BROKER_TMPFILES,
        )
    )
    approved = _approved_members(sources)
    built = _offline_build(sources, approved)
    raw = {bundle.role: bundle.raw for bundle in built.bundles}
    old = _offline_build(base)
    old_raw = {bundle.role: bundle.raw for bundle in old.bundles}
    verify = fleet_control_release_v2.verify_openai_canary_release_roles
    verify(
        built.spec,
        raw["root_helpers"],
        raw["systemd_units"],
        approved["root_helpers"],
        approved["systemd_units"],
    )
    location = tmp_path / "prepared"
    with _release_stage(location) as (descriptor, identity):
        prepared = stage._prepare_generation(
            descriptor,
            identity,
            built.spec,
            built.bundles,
            approved,
            owner=(os.geteuid(), os.getegid()),
            publish_ready=True,
        )
    assets = stage._control_release_host_assets(prepared, canary_mcs_pair="c1,c9")
    by_source = {asset.member.relative_path: asset for asset in assets}
    agent = by_source["systemd/openai-canary/agent.conf"]
    assert agent.target == (
        r"/etc/systemd/system/the-hive-agent@c1\x2cc9.service.d/50-the-hive-v1-openai.conf"
    )
    assert all("@.service.d" not in asset.target for asset in assets)
    assert len({asset.target for asset in assets}) == len(assets)
    assert by_source["systemd/libexec/the-hive-home-broker"].target == (
        "/usr/libexec/the-hive-home-broker"
    )
    with pytest.raises(stage._InstallStageError, match="stage_canary_instance_invalid"):
        stage._control_release_host_assets(prepared, canary_mcs_pair="../another")
    root = tmp_path / "host-root"
    target = root / agent.target.removeprefix("/")
    target.parent.mkdir(parents=True)
    target.write_bytes(agent.member.data)
    target.chmod(agent.member.mode)
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        owner = (os.geteuid(), os.getegid())
        pin = stage._read_host_asset_pin(root_fd, agent, owner)
        assert pin.identity == (target.stat().st_dev, target.stat().st_ino)
        assert pin.sha256 == hashlib.sha256(agent.member.data).hexdigest()
        target.write_bytes(b"x" * len(agent.member.data))
        with pytest.raises(
            stage._InstallStageError, match="release_host_assets_unverified"
        ):
            stage._read_host_asset_pin(root_fd, agent, owner)
        target.write_bytes(agent.member.data)
        target.rename(target.with_suffix(".approved"))
        target.symlink_to(target.with_suffix(".approved").name)
        with pytest.raises(OSError):
            stage._read_host_asset_pin(root_fd, agent, owner)
    finally:
        os.close(root_fd)
    assert fleet_control_release_v2.verify_systemd_units_payload(
        old.spec, old_raw["systemd_units"]
    ) == fleet_control_release_v2.verify_systemd_units_payload(
        built.spec, raw["systemd_units"]
    )
    with pytest.raises(ControlReleaseV2Error):
        verify(
            built.spec,
            old_raw["root_helpers"],
            raw["systemd_units"],
            approved["root_helpers"],
            approved["systemd_units"],
        )
    old_approval = _approved_members(base)
    with pytest.raises(ControlReleaseV2Error):
        verify(
            old.spec,
            old_raw["root_helpers"],
            old_raw["systemd_units"],
            old_approval["root_helpers"],
            old_approval["systemd_units"],
        )
    sources["systemd_units"] = sources["systemd_units"][:-1]
    with pytest.raises(ControlReleaseV2Error):
        _offline_build(sources)


@pytest.mark.parametrize(
    ("role", "path", "mode"),
    [
        ("python_runtime", "/src/the_hive/escaped.py", 0o644),
        ("python_runtime", "src/the_hive/../outside.py", 0o644),
        ("python_runtime", "src//the_hive/another.py", 0o644),
        ("python_runtime", "src/the_hive/./another.py", 0o644),
        ("python_runtime", "src/the_hive/bad\\path.py", 0o644),
        ("python_runtime", "src/the_hive/bad\x00.py", 0o644),
        ("python_runtime", "src/the_hive/writable.py", 0o664),
        ("python_runtime", "src/the_hive/executable.py", 0o755),
        ("python_runtime", "src/the_hive/bytes.so", 0o644),
        ("python_runtime", "src/the_hive/markdown/common.md", 0o755),
        ("python_runtime", "src/the_hive/markdown/foreign.md", 0o644),
        ("python_runtime", "src/the_hive_other/other.py", 0o644),
        ("python_runtime", "bin/foreign", 0o755),
        ("python_runtime", "bin/the-hive-demo.py", 0o755),
        ("python_runtime", "bin/the-hive-demo", 0o4755),
        ("root_helpers", "systemd/libexec/free-helper", 0o755),
        ("root_helpers", "systemd/libexec/the_hive_bootstrap.py", 0o755),
        ("selinux_policy", "systemd/selinux/wrong.pp", 0o644),
        ("systemd_units", "systemd/system/replacement.service", 0o644),
    ],
)
def test_builder_rejects_out_of_role_path_or_mode_even_if_input_and_approval_agree(
    role, path, mode
):
    sources = _release_sources()
    sources[role] += ((path, mode, b"fixture"),)
    with pytest.raises(ControlReleaseV2Error):
        _offline_build(sources)


def test_builder_rejects_empty_common_policy_data():
    sources = _release_sources()
    sources["python_runtime"] += (("src/the_hive/markdown/common.md", 0o644, b""),)
    with pytest.raises(ControlReleaseV2Error):
        _offline_build(sources)


@pytest.mark.parametrize(
    "change", ["duplicate", "extra", "missing", "content", "mode", "role"]
)
def test_builder_requires_exact_independent_role_membership(change):
    original = _release_sources()
    approved = _approved_members(original)
    changed = dict(original)
    first, *rest = changed["python_runtime"]
    path, mode, data = first
    if change == "duplicate":
        changed["python_runtime"] += (first,)
    elif change == "extra":
        changed["python_runtime"] += (("src/the_hive/extra.py", 0o644, b"x"),)
    elif change == "missing":
        changed["python_runtime"] = tuple(rest)
    elif change == "content":
        changed["python_runtime"] = ((path, mode, data + b"x"), *rest)
    elif change == "mode":
        changed["python_runtime"] = ((path, 0o755, data), *rest)
    elif change == "role":
        changed["unknown"] = changed.pop("python_runtime")
    with pytest.raises(ControlReleaseV2Error):
        _offline_build(changed, approved)


def test_required_role_files_cannot_disappear_from_both_inputs():
    for role in ("root_helpers", "selinux_policy", "systemd_units"):
        entries = _release_sources()
        entries[role] = entries[role][1:]
        with pytest.raises(ControlReleaseV2Error):
            _offline_build(entries)


@pytest.mark.parametrize(
    "change",
    ["local_header", "order", "comment", "content", "extra", "missing", "role", "link"],
)
def test_generic_role_verifier_checks_canonical_bytes_and_external_approval(change):
    sources = _release_sources()
    approved = _approved_members(sources)
    role = "python_runtime"
    entries = sources[role]
    raw = _reference_role_zip(entries)
    if change == "local_header":
        # Change only the local header version. zipfile still reads the file.
        raw = raw[:4] + b"\x0a\x00" + raw[6:]
    elif change == "content":
        path, mode, data = entries[0]
        raw = _reference_role_zip(((path, mode, data + b"x"), *entries[1:]))
    elif change == "extra":
        raw = _reference_role_zip((*entries, ("src/the_hive/extra.py", 0o644, b"x")))
    elif change == "missing":
        raw = _reference_role_zip(entries[:-1])
    elif change == "role":
        raw = _reference_role_zip(sources["root_helpers"])
    else:
        output = BytesIO()
        with ZipFile(output, "w") as archive:
            ordering = sorted(entries, reverse=change == "order")
            for path, mode, data in ordering:
                member = ZipInfo(path)
                member.create_system = 3
                member.external_attr = (
                    (0o120000 if change == "link" else 0o100000) | mode
                ) << 16
                archive.writestr(member, data)
            if change == "comment":
                archive.comment = b"fixture"
        raw = output.getvalue()
    spec = _spec({**FIXTURES, role: raw})
    with pytest.raises(ControlReleaseV2Error):
        fleet_control_release_v2.verify_control_release_payload_v2(
            spec, role, raw, approved[role]
        )


def test_builder_rejects_file_and_directory_collision_even_with_independent_pins():
    sources = _release_sources()
    sources["python_runtime"] += (
        ("src/the_hive/__init__.py/child.py", 0o644, b"fixture"),
    )
    with pytest.raises(ControlReleaseV2Error):
        _offline_build(sources)


def test_reapproved_source_change_updates_only_its_role_and_manifest():
    sources = _release_sources()
    first = _offline_build(sources)
    path, mode, _ = sources["root_helpers"][0]
    sources["root_helpers"] = (
        (path, mode, b"# changed fixture\n"),
        *sources["root_helpers"][1:],
    )
    second = _offline_build(sources)
    assert first.manifest != second.manifest
    assert tuple(
        old.role
        for old, new in zip(first.bundles, second.bundles)
        if old.raw != new.raw
    ) == ("root_helpers",)


def test_forced_directory_size_denied_before_the_zip_reader(monkeypatch):
    entries = _release_sources()
    role = "python_runtime"
    canonical = _reference_role_zip(entries[role])
    forged = (
        canonical[:-10] + (len(canonical) - 22).to_bytes(4, "little") + canonical[-6:]
    )
    spec = _spec({**FIXTURES, role: forged})

    def parser_must_not_see_the_archive(*_args, **_kwargs):
        pytest.fail(
            "the ZIP reader saw a central directory exceeding approved metadata"
        )

    monkeypatch.setattr(
        fleet_control_release_v2, "ZipFile", parser_must_not_see_the_archive
    )
    with pytest.raises(ControlReleaseV2Error):
        fleet_control_release_v2.verify_control_release_payload_v2(
            spec, role, forged, _approved_members(entries)[role]
        )


@contextmanager
def _release_stage(path):
    path.mkdir(mode=0o700)
    descriptor = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        yield descriptor, (info.st_dev, info.st_ino)
    finally:
        os.close(descriptor)


def _prepare_release_stage(descriptor, identity, release, approved):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    return stage._prepare_generation(
        descriptor,
        identity,
        release.spec,
        release.bundles,
        approved,
        owner=(os.geteuid(), os.getegid()),
    )


def test_staged_generation_extracts_exact_four_roles_and_leaves_borrow_open(tmp_path):
    entries = _release_sources()
    approved = _approved_members(entries)
    release = _offline_build(entries, approved)
    destination = tmp_path / "stage"
    with _release_stage(destination) as (descriptor, identity):
        result = _prepare_release_stage(descriptor, identity, release, approved)
        assert result.release == release.spec
        assert result.directory_identity == identity
        assert os.fstat(descriptor).st_ino == identity[1]
    expected_files = {
        name: (mode, content)
        for members in entries.values()
        for name, mode, content in members
    }
    expected_files["codex-master-control-release-v2.json"] = (0o644, release.manifest)
    expected_files.update(
        {bundle.filename: (0o644, bundle.raw) for bundle in release.bundles}
    )
    observed_files = {}
    for entry in destination.rglob("*"):
        info = entry.lstat()
        assert (info.st_uid, info.st_gid) == (os.geteuid(), os.getegid())
        if stat.S_ISDIR(info.st_mode):
            assert stat.S_IMODE(info.st_mode) == 0o700
        else:
            assert stat.S_ISREG(info.st_mode)
            assert info.st_nlink == 1
            observed_files[entry.relative_to(destination).as_posix()] = (
                stat.S_IMODE(info.st_mode),
                entry.read_bytes(),
            )
    assert observed_files == expected_files
    assert {
        directory.relative_to(destination).as_posix()
        for directory in destination.rglob("*")
        if directory.is_dir()
    } == {
        "bin",
        "src",
        "src/the_hive",
        "src/the_hive/sub",
        "systemd",
        "systemd/libexec",
        "systemd/selinux",
        "systemd/system",
    }


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("fault", ("archive", "member"))
def test_staged_generation_verifies_every_role_before_writes(tmp_path, role, fault):
    from dataclasses import replace
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    entries = _release_sources()
    approved = _approved_members(entries)
    release = _offline_build(entries, approved)
    if fault == "archive":
        release = replace(
            release,
            bundles=tuple(
                replace(bundle, raw=bundle.raw + b"x")
                if bundle.role == role
                else bundle
                for bundle in release.bundles
            ),
        )
    else:
        member, *others = approved[role]
        approved[role] = (replace(member, sha256="0" * 64), *others)
    destination = tmp_path / "stage"
    with _release_stage(destination) as (descriptor, identity):
        with pytest.raises(stage._InstallStageError, match="release_unverified"):
            _prepare_release_stage(descriptor, identity, release, approved)
        assert not list(destination.iterdir())


@pytest.mark.parametrize(
    "existing", ("wrong_identity", "wrong_mode", "symlink", "file")
)
def test_staged_generation_rejects_unqualified_directory(tmp_path, existing):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    entries = _release_sources()
    approved = _approved_members(entries)
    release = _offline_build(entries, approved)
    destination = tmp_path / "stage"
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    with _release_stage(destination) as (descriptor, identity):
        if existing == "wrong_identity":
            identity = (identity[0], identity[1] + 1)
        elif existing == "wrong_mode":
            os.fchmod(descriptor, 0o770)
        elif existing == "symlink":
            (destination / "bin").symlink_to(foreign, target_is_directory=True)
        else:
            (destination / "already-present").write_bytes(b"foreign")
        with pytest.raises(stage._InstallStageError):
            _prepare_release_stage(descriptor, identity, release, approved)
        assert not list(foreign.iterdir())
        assert not (destination / "src").exists()


@pytest.mark.parametrize(
    "fault", ("root_fsync", "changed_bytes", "replaced_file", "new_file")
)
def test_staged_generation_never_issues_receipt_for_uncertain_or_changed_tree(
    monkeypatch, tmp_path, fault
):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    entries = _release_sources()
    approved = _approved_members(entries)
    release = _offline_build(entries, approved)
    destination = tmp_path / "stage"
    with _release_stage(destination) as (descriptor, identity):
        real_fsync = os.fsync
        observed = []

        def disturb(descriptor_to_sync):
            info = os.fstat(descriptor_to_sync)
            if (info.st_dev, info.st_ino) == identity:
                observed.append(fault)
                if fault == "root_fsync":
                    raise OSError("injected post-write failure")
                target = destination / "bin" / "the-hive-home-broker"
                if fault == "changed_bytes":
                    target.write_bytes(b"other")
                elif fault == "replaced_file":
                    replacement = target.with_name("replacement")
                    replacement.write_bytes(target.read_bytes())
                    replacement.chmod(0o755)
                    replacement.replace(target)
                else:
                    (destination / "unapproved").touch()
            real_fsync(descriptor_to_sync)

        with monkeypatch.context() as patches:
            patches.setattr(os, "fsync", disturb)
            with pytest.raises(stage._InstallStageError):
                _prepare_release_stage(descriptor, identity, release, approved)
        assert observed == [fault]
        assert (destination / "src" / "the_hive" / "__init__.py").is_file()
        assert (destination / "systemd" / "system").is_dir()
        with pytest.raises(stage._InstallStageError, match="stage_not_empty"):
            _prepare_release_stage(descriptor, identity, release, approved)
        assert os.fstat(descriptor).st_ino == identity[1]


def test_staged_generation_preserves_only_scoped_residue_after_member_fsync(
    monkeypatch, tmp_path
):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    entries = _release_sources()
    approved = _approved_members(entries)
    release = _offline_build(entries, approved)
    destination = tmp_path / "stage"
    foreign = tmp_path / "active"
    foreign.write_bytes(b"existing active selection")
    with _release_stage(destination) as (descriptor, identity):
        native_fsync = os.fsync

        def fail_on_file(owned_fd):
            if stat.S_ISREG(os.fstat(owned_fd).st_mode):
                raise OSError("injected first member fsync failure")
            native_fsync(owned_fd)

        with monkeypatch.context() as patches:
            patches.setattr(os, "fsync", fail_on_file)
            with pytest.raises(stage._InstallStageError, match="unconfirmed"):
                _prepare_release_stage(descriptor, identity, release, approved)

        assert {
            file.relative_to(destination).as_posix()
            for file in destination.rglob("*")
            if file.is_file()
        } == {
            "bin/the-hive-home-broker",
        }
        assert foreign.read_bytes() == b"existing active selection"
        with pytest.raises(stage._InstallStageError, match="stage_not_empty"):
            _prepare_release_stage(descriptor, identity, release, approved)
        assert os.fstat(descriptor).st_ino == identity[1]


def test_staged_generation_production_entry_requires_root(monkeypatch, tmp_path):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    entries = _release_sources()
    approved = _approved_members(entries)
    release = _offline_build(entries, approved)
    destination = tmp_path / "stage"
    with _release_stage(destination) as (descriptor, identity):
        monkeypatch.setattr(os, "geteuid", lambda: 65534)
        with pytest.raises(stage._InstallStageError, match="directory_unverified"):
            stage.prepare_control_release_v2_generation(
                descriptor, identity, release.spec, release.bundles, approved
            )
        assert not list(destination.iterdir())


def test_install_owner_stages_approved_package_without_changing_current(tmp_path):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    release = _offline_build(_release_sources())
    digest = hashlib.sha256(release.manifest).hexdigest()
    base = tmp_path / "installed"
    with _release_stage(base) as (descriptor, identity):
        os.fchmod(descriptor, 0o755)
        owner = (os.geteuid(), os.getegid())
        args = (descriptor, identity, release.manifest, release.bundles)
        with pytest.raises(stage._InstallStageError, match="release_unverified"):
            stage._install_approved_generation(
                *args, expected_manifest_sha256="e" * 64, owner=owner
            )
        assert not list(base.iterdir())
        with stage._lease_installation(descriptor, identity, owner):
            with pytest.raises(stage._InstallStageError, match="stage_install_owner_busy"):
                stage._install_approved_generation(
                    *args, expected_manifest_sha256=digest, owner=owner
                )
        assert not (base / "generations").exists()

        assert stage._install_approved_generation(
            *args, expected_manifest_sha256=digest, owner=owner
        ) == digest
        generation = base / "generations" / digest
        inode = generation.stat().st_ino
        assert (generation / "codex-master-control-release-v2.json").read_bytes() == (
            release.manifest
        )
        assert not (base / "current-v2").exists()
        assert stage._install_approved_generation(
            *args, expected_manifest_sha256=digest, owner=owner
        ) == digest
        assert generation.stat().st_ino == inode

        installed_script = generation / "bin/the-hive-home-broker"
        installed_script.write_bytes(b"unexpected change")
        with pytest.raises(stage._InstallStageError):
            stage._install_approved_generation(
                *args, expected_manifest_sha256=digest, owner=owner
            )
        assert installed_script.read_bytes() == b"unexpected change"
        assert not (base / "current-v2").exists()


def test_root_entry_rejects_mixed_bundle_bytes_before_runtime_import(tmp_path):
    root = Path(__file__).parents[1]
    script = root / "scripts/the-hive-home-broker-release-v2"
    read_approved = runpy.run_path(str(script))["_read_approved_release"]
    release = _offline_build(_release_sources())
    digest = hashlib.sha256(release.manifest).hexdigest()
    (tmp_path / "codex-master-control-release-v2.json").write_bytes(release.manifest)
    for bundle in release.bundles:
        (tmp_path / bundle.filename).write_bytes(bundle.raw)
    assert read_approved(str(tmp_path), digest) == (
        release.manifest, {bundle.role: bundle.raw for bundle in release.bundles}
    )
    (tmp_path / "codex-master-control-v2-systemd-units.zip").write_bytes(b"other")
    with pytest.raises(ValueError):
        read_approved(str(tmp_path), digest)


def test_root_entry_requires_system_site_packages_for_gpt1_renewal(tmp_path):
    script = Path(__file__).parents[1] / "scripts/the-hive-home-broker-release-v2"
    result = subprocess.run(
        [
            sys.executable, "-ISB", str(script), "host-successor",
            "--artifact-dir", str(tmp_path / "must-not-open"),
            "--manifest-sha256", "a" * 64,
            "--previous-manifest-sha256", "b" * 64,
            "--canary-mcs-pair", "c109,c497",
            "--renew-v1-gpt1",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "--renew-v1-gpt1 requires isolated system Python with site-packages enabled (-IB)" in result.stderr


def test_root_entry_rejects_bad_review_pin_before_native_import(tmp_path, monkeypatch):
    script = Path(__file__).parents[1] / "scripts/the-hive-home-broker-release-v2"
    publish = runpy.run_path(str(script))["_publish_review"]
    (tmp_path / "manifest.json").write_bytes(b"{}")
    (tmp_path / "review.diff").write_bytes(b"+fixture\n")

    def reject_import(_archives):
        pytest.fail("unapproved review reached the native runtime")

    monkeypatch.setitem(publish.__globals__, "_lease_approved_runtime", reject_import)
    with pytest.raises(ValueError):
        publish({}, "a" * 64, str(tmp_path), "0" * 64)


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="requires Linux memfd")
def test_root_entry_loads_pool_owners_from_sealed_runtime(tmp_path):
    root = Path(__file__).parents[1]
    script = root / "scripts/the-hive-home-broker-release-v2"
    sources = _release_sources()
    sources["python_runtime"] = (
        ("bin/the-hive-home-broker", 0o755, b"#!/usr/bin/python3\n"),
        *(
            (path.relative_to(root).as_posix(), 0o644, path.read_bytes())
            for path in (root / "src/the_hive").rglob("*.py")
        ),
    )
    release = _offline_build(sources)
    (tmp_path / "codex-master-control-release-v2.json").write_bytes(release.manifest)
    for bundle in release.bundles:
        (tmp_path / bundle.filename).write_bytes(bundle.raw)

    program = """
import runpy
import sys

operator = runpy.run_path(sys.argv[1])
_, archives = operator['_read_approved_release'](sys.argv[2], sys.argv[3])
with operator['_lease_approved_runtime'](archives):
    from the_hive.fleet_home_broker_selection_v2 import apply_prepared_control_release_pool_selection
    from the_hive.fleet_home_broker_successor_v2 import apply_prepared_control_release_successor
    from the_hive import runtime_process
    from the_hive.selection import TaskKind

assert runtime_process.__file__.startswith('/proc/self/fd/')
assert 'the_hive.maintenance_reference_scan' not in sys.modules
assert callable(apply_prepared_control_release_pool_selection)
assert callable(apply_prepared_control_release_successor)
assert TaskKind.SIMPLE.value == 'simple'
assert TaskKind.__module__ == 'the_hive._selection_legacy'
"""
    result = subprocess.run(
        [
            sys.executable, "-ISB", "-c", program, str(script), str(tmp_path),
            hashlib.sha256(release.manifest).hexdigest(),
        ],
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("broken_stderr", (False, True))
def test_root_entry_keeps_native_policy_diagnostics_out_of_json(broken_stderr):
    script = Path(__file__).parents[1] / "scripts/the-hive-home-broker-release-v2"
    program = """
import ctypes
import os
import runpy
import sys

operator = runpy.run_path(sys.argv[1])
broken = sys.argv[2] == 'True'
if broken:
    reader, writer = os.pipe()
    os.close(reader)
    os.dup2(writer, 2)
    os.close(writer)
with operator['_operator_receipt']() as receipt:
    if not broken:
        print('Python diagnostic')
    try:
        os.write(1, b'file descriptor diagnostic\\n')
    except BrokenPipeError:
        assert broken
    ctypes.CDLL(None).puts(b'native diagnostic')
    print('{"status":"prepared"}', file=receipt)
"""
    result = subprocess.run(
        [sys.executable, "-ISB", "-c", program, str(script), str(broken_stderr)],
        check=True, capture_output=True, text=True, timeout=10,
    )
    assert json.loads(result.stdout) == {"status": "prepared"}
    if broken_stderr:
        assert result.stderr == ""
    else:
        assert set(result.stderr.splitlines()) == {
            "Python diagnostic", "file descriptor diagnostic", "native diagnostic",
        }


@pytest.mark.parametrize("drift", ["missing_local", "name", "gid"])
def test_host_layout_rejects_disagreement_between_local_and_effective_group(
    monkeypatch, drift,
):
    from the_hive import fleet_home_broker_install_layout_v2 as layout

    def files(_deadline, arguments):
        if arguments[-1] == "group" and drift != "missing_local":
            return b"the-hive-broker:x:997:\n"
        return b""

    def effective(name, gid):
        return layout.grp.struct_group((name, "x", gid, []))

    monkeypatch.setattr(layout, "_run_system_command", files)
    monkeypatch.setattr(
        layout.grp, "getgrnam", lambda name: effective(name, 998 if drift == "name" else 997)
    )
    monkeypatch.setattr(
        layout.grp, "getgrgid",
        lambda gid: effective("foreign" if drift == "gid" else "the-hive-broker", gid),
    )
    with pytest.raises(layout._InstallStageError, match="host_layout_group_conflict"):
        layout._broker_gid()


def test_install_owner_does_not_materialize_a_missing_active_generation(tmp_path):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    release = _offline_build(_release_sources())
    digest = hashlib.sha256(release.manifest).hexdigest()
    base = tmp_path / "installed"
    with _release_stage(base) as (descriptor, identity):
        os.fchmod(descriptor, 0o755)
        pointer = base / "current-v2"
        target = Path("generations") / digest
        pointer.symlink_to(target)
        with pytest.raises(stage._InstallStageError, match="stage_pointer_precondition"):
            stage._install_approved_generation(
                descriptor,
                identity,
                release.manifest,
                release.bundles,
                expected_manifest_sha256=digest,
                owner=(os.geteuid(), os.getegid()),
            )
        assert pointer.readlink() == target
        assert not (base / target).exists()


@pytest.mark.parametrize(
    ("boot_changed", "drift", "accepted"),
    [
        (True, None, True),
        (False, None, False),
        (True, "filesystem", False),
        (True, "subvolume_id", False),
        (True, "subvolume_uuid", False),
        (True, "inode", False),
        (True, "lock_inode", False),
        (True, "lock_device", False),
        (True, "preexisting_receipt", True),
    ],
)
def test_install_owner_only_rebinds_the_same_btrfs_state_inode(
    monkeypatch, boot_changed, drift, accepted
):
    from the_hive import fleet_home_broker_install_labels_v2 as labels

    previous_boot = "00000000-0000-0000-0000-000000000001"
    next_boot = "00000000-0000-0000-0000-000000000002"
    monkeypatch.setattr(
        labels, "_label_boot_id", lambda: next_boot if boot_changed else previous_boot
    )
    saved_volume = ("a" * 32, 257, "b" * 32)
    filesystem, subvolume_id, subvolume_uuid = saved_volume
    live_volume = (
        "c" * 32 if drift == "filesystem" else filesystem,
        258 if drift == "subvolume_id" else subvolume_id,
        "d" * 32 if drift == "subvolume_uuid" else subvolume_uuid,
    )
    saved_state_pin = [52, 2207]
    live_state_pin = (51, 2208 if drift == "inode" else 2207)
    runtime = labels._RetainedLabel(
        (28, 1800), 0o40750, labels._RUNTIME_CONTEXT, labels._RUNTIME_CONTEXT
    )
    state = labels._RetainedLabel(
        live_state_pin,
        0o40700,
        labels._STATE_CONTEXT,
        labels._STATE_CONTEXT,
        live_volume,
    )
    saved_lock_pin = [52, 2209]
    live_lock = labels._RetainedLabel(
        (50 if drift == "lock_device" else 51, 2210 if drift == "lock_inode" else 2209),
        stat.S_IFREG | 0o600,
        labels._STATE_CONTEXT,
        labels._STATE_CONTEXT,
    )
    record = {
        "boot_id": previous_boot,
        "state_volume": list(saved_volume),
        "nodes": {
            labels._STATE_PATH: [
                saved_state_pin,
                "system_u:object_r:var_lib_t:s0",
                state.required,
            ],
            labels._RUNTIME_PATH: [[28, 1800], runtime.required, runtime.required],
        },
    }
    if drift != "preexisting_receipt":
        record["nodes"][labels._STATE_LOCK_PATH] = [
            saved_lock_pin,
            "system_u:object_r:var_lib_t:s0",
            live_lock.required,
        ]

    def observe(*_args, include_runtime, include_state_lock=True):
        observed = {labels._STATE_PATH: state}
        if include_runtime:
            observed[labels._RUNTIME_PATH] = runtime
        if include_state_lock:
            observed[labels._STATE_LOCK_PATH] = live_lock
        return observed

    reconciled = []

    def reconcile(
        _root,
        _package,
        _digest,
        _tree,
        nodes,
        _quiescence,
        *,
        rollback,
        include_runtime,
        include_state_lock=True,
    ):
        assert rollback
        labels._verify_retained_label_receipt(
            observe(include_runtime=include_runtime, include_state_lock=include_state_lock),
            nodes,
        )
        reconciled.append((nodes, include_runtime))

    monkeypatch.setattr(labels, "_read_retained_labels", observe)
    monkeypatch.setattr(labels, "_reconcile_retained_labels", reconcile)
    if not accepted:
        with pytest.raises(
            labels._InstallStageError, match="host_retained_label_receipt_unverified"
        ):
            labels._restore_retained_labels(
                0, 0, "test-release", {}, record, lambda: None
            )
        assert not reconciled
    else:
        labels._restore_retained_labels(0, 0, "test-release", {}, record, lambda: None)
        [(nodes, include_runtime)] = reconciled
        assert not include_runtime and labels._RUNTIME_PATH not in nodes
        assert nodes[labels._STATE_PATH][0] == list(live_state_pin)
        if drift == "preexisting_receipt":
            assert labels._STATE_LOCK_PATH not in nodes
        else:
            assert nodes[labels._STATE_LOCK_PATH][0] == list(live_lock.identity)
            assert record["nodes"][labels._STATE_LOCK_PATH][0] == saved_lock_pin
    assert record["nodes"][labels._STATE_PATH][0] == saved_state_pin


def test_host_prerequisites_provision_one_durable_state_lock(tmp_path, monkeypatch):
    from the_hive import fleet_home_broker_install_host_v2 as host

    state = tmp_path / "var/lib/codex-master-home-broker"
    state.mkdir(parents=True, mode=0o700)
    lock = state / ".hive-state.lock"
    masks = []

    @contextmanager
    def prepared(*_args):
        fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield fd, None, None, (), {}, lambda: masks.append(lock.exists())
        finally:
            os.close(fd)

    monkeypatch.setattr(host, "_lease_prepared_host_install", prepared)
    monkeypatch.setattr(host, "_require_pid1_view", lambda _fd: None)
    monkeypatch.setattr(host, "_provision_host_layout", lambda *_args: None)
    arguments = dict(expected_manifest_sha256="9" * 64, canary_mcs_pair="c17,c83")
    host.prepare_control_release_v2_host_layout(**arguments)

    created = lock.lstat()
    assert masks[0] is False and masks[-1] is True
    assert created.st_mode == stat.S_IFREG | 0o600
    assert created.st_nlink == 1 and created.st_size == 0
    host.prepare_control_release_v2_host_layout(**arguments)
    assert lock.lstat().st_ino == created.st_ino

    lock.write_bytes(b"unexpected state")
    with pytest.raises(host._InstallStageError, match="stage_file_unverified"):
        host.prepare_control_release_v2_host_layout(**arguments)
    assert lock.read_bytes() == b"unexpected state"
    assert lock.lstat().st_ino == created.st_ino


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("old_receipt_install", "host_retained_state_lock_requires_rollback"),
        ("rebound_lock_install", "host_state_lock_unverified"),
        ("interrupted_rollback", "host_state_lock_unverified"),
        ("retained_lock_rollback", "host_state_lock_unverified"),
    ],
)
def test_host_policy_refuses_unqualified_lock_before_policy_store(
    monkeypatch, mode, expected
):
    from the_hive import fleet_home_broker_install_host_v2 as host

    boot = "00000000-0000-0000-0000-000000000001"
    release = "7" * 64
    package = fleet_control_release_v2.ReleasePayloadSourceV2(
        host._POLICY_PACKAGE, 0o644, b"package"
    )
    contexts = fleet_control_release_v2.ReleasePayloadSourceV2(
        host._POLICY_FILE_CONTEXTS, 0o644, b"contexts"
    )
    tree = {("systemd", "selinux"): {
        host._POLICY_PACKAGE: package,
        host._POLICY_FILE_CONTEXTS: contexts,
    }}
    retained = {
        "boot_id": boot,
        "state_volume": None,
        "nodes": {
            host._STATE_PATH: [[10, 4], "system_u:object_r:var_lib_t:s0",
                               "system_u:object_r:the_hive_home_broker_state_t:s0"],
            "/run/the-hive-home-broker": [
                [11, 5], "system_u:object_r:var_run_t:s0",
                "system_u:object_r:the_hive_home_broker_runtime_t:s0",
            ],
        },
    }
    receipt = {
        "scope": {"root": [7, 41], "release": release,
                  "package": hashlib.sha256(package.data).hexdigest()},
        "contexts": {},
        "retained": retained,
    }
    if mode != "old_receipt_install":
        receipt["state_lock"] = {
            "boot_id": boot, "root": [10, 4], "lock": [10, 5], "volume": None
        }
        retained["nodes"][host._STATE_LOCK_PATH] = [
            [10, 5], "system_u:object_r:var_lib_t:s0",
            "system_u:object_r:the_hive_home_broker_state_t:s0",
        ]
    rollback = mode.endswith("_rollback")
    if mode == "retained_lock_rollback":
        del receipt["state_lock"]
    if mode == "interrupted_rollback":
        receipt.update(contexts=None, retained=None)

    @contextmanager
    def prepared(*_args):
        yield 1, 2, 3, (), tree, lambda: None

    def invalid_lock(*_args, **_kwargs):
        if mode == "old_receipt_install":
            pytest.fail("the old receipt attempted to acquire a new lock")
        if rollback:
            raise BlockingIOError("state lock busy")
        return lambda: None, {
            "boot_id": boot, "root": [10, 4], "lock": [10, 6], "volume": None
        }

    def unexpected_effect(*_args, **_kwargs):
        pytest.fail("the unqualified lock reached the SELinux owner")

    monkeypatch.setattr(host, "_lease_prepared_host_install", prepared)
    monkeypatch.setattr(host, "_require_host_layout", lambda *_args: None)
    monkeypatch.setattr(host, "_require_unshadowed_layout", lambda *_args: None)
    monkeypatch.setattr(host, "_require_pid1_view", lambda _fd: (7, 41))
    monkeypatch.setattr(host, "_read_receipt", lambda *_args, **_kwargs: receipt)
    monkeypatch.setattr(host, "_label_boot_id", lambda: boot)
    monkeypatch.setattr(host, "_lease_policy_state_owner", invalid_lock, raising=False)
    monkeypatch.setattr(host, "_lease_file_context_api", unexpected_effect)

    with pytest.raises(host._InstallStageError, match=expected):
        host.apply_prepared_control_release_v2_host_configuration(
            expected_manifest_sha256=release,
            canary_mcs_pair="c17,c83",
            rollback=rollback,
        )


@pytest.mark.parametrize("renumbered", [True, False])
def test_host_policy_rollback_after_reboot_preserves_exact_non_btrfs_identity(renumbered):
    from the_hive import fleet_home_broker_install_host_v2 as host

    recorded = {
        "boot_id": "00000000-0000-0000-0000-000000000001",
        "root": [52, 2207],
        "lock": [52, 2209],
        "volume": None,
    }
    device = 51 if renumbered else 52
    live = {
        "boot_id": "00000000-0000-0000-0000-000000000002",
        "root": [device, 2207],
        "lock": [device, 2209],
        "volume": None,
    }
    if renumbered:
        with pytest.raises(host._InstallStageError, match="host_state_lock_unverified"):
            host._require_policy_state_binding(recorded, live, rollback=True)
    else:
        host._require_policy_state_binding(recorded, live, rollback=True)
