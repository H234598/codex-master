"""Committed protected continuation uses the existing Host CAS and witness."""

from contextlib import contextmanager, nullcontext
from copy import deepcopy
import base64
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from lifecycle_owner_fixture import _SimulatedHostCheckpoint, create_owner_fixture, project
from the_hive.hive import config as config_owner, lifecycle_owner, repositories, state as state_module
from the_hive.hive.principals import PrincipalRegistry
from the_hive.hive.runtime import HiveRuntimeError, build_hive_runtime
from the_hive.hive.state import HiveStateError, HiveStateStore
from the_hive import native_registry, server, worktree_lifecycle


def _prepared_source(
    tmp_path, monkeypatch, *, replace_vault_root=False, add_project=False,
    change_instructions=False,
):
    # Real _hold, file observations, Native certificate matching, project
    # grants, local state, Host CAS, witness, anchor, and payload. The accepted
    # host checkpoint and canonical host owner are the external ingress seams.
    fixture = create_owner_fixture(tmp_path, protected=True, open_initial=False)
    host_root = tmp_path / "host"
    host_root.mkdir(mode=0o700)
    host = HiveStateStore(host_root / "authority")
    runtime_root = tmp_path / "runtime"
    runtime_root.mkdir(mode=0o700)
    local = HiveStateStore(runtime_root / "hive")
    with host.locked():
        host.initialize_host_authority_locked(
            worktree_lifecycle._HOST_RAM_PATH,
            {
                "schema_version": 1,
                "ledger_epoch": "f" * 64,
                "host": {
                    "machine_id": worktree_lifecycle._ram_machine_id(),
                    "operator_uid": os.geteuid(),
                    "root": list(host.physical_identity),
                },
                "revision": 0,
                "reservations": {},
            },
        )
    config_path = tmp_path / "codex-hive.json"
    classes_path = tmp_path / "codex-agent-classes.json"
    current_payload = fixture.config.canonical_payload()
    metadata = fixture.config.vault_metadata
    historical, = metadata.historical_protections
    observation = historical.physical_boundary
    physical = observation.path
    if replace_vault_root:
        physical = tmp_path / "retained-vault-node"
        physical.mkdir(mode=0o700)
        observation, descriptors = repositories._observe_historical_boundary(physical, os.getuid())
        for descriptor in descriptors.values():
            os.close(descriptor)
    alias_path = tmp_path / "historical-vault-alias"
    alias_path.symlink_to(physical, target_is_directory=True)
    logical, opened = repositories._observe_historical_boundary(alias_path, os.getuid(), alias_target=physical)
    for descriptor in opened.values():
        os.close(descriptor)
    retained = replace(historical.origin.retained_vault, logical_root=alias_path,
                       physical_root=physical, alias=logical.alias)
    historical = replace(
        historical,
        logical_boundary=logical,
        physical_boundary=observation,
        origin=replace(historical.origin, retained_vault=retained),
    )
    current_payload["vault_metadata"] = replace(metadata, historical_protections=(historical,)).to_payload()
    current_payload["vault_metadata"]["protection_owner"]["revision"] = 2
    policy_path = tmp_path / "AGENTS.md"
    policy_raw = b"controlled continuation fixture policy\n"
    prior_policy_raw = b"previous fixture policy\n" if change_instructions else policy_raw
    policy_path.write_bytes(prior_policy_raw)
    current_payload["host_instructions"] = str(policy_path)
    current_payload["host_instructions_digest"] = hashlib.sha256(policy_raw).hexdigest()
    current_raw = json.dumps(current_payload, sort_keys=True, separators=(",", ":")).encode()
    fixture.config = config_owner.load_hive_config_bytes(current_raw, fixture.classes)
    previous_payload = deepcopy(current_payload)
    previous_payload["vault_metadata"]["protection_owner"]["revision"] = 1
    previous_payload["host_instructions_digest"] = hashlib.sha256(prior_policy_raw).hexdigest()
    previous_history = previous_payload["vault_metadata"]["historical_protections"][0]
    previous_mount = previous_history["physical_boundary"]["terminal_directory"]["mount"]
    if not (add_project or change_instructions):
        previous_mount["mount_id"] -= 1
        previous_mount["unique_id"] -= 1
    previous_raw = json.dumps(previous_payload, sort_keys=True, separators=(",", ":")).encode()
    previous_config = config_owner.load_hive_config_bytes(previous_raw, fixture.classes)

    catalog = Path(__file__).parent / "fixtures/hive"
    baseline = (catalog / "hive-enforced-valid.json").read_bytes()
    config_path.write_bytes(baseline)
    classes_path.write_bytes((catalog / "classes-valid.json").read_bytes())
    roots = {"repo-one": tmp_path / "primary" / "repo"}
    if add_project:
        container, _, _ = project(tmp_path, name="secondary")
        roots["repo-two"] = container / "repo"
        common = roots["repo-two"] / ".git"
        info = common.stat()
        docs = metadata.vaults[0].physical_root / "secondary-docs"
        docs.mkdir(mode=0o700)
        current_metadata = repositories.qualify_registered_metadata(
            metadata.registry_source, aliases={},
            documentation_roots=tuple(item.logical_path for item in metadata.documentation) + (docs,),
        )
        current_payload["vault_metadata"] = replace(
            current_metadata, schema_version=2, historical_protections=(historical,),
            protection_owner=replace(metadata.protection_owner, revision=2),
        ).to_payload()
        binding = {
            **current_payload["repositories"][0], "repo_id": "repo-two",
            "project_container": str(container), "documentation_root": str(docs),
            "common_git_identity": repositories.CommonGitIdentity(common, info.st_dev, info.st_ino).to_payload(),
        }
        current_payload["repositories"].append(binding)
        declarations = [{key: value for key, value in row.items()
                         if key not in {"documentation_root", "common_git_identity"}}
                        for row in current_payload["repositories"]]
        maintenance = {**json.loads(baseline), "repositories": declarations}
        (tmp_path / "codex-maintenance.json").write_text(json.dumps(maintenance))
        current_raw = json.dumps(current_payload, sort_keys=True, separators=(",", ":")).encode()
        fixture.config = config_owner.load_hive_config_bytes(current_raw, fixture.classes)
        assert lifecycle_owner._protected_project_additions(previous_config, fixture.config) == ("repo-two",)
    elif not change_instructions:
        assert lifecycle_owner._only_protected_root_observations_changed(previous_config, fixture.config)
    source = lifecycle_owner.HostLifecycleSource(
        config_path=config_path,
        classes_path=classes_path,
        state_root=local._root,
        native_registry_path=tmp_path / "native.json",
    )
    source.native_registry_path.write_bytes(lifecycle_owner.encode(native_registry.empty_registry()))
    pin_root = tmp_path / "pin-owner"
    pin_root.mkdir(mode=0o700)
    pins = SimpleNamespace(
        _store=SimpleNamespace(state_root=pin_root), session_ids=lambda: (), revalidate=lambda: None
    )
    monkeypatch.setattr(HiveStateStore, "canonical_host", classmethod(lambda cls: host))
    monkeypatch.setattr(server, "native_agent_registry_lock", nullcontext)
    monkeypatch.setattr(native_registry, "hold_retained_pin_bindings", lambda: nullcontext(pins))
    monkeypatch.setattr(state_module, "_vault_root_path", lambda: tmp_path / "witness")
    monkeypatch.setattr(lifecycle_owner, "_vault_root_path", lambda: tmp_path / "witness")
    monkeypatch.setattr(server, "repo_root", lambda: tmp_path)
    monkeypatch.setattr(server, "STATE_ROOT", runtime_root)
    monkeypatch.setattr(server, "NATIVE_AGENT_REGISTRY_FILE", source.native_registry_path)

    def checkpoint_record(revision, raw, config):
        return {
            "revision": revision,
            "config_generation": config.digest,
            "source_config_path": str(config_path),
            "source_raw_digest": hashlib.sha256(raw).hexdigest(),
            "config_bytes_base64": base64.b64encode(raw).decode(),
        }

    prior_record = checkpoint_record(1, previous_raw, previous_config)
    accepted_record = prior_record

    def checkpoint_open():
        checkpoint = _SimulatedHostCheckpoint(accepted_record)
        checkpoint.immediate_predecessor = lambda: prior_record
        return checkpoint

    monkeypatch.setattr(HiveStateStore, "open_vault_protection_checkpoint",
                        staticmethod(checkpoint_open))
    protected_raw = (
        b'{"schema_version":1,"revision":1,"worktrees":{},'
        b'"native_references":[{"reference_id":"opaque-old","created_at":1}]}\n'
    )
    with local.locked():
        local._replace_private_bytes_locked(worktree_lifecycle._STATE_PATH, protected_raw)

    # The kernel observes the current test filesystem. While committing the
    # predecessor, translate only its synthetic historical mount IDs back to
    # that observed boundary. The continuation itself uses the real checks.
    pinned_boundaries = repositories._PinnedHistoricalBoundaries

    def observe_predecessor(metadata, *, allow_absent=False):
        if metadata.historical_protections == previous_config.vault_metadata.historical_protections:
            metadata = replace(metadata, historical_protections=fixture.config.vault_metadata.historical_protections)
        return pinned_boundaries(metadata, allow_absent=allow_absent)

    with monkeypatch.context() as prior_scope:
        prior_scope.setattr(repositories, "_PinnedHistoricalBoundaries", observe_predecessor)
        with build_hive_runtime(
            previous_config, fixture.classes,
            repository_roots={"repo-one": tmp_path / "primary" / "repo"},
            state_root=local._root, materialize_principals=True, lifecycle_source=source,
        ) as runtime:
            worktree_lifecycle.WorktreeLifecycleStore(runtime.state).adopt_protected_legacy()

    if replace_vault_root:
        vault, = metadata.vaults
        path = vault.physical_root
        saved = path.with_name("vault-before-directory-exchange")
        mode = path.stat().st_mode & 0o777
        path.rename(saved)
        path.mkdir(mode=mode)
        (saved / "docs").rename(path / "docs")
        refreshed = repositories.qualify_registered_metadata(
            metadata.registry_source,
            aliases={},
            documentation_roots=tuple(item.logical_path for item in metadata.documentation),
        )
        current_payload["vault_metadata"]["directories"] = refreshed.to_payload()["directories"]
        current_raw = json.dumps(current_payload, sort_keys=True, separators=(",", ":")).encode()
        fixture.config = config_owner.load_hive_config_bytes(current_raw, fixture.classes)
        assert lifecycle_owner._only_protected_root_observations_changed(previous_config, fixture.config)

    if change_instructions:
        policy_path.write_bytes(policy_raw)
    versions = {item.principal_id: item.version for item in PrincipalRegistry(local).list(limit=256)}
    accepted_record = checkpoint_record(2, current_raw, fixture.config)
    PrincipalRegistry(local).transition_config_generation(
        fixture.classes, expected_previous_digest=previous_config.digest,
        expected_target_digest=fixture.config.digest, expected_versions=versions,
    )

    @contextmanager
    def runtime_open(**kwargs):
        assert kwargs == {"repository_roots": None, "materialize_principals": False,
                          "read_only": True}
        with build_hive_runtime(
            fixture.config, fixture.classes,
            repository_roots=roots,
            state_root=local._root, read_only=True,
        ) as runtime:
            yield runtime

    monkeypatch.setattr(server, "build_current_hive_runtime", runtime_open)
    return fixture, source, host, previous_config.digest


@pytest.mark.parametrize(
    "replace_vault_root,add_project,change_instructions",
    [(False, False, False), (True, False, False), (False, True, False), (False, False, True)],
    ids=["False-False", "True-False", "False-True", "host-instructions"],
)
def test_committed_continuation_retains_opaque_reference_and_reopens(
    tmp_path, monkeypatch, replace_vault_root, add_project, change_instructions,
):
    fixture, source, host, old_registration = _prepared_source(
        tmp_path, monkeypatch, replace_vault_root=replace_vault_root, add_project=add_project,
        change_instructions=change_instructions,
    )
    with pytest.raises(HiveStateError, match="^lifecycle_source_binding_changed$"):
        with source.hold():
            pytest.fail("ordinary _hold accepted the predecessor registration")
    receipt = source.continue_protected_registration()
    assert receipt["protection"]["historical_interval"] == "unknown"
    assert source.continue_protected_registration() == receipt
    with host.locked():
        row = host.read_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH)["lifecycle_sources"][source.key]
    assert row["registration"] == fixture.config.digest != old_registration
    assert row["pending"] is None
    assert row["fence"] > 0
    assert (source.local_state._root / worktree_lifecycle._STATE_PATH).read_bytes() == source.original
    assert b"opaque-old" in source.original
    with source.hold():
        source.revalidate()  # The ordinary current-registration lease now opens.
        assert source.project_ids() == (("repo-one", "repo-two") if add_project else ("repo-one",))


def test_committed_continuation_rejects_rewritten_host_instructions(tmp_path, monkeypatch):
    fixture, source, host, old_registration = _prepared_source(
        tmp_path, monkeypatch, change_instructions=True,
    )
    fixture.config.host_instructions.write_text("unexpected third policy\n")
    with pytest.raises(config_owner.HiveConfigError, match="^runtime_host_instructions_changed$"):
        source.continue_protected_registration()
    with host.locked():
        ledger = host.read_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH)
        row = ledger["lifecycle_sources"][source.key]
        assert row["registration"] == old_registration
        assert row["pending"] is None


def test_committed_continuation_rejects_changed_native_registry(tmp_path, monkeypatch):
    _fixture, source, _host, _old_registration = _prepared_source(tmp_path, monkeypatch)
    source.continue_protected_registration()
    with source.hold():
        changed_registry = native_registry.empty_registry()
        changed_registry["sessions"] = [
            {"session_id": "fixture", "activity_state": "ended", "updated_at": 1.0}
        ]
        source.native_registry_path.write_bytes(lifecycle_owner.encode(changed_registry))
        with pytest.raises(HiveRuntimeError, match="^source_input_changed$"):
            source.revalidate()


def test_committed_continuation_requires_captured_native_certificate(tmp_path, monkeypatch):
    _fixture, source, host, old_registration = _prepared_source(tmp_path, monkeypatch)
    with host.locked():
        ledger = host.read_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH)
        row = ledger["lifecycle_sources"][source.key]
        row["native_certificate"]["files"][0]["digest"] = lifecycle_owner.digest(
            b"different Native owner certificate"
        )
        ledger["revision"] += 1
        host.replace_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH, ledger)
    with pytest.raises(
        HiveStateError, match="^lifecycle_registration_continuation_source_changed$"
    ):
        source.continue_protected_registration()
    with host.locked():
        row = host.read_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH)["lifecycle_sources"][source.key]
    assert row["registration"] == old_registration
    assert row["pending"] is None


@pytest.mark.parametrize("add_project", [False, True])
def test_committed_continuation_recovers_after_joint_host_cas(tmp_path, monkeypatch, add_project):
    fixture, source, host, _ = _prepared_source(tmp_path, monkeypatch, add_project=add_project)
    original = source.prepare_protected_registration

    def interrupted(*args):
        original(*args)
        raise OSError("after joint Host CAS")

    monkeypatch.setattr(source, "prepare_protected_registration", interrupted)
    with pytest.raises(OSError, match="after joint Host CAS"):
        source.continue_protected_registration()
    with host.locked():
        row = host.read_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH)["lifecycle_sources"][source.key]
    assert row["registration"] == fixture.config.digest and row["pending"] is not None
    monkeypatch.setattr(source, "prepare_protected_registration", original)
    receipt = source.continue_protected_registration()
    assert receipt["protection"]["reference_joins"] == "unknown"
    with host.locked():
        row = host.read_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH)["lifecycle_sources"][source.key]
    assert row["pending"] is None
    assert (source.local_state._root / worktree_lifecycle._STATE_PATH).read_bytes() == source.original


@pytest.mark.parametrize(
    "stage", ["witness_pending", "anchor", "witness_commit", "host_commit"]
)
def test_committed_continuation_recovers_after_later_owner_transition(
    tmp_path, monkeypatch, stage
):
    fixture, source, host, _ = _prepared_source(tmp_path, monkeypatch)
    armed = True

    def interrupt_after(effect):
        nonlocal armed
        if armed:
            armed = False
            effect()
            raise OSError(f"after {stage}")
        effect()

    if stage.startswith("witness_"):
        original = HiveStateStore._lifecycle_witness_compare_append
        target_call = 1 if stage == "witness_pending" else 2
        calls = 0

        def witness_append(self, *args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == target_call and armed:
                return interrupt_after(lambda: original(self, *args, **kwargs))
            return original(self, *args, **kwargs)

        monkeypatch.setattr(HiveStateStore, "_lifecycle_witness_compare_append", witness_append)
        def restore():
            monkeypatch.setattr(HiveStateStore, "_lifecycle_witness_compare_append", original)
    elif stage == "anchor":
        original = worktree_lifecycle.WorktreeLifecycleStore._owner_set_anchor

        def set_anchor(self, *args, **kwargs):
            return interrupt_after(lambda: original(self, *args, **kwargs))

        monkeypatch.setattr(worktree_lifecycle.WorktreeLifecycleStore, "_owner_set_anchor", set_anchor)
        def restore():
            monkeypatch.setattr(worktree_lifecycle.WorktreeLifecycleStore, "_owner_set_anchor", original)
    else:
        original = source.commit

        def host_commit(*args, **kwargs):
            return interrupt_after(lambda: original(*args, **kwargs))

        monkeypatch.setattr(source, "commit", host_commit)
        def restore():
            monkeypatch.setattr(source, "commit", original)

    with pytest.raises(OSError, match=f"after {stage}"):
        source.continue_protected_registration()
    restore()
    receipt = source.continue_protected_registration()
    assert receipt["protection"]["reference_joins"] == "unknown"
    with host.locked():
        row = host.read_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH)["lifecycle_sources"][source.key]
    assert row["registration"] == fixture.config.digest
    assert row["pending"] is None
    assert (source.local_state._root / worktree_lifecycle._STATE_PATH).read_bytes() == source.original


@pytest.mark.parametrize("add_project", [False, True])
def test_committed_continuation_denies_changed_durable_project_node(tmp_path, monkeypatch, add_project):
    _fixture, source, host, old_registration = _prepared_source(tmp_path, monkeypatch, add_project=add_project)
    original_rows = lifecycle_owner._Session.project_rows

    def changed_rows(self, runtime, accesses):
        rows = original_rows(self, runtime, accesses)
        rows[0]["source"]["node"]["inode"] += 1
        return rows

    monkeypatch.setattr(lifecycle_owner._Session, "project_rows", changed_rows)
    with pytest.raises(HiveStateError, match="lifecycle_protected_continuation_binding_changed"):
        source.continue_protected_registration()
    with host.locked():
        row = host.read_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH)["lifecycle_sources"][source.key]
    assert row["registration"] == old_registration
    assert row["pending"] is None


@pytest.mark.parametrize(("git_args", "reason"), [
    (("switch", "-c", "unexpected"), "repository_branch_mismatch"),
    (("remote", "set-url", "origin", "https://github.com/example/other.git"), "repository_remote_mismatch"),
])
def test_committed_continuation_rejects_an_unverified_added_checkout(tmp_path, monkeypatch, git_args, reason):
    _fixture, source, host, old_registration = _prepared_source(tmp_path, monkeypatch, add_project=True)
    subprocess.run(["git", "-C", tmp_path / "secondary/repo", *git_args], check=True, capture_output=True)
    with pytest.raises(HiveStateError, match=f"^lifecycle_registration_added_repository_unverified:{reason}$"):
        source.continue_protected_registration()
    with host.locked():
        row = host.read_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH)["lifecycle_sources"][source.key]
    assert row["registration"] == old_registration
    assert row["pending"] is None
    assert (source.local_state._root / worktree_lifecycle._STATE_PATH).read_bytes() == source.original


def test_project_durable_binding_cannot_change():
    old = {"root": {"node": 1}, "projects": [{"repo_id": "same", "generation": "old",
                                           "source": {"node": {"inode": 1}}}]}
    current = {"root": {"node": 1}, "projects": [{"repo_id": "same", "generation": "new",
                                               "source": {"node": {"inode": 1}}}]}
    assert lifecycle_owner._same_projects_except_generation(old, current)
    current["projects"][0]["source"]["node"]["inode"] = 2
    assert not lifecycle_owner._same_projects_except_generation(old, current)


def test_committed_scope_accepts_only_qualified_root_observations(monkeypatch):
    previous = {
        "repositories": ["project-one", "project-two"],
        "host_instructions_digest": "stable-policy",
        "vault_metadata": {
            "registry_identity": {"inode": 10},
            "vaults": [{"logical_root": "/vault", "physical_root": "/vault", "alias": None}],
            "directories": [
                {"path": "/", "identity": {"inode": 11, "uid": 1000, "mode": 0o40755},
                 "mount": {"mount_id": 11}},
                {"path": "/vault", "identity": {"inode": 12, "uid": 1000, "mode": 0o40755},
                 "mount": {"mount_id": 11}},
            ],
            "protection_owner": {"lineage_id": "same", "revision": 3},
            "historical_protections": [{
                "origin": {"kind": "retained_configuration_record"},
                "logical_boundary": {"path": "/logical", "observation": "same"},
                "physical_boundary": {
                    "path": "/physical", "alias": None,
                    "first_missing_component": None,
                    "directories": [{"path": "/", "identity": {"inode": 1},
                                     "mount": {"mount_id": 1, "unique_id": 1,
                                               "source": "same-volume"}}],
                    "terminal_directory": {"path": "/physical", "identity": {"inode": 2},
                                           "mount": {"mount_id": 1, "unique_id": 1,
                                                     "source": "same-volume"}},
                },
            }],
        },
    }
    current = deepcopy(previous)
    current["vault_metadata"]["protection_owner"]["revision"] = 4
    physical = current["vault_metadata"]["historical_protections"][0]["physical_boundary"]
    for item in (*physical["directories"], physical["terminal_directory"]):
        item["mount"]["mount_id"] = 2
        item["mount"]["unique_id"] = 2
    def config(data):
        return SimpleNamespace(canonical_payload=lambda: data)

    guard = lifecycle_owner._only_protected_root_observations_changed
    assert guard(config(previous), config(current))

    from the_hive.hive.lifecycle_boot import _observed_vault_config

    def observed_config(data):
        return SimpleNamespace(
            canonical_payload=lambda: data,
            vault_metadata=SimpleNamespace(directories=data["vault_metadata"]["directories"]),
        )

    predecessor = observed_config(previous)
    remounted = observed_config(current)
    assert _observed_vault_config(predecessor, remounted, needs_bridge=False) is remounted
    assert _observed_vault_config(predecessor, remounted, needs_bridge=True) is remounted
    changed_disk = deepcopy(current)
    changed_disk["vault_metadata"]["historical_protections"][0]["physical_boundary"]["terminal_directory"]["mount"]["source"] = "foreign-volume"
    assert _observed_vault_config(predecessor, observed_config(changed_disk), needs_bridge=False) is predecessor

    replaced_root = deepcopy(current)
    replaced_root["vault_metadata"]["directories"][1]["identity"]["inode"] = 13
    assert guard(config(previous), config(replaced_root))
    assert _observed_vault_config(predecessor, observed_config(replaced_root), needs_bridge=False) is predecessor

    only_root = deepcopy(previous)
    only_root["vault_metadata"]["protection_owner"]["revision"] = 4
    assert not guard(config(previous), config(only_root))
    only_root["vault_metadata"]["directories"][1]["identity"]["inode"] = 13
    assert guard(config(previous), config(only_root))

    for location, key, value in ((0, "inode", 14), (1, "uid", 0), (1, "mode", 0o40777)):
        drift = deepcopy(replaced_root)
        drift["vault_metadata"]["directories"][location]["identity"][key] = value
        assert not guard(config(previous), config(drift))
    drift = deepcopy(replaced_root)
    drift["vault_metadata"]["directories"][1]["mount"]["mount_id"] = 12
    assert not guard(config(previous), config(drift))
    aliased_old, aliased_new = deepcopy(previous), deepcopy(replaced_root)
    for candidate in (aliased_old, aliased_new):
        candidate["vault_metadata"]["vaults"][0]["alias"] = {"path": "/vault"}
    assert not guard(config(aliased_old), config(aliased_new))
    from the_hive.hive import config as config_owner

    old_config = SimpleNamespace(digest="sha256:" + "a" * 64,
                                 canonical_payload=lambda: previous)
    new_config = SimpleNamespace(digest="sha256:" + "b" * 64,
                                 canonical_payload=lambda: current)
    monkeypatch.setattr(config_owner, "_protection_config", lambda raw: old_config)
    source = SimpleNamespace(
        config=new_config, local_state=SimpleNamespace(physical_identity=(1, 2)),
        native_certificate={"pinned": True},
        _revalidate_acquired_inputs=lambda: None,
    )
    checkpoint = SimpleNamespace(
        immediate_predecessor=lambda: {"revision": 3, "config_bytes_base64": "eA=="},
        record={"revision": 4, "config_generation": new_config.digest},
        revalidate=lambda: None,
    )
    row = {"root": [1, 2], "registration": old_config.digest,
           "committed": {"witnessed": True}, "pending": None,
           "native_certificate": source.native_certificate}
    access = SimpleNamespace(revalidate=lambda: None,
                             location=lambda name: SimpleNamespace(revalidate=lambda: None))
    check = lifecycle_owner.HostLifecycleSource._check_committed_continuation
    prior_digest, added_projects = check(
        source, checkpoint, row, {"project-one": access, "project-two": access}
    )
    assert prior_digest == old_config.digest
    assert added_projects == ()
    with pytest.raises(HiveStateError, match="lifecycle_registration_continuation_source_changed"):
        check(source, checkpoint, {**row, "committed": None}, {"project-one": access})
    with pytest.raises(HiveStateError, match="lifecycle_registration_continuation_scope_changed"):
        check(source, SimpleNamespace(immediate_predecessor=checkpoint.immediate_predecessor,
                                      record={"revision": 5, "config_generation": new_config.digest}),
              row, {"project-one": access})
    for change in ("inode", "source", "options", "repository", "logical", "partial_mount"):
        drift = deepcopy(current)
        boundary = drift["vault_metadata"]["historical_protections"][0]
        if change == "inode":
            boundary["physical_boundary"]["terminal_directory"]["identity"]["inode"] = 9
        elif change == "source":
            boundary["physical_boundary"]["terminal_directory"]["mount"]["source"] = "other"
        elif change == "options":
            boundary["physical_boundary"]["terminal_directory"]["mount"]["options"] = ["ro"]
        elif change == "repository":
            drift["repositories"] = ["other"]
        elif change == "partial_mount":
            boundary["physical_boundary"]["terminal_directory"]["mount"]["unique_id"] = 1
        else:
            boundary["logical_boundary"]["path"] = "/changed"
        assert not guard(config(previous), config(drift))
