"""Private lifecycle integration owner for tests only.

The checkpoint below simulates the external host binding. Git, registered
storage, lifecycle state, witness records, and freshness CAS remain real and
are confined to the caller's temporary directory. It is no OS-native proof.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
from unittest.mock import patch

from the_hive.headless_write_scope import HeadlessWriteScopeStore
from the_hive.hive import lifecycle_owner, state as state_module
from the_hive.hive.config import HiveConfig, _hive_digest, load_agent_class_catalog
from the_hive.hive.lifecycle_owner import (
    LifecycleOriginLease,
    LifecycleOriginStatement,
    LifecycleSource,
    ProtectedLegacyStatement,
    digest,
)
from the_hive.hive.repositories import (
    CommonGitIdentity,
    HistoricalProtectionOrigin,
    HistoricalVaultProtection,
    ProtectionOwnerReference,
    _observe_historical_boundary,
    qualify_registered_metadata,
)
from the_hive.hive.runtime import build_hive_runtime
from the_hive.hive.state import (
    HiveStateError,
    HiveStateStore,
    LifecycleFreshnessCommitted,
    LifecycleFreshnessLease,
    LifecycleFreshnessPending,
    LifecycleFreshnessTransition,
)
from the_hive.worktree_lifecycle import WorktreeBinding, WorktreeLifecycleStore, _empty_document


ROOT = Path(__file__).resolve().parents[1]
_CATEGORIES = ("registration", "native", "uses", "ram", "producers", "claims", "maintenance")
_LOW_PRIORITY = ("ionice", "-c", "3", "nice", "-n", "19")


def _git(*args: str, cwd: Path | None = None) -> None:
    subprocess.run((*_LOW_PRIORITY, "git", *args), cwd=cwd, check=True, capture_output=True)


def _save_json(path: Path, value: object) -> None:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n"
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(raw, encoding="utf-8")
    os.replace(temporary, path)


def _matches_node(value: object, path: Path) -> bool:
    if type(value) is not dict or type(value.get("node")) is not dict:
        return False
    observed = path.stat()
    node = value["node"]
    return (node.get("device"), node.get("inode")) == (
        observed.st_dev, observed.st_ino
    )


def project(
    root: Path, *, name: str = "primary", remote: str = "https://github.com/example/repo.git",
):
    """Create a real, registered-style project and retain its one attestation."""
    container = root / name
    repository = container / "repo"
    worktrees = container / ".hive" / "worktrees"
    worktree = worktrees / "test"
    repository.mkdir(parents=True)
    worktrees.mkdir(parents=True)
    _git("init", "--quiet", "-b", "main", str(repository))
    _git("config", "user.email", "test@example.invalid", cwd=repository)
    _git("config", "user.name", "Lifecycle Test", cwd=repository)
    _git("config", "remote.origin.url", remote, cwd=repository)
    (repository / "baseline.txt").write_text("baseline\n", encoding="utf-8")
    _git("add", "baseline.txt", cwd=repository)
    _git("-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "baseline", cwd=repository)
    _git("worktree", "add", "--quiet", "--detach", str(worktree), "HEAD", cwd=repository)
    attestation = HeadlessWriteScopeStore(root / f"{name}-scope-state").create(
        f"agent.{name}", repository, worktree, base_ref=None,
        managed_worktree_root=worktrees,
    )
    binding = WorktreeBinding.from_creation_attestation(attestation)
    return container, binding, attestation


class _SimulatedHostCheckpoint:
    """Test double solely for the external accepted host checkpoint binding."""

    def __init__(self, record: dict):
        self._record = record
        self._closed = False
        source = state_module._VAULT_SOURCE_CONTEXT.get()
        self.lifecycle_source = None if source is state_module._SOURCE_CONTEXT_UNSET else source
        if self.lifecycle_source is not None:
            self.lifecycle_source.vault_opened()

    @property
    def record(self):
        self.revalidate()
        return self._record

    @property
    def record_digest(self):
        self.revalidate()
        return digest(self._record)

    def require_accepted(self):
        self.revalidate()

    def read_accepted_record(self):
        self.require_accepted()
        return self._record

    def read_accepted_config_binding(self):
        self.require_accepted()
        return self._record["config_bytes_base64"], digest(self._record)

    def revalidate(self):
        if self._closed:
            raise HiveStateError("test_checkpoint_closed")

    def close(self):
        if not self._closed:
            self._closed = True
            if self.lifecycle_source is not None:
                self.lifecycle_source.vault_closed()

    def __enter__(self):
        self.revalidate()
        return self

    def __exit__(self, *_args):
        self.close()


class _TestOrigin(LifecycleOriginLease):
    def __init__(self, owner: "_TestSource"):
        self.owner = owner

    @property
    def enrollment_id(self):
        self.revalidate()
        return self.owner.enrollment

    @property
    def freshness_lineage(self):
        self.revalidate()
        return self.owner.lineage

    def project_ids(self):
        self.revalidate()
        return tuple(sorted(self.owner.projects))

    def revalidate(self):
        self.owner.revalidate()

    def attest(self, kind, identity, original_bytes, proposed_digest):
        self.revalidate()
        if kind != "ENROLL" or original_bytes is not None:
            raise HiveStateError("test_origin_unavailable")
        projects = identity.get("projects")
        if (type(projects) is not list
                or tuple(project.get("repo_id") for project in projects) != self.project_ids()
                or not _matches_node(identity.get("root"), self.owner.state_root)
                or not _matches_node(identity.get("witness_root"), self.owner.root / "witness")
                or proposed_digest != self.owner.empty_digest):
            raise HiveStateError("test_origin_mismatch")
        for project in projects:
            checkout, common = self.owner.projects[project["repo_id"]]
            if (project.get("common") != common.to_payload()
                    or not _matches_node(project.get("source"), checkout)):
                raise HiveStateError("test_origin_mismatch")
        heads = tuple(
            (category, f"test-initial-{self.owner.enrollment[:12]}", self.owner.source_digests[category])
            for category in _CATEGORIES
        )
        return LifecycleOriginStatement(
            kind, digest(identity), None, proposed_digest, self.project_ids(),
            "test-namespace-created-empty", "test-first-enrollment", heads,
        )

    def attest_protected_legacy(self, identity, original_bytes):
        self.revalidate()
        heads = tuple(
            (category, f"test-current-{self.owner.enrollment[:12]}", self.owner.source_digests[category])
            for category in _CATEGORIES
        )
        return ProtectedLegacyStatement(
            digest(identity), digest(original_bytes), self.project_ids(), heads
        )


class _TestFreshness(LifecycleFreshnessLease):
    def __init__(self, owner: "_TestSource"):
        self.owner = owner

    def revalidate(self):
        self.owner.revalidate()

    @contextmanager
    def _locked(self):
        with self.owner.cas_path.open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def _read(self):
        return json.loads(self.owner.issuer_path.read_text(encoding="utf-8"))

    @staticmethod
    def _pending(value):
        return None if value is None else LifecycleFreshnessPending(
            LifecycleFreshnessTransition(**value["transition"]),
            value["fencing_token"], value["issuer_revision"],
        )

    @staticmethod
    def _committed(value):
        return None if value is None else LifecycleFreshnessCommitted(**value)

    def read_pending(self):
        with self._locked():
            return self._pending(self._read()["pending"])

    def read_committed(self):
        with self._locked():
            return self._committed(self._read()["committed"])

    def prepare(self, expected, transition):
        with self._locked():
            data = self._read()
            before = self._committed(data["committed"])
            if (data["pending"] is not None or before != expected
                    or transition.enrollment_id != self.owner.enrollment
                    or transition.freshness_lineage != self.owner.lineage
                    or transition.expected_issuer_revision != (0 if before is None else before.issuer_revision)
                    or transition.expected_witness_digest != (None if before is None else before.witness_digest)):
                raise HiveStateError("test_freshness_cas_conflict")
            data["fence"] += 1
            pending = LifecycleFreshnessPending(
                transition, data["fence"], transition.expected_issuer_revision + 1
            )
            data["pending"] = asdict(pending)
            _save_json(self.owner.issuer_path, data)
            return pending

    def commit(self, pending, witness_digest):
        with self._locked():
            data = self._read()
            if self._pending(data["pending"]) != pending or data["fence"] != pending.fencing_token:
                raise HiveStateError("test_freshness_cas_conflict")
            before = self._committed(data["committed"])
            transition = pending.transition
            committed = LifecycleFreshnessCommitted(
                self.owner.enrollment, self.owner.lineage,
                pending.issuer_revision + 1, pending.fencing_token,
                1 if before is None else before.witness_sequence + 2,
                witness_digest, transition.proposed_payload_digest,
                transition.project_binding_digest,
            )
            data.update(committed=asdict(committed), pending=None)
            _save_json(self.owner.issuer_path, data)
            return committed

    def recover(self, pending, evidence_digest):
        with self._locked():
            if (self._pending(self._read()["pending"]) != pending
                    or pending.transition.evidence_digest != evidence_digest):
                raise HiveStateError("test_freshness_cas_conflict")
            return pending

    def resume_pending(self, pending, evidence_digest):
        self.recover(pending, evidence_digest)
        with self._locked():
            data = self._read()
            if self._pending(data["pending"]) != pending:
                raise HiveStateError("test_freshness_cas_conflict")
            data["fence"] += 1
            resumed = replace(pending, fencing_token=data["fence"], issuer_revision=pending.issuer_revision + 1)
            data["pending"] = asdict(resumed)
            _save_json(self.owner.issuer_path, data)
            return resumed


class _TestSource(LifecycleSource):
    def __init__(
        self,
        root: Path,
        projects: dict[str, tuple[Path, CommonGitIdentity]],
        empty_digest: str,
        *,
        state_root: Path,
        allow_unavailable_projects: bool = False,
    ):
        self.root = root
        self.state_root = state_root
        self.projects = projects
        self.allow_unavailable_projects = allow_unavailable_projects
        self.empty_digest = empty_digest
        self.issuer_path = root / "owner" / "issuer.json"
        self.cas_path = root / "owner" / "issuer.lock"
        self.sources = root / "owner" / "sources"
        data = json.loads(self.issuer_path.read_text(encoding="utf-8"))
        self.enrollment, self.lineage = data["enrollment"], data["lineage"]
        self.source_digests = data["source_digests"]
        self.active = False
        self.pid = None
        self.origin = _TestOrigin(self)
        self.freshness = _TestFreshness(self)

    def revalidate(self):
        if not self.active or self.pid != os.getpid():
            raise HiveStateError("test_source_not_held")
        data = json.loads(self.issuer_path.read_text(encoding="utf-8"))
        if ((data["enrollment"], data["lineage"], data["source_digests"])
                != (self.enrollment, self.lineage, self.source_digests)):
            raise HiveStateError("test_source_changed")
        for category, expected in self.source_digests.items():
            if hashlib.sha256((self.sources / f"{category}.json").read_bytes()).hexdigest() != expected:
                raise HiveStateError("test_source_changed")
        for _, common in self.projects.values():
            try:
                info = common.path.stat()
            except FileNotFoundError:
                if self.allow_unavailable_projects:
                    continue
                raise
            if (info.st_dev, info.st_ino) != (common.device, common.inode):
                raise HiveStateError("test_project_changed")

    @contextmanager
    def hold(self):
        if self.active:
            raise HiveStateError("test_source_already_open")
        self.active, self.pid = True, os.getpid()
        try:
            self.revalidate()
            yield self.freshness, self.origin
            self.revalidate()
        finally:
            self.active, self.pid = False, None


@dataclass
class OwnerFixture:
    root: Path
    binding: WorktreeBinding | None
    attestation: object | None
    config: HiveConfig
    classes: object
    checkpoint_record: dict
    runtime: object | None = None
    state_root: Path | None = None

    @property
    def store(self) -> WorktreeLifecycleStore:
        assert self.runtime is not None
        return WorktreeLifecycleStore(self.runtime.state)

    @contextmanager
    def bindings(self):
        # This is the explicitly simulated external host checkpoint only.
        with (
            patch.object(HiveStateStore, "open_vault_protection_checkpoint",
                         staticmethod(lambda: _SimulatedHostCheckpoint(self.checkpoint_record))),
            patch.object(state_module, "_vault_root_path", lambda: self.root / "witness"),
            patch.object(lifecycle_owner, "_vault_root_path", lambda: self.root / "witness"),
        ):
            yield

    def open(self, *, first: bool = False, protected: bool = False, allow_unavailable_projects: bool = False):
        if self.runtime is not None:
            raise AssertionError("close before reopening")
        projects = {
            row["repo_id"]: (
                Path(row["project_container"]) / "repo", row["common_git_identity"]
            )
            for row in self.config.repositories
        }
        state_root = self.state_root or self.root / "state"
        source = _TestSource(
            self.root, projects, digest(lifecycle_owner.encode(_empty_document())),
            state_root=state_root,
            allow_unavailable_projects=allow_unavailable_projects,
        )
        with self.bindings():
            self.runtime = build_hive_runtime(
                self.config, self.classes,
                repository_roots={repo_id: checkout for repo_id, (checkout, _) in projects.items()},
                state_root=state_root, materialize_principals=first,
                lifecycle_source=source,
            )
            if first:
                if protected:
                    with self.runtime.state.locked():
                        self.runtime.state._replace_private_bytes_locked(
                            Path("worktree-lifecycle-v1.json"),
                            b'{"schema_version":1,"revision":1,"worktrees":{},'
                            b'"native_references":[{"reference_id":"opaque-old","created_at":1}]}\n',
                        )
                    self.store.adopt_protected_legacy()
                else:
                    self.store.enroll()
        return self.store

    def close(self):
        if self.runtime is not None:
            with self.bindings():
                self.runtime.close()
            self.runtime = None


def create_owner_fixture(
    root: Path, *, protected: bool = False, open_initial: bool = True,
    repositories: list[dict] | None = None,
    baseline_path: Path = ROOT / "tests/fixtures/hive/hive-enforced-valid.json",
    catalog_path: Path = ROOT / "tests/fixtures/hive/classes-valid.json",
) -> OwnerFixture:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    base = json.loads(baseline_path.read_text(encoding="utf-8"))
    binding = attestation = None
    if repositories is None:
        container, binding, attestation = project(
            root, remote=base["repositories"][0]["remote_identity"],
        )
        repositories = [{**base["repositories"][0], "project_container": str(container)}]
    else:
        base["principals"] = []

    vault = root / "test-vault"
    documentation_roots = []
    registered = []
    for row in repositories:
        documentation = vault / "docs" / row["repo_id"]
        documentation.mkdir(parents=True)
        documentation_roots.append(documentation)
        common = Path(row["project_container"]) / "repo" / ".git"
        info = common.stat()
        registered.append({
            **row, "documentation_root": str(documentation),
            "common_git_identity": CommonGitIdentity(common, info.st_dev, info.st_ino).to_payload(),
        })
    registry = root / "vault-registry.json"
    _save_json(registry, {"vaults": {"test-vault": {"path": str(vault)}}})
    initial = qualify_registered_metadata(
        registry, aliases={}, documentation_roots=tuple(documentation_roots)
    )
    boundary, opened = _observe_historical_boundary(vault, os.getuid())
    for fd in set(opened.values()):
        os.close(fd)
    origin = HistoricalProtectionOrigin(
        "retained_configuration_record", root / "config.json", "a" * 64,
        "sha256:" + "a" * 64, initial.generation, registry,
        initial.projection_digest, initial.vaults[0],
    )
    metadata = replace(
        initial, schema_version=2,
        historical_protections=(HistoricalVaultProtection(origin, boundary, boundary),),
        protection_owner=ProtectionOwnerReference("sha256:" + "b" * 64, 1),
    )
    base["schema_version"] = 3
    base["repositories"] = registered
    base["vault_metadata"] = metadata.to_payload()
    config = HiveConfig(
        3, base["mode"], tuple(base["repositories"]), tuple(base["principals"]),
        base["feature_flags"], _hive_digest(base), vault_metadata=metadata,
    )
    raw = json.dumps(config.canonical_payload(), sort_keys=True, separators=(",", ":")).encode()
    (root / "config.json").write_bytes(raw)
    classes = load_agent_class_catalog(catalog_path)
    checkpoint_record = {
        "config_bytes_base64": base64.b64encode(raw).decode(),
        "config_generation": config.digest,
        "source_raw_digest": hashlib.sha256(raw).hexdigest(),
        "source_config_path": str(root / "config.json"),
    }
    witness = root / "witness"
    witness.mkdir(mode=0o700)
    owner = root / "owner"
    sources = owner / "sources"
    sources.mkdir(parents=True)
    for category in _CATEGORIES:
        value = (
            {"config_digest": config.digest, "repositories": registered}
            if category == "registration" else {"rows": []}
        )
        _save_json(sources / f"{category}.json", value)
    _save_json(owner / "issuer.json", {
        "enrollment": hashlib.sha256(os.urandom(32)).hexdigest(),
        "lineage": hashlib.sha256(os.urandom(32)).hexdigest(),
        "fence": 0, "pending": None, "committed": None,
        "source_digests": {
            category: hashlib.sha256((sources / f"{category}.json").read_bytes()).hexdigest()
            for category in _CATEGORIES
        },
    })
    fixture = OwnerFixture(root, binding, attestation, config, classes, checkpoint_record)
    if open_initial:
        fixture.open(first=True, protected=protected)
    return fixture
