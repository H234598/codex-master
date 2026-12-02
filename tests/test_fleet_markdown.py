from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from the_hive import fleet_markdown, fleet_registry, server as server_module
from the_hive.fleet_registry import AgentDescriptor, Provider, RunnerKind
from the_hive.hive_policy import (
    MAX_COMMON_POLICY_BYTES,
    CommonPolicyError,
    load_common_policy,
)


_MARKDOWN_ROOT = Path(fleet_markdown.__file__).with_name("markdown")
_COMMON_BYTES = (_MARKDOWN_ROOT / "common.md").read_bytes()
_WEBARCHIVE_TRAILER = (
    "\n\n## Webarchive reference\n\n"
    f"Bei einem Webarchiv-Fallback die paketlokale Referenz unter `{_MARKDOWN_ROOT / 'Webarchive-Recherche-Fallbacks.md'}` "
    "lesen. Die Diensteliste nur bei Bedarf laden.\n"
).encode("utf-8")
_VISUAL_COMPANION_RULE = """## Visual Companion

Entscheide pro Frage oder Arbeitsschritt, nicht pauschal pro Session. Bei
visuellen Inhalten oder visuellen Entscheidungen (etwa App-/Mobile-/UI-Design,
GitHub-Docs-Webseiten, Layout, visueller Hierarchie oder visuellen
Designvergleichen) lade zuerst `superpowers:brainstorming` und danach dessen
`visual-companion.md` vollständig, bevor du eine visuelle Richtung festlegst
oder visuelle Arbeit delegierst. Textuelle Anforderungen, API-, Datenmodell-
oder Backendentscheidungen sowie reine Trade-off-Listen lösen diese Regel
nicht aus. Fehlt die Companion-Ressource, behaupte nicht, sie sei geladen:
blockiere oder eskaliere menschenlesbar mit
`visual_companion_unavailable`. Wenn providerseitig die für den Companion
erforderlichen ausführbaren Scripts nicht verfügbar sind, darf der Guide
geladen werden, aber die Ausführung bleibt explizit
`visual_companion_unavailable`; verwende keine Scheinfunktion oder
Übergangslösung.
""".encode("utf-8")
_PCLOUD_RIPGREP_GLOBS = (
    b"--glob '!pCloudDrive/**'",
    b"--glob '!pCloud/**'",
    b"--glob '!**/pCloudDrive/**'",
    b"--glob '!**/pCloud/**'",
)
_PCLOUD_ROOT_RULE = (
    "`/home/teladi/pCloud` darf nicht als Suchwurzel übergeben werden"
).encode("utf-8")
_PCLOUD_GREP_RULE = "Normales GNU `grep` nicht verwenden".encode("utf-8")
_PCLOUD_EXCEPTION_RULE = (
    "Explizite Suche im jeweils benannten pCloud-Namensraum ist die einzige Ausnahme"
).encode("utf-8")
_PUBLIC_DOCUMENTATION_OPSEC_REFERENCE = (
    b"docs/development.md#public-documentation-opsec"
)
_PUBLIC_DOCUMENTATION_OPSEC_CATEGORIES = (
    "personal identifiers",
    "secrets and credentials",
    "internal resource identifiers",
    "private network addresses and local absolute paths",
    "raw logs, stack traces, or screenshots",
)
_RUNTIME_MIGRATION_POLICY_SOURCE = (
    b"src/the_hive/markdown/runtime-migration-policy-v1.json"
)
_RUNTIME_MIGRATION_POLICY_BEGIN = b"<!-- hive-runtime-migration-policy-v1:begin "
_TEAMLEAD_RUNTIME_MIGRATION_MARKERS = (
    b"Keep a small feature change separate from a runtime or installation migration.",
    b"scope/budget gate",
    b"separate prerequisite work package",
    b"read-only live preflight before development and before a requested cutover.",
    b"focused tests before a final independent review",
    b"real consumer E2E contract",
    b"bound dry run, CAS/fencing, journal, rollback/HOLD, secrecy, and "
    b"bounded telemetry",
    b"no Install, Activate, Reload, or Cutover authority.",
    b"explicitly named, attested predecessor input",
)
_TEAMLEAD_DIAGNOSTIC_EVIDENCE_MARKERS = (
    b"Keep diagnostic, reviewed remediation, and activation gates separate.",
    b"reviewed, bounded, secret-free telemetry before a proven root cause",
    b"not a second authority and cannot open product activation.",
    b"real-live fixture is required before activation or cutover, not before "
    b"policy or diagnostic integration.",
    b"Install, Activate, Observe, and Final Commit as separate gated phases.",
    b"attested compatibility matrix of manager, runtime, and client versions",
    b"stale evidence cannot open a gate.",
    b"one live or canary attempt for each evidence-changing, reviewed commit",
    b"do not repeat blindly.",
    b"two generic or blind outcomes despite improved classification, HOLD",
    b"native platform diagnostics or an explicit user decision",
    b"versioned, closed failure classifier needs a negative matrix",
    b"unknown remains fail-closed.",
    b"manager syntax/transport, namespace/sandbox, helper, then product logic.",
    b"Stop at the first red layer.",
    b"A canary must not mutate canonical artifacts.",
    b"After two blind diagnostic revisions, HOLD; do not commission a third "
    b"classifier architecture.",
    b"immutable, redacted pre-baseline",
    b"post-baseline and quiescence as results.",
    b"Recheck ownership immediately before cleanup mutation; never touch "
    b"foreign objects.",
    b"Prioritize cleanup outcome over primary diagnosis.",
    b"diagnostic harness by files, production LOC, failure families, and live "
    b"attempts.",
    b"design review and a simpler native alternative.",
    b"full runtime redesign against a local tested minimal fix",
    b"prefer that minimal fix when it closes the root cause.",
)
_QUEEN_RUNTIME_MIGRATION_MARKERS = (
    b"runtime-migration-policy-v1.json",
    b"no live lifecycle authority: do not Install, Activate, Reload, or Cutover.",
    b"only read-only, attested evidence",
    b"do not infer a live authority or a compatibility fallback.",
)
_QUEEN_DIAGNOSTIC_EVIDENCE_MARKERS = (
    b"Keep diagnostic, reviewed remediation, and activation gates separate.",
    b"bounded telemetry may be received only as non-authoritative evidence",
    b"never a second authority and cannot open product activation.",
    b"real-live fixture is required before activation or cutover, not before "
    b"policy or diagnostic integration.",
    b"Missing, stale, or contradictory live evidence is fail-closed.",
    b"two generic or blind outcomes despite improved classification, report HOLD",
    b"native platform diagnostics or an explicit user decision",
    b"After two blind diagnostic revisions, report mandatory HOLD; do not "
    b"request a third classifier architecture.",
)
_WORKER_RUNTIME_MIGRATION_MARKERS = (
    b"Do not activate an unbound runtime migration or an unbound cutover.",
    b"no Install, Activate, Reload, or Cutover authority.",
    b"only its explicitly named, attested predecessor input",
    b"never a legacy or fallback runtime path.",
    b"redacted, secret-free, and bounded.",
)
_WORKER_DIAGNOSTIC_EVIDENCE_MARKERS = (
    b"Keep diagnostic, reviewed remediation, and activation gates separate.",
    b"reviewed, bounded, secret-free telemetry before a proven root cause",
    b"cannot open product activation.",
    b"real-live fixture is required before activation or cutover, not before "
    b"policy or diagnostic integration.",
    b"Do not perform product activation, repeat a live or canary attempt, or "
    b"commission runtime architecture.",
    b"missing compatibility matrix, missing negative matrix for the versioned "
    b"closed failure classifier, or an unknown failure as fail-closed",
    b"immutable redacted pre-baseline",
    b"post-baseline and quiescence",
    b"A canary must not mutate canonical artifacts.",
    b"Never clean up a foreign object",
    b"cleanup result that takes priority over primary diagnosis",
    b"scope-/complexity-budget exceedance",
    b"two blind diagnostic revisions as HOLD; do not propose a third classifier "
    b"architecture.",
    b"local tested minimal fix when it closes the root cause.",
)


def _agent(
    runner: RunnerKind = RunnerKind.CODEX_CLI,
    skill_profile: str = "worker",
) -> AgentDescriptor:
    provider = (
        Provider.GEMINI_API
        if runner is RunnerKind.GEMINI_CLI
        else Provider.OPENAI_CHATGPT
    )
    return AgentDescriptor(
        agent_id="a1",
        series_prefix="a",
        ordinal=1,
        label="Agentin A1",
        runner=runner,
        provider=provider,
        model="test-model",
        account_id=None,
        home=Path("/unused/a1"),
        session="agent-a1",
        enabled=True,
        skill_profile=skill_profile,
    )


def test_codex_projection_preserves_artifact_api_and_profile_path() -> None:
    agent = _agent()
    class_name = "AGENTS.class-worker.md"
    expected_primary = (
        _COMMON_BYTES
        + (
            "\n\n## Active class profile\n\n"
            f"Read `./{class_name}` before acting. "
            "Only that class profile is active in this home.\n"
        ).encode()
        + _WEBARCHIVE_TRAILER
    )
    expected_artifacts = {
        "AGENTS.md": expected_primary,
        class_name: (_MARKDOWN_ROOT / "classes" / "worker.md").read_bytes(),
    }

    projection = fleet_markdown.fleet_markdown_projection(agent)

    assert dict(projection.artifacts) == expected_artifacts
    assert fleet_markdown.fleet_markdown_artifacts(agent) == expected_artifacts
    assert type(fleet_markdown.fleet_markdown_artifacts(agent)) is dict
    assert fleet_markdown.fleet_markdown_file_names(agent) == set(expected_artifacts)


def test_gemini_projection_preserves_provider_paths() -> None:
    agent = _agent(RunnerKind.GEMINI_CLI)
    class_name = "AGENTS.class-worker.md"
    expected_primary = (
        _COMMON_BYTES
        + (f"\n\n## Active class profile\n\n@./{class_name}\n").encode()
        + _WEBARCHIVE_TRAILER
    )
    expected_artifacts = {
        ".gemini/GEMINI.md": expected_primary,
        f".gemini/{class_name}": (
            _MARKDOWN_ROOT / "classes" / "worker.md"
        ).read_bytes(),
    }

    projection = fleet_markdown.fleet_markdown_projection(agent)

    assert dict(projection.artifacts) == expected_artifacts
    assert fleet_markdown.fleet_markdown_artifacts(agent) == expected_artifacts


def test_providers_share_exact_common_prefix_and_only_reference_class_body() -> None:
    class_name = b"AGENTS.class-worker.md"
    worker_body = (_MARKDOWN_ROOT / "classes" / "worker.md").read_bytes()
    codex = fleet_markdown.fleet_markdown_projection(_agent())
    gemini = fleet_markdown.fleet_markdown_projection(_agent(RunnerKind.GEMINI_CLI))

    for projection in (codex, gemini):
        primary = projection.artifacts[projection.metadata.provider_artifact_name]
        suffix = primary[len(_COMMON_BYTES) :]
        assert primary[: len(_COMMON_BYTES)] == _COMMON_BYTES
        assert suffix.count(class_name) == 1
        assert worker_body not in primary


def test_pcloud_search_policy_projects_to_all_effective_catalog_profiles_and_provider_homes() -> (
    None
):
    contract = load_common_policy()
    profiles = server_module._known_runtime_skill_profiles("test_invalid_profile")
    assert profiles == frozenset(
        {
            "goettin",
            "gottbiene",
            "koenigin",
            "spezialistin",
            "teamleiterin",
            "worker",
        }
    )

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        for profile in sorted(profiles):
            projection = fleet_markdown.fleet_markdown_projection(
                _agent(runner, profile)
            )
            primary = projection.artifacts[projection.metadata.provider_artifact_name]
            class_artifact = projection.artifacts[
                projection.metadata.class_artifact_name
            ]
            normalized_primary = b" ".join(primary.split())
            class_name = f"AGENTS.class-{profile}.md"
            expected_class_artifact_name = (
                f".gemini/{class_name}"
                if runner is RunnerKind.GEMINI_CLI
                else class_name
            )

            assert primary.startswith(contract.common_bytes)
            assert projection.metadata.class_profile == profile
            assert (
                projection.metadata.class_artifact_name == expected_class_artifact_name
            )
            for glob in _PCLOUD_RIPGREP_GLOBS:
                assert primary.count(glob) == 1
            assert _PCLOUD_GREP_RULE in normalized_primary
            assert _PCLOUD_ROOT_RULE in normalized_primary
            assert _PCLOUD_EXCEPTION_RULE in normalized_primary
            assert not class_artifact.startswith(contract.common_bytes)
            for glob in _PCLOUD_RIPGREP_GLOBS:
                assert glob not in class_artifact
            assert _PCLOUD_GREP_RULE not in class_artifact
            assert _PCLOUD_ROOT_RULE not in class_artifact
            assert _PCLOUD_EXCEPTION_RULE not in class_artifact


def test_public_documentation_opsec_policy_is_source_linked_and_projects_to_core_homes() -> (
    None
):
    common_source = (_MARKDOWN_ROOT / "common.md").read_bytes()
    development_document = (
        _MARKDOWN_ROOT.parents[2] / "docs" / "development.md"
    ).read_text(encoding="utf-8")

    assert _PUBLIC_DOCUMENTATION_OPSEC_REFERENCE in common_source
    assert "## Public documentation OPSEC" in development_document
    for category in _PUBLIC_DOCUMENTATION_OPSEC_CATEGORIES:
        assert category in development_document

    contract = load_common_policy()
    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        for profile in ("koenigin", "teamleiterin", "worker"):
            projection = fleet_markdown.fleet_markdown_projection(
                _agent(runner, profile)
            )
            primary = projection.artifacts[projection.metadata.provider_artifact_name]

            assert primary[: len(contract.common_bytes)] == common_source
            assert _PUBLIC_DOCUMENTATION_OPSEC_REFERENCE in primary


def test_visual_companion_rule_is_identical_in_teamlead_profiles_and_providers() -> (
    None
):
    teamlead_bodies = {
        profile: (_MARKDOWN_ROOT / "classes" / f"{profile}.md").read_bytes()
        for profile in ("teamleiterin", "teamlead")
    }

    for body in teamlead_bodies.values():
        assert body.count(_VISUAL_COMPANION_RULE) == 1

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        for profile, body in teamlead_bodies.items():
            projection = fleet_markdown.fleet_markdown_projection(
                _agent(runner, profile)
            )
            assert projection.artifacts[projection.metadata.class_artifact_name] == body
            assert (
                _VISUAL_COMPANION_RULE
                in projection.artifacts[projection.metadata.class_artifact_name]
            )


def test_visual_companion_rule_is_absent_from_worker_and_queen_profiles() -> None:
    for profile in ("worker", "koenigin"):
        body = (_MARKDOWN_ROOT / "classes" / f"{profile}.md").read_bytes()
        assert _VISUAL_COMPANION_RULE not in body

        for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
            projection = fleet_markdown.fleet_markdown_projection(
                _agent(runner, profile)
            )
            assert (
                _VISUAL_COMPANION_RULE
                not in projection.artifacts[projection.metadata.class_artifact_name]
            )


def test_runtime_migration_policy_materializes_to_role_homes() -> None:
    """Managed role homes retain the named migration gate without live authority."""
    contract = load_common_policy()
    class_markers = {
        "koenigin": (
            _QUEEN_RUNTIME_MIGRATION_MARKERS + _QUEEN_DIAGNOSTIC_EVIDENCE_MARKERS
        ),
        "teamleiterin": (
            _TEAMLEAD_RUNTIME_MIGRATION_MARKERS + _TEAMLEAD_DIAGNOSTIC_EVIDENCE_MARKERS
        ),
        "worker": (
            _WORKER_RUNTIME_MIGRATION_MARKERS + _WORKER_DIAGNOSTIC_EVIDENCE_MARKERS
        ),
    }

    source_path = _MARKDOWN_ROOT / "runtime-migration-policy-v1.json"
    source_digest = hashlib.sha256(source_path.read_bytes()).hexdigest().encode("ascii")
    assert _RUNTIME_MIGRATION_POLICY_BEGIN in contract.common_bytes
    assert b'"source_digest":"sha256:' + source_digest + b'"' in contract.common_bytes
    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        for profile, markers in class_markers.items():
            projection = fleet_markdown.fleet_markdown_projection(
                _agent(runner, profile)
            )
            primary = projection.artifacts[projection.metadata.provider_artifact_name]
            class_artifact = projection.artifacts[
                projection.metadata.class_artifact_name
            ]
            normalized_class = b" ".join(class_artifact.split())

            assert primary.startswith(contract.common_bytes)
            assert _RUNTIME_MIGRATION_POLICY_BEGIN in primary
            assert _RUNTIME_MIGRATION_POLICY_SOURCE in class_artifact
            for marker in markers:
                assert marker in normalized_class


def test_both_teamlead_role_profiles_share_runtime_migration_contract() -> None:
    """Keep the direct and persistent team-lead profiles equally bounded."""
    for profile in ("teamlead", "teamleiterin"):
        body = (_MARKDOWN_ROOT / "classes" / f"{profile}.md").read_bytes()
        normalized_body = b" ".join(body.split())

        for marker in (
            _TEAMLEAD_RUNTIME_MIGRATION_MARKERS + _TEAMLEAD_DIAGNOSTIC_EVIDENCE_MARKERS
        ):
            assert marker in normalized_body


def test_projection_metadata_exposes_bounded_contract_and_full_digest() -> None:
    projection = fleet_markdown.fleet_markdown_projection(_agent())
    metadata = projection.metadata
    primary = projection.artifacts[metadata.provider_artifact_name]

    assert metadata.schema_version == 1
    assert metadata.generation == 15
    assert metadata.common_digest == hashlib.sha256(_COMMON_BYTES).hexdigest()
    assert metadata.common_size == len(_COMMON_BYTES) <= MAX_COMMON_POLICY_BYTES
    assert metadata.provider_artifact_name == "AGENTS.md"
    assert metadata.provider_artifact_digest == hashlib.sha256(primary).hexdigest()
    assert metadata.provider_artifact_size == len(primary)
    assert metadata.class_profile == "worker"
    assert metadata.class_artifact_name == "AGENTS.class-worker.md"


def test_provider_projection_digests_are_deterministic_and_distinct() -> None:
    codex_first = fleet_markdown.fleet_markdown_projection(_agent())
    codex_second = fleet_markdown.fleet_markdown_projection(_agent())
    gemini = fleet_markdown.fleet_markdown_projection(_agent(RunnerKind.GEMINI_CLI))

    assert codex_first.metadata == codex_second.metadata
    assert dict(codex_first.artifacts) == dict(codex_second.artifacts)
    assert codex_first.metadata.common_digest == gemini.metadata.common_digest
    assert (
        codex_first.metadata.provider_artifact_digest
        != gemini.metadata.provider_artifact_digest
    )


def test_canonical_header_remains_first_in_both_provider_artifacts() -> None:
    expected_header = (
        b'<!-- codex-master-common-policy:{"generation":15,"schema_version":1} -->'
    )

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        projection = fleet_markdown.fleet_markdown_projection(_agent(runner))
        primary = projection.artifacts[projection.metadata.provider_artifact_name]
        assert primary.splitlines()[0] == expected_header


def test_both_provider_projections_carry_same_annotation_response_policy() -> None:
    contract = load_common_policy()
    required_inline_link = "[(A)](<Antwortziel>#<Antwortueberschrift>)".encode("utf-8")
    obsolete_line = (
        "Beantwortung der Frage am TT.MMJJJJ durch: <Biene> -: "
        "[[<Antwortziel>#<Antwortüberschrift>|<Antwortüberschrift>]]"
    ).encode("utf-8")

    projections = [
        fleet_markdown.fleet_markdown_projection(_agent()),
        fleet_markdown.fleet_markdown_projection(_agent(RunnerKind.GEMINI_CLI)),
    ]

    for projection in projections:
        primary = projection.artifacts[projection.metadata.provider_artifact_name]
        assert primary.startswith(contract.common_bytes)
        assert required_inline_link in primary
        assert obsolete_line not in primary
        assert projection.metadata.common_digest == contract.common_digest
        assert projection.metadata.generation == contract.generation == 15


def test_both_provider_projections_keep_annotation_marker_sidecars_read_only() -> None:
    contract = load_common_policy()
    required_fragments = [
        b"Annotation-Marker-Sidecars under `.obsidian/plugins/annotation-marker/annotations/` are exclusively read-only input sources",
        b"write the response, `(A)` link, explanation, decision, status, and every other change exclusively to the vault-relative original Markdown file",
        b"Never write, create, delete, rewrite, or append sidecars",
        b"If a sidecar and its original conflict, leave both unchanged",
        b"annotation_sidecar_original_conflict",
    ]

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        projection = fleet_markdown.fleet_markdown_projection(_agent(runner))
        primary = projection.artifacts[projection.metadata.provider_artifact_name]
        normalized_primary = b" ".join(primary.split())

        assert primary.startswith(contract.common_bytes)
        for fragment in required_fragments:
            assert fragment in normalized_primary
        assert projection.metadata.generation == contract.generation == 15


def test_both_provider_projections_carry_corrected_annotation_heading_and_guards() -> (
    None
):
    contract = load_common_policy()
    required_fragments = [
        (
            "## <exakte Annotation-Überschrift ohne finale ID> — "
            "[<Annotation-ID>](<eindeutiger Link auf referenzierten "
            "Annotationsabschnitt oder dessen Überschrift>)"
        ).encode("utf-8"),
        "sichtbare ID bleibt unverändert".encode("utf-8"),
        "kein Wikilink für den Heading-Identifier".encode("utf-8"),
        b"fail-closed",
        "passender vorhandener Rückverweis wird wiederverwendet".encode("utf-8"),
        "nichtpassender vorhandener Rückverweis ist ein Blocker".encode("utf-8"),
        "nie eine zweite Zeile".encode("utf-8"),
    ]

    projections = [
        fleet_markdown.fleet_markdown_projection(_agent()),
        fleet_markdown.fleet_markdown_projection(_agent(RunnerKind.GEMINI_CLI)),
    ]

    for projection in projections:
        primary = projection.artifacts[projection.metadata.provider_artifact_name]
        assert primary.startswith(contract.common_bytes)
        for fragment in required_fragments:
            assert fragment in primary
        assert projection.metadata.common_digest == contract.common_digest


def test_both_provider_projections_carry_identical_inline_and_multi_source_guards() -> (
    None
):
    contract = load_common_policy()
    required_fragments = [
        (
            "Eine Inline-Annotation verwendet die umgebende Markdown-Überschrift "
            "nur dann unverändert als Basisteil der Antwortüberschrift"
        ).encode("utf-8"),
        (
            "weder einen terminalen Annotation-Identifier noch einen "
            "konfliktierenden ID-Link enthält"
        ).encode("utf-8"),
        "Andernfalls gilt fail-closed: keine Dokumentmutation".encode("utf-8"),
        "niemals automatisch abschneiden, entfernen oder normalisieren".encode("utf-8"),
        (
            "Die Antwortüberschrift hängt ausschließlich den aktuellen verlinkten "
            "Annotation-Identifier am Ende an"
        ).encode("utf-8"),
        (
            "Bei mehreren Quellkapiteln sind vor jeder Mutation alle tatsächlich "
            "referenzierten Quellüberschriften eindeutig aufzulösen"
        ).encode("utf-8"),
        (
            "Der Antworttext enthält für jede tatsächlich referenzierte "
            "Quellüberschrift genau einen normalen Markdown-Link"
        ).encode("utf-8"),
        (
            "Jeder jeweilige Quellabschnitt enthält genau einen idempotenten "
            "Rückverweis auf dieselbe Antwort"
        ).encode("utf-8"),
        (
            "Fehlt, ist mehrdeutig oder konfliktierend eine Quelle, wird die "
            "gesamte Mehrquellenmutation fail-closed blockiert"
        ).encode("utf-8"),
        "weder Antwortkapitel noch irgendein Rückverweis".encode("utf-8"),
    ]

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        projection = fleet_markdown.fleet_markdown_projection(_agent(runner))
        primary = projection.artifacts[projection.metadata.provider_artifact_name]
        normalized_primary = b" ".join(primary.split())

        assert primary[: len(contract.common_bytes)] == contract.common_bytes
        for fragment in required_fragments:
            assert fragment in normalized_primary
        assert projection.metadata.common_digest == contract.common_digest


def test_storage_and_model_policies_project_to_core_profiles() -> None:
    contract = load_common_policy()
    heading = b"## Hive-weite Speicherordnung und automatische Bereinigung\n"
    start = contract.common_bytes.index(heading)
    end = contract.common_bytes.index(b"## Public documentation OPSEC", start)
    policy = contract.common_bytes[start:end]

    model_start = contract.common_bytes.index(b"## Hive-weite GPT-Modellwahl\n")
    model_end = contract.common_bytes.index(b"## Hive-wide replacement", model_start)
    model_policy = contract.common_bytes[model_start:model_end]

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        for profile in ("admin", "koenigin", "teamleiterin", "worker"):
            projection = fleet_markdown.fleet_markdown_projection(_agent(runner, profile))
            primary = projection.artifacts[projection.metadata.provider_artifact_name]
            assert primary.startswith(contract.common_bytes)
            assert policy in primary
            assert model_policy in primary
            assert projection.metadata.generation == contract.generation == 15


def test_review_reporting_policy_projects_to_core_profiles_for_both_providers() -> None:
    policy = """## Hive-weite Prüf- und Berichtskette ohne künstliche Reparaturschleifen

- Künstliche Zeitgrenzen in der Prüf- und Berichtskette dürfen keine unnötigen Reparaturschleifen auslösen.
- Ein selbst gesetztes Prüf-, Review-, Warte- oder Berichtszeitfenster und sein Ablauf belegen für sich keinen Produktfehler. Fehlende oder verspätete Rückmeldungen sind als offene Evidenz zu behandeln, nicht als bestätigter Defekt oder grüner Abschluss.
- Vorliegende gültige Ergebnisse und laufende Arbeit bleiben erhalten. Setze am belegten Stand fort; verlängere ein frei gewähltes Zeitfenster bei Bedarf, statt allein wegen seines Ablaufs Arbeit neu zu starten, Quellen zu ändern oder zusätzliche Reparaturrunden zu eröffnen. Eine neue Reparatur braucht einen konkret belegten Fehler oder eine begründete Fehlerannahme.
- Tatsächliche Sicherheits-, Plattform-, Ressourcen-, Eigentums- und verbindliche Produktgrenzen bleiben wirksam. Ein harter Abbruch wird als solcher berichtet und erteilt weder Reparatur- noch Umgehungsautorität. Die festgelegten Antwortprüfintervalle bleiben unverändert; notwendige Prüfnachweise dürfen weder entfallen noch als bestanden erfunden werden.""".encode(
        "utf-8"
    )

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        for profile in ("koenigin", "teamleiterin", "worker"):
            projection = fleet_markdown.fleet_markdown_projection(
                _agent(runner, profile)
            )
            primary = projection.artifacts[projection.metadata.provider_artifact_name]
            assert policy in primary


def test_new_tl_and_worker_session_account_policy_projects_to_core_profiles() -> None:
    policy = """## Hive-weite Accountwahl für neue TL- und Workerinnen-Sessions

- Komplett neue Teamleiterinnen- und Workerinnen-Sessions, die keine vorhandene Session resumen, werden auf dem nächsten freien und benutzbaren Account mit der größten verbleibenden Wochenquote gestartet. Bei vergleichbaren Wochenrestquoten hat beispielsweise ein Account mit 70 % Vorrang vor einem Account mit 12 %.
- Maßgeblich ist der aktuell verbleibende prozentuale Wochenanteil, nicht das feste Wochenkontingent oder die bereits verbrauchte Quote. Die Auswahl beruht auf gültiger, frischer und vergleichbarer Evidenz. Bestehende Authentifizierungs-, Quota-, Capability-, Ressourcen- und Reservierungsgates bleiben verbindlich; fehlende, veraltete oder unbekannte Wochenwerte dürfen nicht als verfügbare Quote erfunden werden.
- Diese Erstwahlregel gilt nicht für Resumes. Bestehende Account- und Sessionbindungen sowie die Regeln für Accountwechsel und Context-Resets bleiben unverändert. Die neue Rangfolge erteilt keine Erlaubnis, aktive Sessions opportunistisch zu rotieren oder neu zu starten.""".encode(
        "utf-8"
    )

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        for profile in ("koenigin", "teamleiterin", "worker"):
            projection = fleet_markdown.fleet_markdown_projection(
                _agent(runner, profile)
            )
            primary = projection.artifacts[projection.metadata.provider_artifact_name]
            assert policy in primary


def test_shellcheck_policy_projects_to_core_profiles_for_both_providers() -> None:
    policy = """## Hive-weite ShellCheck-Pflicht

- ShellCheck muss in allen Hive-Entwicklungs-, Ausführungs- und Prüfumgebungen installiert und über `shellcheck` ausführbar sein.
- Setze ShellCheck sinnvoll ein, insbesondere wenn unterstützter Shellcode neu erstellt, geändert oder geprüft wird. Wähle den tatsächlichen Shell-Dialekt; ein Lintlauf ersetzt weder Syntaxprüfung noch funktionale Tests.
- Behebe relevante Befunde. Begründe nötige Ausnahmen eng am betroffenen Code; pauschale Unterdrückungen sind kein Ersatz für eine Prüfung. Fehlt ShellCheck oder wurde die Prüfung nicht ausgeführt, darf kein erfolgreicher ShellCheck-Nachweis behauptet werden.""".encode(
        "utf-8"
    )

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        for profile in ("koenigin", "teamleiterin", "worker"):
            projection = fleet_markdown.fleet_markdown_projection(
                _agent(runner, profile)
            )
            primary = projection.artifacts[projection.metadata.provider_artifact_name]
            assert policy in primary


def test_both_provider_projections_carry_openai_stickiness_and_reset_gate() -> None:
    contract = load_common_policy()
    required_fragments = [
        "Bei aktiver OpenAI-Arbeit so lange wie möglich und mindestens themenbezogen auf demselben OpenAI-Account bleiben".encode(
            "utf-8"
        ),
        "Prompt-/Context-Cache accountgebunden ist".encode("utf-8"),
        "kein opportunistischer Wechsel".encode("utf-8"),
        "frischer, reset-konsistenter Snapshot über alle Accounts zugleich".encode(
            "utf-8"
        ),
        "unter 10% Rest im jeweils zeitlich höchsten vorhandenen Abo-Fenster; Monat vor Woche".encode(
            "utf-8"
        ),
        "Fehlende, stale, widersprüchliche oder nicht vergleichbare Daten blockieren automatische Aktion fail-closed".encode(
            "utf-8"
        ),
        "Account ohne Wochen-/Monatsfenster liefert keinen positiven Ersatz-Headroom".encode(
            "utf-8"
        ),
        "Session erhalten/schlafen/resumen, nicht opportunistisch rotieren".encode(
            "utf-8"
        ),
    ]

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        projection = fleet_markdown.fleet_markdown_projection(_agent(runner))
        primary = projection.artifacts[projection.metadata.provider_artifact_name]

        assert primary.startswith(contract.common_bytes)
        for fragment in required_fragments:
            assert fragment in primary
        assert projection.metadata.generation == contract.generation == 15


def test_both_provider_projections_carry_side_effect_free_external_plan_handoff():
    contract = load_common_policy()
    required_fragments = [
        "Zwischenablage weder automatisch lesen, entdecken, verwenden noch verändern".encode(
            "utf-8"
        ),
        "bereits vorhandener Zwischenablageinhalt bleibt unverändert".encode("utf-8"),
        "validierten absoluten Markdown-Dateipfad exakt auf stdout".encode("utf-8"),
        "variierende sichtbare Desktop-Benachrichtigung".encode("utf-8"),
        "vollständigen absoluten Pfad enthalten".encode("utf-8"),
        "keine Aussage über Kopieren oder das Ablegen in die Zwischenablage".encode(
            "utf-8"
        ),
    ]

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        projection = fleet_markdown.fleet_markdown_projection(_agent(runner))
        primary = projection.artifacts[projection.metadata.provider_artifact_name]
        normalized_primary = b" ".join(primary.split())

        assert primary.startswith(contract.common_bytes)
        for fragment in required_fragments:
            assert fragment in normalized_primary
        for backend in (b"wl-copy", b"xclip", b"xsel"):
            assert backend not in primary
        assert projection.metadata.generation == contract.generation == 15


def test_both_provider_projections_carry_unencoded_local_file_link_contract() -> None:
    contract = load_common_policy()
    required_fragments = [
        b"[[Projekte/PVE4/Datei mit Leerzeichen|Text]]",
        b"[Text](<Projekte/PVE4/Datei mit Leerzeichen.md#Abschnitt>)",
        b"[Text](</absoluter/Pfad/Datei mit Leerzeichen.md:42>)",
        b"Never replace spaces in local filesystem link targets with `%20`",
        b"Never use `file://` or `vscode://`",
    ]

    for runner in (RunnerKind.CODEX_CLI, RunnerKind.GEMINI_CLI):
        projection = fleet_markdown.fleet_markdown_projection(_agent(runner))
        primary = projection.artifacts[projection.metadata.provider_artifact_name]
        normalized_primary = b" ".join(primary.split())

        assert primary.startswith(contract.common_bytes)
        for fragment in required_fragments:
            assert fragment in normalized_primary
        assert projection.metadata.common_digest == contract.common_digest


@pytest.mark.parametrize("profile", ["../../worker", "worker.md", "", "x" * 65])
def test_invalid_profile_falls_back_only_to_generic_class_projection(
    profile: str,
) -> None:
    projection = fleet_markdown.fleet_markdown_projection(_agent(skill_profile=profile))

    assert projection.metadata.class_profile == "generic"
    assert projection.metadata.class_artifact_name == "AGENTS.class-generic.md"
    assert (
        projection.artifacts["AGENTS.class-generic.md"]
        == (_MARKDOWN_ROOT / "classes" / "generic.md").read_bytes()
    )
    assert (
        projection.metadata.common_digest == hashlib.sha256(_COMMON_BYTES).hexdigest()
    )


def test_profile_normalization_and_known_class_body_are_preserved() -> None:
    projection = fleet_markdown.fleet_markdown_projection(
        _agent(skill_profile="  WORKER  ")
    )

    assert projection.metadata.class_profile == "worker"
    assert (
        projection.artifacts["AGENTS.class-worker.md"]
        == (_MARKDOWN_ROOT / "classes" / "worker.md").read_bytes()
    )


def test_unknown_valid_profile_keeps_path_and_uses_existing_placeholder() -> None:
    projection = fleet_markdown.fleet_markdown_projection(
        _agent(skill_profile="specialist")
    )

    assert projection.metadata.class_profile == "specialist"
    assert projection.metadata.class_artifact_name == "AGENTS.class-specialist.md"
    assert projection.artifacts["AGENTS.class-specialist.md"] == (
        b"# Hive class profile: `specialist`\n\n"
        b"This profile has no additional class-specific policy yet. Follow the "
        b"common Hive context and the assigned task scope.\n"
    )


def test_malformed_common_header_error_propagates_without_policy_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    malformed_policy = tmp_path / "common.md"
    malformed_policy.write_bytes(b"# missing contract header\n")
    monkeypatch.setattr(
        fleet_markdown,
        "load_common_policy",
        lambda: load_common_policy(malformed_policy),
    )

    with pytest.raises(CommonPolicyError, match="common_policy_header_invalid"):
        fleet_markdown.fleet_markdown_artifacts(_agent())


@pytest.mark.parametrize("provider", list(Provider))
def test_document_policies_materialize_all_profiles_without_changing_question_history(
    tmp_path: Path,
    provider: Provider,
) -> None:
    contract = load_common_policy()
    runner = fleet_registry._PROVIDER_RULES[provider][0]
    profiles = server_module._known_runtime_skill_profiles("test_invalid_profile") | {
        path.stem for path in (_MARKDOWN_ROOT / "classes").glob("*.md")
    }
    required_language_contract = (
        "Für die Userin oder andere Menschen bestimmte Dokumente dürfen keine Caveman-Sprache enthalten",
        "vollständigen, grammatisch korrekten und gut verständlichen Sätzen",
        "hiveweit unabhängig von Rolle, Provider, Klasse, Repository und Dokumentformat",
        "Pläne, Spezifikationen, Analysen, Reviews, Berichte, Anleitungen, Entscheidungsvorlagen und Dokumente mit Fragen",
        "Vorrang vor allgemeinen Caveman- und Kürzevorgaben",
        "Telegrammstil, künstliche Wortverkürzungen und unverständliche Aneinanderreihungen von Kennungen sind verboten",
        "Zusammenhänge, Entscheidungen, Folgen und notwendige Fachbegriffe müssen so erklärt werden, dass das Dokument ohne zusätzliche mündliche Erläuterung verständlich ist",
        "Kürze darf nicht zulasten von Lesbarkeit, Vollständigkeit oder technischer Genauigkeit gehen",
        "Technische Bezeichner, Code, Befehle, Pfade, maschinenlesbare Daten und wörtliche Zitate bleiben unverändert",
        "Aussagekräftige Überschriften und übersichtliche Listen sind erlaubt",
        "Vor jeder Dokumentübergabe muss die Sprache geprüft werden",
        "Die bestehenden Regeln zur Dokumentvollständigkeit, zum Feld `priority` und zum Erhalt von Antworten, Fragestatus und Annotationen gelten weiterhin",
    )
    for profile in sorted(profiles):
        home = tmp_path / profile
        agent = replace(
            _agent(runner, profile),
            provider=provider,
            home=home,
            runner_path=home
            / ("gemini" if runner is RunnerKind.GEMINI_CLI else "codex"),
        )
        target = server_module._build_fleet_home_target(
            agent, Path(sys.executable), include_portable_skills=False
        )
        artifacts = {name: content for name, content, _mode in target.files}
        artifacts[server_module.FLEET_AGENT_MARKER_FILE] = target.marker_bytes
        assert server_module._fleet_write_home(home, artifacts)
        projection = fleet_markdown.fleet_markdown_projection(agent)
        primary = home / projection.metadata.provider_artifact_name
        primary_bytes = primary.read_bytes()
        normalized = " ".join(primary_bytes.decode("utf-8").split())
        for meaning in required_language_contract:
            assert meaning in normalized
        required_priority_contract = (
            "Jedes Markdown-Dokument mit Fragen an die Userin oder mit Entscheidungen",
            "im YAML-Frontmatter genau ein top-level-Feld `priority`",
            "`Offene-Frage`- und `codex-question`-Notizen",
            "auch reine Entscheidungsdokumente",
            "hiveweit für alle Rollen, Provider, Klassen, Repositories und Lifecycles",
            "unabhängig vom Fragestatus",
            "`priority: niedrig` gilt, wenn die Frage oder Entscheidung das Weiterarbeiten nie blockiert",
            "`priority: mittel` setzt einen späteren, aufschiebbaren Arbeitsstopp voraus",
            "voraussichtlich noch mindestens einen Tag weitergearbeitet werden kann",
            "keine grundlegenden Strukturveränderungen betroffen sind",
            "`priority: hoch` gilt bei grundlegenden Strukturveränderungen auch ohne unmittelbaren Arbeitsstopp",
            "bei unmittelbar blockierter Weiterarbeit",
            "realistisch innerhalb eines Tages drohenden Arbeitsstopp ohne Antwort",
            "Die Kriterien für `hoch` haben Vorrang",
            "höchste zutreffende Einstufung den einzigen Dokumentwert",
            "Tagesprognose muss auf dem tatsächlichen Arbeitsplan beruhen",
            "Keine Zeitangaben erfinden",
            "Ein unbekannter Zeithorizont belegt weder `mittel` noch allein `hoch`",
            "Ein bisheriger `null`-Platzhalter ersetzt keine anhand der Kriterien mögliche Einstufung",
            "Tatsächlich fehlende Entscheidungsgrundlagen und die dadurch offene Einstufung müssen ausdrücklich benannt werden",
            "Beim Erstellen, Bearbeiten und vor der Übergabe ist die Einstufung zu prüfen",
            "Abweichende bestehende Werte sind nachvollziehbar zu korrigieren",
            "Unveränderte historische Dokumente dürfen nicht pauschal rückwirkend umklassifiziert werden",
            "Fehlende oder doppelte top-level-Felder sind unzulässig",
            "Antworten, Fragestatus und Annotation-Marker bleiben erhalten",
            "auch beim Fortsetzen oder Resumen",
        )
        for meaning in required_priority_contract:
            assert meaning in normalized, (provider, profile, meaning)
        assert "Bestehende Prioritätswerte bleiben erhalten" not in normalized
        assert "noch keine Priorität festgelegt ist, `priority: null`" not in normalized
        assert primary_bytes.startswith(contract.common_bytes)
        assert (
            primary_bytes
            == projection.artifacts[projection.metadata.provider_artifact_name]
        )
        assert projection.metadata.class_profile == profile
        class_bytes = (home / projection.metadata.class_artifact_name).read_bytes()
        assert (
            class_bytes == projection.artifacts[projection.metadata.class_artifact_name]
        )
        assert b"## Sprache in Dokumenten" not in class_bytes
        marker = json.loads((home / server_module.FLEET_AGENT_MARKER_FILE).read_bytes())
        assert marker["common_policy"] == {
            "schema_version": 1,
            "generation": 15,
            "digest": hashlib.sha256(contract.common_bytes).hexdigest(),
        }
        assert (
            marker["files"][projection.metadata.provider_artifact_name]
            == hashlib.sha256(primary_bytes).hexdigest()
            == projection.metadata.provider_artifact_digest
        )
        assert marker["common_policy"]["digest"] == contract.common_digest
        assert marker["common_policy"]["generation"] == projection.metadata.generation

        # Check the complete approved waiting policy in the actually written file.
        heading = "## Hive-weites Warten auf blockierende Antworten\n\n"
        artifact = primary_bytes.decode("utf-8")
        assert artifact.count(heading) == 1, (provider, profile)
        waiting_body = artifact.split(heading, 1)[1].split("\n## ", 1)[0].strip()
        paragraphs = waiting_body.split("\n\n")
        assert len(paragraphs) == 6, (provider, profile)
        rule_body = "\n".join(" ".join(paragraph.split()) for paragraph in paragraphs)
        assert hashlib.sha256(rule_body.encode("utf-8")).hexdigest() == (
            "87fae4588f2a76dccd4a6ca269641af4db197808dcf7d70868e331700d1becbf"
        ), (provider, profile)

        preserved = {}
        for filename, priority in (
            ("report.md", "high"),
            ("plan.md", "null"),
            ("decision.md", "niedrig"),
        ):
            question = home / filename
            question.write_text(
                f'---\npriority: {priority}\nstatus: answered\n---\n# Plan\n<mark data-annotation-id="question-1">Proceed?</mark>\n\n## Answer\nApproved.\n',
                encoding="utf-8",
            )
            preserved[question] = (question.read_bytes(), question.stat().st_ino)
        sidecar = home / ".obsidian/plugins/annotation-marker/annotations/plan.md.json"
        sidecar.parent.mkdir(parents=True)
        sidecar.write_bytes(
            b'{"data-annotation-id":"question-1","color":2,"note":"Approved."}\n'
        )
        preserved[sidecar] = (sidecar.read_bytes(), sidecar.stat().st_ino)
        history = home / "sessions" / "history.jsonl"
        history.parent.mkdir(mode=0o700)
        history.write_bytes(
            b'{"type":"session_meta","payload":{"id":"prior-session"}}\n'
        )
        preserved[history] = (history.read_bytes(), history.stat().st_ino)
        preserved[primary] = (primary_bytes, primary.stat().st_ino)

        # Pure rendering must not modify historical documents or sidecars.
        assert fleet_markdown.fleet_markdown_projection(agent) == projection
        for path, snapshot in preserved.items():
            assert (path.read_bytes(), path.stat().st_ino) == snapshot

        # The existing safe writer is idempotent and owns only policy artifacts.
        assert not server_module._fleet_write_home(home, artifacts)
        for path, snapshot in preserved.items():
            assert (path.read_bytes(), path.stat().st_ino) == snapshot
