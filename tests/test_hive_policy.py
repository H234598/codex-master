from __future__ import annotations

import hashlib
import importlib
from pathlib import Path

import pytest


CANONICAL_HEADER = (
    b'<!-- codex-master-common-policy:{"generation":11,"schema_version":1} -->\n'
)


def load_policy_api():
    try:
        return importlib.import_module("the_hive.hive_policy")
    except ModuleNotFoundError:
        pytest.fail("codex_master.hive_policy contract API is missing")


def write_policy(tmp_path: Path, content: bytes) -> Path:
    path = tmp_path / "common.md"
    path.write_bytes(content)
    return path


def test_loads_canonical_policy_with_complete_file_digest() -> None:
    policy_api = load_policy_api()
    path = Path("src/the_hive/markdown/common.md")
    expected_bytes = path.read_bytes()

    contract = policy_api.load_common_policy(path)

    assert contract.schema_version == 1
    assert contract.generation == 15
    assert contract.common_bytes == expected_bytes
    assert contract.common_digest == hashlib.sha256(expected_bytes).hexdigest()


@pytest.mark.parametrize(
    "content",
    [
        b"# Common Hive context\n",
        b"# Preamble\n" + CANONICAL_HEADER + b"# Policy\n",
        CANONICAL_HEADER + CANONICAL_HEADER + b"# Policy\n",
        b'<!-- codex-master-common-policy:{"generation":1,"schema_version":2} -->\n',
        b'<!-- codex-master-common-policy:{"generation":0,"schema_version":1} -->\n',
        b'<!-- codex-master-common-policy:{"generation":-1,"schema_version":1} -->\n',
        b'<!-- codex-master-common-policy:{"generation":true,"schema_version":1} -->\n',
        b'<!-- codex-master-common-policy:{"extra":1,"generation":1,"schema_version":1} -->\n',
        b'<!-- codex-master-common-policy:{"schema_version":1,"generation":1} -->\n',
        b'<!-- codex-master-common-policy:{"generation": 1,"schema_version":1} -->\n',
        b'<!-- codex-master-common-policy:{"generation":1,"schema_version":1} -->\r\n',
        CANONICAL_HEADER + b"\xff\n",
    ],
    ids=[
        "missing",
        "not-first",
        "duplicated",
        "unknown-schema",
        "zero-generation",
        "negative-generation",
        "boolean-generation",
        "unknown-field",
        "noncanonical-key-order",
        "noncanonical-whitespace",
        "noncanonical-newline",
        "invalid-utf8",
    ],
)
def test_rejects_invalid_policy_contracts(tmp_path: Path, content: bytes) -> None:
    policy_api = load_policy_api()
    path = write_policy(tmp_path, content)

    with pytest.raises(policy_api.CommonPolicyError):
        policy_api.load_common_policy(path)


def test_rejects_oversized_policy_before_accepting_content(tmp_path: Path) -> None:
    policy_api = load_policy_api()
    content = CANONICAL_HEADER + b"x" * (64 * 1024)
    path = write_policy(tmp_path, content)

    with pytest.raises(policy_api.CommonPolicyError):
        policy_api.load_common_policy(path)


def test_missing_policy_file_fails_closed(tmp_path: Path) -> None:
    policy_api = load_policy_api()
    with pytest.raises(policy_api.CommonPolicyError):
        policy_api.load_common_policy(tmp_path / "missing.md")


def test_projects_same_common_bytes_into_distinct_complete_provider_artifacts() -> None:
    policy_api = load_policy_api()
    contract = policy_api.load_common_policy()

    projection = contract.project("worker")

    class_file = "AGENTS.class-worker.md"
    expected_codex = contract.common_bytes + (
        "\n\n## Active class profile\n\n"
        f"Read `./{class_file}` before acting. Only that class profile is active in this home.\n"
    ).encode("utf-8")
    expected_gemini = contract.common_bytes + (
        f"\n\n## Active class profile\n\n@./{class_file}\n"
    ).encode("utf-8")

    assert projection.class_file_name == class_file
    assert projection.codex.common_bytes == contract.common_bytes
    assert projection.gemini.common_bytes == contract.common_bytes
    assert projection.codex.common_digest == contract.common_digest
    assert projection.gemini.common_digest == contract.common_digest
    assert projection.codex.artifact_bytes == expected_codex
    assert projection.gemini.artifact_bytes == expected_gemini
    assert projection.codex.artifact_bytes != projection.gemini.artifact_bytes
    assert (
        projection.codex.artifact_digest == hashlib.sha256(expected_codex).hexdigest()
    )
    assert (
        projection.gemini.artifact_digest == hashlib.sha256(expected_gemini).hexdigest()
    )


def test_provider_projections_keep_their_digest_across_runtime_generations(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    policy_api = load_policy_api()
    contract = policy_api.load_common_policy()
    projections = []
    for generation in ("a" * 40, "b" * 40):
        module = tmp_path / "generations" / generation / "src/the_hive/hive_policy.py"
        monkeypatch.setattr(policy_api, "__file__", str(module))
        projections.append(contract.project("worker"))

    assert projections[0] == projections[1]


@pytest.mark.parametrize("profile", ["", "../worker", "Worker", "worker.md", "a" * 65])
def test_rejects_invalid_class_profile_references(profile: str) -> None:
    policy_api = load_policy_api()
    contract = policy_api.load_common_policy()

    with pytest.raises(policy_api.CommonPolicyError):
        contract.project(profile)


def test_common_policy_contains_complete_no_transition_semantics() -> None:
    policy_api = load_policy_api()
    policy = " ".join(
        policy_api.load_common_policy().common_bytes.decode("utf-8").split()
    )

    required_meanings = [
        "keine fortlebende Übergangslösung",
        "Zielpfad neu bauen und testen",
        "Zustand parallel migrieren, wo sicher",
        "atomar umschalten",
        "Altpfad abschneiden und entfernen",
        "sichtbaren Ausfall akzeptieren",
        "kanonischem Profil, Policy, Credentials und ResumeCapsule",
        "Einmalige Migration ist erlaubt",
        "kein Reader, Writer, Router, Fallback oder Kompatibilitätspfad",
    ]

    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_requires_pcloud_excluded_ripgrep_searches() -> None:
    raw_policy = load_policy_api().load_common_policy().common_bytes.decode("utf-8")
    policy = " ".join(raw_policy.split())

    required_globs = [
        "`--glob '!pCloudDrive/**'`",
        "`--glob '!pCloud/**'`",
        "`--glob '!**/pCloudDrive/**'`",
        "`--glob '!**/pCloud/**'`",
    ]
    required_meanings = [
        "Jeder normale `rg`-Lauf enthält alle vier exakten Globs",
        "`/home/teladi/pCloud` darf nicht als Suchwurzel übergeben werden",
        "Normales GNU `grep` nicht verwenden",
        "GNU grep kennt `--glob` nicht",
        "stattdessen `rg` verwenden",
        "Explizite Suche im jeweils benannten pCloud-Namensraum ist die einzige Ausnahme",
    ]

    for glob in required_globs:
        assert raw_policy.count(glob) == 1
    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_requires_openai_account_stickiness() -> None:
    """Catches an opportunistic account switch that discards account-bound cache."""
    policy_api = load_policy_api()
    policy = " ".join(
        policy_api.load_common_policy().common_bytes.decode("utf-8").split()
    )

    required_meanings = [
        "Bei aktiver OpenAI-Arbeit so lange wie möglich und mindestens themenbezogen auf demselben OpenAI-Account bleiben",
        "Prompt-/Context-Cache accountgebunden ist",
        "Wechsel nur bei hartem Auth-/Limit-/Capability-/Resource-Block oder abgeschlossenem Thema",
        "kein opportunistischer Wechsel",
    ]

    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_requires_function_tests_and_minimal_test_execution() -> None:
    policy_api = load_policy_api()
    policy = " ".join(
        policy_api.load_common_policy().common_bytes.decode("utf-8").split()
    )

    required_meanings = [
        "Jede produktive Funktion braucht mindestens einen eindeutig zugeordneten, ausführbaren Test",
        "jede Funktion einen eigenen Fall besitzen",
        "so wenig Tests wie möglich, so viele wie nötig",
        "Testcode, Fixtures, Mocks und Test-Infrastruktur",
        "Tests müssen tatsächlich ausgeführt werden",
        "Manuelle Prüfung oder bloßes Lesen ersetzt keinen Testlauf",
        "minimiert Bauarbeit und die Zahl ausgeführter Tests",
        "niemals, einen erforderlichen Testlauf durch Eigenprüfung zu ersetzen",
        "Zuerst den kleinstmöglichen gezielten Test für die Funktion ausführen",
        "nur bei unveränderten relevanten Inputs und noch gültigem Evidence-Reuse-Fenster",
        "Voll- und Release-Gates bleiben verbindlich",
    ]

    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_fails_closed_for_automatic_context_resets() -> None:
    """Catches an automatic reset or rotation without fresh cross-account evidence."""
    policy_api = load_policy_api()
    policy = " ".join(
        policy_api.load_common_policy().common_bytes.decode("utf-8").split()
    )

    required_meanings = [
        "frischer, reset-konsistenter Snapshot über alle Accounts zugleich",
        "Account der zu resettenden Session hat weder nutzbares Wochen- noch Monatsrestlimit",
        "Jeder andere Account hat unter 10% Rest im jeweils zeitlich höchsten vorhandenen Abo-Fenster; Monat vor Woche",
        "noch positives Wochen-/Monatslimit und ein 5h-Fenster besitzt, hat dort kein nutzbares oder unter 5% Restguthaben",
        "Fehlende, stale, widersprüchliche oder nicht vergleichbare Daten blockieren automatische Aktion fail-closed",
        "Account ohne Wochen-/Monatsfenster liefert keinen positiven Ersatz-Headroom",
        "Natürlicher Usage-Window-Reset und explizite Administratoraktion sind ausgenommen",
        "Session erhalten/schlafen/resumen, nicht opportunistisch rotieren",
    ]

    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_contains_bidirectional_annotation_response_contract() -> None:
    policy_api = load_policy_api()
    raw_policy = policy_api.load_common_policy().common_bytes.decode("utf-8")
    policy = " ".join(raw_policy.split())

    required_meanings = [
        "eigenes Kapitel am Dokumentende",
        "exakte Annotation-Überschrift",
        "Markdown-Selbstlink",
        "sichtbare ID bleibt unverändert",
        "genau eine idempotente",
        "konkrete Antwortüberschrift",
        "Retry",
        "data-annotation-note",
        "data-annotation-id",
        "Antworten, Erklärungen, ADRs und Fragen",
        "verlinkte Antwort auf eine Annotation steht direkt hinter der konkreten Annotation",
        "Genau ein Leerzeichen zwischen Annotation und Link",
        "Link vor nachfolgender Interpunktion oder weiterem Text",
        "keine separate `Beantwortung der Frage ...`-Zeile",
        "<Annotation> (A). Hier weiterer Text.",
        "(A) ist nur der Rückverweis",
        "vollständige Antwort bleibt als eigenes Kapitel am Dokumentende",
        "Antwortkapitel behält den eindeutigen normalen Markdown-Link zur Quellannotation oder Quellüberschrift",
    ]

    for meaning in required_meanings:
        assert meaning in policy
    assert "[(A)](<Antwortziel>#<Antwortueberschrift>)" in raw_policy
    assert (
        "Beantwortung der Frage am TT.MMJJJJ durch: <Biene> -: "
        "[[<Antwortziel>#<Antwortüberschrift>|<Antwortüberschrift>]]" not in raw_policy
    )


def test_common_policy_keeps_annotation_marker_sidecars_read_only() -> None:
    policy_api = load_policy_api()
    policy = " ".join(
        policy_api.load_common_policy().common_bytes.decode("utf-8").split()
    )

    required_meanings = [
        "Annotation-Marker-Sidecars under `.obsidian/plugins/annotation-marker/annotations/` are exclusively read-only input sources",
        "write the response, `(A)` link, explanation, decision, status, and every other change exclusively to the vault-relative original Markdown file",
        "Never write, create, delete, rewrite, or append sidecars",
        "If a sidecar and its original conflict, leave both unchanged",
        "annotation_sidecar_original_conflict",
    ]

    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_requires_markdown_annotation_response_heading() -> None:
    policy_api = load_policy_api()
    raw_policy = policy_api.load_common_policy().common_bytes.decode("utf-8")
    heading_template = (
        "## <exakte Annotation-Überschrift ohne finale ID> — "
        "[<Annotation-ID>](<eindeutiger Link auf referenzierten "
        "Annotationsabschnitt oder dessen Überschrift>)"
    )

    assert heading_template in raw_policy
    for meaning in (
        "sichtbare ID bleibt unverändert",
        "kein Wikilink für den Heading-Identifier",
        "Ziel zuerst eindeutig auflösen",
    ):
        assert meaning in " ".join(raw_policy.split())
    assert "[[#<Annotation-ID>|<Annotation-ID>]]" not in raw_policy


def test_common_policy_fails_closed_for_conflicting_inline_annotation_headings() -> (
    None
):
    policy_api = load_policy_api()
    policy = " ".join(
        policy_api.load_common_policy().common_bytes.decode("utf-8").split()
    )

    required_meanings = [
        (
            "Eine Inline-Annotation verwendet die umgebende Markdown-Überschrift "
            "nur dann unverändert als Basisteil der Antwortüberschrift"
        ),
        "weder einen terminalen Annotation-Identifier noch einen konfliktierenden ID-Link enthält",
        "Andernfalls gilt fail-closed: keine Dokumentmutation",
        "niemals automatisch abschneiden, entfernen oder normalisieren",
        (
            "Die Antwortüberschrift hängt ausschließlich den aktuellen verlinkten "
            "Annotation-Identifier am Ende an"
        ),
    ]

    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_fails_closed_for_unresolved_multi_source_headings() -> None:
    policy_api = load_policy_api()
    raw_policy = policy_api.load_common_policy().common_bytes.decode("utf-8")
    policy = " ".join(raw_policy.split())

    required_meanings = [
        (
            "Bei mehreren Quellkapiteln sind vor jeder Mutation alle tatsächlich "
            "referenzierten Quellüberschriften eindeutig aufzulösen"
        ),
        (
            "Der Antworttext enthält für jede tatsächlich referenzierte "
            "Quellüberschrift genau einen normalen Markdown-Link"
        ),
        (
            "Jeder jeweilige Quellabschnitt enthält genau einen idempotenten "
            "Rückverweis auf dieselbe Antwort"
        ),
        (
            "Fehlt, ist mehrdeutig oder konfliktierend eine Quelle, wird die "
            "gesamte Mehrquellenmutation fail-closed blockiert"
        ),
        "weder Antwortkapitel noch irgendein Rückverweis",
    ]

    for meaning in required_meanings:
        assert meaning in policy
    obsolete_qualification = "soweit" + " möglich"
    assert obsolete_qualification not in raw_policy


def test_common_policy_fails_closed_on_unresolved_or_conflicting_annotation_data() -> (
    None
):
    policy_api = load_policy_api()
    policy = " ".join(
        policy_api.load_common_policy().common_bytes.decode("utf-8").split()
    )

    required_meanings = [
        "Vor jeder Dokumentmutation",
        "Quellabschnitt",
        "Source-Heading-Markdownziel",
        "Annotation-ID",
        "Antwortziel",
        "Antwortüberschrift",
        "fehlend, mehrdeutig oder konfliktierend",
        "fail-closed",
        "weder die Quellzeile noch das Antwortkapitel",
        "passender vorhandener Rückverweis wird wiederverwendet",
        "nichtpassender vorhandener Rückverweis ist ein Blocker",
        "nie eine zweite Zeile",
    ]

    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_links_section_answers_without_requiring_annotation_id() -> None:
    policy_api = load_policy_api()
    policy = " ".join(
        policy_api.load_common_policy().common_bytes.decode("utf-8").split()
    )

    required_meanings = [
        (
            "Jede direkte Antwort auf einen Dokumentabschnitt ist auch ohne "
            "Annotation Marker bidirektional zu verlinken"
        ),
        (
            "Die Antwort enthält genau einen eindeutig aufgelösten normalen "
            "Markdown-Link auf den primären Quellabschnitt oder seine Überschrift"
        ),
        (
            "Der Quellabschnitt enthält genau einen Rückverweis auf das konkrete "
            "Antwortziel und die konkrete Antwortüberschrift"
        ),
        (
            "Eine vorhandene Annotation-ID ist bei einer reinen "
            "Abschnittsantwort ein optionaler zusätzlicher Anker"
        ),
        "sie ist dafür nicht erforderlich",
        (
            "Bei einer direkten Antwort auf eine Annotation bleibt die "
            "Annotation-ID dagegen erforderlich"
        ),
    ]

    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_fails_closed_and_reuses_links_for_section_answers() -> None:
    policy_api = load_policy_api()
    policy = " ".join(
        policy_api.load_common_policy().common_bytes.decode("utf-8").split()
    )

    required_meanings = [
        "Vor jeder Dokumentmutation einer Abschnittsantwort",
        "Quelldokument",
        "Quellabschnitt",
        "Quellüberschrift",
        "Source-Link-Ziel",
        "Antwortziel",
        "Antwortüberschrift",
        "fehlende, mehrdeutige oder widersprüchliche Auflösung",
        "fail-closed",
        "weder Antwortkapitel noch Rückverweis",
        (
            "Passender vorhandener Rückverweis und passender vorhandener "
            "Antwortlink werden wiederverwendet"
        ),
        (
            "Ein konfliktierender vorhandener Rückverweis oder Antwortlink ist "
            "ein Blocker"
        ),
        "nie einen zweiten Rückverweis oder Antwortlink schreiben",
    ]

    for meaning in required_meanings:
        assert meaning in policy


def test_common_policy_requires_side_effect_free_external_plan_handoff() -> None:
    policy_api = load_policy_api()
    raw_policy = policy_api.load_common_policy().common_bytes.decode("utf-8")
    policy = " ".join(raw_policy.split())

    required_meanings = [
        "Zwischenablage weder automatisch lesen, entdecken, verwenden noch verändern",
        "bereits vorhandener Zwischenablageinhalt bleibt unverändert",
        "validierten absoluten Markdown-Dateipfad exakt auf stdout",
        "variierende sichtbare Desktop-Benachrichtigung",
        "vollständigen absoluten Pfad enthalten",
        "keine Aussage über Kopieren oder das Ablegen in die Zwischenablage",
    ]

    for meaning in required_meanings:
        assert meaning in policy
    for backend in ("wl-copy", "xclip", "xsel"):
        assert backend not in raw_policy


def test_annotation_response_fixture_inserts_one_inline_link_before_punctuation() -> (
    None
):
    policy_api = load_policy_api()
    fixture = """# Deployment plan

## Quellabschnitt

<mark data-annotation-id="frage-42">Muss die Freigabe dokumentiert werden?</mark>. Der Folgeabsatz bleibt erhalten.

## Antwort auf Freigabe — [frage-42](#quellabschnitt)
<!-- data-annotation-id="frage-42" -->

Ja, die Freigabe wird im Änderungsprotokoll dokumentiert.
"""

    updated = policy_api.apply_annotation_response_fixture(
        fixture,
        annotation_id="frage-42",
        answer_target="Deployment-Plan.md",
        answer_heading="antwort-auf-freigabe",
        source_heading="quellabschnitt",
    )

    backlink = "[(A)](Deployment-Plan.md#antwort-auf-freigabe)"
    answer_chapter = "## Antwort auf Freigabe — [frage-42](#quellabschnitt)"
    assert updated.count("(A)") == updated.count(backlink) == 1
    assert (
        '<mark data-annotation-id="frage-42">Muss die Freigabe dokumentiert '
        f"werden?</mark> {backlink}. Der Folgeabsatz bleibt erhalten."
    ) in updated
    assert updated.count(answer_chapter) == 1
    assert updated.rfind(answer_chapter) == updated.index(answer_chapter)
    assert updated.rstrip().endswith(
        "Ja, die Freigabe wird im Änderungsprotokoll dokumentiert."
    )
    answer_body = updated[updated.index(answer_chapter) :]
    assert answer_body.count("[frage-42](#quellabschnitt)") == 1
    assert '<!-- data-annotation-id="frage-42" -->' in updated


def test_annotation_response_fixture_is_idempotent() -> None:
    policy_api = load_policy_api()
    fixture = """# Deployment plan

## Quellabschnitt

<mark data-annotation-id="frage-42">Muss die Freigabe dokumentiert werden?</mark>. Der Folgeabsatz bleibt erhalten.

## Antwort auf Freigabe — [frage-42](#quellabschnitt)
<!-- data-annotation-id="frage-42" -->

Ja, die Freigabe wird im Änderungsprotokoll dokumentiert.
"""

    first = policy_api.apply_annotation_response_fixture(
        fixture,
        annotation_id="frage-42",
        answer_target="Deployment-Plan.md",
        answer_heading="antwort-auf-freigabe",
        source_heading="quellabschnitt",
    )
    second = policy_api.apply_annotation_response_fixture(
        first,
        annotation_id="frage-42",
        answer_target="Deployment-Plan.md",
        answer_heading="antwort-auf-freigabe",
        source_heading="quellabschnitt",
    )

    assert second == first


def test_annotation_response_fixture_rejects_answer_heading_without_answer_anchor() -> (
    None
):
    policy_api = load_policy_api()
    fixture = """# Deployment plan

## Quellabschnitt

<mark data-annotation-id="frage-42">Muss die Freigabe dokumentiert werden?</mark>. Der Folgeabsatz bleibt erhalten.

## Antwort auf Freigabe — [frage-42](#quellabschnitt)
<!-- data-annotation-id="frage-42" -->

Ja, die Freigabe wird im Änderungsprotokoll dokumentiert.
"""
    original_fixture = fixture

    with pytest.raises(
        policy_api.CommonPolicyError,
        match="annotation_response_fixture_invalid",
    ):
        policy_api.apply_annotation_response_fixture(
            fixture,
            annotation_id="frage-42",
            answer_target="Deployment-Plan.md",
            answer_heading="anderer-anker",
            source_heading="quellabschnitt",
        )

    assert fixture is original_fixture
    assert fixture == original_fixture
    assert fixture.count("(A)") == 0


@pytest.mark.parametrize(
    "marker_count",
    [0, 2],
    ids=["missing_annotation_id", "ambiguous_annotation_id"],
)
def test_annotation_response_fixture_fails_closed_without_partial_mutation(
    marker_count: int,
) -> None:
    policy_api = load_policy_api()
    markers = "\n".join(
        '<mark data-annotation-id="frage-42">Muss die Freigabe dokumentiert werden?</mark>.'
        for _ in range(marker_count)
    )
    fixture = f"""# Deployment plan

## Quellabschnitt

{markers}

## Antwort auf Freigabe — [frage-42](#quellabschnitt)
<!-- data-annotation-id="frage-42" -->

Ja, die Freigabe wird im Änderungsprotokoll dokumentiert.
"""
    original_fixture = fixture

    with pytest.raises(
        policy_api.CommonPolicyError,
        match="annotation_response_annotation_id_unresolved",
    ):
        policy_api.apply_annotation_response_fixture(
            fixture,
            annotation_id="frage-42",
            answer_target="Deployment-Plan.md",
            answer_heading="antwort-auf-freigabe",
            source_heading="quellabschnitt",
        )

    assert fixture.count("(A)") == 0
    assert fixture is original_fixture
    assert fixture == original_fixture
    assert fixture.count('data-annotation-id="frage-42"') == marker_count + 1


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("annotation_id", "frage-42)"),
        ("answer_target", "Deployment-Plan.md)"),
        ("answer_heading", "antwort-auf-freigabe)"),
        ("source_heading", "quellabschnitt)"),
    ],
)
def test_annotation_response_fixture_rejects_markdown_control_characters(
    field: str,
    invalid_value: str,
) -> None:
    policy_api = load_policy_api()
    values = {
        "annotation_id": "frage-42",
        "answer_target": "Deployment-Plan.md",
        "answer_heading": "antwort-auf-freigabe",
        "source_heading": "quellabschnitt",
    }
    values[field] = invalid_value
    fixture = f"""# Deployment plan

## {values["source_heading"].capitalize()}

<mark data-annotation-id="{values["annotation_id"]}">Muss die Freigabe dokumentiert werden?</mark>. Der Folgeabsatz bleibt erhalten.

## Antwort auf Freigabe — [{values["annotation_id"]}](#{values["source_heading"]})
<!-- data-annotation-id="{values["annotation_id"]}" -->

Ja, die Freigabe wird im Änderungsprotokoll dokumentiert.
"""
    original_fixture = fixture

    with pytest.raises(
        policy_api.CommonPolicyError,
        match="annotation_response_fixture_invalid",
    ):
        policy_api.apply_annotation_response_fixture(fixture, **values)

    assert fixture is original_fixture
    assert fixture == original_fixture
    assert fixture.count("(A)") == 0


def test_annotation_response_fixture_rejects_fenced_code_before_mutation() -> None:
    policy_api = load_policy_api()
    fixture = """# Deployment plan

## Quellabschnitt

<mark data-annotation-id="frage-42">Muss die Freigabe dokumentiert werden?</mark>. Der Folgeabsatz bleibt erhalten.

```markdown
## Antwort auf Freigabe — [frage-42](#quellabschnitt)
<!-- data-annotation-id="frage-42" -->
```
"""
    original_fixture = fixture

    with pytest.raises(
        policy_api.CommonPolicyError,
        match="annotation_response_fixture_invalid",
    ):
        policy_api.apply_annotation_response_fixture(
            fixture,
            annotation_id="frage-42",
            answer_target="Deployment-Plan.md",
            answer_heading="antwort-auf-freigabe",
            source_heading="quellabschnitt",
        )

    assert fixture is original_fixture
    assert fixture == original_fixture
    assert fixture.count("(A)") == 0


@pytest.mark.parametrize("provider", ["codex", "gemini"])
def test_user_question_priority_policy_materializes_for_both_providers(
    provider: str,
) -> None:
    """Assert the shared prompt contract, without pretending to scan user YAML."""
    contract = load_policy_api().load_common_policy()
    projection = getattr(contract.project("worker"), provider)
    policy = " ".join(projection.artifact_bytes.decode("utf-8").split())

    required_meanings = (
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
    for meaning in required_meanings:
        assert meaning in policy
    assert "Bestehende Prioritätswerte bleiben erhalten" not in policy
    assert "noch keine Priorität festgelegt ist, `priority: null`" not in policy
    assert projection.artifact_bytes.startswith(contract.common_bytes)
    assert projection.common_digest == hashlib.sha256(contract.common_bytes).hexdigest()
    assert (
        projection.artifact_digest
        == hashlib.sha256(projection.artifact_bytes).hexdigest()
    )

    # Bind all six approved paragraphs; this checks text transport, not a scheduler.
    artifact = projection.artifact_bytes.decode("utf-8")
    heading = "## Hive-weites Warten auf blockierende Antworten\n\n"
    assert artifact.count(heading) == 1
    waiting_body = artifact.split(heading, 1)[1].split("\n## ", 1)[0].strip()
    paragraphs = waiting_body.split("\n\n")
    assert len(paragraphs) == 6
    rule_body = "\n".join(" ".join(paragraph.split()) for paragraph in paragraphs)
    assert hashlib.sha256(rule_body.encode("utf-8")).hexdigest() == (
        "87fae4588f2a76dccd4a6ca269641af4db197808dcf7d70868e331700d1becbf"
    )
