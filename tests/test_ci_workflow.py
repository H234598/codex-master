from collections.abc import Iterator
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
import tomllib

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def workflow_text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def project_metadata() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def workflow_step_run(name: str) -> str:
    workflow = yaml.safe_load(workflow_text())
    return next(
        step["run"]
        for step in workflow["jobs"]["test"]["steps"]
        if step.get("name") == name
    )


def test_ci_triggers_keep_pull_requests_main_and_explicit_branch_checks() -> None:
    workflow = yaml.safe_load(workflow_text())
    # PyYAML interprets an unquoted "on" key as True.
    triggers = workflow.get("on", workflow.get(True))
    expected = {
        "push": {"branches": ["main", "ci/**"], "tags": ["**"]},
        "pull_request": None,
        "workflow_dispatch": None,
    }
    if triggers != expected:
        pytest.fail(f"Unexpected CI triggers: {triggers!r}")


def test_ruff_gate_is_pinned_and_non_mutating() -> None:
    workflow = workflow_text()

    assert (
        "ruff==0.16.3" in project_metadata()["project"]["optional-dependencies"]["test"]
    )
    assert (
        '".[test,test-index]"'
        in workflow.split("      - name: Install test dependencies\n", 1)[1].split(
            "\n      - name:", 1
        )[0]
    )
    assert workflow.index("      - name: Install test dependencies") < workflow.index(
        "      - name: Lint Python sources"
    )
    assert "ruff check --select E4,E7,E9,F --output-format=github ." in workflow
    assert not re.search(
        r"^\s*run:\s*ruff\s+check\b.*\s--fix(?:\s|$)", workflow, re.MULTILINE
    )


def test_ci_installs_agent_api_crypto_dependencies_before_collection() -> None:
    workflow = workflow_text()

    dependency_step = workflow.split("      - name: Install test dependencies\n", 1)[1]
    dependency_step = dependency_step.split("\n      - name:", 1)[0]
    assert "PyJWT[crypto]>=2.9,<3" in project_metadata()["project"]["dependencies"]
    assert '".[test,test-index]"' in dependency_step
    assert workflow.index("      - name: Install test dependencies") < workflow.index(
        "      - name: Run remaining unit tests"
    )


def test_plugin_manifest_gate_requires_the_hive_identity_without_a_legacy_alias() -> (
    None
):
    step = workflow_step_run("Validate plugin manifests")

    assert 'plugin["name"] == "the-hive"' in step
    assert 'app["apps"]["the-hive"]' in step
    assert "codex-master" not in step


def test_cli_wrapper_syntax_gate_covers_the_stable_hook_launcher() -> None:
    step = workflow_step_run("Check CLI wrapper syntax")
    commands = [line.strip() for line in step.splitlines() if line.strip()]

    assert commands == [
        "shellcheck ./bin/the-hive-mcp ./bin/the-hive-mcp-stable ./bin/the-hive-plugin-hook-stable",
        "bash -n ./bin/the-hive-mcp ./bin/the-hive-mcp-stable ./bin/the-hive-plugin-hook-stable",
    ]
    assert "shellcheck" in workflow_step_run("Install Linux dependencies")


def test_remaining_suite_uses_private_home_pytest_basetemp() -> None:
    step = workflow_step_run("Run remaining unit tests with Python 3.12")

    make_temp = 'mktemp -d "${HOME}/.the-hive-pytest.XXXXXX"'
    cleanup_temp = "trap 'rm -rf -- \"${pytest_parent}\"' EXIT"
    chmod_temp = 'chmod 700 "${pytest_parent}"'
    set_basetemp = '--basetemp="${pytest_tmp}"'
    created = step.find(make_temp)
    cleanup_registered = step.find(cleanup_temp)
    permissions_set = step.find(chmod_temp)
    pytest_started = step.find(set_basetemp)
    if not 0 <= created < cleanup_registered < permissions_set < pytest_started:
        pytest.fail("Expected scratch creation, cleanup trap and basetemp in order")


def test_structural_qualification_node_runs_once() -> None:
    job = yaml.safe_load(workflow_text())["jobs"]["test"]
    gate = "Diagnose structural qualification on Python 3.12"
    suite = "Run remaining unit tests with Python 3.12"
    node = job["env"]["STRUCTURAL_QUALIFICATION_TEST"]
    module, test = node.split("::")
    assert f"def {test}(" in (ROOT / module).read_text(encoding="utf-8")
    steps = {step["name"]: step for step in job["steps"] if "name" in step}
    assert list(steps).index(gate) < list(steps).index(suite)
    assert "if" not in steps[gate] and "continue-on-error" not in steps[gate]
    assert '"${STRUCTURAL_QUALIFICATION_TEST}"' in steps[gate]["run"]
    assert '--deselect="${STRUCTURAL_QUALIFICATION_TEST}"' in steps[suite]["run"]


def test_manpage_gate_builds_and_renders_repository_source() -> None:
    workflow = workflow_text()

    assert "groff-base" in workflow_step_run("Install Linux dependencies")
    assert (
        './scripts/the-hive-manpage build --output-dir "${RUNNER_TEMP}/the-hive-man"'
        in workflow
    )
    assert "groff -man -Tutf8 man/man1/the-hive-mcp.1 >/dev/null" in workflow


def test_external_actions_remain_full_sha_pinned_with_read_only_permissions() -> None:
    workflow = workflow_text()
    external_uses = re.findall(
        r"^\s*uses:\s*([^@\s]+)@([0-9A-Za-z._-]+)",
        workflow,
        flags=re.MULTILINE,
    )

    assert external_uses
    assert "permissions:\n  contents: read" in workflow
    assert "secrets." not in workflow
    assert all(
        action.startswith(("./", ".github/")) or re.fullmatch(r"[0-9a-f]{40}", ref)
        for action, ref in external_uses
    )


@pytest.fixture
def installer_source_checkout(tmp_path: Path) -> Iterator[Path]:
    with TemporaryDirectory(prefix="installer-source-", dir=tmp_path) as directory:
        checkout = Path(directory)
        shutil.copytree(
            ROOT / "src",
            checkout / "src",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        scripts = checkout / "scripts"
        scripts.mkdir()
        installer_name = "the-hive-hive-hourly-probe-install"
        shutil.copy2(ROOT / "scripts" / installer_name, scripts / installer_name)
        yield checkout


def test_agent_pool_installer_gate_reports_the_runtime_lifecycle_boundary(
    tmp_path: Path,
    installer_source_checkout: Path,
) -> None:
    """The source-only wrapper must preserve its explicit lifecycle boundary."""

    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir(mode=0o700)
    home = tmp_path / "fresh-home"
    home.mkdir(mode=0o700)
    completed = subprocess.run(
        [
            "bash",
            "-euo",
            "pipefail",
            "-c",
            workflow_step_run("Check agent pool installer"),
        ],
        cwd=installer_source_checkout,
        env={
            **os.environ,
            "HOME": str(home),
            "RUNNER_TEMP": str(runner_temp),
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        capture_output=True,
        text=True,
        check=False,
    )

    ci_home = runner_temp / "codex-agent-pool-ci-home"
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    assert json.loads(completed.stdout) == {
        "raw_output": "not_returned",
        "status": "runtime_lifecycle_cutover_required",
    }
    assert not (ci_home / ".local").exists()


@pytest.mark.parametrize(
    ("exit_code", "payload", "stderr", "mutate"),
    (
        (
            0,
            {
                "status": "runtime_lifecycle_cutover_required",
                "raw_output": "not_returned",
            },
            "",
            False,
        ),
        (
            2,
            {
                "status": "runtime_lifecycle_cutover_required",
                "raw_output": "not_returned",
            },
            "",
            False,
        ),
        (1, {"status": "installed", "raw_output": "not_returned"}, "", False),
        (
            1,
            {
                "status": "runtime_lifecycle_cutover_required",
                "raw_output": "not_returned",
            },
            "unexpected stderr",
            False,
        ),
        (
            1,
            {
                "status": "runtime_lifecycle_cutover_required",
                "raw_output": "not_returned",
            },
            "",
            True,
        ),
    ),
)
def test_agent_pool_ci_gate_rejects_wrong_exit_payload_stderr_or_mutation(
    tmp_path: Path,
    exit_code: int,
    payload: dict[str, str],
    stderr: str,
    mutate: bool,
) -> None:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    wrapper = scripts / "the-hive-hive-hourly-probe-install"
    wrapper.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        + ("pathlib.Path(sys.argv[2], '.local').mkdir()\n" if mutate else "")
        + f"print({json.dumps(payload)!r})\n"
        + f"sys.stderr.write({stderr!r})\n"
        + f"raise SystemExit({exit_code})\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o700)
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    completed = subprocess.run(
        [
            "bash",
            "-euo",
            "pipefail",
            "-c",
            workflow_step_run("Check agent pool installer"),
        ],
        cwd=tmp_path,
        env={**os.environ, "RUNNER_TEMP": str(runner_temp)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode != 0
