from __future__ import annotations

import errno
import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest

from tests.security import run_quality_gates as gates


@pytest.mark.parametrize(("audit_status", "audit_output", "error"), [
    ("FAIL", "Required theorem GisSpec.thm_grounded_ai_never_mutates_price is missing", "Required theorem"),
    ("PASS", "{}", "did not report all 20 required theorem dependencies"),
])
def test_lean_gate_requires_compiled_proof_evidence(
    audit_status: gates.Status, audit_output: str, error: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def run(cmd: list[str], *, cwd: Path):
        if cmd == ["lake", "build"]:
            return "PASS", "", "", 0.1
        assert cmd == ["lake", "env", "lean", "VerifyProofs.lean"]
        return audit_status, audit_output, "", 0.1

    monkeypatch.setattr(gates, "_run_cmd", run)
    result = gates.verify_lean4_proofs()
    assert result["status"] == "FAIL"
    assert error in result["error"]


def test_tla_rejects_an_unrecognized_archive_without_starting_java(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    jar = tmp_path / "tla2tools.jar"
    jar.write_bytes(b"not the pinned TLC release")
    monkeypatch.setenv("TLA_TOOLS_JAR", str(jar))
    monkeypatch.setattr(gates.shutil, "which", lambda name: f"/fixture/{name}")

    def run(*_args, **_kwargs):
        pytest.fail("The unrecognized archive was passed to Java")

    monkeypatch.setattr(gates, "_run_cmd", run)
    result = gates.verify_tla_workflow_model()
    assert result["status"] == "FAIL"
    assert "SHA-256" in result["error"]


@pytest.fixture()
def tlc_archive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    jar = tmp_path / "tla2tools.jar"
    jar.write_bytes(b"fixture TLC release")
    monkeypatch.setenv("TLA_TOOLS_JAR", str(jar))
    monkeypatch.setattr(gates, "TLC_JAR_SHA256", sha256(jar.read_bytes()).hexdigest())
    monkeypatch.setattr(gates.shutil, "which", lambda name: f"/fixture/{name}")
    return jar


def test_tla_executes_the_verified_copy_not_the_original_archive(
    tlc_archive: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    trusted_bytes = tlc_archive.read_bytes()

    def run(cmd: list[str], *, cwd: Path):
        tlc_archive.write_bytes(b"replacement archive")
        artifact = Path(cmd[cmd.index("-cp") + 1])
        assert artifact.parent == cwd
        assert artifact.read_bytes() == trusted_bytes
        return "PASS", "Model checking completed\n7980 distinct states found, 0 states left on queue", "", 0.1

    monkeypatch.setattr(gates, "_run_cmd", run)
    result = gates.verify_tla_workflow_model()
    assert result["status"] == "PASS"
    assert result["jar_sha256"] == sha256(trusted_bytes).hexdigest()
    assert result["reachable_states_explored"] == 7980
    assert result["configured_invariants"] == ["FencingTokenSafety", "SingleActiveReleasePerTenant", "SoDNoSelfApproval"]


def test_tla_rejects_a_commented_out_workflow_invariant(
    tlc_archive: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = gates.ROOT_DIR / "formal" / "tla"
    model = tmp_path / "formal" / "tla"
    model.mkdir(parents=True)
    gates.shutil.copyfile(source / "GisWorkflow.tla", model / "GisWorkflow.tla")
    config = (source / "GisWorkflow.cfg").read_text(encoding="utf-8")
    (model / "GisWorkflow.cfg").write_text(
        config.replace("    FencingTokenSafety", r"    \* FencingTokenSafety"), encoding="utf-8",
    )
    monkeypatch.setattr(gates, "ROOT_DIR", tmp_path)

    def run(*_args, **_kwargs):
        pytest.fail("TLC was started without all required invariants")

    monkeypatch.setattr(gates, "_run_cmd", run)
    result = gates.verify_tla_workflow_model()
    assert result["status"] == "FAIL"
    assert "FencingTokenSafety" not in result["configured_invariants"]
    assert "FencingTokenSafety" in result["error"]


@pytest.fixture()
def isolated_evidence_database(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIS_TEST_ISOLATED", "1")
    for name in (
        "GIS_ADMIN_DATABASE_URL", "GIS_TEST_DATABASE_URL", "GIS_TEST_PLATFORM_DATABASE_URL", "GIS_TEST_LEDGER_DATABASE_URL",
    ):
        monkeypatch.setenv(name, "postgresql://test:fixture-timeout-password@127.0.0.1/test")


@pytest.mark.usefixtures("isolated_evidence_database")
def test_postgis_evidence_requires_the_live_bff_case(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(cmd: list[str], *, timeout: int):
        report_arg = next(arg for arg in cmd if arg.startswith("--junitxml="))
        Path(report_arg.split("=", 1)[1]).write_text(
            '<testsuites><testsuite><testcase name="unrelated_test"/></testsuite></testsuites>', encoding="utf-8",
        )
        return "PASS", "", "", 0.1

    monkeypatch.setattr(gates, "_run_cmd", run)
    evidence = gates.verify_pytest_and_coverage()
    assert evidence["status"] == "FAIL"
    assert evidence["live_bff_postgis_passed"] is False
    assert "required live BFF/PostGIS test" in evidence["output_tail"]


@pytest.mark.usefixtures("isolated_evidence_database")
def test_release_evidence_is_written_after_tool_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "release-evidence.json"
    monkeypatch.setattr(sys, "argv", ["run_quality_gates.py", "--output", str(output)])
    monkeypatch.setattr(gates.shutil, "which", lambda name: f"/fixture/{name}")
    monkeypatch.delenv("TLA_TOOLS_JAR", raising=False)

    def fingerprint(_root: Path) -> str:
        raise PermissionError("Fixture source files are unreadable")

    def run(cmd: list[str], *, timeout: int, **_kwargs) -> subprocess.CompletedProcess[str]:
        tool = Path(cmd[0]).name
        if tool == "ruff":
            raise FileNotFoundError(errno.ENOENT, "Fixture tool is absent", cmd[0])
        if tool == "psql":
            raise subprocess.TimeoutExpired(cmd, timeout)
        if tool == "pytest":
            report_arg = next(arg for arg in cmd if arg.startswith("--junitxml="))
            Path(report_arg.split("=", 1)[1]).write_text("<testsuites", encoding="utf-8")
            raise subprocess.TimeoutExpired(cmd, timeout)
        if "tests/diff-harness/run_diff_10k.py" in cmd:
            return subprocess.CompletedProcess(cmd, 0, '{"seeds_compared": 10000, "mismatches": 0}', "")
        if cmd[:2] == ["git", "rev-parse"]:
            return subprocess.CompletedProcess(cmd, 0, "a" * 40 + "\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(gates, "source_fingerprint", fingerprint)
    monkeypatch.setattr(gates, "verify_postgis_environment", lambda: {"status": "PASS"})
    assert gates.main() == 1
    raw_report = output.read_text(encoding="utf-8")
    assert "fixture-timeout-password" not in raw_report
    assert "fixture-timeout-password" not in capsys.readouterr().out
    report = json.loads(raw_report)
    results = {gate["gate"]: gate for gate in report["verification_gates"]}
    assert report["overall_local_ci_status"] == "FAIL"
    assert report["source_provenance"]["status"] == "BLOCKED"
    assert report["source_provenance"]["start"] is None
    assert results["static_analysis_and_security"]["status"] == "BLOCKED"
    assert results["static_analysis_and_security"]["tools"]["ruff"]["status"] == "BLOCKED"
    assert results["postgis_sql_invariants_nonowner"]["status"] == "FAIL"
    assert "psql timed out" in results["postgis_sql_invariants_nonowner"]["output"]
    assert results["postgis_runtime_and_pytest"]["status"] == "FAIL"
    assert results["postgis_runtime_and_pytest"]["skipped"] is None
    assert results["model_differential_three_lanes"]["status"] == "PASS"


@pytest.fixture()
def evidence_worktree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    worktree = tmp_path / "worktree"
    worktree.mkdir()
    (worktree / "model.tla").write_text("Original model\n", encoding="utf-8")
    (worktree / ".gitignore").write_text("generated.log\n", encoding="utf-8")
    subprocess.run(["git", "init", "--quiet"], cwd=worktree, check=True)
    subprocess.run(["git", "add", "model.tla", ".gitignore"], cwd=worktree, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Evidence Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Evidence fixture",
         "-m", "Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>"],
        cwd=worktree, check=True,
    )
    monkeypatch.setattr(gates, "ROOT_DIR", worktree)
    monkeypatch.setattr(sys, "argv", ["run_quality_gates.py"])
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("GITHUB_SHA", raising=False)
    monkeypatch.setattr(gates, "verify_postgis_environment", lambda: {"status": "PASS"})
    for name in (
        "verify_lean4_proofs", "verify_tla_workflow_model", "verify_static_analysis", "verify_bicep_ast",
        "verify_db_invariants", "verify_pytest_and_coverage", "verify_diff_harness", "verify_web_e2e",
    ):
        monkeypatch.setattr(gates, name, lambda *_, gate=name: {"gate": gate, "status": "PASS"})
    return worktree


@pytest.mark.usefixtures("evidence_worktree")
def test_postgis_preflight_failure_blocks_only_the_database_gates(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    failure = {"status": "FAIL", "same_database_verified": False, "error": "The ledger DSN did not resolve to the admin database"}
    monkeypatch.setattr(gates, "verify_postgis_environment", lambda: failure)

    def unexpected(*_args) -> None:
        pytest.fail("A database gate ran after the preflight rejected the connections")

    monkeypatch.setattr(gates, "verify_db_invariants", unexpected)
    monkeypatch.setattr(gates, "verify_pytest_and_coverage", unexpected)
    assert gates.main() == 1
    report = json.loads(capsys.readouterr().out)
    assert report["environment"]["postgis"] == failure
    blocked = {gate["gate"] for gate in report["verification_gates"] if gate["status"] == "BLOCKED"}
    assert blocked == {"postgis_sql_invariants_nonowner", "postgis_fabric_snapshot", "postgis_runtime_and_pytest"}
    assert all(gate["status"] == "PASS" for gate in report["verification_gates"] if gate["gate"] not in blocked)
    assert report["overall_local_ci_status"] == "FAIL"


@pytest.mark.parametrize("drift", [False, True])
def test_release_provenance_detects_drift_in_a_dirty_worktree(
    drift: bool, evidence_worktree: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    migration = evidence_worktree / "new_migration.sql"
    migration.write_text("SELECT 1;\n", encoding="utf-8")

    def run() -> dict[str, str]:
        (evidence_worktree / "generated.log").write_text("Build log\n", encoding="utf-8")
        if drift:
            migration.write_text("SELECT 2;\n", encoding="utf-8")
        return {"gate": "lean4_formal_proofs", "status": "PASS"}

    monkeypatch.setattr(gates, "verify_lean4_proofs", run)
    assert gates.main() == int(drift)
    report = json.loads(capsys.readouterr().out)
    source = report["source_provenance"]
    assert source["start"]["worktree_dirty"] and source["end"]["worktree_dirty"]
    assert source["start"]["commit_sha"] == source["end"]["commit_sha"]
    if drift:
        assert report["overall_local_ci_status"] == source["status"] == "FAIL"
        assert source["scope"] is None
        assert source["start"]["worktree_sha256"] != source["end"]["worktree_sha256"]
        assert "Source snapshot changed" in source["errors"][0]
    else:
        assert report["overall_local_ci_status"] == source["status"] == "PASS"
        assert source["scope"] == "local_worktree"
        assert source["start"] == source["end"]


@pytest.mark.parametrize(("checkout", "status"), [
    ("matching", "PASS"), ("dirty", "FAIL"), ("wrong_commit", "FAIL"), ("missing_sha", "BLOCKED"),
    ("hidden_change", "BLOCKED"),
])
def test_github_actions_evidence_requires_a_verified_checkout(
    checkout: str, status: str, evidence_worktree: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=evidence_worktree, text=True).strip()
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    if checkout != "missing_sha":
        monkeypatch.setenv("GITHUB_SHA", "0" * len(sha) if checkout == "wrong_commit" else sha)
    if checkout == "hidden_change":
        subprocess.run(["git", "update-index", "--assume-unchanged", "model.tla"], cwd=evidence_worktree, check=True)
    if checkout in ("dirty", "hidden_change"):
        (evidence_worktree / "model.tla").write_text("Different model\n", encoding="utf-8")
    assert gates.main() == int(status != "PASS")
    report = json.loads(capsys.readouterr().out)
    assert report["overall_local_ci_status"] == status
    source = report["source_provenance"]
    assert source["status"] == status
    assert source["scope"] == ("github_actions_commit" if status == "PASS" else None)
