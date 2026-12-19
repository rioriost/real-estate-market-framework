#!/usr/bin/env python3
"""
Canonical Quality Gates & Release Evidence Runner (P5-GATE / P6-TLA).
Executes real verification gates (no simulated PASS stubs):
  1. Lean 4 Formal Proofs and required runtime implementation coverage
  2. TLA+ State Machine Verification using TLC
  3. Static Analysis & Security (Ruff, Pyright, Bandit, SQLFluff)
  4. Bicep -> ARM JSON AST Structural Validation (az bicep build)
  5. Pytest Unit, Security, Spatial, Property & Live PostGIS 17 Integration (>=85% coverage)
  6. Three-model differential testing (Lean 4 vs Python vs SQLite)
  7. Web BFF & 3-Tier Portal E2E Verification
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from hashlib import file_digest, sha256
from pathlib import Path
from typing import Any, Literal
from xml.etree import ElementTree

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from tests.security import formal_release_coverage
from tests.security import lean_runtime_coverage as lean_coverage
from tests.security.postgis_preflight import REQUIRED_DB_ENV, verify_postgis_environment
from tests.source_fingerprint import source_fingerprint

VENV_BIN = ROOT_DIR / ".venv" / "bin"
COMMIT_SHA = re.compile(r"[a-f0-9]{40}(?:[a-f0-9]{24})?")
TLC_JAR_SHA256 = "b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7"
TLC_REQUIRED_INVARIANTS = frozenset({"SingleActiveReleasePerTenant", "FencingTokenSafety", "SoDNoSelfApproval"})

type Status = Literal["PASS", "FAIL", "BLOCKED"]


@dataclass(frozen=True)
class SourceSnapshot:
    commit_sha: str
    worktree_dirty: bool
    worktree_sha256: str


def _overall_status(statuses: Iterable[Status]) -> Status:
    observed = set(statuses)
    if "FAIL" in observed:
        return "FAIL"
    return "BLOCKED" if "BLOCKED" in observed else "PASS"


def _resolve_bin(name: str) -> str:
    candidate = VENV_BIN / name
    if candidate.exists():
        return str(candidate)
    return name


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path = ROOT_DIR,
    env: dict[str, str] | None = None,
    timeout: int = 300,
) -> tuple[Status, str, str, float]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    elan_bin = Path.home() / ".elan" / "bin"
    if elan_bin.exists():
        merged_env["PATH"] = f"{elan_bin}:{merged_env.get('PATH', '')}"

    t0 = time.monotonic()
    status: Status
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=merged_env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, PermissionError) as exc:
        status, out, err = "BLOCKED", "", f"{Path(cmd[0]).name} could not start: {exc.strerror}"
    except subprocess.TimeoutExpired:
        # A command's arguments can include database credentials.
        status, out, err = "FAIL", "", f"{Path(cmd[0]).name} timed out after {timeout} seconds"
    else:
        status, out, err = "PASS" if proc.returncode == 0 else "FAIL", proc.stdout, proc.stderr
    return status, out, err, round(time.monotonic() - t0, 3)


def _capture_source() -> tuple[Status, SourceSnapshot | None, list[str]]:
    sha_status, sha, sha_err, _ = _run_cmd(["git", "rev-parse", "--verify", "HEAD"], cwd=ROOT_DIR)
    worktree_status, worktree, worktree_err, _ = _run_cmd(
        ["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT_DIR,
    )
    status = _overall_status((sha_status, worktree_status))
    if status != "PASS":
        return status, None, [
            err.strip() or f"git {command} returned {result}"
            for command, result, err in (("rev-parse", sha_status, sha_err), ("status", worktree_status, worktree_err))
            if result != "PASS"
        ]
    sha = sha.strip()
    if not COMMIT_SHA.fullmatch(sha):
        return "BLOCKED", None, ["git rev-parse did not return a valid commit SHA"]
    try:
        fingerprint = source_fingerprint(ROOT_DIR)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return "BLOCKED", None, [f"Could not fingerprint the Git worktree: {exc}"]
    return "PASS", SourceSnapshot(sha, bool(worktree.strip()), fingerprint), []


def _audited_proof_set(audited: Any, expected: Iterable[str]) -> bool:
    return isinstance(audited, dict) and audited.keys() == frozenset(expected) and all(
        isinstance(axioms, list) and all(axiom in ("propext", "Quot.sound") for axiom in axioms)
        for axioms in audited.values()
    )


def verify_lean4_proofs() -> dict[str, Any]:
    gate = "lean4_formal_proofs"
    formal_dir = ROOT_DIR / "formal"
    status, out, err, elapsed = _run_cmd(["lake", "build"], cwd=formal_dir)
    if status != "PASS":
        return {
            "gate": gate,
            "status": status,
            "elapsed_sec": elapsed,
            "error": err or out,
        }
    lean_files = sorted((formal_dir / "GisSpec").glob("*.lean"))
    forbidden_hits: list[str] = []
    forbidden_re = re.compile(r"\b(sorry|admit|axiom)\b")

    for lf in lean_files:
        lines = lf.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines, start=1):
            code_part = line.split("--", 1)[0]
            if forbidden_re.search(code_part):
                forbidden_hits.append(f"{lf.name}:{idx}: {line.strip()}")

    status, out, err, audit_elapsed = _run_cmd(["lake", "env", "lean", "VerifyProofs.lean"], cwd=formal_dir)
    evidence = {
        "gate": gate, "elapsed_sec": round(elapsed + audit_elapsed, 3), "forbidden_hits": forbidden_hits,
    }
    if status != "PASS":
        return {**evidence, "status": status, "error": (out + err).strip()}
    try:
        proofs = json.loads(out)
    except json.JSONDecodeError:
        return {**evidence, "status": "FAIL", "error": "Lean proof audit did not return valid JSON"}
    if not isinstance(proofs, dict) or len(proofs) != 20 or any(
        not isinstance(axioms, list) or not all(isinstance(name, str) for name in axioms) for axioms in proofs.values()
    ):
        return {**evidence, "status": "FAIL", "error": "Lean proof audit did not report all 20 required theorem dependencies"}
    return {
        **evidence,
        "status": "FAIL" if forbidden_hits else "PASS",
        "theorem_count": len(proofs),
        "theorems": sorted(proofs),
        "proof_axioms": proofs,
    }


def verify_lean4_implementation(
    seeds: int, proofs: dict[str, Any], database_gates: list[dict[str, Any]],
) -> dict[str, Any]:
    gate = "lean4_implementation_coverage"
    if proofs["status"] != "PASS":
        return {"gate": gate, "status": "BLOCKED", "error": "Required Lean model proofs did not pass"}
    if set(proofs.get("theorems", ())) != lean_coverage.WITNESSES.keys():
        return {"gate": gate, "status": "FAIL", "error": "Compiled Lean theorems and runtime witness mapping do not match"}

    evidence: dict[str, Any] = {"gate": gate, "runtime_witnesses": lean_coverage.WITNESSES}
    formal = ROOT_DIR / "formal"
    try:
        with tempfile.TemporaryDirectory(prefix="gis-lean-implementation-") as directory:
            target = Path(directory) / "VerifyRuntime.lean"
            target.write_text(lean_coverage.render_implementation_proof(ROOT_DIR), encoding="utf-8")
            status, out, err, elapsed = _run_cmd(["lake", "env", "lean", f"--root={directory}", str(target)], cwd=formal)
        evidence["elapsed_sec"] = elapsed
        if status != "PASS":
            return {**evidence, "status": status, "error": (out + err).strip()}
        audited = json.loads(out)
        if not _audited_proof_set(audited, lean_coverage.IMPLEMENTATION_PROOF_SOURCES):
            raise ValueError("Missing or unapproved Lean implementation proof evidence")
        evidence["proved_python_fragments"] = audited
        evidence["proof_sources"] = {
            theorem: (source,) for theorem, source in lean_coverage.IMPLEMENTATION_PROOF_SOURCES.items()
        }
        oracle = formal / ".lake" / "build" / "bin" / "gis-oracle"
        status, out, err, elapsed = _run_cmd([str(oracle), "--runtime-valuation-batch", str(seeds)])
        evidence["elapsed_sec"] = round(evidence["elapsed_sec"] + elapsed, 3)
        if status != "PASS":
            return {**evidence, "status": status, "error": err.strip() or "Lean runtime valuation oracle failed"}
        evidence["valuation_cases"] = lean_coverage.runtime_valuation_cases(json.loads(out), seeds)
    except (OSError, SyntaxError, ValueError, TypeError, KeyError) as error:
        return {**evidence, "status": "FAIL", "error": f"Lean implementation verification: {error}"}

    observed = {result["gate"]: result for result in database_gates}
    required_gates = ("postgis_runtime_and_pytest", lean_coverage.FABRIC_SQL)
    missing = sorted(lean_coverage.PYTEST_WITNESSES.difference(
        observed.get(required_gates[0], {}).get("lean_runtime_tests_passed", []),
    ))
    evidence["missing_runtime_tests"] = missing
    failed = [name for name in required_gates if observed.get(name, {}).get("status") != "PASS"]
    if failed:
        return {**evidence, "status": "BLOCKED", "error": f"Required implementation gates did not pass: {', '.join(failed)}"}
    if missing:
        return {**evidence, "status": "FAIL", "error": "Missing, skipped, failed or duplicate Lean runtime witnesses"}
    return {**evidence, "status": "PASS"}


def verify_lean_source_artifact(artifact: formal_release_coverage.LeanSourceArtifact) -> dict[str, Any]:
    evidence: dict[str, Any] = {"gate": artifact.gate}
    try:
        with tempfile.TemporaryDirectory(prefix="gis-lean-source-") as directory:
            target = Path(directory) / "VerifyRuntime.lean"
            target.write_text(artifact.render(ROOT_DIR), encoding="utf-8")
            status, out, err, elapsed = _run_cmd(
                ["lake", "env", "lean", f"--root={directory}", str(target)], cwd=ROOT_DIR / "formal",
            )
        evidence["elapsed_sec"] = elapsed
        if status != "PASS":
            return {**evidence, "status": status, "error": (out + err).strip()}
        audited = json.loads(out)
        if not _audited_proof_set(audited, artifact.proof_sources):
            raise ValueError("Missing or unapproved Lean implementation proof evidence")
    except (OSError, SyntaxError, ValueError, TypeError, KeyError) as error:
        return {**evidence, "status": "FAIL", "error": f"Lean implementation verification: {error}"}
    return {
        **evidence, "status": "PASS",
        "proved_source_fragments": audited, "proof_sources": artifact.proof_sources,
    }


def verify_lean_artifact(artifact: formal_release_coverage.LeanArtifact) -> dict[str, Any]:
    status, out, err, elapsed = _run_cmd(
        ["lake", "env", "lean", artifact.verifier], cwd=ROOT_DIR / "formal",
    )
    evidence = {"gate": artifact.gate, "elapsed_sec": elapsed}
    if status != "PASS":
        return {**evidence, "status": status, "error": (out + err).strip()}
    try:
        report = json.loads(out)
        if (
            not isinstance(report, dict) or report.keys() != {"proof_axioms", "program"}
            or not isinstance(report["program"], str)
            or not _audited_proof_set(report["proof_axioms"], artifact.theorems)
        ):
            raise ValueError(f"Missing or unapproved Lean proof: {', '.join(artifact.theorems)}")
        source = (ROOT_DIR / artifact.source).read_bytes()
        region = artifact.read_program(ROOT_DIR) if artifact.read_program is not None else source
        if artifact.start_at is not None:
            marker = artifact.start_at.encode("utf-8")
            if source.count(marker) != 1:
                raise ValueError(f"Cannot locate a unique Lean proof fragment in {artifact.source}")
            region = source[source.index(marker):]
        if region != report["program"].encode("utf-8"):
            raise ValueError(f"{artifact.source} differs from the complete program rendered from the proved Lean policy")
    except (OSError, ValueError) as error:
        return {**evidence, "status": "FAIL", "error": str(error)}
    return {
        **evidence, "status": "PASS",
        "proved_artifact": {
            "path": artifact.source, "sha256": sha256(source).hexdigest(), "proof_axioms": report["proof_axioms"],
            **({"start_at": artifact.start_at, "fragment_sha256": sha256(region).hexdigest()}
               if artifact.start_at is not None else {}),
            **({"sources": artifact.program_sources, "bundle_sha256": sha256(region).hexdigest()}
               if artifact.read_program is not None else {}),
        },
    }


def verify_tla_workflow_model() -> dict[str, Any]:
    gate = "tla_workflow_model_check"
    jar_env = os.environ.get("TLA_TOOLS_JAR")
    if not jar_env or shutil.which("java") is None:
        return {
            "gate": gate, "status": "BLOCKED", "error": "Java and TLA_TOOLS_JAR are required to run TLC",
        }
    source = Path(jar_env)
    spec_dir = ROOT_DIR / "formal" / "tla"
    with tempfile.TemporaryDirectory(prefix="gis-tlc-") as directory:
        work = Path(directory)
        jar = work / "tla2tools.jar"
        try:
            if not source.is_file():
                return {"gate": gate, "status": "BLOCKED", "error": "TLA_TOOLS_JAR must point to a readable archive file"}
            shutil.copyfile(source, jar)
            with jar.open("rb") as archive:
                digest = file_digest(archive, "sha256").hexdigest()
        except (FileNotFoundError, PermissionError, IsADirectoryError, shutil.SpecialFileError) as exc:
            return {"gate": gate, "status": "BLOCKED", "error": f"Could not prepare the TLC archive: {exc}"}
        if digest != TLC_JAR_SHA256:
            return {
                "gate": gate, "status": "FAIL", "jar_sha256": digest,
                "error": "TLC archive SHA-256 does not match the pinned v1.8.0 release",
            }
        for name in ("GisWorkflow.tla", "GisWorkflow.cfg"):
            shutil.copyfile(spec_dir / name, work / name)
        config = work / "GisWorkflow.cfg"
        uncommented = "\n".join(line.partition(r"\*")[0] for line in config.read_text(encoding="utf-8").splitlines())
        header = re.search(r"(?m)^[ \t]*INVARIANTS(?=\s|$)", uncommented)
        entries = uncommented[header.end():].split() if header else []
        invariants = sorted(TLC_REQUIRED_INVARIANTS.intersection(entries))
        missing = TLC_REQUIRED_INVARIANTS.difference(invariants)
        if missing or len(entries) != len(TLC_REQUIRED_INVARIANTS):
            error = "Expected exactly the required workflow invariants in the final INVARIANTS section"
            if missing:
                error += f"; missing: {', '.join(sorted(missing))}"
            return {
                "gate": gate, "status": "FAIL", "jar_sha256": digest,
                "configured_invariants": invariants, "error": error,
            }
        status, out, err, elapsed = _run_cmd(
            ["java", "-cp", str(jar), "tlc2.TLC", "-workers", "1", "-config", config.name, "GisWorkflow.tla"],
            cwd=work,
        )
    match = re.search(r"(\d+) distinct states found, 0 states left on queue", out)
    if status == "PASS" and not (match and "Model checking completed" in out):
        status = "FAIL"
    return {
        "gate": gate,
        "status": status,
        "elapsed_sec": elapsed,
        "jar_sha256": digest,
        "configured_invariants": invariants,
        "reachable_states_explored": int(match[1]) if match else None,
        "tlc_output": out + err,
    }


def verify_static_analysis() -> dict[str, Any]:
    checks = [
        ("ruff", [_resolve_bin("ruff"), "check", "api", "jobs", "routing", "migration", "tests", "infra"]),
        ("pyright", [_resolve_bin("pyright"), "api", "jobs", "routing", "migration"]),
        ("bandit", [_resolve_bin("bandit"), "-q", "-r", "api", "jobs", "routing", "migration"]),
        ("sqlfluff", [_resolve_bin("sqlfluff"), "lint", "db/migrations"]),
    ]
    sub_results: dict[str, Any] = {}
    total_elapsed = 0.0
    for name, cmd in checks:
        status, out, err, elapsed = _run_cmd(cmd)
        total_elapsed += elapsed
        sub_results[name] = {
            "status": status,
            "elapsed_sec": elapsed,
            "output": (out + err).strip()[:500],
        }
    return {
        "gate": "static_analysis_and_security",
        "status": _overall_status(tool["status"] for tool in sub_results.values()),
        "elapsed_sec": round(total_elapsed, 3),
        "tools": sub_results,
    }


def verify_bicep_ast() -> dict[str, Any]:
    status, out, err, elapsed = _run_cmd([_resolve_bin("python"), "infra/validate_infra.py"])
    parsed: dict[str, Any] = {}
    if status == "PASS" and out.strip():
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            parsed = {"raw_output": out.strip()}
    return {
        "gate": "bicep_arm_ast_validation",
        "status": status,
        "elapsed_sec": elapsed,
        "details": parsed if status == "PASS" else (err or out).strip(),
    }


def verify_db_invariants(gate: str, dsn_env: str, script: str) -> dict[str, Any]:
    dsn = os.environ.get(dsn_env)
    if not dsn or os.environ.get("GIS_TEST_ISOLATED") != "1" or shutil.which("psql") is None:
        return {"gate": gate, "status": "BLOCKED", "error": f"Disposable {dsn_env} and psql are required"}
    status, out, err, elapsed = _run_cmd(["psql", dsn, "-X", "-v", "ON_ERROR_STOP=1", "-f", script])
    return {"gate": gate, "status": status, "elapsed_sec": elapsed, "output": out + err}


def _read_pytest_junit(junit: Path) -> tuple[int, bool, list[dict[str, str]], list[str]]:
    # Only parse the report generated by this pytest invocation in its private directory.
    root = ElementTree.parse(junit).getroot()  # noqa: S314
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    if root.tag not in ("testsuite", "testsuites") or not suites:
        raise ValueError("Expected a pytest JUnit suite")

    skipped = 0
    bff = "tests.integration.test_postgis_and_jobs::test_bff_round_trip_uses_postgis"
    required_cases: dict[str, list[bool]] = {name: [] for name in lean_coverage.PYTEST_WITNESSES | {bff}}
    failed_tests: list[dict[str, str]] = []
    for suite in suites:
        for case in suite.findall("testcase"):
            classname, name = case.get("classname"), case.get("name")
            if classname is None or name is None:
                raise ValueError("Missing pytest JUnit testcase identity")
            outcomes = {node.tag for node in case}
            skipped += len(case.findall("skipped"))
            for outcome in ("failure", "error"):
                if outcome in outcomes:
                    failed_tests.append({"classname": classname, "name": name, "outcome": outcome})
            identity = f"{classname}::{name}"
            if identity in required_cases:
                required_cases[identity].append(outcomes.isdisjoint({"skipped", "failure", "error"}))
    lean_passed = sorted(name for name in lean_coverage.PYTEST_WITNESSES if required_cases[name] == [True])
    return skipped, required_cases[bff] == [True], failed_tests, lean_passed


def verify_pytest_and_coverage() -> dict[str, Any]:
    gate = "postgis_runtime_and_pytest"
    if not all(os.environ.get(name) for name in REQUIRED_DB_ENV) or os.environ.get("GIS_TEST_ISOLATED") != "1":
        return {"gate": gate, "status": "BLOCKED", "error": f"Disposable DSNs and GIS_TEST_ISOLATED=1 required: {', '.join(REQUIRED_DB_ENV)}"}
    cmd = [
        _resolve_bin("pytest"),
        "--cov=api",
        "--cov=jobs",
        "--cov=routing",
        "--cov=migration",
        "--cov-branch",
        "--cov-report=term",
        "--cov-fail-under=85",
    ]
    with tempfile.TemporaryDirectory(prefix="gis-pytest-") as directory:
        junit = Path(directory) / "results.xml"
        status, out, err, elapsed = _run_cmd([*cmd, f"--junitxml={junit}"], timeout=600)
        skipped = None
        live_bff_passed = False
        failed_tests = None
        lean_passed: list[str] = []
        try:
            skipped, live_bff_passed, failed_tests, lean_passed = _read_pytest_junit(junit)
        except (OSError, ElementTree.ParseError, LookupError, ValueError):
            err += "\nThe pytest JUnit report is missing, unreadable, or invalid"
    if status == "PASS" and (skipped != 0 or not live_bff_passed or failed_tests):
        status = "FAIL"
        if not live_bff_passed:
            err += "\nThe required live BFF/PostGIS test is missing or did not pass"
    total_cov = None
    for line in out.splitlines():
        if line.startswith("TOTAL"):
            parts = line.split()
            if parts and parts[-1].endswith("%"):
                total_cov = parts[-1]
    return {
        "gate": gate,
        "status": status,
        "elapsed_sec": elapsed,
        "total_coverage": total_cov,
        "skipped": skipped,
        "live_bff_postgis_passed": live_bff_passed,
        "lean_runtime_tests_passed": lean_passed,
        "failed_tests": failed_tests,
        "output_tail": "\n".join((out + err).strip().splitlines()[-15:]),
    }


def verify_diff_harness(seeds: int) -> dict[str, Any]:
    cmd = [_resolve_bin("python"), "tests/diff-harness/run_diff_10k.py", "--seeds", str(seeds)]
    status, out, err, elapsed = _run_cmd(cmd, timeout=600)
    parsed: dict[str, Any] = {}
    if out.strip():
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            parsed = {"raw": out.strip()}
    if status == "PASS" and (parsed.get("seeds_compared") != seeds or parsed.get("mismatches") != 0):
        status = "FAIL"
    return {
        "gate": "model_differential_three_lanes",
        "status": status,
        "elapsed_sec": elapsed,
        "report": parsed if parsed else (err or out).strip(),
    }


def verify_web_e2e() -> dict[str, Any]:
    status, out, err, elapsed = _run_cmd(
        ["node", "web/e2e/run_e2e_tests.mjs"],
        env={"STORAGE_MODE": "demo", "DEMO_MODE": "true"},
        timeout=180,
    )
    parsed: dict[str, Any] = {}
    for line in reversed(out.splitlines()):
        line_s = line.strip()
        if line_s.startswith("{") and line_s.endswith("}"):
            try:
                parsed = json.loads(line_s)
                break
            except json.JSONDecodeError:
                pass
    return {
        "gate": "demo_web_bff_and_3tier_e2e",
        "status": status,
        "elapsed_sec": elapsed,
        "summary": parsed if parsed else "\n".join((out + err).strip().splitlines()[-10:]),
    }


def _verify_database_gates(environment: dict[str, Any]) -> list[dict[str, Any]]:
    sql_gates = (
        ("postgis_sql_invariants_nonowner", "GIS_TEST_DATABASE_URL", "db/tests/01_pgtap_gis_rls.sql"),
        ("postgis_fabric_snapshot", "GIS_ADMIN_DATABASE_URL", "db/tests/02_fabric_snapshot.sql"),
    )
    if environment["status"] != "PASS":
        gate_names = [gate for gate, _, _ in sql_gates] + ["postgis_runtime_and_pytest"]
        return [
            {"gate": gate, "status": "BLOCKED", "error": "PostGIS database preflight did not pass"}
            for gate in gate_names
        ]
    return [*(verify_db_invariants(*args) for args in sql_gates), verify_pytest_and_coverage()]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run canonical quality gates and emit release evidence.")
    parser.add_argument("--seeds", type=int, default=10000, help="Number of model seeds to compare")
    parser.add_argument("--output", type=str, default="", help="Optional path to write release-evidence.json")
    parser.add_argument(
        "--require-complete-formal-coverage", action="store_true",
        help="Fail release verification unless all Lean-eligible specification and implementation obligations are proved",
    )
    args = parser.parse_args()
    if args.seeds < 10000:
        parser.error("The release evidence gate requires at least 10,000 model seeds")

    github_actions = os.environ.get("GITHUB_ACTIONS") == "true"
    enforce_formal_release = args.require_complete_formal_coverage or (
        github_actions and os.environ.get("GITHUB_REF_TYPE") == "tag"
    )
    github_sha = os.environ.get("GITHUB_SHA", "")
    expected_commit = github_sha if github_actions and COMMIT_SHA.fullmatch(github_sha) else None
    start_status, start_source, start_errors = _capture_source()
    database_environment = verify_postgis_environment()
    proofs = verify_lean4_proofs()
    database_gates = _verify_database_gates(database_environment)
    implementation_proofs = verify_lean4_implementation(args.seeds, proofs, database_gates)
    checked_artifacts = [verify_lean_artifact(artifact) for artifact in formal_release_coverage.LEAN_ARTIFACTS]
    source_checks = tuple(verify_lean_source_artifact(artifact) for artifact in formal_release_coverage.LEAN_SOURCE_ARTIFACTS)
    gates = [
        proofs,
        implementation_proofs,
        *checked_artifacts,
        *source_checks,
        verify_tla_workflow_model(),
        verify_static_analysis(),
        verify_bicep_ast(),
        *database_gates,
        verify_diff_harness(args.seeds),
        verify_web_e2e(),
    ]
    formal_release = (
        formal_release_coverage.audit_obligations(
            ROOT_DIR, model_proofs=proofs, implementation_proofs=implementation_proofs,
            checked_artifacts=checked_artifacts, source_checks=source_checks,
        )
        if start_status == "PASS" else {"gate": formal_release_coverage.GATE}
    )
    end_status, end_source, end_errors = _capture_source()

    cloud_deployment_gates = [
        {
            "gate": "azure_bicep_what_if_live_subscription",
            "status": "BLOCKED",
            "reason": "Requires live Azure subscription and Entra tenant context; offline ARM AST result is reported separately.",
        },
        {
            "gate": "azure_stamp_api_live_authentication",
            "status": "BLOCKED",
            "reason": "Local TLS and BFF tests do not verify the deployed API's Entra PostgreSQL login using its assigned identity or requests using live issuer tokens.",
        },
        {
            "gate": "azure_fabric_onelake_live_mirroring",
            "status": "BLOCKED",
            "reason": "PostGIS materialization is tested separately; the OneLake destination, connector, and cleanup of previously mirrored raw rows are not verified.",
        },
        {
            "gate": "azure_managed_pii_keys",
            "status": "BLOCKED",
            "reason": "Managed key wrapping and database-only restore are tested with synthetic Vault responses. Live managed identity, Key Vault and envelope-volume retention controls are not verified.",
        },
        {
            "gate": "azure_confidential_ledger_live_anchoring",
            "status": "BLOCKED",
            "reason": "PostGIS outbox and cryptographic verification use synthetic receipts in CI. Managed identity, live Ledger writes, and service receipts are not verified.",
        },
    ]

    source_status = _overall_status((start_status, end_status))
    source_errors = start_errors + end_errors
    if start_source is not None and end_source is not None and start_source != end_source:
        source_status = "FAIL"
        source_errors.append("Source snapshot changed while the quality gates were running")
    if github_actions:
        if expected_commit is None:
            source_status = _overall_status((source_status, "BLOCKED"))
            source_errors.append("GitHub Actions evidence requires a valid GITHUB_SHA")
        elif any(
            snapshot is not None and (snapshot.commit_sha != expected_commit or snapshot.worktree_dirty)
            for snapshot in (start_source, end_source)
        ):
            source_status = "FAIL"
            source_errors.append("GitHub Actions evidence requires a clean checkout of GITHUB_SHA")
    overall_status = _overall_status([source_status, database_environment["status"], *(gate["status"] for gate in gates)])
    if source_status != "PASS":
        formal_release = {
            "gate": formal_release_coverage.GATE, "status": "BLOCKED", "error": "Source provenance did not pass",
        }
    formal_release["enforced"] = enforce_formal_release
    evidence = {
        "schema_version": "3.7.0",
        "commit_sha": start_source.commit_sha if start_source else None,
        "worktree_dirty": start_source.worktree_dirty if start_source else None,
        "source_provenance": {
            "status": source_status,
            "scope": ("github_actions_commit" if github_actions else "local_worktree") if source_status == "PASS" else None,
            "expected_commit_sha": expected_commit,
            "start": asdict(start_source) if start_source else None,
            "end": asdict(end_source) if end_source else None,
            "errors": source_errors,
        },
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "overall_local_ci_status": overall_status,
        "formal_release_gate": formal_release,
        "production_release_status": "BLOCKED",
        "environment": {
            "python_version": sys.version.split()[0],
            "isolated_database_configured": os.environ.get("GIS_TEST_ISOLATED") == "1",
            "postgis": database_environment,
        },
        "verification_gates": gates,
        "live_cloud_gates": cloud_deployment_gates,
    }

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(json.dumps(evidence, indent=2, ensure_ascii=False))
    return 0 if overall_status == "PASS" and (not enforce_formal_release or formal_release["status"] == "PASS") else 1


if __name__ == "__main__":
    sys.exit(main())
