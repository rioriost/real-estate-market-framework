#!/usr/bin/env python3
"""
Canonical Quality Gates & Release Evidence Runner (P5-GATE / P6-TLA).
Executes real verification gates (no simulated PASS stubs):
  1. Lean 4 Formal Proofs (20 theorems, zero sorry/admit/axiom)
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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

ROOT_DIR = Path(__file__).resolve().parents[2]
VENV_BIN = ROOT_DIR / ".venv" / "bin"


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
) -> tuple[int, str, str, float]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    elan_bin = Path.home() / ".elan" / "bin"
    if elan_bin.exists():
        merged_env["PATH"] = f"{elan_bin}:{merged_env.get('PATH', '')}"

    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed = round(time.monotonic() - t0, 3)
    return proc.returncode, proc.stdout, proc.stderr, elapsed


def verify_lean4_proofs() -> dict[str, Any]:
    formal_dir = ROOT_DIR / "formal"
    rc, out, err, elapsed = _run_cmd(["lake", "build"], cwd=formal_dir)
    if rc != 0:
        return {
            "gate": "lean4_formal_proofs",
            "status": "FAIL",
            "elapsed_sec": elapsed,
            "error": err or out,
        }

    lean_files = sorted((formal_dir / "GisSpec").glob("*.lean"))
    forbidden_hits: list[str] = []
    theorem_names: list[str] = []
    forbidden_re = re.compile(r"\b(sorry|admit|axiom)\b")
    theorem_re = re.compile(r"^\s*theorem\s+([A-Za-z0-9_']+)", re.MULTILINE)

    for lf in lean_files:
        content = lf.read_text(encoding="utf-8")
        lines = content.splitlines()
        for idx, line in enumerate(lines, start=1):
            code_part = line.split("--", 1)[0]
            if forbidden_re.search(code_part):
                forbidden_hits.append(f"{lf.name}:{idx}: {line.strip()}")
        theorem_names.extend(theorem_re.findall(content))

    status = "PASS" if (not forbidden_hits and len(theorem_names) >= 20) else "FAIL"
    return {
        "gate": "lean4_formal_proofs",
        "status": status,
        "elapsed_sec": elapsed,
        "theorem_count": len(theorem_names),
        "theorems": theorem_names,
        "forbidden_hits": forbidden_hits,
    }


def verify_tla_workflow_model() -> dict[str, Any]:
    gate = "tla_workflow_model_check"
    jar_env = os.environ.get("TLA_TOOLS_JAR")
    if not jar_env or not Path(jar_env).is_file() or shutil.which("java") is None:
        return {
            "gate": gate, "status": "BLOCKED", "error": "Java and TLA_TOOLS_JAR are required to run TLC",
        }
    spec_dir = ROOT_DIR / "formal" / "tla"
    with tempfile.TemporaryDirectory(prefix="gis-tlc-") as directory:
        work = Path(directory)
        for name in ("GisWorkflow.tla", "GisWorkflow.cfg"):
            shutil.copyfile(spec_dir / name, work / name)
        rc, out, err, elapsed = _run_cmd(
            ["java", "-cp", str(Path(jar_env).resolve()), "tlc2.TLC", "-workers", "1", "GisWorkflow.tla"],
            cwd=work,
        )
    match = re.search(r"(\d+) distinct states found, 0 states left on queue", out)
    return {
        "gate": gate,
        "status": "PASS" if rc == 0 and match and "Model checking completed" in out else "FAIL",
        "elapsed_sec": elapsed,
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
    all_pass = True
    total_elapsed = 0.0
    for name, cmd in checks:
        rc, out, err, elapsed = _run_cmd(cmd)
        total_elapsed += elapsed
        passed = rc == 0
        if not passed:
            all_pass = False
        sub_results[name] = {
            "status": "PASS" if passed else "FAIL",
            "elapsed_sec": elapsed,
            "output": (out + err).strip()[:500],
        }
    return {
        "gate": "static_analysis_and_security",
        "status": "PASS" if all_pass else "FAIL",
        "elapsed_sec": round(total_elapsed, 3),
        "tools": sub_results,
    }


def verify_bicep_ast() -> dict[str, Any]:
    rc, out, err, elapsed = _run_cmd([_resolve_bin("python"), "infra/validate_infra.py"])
    parsed: dict[str, Any] = {}
    if rc == 0 and out.strip():
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            parsed = {"raw_output": out.strip()}
    return {
        "gate": "bicep_arm_ast_validation",
        "status": "PASS" if rc == 0 else "FAIL",
        "elapsed_sec": elapsed,
        "details": parsed if rc == 0 else (err or out).strip(),
    }


def verify_db_invariants() -> dict[str, Any]:
    gate = "postgis_sql_invariants_nonowner"
    dsn = os.environ.get("GIS_TEST_DATABASE_URL")
    if not dsn or os.environ.get("GIS_TEST_ISOLATED") != "1" or shutil.which("psql") is None:
        return {"gate": gate, "status": "BLOCKED", "error": "A disposable app DSN and psql are required"}
    rc, out, err, elapsed = _run_cmd(["psql", dsn, "-X", "-v", "ON_ERROR_STOP=1", "-f", "db/tests/01_pgtap_gis_rls.sql"])
    return {"gate": gate, "status": "PASS" if rc == 0 else "FAIL", "elapsed_sec": elapsed, "output": out + err}


def verify_pytest_and_coverage() -> dict[str, Any]:
    gate = "postgis_runtime_and_pytest"
    required = ("GIS_ADMIN_DATABASE_URL", "GIS_TEST_DATABASE_URL", "GIS_TEST_PLATFORM_DATABASE_URL")
    if not all(os.environ.get(name) for name in required) or os.environ.get("GIS_TEST_ISOLATED") != "1":
        return {"gate": gate, "status": "BLOCKED", "error": f"Disposable DSNs and GIS_TEST_ISOLATED=1 required: {', '.join(required)}"}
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
        rc, out, err, elapsed = _run_cmd([*cmd, f"--junitxml={junit}"], timeout=300)
        # This file is generated locally by pytest, not supplied by a caller.
        skipped = len(ElementTree.parse(junit).findall(".//skipped")) if junit.exists() else None  # noqa: S314
    total_cov = None
    for line in out.splitlines():
        if line.startswith("TOTAL"):
            parts = line.split()
            if parts and parts[-1].endswith("%"):
                total_cov = parts[-1]
    return {
        "gate": gate,
        "status": "PASS" if rc == 0 and skipped == 0 else "FAIL",
        "elapsed_sec": elapsed,
        "total_coverage": total_cov,
        "skipped": skipped,
        "output_tail": "\n".join((out + err).strip().splitlines()[-15:]),
    }


def verify_diff_harness(seeds: int) -> dict[str, Any]:
    cmd = [_resolve_bin("python"), "tests/diff-harness/run_diff_10k.py", "--seeds", str(seeds)]
    rc, out, err, elapsed = _run_cmd(cmd, timeout=600)
    parsed: dict[str, Any] = {}
    if out.strip():
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            parsed = {"raw": out.strip()}
    return {
        "gate": "model_differential_three_lanes",
        "status": "PASS" if rc == 0 and parsed.get("seeds_compared") == seeds and parsed.get("mismatches") == 0 else "FAIL",
        "elapsed_sec": elapsed,
        "report": parsed if parsed else (err or out).strip(),
    }


def verify_web_e2e() -> dict[str, Any]:
    rc, out, err, elapsed = _run_cmd(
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
        "status": "PASS" if rc == 0 else "FAIL",
        "elapsed_sec": elapsed,
        "summary": parsed if parsed else "\n".join((out + err).strip().splitlines()[-10:]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run canonical quality gates and emit release evidence.")
    parser.add_argument("--seeds", type=int, default=10000, help="Number of model seeds to compare")
    parser.add_argument("--output", type=str, default="", help="Optional path to write release-evidence.json")
    args = parser.parse_args()
    if args.seeds < 10000:
        parser.error("The release evidence gate requires at least 10,000 model seeds")

    gates = [
        verify_lean4_proofs(),
        verify_tla_workflow_model(),
        verify_static_analysis(),
        verify_bicep_ast(),
        verify_db_invariants(),
        verify_pytest_and_coverage(),
        verify_diff_harness(args.seeds),
        verify_web_e2e(),
    ]

    cloud_deployment_gates = [
        {
            "gate": "azure_bicep_what_if_live_subscription",
            "status": "BLOCKED",
            "reason": "Requires live Azure subscription and Entra tenant context; offline ARM AST result is reported separately.",
        },
        {
            "gate": "azure_fabric_onelake_live_mirroring",
            "status": "BLOCKED",
            "reason": "Snapshot has no production population workflow; verify the destination and purge any previously mirrored raw rows.",
        },
        {
            "gate": "azure_managed_pii_keys_and_confidential_ledger",
            "status": "BLOCKED",
            "reason": "Only file-backed parcel keys and PostgreSQL audit are implemented; no Azure Ledger receipts are claimed.",
        },
    ]

    statuses = {gate["status"] for gate in gates}
    overall_status = "FAIL" if "FAIL" in statuses else ("BLOCKED" if "BLOCKED" in statuses else "PASS")
    rc, sha, _, _ = _run_cmd(["git", "rev-parse", "HEAD"])
    status_rc, status, _, _ = _run_cmd(["git", "status", "--porcelain"])
    evidence = {
        "schema_version": "3.0.0",
        "commit_sha": sha.strip() if rc == 0 else None,
        "worktree_dirty": bool(status.strip()) if status_rc == 0 else None,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "overall_local_ci_status": overall_status,
        "production_release_status": "BLOCKED",
        "environment": {
            "python_version": sys.version.split()[0],
            "isolated_database_configured": os.environ.get("GIS_TEST_ISOLATED") == "1",
        },
        "verification_gates": gates,
        "live_cloud_gates": cloud_deployment_gates,
    }

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(json.dumps(evidence, indent=2, ensure_ascii=False))
    return 0 if overall_status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
