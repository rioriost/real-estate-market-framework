#!/usr/bin/env python3
"""Compare repeat runs of the synthetic PostGIS HTTP benchmark without starting a database."""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from decimal import Decimal
from pathlib import Path
from typing import TypedDict

SCOPE = "synthetic_local_postgis"
REPLAY_WORKLOAD = "valuation_http_authenticated_replay_v3"
LEGACY_CREATE_WORKLOAD = "valuation_http_authenticated_create_v1"
CREATE_WORKLOAD = "valuation_http_authenticated_create_v2"
FIXTURE_VERIFICATION = "applied_sql_receipt_v1"
QUERY_RESOURCE_SETTINGS = (
    "effective_io_concurrency", "hash_mem_multiplier", "max_parallel_workers", "max_worker_processes",
    "shared_buffers", "temp_buffers", "work_mem",
)
WRITE_SETTINGS = (
    "fsync", "full_page_writes", "synchronous_commit", "wal_level", "wal_sync_method", "wal_compression",
    "commit_delay", "commit_siblings",
)
WRITE_RELATIONS = ("analysis_run", "comparable_evidence")
REVIEW_PERCENT = 10
MIN_REPEATS = 3
CONDITION_FIELDS = {
    "environment", "host", "python", "database", "valuation_fixture_sha256", "seed_file_sha256",
    "workload", "request", "warmup", "requests", "concurrency",
}


class Repeat(TypedDict):
    measurement_id: str
    source_sha256: str
    p95_ms: float


def validate_query_settings(settings: object) -> None:
    required = {*QUERY_RESOURCE_SETTINGS, "enable_seqscan", "jit", "jit_above_cost", "plan_cache_mode"}
    if not isinstance(settings, dict) or not required <= settings.keys() or not all(
        isinstance(value, str) and value for value in settings.values()
    ):
        raise ValueError("Incomplete PostgreSQL planner or query resource settings")


def validate_write_configuration(configuration: object) -> None:
    if not isinstance(configuration, dict):
        raise ValueError("Create workload requires recorded PostgreSQL write configuration")
    settings = configuration.get("settings")
    if not isinstance(settings, dict) or settings.keys() != set(WRITE_SETTINGS) or not all(
        isinstance(value, str) and value for value in settings.values()
    ):
        raise ValueError("Create workload requires complete PostgreSQL write settings")
    if settings["fsync"] != "on" or settings["full_page_writes"] != "on":
        raise ValueError("Create workload requires fsync and full_page_writes enabled")
    if settings["synchronous_commit"] not in ("on", "local"):
        raise ValueError("Create workload requires synchronous_commit=on or local")
    if configuration.get("synchronous_standbys_configured") is not False:
        raise ValueError("Create workload requires a local database with no synchronous standbys")
    if configuration.get("relation_persistence") != dict.fromkeys(WRITE_RELATIONS, "p"):
        raise ValueError("Create workload requires WAL-logged analysis run and comparable evidence tables")


def validated_p95(report: object, expected_conditions: dict[str, object]) -> float:
    conditions = report.get("conditions") if isinstance(report, dict) else None
    if (
        not isinstance(report, dict) or report.get("scope") != SCOPE
        or not isinstance(conditions, dict) or conditions != expected_conditions
    ):
        raise ValueError("Report must be a synthetic PostGIS report with identical conditions")
    if "fixture_verification" in conditions:
        if conditions["fixture_verification"] != FIXTURE_VERIFICATION:
            raise ValueError("Unsupported fixture verification protocol")
        digest = report.get("applied_fixture_inputs_sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("Report must include the verified fixture receipt digest")
    if "query_settings" in conditions:
        validate_query_settings(conditions["query_settings"])
    requests = conditions.get("requests")
    errors = report.get("errors")
    successful = report.get("successful_requests")
    if (
        type(requests) is not int or requests <= 0 or type(errors) is not int or errors != 0
        or type(successful) is not int or successful != requests
    ):
        raise ValueError("Report must include every measured request with zero errors")
    workload = conditions.get("workload")
    if workload == REPLAY_WORKLOAD:
        run_id = report.get("warmed_run_id")
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("Replay report must identify its verified warmed run")
    elif workload in (LEGACY_CREATE_WORKLOAD, CREATE_WORKLOAD):
        if workload == CREATE_WORKLOAD:
            validate_write_configuration(conditions.get("write_configuration"))
        starting_runs = conditions.get("starting_visible_runs")
        if type(starting_runs) is not int or starting_runs != 0:
            raise ValueError("Create report must start with zero visible runs")
        verified_runs = report.get("verified_new_runs")
        if type(verified_runs) is not int or verified_runs != requests:
            raise ValueError("Create report must record a verified new run for every measured request")
    else:
        raise ValueError("Report must identify a supported benchmark workload")
    value = report.get("p95_ms")
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError("Report p95_ms must be positive and finite")
    try:
        p95 = float(value)
    except OverflowError as exc:
        raise ValueError("Report p95_ms must be positive and finite") from exc
    if not math.isfinite(p95) or p95 <= 0:
        raise ValueError("Report p95_ms must be positive and finite")
    return p95


def requires_review(candidate_p95: float, baseline_p95: float) -> bool:
    return Decimal(str(candidate_p95)) * 100 > Decimal(str(baseline_p95)) * (100 + REVIEW_PERCENT)


def compare(baseline_paths: list[Path], candidate_paths: list[Path]) -> dict[str, object]:
    if len(baseline_paths) != len(candidate_paths) or len(baseline_paths) < MIN_REPEATS:
        raise ValueError(f"Provide equal groups with at least {MIN_REPEATS} independent reports each")
    conditions: dict[str, object] | None = None
    seen: set[str] = set()
    groups: dict[str, list[Repeat]] = {}
    for label, paths in (("baseline", baseline_paths), ("candidate", candidate_paths)):
        repeats: list[Repeat] = []
        for path in paths:
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(report, dict):
                    raise ValueError("Report must be a JSON object")
                if conditions is None:
                    first_conditions = report.get("conditions")
                    if not isinstance(first_conditions, dict) or not CONDITION_FIELDS <= first_conditions.keys():
                        raise ValueError("Report is missing benchmark conditions")
                    conditions = first_conditions
                p95 = validated_p95(report, conditions)
                measurement_id = report.get("measurement_id")
                source_sha256 = report.get("source_sha256")
                if not isinstance(measurement_id, str) or not re.fullmatch(r"[a-f0-9]{32}", measurement_id):
                    raise ValueError("Report must include a valid measurement_id")
                if not isinstance(source_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", source_sha256):
                    raise ValueError("Report must include a valid source_sha256")
                if measurement_id in seen:
                    raise ValueError("Repeated measurement_id; use separate benchmark invocations")
                if repeats and source_sha256 != repeats[0]["source_sha256"]:
                    raise ValueError(f"Source fingerprint changed within the {label} group")
            except (OSError, ValueError) as exc:
                raise ValueError(f"{path}: {exc}") from exc
            seen.add(measurement_id)
            repeats.append({"measurement_id": measurement_id, "source_sha256": source_sha256, "p95_ms": p95})
        groups[label] = repeats

    baseline = [sample["p95_ms"] for sample in groups["baseline"]]
    candidate = [sample["p95_ms"] for sample in groups["candidate"]]
    if requires_review(min(candidate), max(baseline)):
        status = "REVIEW"
    elif requires_review(max(candidate), min(baseline)):
        status = "INCONCLUSIVE"
    else:
        status = "WITHIN_THRESHOLD"
    return {
        "scope": SCOPE, "conditions": conditions, "status": status, "p95_review_threshold_percent": REVIEW_PERCENT,
        **groups,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", nargs="+", required=True, type=Path, help="Independent baseline run reports")
    parser.add_argument("--candidate", nargs="+", required=True, type=Path, help="Independent candidate run reports")
    args = parser.parse_args(argv)
    try:
        summary = compare(args.baseline, args.candidate)
        output = json.dumps(summary, ensure_ascii=False, allow_nan=False)
    except ValueError as exc:
        print(f"Cannot compare benchmarks: {exc}", file=sys.stderr)
        return 1
    print(output)
    return {"WITHIN_THRESHOLD": 0, "REVIEW": 2, "INCONCLUSIVE": 3}[str(summary["status"])]


if __name__ == "__main__":
    raise SystemExit(main())
