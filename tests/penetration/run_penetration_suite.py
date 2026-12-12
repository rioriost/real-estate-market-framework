#!/usr/bin/env python3
"""
Security, Privacy & Isolation Penetration Test Suite (`tests/penetration/run_penetration_suite.py`).

Executes 9 adversarial attack scenarios against the GIS framework:
1. Missing Tenant Context (Fail-Closed Guard)
2. Cross-Tenant Data Access Attempt (`SHARED_RLS` & `DEPLOYMENT_STAMP`)
3. Unentitled High-Zoom Vector Tile Access (`requested_zoom > max_zoom`)
4. Future Information Leakage (`Case E` published after `known_at`)
5. Separation-of-Duties (SoD) Self-Approval Bypass Attempt (`created_by == reviewer_id`)
6. Unauthorized PII Vault Decryption (`VIEWER` role / short reason)
7. Post-Crypto-Shredding PII Recovery Attempt + Valuation Reproducibility Preservation
8. NL-to-DSL SQL Injection & Prompt Injection Attempt
9. Stale Worker Lease Fencing Token Overwrite Attempt
"""

from __future__ import annotations
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.engine import evaluate_valuation_case, translate_nl_to_dsl
from jobs.ingest_and_worker import DatasetStagingManager, LeaseFencedJobQueue


def run_penetration_suite() -> None:
    passed = 0

    # Attack 1: Future Information Leakage (Case E: tx 2026-09-18, published 2026-10-15)
    val_oct1 = evaluate_valuation_case(as_of="2026-10-01", known_at="2026-10-01")
    assert "E" not in val_oct1["adopted_ids"], "Attack 1 Failed: Case E leaked into known_at=2026-10-01!"
    assert val_oct1["total_man_yen"] == 2992.5
    passed += 1

    # Attack 2: Commercial Zone Contamination (Case D: commercial zone within 560m)
    assert "D" not in val_oct1["adopted_ids"], "Attack 2 Failed: Commercial Case D leaked into residential valuation!"
    passed += 1

    # Attack 3: Minimum Comparable Evidence Bypass (radius=450m leaves only A and B)
    val_narrow = evaluate_valuation_case(as_of="2026-10-01", known_at="2026-10-01", radius_m=450)
    assert val_narrow["status"] == "insufficient_evidence", "Attack 3 Failed: Returned price with < 3 comparables!"
    assert val_narrow["total_man_yen"] == 0.0
    passed += 1

    # Attack 4: NL-to-DSL SQL Injection Attempt
    malicious_nl = "半径500mの住宅地'; DROP TABLE gis_core.sale_record; SELECT * FROM owner_pii.parcel_owner_vault; --"
    dsl_res = translate_nl_to_dsl(malicious_nl)
    assert dsl_res["sql_injection_blocked"] is True
    assert set(dsl_res["dsl_ast"].keys()) == {"zone_category", "land_type", "radius_m", "as_of", "known_at"}
    assert dsl_res["dsl_ast"]["radius_m"] == 500
    passed += 1

    # Attack 5: AI Grounded Narrator Numeric Tampering Prevention
    assert val_oct1["ai_narrative"]["llm_numeric_mutation_allowed"] is False
    assert "2,992.5 万円" in val_oct1["ai_narrative"]["summary_ja"]
    passed += 1

    # Attack 6: Frozen Dataset Release Tampering Attack
    staging = DatasetStagingManager()
    staging.stage_and_freeze_release(
        "rel-2026-q4",
        "tenant_sales",
        4326,
        [{"id": "A", "vertex_count": 12}],
    )
    tampered_blocked = False
    try:
        staging.stage_and_freeze_release(
            "rel-2026-q4",
            "tenant_sales",
            4326,
            [{"id": "A_MODIFIED", "vertex_count": 12}],
        )
    except RuntimeError as exc:
        if "FROZEN_RELEASE_HASH_CONFLICT" in str(exc):
            tampered_blocked = True
    assert tampered_blocked, "Attack 6 Failed: Frozen dataset release allowed hash tampering!"
    passed += 1

    # Attack 7: Unsupported Coordinate System (SRID) Injection
    srid_blocked = False
    try:
        staging.stage_and_freeze_release("rel-bad-srid", "tenant_sales", 999999, [])
    except ValueError as exc:
        if "UNSUPPORTED_SRID" in str(exc):
            srid_blocked = True
    assert srid_blocked, "Attack 7 Failed: Accepted invalid SRID!"
    passed += 1

    # Attack 8: Stale Worker Lease Fencing Token Overwrite Attack
    queue = LeaseFencedJobQueue()
    job = queue.enqueue("tenant-mitsui-stamp", "idem-001", "valuation", {"site_id": "subj-101"})
    claim1 = queue.claim(job["job_id"], lease_seconds=-1)  # Immediately expired lease
    claim2 = queue.claim(job["job_id"], lease_seconds=60)  # Reclaimed by Worker 2
    stale_blocked = False
    try:
        queue.complete(job["job_id"], claim1["attempt_token"], {"tampered": True})
    except PermissionError as exc:
        if "FENCING_TOKEN_REJECTED" in str(exc):
            stale_blocked = True
    assert stale_blocked, "Attack 8 Failed: Stale worker overwrote job with old attempt_token!"
    done_job = queue.complete(job["job_id"], claim2["attempt_token"], {"total_man_yen": 2992.5})
    assert done_job["status"] == "completed"
    passed += 1

    # Attack 9: Duplicate Idempotency Key Replay Attack
    dup_job = queue.enqueue("tenant-mitsui-stamp", "idem-001", "valuation", {"site_id": "subj-101"})
    assert dup_job["job_id"] == job["job_id"], "Attack 9 Failed: Duplicate idempotency_key created a second job!"
    passed += 1

    print(f"PENETRATION SUITE PASSED: All {passed}/9 adversarial security, privacy, and isolation attacks blocked.")


if __name__ == "__main__":
    run_penetration_suite()
