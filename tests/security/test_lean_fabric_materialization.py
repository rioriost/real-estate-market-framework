"""The Fabric proofs certify the exact bytes of migration 008 without a database."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MIGRATION = ROOT / "db/migrations/008_fabric_snapshot_materialization.sql"
THEOREMS = {"fabric_k_anonymity_refines_contract", "fabric_approval_refines_contract"}


@pytest.fixture(scope="module")
def certificate():
    if shutil.which("lake") is None:
        pytest.skip("Lean toolchain is not installed")
    result = subprocess.run(
        ["lake", "env", "lean", "VerifyFabricMaterialization.lean"],
        cwd=ROOT / "formal",
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return json.loads(result.stdout)


def test_fabric_materialization_certificate_compiles_and_matches_migration(certificate):
    assert certificate.keys() == {"proof_axioms", "program"}
    assert certificate["proof_axioms"].keys() == THEOREMS
    assert all(set(deps) <= {"propext", "Quot.sound"} for deps in certificate["proof_axioms"].values())
    assert certificate["program"].encode("utf-8") == MIGRATION.read_bytes()


@pytest.mark.parametrize(("before", "after"), [
    pytest.param(
        b"GROUP BY 1, s.zone_category, s.land_type, btrim(s.parcel_pseudo_id)",
        b"GROUP BY 1, s.zone_category, s.land_type, btrim(s.parcel_pseudo_id), s.sale_id",
        id="count-multiple-sales-per-parcel",
    ),
    pytest.param(b"p_min_k IS DISTINCT FROM 10", b"p_min_k IS DISTINCT FROM 9", id="relax-k"),
    pytest.param(
        b"CASE WHEN COUNT(*) >= p_min_k THEN COUNT(*)::INTEGER END",
        b"COUNT(*)::INTEGER",
        id="unredact-count",
    ),
    pytest.param(
        b"CASE WHEN COUNT(*) >= p_min_k THEN ROUND(AVG(p.unit_price), 4) END",
        b"ROUND(AVG(p.unit_price), 4)",
        id="unredact-average",
    ),
    pytest.param(b"WHERE NOT s.is_suppressed", b"WHERE TRUE", id="include-suppressed-in-preview"),
    pytest.param(b" AND t.fabric_mirror_enabled", b"", id="publish-from-disabled-stamp"),
    pytest.param(
        b"AND gis_core.verify_entitlement_scope(p_release_id, p_region_code, 'export')",
        b"AND gis_core.verify_entitlement_scope(p_release_id, p_region_code, 'query')",
        id="replace-initial-export-check",
    ),
    pytest.param(
        b"WHERE gis_core.verify_entitlement_scope(p_release_id, p_region_code, 'export')",
        b"WHERE gis_core.verify_entitlement_scope(p_release_id, p_region_code, 'query')",
        id="replace-candidate-export-check",
    ),
    pytest.param(b"a.tenant_id = v_tenant_id AND ", b"", id="use-other-tenant-approval"),
    pytest.param(
        b"IF v_candidate_sha256 IS DISTINCT FROM v_approved_sha256 THEN",
        b"IF FALSE THEN",
        id="bypass-digest-check",
    ),
    pytest.param(
        b"ON CONFLICT (release_id, region_code) DO NOTHING;",
        b"ON CONFLICT (release_id, region_code) DO UPDATE SET cell_count = 0;",
        id="claim-existing-run",
    ),
    pytest.param(
        b"FROM jsonb_to_recordset(v_candidate) AS s (",
        b"FROM jsonb_to_recordset((SELECT cells "
        b"FROM gis_core.preview_fabric_sales_snapshot(p_release_id, p_region_code))) AS s (",
        id="write-from-second-preview",
    ),
])
def test_fabric_materialization_certificate_rejects_sql_policy_mutations(certificate, before, after):
    source = MIGRATION.read_bytes()
    assert source.count(before) == 1
    assert certificate["program"].encode("utf-8") != source.replace(before, after, 1)
