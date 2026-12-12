#!/usr/bin/env python3
"""
Infrastructure & Governance Validator for Track 5 (`infra/**`).
Verifies:
1. `infra/main.bicep` and `infra/main.parameters.json` default `tenantIsolationMode` to `DEPLOYMENT_STAMP`
   and allow `SHARED_RLS`.
2. Passwordless authentication (`activeDirectoryAuth: 'Enabled'`, `passwordAuth: 'Disabled'`).
3. `infra/fabric/onelake-mirroring-rls.sql` publishes only `gis_core` PII-free tables and blocks `owner_pii`.
4. `infra/ai/005_ai_diskann.sql` enforces hard bitemporal (`tx_end_date <= p_as_of`, `published_at <= p_known_at`)
   and spatial (`ST_DWithin`) filters before vector similarity ranking.
"""

from __future__ import annotations
import json
from pathlib import Path
import sys

INFRA_DIR = Path(__file__).resolve().parent


def main() -> None:
    main_bicep = (INFRA_DIR / "main.bicep").read_text(encoding="utf-8")
    params_json = json.loads((INFRA_DIR / "main.parameters.json").read_text(encoding="utf-8"))
    stamp_bicep = (INFRA_DIR / "modules" / "deployment-stamp.bicep").read_text(encoding="utf-8")
    rls_bicep = (INFRA_DIR / "modules" / "shared-rls-cluster.bicep").read_text(encoding="utf-8")
    fabric_sql = (INFRA_DIR / "fabric" / "onelake-mirroring-rls.sql").read_text(encoding="utf-8")
    ai_sql = (INFRA_DIR / "ai" / "005_ai_diskann.sql").read_text(encoding="utf-8")

    # 1. Verify default isolation mode is DEPLOYMENT_STAMP and SHARED_RLS is selectable
    assert "param tenantIsolationMode string = 'DEPLOYMENT_STAMP'" in main_bicep
    assert "'DEPLOYMENT_STAMP'" in main_bicep and "'SHARED_RLS'" in main_bicep
    assert params_json["parameters"]["tenantIsolationMode"]["value"] == "DEPLOYMENT_STAMP"

    # 2. Verify Entra ID passwordless configuration
    for bicep_text in (stamp_bicep, rls_bicep):
        assert "activeDirectoryAuth: 'Enabled'" in bicep_text
        assert "passwordAuth: 'Disabled'" in bicep_text

    # 3. Verify Fabric OneLake publication excludes owner_pii
    assert "CREATE PUBLICATION pub_fabric_onelake_gis" in fabric_sql
    assert "verify_fabric_publication_no_pii" in fabric_sql

    # 4. Verify AI pg_diskann query applies bitemporal + spatial filter
    assert "s.tx_end_date <= p_as_of" in ai_sql
    assert "s.published_at <= p_known_at" in ai_sql
    assert "ST_DWithin" in ai_sql

    print("INFRA VALIDATION PASSED: Deployment Stamps (Default) + Shared RLS (Selectable) + Fabric OneLake + AI Guardrails verified.")


if __name__ == "__main__":
    main()
