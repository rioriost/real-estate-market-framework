#!/usr/bin/env python3
"""
PostgreSQL 17 + PostGIS 3.7 Repository (GIS-03, GIS-04, GIS-05, GIS-06, GIS-07, GIS-13, GIS-16).

Executes all spatial queries, entitlement checks, bitemporal evidence evaluations,
immutable run persistence, Separation-of-Duties reviews, and `pgcrypto` PII
decryption/shredding against PostgreSQL/PostGIS under transaction-scoped
`SET LOCAL app.current_tenant_id`, `app.current_actor_id`, and `app.current_actor_role`.
"""

from __future__ import annotations

import json
from datetime import UTC, date
from typing import Any

import psycopg


def _normalize_pg_dsn(dsn: str) -> str:
    if not dsn or "gssencmode=" in dsn:
        return dsn
    if dsn.startswith(("postgresql://", "postgres://")):
        sep = "&" if "?" in dsn else "?"
        return f"{dsn}{sep}gssencmode=disable"
    return f"{dsn} gssencmode=disable"


class PostGISRepository:
    def __init__(self, dsn: str, admin_dsn: str | None = None) -> None:
        self.dsn = _normalize_pg_dsn(dsn)
        self.admin_dsn = _normalize_pg_dsn(admin_dsn or dsn)

    def _set_tx_context(
        self,
        conn: psycopg.Connection[Any],
        tenant_id: str,
        actor_id: str = "system",
        actor_role: str = "VIEWER",
    ) -> None:
        conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_id,))
        conn.execute("SELECT set_config('app.current_actor_id', %s, true)", (actor_id,))
        conn.execute("SELECT set_config('app.current_actor_role', %s, true)", (actor_role,))

    def check_readiness(self) -> dict[str, Any]:
        """Executes a live PostGIS + dataset_release readiness probe for `/readyz`."""
        with psycopg.connect(self.dsn, connect_timeout=3) as conn:
            row = conn.execute(
                """
                SELECT PostGIS_Full_Version(),
                       current_user,
                       (SELECT COUNT(*) FROM gis_core.dataset_release WHERE is_frozen = TRUE)
                """
            ).fetchone()
            if row is None:
                raise RuntimeError("PostGIS readiness query returned no rows")
            return {
                "ready": True,
                "backend": "postgis",
                "postgis_version": str(row[0]),
                "db_role": str(row[1]),
                "frozen_releases": int(row[2]),
            }

    def list_tenants(self) -> list[dict[str, Any]]:
        with psycopg.connect(self.dsn) as conn:
            rows = conn.execute(
                """
                SELECT t.tenant_id, t.display_name, t.isolation_mode,
                       t.stamp_horizondb_host, t.stamp_storage_account,
                       t.stamp_key_vault_uri, t.fabric_mirror_enabled,
                       COALESCE(
                           (SELECT MAX(e.max_zoom) FROM gis_core.dataset_entitlement e WHERE e.tenant_id = t.tenant_id),
                           18
                       ) AS entitled_max_zoom
                  FROM gis_core.tenant_catalog t
                 ORDER BY t.tenant_id
                """
            ).fetchall()
            return [
                {
                    "tenant_id": r[0],
                    "display_name": r[1],
                    "isolation_mode": r[2],
                    "horizondb_endpoint": r[3],
                    "storage_account": r[4],
                    "key_vault_uri": r[5],
                    "fabric_mirror_enabled": bool(r[6]),
                    "entitled_max_zoom": int(r[7]),
                }
                for r in rows
            ]

    def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, tenant_id)
            row = conn.execute(
                """
                SELECT t.tenant_id, t.display_name, t.isolation_mode,
                       t.stamp_horizondb_host, t.stamp_storage_account,
                       t.stamp_key_vault_uri, t.fabric_mirror_enabled
                  FROM gis_core.tenant_catalog t
                 WHERE t.tenant_id = %s
                """,
                (tenant_id,),
            ).fetchone()
            if not row:
                return None
            ent_row = conn.execute(
                """
                SELECT max_zoom, allowed_regions, allow_export
                  FROM gis_core.dataset_entitlement
                 WHERE tenant_id = %s
                 ORDER BY max_zoom DESC
                 LIMIT 1
                """,
                (tenant_id,),
            ).fetchone()
            return {
                "tenant_id": row[0],
                "display_name": row[1],
                "isolation_mode": row[2],
                "horizondb_endpoint": row[3],
                "storage_account": row[4],
                "key_vault_uri": row[5],
                "fabric_mirror_enabled": bool(row[6]),
                "entitled_max_zoom": int(ent_row[0]) if ent_row else 18,
                "allowed_regions": list(ent_row[1]) if ent_row else ["13101"],
                "allow_export": bool(ent_row[2]) if ent_row else True,
            }

    def upsert_tenant(self, tenant: dict[str, Any]) -> dict[str, Any]:
        with psycopg.connect(self.admin_dsn, autocommit=True) as conn:
            conn.execute(
                """
                SELECT gis_core.provision_tenant(%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    tenant["tenant_id"],
                    tenant["display_name"],
                    tenant["isolation_mode"],
                    tenant["horizondb_endpoint"],
                    tenant["storage_account"],
                    tenant["key_vault_uri"],
                    bool(tenant.get("fabric_mirror_enabled", True)),
                    int(tenant.get("entitled_max_zoom", 18)),
                ),
            )
        return tenant

    def verify_tile_entitlement(
        self,
        tenant_id: str,
        release_id: str,
        region_code: str,
        requested_zoom: int,
        purpose: str = "query",
    ) -> tuple[bool, int]:
        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, tenant_id)
            row = conn.execute(
                """
                SELECT gis_core.verify_entitlement_scope(%s, %s, %s, %s),
                       COALESCE(
                           (SELECT max_zoom FROM gis_core.dataset_entitlement WHERE tenant_id = %s AND release_id = %s),
                           0
                       )
                """,
                (release_id, region_code, purpose, requested_zoom, tenant_id, release_id),
            ).fetchone()
            if row is None:
                raise RuntimeError("verify_entitlement_scope returned no rows")
            return bool(row[0]), int(row[1])

    def evaluate_sales_evidence(
        self,
        tenant_id: str,
        release_id: str,
        subject_lon: float,
        subject_lat: float,
        radius_m: float,
        subject_zone: str,
        subject_land_type: str,
        as_of: str,
        known_at: str,
    ) -> list[dict[str, Any]]:
        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, tenant_id)
            rows = conn.execute(
                """
                SELECT sale_id, parcel_pseudo_id, distance_m, zone_category, land_type,
                       precision_level, tx_start_date, tx_end_date, published_at,
                       base_unit_man_yen, time_adj_factor, adjusted_unit_man_yen,
                       lot_number_masked, owner_name_masked, adopted, reason_code
                  FROM gis_core.evaluate_sales_evidence(
                      %s, %s, %s::float8, %s::float8, %s::float8,
                      %s, %s, %s::date, %s::date
                  )
                """,
                (
                    tenant_id,
                    release_id,
                    subject_lon,
                    subject_lat,
                    radius_m,
                    subject_zone,
                    subject_land_type,
                    as_of,
                    known_at,
                ),
            ).fetchall()

            return [
                {
                    "sale_id": str(r[0]),
                    "parcel_pseudo_id": str(r[1]),
                    "distance_m": float(r[2]),
                    "zone_category": str(r[3]),
                    "land_type": str(r[4]),
                    "precision_level": str(r[5]),
                    "tx_start_date": r[6].isoformat() if isinstance(r[6], date) else str(r[6]),
                    "tx_end_date": r[7].isoformat() if isinstance(r[7], date) else str(r[7]),
                    "published_at": r[8].isoformat() if isinstance(r[8], date) else str(r[8]),
                    "base_unit_man_yen": float(r[9]),
                    "time_adj_factor": float(r[10]),
                    "adjusted_unit_man_yen": float(r[11]),
                    "lot_number_masked": str(r[12]),
                    "owner_name_masked": str(r[13]),
                    "adopted": bool(r[14]),
                    "reason_code": str(r[15]),
                }
                for r in rows
            ]

    def save_analysis_run(self, run_record: dict[str, Any]) -> dict[str, Any]:
        tenant_id = str(run_record["tenant_id"])
        run_id = str(run_record["run_id"])
        run_kind = str(run_record["run_kind"])
        idempotency_key = str(run_record.get("idempotency_key") or f"idem-{run_id}")
        input_hash = str(run_record["input_hash"])
        as_of = str(run_record.get("as_of") or "2026-10-01")
        known_at = str(run_record.get("known_at") or "2026-10-01")
        release_id = str(run_record["release_id"])
        rule_version = str(run_record["rule_version"])
        status = str(run_record["status"])
        created_by = str(run_record["created_by"])

        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, tenant_id, created_by)
            existing = conn.execute(
                """
                SELECT status, created_by, result_json
                  FROM gis_core.analysis_run
                 WHERE tenant_id = %s AND run_id = %s
                """,
                (tenant_id, run_id),
            ).fetchone()
            if existing:
                stored = dict(existing[2]) if isinstance(existing[2], dict) else json.loads(str(existing[2]))
                stored["status"] = str(existing[0])
                stored["created_by"] = str(existing[1])
                return stored

            conn.execute(
                """
                INSERT INTO gis_core.analysis_run (
                    tenant_id, run_id, run_kind, idempotency_key, input_hash,
                    as_of, known_at, release_id, rule_version, status, created_by, result_json
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s::date, %s::date, %s, %s, %s, %s, %s::jsonb
                )
                ON CONFLICT (tenant_id, run_id) DO NOTHING
                """,
                (
                    tenant_id,
                    run_id,
                    run_kind,
                    idempotency_key,
                    input_hash,
                    as_of,
                    known_at,
                    release_id,
                    rule_version,
                    status,
                    created_by,
                    json.dumps(run_record),
                ),
            )

            if run_kind == "valuation" and "evidence" in run_record:
                for ev in run_record["evidence"]:
                    conn.execute(
                        """
                        INSERT INTO gis_core.comparable_evidence (
                            tenant_id, run_id, sale_id, distance_m, adopted, reason_code, reason, adjusted_unit_man
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (tenant_id, run_id, sale_id) DO NOTHING
                        """,
                        (
                            tenant_id,
                            run_id,
                            ev["sale_id"],
                            ev["distance_m"],
                            bool(ev["adopted"]),
                            ev["reason_code"],
                            ev.get("reason", ev["reason_code"]),
                            ev["adjusted_unit_man_yen"],
                        ),
                    )
            elif run_kind == "catchment" and "cells" in run_record:
                for cell in run_record["cells"]:
                    conn.execute(
                        """
                        INSERT INTO gis_core.mesh_contribution (
                            tenant_id, run_id, mesh_code, population, weight_a, weight_b, added_pop, category
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (tenant_id, run_id, mesh_code) DO NOTHING
                        """,
                        (
                            tenant_id,
                            run_id,
                            cell["mesh_code"],
                            int(cell.get("population", 0)),
                            cell["weight_a"],
                            cell["weight_b"],
                            int(cell.get("added_pop", 0)),
                            str(cell.get("category", "OUTSIDE")),
                        ),
                    )
            conn.commit()
        return run_record

    def get_analysis_run(self, tenant_id: str, run_id: str) -> dict[str, Any] | None:
        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, tenant_id)
            row = conn.execute(
                """
                SELECT status, created_by, result_json
                  FROM gis_core.analysis_run
                 WHERE tenant_id = %s AND run_id = %s
                """,
                (tenant_id, run_id),
            ).fetchone()
            if not row:
                return None
            stored = dict(row[2]) if isinstance(row[2], dict) else json.loads(str(row[2]))
            stored["status"] = str(row[0])
            stored["created_by"] = str(row[1])
            return stored

    def insert_run_review(
        self,
        tenant_id: str,
        review_id: str,
        run_id: str,
        created_by: str,
        reviewer_id: str,
        decision: str,
        comment: str,
        ledger_receipt_id: str,
    ) -> dict[str, Any]:
        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, tenant_id, reviewer_id, "LICENSED_APPRAISER")
            row = conn.execute(
                """
                INSERT INTO gis_core.run_review (
                    tenant_id, review_id, run_id, created_by, reviewer_id, decision, comment, ledger_receipt_id
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING reviewed_at
                """,
                (
                    tenant_id,
                    review_id,
                    run_id,
                    created_by,
                    reviewer_id,
                    decision,
                    comment,
                    ledger_receipt_id,
                ),
            ).fetchone()
            conn.commit()
            if row is None:
                raise RuntimeError("submit_valuation_review returned no rows")
            return {
                "review_id": review_id,
                "run_id": run_id,
                "tenant_id": tenant_id,
                "created_by": created_by,
                "reviewer_id": reviewer_id,
                "decision": decision,
                "comment": comment,
                "ledger_receipt_id": ledger_receipt_id,
                "sod_verified": True,
                "reviewed_at": row[0].isoformat() if hasattr(row[0], "isoformat") else str(row[0]),
            }

    def decrypt_parcel_pii(
        self,
        tenant_id: str,
        parcel_pseudo_id: str,
        actor_id: str,
        actor_role: str,
        access_reason: str,
        ledger_receipt_id: str,
    ) -> dict[str, Any]:
        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, tenant_id, actor_id, actor_role)
            row = conn.execute(
                """
                SELECT owner_pii.decrypt_parcel_pii(%s, %s, %s, %s, %s, %s)
                """,
                (
                    tenant_id,
                    parcel_pseudo_id,
                    actor_id,
                    actor_role,
                    access_reason,
                    ledger_receipt_id,
                ),
            ).fetchone()
            conn.commit()
            if row is None:
                raise RuntimeError("decrypt_parcel_pii returned no rows")
            res = row[0]
            return dict(res) if isinstance(res, dict) else json.loads(str(res))

    def crypto_shred_parcel_pii(
        self,
        tenant_id: str,
        parcel_pseudo_id: str,
        actor_id: str,
        actor_role: str,
        reason: str,
        ledger_receipt_id: str,
    ) -> bool:
        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, tenant_id, actor_id, actor_role)
            row = conn.execute(
                """
                SELECT owner_pii.crypto_shred_parcel_pii(%s, %s, %s, %s, %s)
                """,
                (tenant_id, parcel_pseudo_id, actor_id, reason, ledger_receipt_id),
            ).fetchone()
            conn.commit()
            if row is None:
                raise RuntimeError("crypto_shred_parcel_pii returned no rows")
            return bool(row[0])

    # High-level convenience methods for `api/server.py`
    def provision_tenant(
        self,
        tenant_id: str,
        display_name: str,
        isolation_mode: str = "DEPLOYMENT_STAMP",
        region: str = "japaneast",
        allowed_regions: list[str] | None = None,
        fabric_mirror_enabled: bool = True,
    ) -> dict[str, Any]:
        slug = tenant_id.replace("tenant-", "").replace(" ", "").lower() or "custom"
        horizondb_host = (
            f"hdb-stamp-{slug}.{region}.horizondb.azure.com"
            if isolation_mode == "DEPLOYMENT_STAMP"
            else f"hdb-shared-pool.{region}.horizondb.azure.com"
        )
        storage_acc = f"ststamp{slug[:10]}" if isolation_mode == "DEPLOYMENT_STAMP" else "stsharedpoolgis"
        kv_uri = (
            f"https://kv-stamp-{slug}.vault.azure.net/"
            if isolation_mode == "DEPLOYMENT_STAMP"
            else "https://kv-shared-pool.vault.azure.net/"
        )
        max_zoom = 18 if isolation_mode == "DEPLOYMENT_STAMP" else 16
        self.upsert_tenant(
            {
                "tenant_id": tenant_id,
                "display_name": display_name,
                "isolation_mode": isolation_mode,
                "horizondb_endpoint": horizondb_host,
                "storage_account": storage_acc,
                "key_vault_uri": kv_uri,
                "fabric_mirror_enabled": fabric_mirror_enabled,
                "entitled_max_zoom": max_zoom,
            }
        )
        return {
            "tenant_id": tenant_id,
            "display_name": display_name,
            "isolation_mode": isolation_mode,
            "region": region,
            "allowed_regions": allowed_regions or ["13101", "13102"],
            "max_zoom": max_zoom,
            "fabric_mirror_enabled": fabric_mirror_enabled,
            "stamp_endpoints": {
                "horizondb_host": horizondb_host,
                "storage_account": storage_acc,
                "key_vault_uri": kv_uri,
            },
        }

    def run_valuation(
        self,
        tenant_id: str,
        as_of: str = "2026-10-01",
        known_at: str = "2026-10-01",
        radius_m: float = 600.0,
        area_m2: float = 150.0,
        zone_category: str = "residential",
        land_type: str = "vacant_land",
        release_id: str = "rel-2026-q4",
        created_by: str = "analyst-tanaka",
        actor_role: str = "ANALYST",
        subject_lon: float = 139.7500,
        subject_lat: float = 35.6800,
    ) -> dict[str, Any]:
        from api.domain.valuation import evaluate_valuation_records

        sales = self.evaluate_sales_evidence(
            tenant_id=tenant_id,
            release_id=release_id,
            subject_lon=subject_lon,
            subject_lat=subject_lat,
            radius_m=radius_m,
            subject_zone=zone_category,
            subject_land_type=land_type,
            as_of=as_of,
            known_at=known_at,
        )
        res = evaluate_valuation_records(
            sales_records=sales,
            tenant_id=tenant_id,
            as_of=as_of,
            known_at=known_at,
            radius_m=radius_m,
            area_m2=area_m2,
            zone_category=zone_category,
            land_type=land_type,
            release_id=release_id,
            created_by=created_by,
        )
        res["evidence"] = res["evidences"]
        self.save_analysis_run(res)
        return res

    def run_catchment(
        self,
        tenant_id: str,
        cutoff_minutes: int = 10,
        bridge_open: bool = True,
        geometry_mode: str = "network",
        store_a: tuple[int, int] = (3, 3),
        store_b: tuple[int, int] = (1, 5),
        created_by: str = "analyst-tanaka",
        actor_role: str = "ANALYST",
        release_id: str = "rel-2026-q4",
    ) -> dict[str, Any]:
        from api.domain.catchment import compute_catchment_result

        res = compute_catchment_result(
            tenant_id=tenant_id,
            isolation_mode="DEPLOYMENT_STAMP",
            cutoff_minutes=cutoff_minutes,
            store_a=store_a,
            store_b=store_b,
            bridge_open=bridge_open,
            geometry_mode=geometry_mode,
            release_id=release_id,
            created_by=created_by,
        )
        self.save_analysis_run(res)
        return res

    def submit_review(
        self,
        tenant_id: str,
        run_id: str,
        reviewer_id: str,
        decision: str = "approved",
        comment: str = "空間証跡および除外理由の妥当性を確認し承認",
        actor_role: str = "LICENSED_APPRAISER",
    ) -> dict[str, Any]:
        import hashlib
        from datetime import datetime

        run_obj = self.get_analysis_run(tenant_id, run_id)
        if run_obj is None:
            raise LookupError(run_id)
        server_created_by = str(run_obj.get("created_by") or "analyst-tanaka")
        if server_created_by == reviewer_id:
            raise PermissionError("SOD_SELF_APPROVAL_FORBIDDEN")
        if run_obj.get("status") in ("approved", "rejected"):
            raise PermissionError("RUN_ALREADY_REVIEWED")

        now_iso = datetime.now(UTC).isoformat()
        review_id = "rev-" + hashlib.sha256(f"{run_id}:{reviewer_id}:{now_iso}".encode()).hexdigest()[:10]
        receipt = "acl-tx-" + hashlib.sha256(f"{run_id}:{reviewer_id}:{now_iso}".encode()).hexdigest()[:12]
        try:
            return self.insert_run_review(
                tenant_id=tenant_id,
                review_id=review_id,
                run_id=run_id,
                created_by=server_created_by,
                reviewer_id=reviewer_id,
                decision=decision,
                comment=comment,
                ledger_receipt_id=receipt,
            )
        except psycopg.Error as exc:
            raise PermissionError(str(exc)) from exc

    def decrypt_pii(
        self,
        tenant_id: str,
        parcel_pseudo_id: str,
        actor_id: str,
        actor_role: str,
        access_reason: str,
    ) -> dict[str, Any]:
        import hashlib
        from datetime import datetime

        from api.demo.fixtures_repo import PiiShreddedError

        receipt = (
            "acl-pii-"
            + hashlib.sha256(
                f"{tenant_id}:{parcel_pseudo_id}:{access_reason}:{datetime.now(UTC).isoformat()}".encode()
            ).hexdigest()[:12]
        )
        try:
            return self.decrypt_parcel_pii(
                tenant_id=tenant_id,
                parcel_pseudo_id=parcel_pseudo_id,
                actor_id=actor_id,
                actor_role=actor_role,
                access_reason=access_reason,
                ledger_receipt_id=receipt,
            )
        except psycopg.Error as exc:
            msg = str(exc)
            if "PII_CRYPTO_SHREDDED" in msg or "CRYPTO_SHREDDED" in msg:
                raise PiiShreddedError(msg) from exc
            if "PARCEL_NOT_FOUND" in msg:
                raise KeyError(parcel_pseudo_id) from exc
            raise PermissionError(msg) from exc

    def shred_pii(
        self,
        tenant_id: str,
        parcel_pseudo_id: str,
        actor_id: str,
        actor_role: str,
        reason: str,
    ) -> dict[str, Any]:
        import hashlib
        from datetime import datetime

        receipt = (
            "acl-shred-"
            + hashlib.sha256(
                f"{tenant_id}:{parcel_pseudo_id}:{reason}:{datetime.now(UTC).isoformat()}".encode()
            ).hexdigest()[:12]
        )
        try:
            ok = self.crypto_shred_parcel_pii(
                tenant_id=tenant_id,
                parcel_pseudo_id=parcel_pseudo_id,
                actor_id=actor_id,
                actor_role=actor_role,
                reason=reason,
                ledger_receipt_id=receipt,
            )
        except psycopg.Error as exc:
            msg = str(exc)
            if "PARCEL_NOT_FOUND" in msg:
                raise KeyError(parcel_pseudo_id) from exc
            raise PermissionError(msg) from exc
        if not ok:
            raise KeyError(parcel_pseudo_id)
        return {
            "shredded": True,
            "parcel_pseudo_id": parcel_pseudo_id,
            "ledger_receipt_id": receipt,
        }

    def get_audit_logs(self, tenant_id: str | None = None) -> dict[str, Any]:
        effective_tenant = tenant_id or "tenant-mitsui-stamp"
        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, effective_tenant)
            rev_rows = conn.execute(
                """
                SELECT review_id, tenant_id, run_id, created_by, reviewer_id, decision, comment, ledger_receipt_id, reviewed_at
                  FROM gis_core.run_review
                 WHERE tenant_id = %s
                 ORDER BY reviewed_at DESC
                """,
                (effective_tenant,),
            ).fetchall()
            pii_rows = conn.execute(
                """
                SELECT audit_id::text, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason, ledger_receipt_id, accessed_at
                  FROM owner_pii.pii_decryption_audit
                 WHERE tenant_id = %s
                 ORDER BY accessed_at DESC
                """,
                (effective_tenant,),
            ).fetchall()
            reviews_list = [
                {
                    "review_id": r[0],
                    "tenant_id": r[1],
                    "run_id": r[2],
                    "created_by": r[3],
                    "reviewer_id": r[4],
                    "decision": r[5],
                    "comment": r[6],
                    "ledger_receipt_id": r[7],
                    "reviewed_at": r[8].isoformat() if hasattr(r[8], "isoformat") else str(r[8]),
                }
                for r in rev_rows
            ]
            pii_list = [
                {
                    "audit_id": r[0],
                    "tenant_id": r[1],
                    "parcel_pseudo_id": r[2],
                    "actor_id": r[3],
                    "actor_role": r[4],
                    "access_reason": r[5],
                    "ledger_receipt_id": r[6],
                    "accessed_at": r[7].isoformat() if hasattr(r[7], "isoformat") else str(r[7]),
                }
                for r in pii_rows
            ]
            return {
                "reviews": reviews_list,
                "review_logs": reviews_list,
                "pii_audit_logs": pii_list,
                "pii_access_logs": pii_list,
            }

    def query_k_anonymous_sales_stats(
        self,
        tenant_id: str,
        release_id: str = "rel-2026-q4",
        region_code: str = "13101",
        grid_deg: float = 0.05,
        min_k: int = 3,
    ) -> list[dict[str, Any]]:
        with psycopg.connect(self.dsn) as conn:
            self._set_tx_context(conn, tenant_id)
            rows = conn.execute(
                """
                SELECT snapped_cell_wkt, sample_count, is_suppressed, avg_unit_man_yen
                  FROM gis_core.publish_k_anonymous_sales_stats(%s, %s, %s::float8, %s)
                """,
                (release_id, region_code, grid_deg, min_k),
            ).fetchall()
            return [
                {
                    "grid_cell_id": str(r[0]),
                    "sale_count": int(r[1]),
                    "is_suppressed": bool(r[2]),
                    "avg_unit_man_yen": float(r[3]) if r[3] is not None else None,
                }
                for r in rows
            ]


PostgisRepository = PostGISRepository
