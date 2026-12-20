#!/usr/bin/env python3
"""
PostgreSQL 17 + PostGIS 3.7 Repository (GIS-03, GIS-04, GIS-05, GIS-06, GIS-07, GIS-13, GIS-16).

Executes all spatial queries, entitlement checks, bitemporal evidence evaluations,
immutable run persistence, Separation-of-Duties reviews, and PII ciphertext
storage against PostgreSQL/PostGIS under transaction-scoped
`SET LOCAL app.current_tenant_id`, `app.current_actor_id`, and `app.current_actor_role`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import date
from typing import Any
from uuid import UUID, uuid4

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg import sql
from shapely import from_wkb
from shapely.geometry import LineString, Point

from api.demo.fixtures_repo import PiiShreddedError
from api.domain.catchment import Mesh, Road, compute_spatial_catchment
from api.security.pii_keys import KeyStoreUnavailable, ParcelKeyStore
from api.security.postgres_auth import connect_postgres, validate_managed_identity_dsn


class PiiErasurePendingError(RuntimeError):
    """The committed erasure request has not yet been completed."""


def _normalize_pg_dsn(dsn: str, managed_identity_client_id: str | None) -> str:
    if managed_identity_client_id is not None:
        validate_managed_identity_dsn(dsn, managed_identity_client_id)
        return dsn
    if not dsn or "gssencmode=" in dsn:
        return dsn
    if dsn.startswith(("postgresql://", "postgres://")):
        sep = "&" if "?" in dsn else "?"
        return f"{dsn}{sep}gssencmode=disable"
    return f"{dsn} gssencmode=disable"


def _bind_idempotency(record: dict[str, Any], key: str | None) -> dict[str, Any]:
    if not key:
        return record
    key_hash = hashlib.sha256(key.encode()).hexdigest()
    digest = hashlib.sha256(f"{record['input_hash']}:{key_hash}".encode()).hexdigest()
    return {**record, "idempotency_key": f"client-{key_hash}", "run_id": f"{record['run_kind']}-{digest[:24]}"}


class PostGISRepository:
    def __init__(
        self,
        dsn: str,
        admin_dsn: str | None = None,
        key_store: ParcelKeyStore | None = None,
        *,
        managed_identity_client_id: str | None = None,
        admin_managed_identity_client_id: str | None = None,
    ) -> None:
        if admin_managed_identity_client_id is not None and not admin_dsn:
            raise ValueError("GIS_PLATFORM_DATABASE_URL is required for the registration managed identity")
        self.dsn = _normalize_pg_dsn(dsn, managed_identity_client_id)
        self.admin_dsn = _normalize_pg_dsn(admin_dsn, admin_managed_identity_client_id) if admin_dsn else None
        if (
            managed_identity_client_id is not None
            and admin_managed_identity_client_id is not None
            and UUID(managed_identity_client_id) == UUID(admin_managed_identity_client_id)
        ):
            raise ValueError("Application and registration PostgreSQL managed identities must be distinct")
        self._managed_identity_client_id = managed_identity_client_id
        self._admin_managed_identity_client_id = admin_managed_identity_client_id
        self.key_store = key_store

    def _connect(
        self, *, connect_timeout: int | None = None, autocommit: bool = False
    ) -> psycopg.Connection[tuple[Any, ...]]:
        return connect_postgres(
            self.dsn, managed_identity_client_id=self._managed_identity_client_id,
            connect_timeout=connect_timeout, autocommit=autocommit,
        )

    def _keys(self) -> ParcelKeyStore:
        return self.key_store or ParcelKeyStore.from_environment()

    def _set_tx_context(
        self,
        conn: psycopg.Connection[Any],
        tenant_id: str,
        actor_id: str = "system",
        actor_role: str = "VIEWER",
    ) -> None:
        conn.execute(
            """
            SELECT set_config('app.current_tenant_id', %s, true),
                   set_config('app.current_actor_id', %s, true),
                   set_config('app.current_actor_role', %s, true)
            """,
            (tenant_id, actor_id, actor_role),
        )

    def check_readiness(self) -> dict[str, Any]:
        """Check required PostGIS migrations and the application login for `/readyz`."""
        with self._connect(connect_timeout=3) as conn:
            row = conn.execute(
                """
                SELECT PostGIS_Full_Version(),
                       (
                           SELECT count(*) = 3 FROM pg_trigger
                            WHERE tgrelid = to_regclass('gis_core.dataset_stage')
                              AND tgfoid = to_regprocedure('gis_core.guard_dataset_stage()')
                              AND tgname IN ('trg_seal_dataset_stage', 'trg_dataset_stage_immutable',
                                             'trg_dataset_stage_no_truncate')
                              AND tgenabled IN ('O', 'A')
                       )
                           AND EXISTS (
                               SELECT FROM pg_trigger
                                WHERE tgrelid = to_regclass('gis_core.dataset_publication')
                                  AND tgfoid = to_regprocedure('gis_core.guard_dataset_publication()')
                                  AND tgname = 'trg_dataset_publication_integrity' AND tgenabled IN ('O', 'A')
                           )
                           AND (
                               SELECT count(*) = 4 FROM pg_constraint WHERE convalidated
                                AND (conrelid, conname, contype) IN (
                                    (to_regclass('gis_core.mesh_stat'), 'mesh_stat_dataset_kind_check', 'c'),
                                    (to_regclass('gis_core.mesh_stat'), 'mesh_stat_release_kind_fkey', 'f'),
                                    (to_regclass('gis_core.road_edge'), 'road_edge_dataset_kind_check', 'c'),
                                    (to_regclass('gis_core.road_edge'), 'road_edge_release_kind_fkey', 'f')
                                )
                           )
                           AND to_regclass('gis_audit.ledger_outbox') IS NOT NULL
                           AND to_regprocedure('owner_pii.guard_parcel_erasure()') IS NOT NULL
                           AND COALESCE(has_function_privilege(to_regprocedure('gis_core.read_entitled_mesh(text,text)'), 'EXECUTE'), FALSE)
                           AND (
                               SELECT count(*) = 6 FROM pg_trigger
                                WHERE tgfoid = to_regprocedure('gis_core.guard_staged_features()')
                                  AND tgenabled IN ('O', 'A')
                                  AND (tgrelid, tgname) IN (
                                      (to_regclass('gis_core.sale_record'), 'trg_frozen_sale_features'),
                                      (to_regclass('gis_core.sale_record'), 'trg_sale_no_truncate'),
                                      (to_regclass('gis_core.road_edge'), 'trg_frozen_road_features'),
                                      (to_regclass('gis_core.road_edge'), 'trg_road_no_truncate'),
                                      (to_regclass('gis_core.mesh_stat'), 'trg_frozen_mesh_features'),
                                      (to_regclass('gis_core.mesh_stat'), 'trg_mesh_no_truncate')
                                  )
                           )
                           AND EXISTS (
                               SELECT FROM pg_constraint
                                WHERE conrelid = to_regclass('gis_core.analysis_run')
                                  AND conname = 'analysis_run_requires_review' AND contype = 'f' AND convalidated
                           )
                           AND (
                               SELECT count(*) = 4 FROM pg_trigger
                                WHERE tgrelid = to_regclass('gis_core.run_review') AND tgenabled IN ('O', 'A')
                                  AND tgname IN ('trg_review_actor', 'trg_run_review_integrity',
                                                'trg_run_review_scope', 'trg_finalize_reviewed_run')
                           )
                           AND EXISTS (
                               SELECT FROM pg_trigger
                                WHERE tgrelid = to_regclass('gis_core.analysis_run')
                                  AND tgfoid = to_regprocedure('gis_core.project_run_evidence()')
                                  AND tgname = 'trg_project_run_evidence' AND tgenabled IN ('O', 'A')
                           )
                           AND EXISTS (
                               SELECT FROM pg_trigger
                                WHERE tgrelid = to_regclass('gis_core.analysis_run')
                                  AND tgfoid = to_regprocedure('gis_core.require_analysis_run_entitlement()')
                                  AND tgname = 'trg_analysis_run_entitlement' AND tgenabled IN ('O', 'A')
                           )
                           AND (
                               SELECT count(*) = 3 FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
                                WHERE NOT p.polpermissive AND p.polcmd = 'r' AND c.relrowsecurity AND c.relforcerowsecurity
                                  AND (p.polrelid, p.polname) IN (
                                      (to_regclass('gis_core.analysis_run'), 'p_entitled_analysis_run'),
                                      (to_regclass('gis_core.comparable_evidence'), 'p_entitled_comparable_evidence'),
                                      (to_regclass('gis_core.mesh_contribution'), 'p_entitled_mesh_contribution')
                                  )
                           ),
                       NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)
                       AND current_user <> 'gis_app_user'
                       AND pg_has_role(current_user, 'gis_app_role', 'USAGE')
                       AND NOT has_table_privilege(to_regclass('gis_core.sale_record'), 'DELETE, TRUNCATE')
                       AND NOT has_any_column_privilege(to_regclass('gis_core.sale_record'), 'INSERT, UPDATE')
                       AND NOT EXISTS (
                           SELECT FROM unnest(ARRAY['population', 'households', 'suppression_symbol']) AS m(column_name)
                            WHERE has_column_privilege(to_regclass('gis_core.mesh_stat'), m.column_name, 'SELECT')
                       )
                       AND NOT EXISTS (
                           SELECT FROM unnest(ARRAY[to_regclass('gis_core.analysis_run'), to_regclass('gis_core.run_review')]) AS r(relation)
                            WHERE has_any_column_privilege(r.relation, 'UPDATE')
                               OR has_table_privilege(r.relation, 'DELETE, TRUNCATE')
                       )
                       AND NOT EXISTS (
                           SELECT FROM unnest(ARRAY[to_regclass('gis_core.comparable_evidence'),
                                                    to_regclass('gis_core.mesh_contribution')]) AS r(relation)
                            WHERE has_any_column_privilege(r.relation, 'INSERT, UPDATE')
                               OR has_table_privilege(r.relation, 'DELETE, TRUNCATE')
                       )
                       AND NOT pg_has_role(current_user, 'gis_platform_admin_role', 'MEMBER')
                       AND NOT COALESCE(pg_has_role(current_user, to_regrole('gis_ledger_worker_role'), 'MEMBER'), FALSE)
                       AND NOT EXISTS (
                           SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                            WHERE n.nspname IN ('gis_core', 'owner_pii', 'gis_audit')
                              AND pg_has_role(current_user, c.relowner, 'MEMBER')
                       )
                  FROM pg_roles WHERE rolname = current_user
                """
            ).fetchone()
            if row is None or not row[1]:
                raise RuntimeError("Required PostGIS migrations are not installed")
            if not row[2]:
                raise RuntimeError("Database login is not a scoped, non-owner GIS application login")
            return {
                "ready": True,
                "backend": "postgis",
                "postgis_version": str(row[0]),
            }

    def list_tenants(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT t.tenant_id, t.display_name, t.isolation_mode,
                       t.stamp_horizondb_host, t.stamp_storage_account,
                       t.stamp_key_vault_uri, t.fabric_mirror_enabled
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
                }
                for r in rows
            ]

    def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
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
                "entitled_max_zoom": int(ent_row[0]) if ent_row else None,
                "allowed_regions": list(ent_row[1]) if ent_row else [],
                "allow_export": bool(ent_row[2]) if ent_row else False,
            }

    def verify_tile_entitlement(
        self,
        tenant_id: str,
        release_id: str,
        region_code: str,
        requested_zoom: int,
        purpose: str = "query",
    ) -> tuple[bool, int]:
        with self._connect() as conn:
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
        region_code: str,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id)
            return self._read_sales_evidence(
                conn, tenant_id, release_id, subject_lon, subject_lat, radius_m,
                subject_zone, subject_land_type, as_of, known_at, region_code,
            )

    @staticmethod
    def _read_sales_evidence(
        conn: psycopg.Connection[Any],
        tenant_id: str,
        release_id: str,
        subject_lon: float,
        subject_lat: float,
        radius_m: float,
        subject_zone: str,
        subject_land_type: str,
        as_of: str,
        known_at: str,
        region_code: str,
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT e.sale_id, e.parcel_pseudo_id, e.distance_m, e.zone_category, e.land_type,
                   e.precision_level, e.tx_start_date, e.tx_end_date, e.published_at,
                   e.base_unit_man_yen, e.time_adj_factor, e.adjusted_unit_man_yen,
                   e.lot_number_masked, e.owner_name_masked, e.adopted, e.reason_code
              FROM gis_core.evaluate_sales_evidence(
                  %s, %s, %s::float8, %s::float8, %s::float8,
                  %s, %s, %s::date, %s::date
              ) e JOIN gis_core.sale_record s
                ON s.tenant_id = %s AND s.release_id = %s AND s.sale_id = e.sale_id
             WHERE s.region_code = %s AND s.published_at <= %s::date
             ORDER BY e.sale_id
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
                tenant_id,
                release_id,
                region_code,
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
                # The SQL CASE tests ST_DWithin first, independent of the other exclusions.
                "outside_radius": r[15] == "EXCLUDED_OUTSIDE_RADIUS",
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

        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id, created_by)
            try:
                inserted = conn.execute(
                    """
                    INSERT INTO gis_core.analysis_run (
                        tenant_id, run_id, run_kind, idempotency_key, input_hash,
                        as_of, known_at, release_id, rule_version, status, created_by, result_json
                    ) VALUES (
                        %s, %s, %s, %s, %s,
                        %s::date, %s::date, %s, %s, %s, %s, %s::jsonb
                    )
                    ON CONFLICT DO NOTHING RETURNING run_id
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
                ).fetchone()
            except psycopg.errors.InsufficientPrivilege as exc:
                if exc.diag.message_primary == "ANALYSIS_RUN_NOT_ENTITLED":
                    raise LookupError("ANALYSIS_RUN_NOT_ENTITLED") from exc
                raise
            if inserted is None:
                existing = conn.execute(
                    """
                    SELECT status, created_by, result_json, input_hash, run_kind, release_id
                      FROM gis_core.analysis_run
                     WHERE tenant_id = %s AND (run_id = %s OR idempotency_key = %s)
                    """,
                    (tenant_id, run_id, idempotency_key),
                ).fetchall()
                if len(existing) != 1 or existing[0][3] != input_hash:
                    raise ValueError("IDEMPOTENCY_PAYLOAD_MISMATCH")
                current_status, current_creator, stored, _, stored_kind, stored_release = existing[0]
                # The insert guard locked the requested scope, not an unrelated stored result.
                if (stored_kind, stored_release) != (run_kind, release_id) or any(
                    stored.get(field) != run_record.get(field)
                    for field in ("release_id", "region_code", "road_release_id", "geometry_mode")
                ):
                    raise ValueError("IDEMPOTENCY_PAYLOAD_MISMATCH")
                return {**stored, "status": current_status, "created_by": current_creator}

        return run_record

    def get_analysis_run(self, tenant_id: str, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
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
        actor_role: str,
    ) -> dict[str, Any]:
        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id, reviewer_id, actor_role)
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
                    None,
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
                "ledger_receipt_id": None,
                "audit_backend": "postgresql",
                "sod_verified": True,
                "reviewed_at": row[0].isoformat() if hasattr(row[0], "isoformat") else str(row[0]),
            }

    def store_pii(
        self,
        tenant_id: str,
        parcel_pseudo_id: str,
        lot_number: str,
        owner_name: str,
        lot_masked: str,
        owner_masked: str,
    ) -> None:
        keys = self._keys()
        key_id = uuid4().hex
        key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        aad = json.dumps([tenant_id, parcel_pseudo_id], separators=(",", ":")).encode()
        payload = json.dumps({"lot_number_cleartext": lot_number, "owner_name_cleartext": owner_name}).encode()
        ciphertext = base64.b64encode(nonce + AESGCM(key).encrypt(nonce, payload, aad)).decode()
        blind_index = hmac.new(key, lot_number.encode(), hashlib.sha256).hexdigest()
        with self._connect() as conn:
            conn.execute("SET LOCAL synchronous_commit = on")
            self._set_tx_context(conn, tenant_id)
            inserted = conn.execute(
                """
                INSERT INTO owner_pii.parcel_owner_vault (
                    tenant_id, parcel_pseudo_id, lot_number_hmac, lot_number_masked, owner_name_masked,
                    aead_ciphertext_b64, key_vault_kid
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, parcel_pseudo_id) DO NOTHING
                """,
                (tenant_id, parcel_pseudo_id, blind_index, lot_masked, owner_masked, ciphertext, key_id),
            ).rowcount
            if inserted != 1:
                raise ValueError("PII record already exists")
            # Do not publish the ciphertext until its key is durable.
            keys.persist_new(key_id, key)

    def _audit_pii(
        self, conn: psycopg.Connection[Any], tenant_id: str, parcel: str, actor: str, role: str, reason: str
    ) -> str:
        audit_id = f"aud-{uuid4().hex}"
        conn.execute(
            """
            INSERT INTO owner_pii.pii_decryption_audit
                (audit_id, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (audit_id, tenant_id, parcel, actor, role, reason),
        )
        return audit_id

    def _lock_pii(self, conn: psycopg.Connection[Any], tenant_id: str, parcel: str) -> tuple[str, str, bool, str | None]:
        row = conn.execute(
            """
            SELECT key_vault_kid, aead_ciphertext_b64, shredded_at IS NOT NULL, shred_request_audit_id
            FROM owner_pii.parcel_owner_vault WHERE tenant_id = %s AND parcel_pseudo_id = %s FOR UPDATE
            """,
            (tenant_id, parcel),
        ).fetchone()
        if row is None:
            raise KeyError(parcel)
        return row[0], row[1], row[2], row[3]

    # High-level convenience methods for `api/server.py`
    def provision_tenant(
        self,
        tenant_id: str,
        display_name: str,
        isolation_mode: str = "DEPLOYMENT_STAMP",
        fabric_mirror_enabled: bool = False,
    ) -> dict[str, Any]:
        if self.admin_dsn is None:
            raise RuntimeError("GIS_PLATFORM_DATABASE_URL is required for tenant registration")
        with connect_postgres(self.admin_dsn, managed_identity_client_id=self._admin_managed_identity_client_id) as conn:
            conn.execute(
                """
                INSERT INTO gis_core.tenant_catalog (tenant_id, display_name, isolation_mode, fabric_mirror_enabled)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (tenant_id) DO UPDATE SET display_name = EXCLUDED.display_name,
                    isolation_mode = EXCLUDED.isolation_mode, fabric_mirror_enabled = EXCLUDED.fabric_mirror_enabled
                """,
                (tenant_id, display_name, isolation_mode, fabric_mirror_enabled),
            )
        return {
            "tenant_id": tenant_id,
            "display_name": display_name,
            "isolation_mode": isolation_mode,
            "fabric_mirror_enabled": fabric_mirror_enabled,
            "provisioning_status": "catalog_only",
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
        *,
        subject_site_id: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        from api.domain.valuation import evaluate_valuation_records

        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id)
            site = conn.execute(
                """
                SELECT ST_X(geom), ST_Y(geom), region_code FROM gis_core.site_point
                 WHERE tenant_id = %s AND site_id = %s AND site_role = 'valuation_subject'
                   AND gis_core.has_region_entitlement(%s, region_code)
                """,
                (tenant_id, subject_site_id, release_id),
            ).fetchone()
            if site is None:
                raise LookupError("SUBJECT_SITE_NOT_FOUND_OR_NOT_ENTITLED")
            subject_lon, subject_lat, region_code = site
            sales = self._read_sales_evidence(
                conn, tenant_id, release_id, subject_lon, subject_lat, radius_m,
                zone_category, land_type, as_of, known_at, region_code,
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
            subject_location=(subject_lon, subject_lat),
            subject_site_id=subject_site_id,
        )
        res["evidence"] = res["evidences"]
        res["subject_site_id"] = subject_site_id
        res["region_code"] = region_code
        return self.save_analysis_run(_bind_idempotency(res, idempotency_key))

    def run_catchment(
        self,
        tenant_id: str,
        cutoff_minutes: int = 10,
        bridge_open: bool = True,
        geometry_mode: str = "network",
        created_by: str = "analyst-tanaka",
        actor_role: str = "ANALYST",
        *,
        site_a_id: str,
        site_b_id: str,
        release_id: str | None,
        road_release_id: str | None,
        interpolation_mode: str = "areal_polygon",
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if not 1 <= cutoff_minutes <= 120 or interpolation_mode not in {"centroid", "areal_polygon"}:
            raise ValueError("INVALID_CATCHMENT_PARAMETERS")
        if geometry_mode not in {"network", "euclidean"} or site_a_id == site_b_id:
            raise ValueError("INVALID_CATCHMENT_PARAMETERS")
        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id)
            if release_id is None or (geometry_mode == "network" and road_release_id is None):
                pointers = dict(conn.execute(
                    "SELECT dataset_kind, current_release FROM gis_core.dataset_publication WHERE tenant_id = %s",
                    (tenant_id,),
                ).fetchall())
                release_id = release_id or pointers.get("estat_mesh")
                if geometry_mode == "network":
                    road_release_id = road_release_id or pointers.get("road_graph")
            if release_id is None or (geometry_mode == "network" and road_release_id is None):
                raise LookupError("CATCHMENT_RELEASE_NOT_SPECIFIED_OR_PUBLISHED")
            if geometry_mode == "euclidean":
                road_release_id = None
            available = conn.execute(
                """
                SELECT s.site_id, s.region_code, ST_AsBinary(ST_Transform(s.geom, 6677)), t.isolation_mode
                  FROM gis_core.site_point s JOIN gis_core.tenant_catalog t USING (tenant_id)
                  JOIN gis_core.dataset_release m ON m.release_id = %s AND m.dataset_kind = 'estat_mesh'
                  LEFT JOIN gis_core.dataset_release r ON r.release_id = %s AND r.dataset_kind = 'road_graph'
                 WHERE s.tenant_id = %s AND s.site_id = ANY(%s)
                   AND s.site_role IN ('existing_store', 'candidate_store', 'competitor_store')
                   AND gis_core.has_region_entitlement(m.release_id, s.region_code)
                   AND (%s = 'euclidean' OR gis_core.has_region_entitlement(r.release_id, s.region_code))
                """,
                (release_id, road_release_id, tenant_id, [site_a_id, site_b_id], geometry_mode),
            ).fetchall()
            sites = {row[0]: row for row in available}
            if site_a_id not in sites or site_b_id not in sites:
                raise LookupError("STORE_SITE_NOT_FOUND_OR_NOT_ENTITLED")
            _, region_code, a_wkb, isolation = sites[site_a_id]
            _, b_region, b_wkb, _ = sites[site_b_id]
            if b_region != region_code:
                raise ValueError("CATCHMENT_SITES_MUST_SHARE_REGION")
            mesh_rows = conn.execute(
                """
                SELECT mesh_code, grid_row, grid_col, population, ST_AsBinary(ST_Transform(geom, 6677))
                  FROM gis_core.read_entitled_mesh(%s, %s)
                 ORDER BY mesh_code
                """,
                (release_id, region_code),
            ).fetchall()
            road_rows = conn.execute(
                """
                SELECT from_node, to_node, travel_minutes, bidirectional, ST_AsBinary(ST_Transform(geom, 6677))
                  FROM gis_core.road_edge WHERE release_id = %s AND region_code = %s AND (%s OR NOT is_bridge)
                 ORDER BY edge_id
                """,
                (road_release_id, region_code, bridge_open),
            ).fetchall() if geometry_mode == "network" else []
        a, b = from_wkb(a_wkb), from_wkb(b_wkb)
        if not isinstance(a, Point) or not isinstance(b, Point):
            raise ValueError("INVALID_STORE_GEOMETRY")
        roads = []
        for start, end, minutes, bidirectional, wkb in road_rows:
            line = from_wkb(wkb)
            if not isinstance(line, LineString):
                raise ValueError("INVALID_ROAD_GEOMETRY")
            roads.append(Road(start, end, float(minutes), bidirectional, line))
        metrics = compute_spatial_catchment(
            sites=(a, b), roads=roads,
            meshes=[Mesh(code, row, col, pop, from_wkb(wkb)) for code, row, col, pop, wkb in mesh_rows],
            cutoff_minutes=cutoff_minutes, geometry_mode=geometry_mode, interpolation_mode=interpolation_mode,
        )
        inputs = {
            "tenant_id": tenant_id, "release_id": release_id, "road_release_id": road_release_id,
            "site_a_id": site_a_id, "site_b_id": site_b_id, "geometry_mode": geometry_mode,
            "interpolation_mode": interpolation_mode, "bridge_open": bridge_open, "cutoff_minutes": cutoff_minutes,
            "site_locations": [a.coords[0], b.coords[0]], "created_by": created_by,
        }
        digest = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
        return self.save_analysis_run(_bind_idempotency({
            **inputs, **metrics, "input_hash": digest, "run_id": f"catchment-{digest[:24]}",
            "run_kind": "catchment", "rule_version": "catchment-metric-roads-v1", "status": "completed",
            "region_code": region_code, "isolation_mode": isolation, "created_by": created_by,
        }, idempotency_key))

    def run_is_entitled(self, tenant_id: str, run: dict[str, Any], purpose: str) -> bool:
        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id)
            row = conn.execute(
                """
                SELECT gis_core.analysis_run_is_entitled(run_kind, release_id, result_json, %s)
                  FROM gis_core.analysis_run WHERE tenant_id = %s AND run_id = %s
                """,
                (purpose, tenant_id, run["run_id"]),
            ).fetchone()
            return bool(row and row[0])

    def vector_tile(
        self, tenant_id: str, release_id: str, region: str, layer: str, z: int, x: int, y: int
    ) -> bytes:
        layers = {"sales": ("sale_record", "sale_id"), "zones": ("zone_polygon", "zone_id"),
                  "meshes": ("mesh_stat", "mesh_code"), "roads": ("road_edge", "edge_id")}
        if layer not in layers or not 0 <= z <= 22 or not (0 <= x < 2**z and 0 <= y < 2**z):
            raise ValueError("INVALID_TILE_PARAMETERS")
        table, identifier = layers[layer]
        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id)
            row = conn.execute(
                sql.SQL("""
                    WITH entitlement AS MATERIALIZED (
                        SELECT gis_core.verify_entitlement_scope(%s, %s, 'tile', %s) AS allowed
                    ),
                    envelope AS (SELECT ST_TileEnvelope(%s, %s, %s) AS bounds),
                    features AS (
                        SELECT {identifier} AS feature_id,
                               ST_AsMVTGeom(ST_Transform(geom, 3857), bounds, 4096, 0) AS geom
                          FROM gis_core.{table} CROSS JOIN envelope
                         WHERE release_id = %s AND region_code = %s
                           AND geom && ST_Transform(bounds, 4326)
                    )
                    SELECT allowed, CASE WHEN allowed THEN (
                        SELECT ST_AsMVT(features, %s, 4096, 'geom') FROM features
                    ) END
                    FROM entitlement
                """).format(identifier=sql.Identifier(identifier), table=sql.Identifier(table)),
                (release_id, region, z, z, x, y, release_id, region, layer),
            ).fetchone()
            if row is None:
                raise RuntimeError("MVT query returned no result")
            if not row[0]:
                raise PermissionError("TILE_NOT_ENTITLED")
            if row[1] is None:
                raise RuntimeError("Entitled MVT query returned no payload")
            return bytes(row[1])

    def submit_review(
        self,
        tenant_id: str,
        run_id: str,
        reviewer_id: str,
        decision: str = "approved",
        comment: str = "空間証跡および除外理由の妥当性を確認し承認",
        *,
        actor_role: str,
    ) -> dict[str, Any]:
        if actor_role != "LICENSED_APPRAISER":
            raise PermissionError("REVIEW_ROLE_FORBIDDEN")
        run_obj = self.get_analysis_run(tenant_id, run_id)
        if run_obj is None or not self.run_is_entitled(tenant_id, run_obj, "query"):
            raise LookupError(run_id)
        server_created_by = str(run_obj["created_by"])
        if server_created_by == reviewer_id:
            raise PermissionError("SOD_SELF_APPROVAL_FORBIDDEN")
        if run_obj.get("status") in ("approved", "rejected"):
            raise PermissionError("RUN_ALREADY_REVIEWED")

        try:
            return self.insert_run_review(
                tenant_id=tenant_id,
                review_id=f"rev-{uuid4().hex}",
                run_id=run_id,
                created_by=server_created_by,
                reviewer_id=reviewer_id,
                decision=decision,
                comment=comment,
                actor_role=actor_role,
            )
        except psycopg.errors.InsufficientPrivilege as exc:
            if exc.diag.message_primary == "RUN_REVIEW_NOT_ENTITLED":
                raise LookupError(run_id) from exc
            raise
        except psycopg.errors.RaiseException as exc:
            code = (exc.diag.message_primary or "").partition(":")[0]
            if code in {"SOD_SELF_APPROVAL_FORBIDDEN", "RUN_ALREADY_REVIEWED", "UNFROZEN_RELEASE_REVIEW_FORBIDDEN"}:
                raise PermissionError(code) from exc
            raise

    def decrypt_pii(
        self,
        tenant_id: str,
        parcel_pseudo_id: str,
        actor_id: str,
        actor_role: str,
        access_reason: str,
    ) -> dict[str, Any]:
        if actor_role not in {"LICENSED_APPRAISER", "PRIVACY_OFFICER"} or len(access_reason.strip()) < 5:
            raise PermissionError("PII_DECRYPT_FORBIDDEN")
        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id, actor_id, actor_role)
            key_id, ciphertext, shredded, request_audit_id = self._lock_pii(conn, tenant_id, parcel_pseudo_id)
            if shredded:
                raise PiiShreddedError("Parcel PII was erased")
            if request_audit_id is not None:
                raise PiiErasurePendingError("Parcel PII is pending erasure")
            key = self._keys().get(key_id)
            payload = base64.b64decode(ciphertext, validate=True)
            aad = json.dumps([tenant_id, parcel_pseudo_id], separators=(",", ":")).encode()
            plaintext = json.loads(AESGCM(key).decrypt(payload[:12], payload[12:], aad))
            audit_id = self._audit_pii(conn, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason.strip())
        return {**plaintext, "parcel_pseudo_id": parcel_pseudo_id, "audit_id": audit_id,
                "audit_backend": "postgresql", "ledger_receipt_id": None}

    def shred_pii(
        self,
        tenant_id: str,
        parcel_pseudo_id: str,
        actor_id: str,
        actor_role: str,
        reason: str,
    ) -> dict[str, Any]:
        if actor_role != "PRIVACY_OFFICER" or len(reason.strip()) < 5:
            raise PermissionError("PII_SHRED_FORBIDDEN")
        with self._connect(autocommit=True) as conn:
            conn.execute("SET synchronous_commit = on")
            with conn.transaction():
                self._set_tx_context(conn, tenant_id, actor_id, actor_role)
                key_id, _, shredded, request_audit_id = self._lock_pii(conn, tenant_id, parcel_pseudo_id)
                if shredded:
                    raise PiiShreddedError("Parcel PII was already erased")
                if request_audit_id is None:
                    request_audit_id = self._audit_pii(
                        conn, tenant_id, parcel_pseudo_id, actor_id, actor_role, f"CRYPTO_SHRED_REQUEST: {reason.strip()}",
                    )
                    conn.execute(
                        """
                        UPDATE owner_pii.parcel_owner_vault SET shred_request_audit_id = %s
                         WHERE tenant_id = %s AND parcel_pseudo_id = %s
                        """,
                        (request_audit_id, tenant_id, parcel_pseudo_id),
                    )

            # The request and its outbox entry must survive a failure after filesystem deletion.
            with conn.transaction():
                self._set_tx_context(conn, tenant_id, actor_id, actor_role)
                locked_key_id, _, shredded, locked_request_id = self._lock_pii(conn, tenant_id, parcel_pseudo_id)
                if shredded:
                    raise PiiShreddedError("Parcel PII was already erased")
                if (locked_key_id, locked_request_id) != (key_id, request_audit_id):
                    raise KeyStoreUnavailable("Parcel erasure request changed before completion")
                try:
                    self._keys().destroy(locked_key_id)
                except OSError as exc:
                    raise KeyStoreUnavailable("Parcel key deletion could not be confirmed") from exc
                conn.execute(
                    """
                    UPDATE owner_pii.parcel_owner_vault
                       SET aead_ciphertext_b64 = 'SHREDDED', lot_number_hmac = 'SHREDDED',
                           lot_number_masked = 'SHREDDED', owner_name_masked = 'SHREDDED',
                           shredded_at = clock_timestamp()
                     WHERE tenant_id = %s AND parcel_pseudo_id = %s
                    """,
                    (tenant_id, parcel_pseudo_id),
                )
                audit_id = self._audit_pii(
                    conn, tenant_id, parcel_pseudo_id, actor_id, actor_role,
                    f"CRYPTO_SHRED: {reason.strip()} (request {request_audit_id})",
                )
        return {
            "shredded": True,
            "parcel_pseudo_id": parcel_pseudo_id,
            "audit_id": audit_id,
            "request_audit_id": request_audit_id,
            "audit_backend": "postgresql",
            "ledger_receipt_id": None,
        }

    def get_audit_logs(self, tenant_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id)
            rev_rows = conn.execute(
                """
                SELECT r.review_id, r.tenant_id, r.run_id, r.created_by, r.reviewer_id, r.decision, r.comment, r.reviewed_at,
                       CASE WHEN o.verified_at IS NOT NULL THEN 'verified'
                            WHEN o.transaction_id IS NOT NULL THEN 'submitted'
                            WHEN o.event_id IS NOT NULL THEN 'pending' ELSE 'not_anchored' END,
                       CASE WHEN o.verified_at IS NOT NULL THEN o.transaction_id END
                  FROM gis_core.run_review r
                  LEFT JOIN gis_audit.ledger_outbox o
                    ON o.tenant_id = r.tenant_id AND o.event_type = 'review' AND o.event_id = r.review_id
                 WHERE r.tenant_id = %s
                 ORDER BY reviewed_at DESC
                """,
                (tenant_id,),
            ).fetchall()
            pii_rows = conn.execute(
                """
                SELECT p.audit_id, p.tenant_id, p.parcel_pseudo_id, p.actor_id, p.actor_role, p.access_reason, p.accessed_at,
                       CASE WHEN o.verified_at IS NOT NULL THEN 'verified'
                            WHEN o.transaction_id IS NOT NULL THEN 'submitted'
                            WHEN o.event_id IS NOT NULL THEN 'pending' ELSE 'not_anchored' END,
                       CASE WHEN o.verified_at IS NOT NULL THEN o.transaction_id END
                  FROM owner_pii.pii_decryption_audit p
                  LEFT JOIN gis_audit.ledger_outbox o
                    ON o.tenant_id = p.tenant_id AND o.event_type = 'pii_access' AND o.event_id = p.audit_id
                 WHERE p.tenant_id = %s
                 ORDER BY accessed_at DESC
                """,
                (tenant_id,),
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
                    "ledger_receipt_id": None,
                    "reviewed_at": r[7].isoformat(),
                    "ledger_anchor_status": r[8],
                    "ledger_transaction_id": r[9],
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
                    "ledger_receipt_id": None,
                    "accessed_at": r[6].isoformat(),
                    "ledger_anchor_status": r[7],
                    "ledger_transaction_id": r[8],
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
        grid_deg: float = 0.01,
        min_k: int = 10,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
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
                    "sale_count": int(r[1]) if r[1] is not None else None,
                    "is_suppressed": bool(r[2]),
                    "avg_unit_man_yen": float(r[3]) if r[3] is not None else None,
                }
                for r in rows
            ]


PostgisRepository = PostGISRepository
