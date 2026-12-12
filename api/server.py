#!/usr/bin/env python3
"""
Production & Demo HTTP API Server for the Real Estate Valuation & Catchment GIS Framework.
Implements OpenAPI contracts (`openapi-cp-v1.yaml` and `openapi-gis-v1.yaml`).
"""

from __future__ import annotations
import hashlib
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs, urlparse
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.engine import (
    evaluate_valuation_case,
    load_reference_fixtures,
    translate_nl_to_dsl,
)
from routing.isochrone_engine import compute_catchment_grid


STATE: Dict[str, Any] = {
    "tenants": {t["tenant_id"]: t for t in load_reference_fixtures()["tenants"]},
    "runs": {},
    "reviews": [],
    "pii_audit_logs": [],
}


class GisApiHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Tenant-Id, Idempotency-Key, X-Actor-Role")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        self._send_json(200, {"ok": True})

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "healthy", "default_isolation_mode": "DEPLOYMENT_STAMP"})
            return
        if parsed.path == "/cp/v1/tenants":
            self._send_json(
                200,
                {
                    "default_isolation_mode": "DEPLOYMENT_STAMP",
                    "tenants": list(STATE["tenants"].values()),
                },
            )
            return
        if parsed.path == "/v1/audit-logs":
            self._send_json(
                200,
                {
                    "reviews": STATE["reviews"],
                    "pii_audit_logs": STATE["pii_audit_logs"],
                },
            )
            return
        self._send_json(404, {"error": "NOT_FOUND", "path": parsed.path})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        body = json.loads(raw or "{}")
        tenant_id = self.headers.get("X-Tenant-Id", body.get("tenant_id", "")).strip()

        # Fail-closed tenant validation for data-plane endpoints
        if parsed.path.startswith("/v1/") and not tenant_id:
            self._send_json(
                403,
                {
                    "error": "TENANT_CONTEXT_MISSING",
                    "message": "Fail-closed guard: X-Tenant-Id header is required.",
                },
            )
            return

        if parsed.path == "/cp/v1/tenants":
            new_id = body.get("tenant_id") or f"tenant-{len(STATE['tenants']) + 1}"
            mode = body.get("isolation_mode", "DEPLOYMENT_STAMP")
            if mode not in ("DEPLOYMENT_STAMP", "SHARED_RLS"):
                self._send_json(400, {"error": "INVALID_ISOLATION_MODE"})
                return
            slug = new_id.replace("tenant-", "")
            record = {
                "tenant_id": new_id,
                "display_name": body.get("display_name", new_id),
                "isolation_mode": mode,
                "region": body.get("region", "japaneast"),
                "allowed_regions": body.get("allowed_regions", ["13101", "13102"]),
                "max_zoom": 18 if mode == "DEPLOYMENT_STAMP" else 16,
                "fabric_mirror_enabled": bool(body.get("fabric_mirror_enabled", True)),
                "stamp_endpoints": {
                    "horizondb_host": (
                        f"hdb-stamp-{slug}.japaneast.horizondb.azure.com"
                        if mode == "DEPLOYMENT_STAMP"
                        else "hdb-shared-pool.japaneast.horizondb.azure.com"
                    ),
                    "storage_account": f"ststamp{slug[:10]}" if mode == "DEPLOYMENT_STAMP" else "stsharedpoolgis",
                    "key_vault_uri": (
                        f"https://kv-stamp-{slug}.vault.azure.net/"
                        if mode == "DEPLOYMENT_STAMP"
                        else "https://kv-shared-pool.vault.azure.net/"
                    ),
                },
            }
            STATE["tenants"][new_id] = record
            self._send_json(201, record)
            return

        if parsed.path == "/v1/valuations/runs":
            res = evaluate_valuation_case(
                tenant_id=tenant_id,
                as_of=body.get("as_of", "2026-10-01"),
                known_at=body.get("known_at", "2026-10-01"),
                radius_m=float(body.get("radius_m", 600)),
                area_m2=float(body.get("area_m2", 150)),
                zone_category=body.get("zone_category", "residential"),
                land_type=body.get("land_type", "vacant_land"),
                created_by=body.get("created_by", "analyst-tanaka"),
            )
            STATE["runs"][res["run_id"]] = res
            self._send_json(200, res)
            return

        if parsed.path == "/v1/catchments/runs":
            cutoff = int(body.get("cutoff_minutes", 10))
            bridge_open = bool(body.get("bridge_open", True))
            geometry_mode = body.get("geometry_mode", "network")
            store_a = tuple(body.get("store_a", [3, 3]))
            store_b = tuple(body.get("store_b", [1, 5]))
            res = compute_catchment_grid(
                cutoff_minutes=cutoff,
                store_a=(int(store_a[0]), int(store_a[1])),
                store_b=(int(store_b[0]), int(store_b[1])),
                bridge_open=bridge_open,
                geometry_mode=geometry_mode,
            )
            res["tenant_id"] = tenant_id
            res["run_id"] = f"cat-{cutoff}m-{'bridge' if bridge_open else 'nobridge'}-{geometry_mode}"
            STATE["runs"][res["run_id"]] = res
            self._send_json(200, res)
            return

        if parsed.path.startswith("/v1/runs/") and parsed.path.endswith("/reviews"):
            parts = parsed.path.split("/")
            run_id = parts[3]
            run_obj = STATE["runs"].get(run_id)
            created_by = body.get("created_by", run_obj.get("created_by", "analyst-tanaka") if run_obj else "analyst-tanaka")
            reviewer_id = body.get("reviewer_id", "appraiser-sato")
            if created_by == reviewer_id:
                self._send_json(
                    409,
                    {
                        "error": "SOD_SELF_APPROVAL_FORBIDDEN",
                        "message": "職務分掌（SoD）違反: 起案者と同一の鑑定士は承認できません（Theorem 4）。",
                    },
                )
                return
            receipt = "acl-tx-" + hashlib.sha256(f"{run_id}:{reviewer_id}:{datetime.now(timezone.utc).isoformat()}".encode()).hexdigest()[:12]
            review_entry = {
                "review_id": f"rev-{len(STATE['reviews']) + 1:03d}",
                "tenant_id": tenant_id,
                "run_id": run_id,
                "created_by": created_by,
                "reviewer_id": reviewer_id,
                "decision": body.get("decision", "approved"),
                "comment": body.get("comment", "空間証跡および除外理由の妥当性を確認し承認"),
                "ledger_receipt_id": receipt,
                "reviewed_at": datetime.now(timezone.utc).isoformat(),
            }
            STATE["reviews"].append(review_entry)
            if run_obj:
                run_obj["status"] = review_entry["decision"]
            self._send_json(200, review_entry)
            return

        if parsed.path == "/v1/pii/decrypt":
            role = body.get("actor_role") or self.headers.get("X-Actor-Role", "VIEWER")
            reason = (body.get("access_reason") or "").strip()
            if role not in ("LICENSED_APPRAISER", "PRIVACY_OFFICER") or len(reason) < 5:
                self._send_json(
                    403,
                    {
                        "error": "PII_DECRYPT_FORBIDDEN",
                        "message": "PII復号には LICENSED_APPRAISER ロールおよび5文字以上の監査理由が必要です。",
                    },
                )
                return
            parcel_id = body.get("parcel_pseudo_id", "parcel-p-001")
            fixtures = load_reference_fixtures()
            matched = next((s for s in fixtures["comparable_sales"] if s["parcel_pseudo_id"] == parcel_id), None)
            if not matched:
                self._send_json(404, {"error": "PARCEL_NOT_FOUND"})
                return
            receipt = "acl-pii-" + hashlib.sha256(f"{tenant_id}:{parcel_id}:{reason}".encode()).hexdigest()[:12]
            audit_entry = {
                "audit_id": f"aud-{len(STATE['pii_audit_logs']) + 1:03d}",
                "tenant_id": tenant_id,
                "parcel_pseudo_id": parcel_id,
                "actor_role": role,
                "access_reason": reason,
                "ledger_receipt_id": receipt,
                "accessed_at": datetime.now(timezone.utc).isoformat(),
            }
            STATE["pii_audit_logs"].append(audit_entry)
            self._send_json(
                200,
                {
                    "parcel_pseudo_id": parcel_id,
                    "lot_number_cleartext": matched["pii_vault"]["lot_number_cleartext"],
                    "owner_name_cleartext": matched["pii_vault"]["owner_name_cleartext"],
                    "key_vault_kid": matched["pii_vault"]["key_vault_kid"],
                    "ledger_receipt_id": receipt,
                },
            )
            return

        if parsed.path == "/v1/ai/nl-filter":
            self._send_json(200, translate_nl_to_dsl(body.get("query_text", "")))
            return

        self._send_json(404, {"error": "NOT_FOUND", "path": parsed.path})


def run_server(port: int = 8080) -> None:
    server = HTTPServer(("0.0.0.0", port), GisApiHandler)
    print(f"GIS API Server listening on http://0.0.0.0:{port}")
    server.serve_forever()


if __name__ == "__main__":
    run_server(int(sys.argv[1]) if len(sys.argv) > 1 else 8080)
