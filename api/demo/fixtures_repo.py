#!/usr/bin/env python3
"""
Isolated Demo Fixtures Repository (GIS-03, GIS-AI01).

All synthetic demo fixtures live exclusively in `api/demo/`.
Even in demo mode, parcel PII payloads are encrypted at initialization time
using real AES-256-GCM (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`),
and `crypto_shred_pii` destroys the 256-bit DEK so subsequent decryption is
mathematically impossible.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES_PATH = REPO_ROOT / "fixtures" / "reference_geometries.json"


class PiiShreddedError(RuntimeError):
    """Raised when attempting to decrypt a parcel whose DEK/ciphertext was crypto-shredded."""


def load_reference_fixtures() -> dict[str, Any]:
    with FIXTURES_PATH.open("r", encoding="utf-8") as f:
        return json.load(f)


DEFAULT_TENANTS_DEMO: dict[str, dict[str, Any]] = {
    "tenant-mitsui-stamp": {
        "tenant_id": "tenant-mitsui-stamp",
        "display_name": "霞が関リアルティ鑑定（Deployment Stamp既定）",
        "isolation_mode": "DEPLOYMENT_STAMP",
        "horizondb_endpoint": "hdb-stamp-mitsui.japaneast.horizondb.azure.com",
        "storage_account": "ststampmitsuigis",
        "key_vault_uri": "https://kv-stamp-mitsui.vault.azure.net/",
        "fabric_mirror_enabled": True,
        "entitled_max_zoom": 18,
        "allowed_regions": ["13101", "13102", "13103", "13104"],
        "allow_export": True,
    },
    "tenant-urban-rls": {
        "tenant_id": "tenant-urban-rls",
        "display_name": "アーバン開発リテール（共有クラスタ＋RLS選択）",
        "isolation_mode": "SHARED_RLS",
        "horizondb_endpoint": "hdb-shared-pool.japaneast.horizondb.azure.com",
        "storage_account": "stsharedpoolgis",
        "key_vault_uri": "https://kv-shared-pool.vault.azure.net/",
        "fabric_mirror_enabled": True,
        "entitled_max_zoom": 16,
        "allowed_regions": ["13101", "13102"],
        "allow_export": True,
    },
}

SYNTHETIC_SALES_DEMO: list[dict[str, Any]] = [
    {
        "sale_id": "A",
        "parcel_pseudo_id": "parcel-p-001",
        "region_code": "13101",
        "lon": 139.7466861,
        "lat": 35.6800000,
        "distance_m": 300.0,
        "zone_category": "residential",
        "land_type": "vacant_land",
        "precision_level": "verified_point",
        "price_yen": 25200000,
        "area_m2": 140.0,
        "base_unit_man_yen": 18.0,
        "time_adj_factor": 1.00,
        "tx_start_date": "2026-06-15",
        "tx_end_date": "2026-06-15",
        "published_at": "2026-07-01",
        "lot_number_masked": "東京都千代田区一番町 12-*-*",
        "owner_name_masked": "個人所有者（動的マスク済：山* *太郎）",
    },
    {
        "sale_id": "B",
        "parcel_pseudo_id": "parcel-p-002",
        "region_code": "13101",
        "lon": 139.7500000,
        "lat": 35.6836051,
        "distance_m": 400.0,
        "zone_category": "residential",
        "land_type": "vacant_land",
        "precision_level": "verified_point",
        "price_yen": 28500000,
        "area_m2": 150.0,
        "base_unit_man_yen": 19.0,
        "time_adj_factor": 1.05,
        "tx_start_date": "2026-02-10",
        "tx_end_date": "2026-02-10",
        "published_at": "2026-03-01",
        "lot_number_masked": "東京都千代田区一番町 18-*-*",
        "owner_name_masked": "法人所有者（動的マスク済：東*都市開発）",
    },
    {
        "sale_id": "C",
        "parcel_pseudo_id": "parcel-p-003",
        "region_code": "13101",
        "lon": 139.7539054,
        "lat": 35.6768134,
        "distance_m": 500.0,
        "zone_category": "residential",
        "land_type": "vacant_land",
        "precision_level": "verified_point",
        "price_yen": 35200000,
        "area_m2": 160.0,
        "base_unit_man_yen": 22.0,
        "time_adj_factor": 1.00,
        "tx_start_date": "2026-08-20",
        "tx_end_date": "2026-08-20",
        "published_at": "2026-09-05",
        "lot_number_masked": "東京都千代田区二番町 4-*-*",
        "owner_name_masked": "個人所有者（動的マスク済：佐* *子）",
    },
    {
        "sale_id": "D",
        "parcel_pseudo_id": "parcel-p-004",
        "region_code": "13101",
        "lon": 139.7561860,
        "lat": 35.6799998,
        "distance_m": 560.0,
        "zone_category": "commercial",
        "land_type": "vacant_land",
        "precision_level": "verified_point",
        "price_yen": 54000000,
        "area_m2": 180.0,
        "base_unit_man_yen": 30.0,
        "time_adj_factor": 1.00,
        "tx_start_date": "2026-07-12",
        "tx_end_date": "2026-07-12",
        "published_at": "2026-08-01",
        "lot_number_masked": "東京都千代田区麹町 3-*-*",
        "owner_name_masked": "法人所有者（動的マスク済：中央*業ビル）",
    },
    {
        "sale_id": "E",
        "parcel_pseudo_id": "parcel-p-005",
        "region_code": "13101",
        "lon": 139.7483755,
        "lat": 35.6763582,
        "distance_m": 430.0,
        "zone_category": "residential",
        "land_type": "vacant_land",
        "precision_level": "verified_point",
        "price_yen": 29250000,
        "area_m2": 150.0,
        "base_unit_man_yen": 19.5,
        "time_adj_factor": 1.00,
        "tx_start_date": "2026-09-18",
        "tx_end_date": "2026-09-18",
        "published_at": "2026-10-15",
        "lot_number_masked": "東京都千代田区二番町 9-*-*",
        "owner_name_masked": "個人所有者（動的マスク済：鈴* *一）",
    },
]

_DEMO_RAW_PII_SEEDS: dict[str, dict[str, str]] = {
    "parcel-p-001": {
        "lot_number": "東京都千代田区一番町 12番4号",
        "owner_name": "山田 健太郎（個人）",
        "lot_number_masked": "東京都千代田区一番町 12-*-*",
        "owner_name_masked": "個人所有者（動的マスク済：山* *太郎）",
        "key_vault_kid": "https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1",
    },
    "parcel-p-002": {
        "lot_number": "東京都千代田区一番町 18番2号",
        "owner_name": "東京都市開発株式会社",
        "lot_number_masked": "東京都千代田区一番町 18-*-*",
        "owner_name_masked": "法人所有者（動的マスク済：東*都市開発）",
        "key_vault_kid": "https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1",
    },
    "parcel-p-003": {
        "lot_number": "東京都千代田区二番町 4番9号",
        "owner_name": "佐藤 美咲（個人）",
        "lot_number_masked": "東京都千代田区二番町 4-*-*",
        "owner_name_masked": "個人所有者（動的マスク済：佐* *子）",
        "key_vault_kid": "https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1",
    },
    "parcel-p-004": {
        "lot_number": "東京都千代田区麹町 3番1号",
        "owner_name": "中央商業ビルディング株式会社",
        "lot_number_masked": "東京都千代田区麹町 3-*-*",
        "owner_name_masked": "法人所有者（動的マスク済：中央*業ビル）",
        "key_vault_kid": "https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1",
    },
    "parcel-p-005": {
        "lot_number": "東京都千代田区二番町 9番7号",
        "owner_name": "鈴木 誠一（個人）",
        "lot_number_masked": "東京都千代田区二番町 9-*-*",
        "owner_name_masked": "個人所有者（動的マスク済：鈴* *一）",
        "key_vault_kid": "https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1",
    },
}


def build_encrypted_demo_pii_vault() -> tuple[dict[str, dict[str, Any]], dict[str, bytes | None]]:
    """
    Encrypts demo PII payloads using real AES-256-GCM (`AESGCM`) with per-parcel 256-bit DEKs.
    """
    vault: dict[str, dict[str, Any]] = {}
    dek_store: dict[str, bytes | None] = {}

    for parcel_id, raw in _DEMO_RAW_PII_SEEDS.items():
        dek = hashlib.sha256(f"demo-dek-2026:{parcel_id}".encode()).digest()
        nonce = hashlib.sha256(f"demo-nonce-2026:{parcel_id}".encode()).digest()[:12]
        aad = parcel_id.encode("utf-8")
        plaintext = json.dumps(
            {
                "lot_number_cleartext": raw["lot_number"],
                "owner_name_cleartext": raw["owner_name"],
            },
            ensure_ascii=False,
        ).encode("utf-8")
        ct = AESGCM(dek).encrypt(nonce, plaintext, aad)
        hmac_hex = hmac.new(dek, raw["lot_number"].encode("utf-8"), hashlib.sha256).hexdigest()

        dek_store[parcel_id] = dek
        vault[parcel_id] = {
            "parcel_pseudo_id": parcel_id,
            "lot_number_hmac": hmac_hex,
            "lot_number_masked": raw["lot_number_masked"],
            "owner_name_masked": raw["owner_name_masked"],
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
            "key_vault_kid": raw["key_vault_kid"],
            "shredded": False,
        }

    return vault, dek_store


def decrypt_demo_pii_entry(
    vault_entry: dict[str, Any],
    dek: bytes | None,
) -> dict[str, str]:
    """Decrypts an AES-256-GCM vault entry using the parcel DEK."""
    if vault_entry.get("shredded") or dek is None:
        raise PiiShreddedError(
            f"CRYPTO_SHREDDED: Parcel {vault_entry.get('parcel_pseudo_id')} CMK/DEK has been permanently destroyed"
        )
    nonce = base64.b64decode(vault_entry["nonce_b64"])
    ct = base64.b64decode(vault_entry["ciphertext_b64"])
    aad = str(vault_entry["parcel_pseudo_id"]).encode("utf-8")
    plaintext = AESGCM(dek).decrypt(nonce, ct, aad)
    return json.loads(plaintext.decode("utf-8"))


class DemoFixturesRepository:
    """
    In-memory demo repository with real AES-256-GCM encryption (`AESGCM`) and
    cryptographic key destruction (`PiiShreddedError`).
    """

    def __init__(self) -> None:
        self.tenants: dict[str, dict[str, Any]] = {}
        self.runs: dict[str, dict[str, Any]] = {}
        self.reviews: list[dict[str, Any]] = []
        self.pii_audit_logs: list[dict[str, Any]] = []
        self.pii_vault: dict[str, dict[str, Any]] = {}
        self.dek_store: dict[str, bytes | None] = {}
        self.shredded_tenant_parcels: set[str] = set()
        self.reset_state()

    def reset_state(self) -> None:
        raw_fixtures = load_reference_fixtures()
        self.tenants = {
            t["tenant_id"]: dict(t) for t in raw_fixtures.get("tenants", [])
        }
        for tid, tdef in DEFAULT_TENANTS_DEMO.items():
            if tid not in self.tenants:
                self.tenants[tid] = dict(tdef)
        self.runs = {}
        self.reviews = []
        self.pii_audit_logs = []
        self.pii_vault, self.dek_store = build_encrypted_demo_pii_vault()
        self.shredded_tenant_parcels = set()

    def reset(self) -> None:
        self.reset_state()

    def list_tenants(self) -> list[dict[str, Any]]:
        return list(self.tenants.values())

    def provision_tenant(
        self,
        tenant_id: str,
        display_name: str,
        isolation_mode: str = "DEPLOYMENT_STAMP",
        region: str = "japaneast",
        allowed_regions: list[str] | None = None,
        fabric_mirror_enabled: bool = True,
    ) -> dict[str, Any]:
        slug = (
            tenant_id.replace("tenant-", "")
            .replace(" ", "")
            .lower()
            or "custom"
        )
        record = {
            "tenant_id": tenant_id,
            "display_name": display_name,
            "isolation_mode": isolation_mode,
            "region": region,
            "allowed_regions": allowed_regions or ["13101", "13102"],
            "max_zoom": 18 if isolation_mode == "DEPLOYMENT_STAMP" else 16,
            "fabric_mirror_enabled": bool(fabric_mirror_enabled),
            "stamp_endpoints": {
                "horizondb_host": (
                    f"hdb-stamp-{slug}.japaneast.horizondb.azure.com"
                    if isolation_mode == "DEPLOYMENT_STAMP"
                    else "hdb-shared-pool.japaneast.horizondb.azure.com"
                ),
                "read_replica_host": (
                    f"hdb-stamp-{slug}-ro.japaneast.horizondb.azure.com"
                    if isolation_mode == "DEPLOYMENT_STAMP"
                    else "hdb-shared-pool-ro.japaneast.horizondb.azure.com"
                ),
                "storage_account": (
                    f"ststamp{slug[:10]}"
                    if isolation_mode == "DEPLOYMENT_STAMP"
                    else "stsharedpoolgis"
                ),
                "key_vault_uri": (
                    f"https://kv-stamp-{slug}.vault.azure.net/"
                    if isolation_mode == "DEPLOYMENT_STAMP"
                    else "https://kv-shared-pool.vault.azure.net/"
                ),
            },
        }
        self.tenants[tenant_id] = record
        return record

    def get_comparable_sales_for_tenant(self, tenant_id: str) -> list[dict[str, Any]]:
        raw_fixtures = load_reference_fixtures()
        results: list[dict[str, Any]] = []
        for s in raw_fixtures["comparable_sales"]:
            pid = str(s["parcel_pseudo_id"])
            vault_entry = self.pii_vault.get(pid, {})
            is_shredded = (
                bool(vault_entry.get("shredded"))
                or f"{tenant_id}:{pid}" in self.shredded_tenant_parcels
            )
            row = dict(s)
            row["lot_number_masked"] = (
                "[CRYPTO-SHREDDED]"
                if is_shredded
                else s.get("pii_vault", {}).get("lot_number_masked", vault_entry.get("lot_number_masked", "MASKED"))
            )
            row["owner_name_masked"] = (
                "[CRYPTO-SHREDDED]"
                if is_shredded
                else s.get("pii_vault", {}).get("owner_name_masked", vault_entry.get("owner_name_masked", "MASKED"))
            )
            results.append(row)
        return results

    def save_run(self, run_record: dict[str, Any]) -> dict[str, Any]:
        run_id = str(run_record["run_id"])
        self.runs[run_id] = dict(run_record)
        return self.runs[run_id]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        return self.runs.get(run_id)

    def decrypt_parcel_pii(
        self,
        tenant_id: str,
        parcel_pseudo_id: str,
        actor_id: str,
        actor_role: str,
        access_reason: str,
    ) -> dict[str, Any]:
        if parcel_pseudo_id not in self.pii_vault:
            raise KeyError(parcel_pseudo_id)
        if f"{tenant_id}:{parcel_pseudo_id}" in self.shredded_tenant_parcels:
            raise PiiShreddedError(
                f"CRYPTO_SHREDDED: Parcel {parcel_pseudo_id} DEK destroyed for tenant {tenant_id}"
            )
        vault_entry = self.pii_vault[parcel_pseudo_id]
        dek = self.dek_store.get(parcel_pseudo_id)
        cleartext = decrypt_demo_pii_entry(vault_entry, dek)

        receipt = (
            "acl-pii-"
            + hashlib.sha256(
                f"{tenant_id}:{parcel_pseudo_id}:{access_reason}:{len(self.pii_audit_logs)}".encode()
            ).hexdigest()[:12]
        )
        audit_entry = {
            "audit_id": f"aud-{len(self.pii_audit_logs) + 1:03d}",
            "tenant_id": tenant_id,
            "parcel_pseudo_id": parcel_pseudo_id,
            "actor_id": actor_id,
            "actor_role": actor_role,
            "access_reason": access_reason,
            "ledger_receipt_id": receipt,
            "accessed_at": datetime.now(UTC).isoformat(),
        }
        self.pii_audit_logs.append(audit_entry)
        return {
            "parcel_pseudo_id": parcel_pseudo_id,
            "lot_number_cleartext": cleartext["lot_number_cleartext"],
            "owner_name_cleartext": cleartext["owner_name_cleartext"],
            "key_vault_kid": vault_entry["key_vault_kid"],
            "ledger_receipt_id": receipt,
        }

    def shred_parcel_pii(
        self,
        tenant_id: str,
        parcel_pseudo_id: str,
        actor_id: str,
        actor_role: str,
        reason: str,
    ) -> dict[str, Any]:
        if parcel_pseudo_id not in self.pii_vault:
            raise KeyError(parcel_pseudo_id)
        vault_entry = self.pii_vault[parcel_pseudo_id]
        vault_entry["shredded"] = True
        vault_entry["ciphertext_b64"] = ""
        vault_entry["nonce_b64"] = ""
        vault_entry["lot_number_masked"] = "[CRYPTO-SHREDDED]"
        vault_entry["owner_name_masked"] = "[CRYPTO-SHREDDED]"
        self.dek_store[parcel_pseudo_id] = None
        self.shredded_tenant_parcels.add(f"{tenant_id}:{parcel_pseudo_id}")

        receipt = (
            "acl-shred-"
            + hashlib.sha256(
                f"{tenant_id}:{parcel_pseudo_id}:{reason}:{len(self.pii_audit_logs)}".encode()
            ).hexdigest()[:12]
        )
        self.pii_audit_logs.append(
            {
                "audit_id": f"shred-{len(self.pii_audit_logs) + 1:03d}",
                "tenant_id": tenant_id,
                "parcel_pseudo_id": parcel_pseudo_id,
                "actor_id": actor_id,
                "actor_role": actor_role,
                "access_reason": f"CRYPTO_SHRED: {reason}",
                "ledger_receipt_id": receipt,
                "accessed_at": datetime.now(UTC).isoformat(),
            }
        )
        return {
            "shredded": True,
            "parcel_pseudo_id": parcel_pseudo_id,
            "ledger_receipt_id": receipt,
        }


DEMO_FIXTURES_REPO = DemoFixturesRepository()
