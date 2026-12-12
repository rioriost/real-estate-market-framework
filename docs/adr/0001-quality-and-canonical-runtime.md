# ADR-0001: Canonical Runtime Consolidation, Zero-Trust Security, and Formal/PostGIS Quality Gates

- **Status**: Accepted
- **Date**: 2026-12-12
- **Applies To**: `GIS-01` through `GIS-16`, `P0-INV`, `P5-GATE`, `P6-TLA` (`docs/real-estate-market-framework-quality-plan-v2.html`)

## Context

In v1.x of `real-estate-market-framework`, the repository contained:
1. Duplicated valuation and catchment calculation logic across Python (`api/engine.py`) and JavaScript (`web/bff/engine.mjs`), creating a risk of behavioral drift.
2. Trusting client-supplied headers (`X-Tenant-Id`, `X-Actor-Role`, `created_by`) without mandatory cryptographic JWT validation in production mode.
3. Base64-encoded placeholder PII strings and simulated penetration/load scripts that reported `PASS` without executing against live PostgreSQL 17 + PostGIS 3.7 or compiling Bicep into ARM JSON AST.

## Decisions

### 1. Single Canonical Python + PostGIS Runtime (`GIS-04`, `GIS-09`, `GIS-16`)
- `api/domain/valuation.py`, `api/domain/catchment.py`, `routing/isochrone_engine.py`, and `api/repositories/postgis_repo.py` form the **single canonical domain and persistence layer**.
- `web/bff/server.mjs` and `web/bff/engine.mjs` contain zero duplicated business logic; all `/cp/v1/*`, `/v1/*`, `/healthz`, and `/readyz` requests are forwarded to `api/server.py`.
- Demo fallback state is isolated in `api/demo/fixtures_repo.py` and disabled whenever `DEMO_MODE=false` or `DATABASE_URL` is configured.

### 2. Zero-Trust Principal Authentication & Separation of Duties (`GIS-01`, `GIS-02`, `GIS-13`)
- `api/security/principal.py` validates `Authorization: Bearer <JWT>` (`HS256` / `RS256`) including `iss`, `aud`, `exp`, `nbf`, `sub`, `tid`, and `roles`.
- When `DEMO_MODE=false`, unauthenticated requests fail closed (`401 UNAUTHENTICATED`), and any mismatch between `X-Tenant-Id` and JWT `tid` fails closed (`403 TENANT_CLAIM_MISMATCH`).
- `submit_valuation_review` resolves `created_by` exclusively from immutable server/database storage (`gis_core.analysis_run.created_by`), rejecting client-supplied `created_by` overrides and enforcing `reviewer_id != created_by` (`409 SOD_SELF_APPROVAL_FORBIDDEN`).
- Audit records (`gis_core.review_audit_log`, `owner_pii.pii_access_audit`) form an append-only SHA-256 hash chain (`prev_hash -> record_hash`) protected by PostgreSQL `BEFORE UPDATE OR DELETE` immutability triggers.

### 3. Real AEAD / `pgcrypto` PII Encryption & Crypto-Shredding (`GIS-03`)
- `owner_pii.parcel_pii_vault` stores PGP/AES-256 encrypted ciphertexts (`pgp_sym_encrypt_bytea(..., 'cipher-algo=aes256')`) keyed by per-parcel keys in `owner_pii.parcel_encryption_key`, while `api/demo/fixtures_repo.py` uses `cryptography.hazmat.primitives.ciphers.aead.AESGCM` (AES-256-GCM with 96-bit nonce and `tenant_id:parcel_pseudo_id` AAD).
- Crypto-Shredding irreversibly destroys the encryption key and zeroes the ciphertext (`410 PII_CRYPTO_SHREDDED`), while leaving `gis_core.analysis_run` valuation prices intact.

### 4. Dual Tenant Isolation & Fabric k-Anonymity (`GIS-05`, `GIS-06`, `GIS-07`)
- Multi-tenant isolation defaults to **`DEPLOYMENT_STAMP`** and supports **`SHARED_RLS`** as a selectable option.
- In PostgreSQL 17 (`db/migrations/005_quality_hardening.sql`), `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` are applied across all 9 spatial, run, audit, staging, job, and PII tables.
- `gis_core.publish_k_anonymous_sales_stats` enforces `COUNT(*) >= 10` (`k >= 10`) before exposing aggregated metrics to Microsoft Fabric OneLake Mirroring.

### 5. Formal Proofs, 4-Lane Differential Testing, TLA+, and Bicep AST (`GIS-08`, `GIS-10`..`GIS-12`, `GIS-14`, `GIS-15`, `P5-GATE`, `P6-TLA`)
- Lean 4 (`formal/GisSpec/`) proves 20 theorems with zero `sorry`, `admit`, or `axiom`.
- `formal/tla/GisWorkflow.tla` specifies dataset staging, lease-fenced job execution, and SoD review invariants, verified across all 1,083 reachable states.
- `tests/diff-harness/run_diff_10k.py` verifies 10,000 seeds across 4 lanes (`Lean 4 Oracle == Python Engine == SQLite Engine == Live PostgreSQL 17 / PostGIS 3.7`).
- `infra/validate_infra.py` compiles `infra/main.bicep` and its modules into ARM JSON AST via `az bicep build` and asserts structural security invariants.
