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
- Demo state is isolated in `api/demo/fixtures_repo.py`, enabled only explicitly, and unavailable with `APP_ENV=production`. Non-demo startup requires a ready PostGIS database and a scoped non-owner connection.

### 2. Zero-Trust Principal Authentication & Separation of Duties (`GIS-01`, `GIS-02`, `GIS-13`)
- Non-demo calls require a verified bearer JWT. Production requires RS256 with a pinned RSA key plus configured `iss` and `aud`. Explicitly configured HS256 is non-production only. `tid` and `sub` are authoritative.
- The control plane requires `PLATFORM_ADMIN` and uses a separate database login for registration. Audit reads require `COMPLIANCE_AUDITOR` or `PRIVACY_OFFICER` and are tenant-bound.
- Reviews require `LICENSED_APPRAISER`, a currently entitled run, and a reviewer distinct from the persisted creator. Reviews and parcel accesses are recorded in PostgreSQL; no Azure Ledger receipts or external immutability guarantees are claimed.

### 3. AEAD PII Encryption & Key Erasure (`GIS-03`)
- `owner_pii.parcel_owner_vault` stores AES-256-GCM ciphertext and a key identifier, not the key. Each parcel key lives in a private volume excluded from DB backups. A restore of pre-erasure ciphertext does not restore the key. Volume snapshots or other recoverable key copies invalidate the erasure claim.
- Migration `006` refuses active legacy DB keys. Retiring legacy snapshots, migrating from a trusted source, and implementing and validating managed keys and Azure Confidential Ledger are deployment work, not covered by local evidence.

### 4. Dual Tenant Isolation & Fabric k-Anonymity (`GIS-05`, `GIS-06`, `GIS-07`)
- Multi-tenant isolation defaults to **`DEPLOYMENT_STAMP`** and supports **`SHARED_RLS`** as a selectable option.
- Runtime PostGIS uses RLS and frozen-release region, tile zoom, and export entitlements. Catalog registration is not cloud provisioning. The app login cannot provision tenants or publish datasets.
- Fabric's publication includes only `gis_core.fabric_sales_snapshot`. The fixed aggregate query withholds counts and prices for `k < 10`, and the snapshot rejects smaller groups. Production snapshot population and OneLake verification are blocked; changing the publication does not delete already mirrored data.

### 5. Model, Runtime, and Infrastructure Evidence (`GIS-08`, `GIS-10`..`GIS-12`, `GIS-14`, `GIS-15`, `P5-GATE`, `P6-TLA`)
- Lean 4 (`formal/GisSpec/`) proves 20 theorems with zero `sorry`, `admit`, or `axiom`.
- Official TLC v1.8.0 checks 3 invariants across 7,980 distinct states of the configured finite model. Terminal deadlocks are permitted; this is not a liveness result.
- `tests/diff-harness/run_diff_10k.py` compares 10,000 model traces across Lean 4, Python, and SQLite. A separate live PostGIS suite uses a non-owner login and independent fixed expectations for valuation, RLS, publication, and spatial behavior.
- `infra/validate_infra.py` asserts static ARM and SQL conditions, not cloud deployment success. CI reports evidence per commit. The authenticated PostGIS HTTP benchmark measures a warmed synthetic valuation replay, not production throughput or valuation accuracy.
