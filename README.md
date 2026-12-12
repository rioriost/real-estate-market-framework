# Real Estate Valuation & Trade-Area Catchment GIS Framework

[![License: MIT](https://img.shields.io/badge/License-MIT-0b6e4f.svg)](LICENSE)
[![Lean 4](https://img.shields.io/badge/Lean%204-v4.15.0%20Verified%20(20%20Theorems%2C%200%20sorry)-0f4c5c.svg)](formal/)
[![Multi-Tenant Isolation](https://img.shields.io/badge/Isolation-Deployment%20Stamps%20(Default)%20%7C%20Shared%20RLS-b45309.svg)](infra/)

**Azure HorizonDB (PostgreSQL 17 + PostGIS 3.7 + `pg_diskann`)** を中核に据えた、**不動産評価（取引事例比較・二時間軸管理・鑑定審査）** および **商圏分析（道路網到達圏・河川/橋梁トポロジ・面積比例メッシュ人口按分）** のためのリファレンス実装フレームワークです。

---

## 1. 6軸アーキテクチャ設計レビュー ＆ 品質改善プラン v2.0 反映ハイライト

- 設計書: [`docs/real-estate-market-gis-design.html`](docs/real-estate-market-gis-design.html)
- 品質向上・実装プラン v2.0: [`docs/real-estate-market-framework-quality-plan-v2.html`](docs/real-estate-market-framework-quality-plan-v2.html)
- アーキテクチャ決定記録 (ADR): [`docs/adr/0001-quality-and-canonical-runtime.md`](docs/adr/0001-quality-and-canonical-runtime.md)
- 機械検証エビデンス: [`quality/release-evidence.json`](quality/release-evidence.json)

| レビュー・品質観点 | 設計・実装内容 | 実装パス |
| :--- | :--- | :--- |
| **① ゼロトラスト認証・職務分掌 (SoD)・PII 暗号学的消去 (`GIS-01`〜`03`, `13`)** | `HS256`/`RS256` JWT 署名・Claim (`iss`/`aud`/`exp`/`nbf`/`tid`/`sub`/`roles`) 検証、サーバー側 `analysis_run.created_by` 強制参照による自己承認拒否 (`409 SOD_SELF_APPROVAL_FORBIDDEN`)、`pgcrypto` (`cipher-algo=aes256`) + Python `AES-256-GCM` 実暗号化と鍵破棄による **Crypto-Shredding (`410 PII_CRYPTO_SHREDDED`)**、SHA-256 ハッシュ連鎖による改ざん検知監査ログ | `api/security/principal.py`, `db/migrations/004_pii_and_anonymizer.sql`, `db/migrations/005_quality_hardening.sql`, `api/repositories/postgis_repo.py` |
| **② テナント分離 (`DEPLOYMENT_STAMP` 既定 / `SHARED_RLS` 選択可, `GIS-05`, `07`)** | テナントごとに専用 HorizonDB・Storage・Key Vault CMK・VNet を展開する **Deployment Stamps (`DEPLOYMENT_STAMP`) をデフォルト**とし、共有 HorizonDB 上で全9テーブルに `FORCE ROW LEVEL SECURITY` + `gis_app_role NOBYPASSRLS` + `dataset_entitlement` ズーム・リージョン境界を強制する **Shared Cluster + RLS (`SHARED_RLS`)** を選択可能 | `infra/main.bicep`, `infra/modules/deployment-stamp.bicep`, `infra/modules/shared-rls-cluster.bicep`, `db/migrations/003_rls_and_entitlements.sql`, `db/migrations/005_quality_hardening.sql` |
| **③ スケーラビリティ・原子的 Staging・Lease Fencing (`GIS-10`〜`12`)** | Shapely / PostGIS `ST_MakeValid` + 再帰二分割 `ST_Subdivide(geom, 256)`（面積保存検証付き）、`STAGED -> VALIDATED -> PUBLISHED -> ROLLED_BACK` 原子的データセット公開、単調増加 `attempt_token` による **Lease-Fenced 非同期ジョブキュー**（ゾンビワーカー上書き防止） | `db/migrations/002_spatial_partitions_indexes.sql`, `db/migrations/005_quality_hardening.sql`, `jobs/ingest_and_worker.py` |
| **④ Lean 4 形式証明 (20定理) × TLA+ × 4レーン差分検証 (`GIS-08`, `P6-TLA`)** | **Lean 4 (`v4.15.0`)** により **20定理**（二時間軸未来情報排除、最小事例数未達時保留、商圏人口保存則・包除原理、SoD 自己承認禁止、Fail-Closed テナント・ズーム境界、Crypto-Shredding 価格不変性、Fabric $k \ge 10$ 秘匿ゲート、Lease Fencing、Staging 状態遷移、AI 根拠非改ざん）を `sorry`/`admit`/`axiom` ゼロで機械証明。さらに **TLA+ (`formal/tla/GisWorkflow.tla`)** の全到達状態探索（1,083状態）および **Lean 4 × Python × SQLite × 実機 PostgreSQL 17 / PostGIS 3.7 の4レーン・10,000シード差分テスト**で完全一致を保証 | `formal/GisSpec/State.lean`, `formal/GisSpec/Theorems.lean`, `formal/GisSpec/OracleMain.lean`, `formal/tla/GisWorkflow.tla`, `tests/diff-harness/run_diff_10k.py` |
| **⑤ Microsoft Fabric 接続性と $k$-匿名化ゲート (`GIS-06`)** | **Microsoft Fabric OneLake Mirroring (Zero-ETL CDC)** においてホワイトリストテーブルのみを公開し（`owner_pii` は完全除外）、`gis_core.publish_k_anonymous_sales_stats` によりサンプル数 $k < 10$ のセルを自動秘匿 (`is_suppressed = TRUE`) | `infra/fabric/onelake-mirroring-rls.sql`, `db/migrations/005_quality_hardening.sql` |
| **⑥ ガードレール付き AI 省力化・実測地系/道路網空間エンジン (`GIS-09`, `10`, `14`)** | NetworkX `single_source_dijkstra_path_length` による道路網最短経路、GeographicLib `WGS84` 測地線距離、Shapely ポリゴン交差面積按分 (`areal_interpolation`)、`pyproj` `EPSG:6668 -> EPSG:4326` 変換。AI は採用・除外証跡テーブルの数値・ID のみを引用する **Grounded Narrative Validator** と型付き JSON DSL 変換（SQL 注入拒否）に限定 | `routing/isochrone_engine.py`, `api/domain/valuation.py`, `migration/oracle/extract_sdo_to_postgis.py`, `infra/ai/005_ai_diskann.sql` |

---

## 2. 本番・デモ兼用 3層 Web UI（単一正規バックエンド統合済み `GIS-04`）

Web BFF (`web/bff/server.mjs`) は重複した JS 計算ロジックを持たず、すべての API リクエストを単一の Python 正規ランタイム (`api/server.py`) にプロキシします。

- **統合デモ & 本番 WebUI (単一HTML)**: `docs/real-estate-gis-demo-app.html`
- **3層ポータルランチャー**: `http://localhost:3000/` (`web/index.html`)
  - **Tier 1: SaaS Control Plane** (`/control-plane/`) — `DEPLOYMENT_STAMP`（既定）/ `SHARED_RLS`（選択可）プロビジョニング、Fabric OneLake 状態、PII Crypto-Shredding
  - **Tier 2: 不動産評価・鑑定レビュー Workbench** (`/valuation-workbench/`) — 二時間軸 (`as_of` / `known_at`) シミュレーション、事例A〜Eの採用・除外証跡、PII 監査付き復号、職務分掌 (SoD) 承認、AI 根拠説明
  - **Tier 3: 商圏到達圏・出店計画 Workbench** (`/catchment-workbench/`) — 40セル都市メッシュ・河川/橋梁道路網イソクローン（5/10/15分圏）、重複人口控除（`A ∪ B = A + B - (A ∩ B)`）

### 起動方法

```bash
# BFF & 3層 Web UI サーバーの起動 (http://localhost:3000)
node web/bff/server.mjs 3000

# Python 正規バックエンド API サーバーの起動 (http://localhost:8080)
.venv/bin/python api/server.py 8080
```

---

## 3. 品質ゲート・検証スイート実行コマンド

```bash
# 1. Lean 4 形式証明ビルド (20定理) & sorry/admit/axiom ゼロ検証
cd formal && lake build && ! grep -rnw -E "sorry|admit|axiom" GisSpec/ && cd ..

# 2. 静的解析・型検査・セキュリティ・SQL 構文検査 (Ruff, Pyright, Bandit, SQLFluff)
.venv/bin/ruff check api jobs routing migration tests infra
.venv/bin/pyright api jobs routing migration
.venv/bin/bandit -q -r api jobs routing migration
.venv/bin/sqlfluff lint db/migrations

# 3. Azure Bicep -> ARM JSON AST コンパイル & セキュリティ不変条件検証
.venv/bin/python infra/validate_infra.py

# 4. Pytest 単体・セキュリティ・空間・Property・実機 PostGIS 17 統合テスト (Branch Coverage >= 85%)
DATABASE_URL="postgresql://gis_admin:gis_dev_password@127.0.0.1:15432/real_estate_gis?gssencmode=disable" \
  .venv/bin/pytest --cov=api --cov=jobs --cov=routing --cov=migration --cov-branch --cov-fail-under=85

# 5. Lean 4 × Python × SQLite × PostgreSQL 17 4レーン差分テスト (10,000 シード)
DATABASE_URL="postgresql://gis_admin:gis_dev_password@127.0.0.1:15432/real_estate_gis?gssencmode=disable" \
  .venv/bin/python tests/diff-harness/run_diff_10k.py --seeds 10000

# 6. 3層 Web UI & BFF E2E コントラクトテスト
node web/e2e/run_e2e_tests.mjs

# 7. 全品質ゲート一括実行 & リリース証跡 JSON 生成 (quality/release-evidence.json)
DATABASE_URL="postgresql://gis_admin:gis_dev_password@127.0.0.1:15432/real_estate_gis?gssencmode=disable" \
  .venv/bin/python tests/security/run_quality_gates.py --seeds 1000 --output quality/release-evidence.json
```

---

## 4. ライセンス

本リポジトリは [MIT License](LICENSE) の下で公開されています。
