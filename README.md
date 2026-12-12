# Real Estate Valuation & Trade-Area Catchment GIS Framework

[![License: MIT](https://img.shields.io/badge/License-MIT-0b6e4f.svg)](LICENSE)
[![Lean 4](https://img.shields.io/badge/Lean%204-v4.15.0%20Verified%20(0%20sorry)-0f4c5c.svg)](formal/)
[![Multi-Tenant Isolation](https://img.shields.io/badge/Isolation-Deployment%20Stamps%20(Default)%20%7C%20Shared%20RLS-b45309.svg)](infra/)

**Azure HorizonDB (PostgreSQL 17 + PostGIS + `pg_diskann`)** を中核に据えた、**不動産評価（取引事例比較・二時間軸管理・鑑定審査）** および **商圏分析（道路網到達圏・河川/橋梁トポロジ・メッシュ人口按分）** のためのリファレンス実装フレームワークです。

---

## 1. 6軸アーキテクチャ設計レビュー反映ハイライト (`docs/real-estate-market-gis-design.html` v1.2)

| レビュー観点 | 設計・実装内容 | 実装パス |
| :--- | :--- | :--- |
| **① 個人情報漏洩保護 (Geospatial PII)** | `gis_core`（PIIレス空間属性）と `owner_pii`（地番・所有者名）のスキーマ分離、Azure Key Vault CMK による **AEAD 暗号化 + HMAC ブラインドインデックス**、**PostgreSQL Anonymizer (`anon`)** 動的マスキング、**空間 k-匿名化 (`ST_SnapToGrid`)**、国勢調査秘匿セル (`is_confidential`) の非ゼロ置換保護、**Crypto-Shredding（暗号学的消去）** | `db/migrations/004_pii_and_anonymizer.sql`, `api/server.py`, `web/bff/server.mjs` |
| **② テナント分離 (Deployment Stamps 既定 / Shared RLS 選択可)** | テナントごとに専用 HorizonDB・Storage・Key Vault CMK・VNet を展開する **Deployment Stamps (`DEPLOYMENT_STAMP`) をデフォルト**とし、中堅・検証テナント向けに共有 HorizonDB 上で `FORCE ROW LEVEL SECURITY` + `gis_app_role NOBYPASSRLS` による **Shared Cluster + RLS (`SHARED_RLS`)** を選択可能 | `infra/main.bicep`, `infra/modules/deployment-stamp.bicep`, `infra/modules/shared-rls-cluster.bicep`, `db/migrations/003_rls_and_entitlements.sql` |
| **③ スケーラビリティ (Scalability)** | 巨大都市ポリゴンの **`ST_Subdivide(geom, 256)`** 事前分割、`(release_id, region_code)` 複合インデックス、HorizonDB Read Replica への MVT タイル・イソクローン分離、Lease + Fencing `attempt_token` による非同期ジョブ制御 | `db/migrations/002_spatial_partitions_indexes.sql`, `jobs/ingest_and_worker.py` |
| **④ Lean 4 形式証明支援系による厳密性** | **Lean 4 (`v4.15.0`)** により **5大定理**（①二時間軸未来情報排除、②最小事例数未達時保留、③商圏人口保存則と重複控除、④職務分掌 SoD と不変 Release、⑤Fail-Closed テナント・ズーム境界）を `sorry` ゼロで機械検証し、**Lean 4 × Python × SQL の3者間差分テスト**で完全一致を保証 | `formal/GisSpec/State.lean`, `formal/GisSpec/Theorems.lean`, `formal/GisSpec/OracleMain.lean`, `tests/diff-harness/run_diff_10k.py` |
| **⑤ Microsoft Fabric 等の外部接続性** | **Microsoft Fabric OneLake Mirroring (Zero-ETL CDC)** により `gis_core` の分析結果のみをリアルタイム同期し（`owner_pii` はレプリケーション対象外にハードブロック）、DirectLake / Power BI / Spark へテナント境界を維持して接続 | `infra/fabric/onelake-mirroring-rls.sql` |
| **⑥ ガードレール付き AI 省力化** | **AI が価格や人口を直接書き換えることを禁止**し、① `pg_diskann` ハイブリッド類似事例探索（`ST_DWithin` + `as_of`/`known_at` ハードフィルタ後のみ）、② 採用・除外証跡テーブルからの **根拠説明文生成 (Grounded Narrator)**、③ 自然言語→型付き JSON DSL 変換（SQL生成禁止）、④ Oracle Spatial 移行差分クラスタリングに特化 | `infra/ai/005_ai_diskann.sql`, `api/engine.py`, `migration/oracle/ai_spatial_diff_clustering.py` |

---

## 2. 本番・デモ兼用 3層 Web UI

Web UI は **ローカルの単一 HTML ファイル (`docs/real-estate-gis-demo-app.html`)** としても、**本番対応の Node.js BFF サーバー (`web/bff/server.mjs`)** としてもそのまま動作します。

- **統合デモ & 本番 WebUI (単一HTML)**: `docs/real-estate-gis-demo-app.html`
- **3層ポータルランチャー**: `http://localhost:3000/` (`web/index.html`)
  - **Tier 1: SaaS Control Plane** (`/control-plane/`) — `DEPLOYMENT_STAMP`（既定）/ `SHARED_RLS`（選択可）プロビジョニング、Fabric OneLake 状態、PII Crypto-Shredding
  - **Tier 2: 不動産評価・鑑定レビュー Workbench** (`/valuation-workbench/`) — 二時間軸 (`as_of` / `known_at`) シミュレーション、事例A〜Eの採用・除外証跡、PII 監査付き復号、職務分掌 (SoD) 承認、AI 根拠説明
  - **Tier 3: 商圏到達圏・出店計画 Workbench** (`/catchment-workbench/`) — 40セル都市メッシュ・河川/橋梁道路網イソクローン（5/10/15分圏）、重複人口控除（`A ∪ B = A + B - (A ∩ B)`）

### 起動方法

```bash
# BFF & 3層 Web UI サーバーの起動 (http://localhost:3000)
node web/bff/server.mjs 3000

# Python バックエンド API サーバーの起動 (http://localhost:8080)
python3 api/server.py 8080
```

---

## 3. 検証・テストスイート実行コマンド

```bash
# 1. Lean 4 形式証明ビルド & sorry ゼロ検証
cd formal && lake build && ! grep -rnw "sorry" GisSpec/ && cd ..

# 2. Lean 4 × Python × SQL 3者間差分テスト (1,000 シード完全一致検証)
python3 tests/diff-harness/run_diff_10k.py --seeds 1000

# 3. 3層 Web UI & BFF E2E コントラクトテスト
node web/e2e/run_e2e_tests.mjs

# 4. セキュリティ・PII保護・テナント分離 ペネトレーションテスト (9シナリオ)
python3 tests/penetration/run_penetration_suite.py

# 5. 並行負荷・ST_Subdivide・冪等性ストレステスト
python3 tests/load/run_concurrency_stress.py

# 6. Azure Bicep (Deployment Stamps 既定 / Shared RLS 選択可)・Fabric・AI ガードレール検証
python3 infra/validate_infra.py
```

---

## 4. ライセンス

本リポジトリは [MIT License](LICENSE) の下で公開されています。
