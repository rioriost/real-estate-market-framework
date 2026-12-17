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
- 機械検証エビデンス: [GitHub Actions](https://github.com/rioriost/real-estate-market-framework/actions/workflows/ci.yml) の `gis-evidence-<SHA>` 成果物。モデル、実 DB、デモ、クラウドの結果は別に扱います。

| レビュー・品質観点 | 設計・実装内容 | 実装パス |
| :--- | :--- | :--- |
| **① 認証・職務分掌・PII** | 本番は署名検証済み RS256 JWT 必須。審査者と起案者の分離、役割とテナントを検証。PII は AES-256-GCM で暗号化し、区画ごとの鍵を DB の外に保持。監査の保存先は PostgreSQL で、Confidential Ledger の受領証は発行しません。 | `api/security/`, `db/migrations/006_release_safety.sql` |
| **② テナント分離** | 非所有者の DB ロール、`FORCE ROW LEVEL SECURITY`、版・地域・ズーム・出力の利用権限。管理 API はカタログ登録のみ行い、Bicep 資源はデプロイしません。 | `db/migrations/`, `infra/main.bicep` |
| **③ 取込・公開** | `PostGISDatasetStaging` は道路・人口メッシュをトランザクションで検証して保存し、テナント別の現行版を切り替えます。以前の版への一段階ロールバックが可能。利用権限は版ごとに別途付与します。 | `jobs/ingest_and_worker.py`, `db/migrations/007_gis_runtime.sql` |
| **④ モデルと実機の検証** | Lean 4 の20定理、公式 TLC の有限モデル（7,980個の異なる状態、3不変条件）、Lean 4 × Python × SQLite の10,000シード比較。PostGIS は別に非所有者の DB ロールによる API・SQL 固定ケースで検証し、モデル比較のレーンには含めません。 | `formal/`, `tests/diff-harness/`, `tests/integration/`, `db/tests/` |
| **⑤ Fabric 公開制限** | 公開対象は集計スナップショットだけです。固定グリッドで `k < 10` の件数・価格を秘匿します。スナップショットへの本番投入処理と OneLake 接続は未実装・未検証です。旧設定で複製済みの生データは別途削除確認が必要です。 | `infra/fabric/onelake-mirroring-rls.sql`, `db/migrations/006_release_safety.sql` |
| **⑥ GIS 実行・移行** | 評価はテナントの対象地、商圏は実データの道路とメッシュを使用します。商圏の結果は既知人口のみで、東京向け EPSG:6677 と道路から50 mのバッファを使用します。Oracle 取込は SRID や WKT が欠落・不正な地物を隔離します。 | `api/domain/`, `api/repositories/postgis_repo.py`, `migration/oracle/` |

---

## 2. デモ Web UI と PostGIS API

Web BFF (`web/bff/server.mjs`) は重複した JS 計算ロジックを持たず、すべての API リクエストを単一の Python 正規ランタイム (`api/server.py`) にプロキシします。

- **オフライン統合デモ (単一HTML)**: `docs/real-estate-gis-demo-app.html`
- **3層ポータルランチャー**: `http://localhost:3000/` (`web/index.html`)
  - **Tier 1: SaaS Control Plane** (`/control-plane/`) — `DEPLOYMENT_STAMP`（既定）/ `SHARED_RLS`（選択可）プロビジョニング、Fabric OneLake 状態、PII Crypto-Shredding
  - **Tier 2: 不動産評価・鑑定レビュー Workbench** (`/valuation-workbench/`) — 二時間軸 (`as_of` / `known_at`) シミュレーション、事例A〜Eの採用・除外証跡、PII 監査付き復号、職務分掌 (SoD) 承認、AI 根拠説明
  - **Tier 3: 商圏到達圏・出店計画 Workbench** (`/catchment-workbench/`) — 40セル都市メッシュ・河川/橋梁道路網イソクローン（5/10/15分圏）、重複人口控除（`A ∪ B = A + B - (A ∩ B)`）

### 起動方法

```bash
# デモ BFF・Web UI (http://localhost:3000)
DEMO_MODE=true node web/bff/server.mjs 3000

# デモ API 単体 (http://localhost:8080)
DEMO_MODE=true .venv/bin/python -m api.server 8080
```

PostGIS API は [GIS](contracts/openapi-gis-v1.yaml)・[管理](contracts/openapi-cp-v1.yaml)契約に従います。組み込み UI はデモ用です。本番起動には `APP_ENV=production`、`DATABASE_URL`（テーブル非所有者で `gis_app_role` を継承する専用ログイン）、`GIS_JWT_ISSUER`、`GIS_JWT_AUDIENCE`、`GIS_JWT_RS256_PUBLIC_KEY`（PEM）が必要です。BFF を使用する際は `GIS_API_UPSTREAM_URL` に起動済み API を指定します。登録・ステージングには別途 `gis_platform_admin_role` の専用ログインを用意し、登録 API にだけ `GIS_PLATFORM_DATABASE_URL` を渡します。

**本番リリースは保留。** PII のファイル鍵方式を使用する場合、`GIS_PII_KEY_DIRECTORY` はプロセス専用の権限 `0700` の絶対パスにし、DB のバックアップ・レプリケーション・ボリュームのスナップショットから除外してください。既存環境の更新前に旧 API と生データのミラーを停止してください。旧 DB 内鍵が残る場合、移行は停止します。旧バックアップの破棄と信頼できる原本からの再取込、管理鍵と Ledger 連携、実 Azure/Fabric の検証はリリース前に別途必要です。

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

# 4. 廃棄可能な PostGIS に全移行・合成シード・infra/fabric/onelake-mirroring-rls.sql を適用
# GIS_ADMIN_DATABASE_URL、GIS_TEST_DATABASE_URL、GIS_TEST_PLATFORM_DATABASE_URL、
# GIS_TEST_ISOLATED=1 を設定してから実行
psql "$GIS_TEST_DATABASE_URL" -X -v ON_ERROR_STOP=1 -f db/tests/01_pgtap_gis_rls.sql
.venv/bin/pytest --cov=api --cov=jobs --cov=routing --cov=migration --cov-branch --cov-fail-under=85

# 5. Lean 4 × Python × SQLite のモデル差分 (10,000 シード)
.venv/bin/python tests/diff-harness/run_diff_10k.py --seeds 10000

# 6. 3層 Web UI & BFF E2E コントラクトテスト
node web/e2e/run_e2e_tests.mjs

# 7. 検証済み TLC v1.8.0 の JAR を TLA_TOOLS_JAR に指定して証跡 JSON を生成
.venv/bin/python tests/security/run_quality_gates.py --output /tmp/gis-release-evidence.json
```

性能測定はデモではなく、合成データの PostGIS と認証済み評価 API を使用します。廃棄可能な DB のアプリ用 DSN を `DATABASE_URL` に指定し、`GIS_TEST_ISOLATED=1` とテスト専用の `GIS_JWT_HS256_SECRET`（32バイト以上）を設定して `PYTHONPATH=. .venv/bin/python tests/integration/benchmark_postgis_http.py --environment <測定環境の識別子>` を実行します。20件のウォームアップ後に200件を並列度8で再実行し、p95・成功件数/秒・エラー率を記録します。同一条件の JSON を `--baseline` に指定すると p95 が10%超悪化した場合に要レビューとして終了します。初回測定は比較基準であり、本番容量や実データでの推定精度を保証しません。

---

## 4. ライセンス

本リポジトリは [MIT License](LICENSE) の下で公開されています。
