# Real Estate Valuation & Trade-Area Catchment GIS Framework

[![License: MIT](https://img.shields.io/badge/License-MIT-0b6e4f.svg)](LICENSE)
[![Lean 4](https://img.shields.io/badge/Lean%204-v4.15.0%20Verified%20(20%20Theorems%2C%200%20sorry)-0f4c5c.svg)](formal/)
[![Multi-Tenant Isolation](https://img.shields.io/badge/Isolation-Deployment%20Stamps%20(Default)%20%7C%20Shared%20RLS-b45309.svg)](infra/)

**PostgreSQL 17 と PostGIS** を中核に据えた、**不動産評価（取引事例比較・二時間軸管理・鑑定審査）** および **商圏分析（道路網到達圏・河川/橋梁トポロジ・面積比例メッシュ人口按分）** のためのリファレンス実装フレームワークです。

DB 移行に必要な拡張は `postgis` と `pgcrypto` です。`pg_diskann` は必須ではありません。Azure Database for PostgreSQL Flexible Server では、[PostgreSQL 17 の対応拡張とバージョン](https://learn.microsoft.com/azure/postgresql/extensions/concepts-extensions-by-engine)を確認し、使用するインスタンスの PostGIS バージョンは `postgis_lib_version()` で確認してください。移行ログインに拡張の作成権限がない場合は、許可リストに追加したうえで管理者が先に対象 DB に作成します。

---

## 1. 6軸アーキテクチャ設計レビュー ＆ 品質改善プラン v2.0 反映ハイライト

- 設計書: [`docs/real-estate-market-gis-design.html`](docs/real-estate-market-gis-design.html)
- 品質向上・実装プラン v2.0: [`docs/real-estate-market-framework-quality-plan-v2.html`](docs/real-estate-market-framework-quality-plan-v2.html)
- アーキテクチャ決定記録 (ADR): [`docs/adr/0001-quality-and-canonical-runtime.md`](docs/adr/0001-quality-and-canonical-runtime.md)
- 機械検証エビデンス: [GitHub Actions](https://github.com/rioriost/real-estate-market-framework/actions/workflows/ci.yml) の `gis-evidence-<SHA>` 成果物。モデル、実 DB、デモ、クラウドの結果は別に扱います。

| レビュー・品質観点 | 設計・実装内容 | 実装パス |
| :--- | :--- | :--- |
| **① 認証・職務分掌・PII** | 本番は署名検証済み RS256 JWT 必須。審査者と起案者の分離、役割とテナントを検証。PII は AES-256-GCM で暗号化し、区画ごとの鍵を Azure Key Vault でラップして DB の外に保持。監査は PostgreSQL に保存し、別ワーカーが Confidential Ledger にコミットメントだけを記録できます。 | `api/security/`, `db/migrations/006_release_safety.sql`, `db/migrations/009_audit_ledger_outbox.sql` |
| **② テナント分離** | 非所有者の DB ロール、`FORCE ROW LEVEL SECURITY`、版・地域・ズーム・出力の利用権限。管理 API はカタログ登録のみ行い、Bicep 資源はデプロイしません。 | `db/migrations/`, `infra/main.bicep` |
| **③ 取込・公開** | `PostGISDatasetStaging` は道路・人口メッシュをトランザクションで検証して保存し、テナント別の現行版を切り替えます。以前の版への一段階ロールバックが可能。利用権限は版ごとに別途付与します。 | `jobs/ingest_and_worker.py`, `db/migrations/007_gis_runtime.sql` |
| **④ モデルと実機の検証** | Lean 4 の20のモデル定理と、出荷する Python・SQL に結び付いた精緻化の証明。査定実装と Lean の10,000件照合、TLC の有限モデル検査、Lean 4 × Python × SQLite の10,000シード比較は別に実施します。Lean の対象となる振る舞いについて、仕様と実装の両方が100%になるまでリリース検証は通過しません。 | `formal/`, `tests/diff-harness/`, `tests/integration/`, `db/tests/` |
| **⑤ Fabric 公開制限** | 承認済みの集計スナップショットだけを公開します。固定グリッドの各グループで、異なる区画が10件以上ある場合のみ件数・平均価格を保存します。OneLake 接続は未検証で、旧設定で複製済みの生データは別途削除確認が必要です。 | `infra/fabric/onelake-mirroring-rls.sql`, `db/migrations/008_fabric_snapshot_materialization.sql` |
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

ローカル開発の PostGIS 構成は `docker compose -f docker-compose.dev.yml up --build` で起動します。公開ポートはループバックに限定し、認証情報は開発専用です。SQL 移行と専用 DB ログインの作成は、空の DB ボリュームの初期化時にだけ実行されます。旧構成や初期化失敗後のボリュームを作り直すには、データを削除してよい場合に限り `docker compose -f docker-compose.dev.yml down --volumes` を実行してから再起動してください。

PostGIS API は [GIS](contracts/openapi-gis-v1.yaml)・[管理](contracts/openapi-cp-v1.yaml)契約に従います。組み込み UI はデモ用です。本番起動には `APP_ENV=production`、`DATABASE_URL`（テーブル非所有者で `gis_app_role` を継承する専用ログイン）、`GIS_JWT_ISSUER`、`GIS_JWT_AUDIENCE`、`GIS_JWT_RS256_PUBLIC_KEY`（PEM）が必要です。BFF を使用する際は `GIS_API_UPSTREAM_URL` に起動済み API を指定します。登録・ステージングには別途 `gis_platform_admin_role` の専用ログインを用意し、登録 API にだけ `GIS_PLATFORM_DATABASE_URL` を渡します。

#### Azure PostgreSQL のパスワードレス接続

Azure Database for PostgreSQL Flexible Server では、[Microsoft Entra 認証](https://learn.microsoft.com/azure/postgresql/security/security-connect-with-managed-identity)を有効にし、用途ごとに別のユーザー割り当てマネージド ID を使用します。[Entra 管理者が `postgres` DB で `pgaadauth_create_principal_with_oid`](https://learn.microsoft.com/azure/postgresql/security/security-manage-entra-users#create-a-role-by-using-the-microsoft-entra-id-object-identifier) を実行し、サービスプリンシパルの **オブジェクト ID** を非管理者ログインに紐付けます。移行済みの対象 DB では、そのログインに表の対応するロールだけを付与します。テーブルを所有させず、`BYPASSRLS` や管理者権限も付与しません。

| 用途 | DSN | マネージド ID の **クライアント ID** | DB ロール |
| --- | --- | --- | --- |
| API 実行 | `DATABASE_URL` | `GIS_POSTGRES_MANAGED_IDENTITY_CLIENT_ID` | `gis_app_role` |
| テナント登録（有効にする場合のみ） | `GIS_PLATFORM_DATABASE_URL` | `GIS_PLATFORM_POSTGRES_MANAGED_IDENTITY_CLIENT_ID` | `gis_platform_admin_role` |
| Ledger ワーカー | `GIS_LEDGER_DATABASE_URL` | `GIS_LEDGER_POSTGRES_MANAGED_IDENTITY_CLIENT_ID` | `gis_ledger_worker_role` |

DSN は `host=<server>.postgres.database.azure.com port=5432 dbname=<database> user=<mapped-role> sslmode=verify-full sslrootcert=/etc/ssl/certs/ca-certificates.crt` のように指定し、パスワードやトークンを含めません。標準 API イメージでは、同梱の libpq が `sslrootcert=system` で Azure PostgreSQL の証明書を検証できないため、上記の OS の CA バンドルを明示します。別のイメージでは実際の CA ファイルに合わせてください。`PGPASSWORD`、`PGPASSFILE`、`PGSERVICE`、`PGSERVICEFILE`、`PGHOSTADDR` は設定しません。接続時に選択した ID で PostgreSQL 用トークンを取得し、取得に失敗してもパスワード認証に切り替えません。この設定は DB 接続専用であり、API の受信 JWT 設定や Ledger サービス用 `GIS_LEDGER_MANAGED_IDENTITY_CLIENT_ID` を置き換えません。

#### Azure Container Apps のスタンプ構成

`DEPLOYMENT_STAMP` の既存 PostgreSQL へ接続する場合は、対象の `azd` 環境に次の8項目を設定します。DB を移行済みにし、上記の手順で API 専用 ID を DB ログインに紐付けてから使用します。

| `azd` 環境変数 | 値 |
| --- | --- |
| `GIS_STAMP_POSTGRES_SERVER_NAME` | サーバーの短い名前（`.postgres.database.azure.com` は付けない） |
| `GIS_STAMP_POSTGRES_DATABASE` / `GIS_STAMP_POSTGRES_USER` | DB 名と紐付けた PostgreSQL ログイン名（エンコード不要） |
| `GIS_STAMP_POSTGRES_IDENTITY_RESOURCE_GROUP` / `GIS_STAMP_POSTGRES_IDENTITY_NAME` | 同一サブスクリプションにある既存の API 専用ユーザー割り当て ID のリソースグループ名と ID 名（Web／ACR 用の ID は不可） |
| `GIS_JWT_ISSUER` / `GIS_JWT_AUDIENCE` | API 用署名済みトークンの `iss` と `aud` |
| `GIS_JWT_RS256_PUBLIC_KEY_BASE64` | RSA 公開 PEM を `base64 < public-key.pem \| tr -d '\r\n'` で変換した値。秘密鍵は不要 |

Bicep はパスワードなしの DSN、専用 ID のクライアント ID、JWT 検証設定を API にだけ渡します。全項目を未設定にすると本番接続設定は渡されません。`GIS_STAMP_API_RUNTIME_CONFIGURED=true` は構成を渡したことだけを表し、ライブ接続や API の合格を意味しません。DB ログインの準備、テナント登録・PII・Ledger・Fabric の追加構成、および `SHARED_RLS` でのアプリ起動はこの設定の対象外です。本番のイメージを切り替える前に、デプロイ対象と実環境での接続・認証確認を別途計画してください。

`SHARED_RLS` の選択は共有基盤の指定であり、`FORCE ROW LEVEL SECURITY` の適用や検証を意味しません。共有モジュールは `rlsPolicyEnforcement=NOT_VERIFIED_BY_ARM` を返します。SQL 移行後、テーブル非所有者の専用 DB ログインでテナント間の拒否を確認してください。両モジュールの PostgreSQL FQDN 出力も、モジュールがサーバーを作成しない場合は空です。既存 DB の検出や接続確認には使えません。

`azd provision` は [azd の既存サービス検出](https://learn.microsoft.com/azure/developer/azure-developer-cli/container-apps-workflows#configure-image-based-deployments)に従い、API と Web の既存イメージを個別に引き継ぎます。新規アプリだけがプレースホルダーで作成され、イメージの更新は `azd deploy` が行います。ARM/Bicep を直接使う場合、`stampApiExists`・`stampWebExists` の既定値 `false` は新規作成用です。既存環境ではアプリの検出結果と上表の運用設定を確認し、What-If でプレースホルダーに戻らないことを確認してください。

#### Azure のプライベート受入検証

[`infra/acceptance-private.bicep`](infra/acceptance-private.bicep) は、隔離された東日本の検証環境で、既存の非公開 PostgreSQL 17 に Private Link 経由で接続するための合成データ専用構成です。通常の `azd provision` には含まれません。増分デプロイの What-If を確認し、PostgreSQL が `Ready` かつパブリックアクセスが無効な状態で、まず `deployApps=false` にして VNet 接続環境と手動ジョブを作成します。PostgreSQL が停止しているとプライベートエンドポイントは作成できません。拡張の許可リストとジョブ専用の Entra 管理者を設定し、移行・シード・RLS・専用 API ロールの検証後に、再度 What-If を確認して `deployApps=true` にします。API は ACA 環境内部に限定し、BFF のみ HTTPS で公開します。イメージはダイジェストで指定し、JWT の秘密鍵は Azure に渡しません。このジョブやテンプレートは本番データに使わないでください。

既存環境へ再適用するときは、`snet-aca` の `Microsoft.App/environments` 委任を確認し、`reuseAcaSubnet=true` を指定します。テンプレートはサブネットを参照するだけで、既存の NSG 関連付けを変更しません。

ACR を持たない検証環境では `useDockerHub=true` を指定できます。Docker Hub の公開リポジトリ名を `namespace/name` 形式で `apiImageRepository`／`bffImageRepository` に指定し、公開後に照合した `linux/amd64` のマニフェストダイジェストを `apiImageDigest`／`bffImageDigest` に指定します。`registryName` と `registryPullIdentityName` は不要です。API と移行ジョブの DB 用マネージド ID は維持します。公開レジストリへの接続とプル制限を対象ネットワークで確認してください。既存の ACR の監査結果や対象環境の他の Azure Policy はこの設定では変わりません。

公開する場合は CI に合格したコミットから、`Dockerfile.api` と `Dockerfile.web` を `linux/amd64` でビルドします。両イメージは `/app/LICENSE` に本プロジェクトの MIT 表示を含み、BFF は同梱する Node.js のライセンスも保持します。依存物の再配布条件と秘密情報スキャンを確認した後、権限のある Docker Hub 名前空間の公開リポジトリへコミット SHA タグで push します。タグから解決されるマニフェストとプラットフォームを匿名で照合し、デプロイにはタグではなく上記のダイジェストを使用します。Docker Hub の構成は `azd` の本番経路や Defender のリリース条件を変更しません。

API イメージは、ロック済みの Psycopg と同じ版の C 拡張を SHA-256 で照合したソースからビルドし、Alpine の `libpq` に動的リンクします。CI 用の Python ロックにある `psycopg-binary` はイメージへ入らず、その wheel が同梱する別の OpenSSL も配布されません。

PyProj もロックと同じ版の検証済みソースからビルドし、Alpine の PROJ に動的リンクします。座標変換は既定でネットワークを使わず、システムの `/usr/share/proj` にある座標参照系データを使用します。

API イメージには `pyproject.toml` の実行時依存とその推移依存だけを `requirements-lock.txt` の版で収録します。テスト・静的解析用の依存はイメージに含めません。JSON Schema の依存である `rpds-py` もハッシュを照合したソースからビルドし、wheel 独自の GCC ランタイムは同梱しません。

承認済みの対象にデプロイした後、BFF の HTTPS オリジンと、テスト用テナントですでに保存済みの合成評価ラン ID を指定して、読み取り専用の受入チェックを実行できます。対象オリジンを確認し、発行元から取得した、そのランの参照権限だけを持つ短命の JWT を入力してください。トークンは非表示のプロンプト（非対話時は標準入力）で受け取り、結果 JSON には含めません。

```bash
.venv/bin/python -m tests.security.stamp_http_acceptance --origin "$GIS_BFF_ORIGIN" --run-id "$GIS_SYNTHETIC_RUN_ID"
```

合格条件は `/readyz` が PostGIS を準備済みと報告し、同じランへの匿名参照が拒否され、JWT 付き参照では指定したランが返ることです。このチェックはランを作成せず、レスポンスの本文も出力しません。DB ログインが所定の Entra ID であること、デプロイ済みリビジョンが承認済みイメージであること、Key Vault／Ledger／Fabric の受入は別途確認してください。

切り替え前に、合格したリリース CI のコミットと API／BFF のイメージダイジェストを照合し、現在のリビジョンとダイジェストを記録します。新リビジョンで受入チェックに失敗した場合は、承認済みの旧リビジョンに戻し、同じチェックを再実行します。旧リビジョンと互換性が確認できない DB 移行を伴う場合は、イメージだけで切り戻さず、事前に検証済みの復旧手順に従ってください。

API の実行イメージは Alpine 上の Python 3.12 を使い、固定依存はビルド済みホイールからのみインストールします。インストール後、実行環境から `pip` と再導入用の `ensurepip` を削除します。BFF は Node.js の組み込みモジュールだけで動作するため、実行イメージに npm／Yarn は含めません。

**本番リリースは保留。** 既存環境の更新前に旧 API と生データのミラーを停止してください。移行 `006` は対象オブジェクトの所有者として、`psql "$GIS_ADMIN_DATABASE_URL" -X --single-transaction -v ON_ERROR_STOP=1 -f db/migrations/006_release_safety.sql` のように適用します。`BYPASSRLS` は不要ですが、旧ログイン `gis_app_user` が存在する場合はその変更権限も必要です。

移行 `006` は単一の SQL 文なので、明示的なトランザクションなしでも途中まで適用されることはありません。旧 DB 内鍵が残っていると `LEGACY_PII_REQUIRES_MIGRATION` で停止し、鍵と RLS 設定を保持します。`ON_ERROR_STOP=1` を指定しないと、SQL エラーがあっても `psql` が終了コード `0` を返すことがあります。失敗後に後続の移行を実行しないでください。旧バックアップの廃止と信頼できる原本からの再取込、実 Azure Key Vault／Ledger／Fabric の検証はリリース前に別途必要です。

### PII 鍵管理と消去

`GIS_PII_KEY_DIRECTORY` は、プロセス専用の権限 `0700` を持つ絶対パスにします。本番の PII 保存・復号・消去には `GIS_PII_KEY_VAULT_KEY_ID`（`https://<vault>.vault.azure.net/keys/<name>/<version>`）を指定します。非エクスポートの RSA 鍵（HSM 保護を推奨）を用い、アプリのマネージド ID に対象鍵だけの `Key Vault Crypto Service Encryption User` を付与します。ユーザー割り当て ID を使う場合は `GIS_PII_MANAGED_IDENTITY_CLIENT_ID` も指定します。スタンプごとに鍵とボリュームを分離します。Vault や鍵設定の異常時に本番で平文鍵へフォールバックしません。

スタンプの Bicep は Standard Vault を作成するだけで、鍵・鍵ボリューム・PII 専用 ID・データプレーン権限は構成しません。HSM 保護の `RSA-HSM` を採用する場合は Premium Vault を別途用意してください。PII 処理には Web／ACR 用や PostgreSQL 用の ID を再利用せず、専用 ID を必要なワークロードにだけ割り当てます。ロールのスコープは Vault 全体ではなく対象鍵リソースとし、`Key Vault Secrets User` は PII 処理には不要です。別途管理するアプリ設定・マウントが再プロビジョニングで消えないことを、切り替え前に確認してください。

以前のテンプレートが共用 ID に作成した Vault スコープの `Key Vault Secrets User` と `Key Vault Crypto Service Encryption User` は、[増分デプロイ](https://learn.microsoft.com/azure/azure-resource-manager/templates/deployment-modes#incremental-mode)で自動削除されません。既存環境では先に現行の鍵と版を維持したまま専用 ID で合成データのラップ・アンラップを確認し、依存処理を切り替えます。その後、対象 Vault・共用 ID のプリンシパル・ロールが一致する旧割り当てを ID で特定して個別に廃止し、継承分を含めて共用 ID に Vault のデータアクセスが残っていないことを確認します。この切り替えで鍵や鍵エンベロープを削除しないでください。

マネージド鍵の運用では `GIS_PII_KEY_VOLUME_ID` も必須です。初回設定または既存環境の更新時に、実際にマウントされた鍵ボリュームを確認し、スタンプごとに異なる UUID を小文字32桁の16進数（ハイフンなし）で設定します。その値と改行だけを `GIS_PII_KEY_DIRECTORY` 直下の `.gis-pii-volume-id`（権限 `0600`）に一度だけ記録します。ディレクトリとマーカーは実行プロセスの UID が所有し、API・取込・鍵移行は同じ UID と設定を使います。実行時にマーカーを自動作成しません。マウント障害時に空ディレクトリへマーカーを再作成したり、別ボリュームへコピーしたりしないでください。

区画ごとのデータ鍵は `RSA-OAEP-256` でラップし、鍵の版とともに専用ボリュームにのみ保持します。DB は不透明な区画鍵 ID で参照し、鍵やエンベロープを保存しません。KEK をローテーションする場合は同じ Vault・鍵名の新しい版を設定し、古いエンベロープが残る間はその版の復号を維持します。

保存時は PostgreSQL が区画の登録文を受理してからエンベロープを永続化し、その後に DB を同期コミットします。登録文が拒否された場合は鍵ファイルを保存せず、Key Vault へのラップ要求も送りません。鍵の永続化に失敗した場合は登録をロールバックします。鍵の永続化後に障害が起きた場合は自動削除せず、正しい DB のコミット結果と鍵 ID を照合してから処理してください。

平文のファイル鍵から移行する場合は、API と取込処理を停止し、上記の設定を行って `python -m api.security.pii_keys wrap-existing` を単独で実行します。同じ鍵に戻ることを確認してから区画鍵ファイルを原子的に置き換えます。途中で止まっても変換済みファイルは再実行時にスキップされ、消去時は移行の一時ファイルも削除します。DB 内の旧鍵、バックアップ、ディスク上に残り得る旧平文ブロックは別途廃止が必要です。

消去は区画のエンベロープを削除するため、Key Vault 停止中でも実行でき、DB だけを復元しても区画鍵は戻りません。Key Vault の論理削除や purge protection を区画の消去には使いません。エンベロープや平文鍵のスナップショット・バックアップ・複製・復元可能な履歴が残る限り、不可逆な消去とは言えません。消去を保証するにはそれらを除外・廃止し、ボリュームの消失で区画データを復旧できない運用上の影響も事前に評価してください。

移行 `010` 以降は、鍵の削除より先に消去要求と監査行を PostgreSQL に確定します。要求受理後は未完了でも復号を `409 PII_ERASURE_PENDING` で拒否します。ボリュームが未確認の場合は鍵ファイルが見つからなくても消去完了とせず、`503 PII_UNAVAILABLE` を返します。消去記録のない区画で復号鍵が見つからない場合も `503` です。障害解消後、`PRIVACY_OFFICER` が同じ区画に `/v1/pii/shred` を再実行すると元の要求を使って完了します。`shred_request_audit_id IS NOT NULL AND shredded_at IS NULL` の行を滞留として監視してください。成功応答は要求の `request_audit_id` と完了の `audit_id` を区別します。

### Confidential Ledger 監査

移行 `009` 以降のレビュー・復号・消去要求・消去完了では、各監査行と送信待ち行を同じ DB トランザクションで保存します。API は Ledger を呼ばず、既存行の再送や旧 `ledger_receipt_id` の引き継ぎも行いません。`GET /v1/audit-logs` は `not_anchored`（移行前）、`pending`（送信待ち）、`submitted`（取引 ID 取得済み）、`verified`（受領証検証済み）を区別します。`ledger_transaction_id` は `verified` の行にのみ入り、取引 ID は受領証本体ではありません。

ワーカー `python -m jobs.anchor_audit_ledger` は API と別プロセスで実行します。専用の PostgreSQL ログインにだけ `gis_ledger_worker_role` を付与し、`GIS_LEDGER_DATABASE_URL` を設定します。Azure では専用のマネージド ID にプライベート Ledger のデータプレーン `Contributor` 権限を付与します。`GIS_LEDGER_ENDPOINT` に HTTPS オリジン、`GIS_LEDGER_SERVICE_CERTIFICATE` に別経路で確認したサービス証明書の PEM ファイル、ユーザー割り当て ID を使う場合は `GIS_LEDGER_MANAGED_IDENTITY_CLIENT_ID` を指定します。

起動前に、DB 所有者が HTTPS オリジンと証明書の DER 形式の SHA-256（小文字の16進64桁）を1件登録します。ダイジェストは `openssl x509 -in "$GIS_LEDGER_SERVICE_CERTIFICATE" -outform DER | openssl dgst -sha256` で確認できます。

```sql
INSERT INTO gis_audit.ledger_destination (endpoint, service_certificate_sha256)
VALUES ('https://<ledger>.confidential-ledger.azure.com', '<verified_der_sha256>');
```

ワーカーは送信・受領証取得の前に登録値を照合し、未登録や不一致の場合はキューを変更せず停止します。証明書をローテーションする場合は、新しい証明書を別経路で確認し、DB 側のダイジェストとワーカーの PEM を更新します。過去の受領証を再検証できるよう旧証明書も別途保管してください。送信済みの取引が参照するオリジンは変更できません。ワーカーは1回に最大50処理を行うため、受領証の読み込み期限を超えない間隔（例: 5秒）で再実行し、エラーと長期滞留を監視してください。

Ledger の `gis-audit-v1` コレクションには、監査行のソルト付き SHA-256（64桁の16進文字列）だけを送ります。ソルト、テナント、区画、実行者、理由、平文は送信しません。検証済みの受領証は DB に保存します。再検証時は独立して保管したサービス証明書を使い、UTC で `to_jsonb(監査行) - 'ledger_receipt_id'` と版・種別を含む JSONB 配列を再生成し、`009` のハッシュと照合してください。これは記録の照合であり、未送信行の欠落や監査全体の完全性までは保証しません。

受領証を取得・検証できない場合は、その行だけを保存済み取引 ID から再試行し、他の監査イベントは処理を続けます。Azure が書き込みを受理してから ID を DB に保存するまでに失敗した場合、同じコミットメントが重複する可能性があります。取引 ID があるのに受領証を取得・検証できない行が滞留したら、別の Ledger に再送せず、運用者が元の Ledger と照合してください。

### 審査と実行結果の確定

移行 `012` 以降、実行結果を承認・却下できるのは、同じテナント・実行ID・判定の審査行が実際に保存されたときだけです。API 用 DB ログインは既存の実行・審査行を直接更新できません。不整合な確定済み結果があると移行は失敗します。元の監査記録と照合し、安易に審査行を補わないでください。`012` は実行テーブルの書き換えと既存データの検査を行うため、メンテナンス時間を確保し、ファイル全体を1トランザクションで適用してください。`psql` で手動適用する場合は `--single-transaction -v ON_ERROR_STOP=1` を指定します。

移行 `013` は、比較取引と商圏メッシュの証跡を実行結果JSONから同じトランザクションで生成します。証跡の直接書き込みはできません。既存の証跡と実行結果が一致しなければ移行を中止し、行を自動修正しません。旧APIは証跡を直接書き込むため、切り替え時は旧APIを停止してから、移行を1トランザクションで適用し、新APIを起動してください。

移行 `014` では、審査を保存する際に、実行地域と参照した全データ版の利用権限をDBで再確認します。道路ネットワークを使う商圏では、人口メッシュと道路の両方が必要です。APIで最初に確認した後に権限が失効・取り消しされた場合も、審査・監査は保存されません。

移行 `018` では、評価・商圏計算の結果を保存または再実行する際にも、DB が参照版の利用権限を確認し、保存トランザクション中は該当の権限行をロックします。保存より先に権限が取り消された場合、結果も証跡も保存・返却しません。

移行 `019` では、アプリ用・運用用 DB ログインによる保存済みの結果と証跡の読み取りにも、参照した全データ版の利用権限を適用します。権限が失効した場合や、旧結果に権限判定に必要な実行地域・参照版が記録されていない場合は参照できませんが、履歴は削除されません。エクスポートには引き続き承認と別途エクスポート権限が必要です。

移行 `022` 以降、非同期ジョブの完了はリース期限に達した時点で拒否されます。最初の確認後、更新前に期限に達した場合も、DB は空の結果ではなく `JOB_LEASE_EXPIRED` を返し、完了結果を保存しません。

### 比較取引・用途地域・商圏データの取込と凍結

比較取引は `is_frozen = FALSE` の版に取込用ロールで登録し、検証が済んだら版を凍結します。移行 `011` 以降、API 用 DB ログインは取引明細を読み取り専用とし、取込側でも凍結済みの版への追加・更新・削除や、版をまたぐ移動はできません。明細テーブルの `TRUNCATE` も拒否します。訂正は新しい版を作成してください。移行前に凍結した版の来歴は、この制約だけでは証明できません。

道路・人口メッシュも、ステージング台帳の有無にかかわらず凍結後は明細を変更できません。移行 `015` 以降、`PostGISDatasetStaging` は検証登録と同じトランザクションで版を封印するため、公開前でも明細・ハッシュ・登録テナントは変更できません。公開時の凍結と公開ポインターの切り戻しは従来どおりです。

移行 `015` は取り込み・公開ジョブを停止し、1トランザクションで適用してください。旧方式で登録済みの未凍結版は `legacy_unverified` として保持します。これらの版は公開できないため、新しいリリース ID で再取り込み・再検証してください。

移行 `016` は公開先と切り戻し先の両方が、同じテナント・種別で検証登録された凍結済みの版であることを DB で確認します。公開時は直前の版を保存し、切り戻し後はその参照を消去します。矛盾した既存ポインターがあれば移行を中止するため、対象テナントの公開記録と照合してください。移行は1トランザクションで適用します。利用権限は引き続き参照時に確認します。

移行 `017` は道路明細を `road_graph` 版、人口メッシュ明細を `estat_mesh` 版に限定し、既存明細も検査します。種別不一致が見つかったら、元データ・既存ランと照合し、旧版の保全方法を決めるまで適用を中止してください。正しいデータは新しいリリース ID で再取り込みし、凍結済みの版や実行履歴は自動修正しません。取込・公開を止めて1トランザクションで適用します。

移行 `020` 以降、アプリ用 DB ログインは人口・世帯数の元列を直接参照できません。商圏計算は利用権限を確認する DB 関数を経由し、秘匿セルを `NULL` として扱います。公開セルの実測ゼロや、凍結済みの原本は変更しません。切り替え時は旧 API を停止してから移行を適用し、新 API を起動します。

用途地域のポリゴンを取り込んだら、**版を凍結する前に** `SELECT gis_core.refresh_subdivided_zones('<release_id>');` を実行し、分割後の図形を確認してください。移行 `021` 以降は、凍結すると原本も分割結果も変更できません。移行時に既存の図形は再計算しません。凍結済みの版に修正が必要な場合は、新しいリリース ID で取り込み直してください。

### Fabric 向け集計スナップショット

この Bicep は Fabric の容量・ワークスペース・接続・ミラー項目を作成しません。ARM パラメーター `enableFabricMirroring` の既定値は `false` です。`DEPLOYMENT_STAMP` で `true` にしても `fabricMirroringRequested` が外部構成の意向を示すだけです。`fabricMirroringEnabled=false` はこのデプロイがミラーを有効にしないことを示し、既存のミラーを停止した証拠ではありません。`SHARED_RLS` はこの配信の対象外です。

外部構成では、承認済みの書き込み可能な専用 PostgreSQL プライマリと稼働中の Fabric 容量を指定します。[Microsoft の前提条件](https://learn.microsoft.com/fabric/mirroring/azure-database-postgresql-tutorial)に従って、サーバーのシステム割り当て ID を有効にしてプライマリにし、`wal_level=logical`、`azure_cdc`、ワーカー枠とネットワーク接続を確認します。このフラグは既存サーバーの ID や CDC 設定を変更しません。ユーザー割り当て ID だけでは [Fabric の要件](https://learn.microsoft.com/fabric/mirroring/azure-database-postgresql-limitations#network-and-connectivity-security)を満たしません。接続用 DB ログインは発行担当と分離し、複製に必要な権限と対象集計表の所有権だけを付与します。

DB 所有者は、専用の `DEPLOYMENT_STAMP` と同じテナント専用の配信先であることを確認し、`gis_core.fabric_snapshot_scope` に対象 `tenant_id` を1件登録します。発行担当の専用ログインには `gis_fabric_publisher_role` を付与します。このロールに生データの読み取り権限や、スナップショットへの直接書き込み権限はありません。

DB 所有者は、対象テナントの出力許可を確認したうえで、版・地域ごとの候補を事前に取得します。審査では、過去に公開した集計との差分から個別取引を推定できないかを確認してください。`k ≥ 10` やハッシュの一致だけでは、このリスクを排除できません。

```sql
BEGIN;
SET LOCAL app.current_tenant_id = '<tenant_id>';
SELECT cells, content_sha256 FROM gis_core.preview_fabric_sales_snapshot('<release_id>', '<region_code>');
COMMIT;

-- Only after disclosure review. Use the digest of the candidate that was actually reviewed.
INSERT INTO gis_core.fabric_snapshot_approval (tenant_id, release_id, region_code, content_sha256, review_reference)
VALUES ('<tenant_id>', '<release_id>', '<region_code>', '<reviewed_content_sha256>', '<review_reference>');
```

発行担当は `SELECT gis_core.materialize_fabric_sales_snapshot('<release_id>', '<region_code>');` を実行します。出力許可と承認の両方が必要です。集計結果が審査後に変わった場合は再審査が必要で、未承認・不一致の場合は行を公開しません。同じ区画の複数取引は先に平均し、区画を一票として集計します。同じ版・地域の再実行は、初回が0件でも再集計しません。承認を取り消しても、公開済みの行や OneLake 上のコピーは削除されません。既に行が入っている旧スナップショットは、新マイグレーションの制約を満たさないため、移行前に処理と配信先の確認が必要です。

Fabric で **Mirror all data** をオフにし、`gis_core.fabric_sales_snapshot` だけを選択します。リポジトリの SQL publication の存在だけでは、実際のミラー対象を証明できません。対象ミラーに対応する有効な publication 名を [Azure CDC の追跡対象](https://learn.microsoft.com/azure/postgresql/integration/concepts-fabric-mirroring#monitor)で確認し、同じソース DB に対して次の読み取り専用チェックを実行します。

```bash
psql -X -v fabric_publication="$TRACKED_PUBLICATION" -f infra/fabric/verify-onelake-publication.sql
```

このチェックとは別に Fabric の複製状態、承認済み集計との一致、SQL エンドポイントと OneLake の権限を確認してください。ソースの権限は継承されません。旧ミラーの停止や対象変更とは別に、既存のファイル・履歴・エクスポート・バックアップに残った生データの廃止を確認します。

---

## 3. 品質ゲート・検証スイート実行コマンド

```bash
# 1. Lean 4 形式証明ビルド、必須20定理と依存公理の検証
(cd formal && lake build && lake env lean VerifyProofs.lean && ! grep -rnw -E "sorry|admit|axiom" GisSpec/)

# 2. 静的解析・型検査・セキュリティ・SQL 構文検査 (Ruff, Pyright, Bandit, SQLFluff)
.venv/bin/ruff check api jobs routing migration tests infra
.venv/bin/pyright api jobs routing migration
.venv/bin/bandit -q -r api jobs routing migration
.venv/bin/sqlfluff lint db/migrations

# 3. Azure Bicep -> ARM JSON AST コンパイル & セキュリティ不変条件検証
.venv/bin/python infra/validate_infra.py

# 4. 空の廃棄可能な PostgreSQL 17／PostGIS を検証用に初期化
# GIS_ADMIN_DATABASE_URL と GIS_TEST_ISOLATED=1 を設定して実行
.venv/bin/python -m tests.security.postgis_fixture
# 同じ DB に専用のアプリ・プラットフォーム・Ledger ログインを作成し、
# GIS_TEST_DATABASE_URL、GIS_TEST_PLATFORM_DATABASE_URL、GIS_TEST_LEDGER_DATABASE_URL を設定
# pytest の BFF → Python API → PostGIS 検証には Node.js が必要
psql "$GIS_TEST_DATABASE_URL" -X -v ON_ERROR_STOP=1 -f db/tests/01_pgtap_gis_rls.sql
psql "$GIS_ADMIN_DATABASE_URL" -X -v ON_ERROR_STOP=1 -f db/tests/02_fabric_snapshot.sql
.venv/bin/pytest --cov=api --cov=jobs --cov=routing --cov=migration --cov-branch --cov-fail-under=85

# 5. Lean 4 × Python × SQLite のモデル差分 (10,000 シード)
.venv/bin/python tests/diff-harness/run_diff_10k.py --seeds 10000

# 6. デモ Web UI & BFF コントラクトテスト（PostGIS 経路は上記 pytest で検証）
node web/e2e/run_e2e_tests.mjs

# 7. 公式 TLC v1.8.0 の JAR を TLA_TOOLS_JAR に指定して開発時の証跡 JSON を生成
.venv/bin/python tests/security/run_quality_gates.py --output /tmp/gis-release-evidence.json

# リリース検証では Lean 対象の仕様と実装で証明率100%を要求する
.venv/bin/python tests/security/run_quality_gates.py --require-complete-formal-coverage --output /tmp/gis-release-evidence.json
```

品質ゲートは、検証コマンドを起動できない場合は `BLOCKED`、時間切れは `FAIL` と記録し、残りのゲートと証跡 JSON の出力を続けます。どちらの場合も終了コードは非ゼロです。PostGIS と Lean を含む pytest 全体の実行上限は10分です。この上限は性能ベンチマークの合格基準とは別です。
証跡スキーマ `3.7.0` の pytest `failed_tests` には失敗したテストのクラス名・名前・結果（`failure` または `error`）を記録します。空配列は失敗なし、`null` は JUnit を取得できなかったことを示します。失敗メッセージやトレースバックはこのフィールドに含めません。Azure 上の API の Entra DB 接続と発行元の実トークンによる認証は、ローカル合格とは別に `live_cloud_gates` の `azure_stamp_api_live_authentication` に記録します。
検証前後に、Git のコミットと作業ツリー（未追跡・非無視ファイルを含む）の SHA-256 を記録します。前後で変更を検出した場合は `FAIL`、取得できない場合は `BLOCKED` です。ローカル証跡は `local_worktree` として区別し、GitHub Actions では前後とも `GITHUB_SHA` のクリーンなチェックアウトでなければコミットの証跡として扱いません。比較対象に混ざらないよう、出力先はリポジトリ外に指定してください。
DB ゲートを実行する前に、4つの DSN が同じ PostgreSQL 17／PostGIS データベースを指し、アプリ・プラットフォーム・Ledger に各専用の非所有者ログインを使っていることを確認します。条件を満たさない場合は DB ゲートを実行せず、証跡に結果を記録します。これは接続の取り違えを検出するもので、DB が廃棄可能であることの証明ではありません。本番や共有 DB に対して `GIS_TEST_ISOLATED=1` を設定しないでください。
初期化時に、マイグレーション・合成シード・Fabric 設定を適用した順序と SHA-256 を同じトランザクションで記録します。品質ゲートと実 DB の pytest は、この記録が作業ツリーの SQL と一致する場合だけ実行します。手動で初期化した DB や入力が変わった DB は、記録を後付けせず、新しい廃棄可能な DB に作り直してください。
PostGIS のゲートは、BFF 経由で本番プロファイルの API に合成 RS256 トークンを送り、評価結果を実 PostGIS に保存できることを確認します。トークン未提示・対象外の `aud`・開発用 HS256 は拒否されなければなりません。この必須ケースの JUnit 結果を `live_bff_postgis_passed` に記録します。これは実発行元や Azure 上の DB 認証の確認とは別です。
Lean のゲートは必須20定理がコンパイル済み環境に存在することを確認し、定理ごとの依存公理を記録します。許可する公理は Lean 標準の `propext` と `Quot.sound` のみです。
別の必須ゲート `lean4_implementation_coverage` は、出荷する Python の AST から査定の件数判定、事例の採否と理由コード、商圏の公開集計式を抽出します。採用件数の判定は任意の件数、採否と理由コードは8つの比較結果の全256組み合わせについて、Lean の仕様と一致することを証明します。商圏は丸め済みの3つの排他的な人口値から得る5つの公開集計値が、包含排除と差分の恒等式を満たすことを証明します。別に、採用 ID と判定結果を実 Python 関数で少なくとも10,000件 Lean と照合し、2件・3件の両境界を含めます。必須20定理に対応する JUnit ケースの欠落・重複・スキップ・失敗、または Fabric SQL テストの失敗も不合格です。

`formal_release_gate` の分母はファイル数ではなく、[Lean で仕様化できる振る舞いの台帳](tests/security/formal_release_coverage.py)です。査定・商圏の計算、認可、SQL の公開規則、状態遷移など、入力と結果を定義できるプロジェクト固有のルールを登録します。新しい対象ルールは証明が未実装でも登録し、分母に含めます。証跡は規則ごとの対象ソース・必要定理と、仕様・実装それぞれの証明済み数、未証明項目、割合を記録します。

仕様側は Lean で検査済みの定理、実装側は出荷ソースに結び付いた精緻化の証明だけを数えます。部分証明は、成立した範囲に対応する独立した項目だけに加算します。有限モデル検査、テスト合格、モデル側だけの定理は実装の証明になりません。外部サービスの稼働、言語やライブラリ自体の正しさ、通信、UI の描画、説明文は分母に入れず、必要な実機確認は別ゲートで行います。両方100%でなければ、リリース検証コマンドと GitHub Actions の PR・`main`・タグの各実行は失敗します。ドラフト PR でもタグを作らず検証できます。GitHub のタグ作成や手動リリース自体を制限する設定ではありません。

Fabric の[公開範囲確認スクリプト](infra/fabric/verify-onelake-publication.sql)は、指定した publication がスキーマ単位・全テーブルの公開でなく、対象の集計表1つだけを明示公開するときに限り合格することを Lean で証明します。`lean4_fabric_publication_scope` は同じ判定規則から SQL と psql 命令を含む全スクリプトを生成し、運用ファイルとバイト単位で照合します。証明はカタログの意味と PostgreSQL／psql の実行規則を前提とし、Fabric が実際にその publication を使うことは証明しません。
`lean4_fabric_materialization` は [SQL マイグレーション `008`](db/migrations/008_fabric_snapshot_materialization.sql) を照合します。同一区分で異なる筆が10件未満の集計は開示せず、新規公開ではエクスポート利用権があり、承認した集計と候補のダイジェストが一致することを要求します。再試行は既存件数だけを返します。

[人口メッシュのマイグレーション `020`](db/migrations/020_mesh_count_visibility.sql)も、`lean4_mesh_count_visibility` で全 SQL を照合します。集計版・地域・利用権が一致する行だけを返し、秘匿セルの人口と世帯数を `NULL` にし、公開セルの `0` を保持することを証明します。アプリロールへ再付与する列に秘匿対象が含まれないことも検証します。利用権関数と PostgreSQL の権限評価は別の境界で、別経路から継承した権限まで保証するものではありません。

ジョブ完了は Python のインメモリ処理と [SQL マイグレーション `022`](db/migrations/022_job_completion_deadline.sql) の両方を検証します。実コードに結び付いた証明は、実行中のジョブで試行トークンが一致し、締切より前の場合だけ結果を保存できることを示します。SQL は事前確認と更新時の両方で期限を確認し、更新行が返らなければ失敗します。この証明は PostgreSQL のロック・実行規則と、比較可能な時刻を前提とします。
ジョブ登録の再試行はテナントと冪等キーの組で分離し、同じジョブ種別とペイロードの場合だけ既存の結果を返します。インメモリ処理は正規化 JSON のダイジェストを、PostgreSQL は JSONB の等価性を使います。証明は各比較の結果をそのまま扱い、両表現が全入力で同じ等価関係を持つとは仮定しません。

Oracle 空間データの取り込みは、許可 SRID と検証条件から隔離理由を決める順序、および合格・隔離したレコードを分ける処理を出荷コードと照合します。CRS 変換・ジオメトリの修復・数値比較そのものは、変換ライブラリや実数値計算の境界に残します。

認証では、検証済み JWT の発行者・対象・有効期間、テナントと主体の必須性、ヘッダー等と署名済み属性の不一致を確認する処理を証明します。テナント必須のデモ経路も対象です。公開ワークフローでは、検証済み版だけの公開、凍結後の変更と種別移動の禁止、テナント・データ種別ごとの公開ポインターと一度限りのロールバックを、移行 SQL とワーカー実装に結び付けます。

RLS は空間データ・人口メッシュ・保存済み分析と証跡について、テナント・有効な地域利用権・凍結済み版を検証します。タイルはズーム上限を、審査は DB セッションに結び付いた有資格審査者と実際の作成者の分離を確認します。消去は意図の記録、区画鍵とその一時ファイルの削除、確定前の同期、保留中の復号拒否と価格の不変性を対象とします。バックアップ・別ボリュームや稼働中の Key Vault はこの証明に含めません。

商圏の実データ経路とデモ格子経路では、道路の方向と時間制約、人口按分、秘匿セルの寄与、丸め後の包含排除、追加人口の上限を検証します。負の人口や、追加人口が候補人口を超える結果は拒否します。最短経路、ジオメトリの面積・距離、浮動小数点処理そのものは証明対象外です。

査定の追加証明は、基準日と情報締切、採用条件、表示距離を丸める前の PostGIS の検索半径判定、価格計算と説明追加時の価格不変性を実装に結び付けます。型変換・浮動小数点・丸めと PostGIS の数値処理は、それぞれ言語・ライブラリの意味を前提とします。[PDD Kit の対応表](https://github.com/githubnext/pdd-kit/blob/dfd6009c5163c6982624a3f9fed40a748c59e806/packages/core/docs/proof-backends.md)のバックエンドでも Python／PostgreSQL の直接証明には対応していないため、このプロジェクトでは出荷コードから抽出・照合した Lean の証明を用います。

デプロイの証明は Bicep をローカルでコンパイルした ARM を読み、分離モードの既定値と排他的選択、ネットワーク設定、DB の条件付き作成と出力、Fabric の外部構成意向を検証します。Azure のプロバイダーが設定を適用することや、実際の通信経路の疎通は別途確認します。

API の証明は OpenAPI と実際のルート、BFF の転送、PostGIS／デモの入力条件、エラーのステータス・本文を照合します。JSON の成功応答は送信するバイト列を対応する OpenAPI スキーマで検証し、不適合なら本文を返さず `500 RESPONSE_CONTRACT_VIOLATION` を返します。Lean はスキーマの選択と検証済み本文だけを送信する分岐を検査します。JSON の解析・直列化と JSON Schema バリデーター自体の正しさは外部ライブラリの前提です。ベクタータイルは JSON と異なり、バイナリのメディア型とキャッシュ制御を照合します。
TLC は JAR の作業用コピーを固定の SHA-256 と照合し、一致したコピーだけを実行します。不一致の場合は Java を起動せず、TLA+ ゲートを `FAIL` とします。
`GisWorkflow.cfg` の末尾の `INVARIANTS` には、公開版の一意性、ジョブのフェンシング、審査の職務分掌に対応する3項目を指定します。ゲートは実行する設定の一覧を照合し、欠落や変更があれば `FAIL` とします。

性能測定はデモではなく、合成データの PostGIS と認証済み評価 API を使用します。`tests.security.postgis_fixture` で初期化した廃棄可能な DB のアプリ用 DSN を `DATABASE_URL`、同じ DB の初期化用 DSN を `GIS_ADMIN_DATABASE_URL` に指定します。`GIS_TEST_ISOLATED=1` とテスト専用の `GIS_JWT_HS256_SECRET`（32バイト以上）を設定して `PYTHONPATH=. .venv/bin/python tests/integration/benchmark_postgis_http.py --environment <測定環境の識別子>` を実行します。各モードとも20件のウォームアップ後に200件を並列度8で測定します。p95 は応答本文を受け取るまでの時間で、応答内容と保存結果の照合は含めません。成功件数/秒とエラー率も記録します。

両 DSN が同じ DB を指し、アプリ用接続が非所有者であることと、適用済み SQL の記録が作業ツリーと一致することを測定前後に確認します。記録全体の SHA-256 をレポートに残します。照合の有無が異なるレポートは比較できませんが、マイグレーションの変更前後を比較する場合は、それぞれの作業ツリーで初期化した別の DB を使えます。

両モードで、アプリ接続に適用された PostgreSQL のプランナー、JIT、対象のメモリ・並列実行設定を測定前後に照合します。`query_settings` として比較条件に記録し、異なる設定や未記録の旧レポートとの比較は拒否します。

既定の `--workload replay`（`replay_v3`）は、最初に保存した1件と一致する応答を成功として数えます。`--workload create`（`create_v2`）は毎回異なる冪等キーを送り、期待どおりの評価結果が個別のランとして保存され、比較取引の証跡テーブルも応答内容と一致する場合だけ成功として数えます。新規作成では、その都度シード直後の廃棄可能な DB を使ってください。ベンチマークはランを削除せず、対象テナントに既存ランが見える DB では新規作成モードを開始しません。

`create_v2` は、同期スタンバイのないローカル DB で `fsync`・`full_page_writes` が有効、`synchronous_commit` が `on` または `local`、保存先の2テーブルが WAL 記録ありの場合だけ測定します。書き込み設定をアプリ接続で測定前後に照合し、基準値との比較条件にも含めます。設定を記録していない `create_v1` とは比較できません。

`--baseline` で単発比較できるのは、ワークロード・実 DB の評価入力ハッシュ・リクエスト・測定環境が一致し、全200件が成功して p95 が正の有限値である JSON だけです。リプレイと新規作成の基準値は混用できません。測定前後で評価入力や対象ソースが変わった場合、またはリプレイ対象の保存済みランが変わった場合は結果を出しません。p95 が10%を超えて悪化した場合の単発警告は、再現性の確認を促すものです。
単発・反復比較とも、リプレイでは照合済みのラン ID、新規作成では測定開始時の既存ランが0件で、保存を照合できた件数が測定件数と一致することをレポート上で確認します。

反復比較は、同じ条件で基準側と候補側を各3回以上、同数ずつ別プロセスで測定します。可能な限り実行順を交互にし、並行実行は避けてください。両グループ間で測定 ID の重複は認めず、各グループ内で API・経路処理・マイグレーション・依存定義・測定スクリプトのソースハッシュが一致する必要があります。測定 ID とソースハッシュがない旧レポートは反復比較に使用できません。

```shell
.venv/bin/python tests/integration/compare_postgis_benchmarks.py --baseline base-{1,2,3}.json --candidate candidate-{1,2,3}.json
```

候補側の全 p95 が基準側の全 p95 に対して10%超悪化なら `REVIEW`（終了コード2）、全比較で10%以内なら `WITHIN_THRESHOLD`（0）、判定が分かれれば `INCONCLUSIVE`（3）です。不適格な測定データは拒否します（1）。これは実測範囲の比較であり、統計的な有意差や本番容量、実データでの推定精度を保証しません。

---

## 4. ライセンス

本リポジトリは [MIT License](LICENSE) の下で公開されています。
