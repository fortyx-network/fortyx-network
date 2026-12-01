# FORTYX ダッシュボード / エクスプローラ backend Rust 移植レポート

- 実施日: 2026-11-28〜29（JST）
- 対象: pm2 `fortyx-dashboard`（Python `fortress.network ... explorer`, :8765）と pm2 `fortyx-explorer`（Python `fortress.explorer_service`, :8770）の Rust 化
- 結果: **移植・パリティ検証・本番切替・実経路検証すべて完了**。バリデータ（fortyx-node0..3）は無再起動、公開プロキシ（fortyx-public-proxy）には一切触れていない（並行タスクが担当し切替済み）。
- 作業場所: `~/workspace/fortyx/rust-port/`（クレート `fortress-ui-services`）。VPS 配置先: `~/fortyx/rust-ui/`

| バイナリ | sha256 | 稼働メモリ (Python 比) |
|---|---|---|
| fortress-dashboard | `4b8bec02111567bc48366cfb9c5b570a4286f255b06f5b9d6c1bea4b0d967842` | 25.8 MB（46.6 MB） |
| fortress-explorer | `e34b6cd12112aa7cdbe47f9de50e55b92efb3beaef27a920494911423471ce80` | 8.4 MB（36.0 MB） |

---

## 1. 抽出した仕様（Python ソース精読結果）

精読したソース: `dashboard.py`（908行）, `dashboard_light.py`, `light_chain.py`, `explorer_service.py`（947行）, `fyx_gateway.py`, `net_guard.py`, `network.py`（explorer アクション）, `parallel.py`, `sharding.py`, `amm.py`, `production_check.py`, `crypto_router.py`, `interop.py`, `commitments.py`, `core.py`, `crypto.py`, `chain_store.py`, `delegated_staking.py`。

### 共通基盤
- canonical JSON = `json.dumps(sort_keys, separators=(",",":"), ensure_ascii, allow_nan=False)`、digest = SHA3-256(canonical) hex、アドレス = `"fort1" + sha3_256(algorithm+":" ‖ raw_pubkey)[:40]`。これらは既存 Rust 資産 `fortress-core`（`json::canonical/digest`, `crypto::address`）とバイト互換であることを既存の差分テスト資産が保証しており、そのまま再利用した。
- KV ストア（`chain.kv.sqlite3`）が権威。`chain.json` のフィンガープリント（`chain_json_sha3` meta と実ファイルの SHA3-256）が異なる場合のみ chain.json（外部手術）が勝つ。`fortress_core::store::load_chain_dir` が同一規則の Rust 実装。
- Merkle: leaf = SHA3-256(`FORTRESS-MERKLE/LEAF/V1\0` + canonical(value))、parent = SHA3-256(`FORTRESS-MERKLE/NODE/V1\0` + L + R)、奇数レベルは末尾複製、空 root は固定値。包含証明の形状 `{index, size, siblings[]}` と末尾自己ハッシュ検査まで移植（`src/merkle.rs`）。
- net_guard: IP 単位トークンバケット 300/s・バースト 600、ペイロード上限 16,000,000 bytes、JSON 深度上限 64、環境変数 `FORTYX_NET_*`、Reject 文言（"rate limit exceeded for peer" 等）まで一致（`src/guard.rs`）。
- HTTP 層: Python `BaseHTTPRequestHandler`（HTTP/1.0、リクエスト毎に接続終了、Server/Date ヘッダ、共通セキュリティヘッダ群）を再現する自前実装（`src/httpx.rs`）。CSP はサービス毎に異なる（ダッシュボードのみ WalletConnect の wss/https を connect-src に許可）。

### エクスプローラ（`fortress.explorer_service`）
- データ源選択: network home（`network.json` あり）では全ノード KV の勝者ヘッド（最も複製されたヘッド→最高高度）を採用し `source_mode="network"`。単一 home では `single`。
- SQLite インデックス（既定 `<home>/explorer-index.sqlite3`、Python と同一スキーマ）: genesis 変化 / 高度後退 / tip ハッシュ不一致で再構築、それ以外は増分。リフレッシャが定期更新し、API はインデックス＋スナップショット状態から応答。
- ルート: 静的 9 リソース（`fortress/ui/explorer/` 配下＋共有アセット）、`/api/health, /api/stats, /api/blocks, /api/block/<h|hash>, /api/txs（kind/address フィルタ）, /api/tx/<hash>, /api/address/<addr>（EVM 0x 形式も）, /api/validators, /api/bridge, /api/stark-pool, /api/pool, /api/evm, /api/search`。
- 書込メソッドは全て 405 `{"error":"explorer is read-only"}`。応答上限 4,000,000 bytes（超過は 500 `{"error":"response too large"}`）。brief block の `timestamp`/`proposer` は null。証明書情報: dict 型は (precommits 数, mode)、list 型は (要素数, "signed-quorum")。
- エクスプローラは再生検証をしない（KV ローダの連携チェックと state root 照合のみ）点も Python と同一。

### ダッシュボード（`fortress.dashboard` + `fortress.network explorer`）
- 起動配線: `Dashboard(home/"node0", network_base_port=18711, network_count=4, transport_home=home（mtls 時）, consensus_mode=network.json の "consensus"（="bft-lab"）)`。本番 home は KV 方式のため Python では `LightChainCache` が使われる。Rust 版は「KV ロード→ `fortress_core::core::verify_chain` による全再生検証→勝者ヘッド採用」を stat マーカーでキャッシュする等価実装（検証できない台帳は一切出さない fail-closed は同一。エラー時の 503 本文「検証できる台帳がありません。ノードを起動するか台帳を確認してください。」と汎用 503「台帳の読み取り・検証に失敗しました」+ 型名も再現）。
- GET ルート: 静的 12 リソース、`/api/p2p/status`（台帳なしでも応答。`<home>/p2p_status.json` を厳格スキーマで浄化、無効/欠落時は source "none" の正直なデフォルト、有効時は source を "node" に強制、65,536 bytes 上限）、`/api/readiness`（`production_check.report()`、home 引数なし＝ local_checks 空・NO-GO 固定）、`/api/compatibility`（静的長文を原文どおり複写）、`/api/auto`（crypto_router: 全 purpose で ML-DSA-65 選択、compact_proof_plan の policy_hash まで再現；configured_executor は env `FORTRESS_EXEC_WORKERS`/`FORTRESS_EXEC_BACKEND`）、`/api/overview`、`/api/status`、`/api/nodes`、`/api/health`、`/api/blocks`、`/api/block/<h|hash>`、`/api/transactions`、`/api/tx/<hash>`（包含証明＋検証結果＋raw）、`/api/account/<addr>`、`/api/wallet/history/<addr>`（最新 50 件）、`/api/staking`、`/api/staking/<addr>`、`/api/amm`、`/api/amm/quote`（定数積 997/1000、手数料 30bps、価格は float 除算）、`/api/agents`、`/api/contracts`、`/api/contract/<addr>`、`/api/shards`（`partition` = SHA3-256(アドレス) 先頭 8 bytes big-endian mod 4、`partition_roots` は fortress-core の同名実装を再利用）、`/api/parallel`・`/api/parallel/<h>`（`execution_plan` の state=None 契約を完全移植。EVM フラグブロックの逐次計画分岐含む）、`/api/interop`（SUPPORT_PLAN 原文）、`/api/proof/<h>/<idx>`、`/api/search`、ハンドラ直轄の `/api/services` と `/api/wallet/derive`（Ed25519 demo のみ、アルゴリズム名 `"ed25519-demo"`）。
- overview の quorum = (4×2)//3+1 = 3、condition 判定（single/quorum_observed/offline/degraded）、peers は mTLS `/status`（0.35s 相当の短いタイムアウト、応答 16,384 bytes 上限、genesis 照合）で取得。
- POST（本番は gateway 有効）: Host = `127.0.0.1:<port>`、Origin = `http://127.0.0.1:<port>`、Content-Type = `application/json` のいずれか不一致で 403、Transfer-Encoding は 400、Content-Length 1..120,000 以外は 413、厳格 JSON（重複キー・float・非有限数を拒否）、本文は `{"tx": {...}}`（submit）か `{"address": ...}`（claim）の完全一致以外 404。`X-Fyx-Public-Client-IP` は loopback 呼び出し時のみ受理。
- Gateway（`fyx_gateway.DevnetGateway`）: 起動条件（native_symbol=FYX、consensus=bft-lab、transport=mtls、非暗号化キー）を検証。submit は「検証済みチェーン同期→ `admission::precheck_tx` → `core::apply_tx` ドライラン → BFT finalize」の順で、許可 kind は 9 種のみ（transfer, delegate, undelegate, withdraw_delegated, claim_staking_rewards, stake, unstake, withdraw_stake, distribute_staking_rewards）。claim は FaucetQuota（同一 SQLite スキーマ `faucet_claims_v13.sqlite3`、アドレス 24h 窓、IP あたり 1 日 3 件、クールダウン 60s、不確実な結果は "manual-review" で保持）＋ faucet 署名者（`<home>/wallets/faucet.json`、アドレスが origin の initial_address と一致必須）、金額 10、slim-v2 では鍵登録 carriage 付き v2 tx を生成。
- Rust 実装では gateway の同期・admission・finalize・署名に **Rust ノード自身のモジュール**（`coordinator`, `admission`, `wallet`, `exec` 等を fortress-node と同じ `#[path]` マウント方式で再利用）を用い、Python の `network.finalize_bft` 等と同一のコード経路に揃えた。

## 2. パリティ検証（切替の前提条件）

VPS 上で Rust 版を代替ポート（ダッシュボード 8766 / エクスプローラ 8771、エクスプローラは検証用に別インデックス `/tmp/rust-explorer-index.sqlite3` を指定し本番インデックスと競合させない）で起動し、現行 Python 版へ同一リクエスト群を送って比較した（`tools/parity.py`：静的ファイルは SHA-256 バイト比較、JSON は意味比較＋揮発フィールド（sampled_at 等）マスク＋float 許容誤差、針は参照側サービスから動的取得、POST は非変更の負系パスのみ）。

- **エクスプローラ: 45/45 PASS**
- **ダッシュボード: 59/59 PASS**

検証中に見つけて修正した差異（いずれも Rust 側の実装ミスで、修正後に全通過）:
1. エクスプローラ `refresh()` の Mutex 再入デッドロック（db ロック保持中に meta_get が同じ Mutex を再取得）→ 取得順を修正。
2. ダッシュボード POST の Host 照合を `http://` 付き文字列と比較していた誤り → `127.0.0.1:<port>` と比較に修正。
3. `/api/wallet/derive` のアルゴリズム名を `"Ed25519"` としていた誤り → Python の定数 `"ed25519-demo"` に修正。
4. 共通 HTTP 層の Date ヘッダ生成バグ（ civil 変換の欠落で「Sat, 26 Jan 57」等になっていた）→ 正しい IMF-fixdate 生成に修正。
5. gateway エラー文に fortress_core::Reject の Display 接頭辞 "Reject: " が混入 → 生メッセージ（`.0`）を使用。
6. `consensus_mode` の取得元を network.json の `"consensus_mode"` キーと誤認 → Python 配線どおり `"consensus"` キーに修正。

## 3. 切替内容

- `~/fortyx/ecosystem.config.js` の 2 エントリの `script`/`args` のみを変更（name/cwd/env/autorestart 等は不変）。切替前のファイルは `~/fortyx/ecosystem.config.js.bak-pre-rust-ui-20261129` に保存。
  - fortyx-dashboard: script `/home/solbot/fortyx/rust-ui/fortress-dashboard`、args `--home ${HOME} --port 8765 --base-port 18711 --ui-dir ${APP}/fortress/ui --enable-devnet-services --enable-faucet`
  - fortyx-explorer: script `/home/solbot/fortyx/rust-ui/fortress-explorer`、args `--home ${HOME} --port 8770 --host 100.125.204.125 --ui-dir ${APP}/fortress/ui`
- `pm2 delete` → ecosystem から `--only fortyx-dashboard,fortyx-explorer` で起動 → `pm2 save` 済み。
- エクスプローラは Python が作った既存インデックス（同一スキーマ）を引き継ぎ、再構築なしで height 14 から継続した。
- バリデータ node0..3 の pid は切替前後で不変（1507187 / 1507188 / 1507185 / 1507186）。公開プロキシには触れていない。

## 4. ロールバック手順

Python 版の起動方法（切替前の ecosystem 定義そのもの）:
- fortyx-dashboard: script `/home/solbot/fortyx/venv/bin/python`、args `-m fortress.network --home /home/solbot/fortyx/home explorer --port 8765 --base-port 18711 --enable-devnet-services --enable-faucet`、cwd `/home/solbot/fortyx/app`、env `FORTYX_STARK_RUNNER=/home/solbot/fortyx/app/rust/fortress-stark/target/release/stark_runner`
- fortyx-explorer: script `/home/solbot/fortyx/venv/bin/python`、args `-m fortress.explorer_service --home /home/solbot/fortyx/home --port 8770 --host 100.125.204.125`、cwd `/home/solbot/fortyx/app`

手順:
```sh
cp ~/fortyx/ecosystem.config.js.bak-pre-rust-ui-20261129 ~/fortyx/ecosystem.config.js
pm2 delete fortyx-dashboard fortyx-explorer
pm2 start ~/fortyx/ecosystem.config.js --only fortyx-dashboard,fortyx-explorer
pm2 save
```
インデックス DB は同一スキーマのため Python 版がそのまま再利用できる（genesis/tip 照合も通過する）。台帳データ自体への変更はない。

## 5. 切替後の実経路検証

- 全ルート掃引（本番ポート 8765/8770 に対して parity ハーネスを自己参照で実行）: ダッシュボード 59/59、エクスプローラ 45/45 が正常応答。
- 静的ファイル: ダッシュボード `/` とエクスプローラ `/` の応答バイトがディスク上の現行 UI ファイルと SHA-256 一致。
- 公開プロキシ経由（127.0.0.1:8781/8782）でも両サービスの応答を確認（`/api/stats`, `/api/blocks` 等が Rust エクスプローラの形状で返る）。
- **gateway 実フロー**（Rust ダッシュボード :8765 に対して）:
  - faucet claim（新規 ML-DSA-65 アドレス宛）→ `{"height":15,"block_hash":"f4086016…","quorum_committed":true}`、残高 10 を `/api/account` で確認。
  - 署名済み transfer（1 単位、鍵登録 carriage 付き v2）submit → `{"height":16,"block_hash":"08613164…","quorum_committed":true}`、受取側残高 1 を確認。
  - 同一 tx の replay → 400 `{"error": "nonce mismatch / replay"}` で拒否。
  - エクスプローラの indexed_height も 16 へ追随。検証用ウォレット等の /tmp ファイルは削除済み（チェーンは height 14→16 に進行。これは従来の検証ラウンドと同じパターン）。

## 6. 残課題・既知の差異（正直な申告）

1. `/api/readiness` の `environment.python`: Rust 版は起動時に `python3` のバージョンを 1 回だけ探って Python 版が返していた値と一致させている。VPS から python3 が消えれば null になる（その時点でこのフィールド自体の意味は失われる）。
2. gateway の submit/claim 中にノード到達不能等のインフラ障害が起きた場合、Python は OSError 系を固定文言の 503 に振り分けるが、Rust 版は fortress の Reject として 400＋生メッセージを返す可能性がある。通常系・検証エラー系は全て一致を確認済みで、障害時の分類のみ差異があり得る。
3. `execution_plan` はダッシュボードが常に state なしで呼ぶ契約のみを実装した（FORTE コールグラフ walk を伴う state 付き経路はダッシュボードから到達不能。FORTE コンパイラには一切触れていない）。
4. HEAD 等の未対応メソッドは最小の 501 応答を返す（Python の BaseHTTPRequestHandler は HTML のエラーページを返す。本文バイトのみ差異）。
5. peers 取得のタイムアウトは Rust HTTP クライアント側の値に従う（Python は 0.35s/ピア）。応答内容は一致し、差異は「応答しないピアがいた場合の待ち時間」だけ。
6. 観察事項（本タスク対象外）: 公開プロキシの 8782 番で `/api/health` を引くとエクスプローラではなくダッシュボードの health が返る。プロキシ側のルーティング仕様と思われ、本切替前後で変えていない。プロキシ担当タスク側での確認を推奨。
7. ダッシュボードの検証キャッシュは Python の LightChainCache（チェックポイント＋ディスクインデックス）ではなく、stat マーカー変化時のみ全再生検証するインメモリ方式。受入規則（再生検証済み状態のみ提示）は同一で、現行規模（height 16）では再検証は瞬時。将来的にチェーンが巨大化した場合は増分検証方式への移行が望ましい。
