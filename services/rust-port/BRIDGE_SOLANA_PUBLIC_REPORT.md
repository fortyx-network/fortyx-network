# Solana ブリッジ公開化 実施報告書

- 日時: 2026-11-30（JST）
- 指示: オーナー指示 2026-11-30 08:23 JST「公開できるまで作って本番にいれて」
- 前提文書: `BRIDGE_SOLANA_PROD_REPORT.md` §4 の3前提（attestation 経路、公開リレーの許可リストへのブリッジ種別追加、公開用リレーサービス）をすべて実施
- 対象: Solana devnet ↔ 常駐 FORTYX devnet の公開ブリッジ（テスト資産のみ。mainnet・実資金は対象外）
- 結論: **公開経路での往復 E2E 完走。ブリッジは公開利用可能な状態で本番稼働中。**

---

## 1. FORTYX 側アテスター集合の実態（ステップ1）

常駐チェーンの内部ブリッジ（`bridge_mint` / `bridge_release`）が要求する attestation の検証規則を `fortress-core/src/bridge.rs` で確認した。

- attestation は `state["registry"]` のメンバー鍵による署名を、メッセージ `DOMAIN_BRIDGE + canonical{genesis, action, lock_id, amount, owner, dest_evm}` に対して検証し、必要数は BFT クォーラム `2n/3+1`。
- **registry は genesis でのみ生成される**（`staking.rs init_registry(validators)`、validator_id = {algorithm, public_key} の digest 先頭32文字）。**registry へメンバーを追加する tx 種別は存在しない**（TX_KINDS 32種に該当なし）。
- したがって「一時鍵／喪失鍵への交代」という問題は FORTYX 側には存在せず、**アテスター集合 = ジェネシスバリデータ4者（全員 ML-DSA-65）** が恒久的な答えになる。鍵は稼働中ノードの validator home に現存する。
- 実測照合（2026-11-30）: genesis の `validator_set` 公開鍵4件と `~/fortyx/home/node0..3/validator.json` が順序まで完全一致（sha256 先頭: ff1507511672db57 / 29c39be721775652 / 19ab5f726b14357f / 03caf96b18cc1a2f）。
- ローテーション経路は存在しないため、将来バリデータ鍵を替える場合はチェーン再 genesis が必要になる（制約として明記する。今回の作業では不要）。
- アテステーション生成サービスは起動時にこの照合を自己検証し、不一致なら起動を拒否する（fail-closed）。

## 2. 実装したサービス（ステップ2・3）

新規クレート `fortress-bridge-relay` v0.1.0（`~/workspace/fortyx/rust-port/bridge-relay/`、ソースは VPS `~/fortyx/app/rust-bridge-relay/` にも配置）。依存は fortress-core（app-v182-src）+ fortress-bridge-tools のみで、HTTP は std のみで実装した新規2バイナリ。

### 2.1 bridge-attester（pm2: fortyx-bridge-attester、127.0.0.1:18778）

- 4つの validator.json を**その場で読み込むだけ**（コピーしない・値はログに出さない）。起動時自己検証: genesis validator_set との完全一致、各鍵の署名/検証プローブ（ダミーロックでの実メッセージ形状）。
- `POST /attest {action: mint|release, lock_id, intent, burn_tx_signature?}` への署名は、以下の全ゲート通過時のみ:
  1. エクスプローラ API で見た常駐チェーンのロックが実在し、必要ステータス（mint="locked" / release="burned"）
  2. ロックの宛先が Solana ゲートウェイ EVM アドレス（`0xd8ea08d497e54b079bb007fac03b47e039221f0e`）
  3. オーナーの intent が fortress-core で署名検証済み（署名者 == ロック所有者、lock_id/金額/所有者がロックと一致、genesis 一致、宛先 mint が wFYX）
  4. release の場合は Solana バーンを独立検証（バーン tx が成功した bridge_burn 命令であること、一回限りの BurnRecord アカウントが lock_id/金額/所有者/バーナーを束縛すること）
  5. 金額上限内（下記）であること
- 返すのはクォーラム分ちょうど3件の attestation レコード。
- **監査ログ**: 全判断（署名・拒否とも）を `~/fortyx/bridge-service/attester/audit.jsonl` に追記。署名済み台帳 `signed.json` で (action, lock_id) ごとに出来高を1回だけ数えるため、再試行・リプレイで日次上限を二重消費しない（再署名自体は冪等に可能）。
- 設計判断: intent 検証は bridge-tools のウォレット層が ML-DSA で fail-closed になるため使わず、fortress-core の検証器で直接検証した（本番ウォレットの既定が ML-DSA-65 のため）。ECDSA ウォレットの intent は検証不能として明示的に拒否される（UI 側でも案内）。

### 2.2 bridge-relay（pm2: fortyx-bridge-relay、127.0.0.1:18777）

- 役割: intent 登録（`POST /intent`）、状態機械（15秒ポーリング）、未署名バーン tx の構築（`POST /burn-tx`）、バーン通知（`POST /burn-notify`）、状態照会（`GET /status`）。
- フロー（全ステップ「チェーン状態を見てから行動」する冪等設計）:
  - ロック "locked" → attester から mint attestation 取得 → 自分のリレー口座から `bridge_mint` をダッシュボード loopback の submit 経路へ投入
  - ロック "minted" → bridge-tools coordinator/relayer で Solana wFYX ミント（本番アテスター鍵セット 3-of-4、ATA 自動作成）
  - バーン発見（burn-notify ヒント、無ければ BurnRecord PDA の署名履歴スキャン）→ coordinator の burn package 検証（Solana アテスター閾値署名つき）
  - ロック "burned" → attester から release attestation 取得 → `bridge_release` 投入（チェーン仕様上、リリース送信者はロック所有者と別人でなければならないためリレー口座が送る。エスクローは常に所有者へ返る）
- **クラッシュ回復**: Solana ミント送信直後に落ちた場合に備え、processed-lock PDA が既に存在すれば再ミントせず元のミント署名を採用する回復経路を実装した（無いと AccountAlreadyInitialized で永久に詰まる）。
- 状態は `~/fortyx/bridge-service/relay/state.json` に原子的（tmp+rename）保存。
- リレー口座は専用の Ed25519 デモウォレット（`~/fortyx/bridge-service/keys/relay-wallet.json`、0600）。内部 tx の手数料（1 FYX/件）専用で、エスクロー資金には一切触れない構造。

### 2.3 上限と緊急停止

- 1回あたり上限: **100 FYX**（attester・relay・UI の三重に設定）
- 日次上限: **500 FYX**（UTC 日次。attester 側が内部レグ、relay 側が Solana レグを同じ枠で管理）
- 緊急停止: `~/fortyx/bridge-service/STOP` ファイルを置くと両サービスが即座に署名・中継・intent 受付を 503 で停止する（実地検証済み §5.4）。解除はファイル削除のみ。

## 3. 公開経路の変更点（ステップ4）

### 3.1 ダッシュボードバックエンド（fortress-dashboard）

- `ALLOWED_BROWSER_KINDS`: 9種 → **13種**（+ `bridge_lock`, `bridge_mint`, `bridge_burn`, `bridge_release`）。許可リスト入りは必要条件にすぎず、mint/release は tx 内のバリデータ attestation が引き続き必須。
- 新規モジュール `src/bridge.rs`（BridgeRelay クライアント）と3つの POST ルート `/api/bridge/intent|burn-tx|burn-notify` + GET `/api/bridge/status`。POST は ai/chat と同じ規律（Host/Origin/Content-Type 検査、chunked 拒否、本文上限、guard、厳密 JSON、**ルートごとの正確なキー集合**）で、loopback のリレーへ転送。POST は per-IP 6回/分に制限。
- 新バイナリ sha256: `3322a1dd9c7d502569fba32daac888ea59c203f18aad6e0d5a35b17bc18532d2`。旧バイナリは `~/fortyx/rust-ui/fortress-dashboard.bak-20261130-bridge` に保存。

### 3.2 公開プロキシ（fortyx-public-proxy）

- POST 3ルートを追加（ai/chat と同一ゲート: Worker 発行クライアント IP ヘッダ必須、JSON 検査、共有バースト制限、セマフォア、上流応答上限）。本文上限は intent 32,768 バイト（ML-DSA intent ≈13KB のため）、他2ルート 1,024 バイト。
- GET 許可リスト（Dashboard LITERALS）に `bridge/status` を追加。
- **既存防御の緩和は一切なし**（submit/faucet/ai の各ゲート、per-IP/全体レート、同一 tx 重複排除は不変）。
- 新バイナリ sha256: `853b0aacf9935843b38bacc5a45b8fd989781dcd0f5fe11bc0c85c0f6bea4602`。旧バイナリは `~/fortyx/public/fortyx-public-proxy.bak-20261130-bridge` に保存。

### 3.3 フロントエンド（`~/fortyx/app/fortress/ui/`、各ファイルに `.bak-20261130-bridge`）

- `index.html`: ブリッジ画面を説明のみのページから実働パネルに変更（ロックフォーム、進行状況トラッカー、ロックIDによる追跡再開、戻し操作ボタン群、上限と devnet 警告の表示）。
- `fyx_wallet_v13.js`: `window.FORTYXBridge` を追加（`getActive` / `signAndSend` / `signIntent`）。signIntent はロック tx が使う nonce から lock_id を導出し、intent に署名する（ECDSA 口座は理由つきで拒否）。
- `dashboard.js`: ブリッジ画面ロジックを追加（intent 署名 → bridge_lock → intent 登録 → 10秒間隔の状態ポーリング表示。Solana バーンは wallet-standard の `solana:signAndSendTransaction` にリレー製の未署名 tx バイト列を渡す方式。対応ウォレットが無い場合は理由を表示）。
- `i18n.js`: 「外部ブリッジ未提供」という旧文言を4言語とも実態に合わせて更新し、パネル文言 `brg.001`〜`brg.011` を ja/en/zh/ko で追加。
- 静的ファイルはリクエストごとに読まれるため、この変更に再起動は不要。

### 3.4 デプロイと再起動の範囲

- 新規 pm2 アプリ2件を追加（fortyx-bridge-attester / fortyx-bridge-relay、`pm2 save` 済み）。
- 再起動したのは **fortyx-dashboard と fortyx-public-proxy のみ**（対象バイナリの差し替えに伴うもの。プロキシ再起動中は公開経路が数秒止まる）。バリデータ node0-3、explorer、EVM RPC、AI serve、guardian、tunnel は無再起動。チェーン設定ファイルの変更なし。
- バイナリ: attester `6a2502b124ec88d4674c4020431ab0ab364f99856aa5f16f7e5e3f9a1328bdee`、relay `11a60096de6911fcfcc455e4489b18f00702a19c4a5a9076b0e39f25a219c87c`（回復経路つき最終版）。配置先は `~/fortyx/bin-tools/`。
- リレー口座への初期資金: faucet が IP クールダウン（24h）に当たったため、ブリッジ用デモ口座から通常 transfer（公開 submit 経由、tx `0dabae8b127cb97846b0a116c2a8a290a08d31233c2a164bc8ffe5d5dd2d8589`、height 19）で 3 FYX を移した。

## 4. 公開経路 E2E の証跡（ステップ5）

公開 URL（workers.dev）経由のみで実施。裏口は使っていない（リレーの内部 tx も公開 submit と同一のダッシュボードゲートウェイを通る）。ドライバは正典 Python（app-v182-src）で intent 署名・slim-v2 tx を構築し、Solana バーンは公開 `/api/bridge/burn-tx` が返した未署名 tx をユーザー鍵で署名して送信し、`/api/bridge/burn-notify` で通知した（ブラウザの実フローと同一経路）。

### 4.1 往復（3 FYX）

| ステップ | 証跡 |
|---|---|
| ロックID | `2f9e0de66be5772a1a49b080dae22fb64e6b4fd009e69d29be7844cf09049df7` |
| intent 登録 | POST /api/bridge/intent → 200 |
| bridge_lock（公開 submit） | tx `3d916a7d4af372cbaa24511504036dd4bc09c57476727b63dd9f1e36316eac1b`、height 20 |
| mint attestation | attester 監査ログ 2026-11-30 08:58:39 JST に signed 記録（3-of-4） |
| bridge_mint（リレー投入） | tx `f9d80e8bc416f5c16b34641ec477bf5b2cb4617ab0b731422606cd997248ddac`、height 21 |
| Solana wFYX ミント | tx `26pTeZ99ZwTRyQAq3xfZjZGy7xBz4dz9H1njr8QM7a1pZE5RBK72LduSC5ShPyDnwdE8oxaW8jStMans3jojZKMN`、ATA 残高 0 → 3 |
| Solana バーン | tx `4NbvMz4DfURS8sPtw4C5ACvLkWkxgCRJbbvuxSYPb8RSARj2LD6jnWmBvRem2XdNbcNh5bmceybT8PLjkPYmCQuh`、ATA 3 → 0 |
| bridge_burn（公開 submit） | tx `8ead03c15bfa133e0137c04c8e0df0114d3229608bebed6ff2ed90a3bedea9f5`、height 22 |
| release attestation | attester 監査ログ 2026-11-30 08:59:32 JST に signed 記録 |
| bridge_release（リレー投入） | tx `3eff78bf7f045bb7c118fa0894f6b3cbb83e70980ea778ed87ed7d8e6a09efa6`、height 23 |

整合: デモ口座残高 6 → 4 FYX（手数料2件分のみ減少、エスクロー3は全額返却）、エクスプローラ表示 escrow 0 / wrapped 0 / ロック状態 released、ATA 残高 0、リレーの `last_error` は null。

### 4.2 途中の障害と回復（実地で起きたこと）

- ロック送信時、トンネル経由の応答が切断された（tx 自体は着地済み）。サーバ側フローは無影響で継続し、状態照会で追跡を再開できた。
- ドライバ（クライアント側）が2回落ちたが、リレー側の状態機械は独立に完走した。
- リレー再起動については、バイナリ差し替え時の再起動と 09:01:45 JST の再起動の前後で状態ファイルと照会応答が無傷であることを確認した。ただし 09:01 の再起動はフロー完了後だったため、「ミント処理の真っ最中の再起動」は実地未検証。設計上は全ステップがチェーン状態からの再導出であり、最も危険な窓（Solana ミント送信直後）には processed-lock 回復経路を用意した（コードレビュー済み）。

### 4.3 重複・リプレイ拒否

- 元の mint ポリシー（実 attestation つき）を released 済みロックへ公開 submit で再送 → **400 "bridge lock is not in locked status (replay or wrong order)"**
- 元の release ポリシーを再送 → **400 "bridge lock is not in burned status (replay or wrong order)"**
- Solana 側ミントを CLI で再実行 → プログラムが **AccountAlreadyInitialized** で拒否（processed-lock PDA の一回限り性）
- attester へ released ロックの mint attestation を直接要求 → **409 "lock status is released, need locked"**。lock_id を改竄した intent → **422**（署名が lock_id を束縛）

### 4.4 緊急停止の実地検証

`STOP` ファイル設置中: attester/relay の health が `stopped: true`、/attest と /intent が 503 "bridge is stopped by the emergency switch" を返すことを確認。削除で即時復旧。

## 5. 残課題と運用上の注意

1. **リレー口座の手数料残高**: 現在 1 FYX（3 − 2件分）。ブリッジ1往復ごとに2 FYX 消費する。faucet の per-address 日次枠（10 FYX）で補充する運用が前提。残高が尽きると内部レグが止まる（資金はエスクローに安全に留まる。自動補充は未実装）。
2. **Solana 側の失敗時返金は未設計**（前段からの引き継ぎ）: ミントが Solana 側で失敗し続ける場合、資金はエスクローに留まり続ける。attester の日次上限到達時も同様。手動対応手順は未整備。
3. **エクスプローラのロック一覧は直近100件**が attester/relay の参照範囲。ロック総数が100を超えると古いロックが見えなくなる（当面の出来高では問題なし。要監視）。
4. **ブラウザの Solana バーン**は wallet-standard 対応ウォレット（Phantom 等の現行版）前提。未対応ウォレットでは理由を表示して止まる。実機ブラウザでの最終確認は未実施（E2E は同じ未署名 tx を鍵ファイルで署名して検証した）。
5. **attester の可用性**: 署名は validator home の鍵ファイルに依存する。鍵ローテーション経路が無い（§1）ため、バリデータ鍵の扱いは従来どおり厳重に。Solana 側アテスター鍵のバックアップ方針、BPF プログラムの upgrade authority 方針は前段同様に未決定。
6. **本番 Python ツリーは引き続き運用に使わない**（正典は app-v182-src / Rust ツール）。
7. ロールバック: ダッシュボード/プロキシは `.bak-20261130-bridge` を戻して該当 pm2 を再起動。UI は各 `.bak-20261130-bridge` を戻す（再起動不要）。ブリッジ全体の停止は STOP ファイルが最速。新規2サービスは pm2 delete で除去でき、チェーン側に痕跡は残らない（ロック中の資金がある場合は先に完走させること）。

## 6. 変更ファイル一覧

- 新規: `~/workspace/fortyx/rust-port/bridge-relay/`（クレート一式）、VPS `~/fortyx/bin-tools/bridge-{attester,relay}`、`~/fortyx/app/rust-bridge-relay/`（ソース配置）、`~/fortyx/bridge-service/keys/relay-wallet.json`（0600）、`~/fortyx/bridge-service/{attester,relay}/`（監査ログ・状態）
- 変更: `~/workspace/fortyx/rust-port/src/bin/fortress-dashboard.rs`（許可リスト+ルート）、`src/bridge.rs`（新規）、`proxy/src/main.rs`（3ルート+GET 1件）
- VPS UI: `index.html` / `dashboard.js` / `fyx_wallet_v13.js` / `i18n.js`（各 `.bak-20261130-bridge` あり）
- チェーン/バリデータ/コンセンサス: **変更なし**
