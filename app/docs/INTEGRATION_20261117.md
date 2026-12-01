# 統合作業レポート（Task N）— 2026-11-17

親エージェントの統合チェックリストを実施した記録。各項目について
実施／見送りと証拠を明記する。

## 1. dashboard.py の古い文言修正 — 実施

- `fortress/dashboard.py` の `/api/services` が返していた
  `'browser_wallet_algorithm': 'ed25519-demo only'` を
  `'ML-DSA-65 default with encrypted vault; Ed25519 dev legacy only'`
  に置換した。実態（ML-DSA-65 既定＋暗号化 Vault、Ed25519 は開発用
  レガシー）に基づく。JSON の形（キー・型）は不変。
- 証拠: 実サーバ（`make_server`）で `/api/services` を取得し、新文言と
  200 応答を確認した。

## 2. WalletConnect 配線 — 実施（有効化して出荷）

`docs/WALLET_CONNECT_20261117.md` の「統合時の配線手順」に従った。

- **(a) dashboard.py `RESOURCES`** に2行追加し、
  `/assets/wallet_connect.js` と `/assets/wallet_connect_wc.js` を
  配信対象にした。実サーバで両方とも 200 で取得できることを確認。
- **projectId（オーナー提供）**: オーナーが cloud.walletconnect.com で
  取得した projectId を、`wallet_connect.js` 内の単一設定ポイント
  （`CONFIG.walletConnectProjectId` の既定値）にのみ設定した。
  これはブラウザコードに同梱される前提の公開クライアント識別子であり、
  秘密鍵情報ではない。リポジトリ全体を検索し、この値が現れるのは
  当該1ファイルの1箇所だけであることを確認した（テストにも値は
  書いていない）。これにより WalletConnect は既定で**有効**として
  出荷される。WC バンドルが読み込めない環境では、従来どおり項目が
  「無効＋理由ラベル」で表示される graceful degradation が維持される。
- **CSP**: WC 有効化に伴い、同書の指示どおり `connect-src` に
  `wss://*.walletconnect.com https://*.walletconnect.com` を追加した
  （それ以外の指令は不変）。実サーバの応答ヘッダで確認済み。
- **(b) index.html**: `<head>` 内の既存スクリプト群の場所に
  `wallet_connect.js` → `wallet_connect_wc.js` の順で2行追加した
  （fortyx.js より前に実行され、接続モジュールが確実に利用可能）。
  CSP がインラインスクリプトを禁じるため、設定用インラインコードは
  置いていない（projectId は上記の CONFIG 既定値で供給される）。
- **(c) fortyx.js の `#eth-connect` ハンドラ差し替え**: 従来の
  `window.ethereum` アドレス読み取り専用実装を置換した。
  - クリック → `FORTYXWalletConnect.listWallets()` をモーダル
    （新規 `#eth-wallet-modal` 内 `#eth-wallet-list`）に描画。
    無効な項目（WC バンドル未読込時など）は理由ラベル付きで disabled。
  - 項目クリック → `connect(uuid)`。`subscribe(...)` で
    `#eth-connect-result` に接続先／アドレス／チェーン状態／残高を描画し、
    モジュールの `NATIVE_FYX_NOTE` と日本語の注意文（EVMサブ台帳
    chain 913702 専用・ネイティブ FYX は内蔵ウォレット）を常時併記する。
  - `wrong-network` 時は `#eth-switch-network` を表示して
    `ensureFortyxNetwork()` を呼び、`#eth-disconnect` で `disconnect()`。
    両ボタンは `#eth-connect-actions` 内に置き、未接続時は隠す。
  - index.html 側のパネル文言も実態（接続可能・913702 専用）に合わせて
    最小限更新し、モーダル用の最小 CSS（パレット変数使用）を
    fortyx.css 末尾に追加した。チーム K/M のサイドバー／モーションの
    作業は保持している。
- **未検証の正直な申告**: 実 WalletConnect セッション（リレー接続＋
  実モバイルウォレットでの承認）はこの環境では検証していない。
  検証範囲は、バンドルのロード、スタブアダプタ経由の接続フロー、
  実サーバでの配信・CSP まで。
- テスト側の追随: `scripts/test_wallet_connect.mjs` のシナリオ8は
  「既定 projectId が空」という旧前提だったため、ゲート検証は
  `configure({walletConnectProjectId: ''})` で明示的に空へ戻して
  維持し、新規シナリオ9で「出荷既定の projectId により、バンドル
  登録時点で WC 項目が有効になる」ことを追加検証した（全 33 件合格）。

## 3. セキュリティフック — 2件実施、1件は適用対象なし

`docs/SECURITY_HARDENING_20261117.md` のフック文書に従った。

- **dashboard.py の explorer Handler — 実施**: `make_server` 内で
  `guard = net_guard.from_env()` を生成し、`do_GET`／`do_POST` の
  先頭で `guard.check_request(...)`（Reject 時 429）、`do_POST` では
  本文パース前に `guard.check_payload(raw)` を呼ぶ形にした
  （network.serve の統合パターンと同一）。証拠: 実サーバで
  バースト上限を小さく設定し、200×3 の後に 429 が返ることを確認。
- **evm_consensus_rpc.py の Handler — 実施**: 文書の3行フックは現行
  コード（revm チーム編集後）にもそのまま適合した。`serve()` で
  `guard = net_guard.from_env()` を生成し、`do_POST` 先頭の
  `check_request`（Reject 時 `send_error(429)`）と、本文読み込み後の
  パース前 `check_payload(raw_body)` を追加した。証拠: ラボ本体を
  スタブに差し替えた実サーバで、通常の JSON-RPC 応答（eth_chainId）が
  返り、上限超過後に 429 になることを確認。
- **admission precheck（core.apply_tx の直接呼び出し側）— 適用対象なし**:
  文書が示す1行フック `admission.precheck_tx(state, tx)` は、実際の
  本番入口では既に統合済みだったことをソースで確認した
  （`fyx_gateway.submit` が `apply_tx` の直前に `precheck_tx` を実行、
  `network.serve` 側は `guard_proposal` 経由）。残る直接呼び出しは
  並列実行・シャーディング等の内部実行エンジンと `admission.admit_tx`
  自身であり、これらは「入口で承認済みのブロック tx」を実行する層
  なので、レート制限を含む admission を挿入すると決定的リプレイを
  壊すため入れてはいけない。よって本項目は「文書化されたフックの
  適用先はすべて対応済み」と結論し、コード変更はしていない。

## 4. 並列実行の配線 — 実施

`docs/PARALLEL_EXEC_20261117.md` の統合手順どおり、`fortress/core.py`
の `_proposal_uncached`（`proposal()` の実体）に分岐を追加した。

- `FORTYX_PARALLEL_EXEC=1` のときだけ
  `parallel_exec.execute_block(chain["state"], txs, block_height=...,
  genesis_hash=..., workers=4, backend="process")` を使い、未設定時は
  従来の `parallel.execute_transactions` 呼び出しを**一字も変えず**に
  残した（フラグ OFF = 従来挙動そのもの）。
- fork 注意について: プロセスプールは spawn コンテキストで生成される
  ことを実装で確認し、`os.fork` の呼び出しはコードベース全体に
  存在しない（grep 済み）。したがって `shutdown_process_pools()` を
  呼ぶべき合流点は存在せず、その旨を core.py のコメントにも残した。
- テスト追加: `tests/test_integration_20261117.py`（2件）。
  フラグ OFF と ON で同一ブロックのヘッダ・候補状態・状態ルートが
  完全一致すること、不正 nonce のブロックが両経路で同様に Reject
  されることを検証する。ON 経路では実行情報が
  `mode: fortyx-parallel-exec-v1 / fallback: False` となり、並列機械が
  実際に作動して逐次フォールバックに落ちていないことも別途確認した。

## 触れていないもの

- シャーディングのライブ配線（`FORTYX_SHARDING` フラグ／モジュールは
  現状のまま）、`vm_parity.py`、README、pyproject、rust/ は無変更。
- `fortress/ui/fyx_wallet_v13.js` はバイト無変更（104,890 バイトのまま）。

## 検証結果（全項目の最終状態）

| 検証 | 結果 |
|---|---|
| pytest 全体 | **562 passed / 1 skipped / 0 failed**（統合前 556 から新規2件等を含む） |
| `tests/test_fyx_gateway_v130.py` | 5 passed |
| PQ クロスチェック | 全合格（20件） |
| Vault クロスチェック | 全合格（38件） |
| WalletConnect テスト | 全合格（33件、新規シナリオ9含む） |
| JS 構文チェック | fortyx.js / wallet_connect.js / wallet_connect_wc.js / dashboard.js すべて OK |
| index.html アンカー掃引 | ID 重複なし、全 data-view 遷移先解決、新規 eth 系 ID 8件すべて存在 |
| 実サーバ確認 | /api/services 新文言、CSP、WC 資産配信、dashboard／EVM RPC 両面で 429 ガード動作 |

注記: 作業開始時点で従来の検証用 venv（/tmp/fortyx-venv）が /tmp の
再マウントで消失していたため、`~/workspace/fortyx/work/.venv-integration`
に同等環境（pytest / cryptography / pqcrypto / dilithium-py /
pycryptodome）を再構築して検証した。
