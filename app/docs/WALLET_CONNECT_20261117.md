# 外部ウォレット接続（マルチウォレット対応）— 2026-11-17

## 概要

従来、FORTYX UI の EVM ウォレット接続は `fortyx.js` の `eth-connect`
ハンドラが `window.ethereum` からアドレスを読み取るだけだった。本作業で
独立モジュール `fortress/ui/wallet_connect.js`（ビルド不要の素のブラウザ
JS）を新規作成し、EIP-6963 による全インジェクトウォレット検出、FORTYX
EVM サブ台帳（chain 913702）へのネットワーク切替／追加、接続ウォレット
経由の送金・署名、WalletConnect アダプタまでを実装した。

**正直な前提（モジュール内にも明記）**: 外部ウォレットは ECDSA ウォレット
であり、接続先は EVM 側（chain 913702 サブ台帳）のみ。ネイティブ FYX
送金の署名は ML-DSA-65 であり、内蔵 FYX ウォレット
（`fyx_wallet_v13.js`）専用。外部ウォレットでは署名できない。この区別は
状態モデルに組み込んである（`getAccount().kind === 'evm-ecdsa'`、
`canSignNativeFyx === false`、`scope === 'evm-subledger-913702'`）ため、
UI が「MetaMask で FYX ネイティブ送金できる」ような表示をすることは
できない。

## 成果物

| ファイル | 内容 |
|---|---|
| `fortress/ui/wallet_connect.js` | 本体（EIP-6963 + EIP-1193 コネクタ、約23 KB、ビルド不要） |
| `fortress/ui/wallet_connect_wc.js` | WalletConnect 公式プロバイダのローカルバンドル（2,142,749 バイト、minify 済み） |
| `scripts/wallet_connect_wc_entry.js` | WC バンドルのエントリソース |
| `scripts/build_wallet_connect_wc.sh` | WC バンドルの再ビルド手順スクリプト |
| `scripts/test_wallet_connect.mjs` | 本体の Node テスト（モック EIP-1193、31 アサーション） |

`index.html` / `fortyx.js` / `fyx_wallet_v13.js` / `dashboard.py` は
他エージェント作業中のため**一切編集していない**。配線は末尾の
「統合時の配線手順」を親エージェントが実施する。

## 対応ウォレット・マトリクス

方式は「ウォレット個別対応」ではなく、標準プロトコルへの一本化である。

| 方式 | 対応範囲 | 実装 |
|---|---|---|
| EIP-6963（推奨経路） | 公告（announce）する全ウォレットを自動検出。名称・アイコン・rdns はウォレット自身のメタデータから取得し、個別ハックなし | `eip6963:announceProvider` を収集し `uuid` 単位で管理。`listWallets()` がモーダル表示用の配列を返す |
| EIP-1193 legacy | EIP-6963 非対応の旧来インジェクト | 公告が1件も無い場合のみ `window.ethereum`（`providers[]` 配列にも対応）にフォールバック |
| WalletConnect v2 | QR 経由のモバイルウォレット全般 | 公式 `@walletconnect/ethereum-provider` をローカルバンドル。projectId 未設定時は無効化＋理由ラベル表示（後述） |

名前を挙げて動作確認の対象とした公告メタデータ形式は MetaMask
（`io.metamask`）、Rabby（`io.rabby`）、Coinbase Wallet、Brave、OKX、
Trust、Phantom（EVM）等だが、これらは全て同一の EIP-6963 実装で処理
され、コード内にウォレット名の分岐は存在しない。新規ウォレットが
EIP-6963 に準拠すれば無変更で一覧に現れる。

## 本体の API（`window.FORTYXWalletConnect`）

- `listWallets()` — 検出済みウォレット一覧（uuid / name / icon / rdns /
  type）。WalletConnect 項目は常時含まれ、`enabled` と
  `disabledReason` を持つ。
- `connect(uuid?)` — 指定ウォレット（省略時は最初のインジェクト）に
  `eth_requestAccounts` + `eth_chainId` で接続。状態は
  `disconnected | connecting | connected | wrong-network | rejected | error`。
- `disconnect()` — セッション状態を破棄（WC の場合は provider の
  `disconnect()` も呼ぶ）。
- `getAccount()` — `{address, kind:'evm-ecdsa', scope, canSignNativeFyx:false,
  chainId, isFortyxChain, walletUuid}` または null。
- `ensureFortyxNetwork()` — `wallet_switchEthereumChain`、未知チェーン
  （4902）時は `wallet_addEthereumChain` にフォールバック。
- `sendTransaction({to, value, data, gas?})` — `eth_sendTransaction`。
  宛先省略はコントラクト生成として扱い、`data` はそのまま透過する。
  違うチェーンにいる場合は送信前に自動で切替を試みる。
- `personalSign(message)` / `signTypedData(typedData)` —
  `personal_sign` / `eth_signTypedData_v4`。
- `getBalance()` — `eth_getBalance`（結果は状態にも保持）。
- `subscribe(fn)` / `onAccountsChanged(fn)` / `onChainChanged(fn)` —
  状態変更通知。`window` への `fortyx-wallet-connect:change`
  CustomEvent でも通知する。
- `configure({rpcUrl, walletConnectProjectId, ...})` — 設定は
  `CONFIG` の1箇所に集約。ページ側はスクリプト読込前に
  `window.FORTYX_EVM_RPC_URL` / `window.FORTYX_WALLETCONNECT_PROJECT_ID`
  を置くことでも上書きできる。

ユーザー拒否（エラー 4001）は全経路で `kind: 'rejected'` に正規化し、
状態は `rejected`（接続時）または接続維持＋ `lastError` 記録（送信時）
となり、スピナーが回り続けるような行き詰まりは起きない。

## WalletConnect の判定（証拠つき）

**結論: バンドルは成功し、ロードまで検証できた。ただし既定では無効。**

- 公式 `@walletconnect/ethereum-provider@2.23.7` を npm から取得し、
  esbuild 0.28.2 で IIFE バンドル化（`scripts/build_wallet_connect_wc.sh`）。
  成果物 `fortress/ui/wallet_connect_wc.js` は 2,142,749 バイト。
- 検証: `node --check` で構文 OK。ブラウザスタブ付き Node vm に
  ロードし、`window.FORTYXWalletConnectProviderFactory` が関数として
  定義されることを確認（= バンドルが例外なく初期化される）。
- 実セッション（QR 表示→モバイル承認→リレー接続）はこのサンドボックス
  では検証していない。理由: projectId（オーナーが
  cloud.walletconnect.com で無料取得する値）が必須であり、リレーへの
  外部接続と実モバイルウォレットが必要なため。モジュール側は
  projectId が空の間 WalletConnect 項目を「無効＋理由ラベル」で出し、
  `connect('walletconnect')` は理由を明示して拒否する。偽の動作確認は
  していない。
- 有効化手順（オーナー作業）: projectId を取得し、ページで
  `window.FORTYX_WALLETCONNECT_PROJECT_ID = '<projectId>'` を
  `wallet_connect.js` より前に置く（または
  `FORTYXWalletConnect.configure({walletConnectProjectId: '...'})`）。
  スクリプトは `wallet_connect.js` → `wallet_connect_wc.js` の順に
  読む（逆順でも factory 登録は双方向に対応済み）。
- ビルド時の環境メモ: このサンドボックスでは /tmp（512 MB tmpfs）が
  容量不足で npm install が ENOSPC となり、ホーム側でも初回は tar の
  EPERM で一部ファイルが壊れたが、再試行で 281 パッケージ完全取得を
  確認した。再ビルド時は 450 MB 程度の空きがある場所で
  `WCBUILD` を指定すること（スクリプト内にも明記）。ビルド用
  node_modules（約434 MB）は検証後に削除済みで、リポジトリには
  バンドル本体とエントリソースのみが残る。

## チェーンパラメータと出典

| 項目 | 値 | 出典 |
|---|---|---|
| chainId | 913702 = `0xdf126` | `fortress/core.py:78` `EVM_CONSENSUS_CHAIN_ID = 913702`、`evm_consensus_rpc.py` の `eth_chainId` |
| chainName | `FORTYX EVM Subledger (Devnet 913702)` | RPC の自己申告 `web3_clientVersion: FORTRESS/CONSENSUS-EVM-SUBLEDGER/...` に基づく表示名 |
| RPC URL 既定 | `http://127.0.0.1:18545/` | `evm_consensus_rpc.py serve()` 既定ポート 18545、待ち受けは 127.0.0.1、パス `/` |
| nativeCurrency | FYX / 18 decimals | サブ台帳は wei 建て（1 ネイティブ単位 = 1 wei）モデル。通貨名は FYX |
| blockExplorerUrl | なし（null） | devnet に公開エクスプローラーは無いため付けない |

RPC 側の実面についての注意（`evm_consensus_rpc.py` 実読）:

- サーバ側に `eth_sendTransaction` は**無い**（あるのは
  `eth_sendRawTransaction`）。インジェクトウォレットは署名済み tx を
  自身に設定された RPC URL へ `eth_sendRawTransaction` で送るため、
  `wallet_addEthereumChain` で上記 RPC URL を登録すれば送金が流れる。
- `eth_accounts` は常に `[]` を返す。アカウントはウォレット側
  プロバイダから取得する（本モジュールの設計どおり）。
- サーバが受けるのは EIP-1559 の単純送金、および revm-exec モード時の
  コントラクト生成／呼出。ガス見積もりは送金 21000 固定または
  revm 由来。MetaMask の事前見積もり（`eth_estimateGas` /
  `eth_feeHistory`）は両方とも実装済み。

## テスト結果

- `scripts/test_wallet_connect.mjs`: **31 アサーション全合格**。
  内訳: 複数ウォレットの EIP-6963 検出とメタデータ表示、uuid 指定
  接続、アカウント／チェーン変更イベント、残高取得、送金成功と
  パラメータ透過（コントラクト呼出 data 含む）、personal_sign /
  typed-data、送信時 4001 のクリーンな拒否状態、切断、異チェーン
  接続時の wrong-network 検出、4902→addEthereumChain の流れと
  パラメータ検証、素の switch 経路、接続時 4001、legacy フォール
  バック、WalletConnect の projectId ゲート（アダプタ有無両方）と
  スタブアダプタ経由の接続。
- 既存スイート回帰: `test_browser_wallet_pq_crosscheck.mjs` 全合格
  （20 件）、`test_browser_wallet_vault_crosscheck.mjs` 全合格
  （38 件）、`tests/test_fyx_gateway_v130.py` 5 passed。
- pytest 全体: 555 passed / 1 skipped / 1 failed。失敗1件は
  `test_security_v080.py::test_tls_bft_four_process_network_end_to_end`
  で、単独再実行では 4 秒で合格した（並行エージェント稼働中の負荷に
  よる揺らぎ）。本作業は UI ファイルのみの追加で Python には一切
  触れていない。

## 統合時の配線手順（親エージェント向け）

1. **dashboard.py の静的許可リスト**（`RESOURCES`、33 行目付近）に
   2 行追加する:
   ```python
   "/assets/wallet_connect.js": ("wallet_connect.js", "text/javascript; charset=utf-8"),
   "/assets/wallet_connect_wc.js": ("wallet_connect_wc.js", "text/javascript; charset=utf-8"),
   ```
   CSP は `script-src 'self'` のため追加変更は不要。WC バンドルは
   接続時に WalletConnect リレー（wss）へ接続するので、WC を有効化
   する場合は `connect-src` に `wss://*.walletconnect.com
   https://*.walletconnect.com` 等の緩和が別途必要（現行 CSP は
   `connect-src 'self'`。無効の間は不要）。
2. **index.html** に、他の UI スクリプトと同じ場所へ2行追加する
   （`fyx_wallet_v13.js` の前後どちらでも可。ただし
   `wallet_connect_wc.js` は `wallet_connect.js` の後が推奨＝登録が
   即時になる。逆順でも factory の事前登録で動く）:
   ```html
   <script src="/assets/wallet_connect.js"></script>
   <script src="/assets/wallet_connect_wc.js"></script>
   ```
   projectId を使う場合は、その前に
   `<script>window.FORTYX_WALLETCONNECT_PROJECT_ID='...';</script>`
   とは**できない**（CSP がインラインスクリプトを禁止）。代わりに
   小さな設定用外部ファイル（例: `/assets/wallet_connect_config.js`
   に代入だけを書く）を許可リストへ追加して先に読むか、
   fortyx.js 側から `FORTYXWalletConnect.configure(...)` を呼ぶこと。
3. **fortyx.js の既存 `eth-connect` ハンドラの置き換え**:
   現在の `#eth-connect` ボタン＋ `#eth-connect-result` 表示は
   アドレス読み取り専用実装。以下の形に差し替える:
   - `#eth-connect` クリック → `FORTYXWalletConnect.listWallets()` で
     一覧を取得し、モーダル（新規要素 `#eth-wallet-modal` 内の
     `#eth-wallet-list`）に name / icon / rdns と、WalletConnect の
     無効理由ラベルを描画する。
   - 各項目クリック → `FORTYXWalletConnect.connect(uuid)`。
   - `FORTYXWalletConnect.subscribe(state => ...)` で
     `#eth-connect-result` に状態（接続先名／アドレス／チェーン
     状態／残高）を描画し、`wrong-network` のときは
     「FORTYXチェーンへ切替」ボタン（新規 `#eth-switch-network`）を
     出して `ensureFortyxNetwork()` を呼ぶ。
   - 切断ボタン（新規 `#eth-disconnect`）→ `disconnect()`。
   - 表示文言には必ず「EVMサブ台帳（chain 913702）専用。ネイティブ
     FYX 送金は内蔵ウォレットを使用」を含める（モジュールの
     `NATIVE_FYX_NOTE` をそのまま使える）。
4. 送金 UI を付ける場合は `sendTransaction({to, value, data})` を
   呼び、戻りの例外 `err.kind === 'rejected'` を「ウォレットで
   拒否されました」と表示する（汎用エラーと分ける）。

## 残る制限

- **到達性**: 既定 RPC は利用者自身のマシンの 127.0.0.1:18545。
  ホスト型で公開する場合は到達可能な RPC エンドポイントを
  `rpcUrl` に設定する必要がある（ウォレットはその URL に署名済み
  tx を送る）。
- **WalletConnect の実セッション未検証**: 上記のとおり projectId と
  実モバイルウォレットが要る。バンドルのロード検証までが本作業の
  証拠範囲。
- **EVM 側の機能範囲**: サブ台帳は研究 devnet で、単純送金＋
  （revm-exec 時）コントラクト実行のみ。EIP-1559 以外の tx 形式、
  レガシー gas 価格指定などは対象外。
- **モバイルブラウザ**: インジェクト検出はウォレット内蔵ブラウザで
  のみ効く。通常ブラウザでは WalletConnect（projectId 設定時）が
  唯一の経路になる。
- バンドルサイズ 2.0 MB は WalletConnect 公式実装の実測であり、
  projectId を使わない配布では `wallet_connect_wc.js` の読み込みを
  省いても本体は劣化なく動く（項目は無効ラベル表示になる）。
