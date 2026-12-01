# Ethereum Sepolia ↔ FORTYX ブリッジ設計

- 日付: 2026-11-30
- 対象: Ethereum **Sepolia テストネットのみ**（chain ID 11155111）。mainnet・実資金は対象外。
- 位置づけ: Solana devnet レグ（2026-11-29 実往復完走）・NEAR レグと同型の
  「外部チェーン ⇄ FORTYX」ブリッジの Ethereum 版。既存の二層アテステーション、
  intent 登録、mint/burn/release ポリシー、リプレイ防止、finalized 観測の設計を踏襲する。
- 本書の実装はラボ段階（FORTYX 側は隔離ラボチェーン）。常駐チェーン接続は別途の設計・承認事項。

## 1. 資産モデルと往復フロー

Solana レグは「FYX を FORTYX 側でロック → 外部で wFYX を mint」が主方向だった。
Ethereum レグでは、外部チェーン側のネイティブ資産が主対象になる:

- 外部資産: Sepolia ETH（ネイティブ）。ゲートウェイのエスクローにロックされる。
- FORTYX 側ラップ資産: **wETH**（ラボ台帳上のトークン、18 decimals、単位は wei、1:1 裏付け）。
- 往復:
  1. **lock**: ユーザーが Sepolia ゲートウェイに ETH をロック。`lockId` が確定する。
  2. **mint**: コーディネータが finalized なロックを観測 → バリデータが内部
     アテステーション → 閾値充足でラボチェーン上に wETH を mint。
  3. **burn**: ユーザーがラボチェーン上で wETH を burn（解放要求）。
  4. **release**: バリデータのアテステーション（閾値）＋ブリッジアテスター
     （secp256k1）の閾値署名を集め、リレイヤーがゲートウェイの `release` を
     実行し、ETH が元のロッカーへ戻る。

## 2. 二層アテステーション（既存モデル踏襲）

| 層 | 署名者 | 方式 | 検証場所 |
|---|---|---|---|
| 内部層 | FORTYX バリデータ集合 | 本番: ML-DSA-65 / ラボ: DEMO Ed25519（Solana ラボ前例どおり） | コーディネータが閾値（例 3-of-4）を強制 |
| 外部層 | ブリッジアテスター集合 | secp256k1 ECDSA（Ethereum ネイティブ） | ゲートウェイが `ecrecover` で閾値（例 2-of-3）をオンチェーン検証 |

- 内部アテステーションメッセージは既存 `fortress/bridge.py::attestation_message`
  の束縛（genesis, action ∈ {mint, release}, lock_id, amount, owner, dest）を踏襲する。
  Ethereum レグでは lock_id は Sepolia ロックから決定的に導出し、dest は
  FORTYX 側受取人（mint 時）／Sepolia 側受取人（release 時）を束縛する。
- コーディネータは内部層の閾値が満たされない限り、外部層の署名収集・送信を
  一切行わない（fail-closed）。外部層だけでは release できないし、内部層だけでも
  ゲートウェイは動かない。

## 3. Sepolia ゲートウェイ（Solidity）

`contracts/FortyXSepoliaGateway.sol`:

- `lock(bytes32 destFortyx) payable returns (bytes32 lockId)`
  - `lockId = keccak256(abi.encode(11155111, address(this), msg.sender, lockNonce++))`
  - `Lock { address sender; uint256 amount; bytes32 destFortyx; bool released; }` を保存
  - `event Locked(lockId, sender, amount, destFortyx)`
- `release(bytes32 lockId, bytes[] signatures)`
  - 受取人はロック記録の `sender` に固定（受取人すり替えを構造的に排除）。
    金額もロック記録の `amount` を使用し、引数では与えない。
  - ダイジェスト: `keccak256(abi.encode(chainid, address(this), lockId, recipient, amount))`
    を EIP-191 プレフィックスでラップしたものにアテスターが署名。
  - 異なる署名者が閾値以上そろい、全員が登録済みアテスターであることを検証。
  - `released` フラグでリプレイを排除。CEI 順序（フラグ更新 → 送金）。
- `setAttesters(address[] attesters, uint256 threshold)` — owner のみ。
  **これがアテスター鍵ローテーション＝解放能力の回復パス**（Solana の
  `update_attesters` 前例と同じ位置づけ）。
- owner はエスクロー資金を直接動かす手段を持たない（緊急引き出し口は設けない）。
  アテスター全鍵喪失時は setAttesters で集合を差し替えることで回復する。
- 再入対策: release は状態更新後の最後に `call` で送金し、失敗時は revert。

## 4. コーディネータ（Rust、新規クレート `fortyx-sepolia-bridge`）

共有クレート `fortress-bridge-tools` には触らず、専用ツリー内に新規実装する。
モジュール構成:

- `eth_rpc`: JSON-RPC クライアント（トランスポート注入型。eth_chainId /
  eth_getBalance / eth_gasPrice / eth_getTransactionCount /
  eth_sendRawTransaction / eth_getTransactionReceipt / eth_getBlockByNumber /
  eth_getLogs）。実接続は reqwest（rustls）＋環境プロキシ。
- `eth_tx`: レガシー（EIP-155）tx の構築・署名（k256）。Sepolia では
  eth_gasPrice ベースのレガシー tx で十分であり、実装を最小化する。
- `gateway`: ゲートウェイ ABI のエンコード／デコード、Locked イベント解析。
- `observer`: finalized 観測。2 エンドポイントで finalized ブロックの
  ハッシュ一致を確認してからロックを確定扱いにする（EthereumObserver の
  「2エンドポイント合意＋finalized」規則を踏襲）。
- `lab_chain`: FORTYX 側ラボ台帳。wETH 残高、ロック記録（状態遷移
  locked → minted → burned → released）、エスクロー整合の検証
  （mint 総量 ≤ ロック総量、release 済みは burn 済みロックのみ等）。
  bridge.py の lock_id／attestation 束縛の意味論を写す。
- `attest`: バリデータ集合（DEMO Ed25519、閾値検証）とブリッジアテスター
  集合（secp256k1、release ダイジェストへの署名）。
- `coordinator`: 状態機械。観測 → intent 登録（処理済み lockId の永続化）→
  アテステーション収集 → mint / release 実行。状態は JSON ファイルに
  保存し、中断・再開可能にする（Solana デプロイヤの再開可能性の前例）。

## 5. リプレイ・二重ミント対策

- mint: コーディネータは処理済み lockId を永続化し、同一ロックの再観測では
  再 mint しない。ラボ台帳側も lockId 単位で mint は1回だけ許可する。
- release: ゲートウェイの `released` フラグ＋ダイジェスト束縛
  （lockId・金額・受取人・chainid・ゲートウェイアドレス）で、署名の使い回しと
  他チェーン／他コントラクトへの流用を排除。ラボ台帳側も burn 済みロックに
  つき release は1回だけ。
- 金額・受取人の改竄: release は引数で金額・受取人を受け取らず、ロック記録を
  正とするため、リレイヤー（送信者）は内容を改変できない。

## 6. 障害回復

- コーディネータ中断: 状態ファイルから再開。オンチェーン送信は
  「送信済み tx ハッシュを記録 → レシートで確定確認」の順序を守り、
  未確定のまま再送しない（nonce はオンチェーンから取得し直す）。
- RPC 障害: 読み取り系は再試行＋エンドポイント切替。finalized が進まない
  場合は mint を保留する（推測で進めない）。
- アテスター鍵喪失: ゲートウェイ owner の `setAttesters` でローテーション。
- ゲートウェイのアップグレード: 本ラボでは非アップグレーダブルとし、
  再デプロイ＋残高移行は手作業の判断事項とする（本番化時の判断点に明記）。

## 7. ラボと本番の差（正直な記録）

- バリデータ署名は DEMO Ed25519。本番の ML-DSA-65 は現行の参照環境
  （Python / Rust 移植とも）で署名・検証が動作しておらず、Solana ラボと
  同じ境界である。コーディネータの閾値判定は署名方式に依存しない形で
  実装し、鍵差し替えで移行できるようにする。
- FORTYX 側はプロセス内ラボ台帳であり、常駐チェーンの bridge 状態機械
  （`apply_bridge`）そのものではない。常駐接続は別途の設計・承認が必要。
- ゲートウェイは監査未実施のラボ実装であり、Sepolia 以外に置かない。
