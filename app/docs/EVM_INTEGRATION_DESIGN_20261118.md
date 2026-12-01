# FORTYX NETWORK — EVM 正式統合 設計書（v1.8.0 予定）

- 日付: 2026-11-18（JST）
- 状態: **設計のみ（未実装）**。オーナー確認後に実装へ進む（tx スリム化と同じ進め方）。
- 作業コピー: `/workspace/fortyx/work/v180-evm/`（v1.7.7 zip `FORTYX_NETWORK_SERVICES_v1.7.7_20261118.zip` を展開）。
  高速化ライン v1.7.8（`/workspace/fortyx/work/v178/`）のツリー・ベンチポートには触れていない。
- 常駐ネット（VPS、ジェネシス `d8e89a98…92b8`）には一切適用しない。ZERONYTH（chain 912701）は対象外。
- 各分岐は「選択肢 → 推奨」の形で書く。**【要判断】** はオーナーの確認が必要な分岐。

---

## 0. 現状の確認（実コードの読み取り結果）

設計の前提として、v1.7.7 のソースで次のことを確認した。

| 項目 | 実コードでの現状 | 場所 |
|---|---|---|
| EVM サブ台帳の状態 | `state.evm_balances` / `state.evm_nonces`（キーは小文字 `0x…40hex`、値は i128、上限 `MAX_AMOUNT` = i64 最大）。`make_genesis` で空マップとして必ず作られる | `fortress-core/src/core.rs` `make_genesis` |
| `evm_raw_transfer` | 封筒 `{chain_id, kind, raw}`。EIP-1559（type 2）のみ。`to` 必須、`data` 空、access list 空の単純送金だけ受理。ガスは固定 21000、価格 = `min(max_fee, 1 + tip)`（**暗黙の base fee = 1**）、手数料は全額 `fee_pool`（burn なし）。rule v2 の事前残高チェック（`value + gas_limit × max_fee`）あり | `fortress-core/src/evm.rs` `apply_evm_raw` |
| 失敗時の扱い | `apply_tx` が `Reject` を返すと **ブロック全体が不成立**（`proposal` が `?` で中断）。「含めたうえで失敗」という概念は今の台帳にない | `core.rs` `proposal` |
| state root | `state_root(state) = sha3_256(canonical_json(state))`。状態全体を正規化 JSON にして 1 回ハッシュ。`shard_roots` は `merkle.rs::partition_roots` でアカウント単位に別計算（EVM は `evm_balances`/`evm_nonces` のみ対象） | `core.rs` / `merkle.rs` |
| ブロックヘッダ | `chain_id, height, parent_hash, transactions, tx_root, shard_roots, state_root, hash` のみ。**タイムスタンプなし** | `core.rs` `proposal` |
| ジェネシスのフラグ | `tx_format`（`"slim-v2"`）が genesis と state の両方に入り、未知の値は fail closed | `core.rs` `make_genesis` / `apply_tx_inner` |
| 供給量保存 | 追記時に `balances + evm_balances + fee_pool + stakes + …` が `total_supply` と一致しないとブロック拒否 | `core.rs`（append 経路） |
| revm | `rust/fortress-evm-revm`：`revm = "=43.0.3"`（rust-version 1.94.1）。`revm_exec`（execute / call / estimate）は **Cancun**、全状態を JSON で受け渡し。失敗 tx は "reverted/halted" として nonce と手数料を課金、fee_pool に全額。ブロック文脈は **未設定**（number・timestamp・prevrandao は revm の既定値、`gas_limit = u64::MAX`、beneficiary = 0x0） | `src/bin/revm_exec.rs` |
| 実測ガス | デプロイ 69,026（CREATE intrinsic 53,000 + init + 200/byte）、素の送金 21,000 | `docs/EVM_RUST_20261117.md` |
| Python 側 | `fortress/revm_exec.py`（revm_exec バイナリのアダプタ、fail closed）、`fortress/evm_consensus_rpc.py`（Python の JSON-RPC ラボ。コントラクト tx は BFT ではなく RPC 層のジャーナル `revm_exec_state.json` に記録） | `fortress/` |
| ノードの pending pool | `evm_raw_transfer` は **pending pool に入れない**（全検証の不変条件を安価に確立できないため）。admission は封筒チェックのみ | `fortress-node/src/node.rs` `submit_tx`、`admission.rs` |
| 並列実行 | `evm_raw_transfer` / `evm_fund` はバリア種別（逐次実行） | `fortress-exec/src/analyze.rs` |
| 依存 | fortress-core は revm に依存していない。fortress-evm-revm の Cargo.lock には c-kzg 2.1.8 / blst 0.3.17 / ark-bn254 / aurora-engine-modexp が含まれる（Cancun の全プリコンパイルが揃う構成） | Cargo.toml / Cargo.lock |

補足（事実のみ）:
- 配布 zip（slim 方式）には `tests/` が含まれていない。指示の「pytest 756 件」はオーナー側の作業コピー（`~/workspace/fortyx/work/fortyx-v1.4-dev/`）にあるスイートで、box の v1.7.7 ツリーでは今は実行できない（§9.1 の前提条件）。
- `fortress/release_gate_v180.py` という既存ファイルがあるが、TPS 認定ゲートの旧名で、今回の v1.8.0 とは無関係。

---

## 1. 全体像

```
MetaMask / ethers ──JSON-RPC──▶ fortress-evm-rpc（新・Rust・別プロセス, loopback/Tailscale のみ）
                                   │  読み取り: コミット済みチェーンストア（読み取り専用）
                                   │  eth_call / estimateGas: 同じ fortress-evm ライブラリで局所実行
                                   ▼  eth_sendRawTransaction
                        fortress-node（バリデータ）pending pool ──BFT──▶ ブロック
                                   │
                         fortress-core::apply_tx
                           ├─ evm_raw_transfer（既存・素の送金）
                           └─ evm_raw_contract（新・デプロイ/コール）──▶ fortress-evm（revm 43.0.3, Cancun, in-process）
Python 参照実装: core.py → revm_exec バイナリ（同じ fortress-evm ライブラリ）経由で同一結果を検証
```

要点:
1. revm の実行コードを **ライブラリ crate `fortress-evm`** に切り出し、fortress-core（in-process）と `revm_exec` バイナリ（Python 用）の両方が **同じ関数** を呼ぶ。これで Rust と Python の結果がバイト同一になることを構造的に担保する。
2. 新機能は **ジェネシスフラグ `evm_mode`** があるチェーンでだけ有効。フラグがないチェーン（常駐ネットを含む）は、状態・ヘッダ・ハッシュがすべて v1.7.x とバイト同一。

---

## 2. 分岐 A：新 tx 種別の形式

### A-1. 種別の切り方
- **選択肢 1（推奨）**: 新種別 `evm_raw_contract` を追加し、封筒は既存と同じ形 `{"chain_id", "kind": "evm_raw_contract", "raw": "0x…"}`。デプロイ（`to` 空）とコール（`to` あり、`data` 任意、またはコード付きアドレスへの送金）を 1 種別で扱う。`evm_raw_transfer` は既存のまま残す。
- 選択肢 2: `evm_deploy` と `evm_call` に分ける。→ 中身は同じ Ethereum 署名 tx なので、分けても検証箇所が増えるだけ。
- 選択肢 3: フラグ有効チェーンでは全部を新種別に統一し、`evm_raw_transfer` を禁止する。→ 「素の送金は既存経路へ」という指示と合わない。

### A-2. `evm_raw_transfer` との関係（フラグ有効チェーン）
- 素の送金の定義: `to` が **コードを持たない** アドレス、`data` 空、access list 空。RPC はこれを `evm_raw_transfer` に、それ以外を `evm_raw_contract` に振り分ける。
- **必須の追加ガード（フラグ有効時のみ）**: `evm_raw_transfer` の宛先がコードを持つ場合は Reject する。ガードがないと、コントラクトの `receive()`/fallback を通らずに残高だけ増え、Ethereum の意味論とずれる。
- 逆方向: `evm_raw_contract` で素の送金を送っても受理する（revm 実行でガスは同じ 21,000、手数料も同じ）。RPC の振り分けは効率のためで、合意上はどちらでも正しい。
- フラグなしチェーンでは `evm_raw_transfer` の挙動を 1 バイトも変えない。

### A-3. 受理する Ethereum tx 型 **【要判断】**
- 選択肢 1: type 2（EIP-1559）のみ。既存パーサをそのまま流用できる。
- **選択肢 2（推奨）**: type 2（access list も受理）＋ type 0（EIP-155 の chain id 付きレガシーのみ。EIP-155 なしは replay 対策上拒否）。古いツールチェーンや一部ウォレットの互換性が上がる。type 0 の手数料は `gas_price` を `max_fee = tip = gas_price` とみなして同じ式で計算する。
- 選択肢 3: type 1（EIP-2930）も受理。→ 需要が薄いので後回し。
- 拒否するもの: type 3（blob）、type 4（EIP-7702）、chain id ≠ 913702、EIP-155 なしのレガシー。
- access list について: 既存 `revm_exec` は「Python の固定ガスとずれる」という理由で拒否していた。新経路では revm 自身がガスを計算するので、その理由はなくなる。

### A-4. サイズ上限
- Cancun の上限（コード 24,576 B、initcode 49,152 B）は revm に任せる。
- RLP 上限は既存の 131,072 B を維持。admission の 1 tx 上限は `FORTYX_ADMISSION_MAX_TX_BYTES`（既定 262,144）のまま。ブロックの 1 MB 上限と 100 tx 上限も維持。

---

## 3. 分岐 B：ガスと手数料

### B-1. 課金方式
- **選択肢 1（推奨）**: revm の実ガス `gas_used`（返金は EIP-3529 の上限 1/5 を revm が適用した後の値）× 実効価格 `min(max_fee, base_fee + tip)`。手数料は **全額 `fee_pool`**（burn なし）。既存 `evm_raw_transfer` と `revm_exec` の慣行どおり。
- 選択肢 2: base 分を burn。→ 供給量保存の式に burn 項を足す必要があり、既存の会計を変えてしまう。
- 選択肢 3: 固定手数料。→ 「revm の実ガスで課金」という要件に反する。

### B-2. 失敗時の意味論（EVM の意味論どおり）
| 状況 | 扱い | nonce | 手数料 | 状態 |
|---|---|---|---|---|
| 署名不正、chain id 不一致、型不正、nonce 不一致、事前残高不足（`value + gas_limit × max_fee`）、`max_fee < base_fee`、`gas_limit < intrinsic`、ブロック残りガス超過 | **無効 tx**。ブロックに含められない（含めたらブロック不成立） | 変化なし | なし | 変化なし |
| REVERT | **含める**。receipt status 0 | +1 | `gas_used × price` | 実行の変更は巻き戻し |
| ガス不足・不正オペコード・スタック異常などの halt | **含める**。status 0 | +1 | `gas_limit × price`（全消費） | 巻き戻し |
| CREATE の衝突、コードサイズ超過、0xEF 先頭コード | revm の判定どおり（halt 扱い）。status 0 | +1 | revm の値 | 巻き戻し |
| 成功 | 含める。status 1 | +1 | `gas_used × price` | 反映 |

台帳への影響: 今の台帳は「Reject = ブロック不成立」しかない。新種別では **revert/halt は `Ok`** として状態（nonce と手数料）を更新し、receipt を出力する。無効 tx だけを `Reject` にする。そのため、提案者は pool から取り出すときに実行して無効 tx を除外する（今の `proposal` と同じく、1 件でも Reject なら提案できない）。

### B-3. base fee **【要判断】**
- **選択肢 1（推奨）**: 固定 `base_fee = 1`。既存の価格式（`min(cap, 1 + tip)`）と一致し、決定的で単純。
- 選択肢 2: EIP-1559 の動的 base fee（親ブロックの gas_used から決定的に計算）。→ ブロックがオンデマンド生成のため、意味のある値動きにならない。会計も複雑になる。

### B-4. 単位と経済性（重要・**【要判断】**）
- 今の EVM サブ台帳は **1 ネイティブ単位 = 1 wei**。FYX はネイティブ単位が整数（総供給 5 億単位）なので、
  - EVM の素の送金は手数料が **21,000 単位**、デプロイ（69,026 gas）は **69,026 単位** かかる（既存 `evm_raw_transfer` も同じ）。
  - MetaMask はネイティブ通貨を 18 桁固定で表示するため、1 FYX が `0.000000000000000001` と表示される。
- 選択肢 1（推奨・v1.8.0）: 1:1 のまま。供給量保存・`evm_fund`・既存の差分ベクトルを一切変えずに済む。表示と手数料水準の問題は文書化する。
- 選択肢 2: EVM 側だけ 1 単位 = 10^9 wei にする（5×10^8 × 10^9 = 5×10^17 で i64 上限内）。→ `evm_fund` に換算が入り、供給量の式と既存ベクトルが変わる。別バージョンで扱うべき。
- 選択肢 3: 10^18 換算。→ i64 上限（約 9.2×10^18）を超えるため、金額型を u256 に広げる大改修になる。
- 推奨は v1.8.0 では 1:1 のまま。経済パラメータは別途オーナー判断。

### B-5. ガス上限
- **推奨**: ブロックガス上限 30,000,000、1 tx 上限 16,777,216（2^24）。判定は Ethereum と同じく「累積 gas_used + tx.gas_limit ≤ ブロック上限」で、超える tx は無効。どちらの値もバージョン表に固定し、実装後のベンチでブロック処理時間を測ってから見直す（§11 のリスク R3）。

---

## 4. 分岐 C：ブロック文脈（height から決定的に導出、壁時計・外部情報は禁止）

ブロック `h`（= 適用中の height）の実行文脈は、**すべて親チェーンの内容と定数だけ** から決まる。

| EVM 値 | 推奨の決め方 | 代替案 |
|---|---|---|
| `NUMBER` | `h` | — |
| `TIMESTAMP` | `T0 + h × S`。`T0 = 1767225600`（2026-01-01T00:00:00Z をバージョン表に定数として埋め込み、実行時に時計は読まない）、`S = 1`。単調増加が保証される | `h` そのもの（Solidity の時刻ロジックが 1970 年扱いになる）／`S = 12`。**注意: 実時間ではない「論理時刻」と文書化する** |
| `PREVRANDAO` | `keccak256("FORTYX/EVM/PREVRANDAO/V1" ‖ parent_hash_bytes)`。parent_hash は確定済みなので決定的 | 定数 0。**どちらも安全な乱数ではない**（提案者が tx 選択で偏らせられる）と明記する |
| `COINBASE` | 予約アドレス `keccak256("FORTYX/EVM/COINBASE/V1")[12..]`。通常アカウントとして状態に残す（§5-3 の会計で tip 分だけ差し引く） | 0x0（既存 revm_exec 方式）→ コントラクトが 0x0 に送った値が消えて供給量保存が壊れるので **不可** |
| `GASLIMIT` | 30,000,000（B-5） | — |
| `BASEFEE` | 1（B-3） | — |
| `BLOBBASEFEE` | blob tx は受理しない。excess_blob_gas = 0 → 最小値 | — |
| `CHAINID` | 913702 | — |
| `DIFFICULTY` | Cancun では PREVRANDAO と同じ | — |
| `BLOCKHASH(n)` | 直近 256 ブロックについて FORTYX ブロックハッシュ（sha3-256、32 B）を返す。範囲外と `n ≥ h` は 0 | 常に 0（互換性が下がる） |

実装上の影響: 今の `apply_tx(state, tx, height, genesis_hash)` には親ハッシュや直近ハッシュが渡されない。そこで `proposal`／検証の replay／Python `verify_chain` の 3 か所で、チェーンから `EvmBlockCtx { height, parent_hash, recent_hashes[≤256] }` を作り、EVM 種別に渡す。非 EVM 種別の引数と挙動は変えない。

---

## 5. 分岐 D：状態表現と state root

### D-1. 表現方式
- **選択肢 1（推奨・v1.8.0）**: 既存の state JSON に、フラグ有効時だけ次のマップを追加する。
  - `evm_codes`: `{ "0x<keccak(code)>": "0x<code>" }`（重複排除）
  - `evm_code_hash`: `{ "0x<addr>": "0x<keccak(code)>" }`（コードを持つアカウントだけ）
  - `evm_storage`: `{ "0x<addr>": { "0x<64hex slot>": "0x<64hex value>" } }`（値 0 のスロットは削除、16 進は小文字）
  - 残高と nonce は既存の `evm_balances` / `evm_nonces` を共有する（コントラクトの nonce もここに入る）。
  - これで **state root（全状態の sha3）に自動的に含まれる**。Python とは正規化 JSON が一致する。
- 選択肢 2: アカウントごとのストレージ root（既存のソート済み Merkle）だけを状態に置き、本体はサイド DB に置く。→ スケールはするが、状態ロード・replay・Python 検証の全経路が変わる。v1.9 以降の候補。
- 選択肢 3: Ethereum の MPT（keccak secure trie）で state root を作る（`eth_getProof` 互換）。→ 工数が最も大きい。現時点では不要。

### D-2. shard_roots
- `partition_roots` の EVM レコード（今は `balance` と `nonce`）に、フラグ有効時だけ `code_hash` と `storage_root`（スロットのソート済み Merkle）を加える。対象アドレスの集合にも `evm_code_hash` と `evm_storage` のキーを加える。
- フラグなしの状態にはこれらのキーが存在しないので、v1.7.x の root とバイト同一になる（tx スリム化の `keys` と同じ方式）。

### D-3. revm との受け渡し規則（決定性）
- 入力: `evm_balances`/`evm_nonces`/`evm_code_hash`/`evm_storage` から revm の DB を作る。必要なアカウントだけを遅延ロードする `Database` 実装にして、状態全体はコピーしない（v1.7.8 の全コピー除去と方向を揃える）。
- 出力: revm の `EvmState` を **アドレス順・スロット順（BTreeMap）** で書き戻す。HashMap の反復順は使わない。
- 空アカウント: 残高 0・nonce 0・コードなし・ストレージなしは「存在しない」と同じに扱う（EIP-161）。EVM 経路で touch されて空になったアカウントは、全マップから削除する。既存 `evm_raw_transfer` は 0 残高のエントリを作ることがあるが、フラグなしチェーンの互換のためそのまま残す。どちらも決定的なので、state root の一致は保たれる。
- coinbase の会計: revm は tip 分を coinbase に加算し、base 分を burn する。書き戻しでは coinbase の残高から tip 分を引き、`fee_pool += gas_used × price` とする。そのうえで `tip + base × gas_used == fee` を検査する（既存 revm_exec と同じ検査で、不一致なら fail closed）。
- **供給量保存の穴をふさぐ**: Cancun の SELFDESTRUCT（EIP-6780）で、同一 tx 内で作られたコントラクトが自分宛てに自壊すると、値が消える（burn）。今の保存則だとブロックが拒否され、正当な tx で活性が失われる。
  - **推奨**: 1 tx 実行前後の EVM 総残高の減少分（手数料を除く）を `fee_pool` に移し、receipt に `burned_to_fee_pool` として記録する。供給量は保存され、Ethereum との差は「burn 先が fee_pool」という 1 点だけになる。
  - 代替: そうなる tx を無効扱いにする。→ 実行してみないと分からないので、提案側の除外処理が複雑になる。
- 上限: 書き戻し後のどの残高も `MAX_AMOUNT` を超えないことを検査する（保存則があるので起きないはずだが、fail closed にしておく）。

### D-4. receipts とログ **【要判断】**
- **選択肢 1（推奨）**: フラグ有効チェーンのヘッダにだけ `evm_receipts_root` を追加する。各 EVM tx の `(tx_hash, status, gas_used, cumulative_gas, logs, contract_address)` の正規化 JSON の Merkle root（既存 `merkle_root`）。全バリデータが receipt の内容にも合意することになり、ログが改ざんできなくなる。receipt 本体はノードのインデックス DB（合意外、replay で再構築可能）に保存する。
- 選択肢 2: ヘッダは変えず、receipt はノードのインデックスだけに置く。→ status と gas は state root に間接的に反映されるが、ログは合意で守られない。
- 選択肢 3: receipt を state に入れる。→ 状態が際限なく膨らむ。不可。

---

## 6. 分岐 E：EVM 仕様と revm のバージョン固定

- **推奨**: `SpecId::CANCUN`、`revm = "=43.0.3"`（既存の固定を継承）、サブ crate も Cargo.lock で固定（revm-interpreter 43.0.2、revm-precompile 43.0.3 など）。precompile の依存（c-kzg 2.1.8、blst 0.3.17、ark-bn254 0.6.0、aurora-engine-modexp 1.3.0）も lock で固定する。
- 選択肢: Prague（EIP-7702、BLS precompile、EIP-2935）／Osaka。→ revm 43 は対応しているが、検証範囲が広がる。仕様の切り替えはフラグのバージョン（`evm-cancun-v1` → `evm-prague-v1`）を上げる形で、別ジェネシスか有効化高さを決めて行う。
- 利用者向けの注意: solc の新しい版は既定ターゲットが Cancun より新しいことがあるため、`--evm-version cancun` を明示するよう文書に書く。
- ツールチェーン: fortress-core が revm に依存するようになるので、ワークスペース全体のビルドに rustc ≥ 1.94.1 が要る（box は導入済みの 1.100.0）。
- revm を更新するときは、新しいフラグのバージョンと参照ベクトルの全再生を必須にする。

---

## 7. 分岐 F：有効化フラグとジェネシス

- **推奨**: `tx_format` と同じ方式で、genesis と state の両方に `evm_mode: "evm-cancun-v1"` を入れる。パラメータ（chain id 913702、base fee 1、ブロックガス 30M、1 tx 上限 2^24、T0、S、coinbase の導出規則、Cancun、revm 43.0.3）は **コード内のバージョン表** に固定し、ジェネシスには文字列だけを置く。改ざんや取り違えを防ぎ、未知の値は fail closed にする。
- 代替: genesis に `evm_config` オブジェクトとしてパラメータを全部書く。→ 柔軟だが、パラメータの組み合わせごとに検証が要る。
- 前提: `evm_mode` は `tx_format: "slim-v2"` と併用する（新しいテストジェネシスは両方を有効にする）。
- フラグありの state では `evm_codes` / `evm_code_hash` / `evm_storage` の空マップをジェネシスで作る。フラグなしの state ではキー自体を作らない。
- 開発・テストでは **新しいテストジェネシス** を使う（box 上の隔離 home と隔離ポート帯）。既存チェーンを有効化する（有効化高さでの hard fork）方法は v1.8.0 の範囲外で、必要なら別の設計にする。

---

## 8. 分岐 G：eth_* JSON-RPC サービス

### G-1. 配置 **【要判断】**
- 選択肢 1: fortress-node に RPC リスナーを追加する。→ 同じメモリのチェーンを直接読めるが、RPC への負荷（eth_call の重い実行など）がバリデータの合意処理と CPU とロックを奪い合う。
- **選択肢 2（推奨）**: 独立した Rust プロセス `fortress-evm-rpc`（新 crate）。
  - 読み取り: 指定したノードのコミット済みチェーンストア（SQLite）を **読み取り専用** で開く。eth_call と estimateGas は同じ `fortress-evm` ライブラリで局所実行する。
  - 書き込み: `eth_sendRawTransaction` は、デコードして振り分けた封筒（`evm_raw_transfer` か `evm_raw_contract`）を、既存のノード tx 投入経路（mTLS クライアント）経由で pending pool に送る。新しい秘密情報の置き場は作らず、既存の証明書の配置を使う。
  - リスンは既定で 127.0.0.1。公開範囲はダッシュボードと同じく Tailscale のみ（`0.0.0.0` には bind しない）。
- 選択肢 3: Python の `evm_consensus_rpc.py` を拡張する。→ 「Rust で実装」という指示に反する。Python RPC はフラグなしのラボ用として残す。

### G-2. ノード側の変更（RPC 投入を受けるため）
- `submit_tx` は今 `evm_raw_transfer` を拒否している。フラグ有効チェーンでは、EVM 2 種別も「pool + 候補を scratch 状態で `apply_tx` に通して全部受理されたら入れる」という既存の不変条件で受け入れる。revm が in-process になるので可能になる。nonce の飛びは拒否する（`nonce too high`）。送信者ごとのレート制限は既存のものを使う。
- 並列実行エンジン: `evm_raw_contract` をバリア種別に加える（逐次実行）。sharded 経路はフラグ有効時は逐次にフォールバックする。

### G-3. メソッド一覧
必須（指示）:
`eth_chainId`（0xdf126 = 913702）、`eth_blockNumber`（= height）、`eth_getBalance`、`eth_getTransactionCount`（`pending` は pool 分を加算）、`eth_call`、`eth_sendRawTransaction`、`eth_estimateGas`、`eth_getTransactionReceipt`、`eth_getCode`、`eth_getStorageAt`。

MetaMask・ethers が実際に呼ぶもの（追加）:
`net_version`（"913702"）、`web3_clientVersion`、`eth_getBlockByNumber` / `eth_getBlockByHash`（`baseFeePerGas: 0x1` を含める。これがないと MetaMask が EIP-1559 対応と判定しない）、`eth_gasPrice`（0x2 = base 1 + tip 1）、`eth_maxPriorityFeePerGas`（0x1）、`eth_feeHistory`（固定値）、`eth_getTransactionByHash`、`eth_getLogs`（範囲上限つき）、`eth_syncing`（false）、`eth_accounts`（[]）。`eth_subscribe` は非対応（HTTP のみ）。

### G-4. 対応付け
- tx ハッシュ: `keccak256(raw)`（Ethereum と同じ）。インデックスで `tx_hash → (height, index)`。
- ブロックハッシュ: FORTYX ブロックハッシュ（sha3-256、32 B）をそのまま `0x…` で返す。`parentHash` も同様。`number` は height、`timestamp` は §4 の論理時刻、`miner` は coinbase、`gasLimit`/`gasUsed`/`logsBloom` は計算で求める。
- `stateRoot` には FORTYX の state root を入れ、Ethereum MPT ではないことを文書に書く。`receiptsRoot` は D-4 の `evm_receipts_root`。
- receipt: `status`、`gasUsed`、`cumulativeGasUsed`、`effectiveGasPrice`、`contractAddress`、`logs`（logIndex、blockHash など）、`type`。
- ブロックタグ: `latest`／`pending`／`safe`／`finalized` は最新の確定状態（BFT は即時確定なので同じ）。過去の高さは「historical state not available」エラー（アーカイブは範囲外）。
- 安全対策: リクエストサイズ上限、eth_call のガス上限（30M）と実行タイムアウト、同時実行数のセマフォ、`eth_getLogs` の範囲上限。CORS は `*` を返す（MetaMask 互換）。公開範囲は Tailscale のみ。

---

## 9. 分岐 H：Python 側（EVM を再実装しない）と差分テスト

- Python `core.py` は、`evm_raw_contract` を自前で実行しない。`revm_exec` バイナリに新モード **`apply`** を追加し、`{evm サブ状態, EvmBlockCtx, txs}` を渡して `{post サブ状態, receipts, fee_delta, burned}` を受け取ってマージする。`revm_exec` も fortress-core も **同じ `fortress-evm` ライブラリ関数** を呼ぶ。
- バイナリがない、または異常終了した場合は `Reject`（fail closed）。フォールバックはしない。Python ノードは、フラグ有効のジェネシスでは `revm_exec` が見つからなければ起動を拒否する。
- 既存の `revm_exec` の execute/call/estimate モードは互換のため残す。ただし内部実装はライブラリに寄せ、ブロック文脈を引数に追加する（フラグなし時の出力は変えない）。

差分テスト（Rust 実行 vs 参照ベクトル）:
1. **参照ベクトル（外部）**: ethereum/tests の Cancun GeneralStateTests から決定性に関わる部分集合（算術、ストレージ、CREATE/CREATE2、REVERT/OOG、SELFDESTRUCT、precompile、TSTORE/MCOPY）を `fortress-evm` に通し、期待 post-state と照合する（revm 本体の正しさと、我々のラッパーの文脈設定が Ethereum と一致することの確認）。取り込むベクトルとその出典コミットは固定する。
2. **参照ベクトル（FORTYX 固有）**: 種別・失敗意味論・手数料・coinbase 会計・burn→fee_pool・空アカウント・ブロックガス超過・nonce・`evm_raw_transfer` のコード宛てガードを網羅した手書きのフィクスチャ。各フィクスチャに期待 state root と receipts root を持たせる。
3. **経路間一致**: 同じフィクスチャを (a) fortress-core in-process、(b) `revm_exec apply`（Python 経由）、(c) 4 ノード BFT の 3 経路で実行し、state root と receipts root がバイト同一であること。
4. **フラグなし回帰**: 既存の差分 v1 537 件・v2 173 件が 0 失敗のまま、フラグなしジェネシスのハッシュと root が v1.7.7 とバイト同一であること。

---

## 10. テスト計画

### 10.1 回帰（すべて失敗 0 が条件）
- pytest 756 件（**前提**: オーナーの作業コピーにあるテスト一式を box にもらう必要がある。今の配布 zip には `tests/` がない）。
- 差分 v1 537 件・v2 173 件。
- cargo の全スイート（fortress-core / exec / node / p2p 54 / engine / stark / evm-revm）。Dandelion の `observer_first_seen_fractions` は v1.7.6 から不安定なので、別枠で回数つきで報告する（数字は補正しない）。

### 10.2 新規単体・差分テスト
- §9 の 1〜3。決定性テスト（同じ入力を 2 回・別スレッド数で実行してバイト同一）。fail-closed テスト（バイナリなし、不正な状態 JSON、上限超過）。

### 10.3 全 Rust 4 ノード統合（隔離 home・隔離ポート帯、box 上）
1. 新テストジェネシス（`slim-v2` + `evm-cancun-v1`）で 4 ノードを起動。
2. `evm_fund` で EVM アドレスに入金。
3. ストレージ読み書きコントラクト（`set(uint256)` / `get()` とイベント 1 つ）をデプロイ（BFT 経由）。
4. `set(42)` をコール（BFT 経由）。revert するケースと OOG するケースも 1 件ずつ。
5. 4 ノードで height・ブロックハッシュ・state root・receipts root が一致すること、`eth_getStorageAt` と `eth_call get()` が 42 を返すことを確認。
6. 1 台を止めて確定が続くこと、再起動後に追いつくことも確認する（既存の再起動テストの手順）。
各ステップでブロック height・tx ハッシュ・コントラクトアドレスを証跡として記録する。

### 10.4 MetaMask 相当の検証
- 制約: box のブラウザは localhost / 127.x に接続できない（以前に確認済み）。
- **推奨**: box 上でスクリプトで MetaMask と同じ RPC 呼び出し列を再現する（ethers v6 で `wallet_addEthereumChain` 相当のパラメータ検証 → `eth_chainId` / `net_version` / `eth_getBlockByNumber`（baseFeePerGas）/ `eth_feeHistory` / `eth_estimateGas` / `eth_getTransactionCount` / `eth_sendRawTransaction` / `eth_getTransactionReceipt` / `eth_call` / `eth_getCode`）。デプロイ → `set` → `get` のアドレス・tx ハッシュ・読み書きの結果を証跡にする。
- コントラクトはソース・バイトコード・solc のバージョン（`--evm-version cancun`）を一緒にコミットする。
- 任意: オーナーの PC の実際の MetaMask から Tailscale 経由で接続する手順書も付ける（実施はオーナー）。

### 10.5 性能（参考値として報告。合格条件ではない）
- フラグなし: v1.7.8 の規約（10 秒×3 の中央値 + 60 秒持続、40/70 tx）で、v1.8.0 が v1.7.8 からノイズ範囲を超えて劣化しないこと。
- フラグあり: デプロイ/コールのブロック処理時間と、ブロックガスごとの実行時間を測る。

---

## 11. 高速化ライン v1.7.8 との関係・バージョン

- 番号: v1.7.7 = QUIC dial-bind 修正（リリース済み）、v1.7.8 = 高速化（作業中）、**EVM = v1.8.0**。
- v1.7.8 が触っているファイル（コミットの読み取りのみで確認）: `core.rs`（proposal・全コピー除去）、`merkle.rs`、`json.rs`、`store.rs`、`coordinator.rs`、`node.rs`、`bench.rs`。EVM 統合が触るファイルのうち重なるのは `core.rs`（apply の分岐・make_genesis・proposal のヘッダと文脈）、`merkle.rs`（partition_roots）、`node.rs`（submit_tx）。
- マージ方針:
  1. 開発は v1.7.7 ベースの `v180-evm` で行う。新しいコードは新モジュール・新 crate（`fortress-evm`、`fortress-core/src/evm_contract.rs`、`fortress-evm-rpc`）に集め、既存ファイルへの変更はフラグで囲った最小限のフックにする。
  2. v1.7.8 が確定したら、その上に rebase する（衝突は上の 3 ファイルに限られる見込み）。rebase 後に §10.1 の回帰と §10.5 のフラグなし性能を再計測する。
  3. v1.7.8 の「3/4 コミットで返す」変更に合わせ、RPC はノードがコミット済みのストアから読んだブロックだけを receipt として返す（未確定のものは返さない）。
- 配布: v1.8.0 の zip は slim 方式・dict 形式マニフェストで作り、展開後に同梱の `verify_source_manifest.py` で検証する。

---

## 12. 常駐ネット（VPS）への適用：GO / NO-GO 基準（案）

前提: EVM 機能は **新しいジェネシスでしか有効にならない**。今の常駐ネット（`d8e89a98…92b8`）で EVM を使うには、チェーンのリセットか有効化高さでの hard fork（範囲外）が必要になる。そこで適用は 2 段階に分ける。

**段階 1: v1.8.0 バイナリをフラグなしの差し替えとして入れる**（EVM は無効のまま）。GO 条件:
- §10.1 の回帰がすべて 0 失敗。
- 常駐ネットのチェーンストアのコピー（box 上の隔離環境）を v1.8.0 で replay し、全ブロックのハッシュと state root がバイト同一。
- フラグなし性能が v1.7.8 と同等。
- 1 台ずつ差し替え（3-of-4 を維持）。ロールバックは旧バイナリ `.bak` に戻して `pm2 restart`。
- **オーナーの明示的な承認**。

**段階 2: EVM の利用**。推奨は、常駐ネットとは別の home・ポート帯・ジェネシスで **EVM テストネットを並行して立てる**こと（常駐ネットは変更しない）。GO 条件:
- §10.2〜10.4 がすべて合格（4 ノードで root 一致、MetaMask 相当の証跡あり）。
- RPC のリスンが loopback と Tailscale のみであることをポートスキャンで確認。
- revert/OOG/burn のケースで供給量保存が成り立つこと。
- 外部監査は未実施であることを明記する（production_check は NO-GO のまま。自己判定で GO にしない）。

---

## 13. 工数の目安（実装フェーズ）

| フェーズ | 内容 | 目安 |
|---|---|---|
| A | `fortress-evm` ライブラリの切り出し、ブロック文脈、遅延ロード DB、書き戻し規則、coinbase・burn の会計 | 2〜3 日 |
| B | fortress-core：`evm_raw_contract`、`evm_mode` フラグ、状態マップ、partition_roots、`evm_receipts_root`、`evm_raw_transfer` のガード | 2〜3 日 |
| C | fortress-node：pool への受け入れ、admission、バリア種別、インデックス DB | 1〜2 日 |
| D | `fortress-evm-rpc`（メソッド一式、安全対策） | 2〜3 日 |
| E | Python：`revm_exec apply` モード、core.py の分岐、verify_chain | 1〜2 日 |
| F | 参照ベクトルの取り込み、FORTYX 固有フィクスチャ、4 ノード統合、MetaMask 相当、性能計測 | 2〜3 日 |
| G | v1.7.8 への rebase、回帰の再実行、zip 化 | 1 日 |
| 合計 | | **約 11〜17 作業日相当**（ベクトルの不一致や rebase の衝突が多ければ延びる） |

---

## 14. リスク

| # | リスク | 影響 | 対策 |
|---|---|---|---|
| R1 | 実行結果の非決定性（HashMap の順序、precompile の実装差、ツールチェーン差） | 合意分裂 | BTreeMap で書き戻す、revm と依存を lock で固定、3 経路一致テスト、別スレッド数での再実行テスト |
| R2 | 供給量保存と EVM 意味論のずれ（SELFDESTRUCT の burn、coinbase 宛て送金） | 正当な tx でブロックが拒否される（活性の喪失） | burn→fee_pool、coinbase を通常アカウントとして扱う、専用テスト |
| R3 | ブロック処理時間の増大（30M gas の実行 × prevote と commit の 2 回再実行） | 確定遅延、BFT タイムアウト | ガス上限をベンチで調整する、v1.7.8 の再実行再利用（fix5）を EVM にも適用する |
| R4 | 状態肥大（ストレージが全状態 JSON に入り、毎ブロック全体をハッシュ） | TPS の漸減、メモリ増 | 監視と上限の検討、D-1 選択肢 2（ストレージ root 分離）を v1.9 の候補にする |
| R5 | 単位と経済性（1 単位 = 1 wei のため手数料が 21,000 単位以上、MetaMask 表示が 10^-18） | 利用者の混乱、手数料水準 | 文書化、別途オーナー判断（B-4） |
| R6 | 量子耐性 | EVM サブ台帳は secp256k1 署名で、ML-DSA-65 の保護外 | 既存サブ台帳と同じ位置づけであることを明記し、資産規模の上限を検討する |
| R7 | PREVRANDAO・TIMESTAMP が実時間・安全な乱数ではない | 時刻や乱数に依存するコントラクトの誤動作 | 文書化し、RPC の `web3_clientVersion` などにも注記 |
| R8 | v1.7.8 との衝突（core.rs / merkle.rs / node.rs） | rebase の工数、性能の退行 | フックを最小化、rebase 後に再計測 |
| R9 | pytest 756 件が box で実行できない | 回帰条件を確認できない | オーナーにテスト一式をもらう。もらえなければ「未実施」と報告し、数字は作らない |
| R10 | RPC の DoS（eth_call の重い実行） | RPC プロセスの停止（バリデータには波及しない設計） | 別プロセス、ガス上限、タイムアウト、セマフォ、Tailscale のみ |
| R11 | 第三者監査なし | 本番利用は不可 | production_check は NO-GO を維持 |

---

## 15. オーナーに確認したい分岐（まとめ）

1. 種別: `evm_raw_contract` を 1 種別追加し、`evm_raw_transfer` は残してコード宛てのガードを足す（A-1/A-2）。
2. tx 型: type 2（access list 可）＋ type 0（EIP-155）（A-3）。
3. 手数料: 実ガス × `min(cap, 1 + tip)`、全額 fee_pool、base fee は 1 に固定（B-1/B-3）。
4. 単位: v1.8.0 では 1 単位 = 1 wei のまま（B-4）。
5. ブロック文脈: TIMESTAMP = `T0 + h`、PREVRANDAO は親ハッシュから導出、COINBASE は予約アドレス、BLOCKHASH は直近 256 ブロック（§4）。
6. 状態: state JSON にマップ 3 つを追加、state root に自動で含める。SELFDESTRUCT の burn は fee_pool へ（D-1/D-3）。
7. receipts: ヘッダに `evm_receipts_root` を追加（フラグ有効チェーンのみ）（D-4）。
8. 仕様: Cancun と revm =43.0.3 で固定（§6）。
9. フラグ: `evm_mode: "evm-cancun-v1"`、パラメータはコードのバージョン表に固定（§7）。
10. RPC: 独立プロセス `fortress-evm-rpc`（§8）。
11. VPS: 段階 1（フラグなしの差し替え）と段階 2（別の EVM テストネット）に分ける（§12）。
