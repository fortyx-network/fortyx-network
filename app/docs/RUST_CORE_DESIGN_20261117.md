# Rust コア化設計（ステージ1：台帳・実行コア移植と差分証明）— 2026-11-17

## 0. 位置づけ

オーナー承認済みの方針：チェーンのホットパス（台帳状態機械）を Python から Rust へ移し、
Python/GIL の TPS 天井を外す。Python は**リファレンス実装**として残り、管理・UI 層も Python のまま。
本書はステージ1（決定論的コアの移植＋差分証明）の設計と実測結果である。

- 新規クレート：`rust/fortress-core/`（本ステージで追加。既存ファイルは一切変更していない）
- 差分ハーネス：`scripts/test_rust_core_differential.py`（slim zip の scripts/test_*.py 除外規則対象で問題なし）
- 結果サマリ：**339 チェック / 0 失敗**（詳細は §7）。Python pytest は **609 passed / 1 skipped / 0 failed**（無影響を確認）

## 1. 目標アーキテクチャとステージ分割

```
                    ┌────────────────────────────────────────────┐
  管理・UI (Python) │ dashboard / CLI / wallet 補助 / explorer    │  ← 変更なし
                    ├────────────────────────────────────────────┤
  ステージ3で切替    │ ノード運用面: 起動・監視・鍵管理は Python が保持 │
                    ├────────────────────────────────────────────┤
  ステージ2 (次)     │ BFT 合意 + ネットワーク (network.py / bft.py) │
                    │ ※ Python ノードと **ワイヤ互換**、混在 devnet 可 │
                    ├────────────────────────────────────────────┤
  ステージ1 (本書)   │ 台帳状態機械 fortress-core (Rust)           │
                    │ apply_tx 全種別 / proposal / commit / replay │
                    └────────────────────────────────────────────┘
        依存: fortress-engine (FORTE VM, 既存) / fortress-stark (stark_runner, 既存)
              fortress-evm-revm (EVM 実行, 既存・ステージ2/3 で統合)
```

### ステージ1（完了）：決定論的コア
- `fortress/core.py` の状態機械を Rust に移植：状態表現、全 tx 種別の apply、ブロック proposal、
  certificate 検証込み commit、チェーン replay（chain.json / KV 双方）。
- 合意トランスポートとネットワークはまだ Python。Rust 側は CLI（`fortress-core-cli`）として
  検証・replay・proposal を提供し、Python とバイト単位で一致することを差分で証明した。

### ステージ2（次）：BFT 合意＋ネットワークの Rust 化（ワイヤ互換）
- `fortress/bft.py` のメッセージ形式（ドメイン `FORTRESS/BFT-DEVNET/V1\0` + canonical 署名対象）と
  `fortress/network.py` の HTTP ペイロード形式を**そのまま**実装し、Python ノードと同一 devnet に
  混在できることを合格条件とする。本ステージで `bft.rs`（msg/certificate/equivocation 証明の検証）は
  既に移植済みで、残りは署名つき vote の生成・ラウンド状態機械・転送層のみ。
- 混在検証：4 ノード中 1〜2 ノードを Rust に置換した devnet で同一チェーンを再現すること。

### ステージ3：切替計画
1. Rust ノードを Python ノードと並走（シャドウ）させ、全ブロックで state_root 一致を監視。
2. バリデータの過半を Rust 化（混在のまま）。Python はリファレンスとして残置。
3. 不一致検出時は Python 側の結果を正として自動停止（fail-closed）。切替の最終判断はオーナー承認事項。

## 2. クレート構成（rust/fortress-core）

| モジュール | 対応する Python | 役割 |
|---|---|---|
| `json.rs` | `crypto.canonical/digest` | Python 互換 canonical JSON（§3.1）、i128  backed 値モデル |
| `crypto.rs` | `crypto.py` / `pq_lib.py` | アドレス導出、3 方式の署名検証・ML-DSA/Ed25519 署名 |
| `core.rs` | `core.py` | genesis、apply_tx 全種別、proposal、commit、verify_chain |
| `policy.rs` | `vm.py` / `core.validate_policy` / `forte_expr` | ポリシーVM、require_code 型検査 |
| `forte.rs` | `forte_contract.py` | プログラム検証（code_hash、型・効果解析、版数ゲート） |
| `contract.rs` | `forte_runtime` + `native_bridge` | fortress-engine `full_vm` 経由の原子的コントラクト実行 |
| `capability.rs` | `agent_capability.py` | エージェント呼び出しスコープ認可 |
| `staking.rs` | `delegated_staking.py` | 委任・報酬分配・スラッシュ、投票重み |
| `bft.rs` | `bft.py` | vote/certificate 検証、equivocation 証明 |
| `bridge.rs` | `bridge.py` | ロック/ミント/バーン/リリース、EIP-55 検証 |
| `stark.rs` + `rescue.rs` | `stark_pool.py` / `rescue.py` | プール状態機械、Rescue-Prime、証明検証は stark_runner へ |
| `merkle.rs` | `commitments.py` / `sharding.py` | tx_root、シャード分割ルート |
| `store.rs` | `chain_store.py` | KV ストア（SQLite）の読み取り・チェーン再構成 |
| `bin/fortress-core-cli.rs` | — | verify-chain / replay-txs / propose / commit / genesis / sigcheck / sign / bench-spec |

## 3. 決定論コントラクト（バイト同一性の定義）

### 3.1 canonical エンコーディング
`json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=True, allow_nan=False)` の UTF-8 出力を
両実装で完全一致させる。文字列エスケープは Python の規則を再現：名前付きエスケープ
（`\\ \" \n \r \t \b \f`）、0x20 未満と 0x7E 超（0x7F を含む）は `\uXXXX`（小文字 hex）、
astral 文字はサロゲートペア。数値は整数のみ（プロトコル上限 MAX_AMOUNT = 2^63−1、
FORTE ストレージは u64 最大まで）— 小数・指数表記の JSON 数値はロード時に拒否する
（有効なチェーンでは到達不能：Python 側の全数値フィールドが整数検証されるため）。
`digest(obj) = sha3_256(canonical(obj))` の hex。

### 3.2 state_root
`state_root(state) = digest(state)`。ブロックヘッダは
`{chain_id, height, parent_hash, transactions, tx_root, shard_roots, state_root}` で、
`hash = digest(header)`。tx_root はドメイン分離した Merkle ルート
（LEAF/NODE/EMPTY の各ドメイン＋奇数個時の末尾複製）。shard_roots は決定的分割
（アドレスの sha3 先頭 8 バイト mod 4）ごとの記録 Merkle ルートで、ネイティブ口座→EVM 口座の
順序まで含めて Python の素朴構築と一致させる（Python の高速パス・キャッシュは等価であることを確認）。

### 3.3 tx 意味論（種別ごと）
Python の `apply_tx` の分岐順・検証順・状態副作用をそのまま再現する。要点：

- 共通前段：フィールド集合の完全一致、署名者＝送信者（エージェント系を除く）、
  ガーディアン閾値フロー（送信者の**現**ポリシーに対して）、受取アドレス形式、手数料＝1 固定、
  nonce＝現値＋1、金額範囲。署名対象は `DOMAIN_TX + canonical(payload)`、
  ガーディアン票は `DOMAIN_GUARDIAN + canonical(payload)`。
- transfer / agent_transfer：ポリシーVM 実行（上限・許可リスト・クールダウン・require_code）、
  エージェント上限（累計 max_total は**変更前**に判定）、コントラクト宛送金禁止、自己送金は手数料のみ。
- set_policy / grant_agent / revoke_agent：検証規則（ガーディアン 1–5 名・閾値、require_code は
  forte_expr の型検査を通すこと、エージェント有効期限・上限・コールスコープ）を同一に再現。
- deploy_contract / call_contract / agent_call_contract：プログラム検証（§3.4）を毎回実施し、
  fortress-engine で原子的実行。デプロイ時の不変条件チェック、v2–v5 の `last_call` スタンプ、
  INVOKE の深さ上限 4・再入禁止・イベント帰属まで一致。
- evm_fund：policy キーは `{evm_address}` のみ、EIP-55 チェックサム検証（Keccak-256 使用）、
  サブ台帳クレジット。
- stake / unstake / withdraw_stake：自己宛・空ポリシーのみ、UNBONDING 12 ブロック、キュー上限 32。
- delegate 系（delegated_staking）：draft 交換方式の原子性、EPOCH 10 ブロック、分配予算
  `min(fee_pool//2, 10000)` をソート済み所有者順に按分、スラッシュ 5%（切り上げ）等。
  **委任系の成功 tx は `delegations[sender]={}` / `delegation_unbonding[sender]=[]` の
  空エントリを残す** Python の setdefault 挙動も再現する。
- bridge_*：FYX レジストリ必須、閾値アテステーション（委員会の min_quorum、重複不可）、
  状態遷移 locked→minted→burned→released の一方向性、draft 交換の原子性。
- stark_*：§5 参照。プール不変条件 `balances[POOL] == total_in − total_out − fees` を毎回検証。

### 3.4 FORTE プログラム検証
`verify_program` を完全移植：canonical サイズ上限 32,768 B、版数ごとのキー集合・マニフェスト、
識別子規則、型・効果解析（読み書き集合の宣言一致）、`code_hash = digest(code_hash を除くプログラム)`、
命令数え上げ、TAKE/PUT/INVOKE の版数ゲート（3–5）、不変条件の deploy 時解釈（ガス上限 1024）。
v4/v5 プログラムはデプロイ・呼び出しともに ML-DSA-65 認証を必須とする。

### 3.5 genesis
`make_genesis` を完全再現：バリデータ 4 または 7、キー集合の完全一致・重複禁止、
FYX は `native_symbol="FYX"` かつ供給量ちょうど 500,000,000 を要求し、委任レジストリ初期化と
`voting_mode="stake-weighted-v1"` を付与（レガシー genesis には voting_mode キー自体が無い）。
genesis ハッシュは hash キーを含まない dict の digest。`verify_chain` は origin
（`{initial_address, supply}`）から genesis を再構築して dict 単位で比較する点まで一致。

### 3.6 commit と供給量保存
commit は proposal の再計算・ヘッダ完全一致・certificate 検証（リスト形式＝sign_vote 列、
dict 形式＝BFT certificate）を実施し、**ブロック適用前**の状態から投票重みを取る
（stake-weighted-v1 のみ）。供給量保存式
`sum(balances)+sum(evm_balances)+fee_pool+sum(stakes)+sum(unbonding)+sum(delegations)
+sum(delegation_unbonding)+sum(staking_rewards)+(bridge_escrow − bridge_wrapped) == total_supply`
を両実装で検証する。

## 4. 署名の扱い（Rust 側）

| 方式 | Rust 実装 | Python 側 | 相互検証 |
|---|---|---|---|
| ed25519-demo | `ed25519-dalek` 2 | 純 Python（検証） | 両方向 ✓ |
| ML-DSA-65 (FIPS 204) | `ml-dsa` 0.1（RustCrypto、純 Rust） | pqcrypto / dilithium-py / OpenSSL EVP（pq_lib） | 両方向 ✓（検証鍵バイト一致、署名相互検証） |
| SLH-DSA-SHA2-128s (FIPS 205) | `slh-dsa` 0.2.0-rc.5（RustCrypto） | pqcrypto | Python→Rust 検証 ✓ |

- 鍵形式は Python と同一：SPKI/PKCS8 の PEM テキスト。アドレス導出は
  `sha3_256(alg + ":" + raw)`（PQ は PEM テキストバイト列そのもの）で一致。
- ML-DSA の秘密鍵は PKCS8 を解析し、seed 形式（先頭オクテット 0x80）/ 展開形式（0x04）/
  両方形式（0x30 SEQUENCE）を Python の pq_lib と同じ規則で取り出す。seed からは
  `SigningKey::from_seed` で Python（dilithium-py 展開）とバイト一致する検証鍵が得られることを確認済み。
- SLH-DSA はステージ1では**検証のみ**（署名は Python 側が担う）。秘密鍵を扱わないため安全側に倒した選択で、
  必要になれば同一クレートで署名も追加できる。
- 既知の差異（文書化）：Ed25519 の検証厳密性は実装依存の余地がある（dalek のデフォルト検証 vs
  Python 純実装の厳密チェック）。正直な署名とビット反転した署名については両者一致することを
  差分で確認済み。共因子系の特殊ケースは現行プロトコルでは到達不能（鍵は両実装とも正規生成のみ）。

## 5. ZK-STARK（stark_*）の扱い

証明検証は Python と**同一方式**：既存の `stark_runner`（fortress-stark / Winterfell）へ
JSON で `{op:"verify", proof_hex, public_inputs}` を渡し、`{"valid": bool}` を受ける。
ランナー解決順も Python と同じ（環境変数 `FORTYX_STARK_RUNNER` → リポジトリ内パス探索）、
応答上限 8,000,000 バイト、ランナー不在・異常終了・不正応答はすべて Reject（fail-closed）。
検証を偽装・省略する経路は存在しない。プール状態機械（深さ 20 の Merkle frontier、ROOT_WINDOW 100、
nullifier 管理）と Rescue-Prime ハッシュは Rust に移植し、Python 実装とルート一致を確認済み。
なお `init_pool` は Python でも genesis 外のブートストラップ手順であり、プールを含むチェーンは
どちらの実装でも「初期化済み状態スナップショットからの apply レベル replay」で検証する
（verify_chain が genesis から再現できないのは Python 側も同じ制約）。

## 6. 永続化（KV ストア）マッピング

`chain_store.py` の形式 `chain-store-v1`（SQLite）を読み取り側として完全再現：
- テーブル：`meta`（format/chain_id/genesis_hash/origin、値は canonical JSON）、
  `blocks`（height → canonical ブロック）、`state_kv`（マップ型フィールド）、
  `state_scalar`、`state_fields`（フィールド種別）、`heights`（height → state_root）。
- 再構成規則：フィールド種別の検証、tip の state_root 照合、ブロック連結検証まで Python と同一。
- ロード優先順位（`load_chain_dir`）：KV が存在すれば原則 KV が正。ただし meta の
  `chain_json_sha3` と実ファイルの fingerprint が食い違う場合は chain.json を正とする
  （外部編集の検出）。KV が無ければ chain.json。
- 本ステージの Rust 側は**読み取り専用**。書き込み（ノードとしての永続化）はステージ2で
  同一形式のまま実装する（形式変更なし＝既存ホームをそのまま使える）。

## 7. パリティ検証戦略と実測結果

### 戦略
1. **フィクスチャ単体テスト**（クレート内 `tests/python_vectors.rs`）：Python 生成ベクトルで
   canonical 化・アドレス・Rescue・Merkle・分割ルートを固定。
2. **チェーン差分**（`scripts/test_rust_core_differential.py`）：Python で全 tx 種別を含む
   チェーンを生成し、(a) verify-chain（chain.json と KV の両方）、(b) ブロックごとの
   状態 digest 比較（replay-txs）、(c) 逆方向（Rust proposal ヘッダ＝Python proposal ヘッダ、
   Python が commit 可能）、(d) genesis dict 完全一致、(e) 署名相互検証、で検証。
3. **敵対的ケース**：不正署名・nonce ギャップ/リプレイ・過大送金・手数料改変・ポリシー違反
   （上限/許可リスト/クールダウン/require_code/ガーディアン不足）・エージェント上限/失効・
   不正プログラム・ガス不足・ブリッジ閾値不足/再ミント・委任先不明・スラッシュ証拠再利用・
   STARK 二重使用（nullifier）等で accept/reject と成功時 digest の一致を確認。
4. **commit レベル**：票数不足、state_root 改ざん、ステーク重み不足、後述のオーナーリリースの特殊ケース。

### 実測（2026-11-17、本サンドボックス）
- チェーン A（レガシー genesis、口座/ポリシー/エージェント/コントラクト/EVM/ステーク）：44 ブロック
- チェーン B（FYX genesis、ML-DSA バリデータ、委任/報酬/スラッシュ/ブリッジ/BFT dict 証明書）：28 ブロック
- チェーン C（PQ ユーザー、SLH 送金、v4 コントラクト）：4 ブロック
- STARK プール（実 Winterfell 証明つき deposit/spend/withdraw）：4 ブロック（apply レベル）
- **合計 339 チェック / 0 失敗**。全ブロックで state_root 一致、最終状態 digest 一致。
- クレート単体テスト 4 件（フィクスチャ照合）全通過。Python pytest 609 passed / 1 skipped。

### ベンチマーク（同一マシン、参考値）
ブロック適用（ブロックごとの状態クローン＋逐次 apply、proposal と同じ意味論）で計測：

| 種別 | Python | Rust | 倍率 |
|---|---|---|---|
| Ed25519 送金 2,000 件 | 5,612 tx/s | 12,190 tx/s | ×2.2 |
| ML-DSA-65 送金 1,000 件 | 1,085 tx/s | 1,904 tx/s | ×1.8 |
| FORTE コール 1,000 件 | 2,440 tx/s | 6,399 tx/s | ×2.6 |

**注意**：本サンドボックスは 1.5 共有 vCPU で絶対値は実機と大きく異なる。また本計測は
「ブロックごとに状態全体を複製する」現行 proposal 意味論を両実装で揃えたもので、
複製コストが両者の大半を占める（＝倍率が小さく出る）。ステージ2/3 で KV バックの
増分状態に移れば複製は消え、差は広がる見込みだが、これは予測であり実測ではない。

## 8. 文書化された除外・コーナーケース

1. **evm_raw_transfer はステージ1の対象外**：EIP-1559 エンベロープ解析・RLP・ECDSA リカバリ
   （＋任意の revm 検証サブプロセス）は Python 側に残る。Rust 側は明示的に Reject する
   （黙って通す経路はない）。ステージ2で fortress-evm-revm と合わせて移植する。
2. **bridge_release のオーナー実行クirk（Python 挙動を忠実に保存）**：リリース実行者が
   ロック所有者本人だと、Python の apply は成功するが払い戻しクレジットが送信者残高の
   代入で上書きされ、commit の供給量保存チェックでブロックが落ちる。Rust も代入順序を
   そのまま再現し、差分で「proposal ヘッダ一致＋両実装とも commit 拒否」を確認済み。
   これは Python 側の既存挙動であり、本ステージでは修正しない（リファレンスが正）。
3. **コントラクト実行前の全レジストリ検証**：Rust 側は呼び出し前にレジストリ内全プログラムを
   検証する。Python はフレーム単位で検証するため、不正な無関係プログラムを含む手作り状態では
   結果が異なり得るが、そのような状態はプロトコル経由では到達不能（デプロイ時に検証される）。
4. **transfer_verify は無効として扱う**：Python でも環境変数 `FORTRESS_TRANSFER_VERIFY=rust` の
   ときだけ有効な任意機構で、デフォルトは無効。Rust コアはデフォルト（無効）と一致させる。
5. **非整数の JSON 数値はロード時に拒否**（§3.1）。有効チェーンでは到達不能。
6. **Python の並列実行パスは最適化であり契約ではない**：proposal の逐次適用と等価であることが
   前提で、Rust は逐次意味論を正とする（並列版との等価性は Python 側の既存テストが担保）。

## 9. 使い方

```
cargo build --release            # rust/fortress-core/
target/release/fortress-core-cli verify-chain --home <node home>
target/release/fortress-core-cli verify-chain --chain <chain.json>
PYTHONPATH=. <venv>/bin/python scripts/test_rust_core_differential.py
```

## 10. 追補（2026-11-17、Task Y1）: §8.1 の解決と SLH-DSA 署名

ステージ1の残件2件を本追補で解決する。**§8.1（evm_raw_transfer 除外）と §4 の
SLH-DSA「検証のみ」の記述は本節に置き換わる**。§8.2〜8.6（bridge_release クirk、
transfer_verify の扱い等）は不変。Python ファイルは一切変更していない（差分
ハーネスの拡張のみ）。

### 10.1 evm_raw_transfer を fortress-core に実装

新規モジュール `rust/fortress-core/src/evm.rs` に、Python の適用パス
（`core._apply_evm_raw`）とその依存部品を忠実に移植した：

- **RLP**（`evm_rlp.decode/_parse/encode`）：正準性フォルトを全て再現
  （単一バイト規則、長形式の長さ規則、先行ゼロ長さ、深さ上限16、リスト要素
  上限1024、末尾データ拒否）。
- **EIP-1559 構文**（`parse_eip1559_syntax`）：12フィールド、アクセスリスト
  形状、`_u64` の「32バイト以下・先行ゼロ禁止」、y_parity/r/s の範囲、
  tip ≤ cap、gas ≠ 0。
- **ECDSA リカバリ**（`evm_signed_lab.recover_eip1559`）：`k256` 0.13
  （RustCrypto、新規依存）の `VerifyingKey::recover_from_prehash` を使用。
  Keccak-256 は既存依存の `sha3` クレート（既知答照合済み）。Python が
  リカバリ後に行う OpenSSL 検証は、リカバリ成功と数学的に等価（復元鍵は
  同一ダイジェスト上の (r, s) を構成上検証する）ため、k256 の成否と一致する。
- **整数の扱い**：Python は上限なし int で比較・乗算してから MAX_AMOUNT
  境界で落とす。Rust 側は最小ビッグエンディアンバイト列のまま比較・+1・
  min・×21000・gas_limit × max_fee を行い、**巨大値（最大256ビット）が
  Python と同じ場所で落ちる**ことを保証する。
- **再現したクirk**：
  - `core.Reject` は `ValueError` のサブクラスであるため、`_apply_evm_raw`
    の try 内で投げた 'EVM envelope must be canonical lowercase hex' は
    自身の `except (SignedLabFault, ValueError)` に捕捉され、外部には常に
    **'EVM signature/encoding rejected'** として現れる。パース/リカバリ
    領域の全失敗は Rust でもこの単一メッセージに統一した（Python でも
    'canonical lowercase hex' の文面が外に出ることはない）。
  - 値 0 の送金は新規受取人に対しても `evm_balances` に 0 のエントリを
    作る（Python の代入順序をそのまま再現。state_root に影響する）。
- **残る意図的な非対称**：任意機構 `FORTRESS_EVM_BACKEND=revm-verify`
  （revm 再実行による照合）は Rust 側では行わない。§8.4 の
  `transfer_verify` と同カテゴリで、パリティはデフォルトバックエンド
  （'python'、revm 照合なし）に対して取る。非デフォルトの環境変数を
  設定したノード同士では結果が異なり得ることをここに明記する。

### 10.2 SLH-DSA-SHA2-128s 署名を実装（検証のみを解除）

調査の結論：**手書きは不要だった**。ステージ1から依存している RustCrypto
`slh-dsa` 0.2.0-rc.5 が FIPS 205 の署名・鍵生成を完備していた
（`SigningKey: Signer`、`slh_keygen_internal`、`slh_sign_internal`、
raw SK からの `TryFrom`）。同クレートの検証側はチェーン C の差分で
pqcrypto と一致済みであり、署名側も同じパラメータセット機械を使う。

- `crypto::sign` に SLH 分岐を追加。鍵の取り出しは pq_lib の
  `_slh_raw_sk` をそのまま再現：OpenSSL 3.5 形式（PKCS#8 私有オクテットが
  64バイトの FIPS 205 秘密鍵そのもの）と、レガシー種のみ形式（内側
  OCTET STRING の SK.seed ‖ SK.prf を、PKCS#8 [1] フィールドに埋め込まれた
  公開鍵で補完。pq_lib.sign が公開鍵を別途渡されない場合の経路と同一）。
- 署名は FIPS 205 の決定的変種（opt_rand = PK.seed、クレートの
  `Signer::sign`）。Python (pqcrypto) はランダム化変種を出すが、検証は
  どちらの変種もどちらの実装でも通る。
- 相互検証の実測（差分ハーネス内）：
  - Rust 署名 → Python 検証 ✓（両 PKCS#8 形式とも）
  - Python 署名 → Rust 検証 ✓（両形式とも。従来の sigcheck も継続）
  - **鍵生成の種パリティ**：pq_lib.keygen 自体はランダムだが、FIPS 205 の
    導出は (SK.seed, SK.prf, PK.seed) の純関数である。Python 生成鍵の
    3成分を Rust の `slh_keygen_internal`（CLI の新モード `slh-keygen`）
    に渡すと、秘密鍵64バイト・公開鍵32バイトともバイト一致した。

### 10.3 差分の更新

`scripts/test_rust_core_differential.py` を拡張し、**339 → 440 チェック /
0 失敗**：

- チェーン E（evm_fund で資金供給した EIP-1559 ブロック×4 を含む全5ブロック）
  の verify-chain（chain.json）と replay-txs。
- adversarial-evm 29ステップ：nonce ギャップ/リプレイ、残高不足、厳密な
  全額送金、ルール v2 の拒否と境界受理、誤チェーン ID、署名バイト改変、
  コントラクト生成、calldata、アクセスリスト、ゼロアドレス、ガス下限、
  max_fee < 1、tip > cap、gas 0、y_parity = 2、r = 0、s の可鍛性形、
  先行ゼロ整数、末尾データ、レガシー接頭辞、大文字 hex、封筒の余分な
  キー/誤 chain_id、値の境界（2^200、MAX_AMOUNT+1）、自己送金の厳密一致、
  新規受取人への 0 送金。
- 受取人オーバーフロー（MAX_AMOUNT−10 への +11 拒否 / +10 受理 / 満杯後の
  +1 拒否）と手数料プールオーバーフロー（境界受理 / 超過拒否）。これらは
  供給上限内では evm_fund 経由で到達できないため、stark スナップショット
  replay と同様に手作り状態から両実装の一致を確認した。
- SLH-DSA：Rust 署名→Python 検証（2形式）、鍵生成種パリティ、
  レガシー形式の Python 署名→Rust 検証。
- クレート単体テスト：evm の新規3件（Keccak 既知答、RLP 正準性、
  ビッグ整数演算）＋従来のフィクスチャ4件が全通過。fortress-node の
  テスト12件も継続通過（admission は封筒レベルの事前検査のみで、
  適用は fortress-core 経由）。
