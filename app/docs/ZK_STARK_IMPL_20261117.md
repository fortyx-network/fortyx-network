# FORTYX ZK-STARK 実装（Phase 3+4）— 2026-11-17

## 位置づけ（正直なラベル）

本書は `docs/ZK_STARK_DESIGN_20261117.md`（Phase 1 選定＋Phase 2 試作）の続き、
**Phase 3（検証器のプール層統合）＋ Phase 4（プール一式＋出金型バリアント＋深さ拡張）**
の実装記録である。

- 実装は **研究 devnet 用・未監査**。本番投入不可のラベルは変わらない。
- プールはモジュール水準で end-to-end に動作し、テストで実証済み（後述）。
- **合意（core）への接続はパッチ提示まで**。`fortress/core.py` は統合担当が編集中のため
  本作業では編集していない。第7節のパッチを親側が適用した時点で初めて
  stark_* トランザクションがブロックに載る。それまでは `apply_tx` は
  stark_* 種別を「invalid chain or tx kind」で拒否する（fail-closed 側）。
- ZERONYTH 側の STARK 資産には一切触れていない。本実装は FORTYX の新規実装のみ。

---

## 1. 作ったもの（ファイル一覧）

| パス | 内容 |
|---|---|
| `rust/fortress-stark/src/air.rs`（改修） | AIR を深さ可変＋出金対応に一般化。`Layout`（深さ→行配置）、列 25 本、制約 22 本、アサーション 29 件 |
| `rust/fortress-stark/src/note.rs`（改修） | Witness に `payout` / `recipient` を追加、パスは可変長（=深さ）。ゼロ木ヘルパー `empty_leaf` / `zero_root` / `sparse_single_path` |
| `rust/fortress-stark/src/prover.rs`（改修） | 公開入力型を `PoolPublicInputs`（16 要素）に一般化 |
| `rust/fortress-stark/src/bin/stark_runner.rs`（改修） | CLI 拡張: prove/verify の新形式、`hash_elements`、`root_from_path`、`constants`、`bench` の深さ・payout 指定 |
| `rust/fortress-stark/tests/spend_proof.rs`（改修） | 18 件（従来 10 件の一般化＋深さ 20・出金・改ざん系を追加） |
| `fortress/rescue.py`（新規） | Rp64_256 の純 Python 実装（スポンジ・置換・木ハッシュ）。Rust とバイト一致をテストで実証 |
| `fortress/rescue_constants.py`（新規・生成物） | MDS/ARK 定数。`scripts/gen_rescue_constants.py` が stark_runner 経由で Rust 側から生成 |
| `fortress/stark_lab.py`（改修） | prove/verify 一般化＋ `hash_elements` / `root_from_path` / `bench` ラッパー。fail-closed 契約を明記 |
| `fortress/stark_pool.py`（新規） | プール本体＋ tx ディスパッチ `apply_stark`（bridge.py 前例踏襲） |
| `tests/test_stark_pool_20261117.py`（新規） | Python テスト 8 件（相互検証・金額 E2E・失敗系・多人数リプレイ・ディスパッチハーネス） |
| `scripts/gen_rescue_constants.py`（新規） | 上記定数ファイルの再生成スクリプト |

---

## 2. AIR の変更

### 2.1 深さの一般化（8 → 可変、プール既定 20）

- トレースは従来どおり **512 行 × 32 ブロック**固定。ブロック配分が深さで変わる:
  ブロック 0 = 入力コミットメント、1..=深さ = Merkle レベル、深さ+1 = ヌリファイア、
  深さ+2 = 出力コミットメント、残り = ダミー（レンジ制約の実行領域）。
- 行配置は `Layout`（`air.rs`）に集約: `root_row = 16·深さ+15`、
  `nf_row = 16·(深さ+1)+15`、`out_row = 16·(深さ+2)+15`、
  レンジセグメント開始行 `seg_start(i) = 16·(深さ+3) + 33·i`。
  深さ 8 では従来試作と同一の公開セル行（143 / 159 / 175）になることをテストで固定。
- 深さは **公開入力の 1 要素**として運ぶ。検証側は自分の期待する深さで AIR を構築する
  ため、深さ 8 の証明は深さ 20 の検証では通らない（テスト `wrong_depth_is_rejected`）。
- 上限は深さ **20**: 4 つのレンジセグメントが 512 行に収まる最大値
  （深さ 20 でセグメント終端は行 499）。プール既定も 20（2^20 葉）。

### 2.2 出金バリアント（同一 AIR の一般化）

別 AIR は作らず、ステートメントを一般化した:

- 公開入力（16 要素）: `root`(4)、`nullifier`(4)、`out_commitment`(4)、
  `fee`、`payout`、`recipient`、`depth`。
- 保存式は **`v_in = v_out + payout + fee`**。`v_out` は出金時の残高（change）ノートの額。
- 秘匿 spend は `payout = 0, recipient = 0` の特殊ケース（prover 側でも検証側でも強制）。
- `payout` と `recipient` は FEE と同じ方式で「定数列＋行 0 アサーション」で公開入力に
  束縛する。`payout` はさらに第 4 レンジセグメントと保存式で二重に束縛される。
  `recipient` は金額ではないためレンジ制約はなく、列の定数性＋アサーションのみで
  束縛する（Fiat–Shamir の公開入力としても混入される）。
- レンジセグメントは 4 本（v_in / v_out / fee / payout、各 32 ビット分解）。
  セグメントは隙間なく詰め、各セグメント開始への遷移で ACC を 0 に戻す。

### 2.3 試作から直した点（保存式チェックの分離）

試作の AIR では、セグメント 2 の終端チェック（chk2）と保存式チェック（cons）が
**同じ行 241 に同じ制約スロットで合算**されていた。この形では両者は「合計が 0」しか
強制されず、個別には強制されない。影響を精査した結果:

- 引き出し可能な価値の保存は破れていなかった（v_in のリンク chk1 と fee のリンク chk3 は
  単独行で個別に強制されており、範囲外の v_out を持つノートは次回の spend で
  chk1 を通らず永久に使えないため）。
- ただし v_out とそのレンジ証明のリンクが弱く、範囲外の額面の（使えない）ノートを
  作れてしまう健全性の甘さがあった。

本実装では保存式チェックを **専用の行**（最終セグメントチェックの次の行）に移し、
5 つのチェック全てが個別に強制されるようにした。文書として明記しておく。

### 2.4 証明しないこと（従来どおり＋追加）

- ヌリファイアの未使用性と root の鮮度は証明の外（プール側の状態検査、本実装で実装）。
- 出力ノートの所有者は入力ノートと同一 `sk`（AIR がそう束縛する）。
  **異なる所有者への秘匿送金はこのステートメントでは表現できない**（第9節）。

---

## 3. 深さ 20 の実測（本サンドボックス、release、中央値 9 回）

| 構成 | 証明時間 | 証明サイズ | 検証時間 |
|---|---|---|---|
| 深さ 8・spend（試作再掲に相当） | 90.7 ms | 56,480 B | 1.68 ms |
| 深さ 8・withdraw | 89.4 ms | 56,287 B | 1.62 ms |
| **深さ 20・spend** | **87.0 ms** | **57,092 B** | **1.63 ms** |
| **深さ 20・withdraw** | **88.9 ms** | **56,802 B** | **1.65 ms** |

- トレース長が 512 行で不変のため、深さ 20 化のコストはほぼ誤差範囲。
  証明サイズが試作（55,005 B）から微増したのはトレース幅 23 → 25 列のため。
- **オンチェーン包含コストの含意（正直な記載）**: 証明 1 件 ≈ 57 KB。
  tx policy に hex で載せると ≈ 114 KB/件。`core.proposal` のブロック上限
  1,000,000 バイトにより、証明付き tx は **1 ブロックに最大 8 件程度**しか入らない。
  検証自体は 1.6 ms 級で定額に近いが、データ量が実質のスループット上限になる。
  提出データの保持方針（tx データとして残すか検証後破棄か）は本番化の設計判断として残る。
- prover は利用者側（オフバリデータ）で回る前提。深さ 20 でも 90 ms 級・メモリ小で、
  ウォレット端末内で完結する規模（試作時の所感を深さ 20 で再確認）。

---

## 4. プールの状態機械（`fortress/stark_pool.py`）

### 4.1 状態（`state["stark_pool"]`、JSON 正規形）

| キー | 内容 |
|---|---|
| `depth` / `root_window` | 木の深さ（既定 20）/ 既知 root の保持数（既定 100） |
| `leaf_count` / `leaves` | 挿入済みコミットメント（hex 64 文字のリスト、挿入順） |
| `frontier` | 増分木のフロンティア（深さ本の digest hex） |
| `root` / `roots` | 現在の root / 既知 root の窓（古→新、現在 root を含む） |
| `nullifiers` | 使用済みヌリファイア（hex のリスト） |
| `total_in` / `total_out` / `fees` | 公開会計: 入金合計 / 出金 payout 合計 / プールから出た proof fee 合計 |

プールの資金は専用アカウント `POOL_ADDRESS = "fort1" + digest({"fortyx":"stark-pool/v1"})[:40]`
の通常残高として保持する。これにより `core.commit` の供給保存チェック
（残高合計＋fee_pool＋…＝総供給）はプール資金を自動的に数え、**パッチ後も保存則は無改造で通る**。
proof fee はプール残高から `state["fee_pool"]` へ移動する（バリデータ側収入として扱う）。

初期化は `init_pool(state, depth=20, root_window=100)`。**genesis には入れない**
（make_genesis の FYX 分岐に入れると state_root が変わり既存の FYX genesis ハッシュが
全て変わるため）。devnet ブートストラップで 1 回だけ呼ぶ運用とし、二重初期化は拒否する。

### 4.2 木とハッシュ（証明内外の一致）

- 木の外側計算は純 Python の `fortress/rescue.py`（Rp64_256 再実装、定数は Rust 側から
  生成した `rescue_constants.py`）。
- **相互検証（必須要件としてテスト実装）**:
  `hash_elements` を乱数入力 30 件＋境界ケースで Rust CLI と突合（全一致）/
  深さ 6 の木に 40 件挿入し、各時点でフロンティア root == 葉からの全再計算 root、
  さらに採取した葉の認証パスから **Rust 側が再計算した root == Python の root**。
- 空葉は `H(0)`（要素数 1 のハッシュ。コミットメントは要素数 4 でドメイン分離される）。
- 認証パスの生成は葉リストからの部分木再計算（空範囲はゼロ木で剪定）。
  本番規模ではノードストアが必要（第9節）だが、devnet の葉数では十分。

### 4.3 操作

| 操作 | 検査（全て通過後にのみ状態変更） | 適用 |
|---|---|---|
| `deposit(state, from, amount, commitment)` | プール初期化済み、額 1..2^32-1、残高十分、木に空き | 残高をプール口座へ移動、コミットメント挿入、`total_in += amount`、葉 index を返す |
| `spend(state, proof_hex, public_inputs)` | PI 厳格形式、深さ一致、payout=0・recipient=0、root が窓内、ヌリファイア未使用、木に空き、プール残高 ≥ fee、**STARK 検証** | ヌリファイア記録、出力コミットメント挿入、プール→fee_pool へ fee |
| `withdraw(state, proof_hex, public_inputs, recipient)` | PI 厳格形式、深さ一致、payout ≥ 1、**recipient_id(recipient) == PI.recipient**、root・ヌリファイア・残高・溢れ検査、**STARK 検証** | ヌリファイア記録、change コミットメント挿入、payout を受取人へ、fee を fee_pool へ、`total_out += payout` |

- **公開会計の不変条件**（各操作の最後に assert 的に検査し、壊れていれば Reject）:
  `balances[POOL_ADDRESS] == total_in - total_out - fees`。
  ノート額面は秘匿なので「未使用ノート額面の合計」は直接数えられない。
  数えられるのは公開口座の出入りだけであり、本不変条件が台帳側で検証可能な
  保存則の正確な形である。
- **失敗時の原子性**: 全検査→検証→変更の順で、変更は失敗し得ない段階でのみ行い、
  公開 API は bridge と同じく deepcopy ドラフトへ適用してから差し替える。
  失敗した操作は状態を一切変えない（テストで state root 不変を確認）。
- **検証器の配置**: 設計書の推奨どおり devnet 段階は Rust ブリッジ
  （`stark_lab` → `stark_runner` サブプロセス）。バイナリ欠落・クラッシュ時は
  StarkLabError → **Reject（fail-closed）**。黙って受理する経路は存在しない
  （テスト `test_verifier_bridge_failure_fails_closed`）。
- root の窓は挿入ごとに現在 root を追加し、古いものから捨てる。窓の外の root への
  証明は、証明自体が正しくても拒否する（鮮度はプールの責任という設計分担）。

---

## 5. E2E の証拠（テスト結果）

Rust: `cargo test --release` — **18 passed / 0 failed**
（置換一致、ハッシュヘルパー一致、深さ 8 の公開セル行の互換、深さ 8/20 の spend・
withdraw 正常系、誤 root / 誤ヌリファイア / 誤 out_commitment / fee 不一致 /
**payout 改ざん / recipient 改ざん / 深さ不一致**の各拒否、証明バイト改ざん 5 箇所、
保存式を壊す witness の証明前拒否）。

Python: `tests/test_stark_pool_20261117.py` — **8 passed**
（全体スイートは **570 passed / 1 skipped / 0 failed**、従来 556 から回帰なし）。

金額フローの実証（`test_money_flow_deposit_spend_withdraw_exact_balances`、深さ 20・実 FYX genesis）:

1. Alice に 10,000 を実ブロック（local_finalize）で送金 → 残高 10,000、プール 0。
2. deposit 1,000（ノート A）→ Alice 9,000、プール 1,000、`total_in=1000`。
3. 秘匿 spend（A 1,000 → ノート B 990、fee 10）→ プール 990、fee_pool +10、
   ヌリファイア 1 件、葉 2 件、B のコミットメントが期待値と一致。
4. 同じ証明の再提示（二重使用）→ Reject、プール状態 root 不変。
5. withdraw（B 990 → payout 400 を Bob へ、change ノート C 580、fee 10）
   → Bob 400、プール 580、`total_out=400, fees=20`、不変条件成立。
6. 改ざんした証明 → Reject「invalid stark proof」、状態不変。
   PI の欠落（depth なし）→ 形式エラーで拒否。spend への payout 混入 → 拒否。
   証明と異なる受取人への withdraw → 「recipient binding mismatch」で拒否。

その他: 窓 2 のプールでの古い root 拒否（証明自体は有効でも拒否）、未知 root 拒否、
検証ブリッジ故障時の fail-closed、二人（Alice/Bob）の交互シナリオ
（最終: プール 800、total_in 1100、total_out 180、fees 120、葉 5、ヌリファイア 3）、
同一操作列の独立リプレイで **pool state root が完全一致**、
ディスパッチハーネス経由の deposit/withdraw＋不良証明 tx の nonce 非消費。

---

## 6. tx エンベロープ仕様（パッチ適用後の形式）

標準エンベロープ（chain_id / kind / sender / recipient / amount / nonce / fee=1 /
policy / auth）を使い、`recipient == sender`（自己宛、bridge・staking と同じ規約）。

| kind | amount | policy |
|---|---|---|
| `stark_deposit` | 入金額（1..2^32-1） | `{"commitment": "<digest hex 64>"}` |
| `stark_spend` | 0 | `{"proof": "<hex>", "public_inputs": {...}}` |
| `stark_withdraw` | 0 | `{"proof": "<hex>", "public_inputs": {...}, "recipient": "<fort1...>"}` |

`public_inputs` は CLI 形式そのもの:
`{"root": ["<dec>",...×4], "nullifier": [...], "out_commitment": [...], "fee": "<dec>",
"payout": "<dec>", "recipient": "<dec>", "depth": 20}`。
sender は core の通常どおり署名者本人。spend/withdraw の sender は誰でもよい
（証明が認可そのもの。リレイヤ提出が可能）で、tx 手数料 MIN_FEE のみ負担する。

---

## 7. core ディスパッチパッチ（親側で適用する全文）

`fortress/core.py` は本作業では編集していない。以下を適用すれば stark_* が
ブロックに載る。`apply_stark` は `fortress/stark_pool.py` に実装済みで、
本節のパッチ＋初期化だけで動作する（ハーネスで同一経路を実証済み）。

### 7.1 種別の許可リスト（`apply_tx` 内、現行 179 行目）

```python
    if tx["chain_id"] != CHAIN_ID or tx["kind"] not in ("transfer", "set_policy", "grant_agent", "revoke_agent", "agent_transfer", "agent_call_contract", "deploy_contract", "call_contract", "evm_fund", "stake", "unstake", "withdraw_stake", "delegate", "undelegate", "withdraw_delegated", "distribute_staking_rewards", "claim_staking_rewards", "slash_equivocation", "bridge_lock", "bridge_mint", "bridge_burn", "bridge_release", "stark_deposit", "stark_spend", "stark_withdraw"):
```

### 7.2 ディスパッチ分岐（bridge 分岐の直後、現行 235–240 行目の後ろ）

```python
    if tx["kind"] in ("stark_deposit", "stark_spend", "stark_withdraw"):
        # ZK-STARK shielded pool (fortress/stark_pool.py). Research
        # devnet only, unaudited. Proof verification runs through the
        # Rust bridge and fails closed. See docs/ZK_STARK_IMPL_20261117.md.
        from .stark_pool import apply_stark
        apply_stark(state, tx, block_height=block_height, genesis_hash=genesis_hash)
        return
```

### 7.3 プール初期化（ブートストラップ、genesis の外）

devnet のセットアップ（genesis 生成直後、ブロック 1 の前）で 1 回だけ:

```python
from fortress.stark_pool import init_pool
init_pool(chain["state"])  # depth=20, root_window=100
```

make_genesis 内には入れないこと（FYX genesis の state_root / ハッシュが変わり、
既存チェーンとテストベクタが壊れる）。初期化されていない状態への stark_* は
`apply_stark` が「stark pool not initialized」で拒否する。

### 7.4 付随メモ（挙動を変えない/親の判断事項）

- `fortress/parallel.py`: FYX genesis（registry あり）の状態は既存の安全ゲートで
  常に逐次実行になるため、プール状態が疎プロジェクションに載ることはない。追加対応不要。
- `fortress/parallel_exec.py`: 未知種別は既定でバリアになるため stark_* も自動的に
  バリア扱い。明示するなら bridge 種別の隣に
  `"stark_deposit", "stark_spend", "stark_withdraw",` を追加（挙動は同一）。
- `fortress/admission.py` の `_KINDS` は現状 bridge 種別すら含んでいない
  （ネットワーク端の事前検査では bridge/stark とも fail-closed に弾かれるのが現状）。
  core と揃えるなら bridge 4 種＋stark 3 種を `_KINDS` に足す一行が別途必要。
  本パッチの範囲外として親の判断に委ねる。
- 状態キー `stark_pool` は JSON 正規形のみで構成され、`chain_store`（KV）の
  永続化・`state_root` の digest ともそのまま扱える（テストで確認）。

---

## 8. 検証器の配置（確定事項と本番方向）

- 現段階: **Rust ブリッジ**（`stark_runner` サブプロセス、forte_runner と同じ方式）。
  バイナリの版はクレートの Cargo.lock で固定。検証失敗・ブリッジ故障は常に拒否側。
- 本番方向: 設計書どおり `fortress-stark` クレートをライブラリとして将来の Rust
  ノード構成要素へ組み込むこと。FORTE コントラクト内での FRI 検証は非推奨（従来どおり）。
- 合意経路にサブプロセスを持つ運用リスク（バイナリ可用性・版管理）は残る。
  fail-closed のため可用性リスクは「止まる」方向に倒れる（安全性は倒れない）。

---

## 9. 残るギャップ（隠さない）

1. **合意への実接続はパッチ適用待ち**（第7節）。適用まではプールはモジュール水準の実装。
2. **異なる所有者への秘匿送金ができない**: 出力ノートは常に入力と同一所有者。
   他者への秘匿支払いは、受取人の鍵で作るコミットメントを束縛する別ステートメント
   （または鍵交換型のノート設計）が要る。現状の秘匿 spend は「自分のノートの移動・分割」。
3. **複数入力ノート（合体）が未対応**: 1-in/1-out のみ。小額ノートの合体は複数回の
   spend を連ねる必要がある。
4. **証明サイズ ≈57 KB が tx データとして重い**（第3節）。バッチ証明・再帰証明・
   データ保持方針は未設計。
5. **木のパス生成が葉リスト再計算**（devnet 規模前提）。本番はノードストア＋
   フロンティアからのパス供給が必要。純 Python Rescue は実測 1 ハッシュ ≈ 1.9 ms
   （挿入 1 回 = 深さ 20 本の merge で ≈ 40 ms）と遅く、大規模化すれば Rust 側への
   移管が要る（devnet のテスト規模では問題にならない）。
6. **ウォレット/prover UX は未実装**: ノート管理（sk/r の保管、葉 index の追跡、
   バックアップ）はウォレット側の今後の仕事。本実装は `build_witness` ヘルパーまで。
7. **未監査**: AIR の健全性（特に制約の抜け）は外部監査が前提（従来どおり）。
   推定セキュリティは Winterfell のモデルで約 120 bit 級（128 には届かない）も不変。
8. ステータス表示系（`integration_readiness.py` の `"stark": False`、
   `stage234_integration.py` の `zk_stark_present: False`）は他担当の所有物のため
   本作業では変更していない。実態は「プール実装済み・core 接続はパッチ待ち」に
   変わったので、親側で表示の更新を判断されたい。
