# Rust 統合実行スケジュール（fortress-exec）— 2026-11-17

Python の統合実行エンジン（`fortress/exec_engine.py` ＋ `fortress/parallel_exec.py`
＋ `fortress/sharding.py` のレシート経路）を、docs/EXEC_ENGINE_20261117.md §3 の
決定性仕様に従って Rust に移植した。新規クレート **`rust/fortress-exec`** に実装し、
`fortress-core` には一切変更を加えていない（§6 参照）。

スケジュールは内部の実行戦略に過ぎない：全ブロックについて、生成される状態は
正準逐次実行（`fortress_core::core::apply_tx` をブロック順に適用）とバイト単位で
一致し、`Reject` は同じ条件で発生する。これを §4 の三者間差分ハーネスで証明する。

## 1. クレート構成

```
rust/fortress-exec/
  Cargo.toml                  依存: fortress-core (path), serde_json のみ
  src/lib.rs                  モジュール構成と安全契約の要約
  src/analyze.rs              parallel_exec.analyze_tx の移植（アクセス集合解析）
  src/schedule.rs             parallel_exec.build_schedule の移植（最長路レベリング）
  src/waves.rs                _project / _diff_writes / _apply_changes /
                              _run_isolated / _execute_waves /
                              execute_block_parallel / execute_block_serial の移植
  src/sharded.rs              ShardedLedger のエンジン使用分（分割・debit・claim・merge）
                              ＋ partition / partition_evm
  src/engine.rs               exec_engine.execute_block / _classify /
                              _execute_cross_run の移植
  src/bin/fortress-exec-cli.rs  差分ハーネス／ベンチ用ドライバ（exec-txs, bench）
```

単体テスト 7 件（partition の Python 実測ベクトル、アクセス集合、スケジュールの
レベリング、空ブロック恒等性）。`fortress-core` の既存公開 API のみを使用：
`core::apply_tx` / `core::state_root` / `core::MIN_FEE`、`json::Json` /
`json::digest` / `json::sha3_256`、`forte::analyze_effects` /
`forte::flatten_code` / `forte::derived_address`、`policy::MAX_AMOUNT`。

## 2. §3 仕様への対応

| §3 項目 | 実装 |
|---|---|
| 1. パーティション | `sharded::partition` = `int(sha3_256(address)[:8], BE) mod N`（fort1 正規表現検証付き）。EVM 側は `partition_evm` = `sha3_256("evm:" + addr)`。fortress-core の `merkle` 内 private 実装とは独立に再実装し、単体テストの実測ベクトルと差分ハーネスの全状態比較で一致を固定 |
| 2. 分類 | cross = kind ∈ {transfer, agent_transfer} ∧ 両端が正準 fort1 ∧ パーティション相違（sender == recipient は除外）。バリア集合は `parallel_exec._BARRIER_KINDS` と同一の 18 種＋未知 kind＋静的解決不能（INVOKE クロージャ解決失敗、call 先不明で決定的に reject するケースはバリアでなく波として扱う点も同一） |
| 3. ウェーブ | キー単位アクセス集合への最長路レベリング（`build_schedule` を逐行移植：キー→接触者インバーテッドインデックス、バリアの単独レベル化、"@all" キーの重なり規則まで同一）。順序付きマージ免除は `fee_pool`（整数和）とコントラクト `last_call` スタンプ（ブロック順の後勝ち、末尾で一括マージ）の 2 つのみ。diff はブロック順にマージし、宣言外書込み・fee デルタ ≠ MIN_FEE は ParallelSafetyError 相当としてセグメント全体を逐次再実行 |
| 4. クロスレグ | ブロック順に debit（送信元パーティションで素の `apply_tx`、クレジット分を outbox レシートへ変換）→ 宛先パーティションの実残高に対するオーバーフローチェック（超過は `Reject("recipient balance overflow")`）→ credit（claim）。レシート簿記はパーティション状態内部のみに存在し、`merged_state` は決して出力しない |
| 5. バリア | ブロック内の位置で素の `apply_tx` を逐次適用 |
| 6. 検証フォールバック | 任意実装。Rust 側は検証リプレイを持たない代わりに、検出可能な高速パス失敗（解析例外＝Python の例外経路、クロスレグの ShardFault＝Python の `_Divergence`）を Python の検証パスと同じ解決（ブロック全体の逐次結果を採用し info に記録）に倒す。等価性そのものは §4 の差分コーパスで担保 |

さらに Python エンジンの構造をそのまま写した点：

- 分類は**ブロック事前状態**に対して全 tx 一括で行う（セグメント境界は事前状態の純関数）。
- 波セグメント内部では、各ウェーブ開始時に候補状態に対してアクセス集合を再解析し、
  集合が動いていれば（in-block deploy 等）セグメント全体を逐次フォールバックする
  （`_execute_waves` の安全弁）。
- 孤立実行の結果はブロック順に消費し、最初（最小インデックス）の失敗が結果を決める。
- 入力状態が `xshard_*` 簿記キーを持つ場合はブロック全体を逐次実行する serial guard。
- ブロック tx 上限 100、Reject の伝播規則（波の孤立実行・バリア・debit の Reject は
  そのままブロック Reject、claim 側の ShardFault はフォールバック）も同一。

## 3. 内部戦略の相違（出力には影響しない）

1. **並列バックエンド**: Python は spawn プロセスプール／スレッド／serial の 3 種。
   Rust は scoped std スレッド（workers ≥ 2 かつ runnable ≥ 2 のとき）と inline 実行。
   結果はブロック順に消費するため、並列度は出力に影響しない。
2. **パーティション分割の実装**: Python の `_split_value` はコレクション×シャード毎に
   走査するが `partition()` がプロセス全体で lru_cache される。Rust は 1 パス
   バケッティング＋スレッドローカルな partition メモ（上限 2^18 件、Python の
   lru_cache 上限と同値）で同じ経済性を再現。生成されるパーティション状態は同一。
3. **diff の走査順**: Python の `_diff_writes` は `set` 和集合の順（不定）で変化を列挙するが、
   1 tx の変化同士は互いに素な部分（口座フィールド／@meta／ストレージ）への書込みであり
   マージ順は結果に影響しない。Rust は BTree 順（決定的）に列挙する。
4. **数値の等値**: Python の dict 等値では `1 == True` が真になるが、Rust の `Json`
   等値は Bool と Int を区別する。正準状態では apply が決定的な型だけを書くため、
   diff の見落としにはつながらない（fortress-core 段階1と同じ前提）。
5. **fee_pool の欠落**: Python の `_diff_writes` は `after["fee_pool"]` を直接引く
   （欠落は例外→フォールバック）。Rust は欠落を 0 とみなすが、その場合 fee デルタは
   MIN_FEE にならず SafetyError → 逐次フォールバックとなり、結果は同じ。
6. **transfer_verify フック**: Python 側の opt-in 機能で、Rust コアには対応物がない
   （段階1のパリティ範囲外）。有効化された Python ノードとは元々 apply 意味論が
   分かれる前提であり、本スケジュールの対象外として明記する。
7. **解析の異常系**: 畸形なプログラム記録（code がリストでない、invariant が数値等）
   では Python が例外を投げる経路を `AnalysisFault` としてブロック全体の逐次
   フォールバックに倒す。Python の検証パス（本線配線の既定）と同一の解決。

## 4. 等価性証明（scripts/test_rust_exec_differential.py）

三者間比較：(a) Python 逐次（`execute_block_serial`）、(b) Python 統合エンジン
（validate=True かつ validate=False、`DIVERGENCE_LOG` が空であることも assert）、
(c) Rust スケジュール（`fortress-exec-cli exec-txs`）。全ブロックについて
受理／拒否の一致、全状態ダイジェスト（正準バイト列の sha3-256）と state_root の
一致に加え、Python エンジンと Rust の **info 構造の一致**（セグメント種別と
tx 数、セグメント毎ウェーブ数、wave/barrier/cross 件数、settled レシート数）まで
比較し、Rust 側に divergence・wave fallback が無いことも assert する。

結果：**461 checks, 0 failures**（分岐ゼロ）。内訳のコーパス：

- ランダム混合ブロック連鎖（seeds 1–3 × 3 ブロック × 約40 tx：intra/cross 送金、
  FORTE 呼び出し、INVOKE チェーン、リソース Vault、deploy、set_policy/grant/revoke、
  stake バリア）
- 同一ブロック内「受け取って使う」依存ケース（同期決済の反例ケース）
- 全 cross ワーストケース（40/40 件）
- deploy → call ＋ cross の同一ブロック
- FYX バリア過重連鎖（bridge_lock → bridge_mint、delegate、stark_deposit、
  evm_fund、stake を cross/wave と織り交ぜて 2 ブロック）
- 実 Winterfell 証明による stark_withdraw ブロック ＋ cross 送金
- Reject パリティ 7 件：cross の nonce 不正・過剰送金・署名改竄、wave の nonce
  ギャップ、grant 無し agent_transfer、cross の recipient オーバーフロー、
  コントラクト宛 cross 送金
- シャード数バリアント（1 / 2 / 8）、xshard 簿記状態の serial guard、
  決定性（同一入力の 2 回実行がバイト一致）

副次確認：fortress-core 段階1差分（scripts/test_rust_core_differential.py）は
**440 checks, 0 failures** のまま（fortress-core 無変更の証跡）、Python 側の
tests/test_exec_engine_20261117.py も 21 passed のまま。

## 5. ベンチマーク（scripts/bench_rust_exec_20261117.py）

条件：apply レベル、1 パス = 10 ブロック × 100 tx、中央値 5 パス（CLI 内で計測、
各パスは初期状態の新鮮なクローンから開始、逐次側もブロック毎クローンで
Python の execute_block_serial と同条件）。スケジュール側は shards=4, workers=4。
本サンドボックスは共有 1.5 vCPU で絶対値のばらつきが大きい（同一の逐次計測でも
実行毎に ±数倍振れる）ため、相対関係として読むこと。全モードで最終状態
ダイジェストの一致を assert 済み。

| コーパス | Rust 逐次 | Rust スケジュール (w=4) | Rust スケジュール (w=1, 参考) |
|---|---:|---:|---:|
| 送金 mixed（4,000 口座、intra/cross 混在） | 65,717 tx/s | 670 tx/s | 653 tx/s |
| 送金 intra のみ（4,000 口座） | 65,710 tx/s | 8,663 tx/s | 22,365 tx/s |
| コントラクト過重（Two/Vault/Parent、200 口座） | 4,718 tx/s | 3,395 tx/s | 2,966 tx/s |

### 正直な読み

- **このサンドボックスではスケジュールは全コーパスで逐次実行に負ける。**
  Python 統合エンジンが EXEC_ENGINE §7 で計測した敗北と同じ構造で、比率も近い
  （Python: intra 13,182 → 統合 3,171 で約 4.2 倍差。Rust: 逐次が約 5 倍速い分、
  絶対値は 1 桁上だが相対構造は同じ）。
- mixed の支配コストはクロスセグメント毎の状態再分割（4,000 口座で
  セグメントあたり ~19 回/ブロック発生し、その都度 ShardedLedger を構築・
  マージする）。Python 側の計測（全 cross で 392 tx/s 級）と同族の数字。
- intra のみでは波機械の固定費（解析×3 パス、候補クローン、射影と diff）が
  ~60µs/件の安い送金に対して支配的。スレッド化（w=4）は 1.5 vCPU では
  スコープ生成費と競合でむしろ悪化し、w=1 が最速だった。
- コントラクト過重では差が最も小さく（逐次の約 72%）、tx 毎の計算量が
  固定費を相対的に小さくする。**勝つ条件は Python 側の分析と同一**：
  実コア 4 つ以上（ウェーブ並列が実在する）＋コントラクト重めのブロック、
  およびシャード当たり口座数の小さい構成（レグ・再分割のコピー費は
  シャードサイズ比例）。現行コンセンサス実測（BFT で ~388 TPS）に対しては
  送金中心なら逐次実行が元々ボトルネックではなく、本スケジュールの目的は
  Python 側と同じく「両戦略を証明付きで Rust の実経路にすること」にある。

## 6. fortress-core への変更

**なし。** 新規クレート `rust/fortress-exec` のみで完結し、fortress-core の
既存ファイル・意味論には一切触れていない。`partition` は merkle.rs の private
関数を再実装で回避した（§2 表の注記参照）。Python ファイルの変更もなし
（新規スクリプト 2 本の追加のみ）。
