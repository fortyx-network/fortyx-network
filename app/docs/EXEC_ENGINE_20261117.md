# 統合実行エンジン（シャーディング＋並列実行の本線化）— 2026-11-17

オーナー指示「両方使うようにして」を受け、`fortress/sharding.py`（実シャーディング）と
`fortress/parallel_exec.py`（決定的並列実行）を、ブロック実行の実経路として統合した
新モジュール **`fortress/exec_engine.py`** を実装した。本書は (a) core.py への配線パッチ、
(b) Rust コア（fortress-core）向けの対応注記、(c) 既定 ON にしてもフォークしないことの
安全性の論証、(d) 逐次実行のまま残るものとその理由、(e) 等価性証明とベンチ結果を含む。

> 注：本タスクでは core.py / bft.py / network.py / Rust クレートは一切変更していない。
> 配線は以下のパッチを親（統合担当）が Rust 移植の着地後に適用する。

## 1. 設計：セグメント型ブロック実行

`exec_engine.execute_block(state, txs, height, *, shards=4, workers=4, backend="process",
validate=True, genesis_hash=None) -> (new_state, info)` が唯一の入口。シグネチャは
core.py が現在 `parallel_exec.execute_block` に対して行う呼び出し
（`block_height=` / `genesis_hash=` / `workers=` / `backend=` キーワード、戻り値
`(candidate, info)`）と互換のドロップインである。

各 tx は事前状態に対する純関数で 3 種に分類される：

| 種別 | 条件 | 実行方法 |
|---|---|---|
| cross | `transfer` / `agent_transfer` で sender/recipient のパーティション（`sha3_256(address)[:8] mod N`）が異なる | ShardedLedger のレシートプロトコル（後述の同期的決済） |
| barrier | `parallel_exec.analyze_tx` がバリアと判定（EVM 系、ステーキング系、ブリッジ系、STARK 系、静的解決不能な INVOKE、等） | その位置で素の `core.apply_tx` |
| wave | それ以外 | `parallel_exec` のキー単位ウェーブスケジューラ（書込み集合検証＋内部フォールバック付き） |

同種の連続 tx が 1 セグメントをなし、セグメントはブロック順に実行される。分類・
セグメント境界・ウェーブ・レシート順・フォールバック判断はすべて (事前状態, txs) の
純関数であり、全バリデータが同一結果を導く。

### レシートプロトコルの同期的決済（重要）

素の `ShardedLedger.apply_block` はレシートをブロック末尾で決済するため、
「クロスシャードで受け取った資金を同じブロック内で使う」tx があると逐次実行と
結果が変わり、さらに `xshard_outbox` / `xshard_consumed` の簿記キーが状態に残って
state_root が変わる。コンセンサス経路ではこれを許容できないため、本エンジンは
**debit leg の直後に credit leg を実行する（同期的決済）**。このとき 1 件の
クロスシャード送金の正味の効果は `apply_tx` と一致する：

- sender 側の全チェック（署名、ポリシー、nonce、残高）は sender キーの状態で
  行われ、それは全て送信元シャードに在る。
- 唯一の recipient 側チェック（残高オーバーフロー）は、debit leg が触れていない
  宛先パーティションの実残高に対して credit leg の前に実行され、超過なら
  逐次実行と同様にブロックごと Reject になる。
- コントラクト宛の送金は debit leg が宛先シャードのコントラクト集合を見て
  逐次実行と同じ Reject を返す。
- レシート簿記はブロック内スクラッチであり、全レシートが同一ブロック内で
  決済されるため、正準状態には決して現れない（出力から除去し、未決済が
  残れば内部ダイバージェンスとして扱う）。

なお `ShardedLedger` の非同期モード（ブロックを跨ぐ保留レシート）は台帳 API
としては残るが、コンセンサス経路は採用しない。ブロックの state_root は
ブロックだけの純関数でなければならないからである。

## 2. (a) core.py 配線パッチ

`fortress/core.py` の `_proposal_uncached` を次のように置き換える
（`FORTYX_PARALLEL_EXEC` はエンジンに内包され吸収される）：

```diff
 def _proposal_uncached(chain: dict, txs: list[dict]) -> tuple[dict, dict]:
-    from .parallel_exec import parallel_exec_enabled
-    if parallel_exec_enabled():
+    from .exec_engine import exec_engine_enabled
+    from .parallel_exec import parallel_exec_enabled
+    if exec_engine_enabled():
+        # Default (FORTYX_EXEC_ENGINE unset or != "0"): unified execution --
+        # sharded routing (receipt protocol, synchronous settlement) for
+        # cross-shard transfers + the key-level parallel wave scheduler +
+        # serial barriers, with per-block sequential-root validation and a
+        # deterministic sequential fallback (fortress/exec_engine.py,
+        # docs/EXEC_ENGINE_20261117.md).  The resulting state is identical
+        # to sequential execution, so enabling it is a node-local
+        # performance choice, not a consensus rule.  FORTYX_EXEC_ENGINE=0
+        # is the sequential escape hatch.  FORTYX_PARALLEL_EXEC is
+        # subsumed: the wave scheduler is one segment type of the engine.
+        from .exec_engine import execute_block
+        candidate, _ = execute_block(chain["state"], txs,
+                                     block_height=len(chain["blocks"]) + 1,
+                                     genesis_hash=chain["genesis"]["hash"],
+                                     shards=4, workers=4, backend="process",
+                                     validate=True)
+    elif parallel_exec_enabled():
         # Opt-in (FORTYX_PARALLEL_EXEC=1): key-level parallel execution with
         # post-execution write-set verification and serial fallback
         # (docs/PARALLEL_EXEC_20261117.md). The resulting state is identical
         # to the sequential path, so enabling it is a node-local choice, not
         # a consensus rule. Its process pool uses the spawn context (never
         # fork), and no code path in this codebase forks after server start,
         # so there is no shutdown_process_pools() call site to attach here.
         from .parallel_exec import execute_block
         candidate, _ = execute_block(chain["state"], txs,
                                      block_height=len(chain["blocks"]) + 1,
                                      genesis_hash=chain["genesis"]["hash"],
                                      workers=4, backend="process")
     else:
         from .parallel import configured_executor, execute_transactions
         workers, backend = configured_executor()
         candidate, _ = execute_transactions(chain["state"], txs,
                                             block_height=len(chain["blocks"]) + 1,
                                             workers=workers, backend=backend,
                                             genesis_hash=chain["genesis"]["hash"])
```

`proposal()` のメモ化は (genesis, height, parent, tx の正準バイト列) と状態オブジェクト
同一性でキー付けされており、エンジン選択はキーに影響せず、出力が同一である以上
メモヒット時の候補も同一になる。`commit()` は `proposal()` を再実行して検証するが、
エンジンが決定的であるため同じ候補が返る。

## 3. (b) Rust コア（fortress-core）向け注記

Rust 側スケジューラが Python エンジンと同一の state_root を出すための仕様は、
本質的に「出力＝逐次 `apply_tx` の出力」という一点に帰着する。内部並列度は
自由だが、決定性の参照として以下をそのまま写すこと：

1. **パーティション**：`partition(address, N) = int(sha3_256(address)[:8], BE) mod N`
   （fortress-core は shard_roots 用に既に保持）。EVM サブレジャーは
   `sha3_256("evm:" + addr)` 側（`partition_evm`）。
2. **分類**：cross 判定は kind ∈ {transfer, agent_transfer} ∧ 両端が正準
   fort1 アドレス ∧ パーティション相違。バリア集合は `parallel_exec._BARRIER_KINDS`
   と同一リスト＋「静的に解決不能なものは全てバリア」の規則。
3. **ウェーブ**：キー単位アクセス集合に対する最長路レベリング。順序付き
   マージ免除キーは `fee_pool`（整数和）とコントラクトの `last_call` スタンプ
   （ブロック順の後勝ち、末尾で一括マージ）の 2 つのみ。diff はブロック順に
   マージし、宣言外書込みがあればそのブロック全体を逐次再実行する。
4. **クロスレグ**：ブロック順に debit（送信元パーティション）→
   オーバーフローチェック（宛先パーティション）→ credit。レシート簿記は
   コミット対象の状態に含めない。
5. **バリア**：ブロック内の位置で逐次適用。
6. Rust 側で検証フォールバックを実装する場合、その判断は Python と同じ
   純関数（正準状態バイト列の比較）でなければならない。実装しない場合も、
   上記 1–5 の等価性がテストで担保される限り root は一致する。

## 4. (c) 安全性の論証：既定 ON でもフォークしない

1. **構成による等価性**：バリアは文字通り `apply_tx`。ウェーブは
   `parallel_exec` が tx 毎の書込み集合を検証し違反時は内部で逐次再実行する。
   クロス送金は §1 の同期的決済により 1 件毎に `apply_tx` と同じ正味効果を
   持つ。各セグメント実行器が等価であり、セグメントはブロック順に合成される
   ので、ブロック全体が等価になる。
2. **検証による等価性**：配線では `validate=True` を使う。全ブロックで
   逐次参照を実行し正準バイト列を比較する。いかなるダイバージェンス
   （root 不一致、片側だけ Reject、高速側の例外）も逐次結果への
   フォールバックとなり、`info["divergence"]` と `DIVERGENCE_LOG` に
   構造化記録される。ダイバージェンスは「出荷される状態」には決して
   ならず、報告すべきバグとして扱われる。
3. **決定性**：スケジュールもフォールバック判断も (事前状態, txs) の純関数。
   プロセスプールの結果はブロック順に消費される。時刻・乱数・辞書順への
   依存はない。したがって全ノードが同じブロックに同じ判断を下し、
   仮に高速パスにバグがあっても全ノードが一斉に逐次結果へ落ちるだけで、
   フォークにはならない。
4. **Reject の一致**：高速側 Reject は常に逐次参照と照合される
   （validate=False でも）。片側だけが Reject するケースはダイバージェンス
   として記録され、逐次側の結論が勝つ。

## 5. (d) 逐次実行のまま残るものと理由

- **バリア種別**（ブロック内の位置で逐次）：
  - `evm_raw_transfer`：sender は ECDSA リカバリまで静的に分からず、
    サブレジャー意味論も独立している。
  - `evm_fund`：ネイティブ台帳と EVM サブレジャーの二台帳結合。
  - ステーキング系（stake/unstake/withdraw_stake、delegate 系、
    distribute/claim rewards、slash）：レジストリ・エスクローという
    グローバル結合を持つ。
  - ブリッジ系（lock/mint/burn/release）：エスクローと wrapped の二台帳
    結合＋ロック状態機械＋閾値アテステーション。
  - STARK 系（deposit/spend/withdraw）：プールのグローバル状態と外部
    Rust 検証サブプロセスに直列化される設計。
  - 静的に INVOKE グラフを解決できない call、エンベロープ不正な tx。
- **クロスシャードのレグ自体**：1 件の送金は debit→credit の 2 段階
  プロトコルであり、ブロック順に実行する。異なる送金同士のレグの
  パイプライン化は将来課題（現行 ShardedLedger のレグはシャード全体の
  作業コピーを取るため、並行化には sharding.py 側の改修が要る）。
- **検証リプレイ**（validate=True の間）：§4-2 の保証の対価として意図的に
  残す。無効化は等価性コーパスの実績を積んだ後の運用判断。
- **転送検証フック有効時**（`transfer_verify` opt-in）：フックが残高
  マップ全体を読むため、ブロック全体が逐次になる。
- **`xshard_*` 簿記を含む入力状態**：生の ShardedLedger から出た状態は
  分割/マージ往復で簿記が保存されないため、逐次ガードに落とす。

## 6. 等価性証明（tests/test_exec_engine_20261117.py、21 件）

- ランダム混合コーパス：6 シード × 3 連鎖ブロック × 約 40 tx（送金
  intra/cross 強制混在、FORTE 呼び出し、INVOKE チェーン、リソース
  Vault、deploy、set_policy/grant_agent/revoke_agent、stake バリア）。
  全ブロックで完全状態一致＋state_root 一致、`DIVERGENCE_LOG` 空。
- FYX 連鎖ブロック：bridge_lock→（次ブロック）bridge_mint、delegate、
  stark_deposit、evm_fund、stake のバリア群を cross/wave 送金に織り込む。
- 実 STARK 証明（Winterfell）を使う stark_withdraw ブロック＋cross 送金。
- 全 cross ワーストケース（40/40 件）、シャード数 1/2/8、バックエンド
  serial/thread/process。
- Reject パリティ：nonce 不正（intra/cross）、過剰送金、署名改竄、
  nonce ギャップ、grant 無し agent_transfer、recipient オーバーフロー
  （cross）、コントラクト宛 cross 送金。
- 同一ブロック内「受け取って使う」依存ケース（§1 の反例）を専用テストで固定。

開発中に検証機構が捕捉した不一致は 1 件あったが、根因はエンジンではなく
テストハーネス側（参照実行へ genesis_hash を渡し忘れ、bridge の lock_id が
食い違ったもの）であり、修正済み。エンジン自体のダイバージェンスは
全コーパスを通じて 0 件。

## 7. ベンチマーク（scripts/bench_exec_engine_20261117.py）

条件：4,000 口座の状態、100 tx/ブロック × 5 ブロックの中央値、shards=4、
workers=4、backend=process。本サンドボックスは共有 1.5 vCPU であり
絶対値は移植性がない。

| ワークロード | sequential | parallel-only | sharded-only* | unified | unified+validate |
|---|---:|---:|---:|---:|---:|
| (a) intra 送金中心 | 13,182 tx/s | 3,309 | 527 | 3,171 | 2,232 |
| (b) mixed コントラクト | 6,227 | 1,845 | n/a | 364 | 338 |
| (c) 全 cross 送金 | 15,775 | 3,295 | 378 | 392 | 375 |

\* sharded-only はドロップイン等価ではない（遅延決済＋簿記キー）生スループット参考値。
n/a は raw ShardedLedger の文書化された制限（touched シャード外のコントラクトへの
INVOKE）に当たるため実行不能だったもの。参考：unified の serial バックエンドは
(a) で 6,857 tx/s（プロセスプールの IPC/ pickle 固定費が支配的）。

### 正直な読み

このサンドボックスでは統合パスは全ワークロードで逐次実行に**負ける**。
内訳は測定済みで：

- 逐次 `apply_tx` は安い tx では ~60µs/件と速く、機械的オーバーヘッドが
  支配する領域では何を被せても勝てない（parallel-only も同様に負ける）。
- cross の支配コストはレシートプロトコル側にある：レグ毎にシャード全体
  （~1,000 口座）の作業コピーを取るため ~2.6ms/件、加えて cross
  セグメント毎の ShardedLedger 構築（状態再分割）が 4,000 口座で ~25ms。
  (b) では cross tx が単発で散在しセグメントが断片化するため、この
  構築費が ~10 回/ブロック積み上がる。
- validate=True の逐次リプレイは設計通りのコスト（§5）。

### 統合パスが勝つ条件

- **実コア 4 つ以上＋コントラクト重いブロック**：tx 毎の計算量が機械的
  固定費（~1ms 級）を大きく上回ると、ウェーブ並列がそのまま効く。
  本サンドボックス（1.5 vCPU 共有）では並列度自体が存在しない。
- **シャード当たり口座数が小さい構成**（シャード数を増やす）：レグの
  コピー費はシャードサイズに比例する。
- **Rust 移植（ステージ2）**：同一スケジュールを GIL／pickle 無しで
  回せば固定費の桁が変わる。§3 の仕様はそのためのものである。
- なお現在のコンセンサス層の実測（BFT で ~388 TPS）に対しては、
  送金中心なら逐次実行（13k tx/s 級）が元々ボトルネックではなく、
  本エンジンの目的は「両戦略を証明付きで実経路にすること」にある。
  mixed の validate 有効時 ~338 tx/s は現行コンセンサス天井と同オーダー
  であり、実機では配分が逆転しうる。

## 8. 追補（2026-11-17, Task Y3）: クロスシャード・レグのパイプライン化

§7 のボトルネック（レグ毎のシャード全体コピー ~2.6 ms、クロスセグメント毎の
ShardedLedger 再構築 ~25 ms）を取り除いた。`fortress/sharding.py`（台帳 API
としての ShardedLedger、非同期決済）は無変更で、変更は `fortress/exec_engine.py`
のクロス経路のみ。公開シグネチャ・core.py 配線・validate=True の意味は不変。

### 変更点

1. **最小射影デビットレグ**（`_debit_leg`）: デビットレグは ShardedLedger を
   経由せず、候補状態に対する純関数として実行する。transfer/agent_transfer に
   ついて `core.apply_tx` が読み書きするエントリはすべて送信者キーであり
   （`parallel_exec.analyze_tx` の監査済みアクセス集合と一致）、宛先エントリは
   送信元パーティションに元々存在しない。したがって送信者のエントリだけを
   持つ射影の上で `apply_tx` を実行すれば、レグが触れる全キーについて
   シャード全体コピーと entry-for-entry に同じ結果が得られる。宛先クレジット
   は従来どおりレシートへ分離され、レシート本体（RECEIPT_DOMAIN、tx_digest、
   nonce、src/dst シャード、block_height）とレシート id は従来と同一。
   手数料は絶対値ではなく差分（delta）として返す。
2. **セグメント毎の台帳再構築の廃止**: パーティション分割・merged_state の
   往復そのものが消えた。`partition()` は lru_cache 済みのアドレス単位計算
   のみが残る。
3. **依存ウェーブによるレグのパイプライン化**（`_leg_waves`）: レグ j は
   {sender, recipient} のアカウント集合が交わる先行レグにのみ依存する
   （fee_pool は加算的な ordered merge でありレグを順序付けない --
   parallel_exec と同じ扱い）。最長路レベリングは (txs のアドレス列) の
   純関数。同一ウェーブ内のレグはアカウント非重複ゆえ可換であり、デビット
   射影をスレッドで並行計算してよい（backend が thread/process かつ
   workers > 1 のとき）。決済（送信者ライトバック → 宛先オーバーフロー
   チェック → クレジット）は常にブロック順に行う。

### 等価性の論証（§4 の構成による等価性への追加）

- 射影の正確性: デビットレグが読むのは policies/balances/nonces/agents/
  agent_spent/last_transfer_height の送信者エントリと contracts の宛先
  メンバーシップのみ（後者は宛先シャードに対する従来チェックと等価 --
  コントラクト記録は自身のアドレスのパーティションにしか存在しない）。
  ポリシー VM（fortress/vm.py）は副作用なし。fee_pool は加算のみ。
- ウェーブ内可換性: 非重複アカウントのレグ同士は互いの読み書き集合に
  触れない。宛先オーバーフローチェックは、その宛先を書く全先行レグが
  マージ済みの時点で評価される（同一宛先への複数レグは依存関係で直列化
  されるため、逐次実行と同じ残高を見る）。
- 決定性: レベリング・決済順・フォールバック判断はすべて (事前状態, txs)
  の純関数。スレッドの完了順は結果に影響しない（射影は純関数、マージは
  ブロック順）。
- Reject の一致: 従来どおり、契約宛 Reject は apply_tx の前、オーバー
  フロー Reject はデビット後・クレジット前に発生する（候補は破棄される）。

### 等価性証跡

- 既存コーパス tests/test_exec_engine_20261117.py（21 件）: 無変更で全合格。
  DIVERGENCE_LOG は空のまま。
- 新規の敵対的テスト tests/test_exec_engine_legs_20261117.py（8 件）:
  ウェーブ形状の単体検証、同一ブロック内で先行レグのクレジットに依存する
  クロス支出（スレッド/プロセス/逐次バックエンド）、同一宛先への2レグ目
  オーバーフロー、広いウェーブ内での契約宛 Reject、12レグ単一ウェーブの
  手数料・nonce・残高の厳密一致とスレッド下の反復決定性、同一送信者の
  順序付け、agent_transfer の agent_spent 累積上限。
- フルスイート: 650 passed / 0 failed / 1 skipped（従来 642 + 新規 8）。

### ベンチ（同一スクリプト・同一サンドボックス、同日に変更前1回・変更後2回）

| ワークロード | unified 変更前 | unified 変更後 | unified+validate 変更前 | unified+validate 変更後 | sequential（参考・同日） |
|---|---:|---:|---:|---:|---:|
| (a) intra | 1,258 | 800–1,747 | 1,148 | 1,209–2,475 | 11,669–14,800 |
| (b) mixed | 70 | 1,235–1,282 | 91 | 987–1,003 | 5,025–6,142 |
| (c) cross | 67 | 8,029–8,749 | 85 | 3,136–4,264 | 6,521–15,524 |

読み:
- (c) all-cross: unified は約120倍。残る逐次との差（約1.8倍）は射影構築・
  レシートの digest 計算・分類といったレグ毎の固定費であり、レグ本体の
  apply_tx は逐次と同一コードである。実コアでは署名検証（C 拡張が GIL を
  解放する）を含むデビット射影がスレッドで並行化されるため、この差は
  縮小しうるが、本サンドボックス（共有 1.5 vCPU）では測定不能。
- (b) mixed: 約18倍で parallel-only と同水準まで回復。逐次との残差は
  クロスレグではなくウェーブセグメントのプロセスプール IPC（従来からの
  課題で、本追補の対象外）。
- (a) intra: クロスレグを含まないため変化なし（測定値はウェーブ経路の
  分散の範囲内）。unified+validate が unified を上回る回があることからも、
  この領域の数値はノイズ支配である。
- unified+validate は設計上、逐次リプレイ＋正準バイト比較を毎ブロック
  払うため、その上限は逐次単独より必ず低い。(c) で 85 → 3,136–4,264。
