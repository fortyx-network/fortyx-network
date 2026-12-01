# コア改修レポート（Task C: コンセンサス/コア バッチ）— 2026-11-17

対象: FORTYX v1.4 開発コピー（`fortyx-v1.4-dev`）。本書は5項目の設計・変更ファイル・
テスト数・ベンチ前後・残ギャップを記録する。ステータス文書（`vm_parity.py`、
`production_check` のステータス文字列）は変更していない（項目3で chain の読み込み
経路だけを KV 対応に差し替えた。文字列・判定は不変）。

## テスト総括（先に結論）

- 変更前ベースライン（引き継ぎ値）: **432 passed / 9 env-failed / 6 skipped**
  （サンドボックス OpenSSL 3.0.13 に ML-DSA が無いための環境失敗）。
- 本バッチ完了後のフル実行（2026-11-17、本作業末尾）:
  **552 passed / 1 skipped / 4 subtests passed / 0 failed**。
  `FORTYX_ALLOW_PLAINTEXT_KEYS=1` の有無どちらでも同結果を確認した。
- 差分の内訳: 旧 env-failed 9件は Task A（`pq_lib`）で ML-DSA-65 がサンドボックス内で
  動作するようになったため解消。テスト総数の増加（447→553）は、並行エージェントの
  追加テスト（revm / stark / UI / security / release 系）と、本バッチの新規26件
  （内訳は各項目参照）。**本バッチ起因の回帰はゼロ**。

---

## 項目1: デフォルト署名 = ML-DSA-65

### 設計
新規 `fortress/identity.py` が単一の解決経路を提供する。

- `pq_available()`: 公開 API `new_wallet(PQC)` の試行鍵生成で PQ エンジンの有無を
  判定（結果はキャッシュ）。`pq_lib.engines_available()` には依存しない
  （同関数は現在 `algorithm` 引数が必須の署名に変わっており、無引数呼び出しは
  TypeError になる — PQ 担当への申し送り事項。本モジュールは影響を受けない）。
- `resolve_algorithm()` の優先順位: 明示引数 > 環境変数
  `FORTRESS_SIGNATURE_ALGORITHM` > ML-DSA-65（PQ 利用可能な場合）> 例外
  `PQUnavailableError` で **fail-closed**（黙って Ed25519 に落とさない）。
  Ed25519 デモは「明示引数 `ed25519-demo`」または
  `FORTRESS_SIGNATURE_ALGORITHM=ed25519-demo` + `FORTRESS_ALLOW_ED25519_DEMO=1`
  の二重指定でのみ選択可能（明示的 opt-in）。
- `algorithm_label()` がデモを `DEMO ONLY — NOT post-quantum` と表示。
  `Node.status()` に `signature_label` を追加し、`init` のコンソール出力にも表示される
  （実測: バッチ比較スクリプトの初期化出力に
  `ed25519-demo (DEMO ONLY -- NOT post-quantum; explicit dev opt-in)` と表示）。
- 既存 Ed25519 アイデンティティの wire 形式・アドレス導出は一切変更していない。

### 変更ファイル
- 新規: `fortress/identity.py`
- 変更: `fortress/network.py`（`init` のデフォルト解決、`Node.status`）、
  `fortress/cli.py`（`init` のデフォルト解決、両 CLI の `--algorithm` デフォルトを
  `None`→解決に変更）、`fortress/launcher.py`（`ed25519-demo` ハードコードを撤去）

### テスト
`tests/test_default_signature_v240.py`: **8 passed**。

### 残ギャップ
- `benchmark.py` の明示 DEMO ウォレット、`dashboard.py` のブラウザウォレットは
  担当外として未変更（前者はベンチハーネスの明示的選択、後者は UI 担当の項目）。

---

## 項目2: ステーキング → 議決権（stake-weighted quorum）

### 設計
- `fortress/delegated_staking.py`:
  - `MIN_VALIDATOR_SELF_STAKE = 100`。重み = 自己委任 + 他者からの委任、ただし
    **自己ステークが MIN 未満のバリデータは他者委任分が重みに算入されない**
    （自己ボンド分のみ）。アンボンディング中の金額は常に重みに算入しない。
  - `voting_weights(state, validators)` が重み表を返し、レジストリ無し/総重み0の
    場合は `None`（= 従来の等重みブートストラップにフォールバック、文書化済み）。
  - `weighted_quorum(total) = (2*total)//3 + 1`。
  - スラッシング（正規の二重投票エビデンス、5%・切り上げ）は自己ステークと委任の
    双方を削るため、重みが即座に減少する。
- `fortress/core.py`: FYX genesis に `"voting_mode": "stake-weighted-v1"` を追加
  （レガシー genesis はバイト同一のまま、モードは `"equal-weight-legacy"`）。
  `consensus_weights(chain)` は **ブロック適用前** の状態から重みを導出。
  `commit()` は BFT dict 証明書とレガシー list 証明書の双方に加重 quorum を強制。
- `fortress/bft.py`: `certificate()` / `verify_bft_certificate()` が `weights=`
  キーワード引数を受け付ける（`None` = 従来の等重み）。
- `fortress/network.py`: timeout 証明書検証（`_verify_bft_request`、`bft_propose`）、
  prevote 証明書（`bft_precommit`）、`gather_timeouts`、`finalize_bft` の gather、
  `finalize()` の単一ラウンド確認に重みを配線。

### 実証した数値（テスト内）
重み 6000/100/100/100（v0 = 自己1000 + 委任5000）、総重み 6300、quorum 4201。
v0 単独で可決、v1+v2+v3 では証明書レベル・commit レベルの双方で拒否。
委任解除で v0 の重みは 6000→1000 に即時低下、12ブロックのアンボンディング期間前の
出金は拒否、期間後は成功（残高 4998→9997 を厳密に確認）。スラッシングで v0 の重みは
6000→5700（自己 1000→950、委任 5000→4750）。

### テスト
`tests/test_staking_voting_v240.py`: **7 passed**。関連スイート（delegation v130、
bft hardening v220、security v080、fortyx native asset、fyx services/gateway、
bft remote leader v230）も全て通過。

### 残ギャップ
- 重みはブロック単位で再計算される（エポック固定ではない）。大規模化する場合は
  エポックスナップショット化が将来課題。
- 等重みは `voting_weights() is None` のブートストラップ経路として残置（レガシー
  genesis 互換のため意図的）。

---

## 項目3: 状態 KV ストア（chain.json 全量書き換えの置換）

### 設計
新規 `fortress/chain_store.py`（Python 標準ライブラリ sqlite3 のみ）。

- SQLite を WAL + `synchronous=FULL` で運用。テーブル: meta / blocks / state_kv /
  state_scalar / state_fields / heights。
- `append_block` は **1つの `BEGIN IMMEDIATE` トランザクション**でブロック行・
  状態差分（(field, key) 粒度）・tip を原子的に書く。
- `load_chain()` はブロック連結と tip の状態ルートを検証してから返す。
- `open_node_chain()`: chain.json の SHA3 フィンガープリントで権威を解決する。
  フィンガープリントが最後の import/export と一致すれば KV が権威。一致しなければ
  （外部で chain.json が書き換えられた場合）同一 genesis に限り再 import する。
  chain.json への export はノード起動時に1回だけ（ブロック毎ではない）へ変更。
  `load_chain_dir()` は読み取り専用版で、`production_check.py` がこちらを使う
  （ステータス文字列・判定は不変）。
- 開発中に発見・修正した2件: (1) 空 dict フィールド（例 `nonces: {}`）を
  `state_fields` の kind テーブルで保持。(2) HTTP ハンドラスレッドからのアクセスで
  sqlite 接続が死ぬ問題を `check_same_thread=False` + 内部 `threading.RLock` で修正。
- `fortress/network.py`: `Node.__init__` は `open_node_chain` を使用（`verify_chain`
  の全検証は従来通り実行）、`accept_block` は `store.append_block`、
  `sync()` は `import_chain` + export を使用。

### 実証
- リプレイ差分: 同一トランザクション列を旧 chain.json 形式と KV の双方で再生し、
  **全高で状態ルートが一致**。
- 増分 append == 全量 import（状態ルート一致）。
- chain.json ホームの移行でルート不変。Node の append 後は chain.json のバイトが
  変わらず、再起動した Node が KV から高さ1を復元。
- SIGKILL テスト: append 中に子プロセスを SIGKILL しても、ストアは常に
  「整合した prefix」としてロードでき `verify_chain` が通る（torn write なし）。

### テスト
`tests/test_chain_store_v240.py`: **5 passed**（うちクラッシュテストは ready
マーカーでタイミングを堅牢化し、3回連続通過を確認）。

### 残ギャップ
- 旧プロトタイプ `fortress/state_db.py` は未接続のまま残置（本実装とは別物。
  削除は担当外判断のため行っていない）。
- KV のコンパクション/スナップショット世代管理は未実装（研究 devnet の規模では不要）。

---

## 項目4: BFT ライブネス + パイプライニング + バッチ検証

### (a) ラウンド変更とロック解放
- `finalize_bft` を `_finalize_bft_attempt` + ラッパに再構成。ラッパはラウンドを
  自動エスカレーションする（予算のデフォルトはバリデータ数）。領収書に
  `round_attempts` を追加。決定的な Reject（不正 tx、ローカル commit 検証失敗）は
  リトライしない。新規 `_RoundFailure(Reject)` は `pending.json` を書く **前** にだけ
  送出され、エスカレーションが二重ブロードキャストを生まない。
- ロック解放は Tendermint 式 valid-round 証明による:
  `bft.json` の `locked: {height: hash}` 形式は **不変**（既存テスト互換のため
  並行 dict `locked_round: {height: round}` を追加）。ロックされたバリデータは、
  ロックラウンド ≤ vr < 現行ラウンド で、候補に対する（重み対応の）prevote 証明書が
  検証できる場合にのみ別候補へ投票できる。**タイムアウト証明書だけでは絶対に
  ロックを解かない**（既存の `test_bft_locked_value_survives_timeout_round_change`
  を含め全テスト通過）。
- 障害テスト（実プロセス）: 高さ1・ラウンド0 のリーダー node0 を SIGKILL した後、
  `finalize_bft` が `bft_round == 1`、`round_attempts == 2` で quorum commit に成功し、
  生存ノード全てが高さ1・同一ハッシュに到達することを確認。

### (b) パイプライニング
- `gather()` / `gather_timeouts` を early-quorum 化（証明書が検証できた時点で返り、
  遅延ノードを待たない）。
- 新規 `finalize_bft_batch(home, batches, ports)`: ブロック H の commit
  ブロードキャスト（`resume()`）を共有プールで実行しながら、H+1 の提案を
  ローカル検証済みチェーン上で先行実行する。H+1 の投票収集は H の quorum 確定後に
  のみ開始。quorum 喪失時は Reject で中止し、弱い確定は一切しない。
  `_RoundFailure` のバッチは通常の `finalize_bft` にフォールバックする。
- 計測（同一マシン・同一条件の相対比較、プレーン loopback、1 tx/ブロック×12）:
  逐次 `finalize_bft` **117 ms/ブロック** → `finalize_bft_batch` **108 ms/ブロック**
  （約8%改善）。小さなブロックでは投票収集が支配的で効果は小幅というのが正直な
  結果。大きな効果は (a) の「リーダー死亡時に止まらない」こと自体にある。

### (c) 署名検証の並列化
- エンジン側にバッチ検証 API は無いため、`bft._verify_all()` をプール化した。
  構造・メンバーシップ・重複チェックは逐次に残し、純粋な署名チェックのみ並列化。
  結果順序は入力順を保持し、最初に失敗する票の報告は逐次版と同一。
- モードは環境変数 `FORTRESS_BFT_PARALLEL_VERIFY` で切替: `process`（デフォルト）/
  `thread` / `0`（逐次）。`process` は単一スレッドプロセス（コーディネータ等）でのみ
  永続 ProcessPoolExecutor を使い、多スレッドのサーバプロセスでは逐次に
  フォールバックする（スレッド化 HTTP サーバ内での fork を避けるため）。
- 実測（参照サンドボックス、共有 CPU のため絶対値は負荷で変動）:
  - 一括 map（240件の ML-DSA-65 検証）: 逐次 **1.22 s** → プロセスプール **0.26 s**。
  - `certificate()` 経由（ウォームプール、4票/証明書）: ML-DSA-65 は逐次
    **27.9 ms/証明書** → プロセス **17.5 ms/証明書**（約1.6倍）。Ed25519 は
    4.0 → 4.3 ms で **効果なし**（検証が安く IPC が支配的）。
  - スレッドプールは両方式とも **最も遅かった**（ML-DSA 42.6 ms、Ed25519 13.7 ms。
    インプロセス検証が GIL に律速）。そのためデフォルトにはしていない。

### 持続ベンチ（before / after）
設定は TPS_OPT_20261117.md と同一: `scripts/bench_sustained_smoke_v200.py
--seconds 10 --target-tps 1000 --per-block 40`、4プロセス mTLS BFT、
ed25519-demo。

- **Before（本バッチ変更前・比較的静かな環境で計測）: 348 TPS、87ブロック、失敗0**。
- **After（本バッチ完了後）: 44 / 44 / 80 / 112 / 120 TPS（5回実行）、全て失敗0、
  ノードヘッド一致**。実行時の load average（1分）は約9→約2まで変動し、TPS は
  負荷と明確に連動した（load 約2 の最良ウィンドウで 112–120 TPS、p50 283–307 ms）。
- **正直な評価**: after 計測中、このサンドボックスでは並行エージェントの Rust
  リリースビルド・revm 差分検証・他者の pytest 実行が走っており、before と同一条件の
  A/B にはなっていない。環境要因が支配的であることは負荷連動の分散から明らかだが、
  「TPS が悪化していない」と断言もできない。**アイドルなマシンでの再計測が未実施の
  残課題**であり、本書の数値をもって性能の前後比較としないこと。正確性面の回帰は
  無い（全実行で失敗0・ヘッド一致、フルテスト通過）。
- 注意: ベンチスクリプトを手動実行する場合は Task F の鍵ポリシーにより
  `FORTYX_ALLOW_PLAINTEXT_KEYS=1` が必要（平文バリデータ鍵での serve 起動を拒否する
  仕様変更。pytest スイートは env 無しでも全通過を確認済み）。

### テスト
`tests/test_bft_liveness_v240.py`: **3 passed**（valid-round ロック解放ユニット、
リーダー SIGKILL 障害テスト、バッチドライバのパイプライン実行）。
既存の BFT 系（security v080、hardening v220、remote leader v230、sustained bench
v200）も全て通過。

### 残ギャップ
- アイドル環境での持続ベンチ再計測（上記）。
- ラウンドエスカレーションの予算はバリデータ数がデフォルト。長時間障害時の
  バックオフ戦略は未実装。

---

## 項目5: ブリッジ実送金（devnet スコープのみ）

### 位置づけ（重要）
新規 `fortress/bridge.py` は **FORTYX 研究 devnet 内部** のブリッジである。
同一 devnet 状態内に既に存在する2つの台帳 — ネイティブ FYX 台帳と EVM サブレジャー
（chain 913702 モデル）— の間で価値を移す。**実資産は一切扱わない。外部チェーンには
接続していない。ライトクライアントではない。本番ブリッジ基盤ではない。**
既存の外部オブザーバ（`external_bridge_watch`）は observe-only のまま未変更。

### 設計
全ステップが通常の署名付きトランザクションとしてコンセンサス再生されるため、
ブリッジ状態はチェーン状態（状態ルート）の一部になる。

- `bridge_lock`: 所有者がネイティブ FYX をエスクローし、ロック
  `{owner, dest_evm, amount, status: locked}` を記録。
  lock_id は {genesis, sender, nonce} のダイジェストで決定的。
- `bridge_mint`: リレーヤーがロックと **閾値アテステーション**（バリデータ
  レジストリの quorum 以上の署名。ドメイン `FORTRESS/BRIDGE-ATTEST/V1` で
  {genesis, action, lock_id, amount, owner, dest_evm} に束縛）を提出し、
  宛先 EVM アドレスにラップド分をクレジット。status: minted。
- `bridge_burn`: ロック所有者のみが同一 EVM アドレスからバーン。status: burned。
- `bridge_release`: バーンに対する閾値アテステーションでエスクローを所有者の
  ネイティブ残高へ返却。status: released。
- 状態遷移は一方向のみ。mint/release のリプレイは status チェックで拒否され、
  アテステーションは action と lock に束縛されるため流用もできない。
  閾値未満のアテステーション集合は拒否。
- 供給保存: `core.commit()` の保存則に `+ bridge_escrow − bridge_wrapped` を追加
  （エスクローが裏付け、ラップドが請求権。両方を数えると二重計上になる）。
  レガシー状態では `.get(..., 0)` により影響なし。
- 適用は delegated_staking と同じ draft-swap パターンで原子的。FYX genesis
  （レジストリ必須）でのみ動作する。

### テスト
`tests/test_bridge_devnet_v240.py`: **3 passed**。
- 往復フルドリップで厳密な残高検証（lock 400 → mint → burn → release、
  所有者・エスクロー・EVM 残高・fee_pool・faucet 残高まで一致、`verify_chain` 通過）。
- リプレイ mint 拒否、burn 前 release 拒否、非所有者 burn 拒否。
- 2-of-4 の閾値未満拒否、別 action 用アテステーションの流用拒否、
  非バリデータのアテステーション拒否。
- レジストリ無し（レガシー genesis）での拒否。

### 残ギャップ
- devnet 内モデルに閉じた実装であり、外部チェーンのファイナリティ証明・
  ライトクライアント検証・実資産カストディは一切含まない（設計上のスコープ外）。
- アテステーション収集はリレーヤーがトランザクションに同梱する方式。
  オフチェーンのリレー・ネットワーク自体は未実装。

---

## 申し送り（親エージェント向け）

1. `vm_parity.py` / `production_check` のステータス文字列は変更していない。
   項目3に伴い `production_check.py` の chain 読み込みだけを `load_chain_dir`
   （読み取り専用・KV 対応）に差し替えた。判定結果が変わる項目は無い。
2. `pq_lib.engines_available()` は現在 `algorithm` 引数が必須。呼び出し側があれば
   PQ 担当と要確認（本バッチは同関数を使用していない）。
3. 手動ベンチ実行には `FORTYX_ALLOW_PLAINTEXT_KEYS=1` が必要（Task F の仕様）。
4. 持続ベンチの after 値は並行エージェントの負荷下の計測であり、性能比較の
   結論には使えない。アイドル環境での再計測を残課題として明記した。
5. 本バッチの新規テストは合計 **26件**（8 + 7 + 5 + 3 + 3）、全て通過。
   フルスイートは **552 passed / 1 skipped / 0 failed**（ベースライン
   432 passed / 9 env-failed / 6 skipped から回帰なし）。
