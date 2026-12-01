# 自動並列実行の本格実装（2026-11-17）

## 概要

FORTE マニフェストの `parallel: auto` は、これまで宣言だけでブロック実行は逐次だった。
本作業で新規モジュール **`fortress/parallel_exec.py`** を追加し、**競合しないトランザクションを実際に並列実行し、結果が逐次実行とバイト単位で完全一致する**実行系を実装した。

既存の `fortress/parallel.py`（アカウント粒度の競合ウェーブ、`core.proposal()` から "smart" 経由で使用）とは別に作った理由：本モジュールは (1) 状態キー粒度の読み書き集合、(2) 実行後の書き込み検証＋逐次フォールバックという安全弁、(3) ブロック途中でのアクセス集合再検証、を持つ。`core.py` への配線は統合担当が行う前提で、本モジュール単体で完結させた（後述「統合手順」）。

## 設計

### 1. アクセス集合解析（`analyze_tx`）

各 tx について、`core.apply_tx` の実装を1行ずつ監査して導出した「状態キー」粒度の読み/書き集合を静的に計算する。キーはタプル：

- アカウント系：`("balances", addr)`、`("nonces", addr)`、`("policies", addr)`、`("agents", addr)`、`("agent_spent", addr)`、`("last_transfer_height", addr)`
- 契約系：`("contracts", addr, "@meta")`（program/owner 等の記録部）、`("contracts", addr, "storage", field)`（ストレージ・フィールド単位）、`("contracts", addr, "@all")`（記録全体、deploy 用）
- `("fee_pool",)`：全 tx が正確に `MIN_FEE` を加算する可換な整数リダクション。競合として扱わず合計でマージする。

種類別の要旨：

| 種類 | 読み | 書き（共通分を除く） |
|---|---|---|
| 全ネイティブ種共通 | `nonces[sender]`, `balances[sender]`, `policies[sender]`（署名/ガーディアン判定） | `nonces[sender]`, `balances[sender]`, `fee_pool` |
| transfer | `balances[recipient]`, `contracts[recipient]@meta`（契約宛送金禁止チェック）, `last_transfer_height[sender]` | `balances[recipient]`, `last_transfer_height[sender]` |
| agent_transfer | ＋ `agents[sender]`, `agent_spent[sender]` | ＋ `agent_spent[sender]` |
| set_policy | 共通のみ | `policies[sender]` |
| grant/revoke_agent | 共通のみ | `agents[sender]`, `agent_spent[sender]` |
| deploy_contract | `contracts[derived]@meta`, `balances[derived]`（衝突チェック） | `contracts[derived]@all` |
| call_contract | クロージャ内全契約の `@meta` ＋ 静的解析で読む storage フィールド群 | 静的解析で書く storage フィールド群 ＋ `last_call` スタンプ（後述） |
| agent_call_contract | ＋ `agents[sender]` | ＋ `agents[sender]`（calls_used） |

契約呼び出しのフィールド解析には既存の `forte_contract.analyze_effects` を使い、関数本体に加えて **(a) 全 resource 型フィールド（実行系が線形資源の保存チェックで合計を読むため）、(b) 全 invariant が読むフィールド（呼び出し末尾で検査されるため）** を読み集合に含める。INVOKE の到達可能性は実行系（`forte_runtime`）と同じ深さ上限 `MAX_CALL_DEPTH=4` で辿り、リテラルでない INVOKE・未解決の宛先・存在しないメソッドがあればその tx はバリアになる。

**バリア（逐次実行に固定）になるもの**：EVM 系（`evm_raw_transfer`, `evm_fund`）、ステーキング/委任系（`stake` 系・`delegate` 系・`slash_equivocation`）、ブリッジ系（`bridge_lock/mint/burn/release`。本作業と並行して `core.py` に追加された新種別で、モデル外のため明示的にバリア指定）、未知の種別、不正な封筒、静的解決できない跨契約呼び出し、オプトインの transfer-verify フック有効時。過小近似は正確性バグなので、迷ったらバリア側に倒す。

### 2. 決定性スケジューラ（`build_schedule`）

依存は「後続 tx の読み/書きと先行 tx の書きが重なる（RAW/WAR/RAW）」で定義し、ウェーブは依存 DAG の最長路レベリング。`fee_pool` と `last_call`（後述）は順序マージ可能なため競合から除外する。スケジュールは (tx 列, 実行前状態) の純関数であり、全ノードが同一スケジュールを得る。アカウントの nonce 順序は、全 tx が `nonces[sender]` を書くため自動的に保存される。候補前任者の抽出はキー→接触 tx の逆引き索引で行い、通常ケースはほぼ線形時間（初期実装の O(n²) 総当たりは 100 tx で約 0.4 秒を要したため置き換えた）。

**`last_call` の扱い（重要）**：`core` は契約呼び出し成功後に記録へ `last_call` を刻む。これは実行系のどこからも読まれない書き込み専用メタデータである。当初は「ブロック順にマージすればよい」としたが、**後ろのインデックスの tx が前のウェーブに入る場合に最終スタンプが逐次結果と食い違う**ことを差分ハーネスが実際に検出した（下記）。修正後は、スタンプはウェーブ中にはマージせず集約し、全ウェーブ終了後にブロック昇順で一度だけ適用する（＝逐次の last-writer 結果と一致）。これにより、同一契約への異なるフィールドへの呼び出し同士も本当に並列化できる。

### 3. 分離実行と検証付きマージ

- 非バリア tx は、宣言キーだけを含むスパース射影（deep copy）に対して `core.apply_tx` を実行する。宣言外の状態はそもそも観測できない。
- 実行後、射影の前後差分から実際の書き込み集合を復元し、**宣言書き込み集合の部分集合であること**と、**fee_pool の増分が正確に `MIN_FEE` であること**を検証する。違反時は `ParallelSafetyError` を投げ、ブロック全体を逐次で再実行する（`info["fallback"]=True` で報告。黙って誤った状態を返すことはない）。
- 差分は元のブロック順に候補状態へマージする。ウェーブ内は書き込みが互いに素であることがスケジュールで保証されるため、完了順に結果は依存しない。
- **ブロック途中の再解析**：deploy はアクセス集合を変えうる（デプロイ前に存在しなかった契約への呼び出しが、デプロイ後に実コールグラフを持つ）。各ウェーブ開始時にメンバーを現在の候補状態で再解析し、集合が変わっていたらスケジュールの健全性が失われるため逐次フォールバックに倒す。
- いずれかの tx が `Reject` すればブロック全体が却下され、入力状態は変更されない（逐次と同じ）。ただし却下メッセージは「ウェーブ順で最初に失敗した tx」のものになり得る点だけが逐次と異なる（結果＝却下・状態不変、は同一）。
- バリア tx は単独ウェーブで候補状態に直接 `apply_tx` する。

### 4. バックエンド

- `process`（既定）：spawn プロセスプールで真のマルチコア実行。プールはプロセス全体で再利用する（ブロック毎に作ると spawn に約 0.5 秒/worker かかり、100 tx 上限では実行益を食い潰すため）。ワーカーは無状態で、壊れたら `ParallelSafetyError` 経由で逐次フォールバックし、プールは破棄する。`shutdown_process_pools()` で明示終了も可能。
- `thread`：スレッドプール。FORTE VM は純 Python のため GIL で CPU 益はほぼ出ない（ベンチ参照）。署名検証など C 実装が GIL を離す処理には効きうる。
- `serial`：同じ射影/検証機械を同一プロセスで回す（テスト・デバッグ用）。
- `verify=True` オプション：逐次結果も計算して canonical 比較し、不一致なら fail-closed で例外（CI 用）。

## 等価性の検証結果（実測）

差分ハーネス（`tests/test_parallel_exec_20261117.py`、16 テスト、全合格）：

- 単体：キー粒度の集合、バリア種別、**異なる storage フィールドへの同一契約呼び出しが同一ウェーブに入る**こと、同一フィールドは直列化、nonce チェーンの直列化と順序保存、スケジュールの決定性、跨契約 INVOKE のクロージャ同定、v4（`parallel: auto`＋ML-DSA-65 署名）Vault の等価性、deploy→同一ブロック内 call の等価性（フォールバック経由）、バリア混在ブロック、却下ブロックの一致と入力不変、環境フラグ。
- **回帰テストとして固定した実バグ**：`last_call` スタンプのウェーブ順マージ（前述）。ハーネスが seed 4 で検出 → 設計修正 → 専用テスト追加。
- ランダム差分（pytest 内）：有効ブロック 72 件以上（12 シード×6 高度、transfers/契約呼び出し/エージェント管理の混合、同一アカウント nonce チェーン含む）を thread・serial 機械の両方で逐次と比較し canonical 一致・状態ルート一致・フォールバックなし。process バックエンドは 4 シード×2 高度で別途検証。失敗ブロック 24 件（不正 nonce・残高不足・実行時フォールト・契約宛送金）は全件、逐次・並列とも `Reject` し入力不変。
- 拡張スイープ（pytest 外で実行し本書に記録）：有効ブロック **360 件 / 1,918 tx**（60 シード×6 高度、thread）で不一致 0・フォールバック 0。失敗ブロック **120 件**は全件両経路で却下一致。

## ベンチマーク（正直な数値）

`scripts/bench_parallel_exec_20261117.py`、100 tx ブロック（E のみ 40 tx）、最良値・複数回実行の範囲。**計測環境は共有 1.5 vCPU のサンドボックスで、計測中 load average ≈ 5（他エージェントの並行作業あり）**。絶対値は実行ごとに 3〜8 倍ぶれた。

| ワークロード | 逐次 | thread | process |
|---|---|---|---|
| A 競合なし送金×100 | 2.1 ms | 15〜110 ms | 94〜104 ms |
| B 共有宛先送金×100（100 ウェーブ） | 3.4〜5.8 ms | 23〜91 ms | 15〜20 ms |
| C 契約呼び出し軽競合×100 | 23〜197 ms | 214〜522 ms | 290〜380 ms |
| D 同一フィールド呼び出し×100（100 ウェーブ） | 25〜31 ms | 119〜313 ms | 95〜226 ms |
| E ML-DSA-65 送金×40 | 約 2 ms | 9〜23 ms | 104〜124 ms |

**結論：この環境では、どのワークロードでも並列は逐次に勝てなかった。** 理由は構造的で、(1) 機械側の固定費（解析・射影・deepcopy・差分・IPC）が約 0.15〜1 ms/tx あるのに対し、Ed25519 送金 1 件の実行は約 0.02 ms しかなく、ブロック上限 100 tx では固定費を回収できない、(2) thread は純 Python VM が GIL に張り付く、(3) process は実コアが 1.5 vCPU しかなく並行作業に埋もれる、(4) process プールの冷間起動は初回のみ約 2 秒。

並列が勝てる条件（本環境では実測不能、オーナーの実機での確認が必要）：実コア 4 つ以上、契約実行が重いブロック（1 tx あたり ms 級）、プール常駐。重要なのは、**出力状態がビット一致するため、バックエンド選択は合意パラメータではなくノード毎のローカル選択**だという点で、速いノードだけ有効化してもフォークしない。

## 統合手順（統合担当向け）

本モジュールは `core.py` を変更していない。配線は以下の通り：

```python
# core.proposal() 内、現行の parallel.execute_transactions 呼び出しの置き換え先
from .parallel_exec import execute_block
candidate, info = execute_block(chain["state"], txs,
                                block_height=len(chain["blocks"]) + 1,
                                genesis_hash=chain["genesis"]["hash"],
                                workers=4, backend="process")
```

- 有効化は環境変数 **`FORTYX_PARALLEL_EXEC=1`**。未設定/`0` のとき `execute_block` は逐次参照実装を返し、`info["mode"]` にその旨が入る。
- 戻り値の状態は現行経路と同一形式（state dict）。`info` はログ/計測用で、ブロックやハッシュには含めないこと（現行 `parallel.py` の plan と同じ扱い）。
- プロセスプールを使う場合、ネットワークプロセスが `fork()` する前に `shutdown_process_pools()` を呼ぶか、backend を `thread`/`serial` にすること。
- CI では `execute_block_parallel(..., verify=True)` を併用すると逐次照合まで自動で回る。

## 残る制限（正直な申告）

1. **読み集合の完全性は「監査＋差分証拠」に依存する。** 書き込み集合は実行時に差分で検証されるため過小宣言は検出できるが、読み集合の過小宣言は（競合する書き手が同じウェーブにいる場合に限り）結果を変えうる。対策として `apply_tx` の全読み経路を監査し、ランダム差分 440 件超のブロックで不一致ゼロを確認したが、形式的証明ではない。
2. EVM 系・ステーキング系・ブリッジ系はバリアのまま（モデル化は将来作業）。
3. 同一ブロック内の deploy→call は逐次フォールバックになる（正確だが速くならない）。
4. ブロック上限 100 tx と現在の tx 単価では、並列の固定費が勝ちにくい。恩恵は「重い契約実行×実マルチコア」で初めて出る構造。
5. 却下時のエラーメッセージは逐次と異なる場合がある（却下そのものと状態不変は一致）。
6. 既存 `fortress/parallel.py` は存置した。本モジュールへの置き換えは統合担当の判断（両者は同じ `apply_tx` 意味論に立つ）。
7. 全体テスト：551 passed / 1 skipped / 1 failed。失敗は無関係の `tests/test_v090.py::test_sqlite_wal_atomic_updates_reopen`（sqlite3.OperationalError）で、単独実行では 23/23 合格したため、並行負荷下の環境要因と判断する（本モジュールは sqlite に触れない）。
8. 環境注記：本書の最終確認後、サンドボックスの /tmp（tmpfs）が再マウントされ、Python の `tempfile` が全面的に失敗する状態になった（`O_TMPFILE` が EINVAL）。これは本モジュール固有の問題ではなく pytest 自体の実行を妨げるため、解消後に全体スイートの再実行を推奨する。モジュール自体は編集後の import＋差分再チェック（thread、3ブロック）で正常を確認済み。
