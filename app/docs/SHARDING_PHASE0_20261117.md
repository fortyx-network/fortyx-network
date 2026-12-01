# バリデータシャーディング Phase 0 — 実行・保存の分離＋レシート Merkle 証明

日付: 2026-11-17（実装は 2026-11-18 未明に完了）
状態: **実装済み・テスト済み**（研究 devnet スコープ）。対象コード:
`fortress/receipt_proofs.py`、`fortress/partitioned_exec.py`、
`fortress/shard_store.py`、`fortress/sharding.py`（`apply_block` への加算的変更のみ）。
テスト: `tests/test_sharding_phase0_20261117.py`（25 件）。
設計の出発点: `~/workspace/fortyx/VALIDATOR_SHARDING_DESIGN_DRAFT_20261117.md`。

## 1. Phase 0 が変えるもの／変えないもの

### 変えるもの（ノード内部の形だけ）

1. **実行の分割**: ブロック実行をシャード単位のセグメントに分解する経路
   （`partitioned_exec.execute_block_partitioned`）を追加した。各セグメントは
   対象シャードのパーティションだけに触れる `PartialExecutor` が担う。
   クロスシャード送金はレシート方式のまま、同期決済（debit → レシート →
   credit）をパーティション越しに行う。
2. **レシート認証の基盤**: ブロックが生成した全クロスシャードレシートに対する
   Merkle コミットメント（receipts root）と包含証明を追加した。検証者は
   `(receipts_root, receipt, proof)` だけから検証できる（ライトクライアント式）。
3. **保存の分割**: チェーンストアにシャード名前空間キーで状態を保持する
   形式（`chain-store-sharded-v1`）を追加した。既存形式は無変更で読み続けられる。

### 変えないもの（明示的にスコープ外）

- **合意**: QBFT・ステーキング加重クォーラム・最終性は一切変更なし。
  バリデータ全員が全シャードを実行し、全シャードを保持する（完全複製のまま）。
- **信頼モデル**: 現行どおり「全ノードが全シャードを持つ」前提のまま。
  Phase 0 の credit leg の認証は従来どおり送信元シャード outbox の存在確認である。
  Merkle 証明は「生成できて・検証できる」基盤として入り、証明を必須化するのは
  委員会が分離する Phase 2 の変更である（§4）。
- **コンセンサス可視データ**: `state_root`、ブロックハッシュ、ブロックヘッダ、
  ジェネシスは一切変更なし。receipts root は**補助コミットメント**であり、
  実行結果メタデータ（`info["receipts_root"]`）と、シャードストアの補助テーブル
  （`receipt_roots`）にのみ現れる。どの合意規則もこれを読まない。
- **既定の実行経路**: `exec_engine` の API・既定値・環境変数は無変更。
  分割実行経路は追加モジュールであり、合意パスには未配線（ドラフトの段階付けどおり、
  配線は検証実績を積んでから別途判断する）。
- 割当て規則 `partition(a, N) = int(sha3_256(a)[:8]) mod N`、N=4 既定、
  レシートの exactly-once 意味論と供給保存も無変更。

## 2. レシート Merkle 証明（`fortress/receipt_proofs.py`）

- レシートは現行の正規形そのまま:
  `{domain:"FORTYX/CROSS-SHARD-RECEIPT/V1", tx_digest, sender, recipient,
  amount, nonce, src_shard, dst_shard, block_height}`。
  レシート ID は `digest(receipt)`（正規 JSON の SHA3-256）。
- ブロックのレシート列は **レシート ID の昇順**に並べる（集合の純関数なので、
  実装が違っても同じ列になる）。
- 木は `fortress/commitments.py` の既存 Merkle 構成をそのまま使う
  （葉: `SHA3-256("FORTRESS-MERKLE/LEAF/V1\0" + canonical(receipt))`。
  レシート自身の `domain` フィールドが他用途の葉との分離を担う）。
- `receipts_root = digest({domain:"FORTYX/BLOCK-RECEIPTS-ROOT/V1",
  count:n, tree_root})`。件数を外側に束ねることで、別ブロックの証明の
  移植は件数が違えば根が一致せず弾かれる。
- `prove_receipt(receipts, receipt)` / `verify_receipt(root, receipt, proof)`。
  検証は例外を投げず False を返す。改竄レシート・改竄 sibling・改竄 root・
  他ブロックの証明の流用はすべてテストで拒否を確認した。
- 生成側は2経路とも同じ根を出すことをテストで固定した:
  `partitioned_exec` の `info["receipts_root"]` と
  `ShardedLedger.apply_block` の結果に追加した `receipts_root` /
  `receipt_count`（加算的キー、既存キーは無変更）。

## 3. 分割実行（`fortress/partitioned_exec.py`）

構成:

- `PartitionedExecutor` が入力状態のシャード分割（`ShardedLedger` の分割を再利用）
  と、シャードごとの outbox / inbox（実行ローカル。同期決済なのでブロック末尾で
  必ず空になり、正規状態には決して入らない）を保持する。
- トランザクション分類は `exec_engine` と同一（pre-state に対する純関数）:
  - **cross**: コーディネータが宛先パーティションで「コントラクト受取」検査を
    行い、`PartialExecutor(src).debit_leg` → `PartialExecutor(dst).credit_leg`。
    debit leg は `exec_engine._debit_leg` を再利用する（送信者キー射影の正しさは
    統合エンジンの監査済み議論がそのまま適用できる）。
  - **wave（単一シャード）**: `PartialExecutor(s).apply_local`。
  - **wave（複数シャード）**: 触れるシャード集合は `parallel_exec.analyze_tx` の
    監査済みアクセス集合（INVOKE 閉包を含む）から算出し、その集合のパーティションの
    統合ビューで協調実行する。触れていないパーティションは読まない・書かない。
  - **barrier**（ステーキング/ブリッジ/STARK/EVM 等）: 全シャード統合ビューで実行。
    Phase 0 では barrier のコストは下がらない（正直な制限。§6）。
- 手数料は送信者シャードのパーティションに delta として計上され、
  統合後の `fee_pool` は従来と一致する（合計保存）。
- **検証規律**は統合エンジンと同一: `validate=True` では逐次参照と正規バイト列で
  比較し、不一致は決定的にフォールバックして `exec_engine.DIVERGENCE_LOG` に記録する。
  `Reject` は検証有無にかかわらず逐次結果と照合する。入力状態は変更しない。
- `access_hook(shard, actor)` でセグメント単位のパーティション・チェックアウトを
  観測できる。テストでは「`partial:X` のアクセスはすべてシャード X」であること、
  単一クロス送金でのアクセス集合が
  {(dst, coordinator: 受取検査), (src, partial:src), (dst, partial:dst)} に
  収まることを固定した。なお初期分割と最終統合は全体状態の合成ステップであり、
  セグメントアクセスの対象外である（hook はセグメント実行のアクセスを数える）。

等価性（テスト (a)）: 逐次実行・統合エンジンとの三方向差分で、シャード内のみ／
全クロス／ランダム混合（コントラクト呼び出し・INVOKE 連鎖・管理系・stake 混在、
連鎖2ブロック×3シード）／deploy→call 同一ブロック／FYX チェーンの barrier 集中
ブロック（bridge_lock・delegate・stark_deposit・evm_fund・stake＋クロス送金）／
受取側が同一ブロック内で受け取った資金を使うケース／シャード数 1・2・8 で、
全状態一致・ルート一致・divergence 記録ゼロを確認した。拒否パリティ
（nonce 不正・残高超過・署名改竄・受取側オーバーフロー・コントラクト宛送金）も一致。

## 4. receipts root のヘッダ統合パス（将来の合意変更・未実施）

receipts root をコンセンサス可視にするには、次の一括変更が必要になる。
**これはオーナー承認が必要な合意変更であり、Phase 0 には含めない。**

1. ブロックヘッダに `receipts_root` フィールドを追加し、ブロックハッシュの
   対象に含める（ハッシュ規則の変更＝ハードフォーク級）。
2. 提案者は実行結果メタデータの根をそのままヘッダに入れる。検証者は自らの
   実行で得た根と一致しないブロックを拒否する（現在の state_root 照合と同型）。
3. Phase 2 の委員会構成では、クレジット脚の検証が「送信元委員会の署名付き
   シャードルート＋ receipts root への包含証明」に置き換わる。outbox 存在確認は
   その時点で廃止できる。
4. 移行はエポック境界で一度だけ行い、旧形式ブロックとの混在期間は根を
   「なし（空ブロックの根）」として扱う規則を先に固定する。

## 5. Rust ポート仕様（規範的記述）

将来の Rust 実装は本節だけからバイト一致の実装が書けなければならない。
Python 側が正（reference）であり、差分テストは本節のベクトルで固定する。

### 5.1 共通エンコーディング

- 正規 JSON: キー辞書順、区切り `,` と `:`（空白なし）、非 ASCII は
  `\uXXXX` エスケープ（ensure_ascii）、NaN/Infinity 禁止、UTF-8。
  Python `json.dumps(obj, sort_keys=True, separators=(",", ":"),
  ensure_ascii=True, allow_nan=False)` と同一バイト列。
- `digest(obj) = SHA3-256(canonical_json(obj))` の16進小文字文字列。
  文字列そのものの digest は「文字列の正規 JSON」（引用符付き）を対象とする。
- 整数は10進表記。ブールは `true/false`、null は `null`。

### 5.2 割当て規則

- ネイティブ: `partition(address, N) = int(sha3_256(utf8(address))[0..8],
  big-endian) mod N`。アドレス形式は `fort1[0-9a-f]{40}`。
- EVM サブ台帳: `partition_evm(addr, N) = int(sha3_256(utf8("evm:"+addr))[0..8],
  big-endian) mod N`。アドレス形式は `0x[0-9a-f]{40}`。

### 5.3 レシートと receipts root

- レシートのフィールド集合は正確に
  `{domain, tx_digest, sender, recipient, amount, nonce, src_shard,
  dst_shard, block_height}` の9つ。余分なフィールドは不正。
  `domain` は文字列 `"FORTYX/CROSS-SHARD-RECEIPT/V1"`。
  `tx_digest = digest(tx)`（auth を含む tx 全体の digest）。
- レシート ID: `rid = digest(receipt)`。
- ブロックのレシート列: rid の16進文字列の昇順（= digest バイト列の昇順）。
  同一 rid の重複は不正（コミットメント生成はエラー）。
- Merkle 木（二進、対象はレシート本体の列）:
  - 葉: `leaf(x) = SHA3-256(b"FORTRESS-MERKLE/LEAF/V1\0" || canonical(x))`。
  - 節点: `node(l, r) = SHA3-256(b"FORTRESS-MERKLE/NODE/V1\0" || l || r)`
    （l, r は生の32バイト）。
  - 段の要素数が奇数なら最後の要素を複製してから対を作る。
  - 空列の根: `SHA3-256(b"FORTRESS-MERKLE/EMPTY/V1\0")` の16進。
- `receipts_root = digest({"domain": "FORTYX/BLOCK-RECEIPTS-ROOT/V1",
  "count": n, "tree_root": <木の根の16進>})`。
- 証明: `{"receipt_id", "tree_root", "index", "size", "siblings"}`。
  `siblings` は葉段から上への兄弟ハッシュ（16進）の列。奇数段での複製葉に
  ついては、自分のハッシュ自身が sibling でなければならない（攻撃者が
  供給した値を認めない）。検証は `fortress/commitments.py:
  verify_inclusion` の手順どおり: 葉から index のビットに従って折り畳み、
  幅が 1 になった時点のハッシュが `tree_root` と一致すること、さらに
  `digest({domain, count: size, tree_root}) == receipts_root` と
  `digest(receipt) == receipt_id` を確認する。

### 5.4 保存分割（chain-store-sharded-v1）

- 論理キー: マップ項目は `s%04d/<field>/<entry-key>`、スカラーは
  `s%04d/<field>`。物理的には複合主キー `(shard, field, key)`。
  メタの `format` は `"chain-store-sharded-v1"`、シャード数を保持する。
- 項目の所属シャード:
  - アカウント系コレクション（balances, nonces, policies, agents,
    agent_spent, last_transfer_height, stakes, unbonding, delegations,
    delegation_unbonding, staking_rewards）と contracts:
    `partition(entry_key, N)`。
  - evm_balances / evm_nonces: `partition_evm(entry_key, N)`。
  - xshard_outbox: レシートの `src_shard`。xshard_consumed: 記録内
    `receipt.src_shard`。
  - 上記以外の辞書フィールド（グローバル）は全項目シャード 0。
    スカラーフィールド（fee_pool を含む）はシャード 0。
- 統合（merge）は所属の逆: 全シャードの和集合。スカラーはシャード 0 の値。
- ブロック本体と高さ別 state_root は分割しない。receipts root の補助テーブルは
  `(height, receipts_root, receipt_count)`。

### 5.5 実行セマンティクス（ポート時の不変条件）

- 分類は pre-state に対する純関数（cross / wave / barrier の定義は
  `exec_engine._classify` と `parallel_exec.analyze_tx` の barrier 集合に従う）。
- クロス送金は同期決済: debit leg は送信者キー射影に対する `apply_tx` と
  等価でなければならず、credit leg のオーバーフロー検査は宛先パーティションの
  ライブ残高に対して行い、失敗はブロック全体の Reject。
- 手数料 delta は送信者シャードへ。統合 fee_pool は全シャードの合計。
- barrier は全シャード統合ビュー。wave の複数シャード協調実行はアクセス集合の
  触れるシャードのみを統合する。
- 構成結果は逐次実行と正規バイト列で一致しなければならない。一致しない場合は
  決定的フォールバック（逐次結果を採用し divergence を記録する）。

## 6. Phase 1 以降の前提条件（ドラフト §3 の再掲＋現状）

- **バリデータ数の算数が前提**: 委員会はシャードごとに 3f+1 が要る。
  現在の 4 台では 4 シャードに割ると 1 台/シャードで f=0（1台止まればその
  シャードが止まる）。16 台で f=1、28 台で f=2。Phase 1 は独立ホストへの
  16 台拡大が本体であり、Phase 0 の成果物はその前提整備である。
- Phase 1 で決めること: エポック境界でのみ参加・離脱する規則、委員会割当ての
  ステーク加重＋エポックシードによる決定的導出。
- Phase 2 で置き換えること: credit leg の認証（outbox 存在確認 →
  署名付きシャードルート＋ receipts root 包含証明、§4 のヘッダ統合が前提）、
  エポックをまたぐ未決済レシートの引き継ぎ規則。
- 既知の制限（Phase 0 時点）:
  - barrier 系（ステーキング登録・ブリッジ・STARK・EVM 生送金）は全シャード
    統合ビューのままで、実行コストは下がらない。
  - パーティションは論理分割（同一プロセス・同一 SQLite ファイル）であり、
    物理的な分散保存ではない。
  - Dandelion++ の観測者テストと同様、本書の数値的主張はこのサンドボックス
    （1.5 vCPU）での相対評価に限る。性能主張は4コア以上の実機での再測定が前提。

## 7. テスト結果（2026-11-18 実施）

- 新規 `tests/test_sharding_phase0_20261117.py`: **25 件全合格**。
  内訳: 差分（シャード内/全クロス/同一ブロック内再支出/ランダム混合×3シード/
  deploy→call/FYX barrier 集中/シャード数 1・2・8/拒否パリティ/委譲ガード）、
  証明（全レシート証明・検証/改竄3種/他ブロック流用/空ブロック/二経路の根一致）、
  分離（クロス送金・シャード内・混合ブロックでの partial アクセス監査）、
  保存（split/merge 恒等/demo-home コピーの変換往復/ブロック付きチェーンの
  変換往復/シャード数不一致の拒否）。
- 全体回帰: **711 passed + 1 件は単独再実行で合格**（`test_parallel_network` の
  多重プロセス競合フレーク、本変更と無関係の既知クラス）、1 skipped。
  変更前ベースライン 686 から新規 25 件を加えた 712 件相当が緑。
