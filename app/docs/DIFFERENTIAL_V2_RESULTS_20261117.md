# Rust ⇔ Python FORTE VM 差分検証 v2 結果（2026-11-17）

対象: 作業コピー `fortyx-v1.4-dev`（v1.3抽出ツリーは無変更）。Pythonを参照実装とし、Rust `forte_runner`（release ビルド、cargo 1.100）と比較した。
オーナー指示「おかしいところは直して」に従い、Python側の明確なバグが見つかれば回帰テスト付きで修正する権限で実施した。

## 結論

- **不一致（divergence）はゼロ。** Rust側の修正もPython側の修正も発生しなかった。
- `fortress/vm_parity.py` のブロッカー4件のうち3件（オペコード別差分、INVOKE/所有権/ロールバックの障害注入、ガス・状態の成功/失敗パス一致）は本検証で実証済みに更新し、ファジングも実施済みとして記録した。
- ただし **status は `NOT_READY_FOR_DEFAULT_SWITCH` のまま**（理由は「残るブロッカー」参照）。既定バックエンドはPythonのまま変更していない。

## A. 拡張差分スイート `scripts/test_rust_python_differential_v2.py`

全197ケース、**0 mismatches**。成功パスでは storage / gas_used / return_value / events を canonical JSON で完全比較。失敗パスでは Python の ContractFault と Rust の非ゼロ終了の一致、および入力状態が両側とも無変更であることを確認した。

| ファミリ | ケース数 | 主な内容 |
|---|---|---|
| PUSH | 13 | 型不一致（bool↔u64、int→address）、引数過不足、未知関数、負値・u64超過、深い式（ネスト16段）・let連鎖40段、アドレス比較 |
| ADD / SUB / MUL / DIV / MOD | 各12 | 境界ペア (0,0)(0,1)(1,0)(MAX,0)(MAX,1)(MAX,MAX)(2^63,2) 等。overflow/underflow・ゼロ除算は両側とも fault |
| EQ / LT | 各12 | 同上ペア |
| AND | 10 | 真理値表＋短絡評価（`a>0 && 10/a>1`、a=0で除算が評価されないこと） |
| OR / NOT | 4 / 2 | 真理値表 |
| LOAD / STORE / RETURN | 5 / 9 / 1 | 境界値の読み書き、欠落フィールド・余分フィールド・型違いストレージ（全て両側 fault） |
| BORROW / BORROW_MUT | 4 / 5 | 読み取り借用での境界 require、借用内書き込み、借用内 fault での巻き戻し |
| RESOURCE_MOVE | 13 | vault lock 境界（0/1/50/100/101/MAX）、分岐内 consume、残高超過 take |
| INVOKE | 11 | 2段 invoke、commit=false での障害、未知ターゲット、private 関数、再入 A→B→A、5段チェーン（深さ制限） |
| GAS_ACCOUNTING | 28 | 関数ごとに Python で最小ガスを実測し、exact / −1 / +1 / 0 を両側比較。ネスト呼び出しの共有ガス掃引（gas 1..2048 の8点、atomic）を含む |
| ROLLBACK_ON_FAULT | 8 | set＋emit 後の require 失敗、set 後の overflow、callee が mid-call で fault（親の変更も全巻き戻し）、callee の take 失敗 |

注記: 未消費ハンドルと二重 put のプログラムは、両VMに到達する前に **Pythonコンパイラが CompileError で拒否**する（"linear resource left unconsumed" / "put must consume one live resource"、2026-11-17 実測）。これらはコンパイル時パリティであり、VM差分の対象外として記録する。

## B. ランダム差分ファザー `scripts/fuzz_rust_python_differential.py`

- 生成文法: 型付き state（u64×2、bool、resource ペア＋任意で合計不変条件）、関数2〜4個（引数 u64/bool、require、set、if/else、emit、return、take/put）、引数・ストレージ・ガスをランダム化。ストレージ欠落/型違い、未知関数、範囲外引数などの障害注入も確率的に混入。
- 決定的: `--seed` / `--cases` で再現可能。
- 実行: **seeds 1–5 × 500 = 2,500ケース、全て一致（mismatches 0、compile skip 0）**。
- 結果分布の目安（seed 42、300ケースの Python 側内訳）: 成功 73、overflow/underflow 59、gas exceeded 52、storage schema mismatch 23、invalid gas limit 20、argument type mismatch 19、storage value type mismatch 14、require failed 12、resource take invalid 11、unknown method 9、division by zero 3、invariant failed 3。成功・失敗の両パスを広く踏んでいる。

## C. 不一致と修正

- Rust⇔Python の不一致: **0件**。Rust側修正なし、Python側修正なし。
- Python側のバグとして報告すべき事項も本検証範囲では見つからなかった（曖昧な意味論の相違自体が発生しなかった）。

## D. 回帰

| 項目 | 結果 |
|---|---|
| 既存差分 `test_rust_python_differential.py` | 224ケース完全一致 |
| 合意ブリッジ `test_rust_consensus_bridge_v230.py` | PASS（Rustのみで実行したBFT署名済み6ブロックが Python フルリプレイと完全一致） |
| `cargo test`（fortress-engine） | 12 passed |
| pytest VM関連14ファイル | 175 passed / 7 failed / 2 skipped（7失敗は全て OpenSSL 3.0.13 の ML-DSA-65 未対応による環境起因） |
| pytest 全体 | 432 passed / 9 failed / 6 skipped（9失敗は既知の環境起因のみ。ベースラインと同一） |

## 残るブロッカー（正直な境界）

1. 差分スイートは Python ハーネス経由で runner を叩く方式。クレート内の VM オペコード単体テストはまだ無く、cargo テストはエンジン側12件のみ。
2. ファザーの文法は FORTE 構文の部分集合（生成 INVOKE グラフ、v4/v5 署名ポリシープログラムは未生成）。
3. 独立監査は外部事項で未実施。

→ `vm_parity.py` は上記を反映して更新済み（proven 4項目を記録、blockers を残件3項目に差し替え、status は NOT_READY のまま）。
