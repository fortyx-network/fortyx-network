# FORTE P2 段階報告書 S-5（コード生成・プログラム組立・自己検証）

- 日付: 2026-11-29
- 対象範囲: 計画書 FORTE_P2_PLAN.md の段階 S-5

## 実装内容

- 命令生成は参照と同一の形（JSON 配列命令列）を直接構築（`src/codeutil.rs`）。スロット割当は参照の規則どおり: `local_slot`（名前が空いていれば名前自体、衝突時は生成名）、`generated_slot`（`_forte_slot_N`、ソース内トークンと衝突しない連番、走査順に採番）。while のゲートスロット・helper 引数/結果スロットの採番順序も参照と同一。
- 案B 機能の生成:
  - **send (E1)**: 数量式＋`SEND_RESOURCE [source, target, destination]`。前提検査（write 関数・live なし・借用なし）は文頭トークン位置エラー。
  - **helper (E4)**: 宣言時検査＋呼び出し側環境での再走査による展開。スカラー引数は生成スロット経由、リソース引数は live から移動、戻り値は結果スロット。if 両腕 return は `IF_RESULT [branch1, branch2, [slot, type, yes_slot, no_slot]]` を生成。展開予算 512（`helper expansion budget exceeded`）、前方参照・自己再帰は宣言順規則で拒否。
  - **repeat/while (E5)**: repeat は `PUSH_BOOL true + IF body []` の N 回展開、while は不変ゲート（`LOAD_LOCAL gate + SC_AND predicate` 連鎖）方式。展開コスト計算（repeat: 本体+2、while: 本体+条件+5、先頭 −2）と prefix 合算の予算検査を参照どおり実装。
- プログラム組立: バージョン決定（extended → v5/v4/v3/v2、非 extended → v1 レガシー形式）、v4/v5 の signatures/parallel マニフェスト（signatures auto 未宣言は `v4 requires explicit signatures auto declaration`）、effects マニフェスト（`analyze_effects` 移植、SEND_RESOURCE の `@external:` 書込みを含む）。
- `code_hash`: 正準 JSON（Python `json.dumps(sort_keys, separators, ensure_ascii)` とバイト一致する自前実装）＋自前 SHA3-256（外部クレート依存ゼロ）。
- 自己検証: `verify_program` / `_check_code` の SDK-2057 版を `src/verify.rs` に移植（IF_RESULT・SEND_RESOURCE・BORROW_LOCAL 系を含む全オペコード）。コンパイルの最終段で必ず通す（参照と同じく、検証を通らないプログラムは返さない）。

## 検証結果

- digest 先行検証: コーパスの全プログラムフィクスチャ **18 件**で Rust 実装の digest が Python `fortress.crypto.digest` と一致。
- **A2**: 受理した全判定ケースで生成プログラムが正準 Python プログラムと **バイト一致**、`code_hash` も期待値一致（不一致 0 件）。
- **A3**: 自分の生成プログラムは全て凍結 Rust-S `forte-verify` を通過。自分の verify は全プログラムフィクスチャ＋生成プログラムで Rust-S と判定一致（不一致 0 件）。
- **A4**: 自分のプログラムを Rust-S `forte-call` で実行し、全呼び出しでベースライン全会一致の outcome（storage/gas/return/events）と完全一致（不一致 0 件）。
- 差分プローブ 21 件（send/helper/repeat/while の受理・却下両経路）すべて SDK-2057 と一致（プログラムバイト含む）。
- スイート抽出ソース差分: 106 件中 99 件完全一致、プログラム不一致 0 件（乖離 7 件は全て E3 局所借用ソース、S-4 報告参照）。
- 参考性能: 32,768 バイトの最大ソースのコンパイルが約 0.1 秒（サンドボックス共有セル、プロセス起動含む）。バイナリ 808 KB、外部依存ゼロ。

## 段階判定

S-5 完了。全段階の受け入れ基準への適合は統合報告書に集約する。
