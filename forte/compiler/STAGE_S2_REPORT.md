# FORTE P2 段階報告書 S-2（意味解析：宣言処理・名前解決）

- 日付: 2026-11-29
- 対象範囲: 計画書 FORTE_P2_PLAN.md の段階 S-2

## 実装内容

- `Compiler::compile()` の宣言処理を SDK-2057 の順序どおりに実装（`src/compiler.rs`）。
  - `signatures`（auto / compact_proof prefer fn_dsa_1024）・`parallel` ポリシー: 関数より前のみ、重複拒否、メッセージ一致。
  - `state`: 重複拒否、型注釈（resource 可）、初期化リテラルの型一致（resource への u64 初期化のみ例外として許可）、32 件上限。
  - `invariant`: bool 検査、LOAD_CTX の二段検査（トップレベル／flatten 後でメッセージが異なる参照挙動を再現）、16 件上限。
  - `event`: 名前重複（フィールドとの衝突含む）、フィールド重複、6 フィールド／16 宣言上限。
  - 関数: `pub`/`view`、名前の重複（fields/functions/events/helpers 横断）、パラメータ重複・8 件上限、`->` 戻り型、宣言順序規則（state/invariant/event は関数宣言後を拒否）。
  - `helper fn` 宣言（E4）: 宣言時点で本体を検査し `(params, body_start, return_type)` を登録。フラグ（extended/v3_used/slot_index/function_view）は宣言検査の前後で保存・復元する参照挙動を再現。
  - 終端検査: `trailing FORTE source`、関数ゼロ件の拒否、`missing contract closing brace at offset {source_length}`。
- 名前解決: `identifier()`（NAME_RE `[A-Za-z_][A-Za-z_0-9]{0,63}` ＋ RESERVED 集合、CONTEXT キーを含む）を `src/verify.rs` に共通実装し、コンパイラと検証器で共用。

## 検証結果（コーパス判定ケース、本段階の該当分）

- `c1-guarded-treasury-v06`: `invalid or reserved identifier balance at offset 372` — SDK-2057 とメッセージ・オフセットとも完全一致（`balance` は RESERVED）。
- C6 上限系（fields-33 / functions-25 / params-9 / events-17 / event-fields-7 / invariants-17 / ident-65）: すべて期待どおり却下、カテゴリ一致。
- 宣言順序・重複系を含む全 43 判定ケースの A1（受理/却下＋カテゴリ＋位置）で不一致 0 件（全体結果は統合報告書）。

## 段階判定

S-2 完了。宣言レベルの意味解析は参照と一致。
