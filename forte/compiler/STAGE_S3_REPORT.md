# FORTE P2 段階報告書 S-3（型検査：式・文の型付け）

- 日付: 2026-11-29
- 対象範囲: 計画書 FORTE_P2_PLAN.md の段階 S-3

## 実装内容

- `expr()` / `expr_impl()`: 参照の Pratt パーサを移植。優先順位表 `|| 1, && 2, ==/!= 3, </<=/>/>= 4, +/- 5, *//% 6`、単項 `!` は minprec 7 で再帰、式ネスト上限 64（`expression nesting limit exceeded`）。
  - 一次式: bool/ u64 リテラル（`uint_literal`: 先行ゼロ除去、20 桁超・u64 超で `u64 literal overflow at offset N`）、アドレスリテラル（`fort1` + 16進40桁）、`balance(field)`、状態フィールド、引数/局所変数、CONTEXT（`caller`/`block_height`）。
  - 型規則: 算術・順序比較は (u64,u64)、論理は (bool,bool)、等値は同型。違反は演算子位置のオフセット付きエラー（SDK-2057 形式）。
  - 短絡演算は参照どおり `SC_AND`/`SC_OR` に右辺コードを内包する形で生成（型は bool）。
- 文レベルの型検査: `let`（注釈と初期化式の型一致）、`set`（フィールド型一致）、`require`（bool）、`if`/`while` 条件（bool）、`emit`（イベント宣言との型一致、引数位置オフセット付き）、`return`（宣言戻り型と一致）、`take`/`move`/`put`/`send` の数量（u64）、helper 引数・戻り値の型一致。

## A7 実測（オフセット単位の確定）

- 非 ASCII プローブ（日本語コメント＋後方での未知名エラー）で実測:
  - SDK-2057 の報告オフセット = **89**、ソース中のコードポイント位置 = **89**、UTF-8 バイト位置 = 121。
  - 結論: **オフセット単位は Unicode コードポイント**。本実装（`Vec<char>` ベース）も 89 を報告し一致。ERROR_SCHEME v1 の位置照合（両側に位置がある場合のみ完全一致要求）を満たす。

## 既知の分岐（受理規則ではなく実装系統の選択として記録）

- `let` の型注釈省略: SDK-2057 は推論する（受理）、L1／SPEC v0 は必須（却下）。本実装は **SDK-2057 に従い推論を実装**した。根拠: 案B の差分標準は SDK-2057 であり、SDK スイートに無注釈 let の受理ケースが実在する。判定コーパスへの影響はなし（全判定ケースは注釈付き）。SPEC v0 の文面とは異なるため、オーナー判断が必要な場合は論点として切り分け可能（実装は注釈必須への切替も容易）。

## 検証結果

- 型不一致・未知名ケース（c5-type-mismatch: offset 87 の `error_at` 系、c5-unknown-name: offset 85）を含め、A1 のカテゴリ・位置照合で不一致 0 件。
- プローブ 20 件（`harness/diff_probes.py`）すべてで SDK-2057 とステータス／カテゴリ／オフセット一致（型関連: while-nonbool、send quantity 系、helper argument type mismatch 系を含む）。

## 段階判定

S-3 完了。
