# FORTE P2 段階報告書 S-4（所有権検査：借用・線形性）

- 日付: 2026-11-29
- 対象範囲: 計画書 FORTE_P2_PLAN.md の段階 S-4
- 前提: G-owner-model = 案1（現行の字句的借用＋リソース線形性を正式な前提とする。NLL・参照型の一般化は P2 に含めない）

## 実装内容

- 借用スタック（状態フィールドに対する shared/exclusive の字句スコープ）:
  - 競合規則は参照どおり: exclusive は全借用と競合、shared は既存 exclusive と競合（`conflicting state field borrow: {field}`）。
  - 共有借用中の書き込み禁止（`_guard_write`: `cannot mutate state while immutably borrowed: {field}`）を set/move/take/put/send の各経路に適用。
  - view 関数の exclusive 借用拒否（`view cannot take exclusive borrow`）。
  - 借用ブロック内のバインディングは外へ漏れない（env/declared はコピーを渡す参照挙動を再現）。
- 線形リソース（live 集合）:
  - `take` で生成、`put`/`move`（状態間）/`send`/helper 引数・戻り値で消費・移動。消費済み再消費は `put must consume one live resource (unknown or already moved)`（位置付き）。
  - **J1（到達不能コード）**: 文頭チェック `if helper_result.is_some() || (code and always_returns(code))` → `unreachable statement after guaranteed return`。コンパイラ層（S-2 走査時）で実施し、検証器側の J1（`unreachable instruction after guaranteed return`）と対をなす。
  - **J2（緩和分岐マージ）**: if 分岐は「継続する経路同士でのみ live 一致を要求」する `first_continues` 規則をコンパイラ・検証器の双方に実装。return した分岐は合流から外れる。
  - スコープ脱出規則: ブロック終了時に `live - entry_live` が空でなければ `linear resource cannot escape its lexical scope`、深さ 0 で残存すれば `linear resource left unconsumed`（参照の到達可能性どおり両メッセージを実装）。
  - return 前の全消費要求（`linear resource must be consumed before return`）、invoke の live 中禁止、send の「live 局所・借用なし」前提（文頭トークン位置のエラー）。

## 検証結果

- A6 専用照合（統合ハーネス内）: c5-d1-straight / c5-d1-branch はカテゴリ `unreachable` で却下、c5-d1-control は受理、c5-d3-asym / c5-d3-sym は受理かつプログラムバイト一致 — **全て合格**。
- c5 系: linear-unconsumed（カテゴリ linear-unconsumed）、linear-double-put（linear-double-consume）、borrow-write-shared（borrow-rule）、borrow-mut-view（view-restriction）、d2-view-take / d2-view-move（view-restriction）— すべてカテゴリ・位置一致。
- プローブ: helper-unconsumed-param は両実装とも `linear resource left unconsumed`、send-live-local は offset 127 で一致。

## 範囲外（案1 の帰結として明示）

- 局所変数の借用（borrow local / BORROW_LOCAL 生成）、`borrow … as` エイリアス、NLL（last-use）借用、`read()`、参照型は E2/E3 として実装していない。これらを使うソースでは SDK-2057 と乖離する（コーパス記録専用 2 件＋スイート抽出 7 件、すべて該当機能の使用が原因であることを個別に確認済み。統合報告書に一覧）。

## 段階判定

S-4 完了。J1/J2 は DECISIONS.md の決定どおり維持されている。
