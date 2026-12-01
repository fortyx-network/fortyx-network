# エラー分類コード表（設計メモ — P1 では設計のみ、実装しない）

- 位置づけ: FORTE_COMPATIBILITY_SURVEY の G6（エラー分類の体系化）と D2（エラーメッセージ統一）への対応。**本メモは設計であり、既存コンパイラ・検証器のコードは一切変更していない。** 分類の統一「実装」は P2 以降の承認事項。
- 目的: 適合基準「エラーは分類＋位置の一致」（メッセージ文字列は対象外）を機械化するための分類コードを定義する。

## 1. 分類コード（P1 ランナーが実際に使用した正規化規則）

ランナー `runner/run_conformance.py` の `categorize()` が、各実装の生メッセージを以下のコードへ正規化した。これが本メモの分類コード表の実証済みドラフトである。

| コード | 意味 | 代表メッセージ（実測） |
|---|---|---|
| verify-unreachable | 到達不能命令（RETURN 後） | Rust-S / SDK: `unreachable instruction after guaranteed return` / `unreachable statement after guaranteed return` |
| code-hash | code_hash 不一致 | `compiled program hash mismatch` |
| opcode | 未知・未許可オペコード | （検証器の opcode 拒否一般） |
| version-keys | 版ごとの必須キー・値の不整合 | `malformed program`、v4/v5 マニフェスト不整合 |
| view-resource | view 関数での resource 操作 | SDK: `view function cannot take resources` / L1: `view cannot move assets`（D2） |
| linear | resource 線形性（live 合流・未消費・二重消費） | `linear branch ownership mismatch`、`linear resource must be consumed on all branches` |
| borrow | 字句的 borrow 検査違反 | borrow 競合・borrow 中の書き込み/ invoke |
| arithmetic | チェック付き算術の実行時 fault | Python: `checked u64 overflow/underflow`, `division by zero` / Rust: `checked arithmetic failed: ADD` |
| require | require 失敗（実行時 abort） | `FORTE require failed` / `require failed` |
| gas | ガス超過 | `execution gas exceeded` |
| limit | 上限超過（サイズ・個数・深さ等） | `FORTE source too large`、`too deeply nested` 等 |
| type | 型不一致 | `argument type mismatch` 等 |
| parse | 字句・構文エラー | `unsupported statement send`、`missing contract closing brace` |
| other | 上記に分類不能 | `effect manifest mismatch`（効果解析の不一致は専用コード化が望ましい — §3） |

## 2. P1 実測での分類の一致度

- 複数実装が拒否したケースについて、分類コードが一致したのは **40 件**、不一致は **2 件**のみ:
  1. `C5-send-source-syntax`: L1 系はソース段階の parse 拒否、Rust-L はプログラム段階の effect-manifest 拒否 — **落ちる層の違い**であり受理判定は一致（拒否）。
  2. `C5-grid-both-branches-leak-view`: L1 系は linear、SDK-2057 は view-resource を先に報告 — **複合違反時の優先順位の違い**（D2 と同型の問題）。
- D2（view での take）は本分類では view-resource に統一され、段階・文言の差は分類上吸収できることを確認した。ただし「どの検査を先に報告するか」の優先順位規則は未定義であり、統一実装の際の設計論点として残る。

## 3. 統一に向けた設計提案（実装はしない）

1. **分類コードを検証器・コンパイラ双方の公開エラー型に持たせる**（Rust 版では `Reject` にコードを併記、Python 版では `CompileError` の属性）。メッセージ文字列は表示専用に分離する。
2. **effect manifest mismatch に専用コード `effects` を新設**する。P1 では L1 系が新オペコード/SEND_RESOURCE プログラムをこの文言で拒否しており、opcode 拒否と区別できると「なぜチェーン標準プログラムを Python が拒否したか」の切り分けが機械化できる。
3. **複合違反の優先順位**を「構文 → 型 → borrow → 線形性 → 検証器再構成」の検査順に固定する（現行の実装順序の明文化であり、受理集合は変えない）。
4. **位置情報**: 現状、位置を持つエラーは P1 全実行で 6 件のみ（全て SDK-2057 の `at offset N` 形式）。L1 Python・Rust 両系統は位置をほぼ返さない。統一時は「ソーススパン（開始オフセット＋長さ）」を分類コードと対で返す形式を推奨するが、受理規則には影響しない開発体験上の事項として、P2 の S-1 設計時に決める（未決定リスト U6）。
5. D2 の文言統一は上記 1〜3 と同時に行うのが最小コスト（受理集合の変更なし）。

## 4. 本メモの範囲外

- 既存実装のエラーメッセージ変更（受理集合不変でもコード変更は承認事項）。
- 分類コードのコンセンサスへの組み込み（検証器のエラー形式はチェーンの公開挙動であり、変更は別途評価が要る）。
