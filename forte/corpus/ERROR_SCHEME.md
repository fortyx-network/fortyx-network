# FORTE エラー分類・位置スキーム v1（正式化ドラフト）

- 作成: 2026-11-29（P2 前提整備。P1 の暫定分類表 `runner/classify.py` を土台に正式化）
- 位置づけ: **コーパス／差分検証のための規約**であり、言語仕様（`FORTE_SPEC_V0.md`）
  の変更ではない。エラーメッセージ文字列そのものは標準化しない
  （互換性調査 §3.3 の基準: エラーは「分類＋発生位置」で一致を判定し、
  メッセージ文字列のバイト一致は要求しない）。
- 解決する未決定事項: `undetermined/undetermined.json` の `u-error-positions`
  （エラー位置の適合基準）。本スキームの採用により、P2 の差分検証は
  エラーについて本書の手順で機械判定できる。
- 実装: `runner/classify.py`（本書と同時に改訂。分類器の挙動が本書の正）

## 1. エラー記録の形式

各実装のエラーは、ケース・段階（stage）ごとに次のレコードとして記録する。

| フィールド | 内容 |
|---|---|
| `stage` | `compile` / `verify` / `execute` のいずれか。コーパス JSON の節構造がそのまま段階である |
| `status` | 段階の成否（受理/却下、実行 ok/fault）。比較の前提であり、本スキームの対象外（ランナーが判定） |
| `message` | 実装が出した生メッセージ（原文保持。ベースライン記録では先頭 300〜400 文字に切り詰められる。§6 の注意参照） |
| `category` | §2 のカテゴリのいずれか。§3 の手順で `message` から決定的に導出する |
| `position` | §4 の位置レコード。提供されない場合は `{"kind": "none"}` |

## 2. カテゴリ体系

カテゴリは「拒否・フォールトの理由の意味的な種別」である。同一ケースでも
実装ごとにカテゴリが異なることはあり得る（例: SEND_RESOURCE 系。§7 参照）。
カテゴリはメッセージの性質であって、ケースの性質ではない。

### 2.1 意味論・型・名前

| カテゴリ | 定義 | 代表パターン |
|---|---|---|
| `type-error` | 型の不一致（代入・引数・演算等） | `expected .* got` / `type mismatch` / `incompatible` |
| `unknown-name` | 未宣言の識別子・名前の参照 | `unknown identifier` / `undeclared` / `unknown name` |
| `identifier` | 識別子自体の不正（予約語衝突・長さ超過） | `invalid or reserved identifier` / `identifier too long` |
| `unsupported-construct` | 文法上は読めるが実装が受け付けない構成（`expected fn, got …` 形式） | `expected fn, got` |
| `unsupported` | 機能・文が未対応である旨の一般的表明 | `unsupported statement` / `not supported` |
| `return-rule` | return 規則（全経路 return・戻り型・到達不能と区別される戻り制御） | `must return on every path` / `return` |

### 2.2 到達不能・所有権・線形性・borrow

| カテゴリ | 定義 | 代表パターン |
|---|---|---|
| `unreachable` | 到達不能な文・命令（乖離 D1） | `unreachable statement` / `unreachable instruction` |
| `view-restriction` | view 関数での資源移動の制限（乖離 D2） | `view cannot` / `view function cannot` |
| `linear-branch-merge` | 分岐合流点での線形所有権の不一致（乖離 D3 の旧規則側） | `linear branch ownership mismatch` / `must be consumed on all branches` |
| `linear-double-consume` | 資源の二重消費（消費済み資源の再消費） | `put must consume one live resource` / `already consumed` |
| `linear-unconsumed` | 資源が未消費のまま残る（線形性の違反） | `must be consumed` / `never consumed` / `unconsumed` |
| `borrow-rule` | borrow 規則の違反 | `borrow` |

### 2.3 プログラム形式・バージョン・上限

| カテゴリ | 定義 | 代表パターン |
|---|---|---|
| `malformed-program` | プログラム JSON の構造自体が形式不正（汎用の構造拒否） | `malformed program` |
| `missing-key` | 特定の必須キーの欠落を名指しする拒否 | `missing` / `required key` / `expected key` |
| `code-hash` | code_hash の不一致 | `code_hash` / `code hash` / `program hash mismatch` |
| `version` | プログラムバージョンの不正 | `version` |
| `opcode` | 不正・未知の opcode | `opcode` / `unknown instruction` |
| `limit-fields` | 状態フィールド数上限（SPEC §10: 32） | `too many state fields` |
| `limit-functions` | 関数数上限（24） | `too many functions` |
| `limit-params` | 引数数上限（8） | `too many parameters` |
| `limit-events` | イベント数上限（16） | `too many event` / `event declarations` |
| `limit-event-fields` | イベント項目数上限（6） | `event fields` |
| `limit-invariants` | 不変条件数上限（16） | `too many invariants` |
| `limit-nesting` | ネスト深さ上限（5） | `too deeply nested` / `nesting` |
| `instruction-limit` | 命令数上限（512） | `instruction budget` / `too many instructions` |
| `token-limit` | トークン数上限 | `token` |
| `source-size-limit` | ソースサイズ上限（32,768 バイト） | `source too large` / `source exceeds` |
| `program-size-limit` | 直列化プログラムサイズ上限 | `serialized` / `program .* (size\|large)` |
| `stack-limit` | 実行スタック上限（64） | `stack` |

### 2.4 効果・資源・実行時フォールト

| カテゴリ | 定義 | 代表パターン |
|---|---|---|
| `effects-mismatch` | effects マニフェストと実プログラムの効果の不一致 | `effect` |
| `send-resource` | SEND_RESOURCE を名指しする拒否 | `send` |
| `invariant` | 不変条件の違反 | `invariant` |
| `resource-error` | 資源・残高の保存則違反 | `resource` / `conservation` / `balance` |
| `gas-limit` | ガス上限への抵触 | `gas` |
| `require-failed` | `require` の失敗（実行時フォールト） | `require failed` |
| `owner-only` | 所有者限定チェックの拒否（実行時フォールト） | `owner-only` / `owner only` |

### 2.5 受け皿

| カテゴリ | 定義 |
|---|---|
| `other` | 上記のいずれにも一致しない。原文を保持し、スキーム改訂の対象とする。**`other` 同士は一致とみなさない**（§5 参照） |

## 3. 分類手順（規範）

1. メッセージを小文字化する。
2. `runner/classify.py` の `RULES` を **表の順序どおり** に評価し、
   最初にマッチした規則のカテゴリを採用する（first-match。順序が意味を持つ。
   例: `linear-unconsumed` の `must be consumed` より前に
   `linear-branch-merge` の `must be consumed on all branches` が評価される）。
3. どの規則にもマッチしなければ `other` とし、原文をそのまま記録する。
4. 分類は記録済みメッセージ（切り詰め後の文字列）に対して行う。
   現行コーパスの全ケースで、分類に必要な部分は切り詰め範囲内に収まっている。

### P1 暫定表からの変更点（本正式化での差分）

| 変更 | 理由 |
|---|---|
| `code-hash` のパターンに `program hash mismatch` を追加 | 実測メッセージ `compiled program hash mismatch`（全6実装・c3-tamper-codehash）が既存パターン `code_hash\|code hash` に一致せず `other` に落ちていた。意味的には code_hash 不一致であり、本来のカテゴリへ寄せる |
| カテゴリ `malformed-program` を新設し、パターン `malformed program` を追加 | 実測メッセージ `malformed program`（全6実装・c3-tamper-missing-events-key、c3-tamper-version-up）が受け皿なしで `other` だった。必須キー欠落を名指しする `missing-key` と区別し、汎用の構造拒否として独立させる |

この2点により、P1 ベースラインで `other` だった18件
（`compiled program hash mismatch` 6件、`malformed program` 12件）は
全て意味的なカテゴリへ再分類される。メッセージ→カテゴリは決定的なので、
旧ベースラインの記録からも再導出できる。

## 4. 位置スキーム

### 4.1 表現

位置は次のいずれかで表す。

```json
{"kind": "source-offset", "offset": 372}
{"kind": "none"}
```

- `source-offset`: ソーステキスト内のオフセット（整数）。
  現行の唯一の提供者は SDK-2057 で、メッセージ末尾の `at offset N` がそれである。
  オフセットの厳密な単位（バイト／文字）は提供者実装の定義に従う。
  現行コーパスのソースは全て ASCII で両者は一致するが、
  **非 ASCII ソースでの単位の確定は P2 で実測確認する未確定事項**として残す。
- `none`: 実装が位置を提供しない。現行では SDK-2057 以外の全実装と、
  verify / execute 段階の全エラーがこれにあたる（実測）。

将来の拡張として `line-column`、`span`（開始・終了）、
検証器・VM 向けの `program-location`（関数名・命令インデックス）を予約するが、
v1 では定義しない。

### 4.2 抽出手順（規範）

1. メッセージから正規表現 `at offset (\d+)` を検索する（複数あれば最後の一致）。
2. 見つかれば `{"kind": "source-offset", "offset": N}`、なければ `{"kind": "none"}`。
3. 抽出は `runner/classify.py` の `extract_position()` が実装する。

実測例（全て SDK-2057・compile 段階）:
`invalid or reserved identifier balance at offset 372` → offset 372 /
`state assignment type mismatch at offset 87` → offset 87 /
`expected fn, got max_transfer at offset 102` → offset 102。

## 5. 比較規則（P2 の機械判定）

同一ケース・同一段階の2つのエラー記録（基準側・候補側）について:

1. **カテゴリ**: 一致しなければ `category-mismatch`（不一致＝失敗）。
2. **位置**:
   - 両側とも `source-offset`: 値が一致すれば合格、不一致は
     `position-mismatch`（失敗）。
   - 片側だけ `source-offset`: `position-unverifiable` として記録する。
     v1 では失敗としない（現行6実装中5実装が位置を持たず、
     基準側に位置がないケースで候補側に位置を要求できないため）。
     P2 の報告では件数と内訳を必ず提示する。
   - 両側 `none`: 合格。
3. **`other` の扱い**: どちらか一方でも `other` なら、その比較は
   `unclassified` とし、合格に数えない。両側 `other` でも、生メッセージが
   バイト同一の場合に限り一致とみなす（異なる未分類メッセージ同士が
   `other` で衝突して偽一致になるのを防ぐ）。`unclassified` が残るケースは
   スキーム改訂（§8）で解消してから再判定する。
4. **段階の違い**: 拒否される段階が基準と異なる場合（D2 の先例:
   L1 系は put 側検査、SDK 系は take 側早期検査で落ちるが、受理結果と
   カテゴリは一致）は、カテゴリ比較とは分けて「段階差異」として記録する。
   受理集合が同じである限り、段階差異そのものは失敗としない。
   D1 の検査をコンパイラ層／検証器層のどちらに置くかは P2 の実施判断であり
   （ロードマップ §2 の論点）、決定を適合テストの期待値へ反映する。
5. execute 段階のフォールトは位置を持たないため、カテゴリのみで比較する
   （現行ランナーの `exec_outcome` の方式をそのまま規範化する）。

## 6. 既知の鋭い縁（注意点）

- 広いパターン: `return-rule` の `return`、`send-resource` の `send`、
  `token-limit` の `token`、`missing-key` の `missing`、`stack-limit` の
  `stack`、`resource-error` の `resource|balance` は部分文字列として広く、
  順序（first-match）に依存して先行規則が拾う前提で成立している。
  パターンの追加・並べ替えはカテゴリの再分類を招くため、改訂時は
  全コーパスの再分類差分を提示すること。
- 切り詰め: ベースライン記録のメッセージは 300〜400 文字で切られる。
  位置サフィックス `at offset N` は現行ケースでは全て範囲内にあるが、
  長い識別子を含むメッセージでは将来切り落とされる可能性がある。
  その場合そのケースの位置は `none` として記録され、
  `position-unverifiable` 側に倒れる（偽の不一致にはならない）。
- `effects-mismatch` と SEND_RESOURCE: 旧系統の検証器は SEND_RESOURCE を
  opcode 白リストではなく effects マニフェスト不一致で拒否する（P1 実測）。
  したがって SEND 系ケースの verify 段階では、実装により
  `effects-mismatch` と `send-resource` のどちらにもなり得る。
  これは分類の誤りではなく、拒否機構の違いの反映である。

## 7. 実例（コーパス実測）

| ケース | 実装 | メッセージ（抜粋） | カテゴリ | 位置 |
|---|---|---|---|---|
| c5-d2-view-take | L1-1043（compile） | `view cannot move assets` | view-restriction | none |
| c5-d2-view-take | SDK-2057（compile） | `view function cannot take resources` | view-restriction | none |
| c3-tamper-codehash | 全6実装（verify） | `compiled program hash mismatch` | code-hash（v1 で再分類） | none |
| c3-tamper-missing-events-key | 全6実装（verify） | `malformed program` | malformed-program（v1 で新設） | none |
| c3-d3-program | Rust-L（verify） | `linear branch ownership mismatch` | linear-branch-merge | none |
| c3-send-program | Rust-L（verify） | `effect manifest mismatch` | effects-mismatch | none |
| c1-guarded-treasury-v06 | SDK-2057（compile） | `invalid or reserved identifier balance at offset 372` | identifier | source-offset 372 |
| c5-type-mismatch | SDK-2057（compile） | `state assignment type mismatch at offset 87` | type-error | source-offset 87 |

D2 の2行は「メッセージも段階の内部経路も違うが、カテゴリは一致する」
という本スキームの中心的な使い方を示す。

## 8. 改訂手続き

- カテゴリの追加・パターンの変更は本書の改訂として行い、変更理由と
  全コーパスの再分類差分（旧カテゴリ→新カテゴリの件数）を添える。
- 新しい実装（P2 の Rust コンパイラ等）が新しいメッセージを出す場合、
  そのメッセージはまず `other` として記録され、`unclassified` の解消を
  経てから適合判定に使える。メッセージを黙って既存パターンへ
  寄せることはしない。
- 本スキームは言語仕様ではない。カテゴリ体系の変更は受理規則の変更では
  ないため、仕様変更の承認ゲートの対象ではないが、P2 の判定基準に
  直結するため、改訂は P2 の段階報告に含めて報告する。

## 9. バージョン

- v1（2026-11-29）: P1 暫定表を正式化。`malformed-program` 新設、
  `code-hash` パターン拡張、位置スキーム（source-offset）と比較規則を定義。
