# FORTE 適合コーパス (P1)

FORTE Rust 移植ロードマップ第1段階 P1「適合コーパスの整備」の成果物。
受理規則の基準は常駐チェーンの Rust 検証器 **Rust-S**（オーナー方針）。
報告書は `~/workspace/fortyx/FORTE_P1_REPORT.md`。

## 対象範囲（オーナー決定 J5 の P1 適用）

- 対象は **contract FORTE**、集約先は常駐チェーン側のメインツリー系統。
- Python 実装の対象: **L1-1043 / L1-1076 / SDK-2057**。**SDK-1059（SDK v0.7.3）は対象外**。
- ポリシー FORTE は **別プロファイル**（`corpus/C1-policy.json`、合否基準の分母に入れない）。
- Rust: **Rust-S**（`work-ecdsa/tree` のビルド済み `fortress-core-cli`、forte-verify / forte-call）と **Rust-L**（`app-v182-src` の forte.rs を無変更コピーした検証専用ハーネス `rust-l-harness/`、md5 は A0 調査値と一致）。

## 構成

- `corpus/` — C1（examples 7件＋ポリシー別枠5件）、C2（既存スイート登録 4件）、C3（program JSON 16件、版 v1〜v5 網羅＋変異 5件）、C5（境界・生成 22件：D1/D3/D2/send プローブ、生成グリッド 10件、borrow グリッド 6件）、C6（境界値 25件）。各ケースに `basis`（期待挙動の根拠）を必須付記。根拠の取れないものは `notes/undecided.json` に分離し、コーパスに登録していない。
- `runner/` — `build_corpus.py` / `build_c3.py`（コーパス生成）、`run_conformance.py`（本体）、`py_worker.py` / `dump_programs.py`（Python 実装別の実行）、`run_suites.py`（C2 スイートを /tmp コピーで実行）。
- `results/` — `summary.json`（ケース×実装の全結果）、`suites.json`（C2 結果）、各実装の生結果。
- `notes/` — `error_categories.md`（エラー分類の設計メモ、実装なし）、`undecided.json`（未決定リスト）。

## 再実行

```
/tmp/a0venv/bin/python runner/build_corpus.py   # 要: cryptography/pytest 入り venv
/tmp/a0venv/bin/python runner/build_c3.py
/tmp/a0venv/bin/python runner/run_conformance.py
/tmp/a0venv/bin/python runner/run_suites.py     # /tmp にツリーをコピーして実行（原ツリー無変更）
```

環境要因: サンドボックスの OpenSSL は 3.0.13 で ML-DSA 未対応。PQ 署名を要するテスト（97件中7件）は環境要因として分離記録する（意味論の失敗ではない）。

## 制約の遵守

既存コンパイラ・検証器のコードは変更していない（読み取りと実行のみ）。チェーン・VM・バリデータ・公開環境には触れていない。全作業はサンドボックス内。
