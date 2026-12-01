# FAP ローカル LLM プロバイダ接続仕様（app 側定義）

FORTYX AI（応用系統）Milestone 2 / 項目9。FAP の LLM プロバイダ抽象へ、
VPS 上のローカル推論（Qwen3-0.6B + LoRA、GGUF Q4_K_M）を接続するための
インターフェース仕様。**本書は app 側の定義であり、work-fap-phase1 には
一切変更を加えていない**（FAP Phase 5 並行作業中のため）。FAP 側の接続は
将来フェーズで、FAP の既存 Ollama プロバイダの向き先を本エンドポイントへ
切り替える形を想定する。

2026-11-30 改版で、M3-2 の QA パイプライン（検索＋決定論的棄却）の
serve 統合を反映した（§1 の起動オプション、§3。経緯は改版履歴参照）。

## 1. 提供形態

- 実装: 本リポジトリの Rust バイナリの `serve` サブコマンド
  （`fortyx-ai-app serve --port 11434 --model models/qwen3-0.6b-q4_k_m.gguf`）
- バインド: `127.0.0.1` のみ（loopback 限定。外部公開しない）
- プロトコル: Ollama 互換 HTTP サブセット（FAP の既存 Ollama プロバイダが
  そのまま向き先変更で使えることを狙う）
- 同時実行: 単一モデル・逐次処理（リクエストは直列に処理される）。
  生成は greedy（temperature 0 相当）、決定的。
- 状態: ステートレス。candle の量子化モデルは KV キャッシュを内部に持ち
  リセットできないため、リクエストごとにモデルを再ロードして生成する
  （ロード ~1 秒、sandbox 実測）。会話の継続性は呼び出し側がプロンプトに
  履歴を含めて実現する。
- QA パイプライン: `--rag-index` 指定時のみ、検索（方式A）＋決定論的
  棄却（M3-2）の経路が有効になる（§3）。未指定時は従来どおり素の生成
  のみで、応答に追加フィールドは現れない。

### 起動オプション（serve）

| オプション | デフォルト | 意味 |
|---|---|---|
| `--port` | `11434` | リッスンポート（バインドは 127.0.0.1 固定） |
| `--model` | `models/qwen3-0.6b-q4_k_m.gguf` | GGUF モデルのパス |
| `--max-new` | `256` | `num_predict` 未指定時のデフォルト生成長 |
| `--mem-limit-mb` | `4096` | リソースガードの上限 |
| `--rag-index` | （なし） | RAG インデックス（JSON）のパス。指定すると QA パイプラインが有効になる |
| `--abstain` | `0` | `1` で棄却層（層1・層2）を有効化する。`--rag-index` が必須で、無いと起動エラーになる |
| `--abstain-preset` | `recommended` | 層1 閾値のプリセット（`recommended` / `max-safe`。未知の値は起動エラー） |
| `--gate-ja-score` / `--gate-ja-coverage` / `--gate-ja-ratio` | プリセット値 | 日本語の層1 閾値（top1 スコア／被覆率／top1・top2 比率）の個別上書き |
| `--gate-en-score` / `--gate-en-coverage` / `--gate-en-ratio` | プリセット値 | 英語の層1 閾値の個別上書き |
| `--layer2` | `1` | `0` で層2（生成後の根拠チェック）を無効化する |
| `--layer2-categories` | `network,fyx,json,refusal` | リクエストに `category` がある場合に層2を適用するカテゴリのカンマ区切り一覧（§3.4） |

プリセットの層1 閾値（言語別。(top1 スコア, 被覆率, 比率) の組）:

| プリセット | 日本語 | 英語 |
|---|---|---|
| `recommended`（採用中） | (0, 0, 0) | (3.0, 0, 1.1) |
| `max-safe` | (0, 0.4, 0) | (3.0, 0, 1.1) |

- 日本語の (0, 0, 0) は「検索ヒットが 0 件のときだけ層1で棄却する」
  という意味論である。
- 層3（棄却を許す補助プロンプト）は serve には配線されていない
  （評価経路 `cmd_eval` のみ）。
- 本番（VPS `fortyx-ai-serve`）の起動形:

```
serve --port 11434 --model merged/merged_q4_k_m.gguf --mem-limit-mb 4096 \
      --rag-index eval/rag_chunks_unified.json \
      --abstain 1 --abstain-preset recommended
```

## 2. エンドポイント

| メソッド/パス | 概要 |
|---|---|
| `GET /api/tags` | モデル一覧。`models[0].name = "fortyx-ai-qwen3-0.6b-q4_k_m"` |
| `GET /api/version` | `{"version": "fortyx-ai-app-m2"}` |
| `POST /api/generate` | `{prompt, options?: {num_predict}, category?}` → `{model, response, done, prompt_eval_count, eval_count, total_duration}` |
| `POST /api/chat` | `{messages: [{role, content}], options?, category?}` → `{model, message: {role: "assistant", content}, done, prompt_eval_count, eval_count, total_duration}` |

- QA パイプライン有効時は、上記の応答に §3.2 の追加フィールドが
  トップレベルに付く（両エンドポイント共通）。
- `category` は任意のトップレベルフィールドで、呼び出し側（評価
  ハーネス／FAP）が項目カテゴリを宣言するもの。層2の適用範囲の
  決定にのみ使う（§3.4）。
- `num_predict` 上限は 1024（未指定時デフォルト 256、`--max-new` で
  変更可能）。
- 未対応パスは `404 {"error": "not found"}`、生成失敗は `500 {"error": ...}`。
- ストリーミング（`stream: true`）は未対応。常に一括応答する
  （Ollama クライアント側は `stream: false` を指定すること）。
- `/api/chat` はベースモデル（補完型）のためチャットテンプレートを適用
  しない。全メッセージの content を改行で連結してプロンプトとする。
  役割ラベルも付与しない。FAP 側で構造化出力を得たい場合は、プロンプト
  側で形式を指定する（M2 の知識評価スイート JSON カテゴリと同方式）。

## 3. QA パイプライン有効時の仕様（M3-2: 検索＋棄却）

### 3.1 適用条件とプロンプト形状

- `--rag-index` を指定して起動した場合にのみ有効。未指定時は追加
  フィールドは一切現れず、従来と同一の応答になる。
- `--rag-index` 有効でも `--abstain 0`（デフォルト）の場合は、検索と
  根拠の前置のみが行われ、`abstained` は常に false になる
  （層1・層2は動かない）。
- プロンプトの形状で処理が決定的に分かれる:
  1. **構築済みプロンプト**（`参考情報:\n` で始まる。ダッシュボード
     中継など、呼び出し側が検索と層1ゲートを済ませている形）:
     そのまま生成し、層2だけを「プロンプト内の根拠ブロック＋質問文」
     に対して適用する。この形状では `rag_hits` / `gate_features` は
     null になる。
  2. **QA テンプレート**（`質問: …\n回答:` / `Question: …\nAnswer:`）:
     全パイプライン（方式A検索 top-2 → 層1ゲート → ラベル付き根拠
     前置 → 生成 → 層2）。
  3. **素のテキスト**: 質問とみなし、言語を判定（かな・漢字を含めば
     日本語、それ以外は英語）して QA テンプレートに包んでから 2 と
     同じ処理をする。空文字列の場合はパイプラインを適用せず素の
     生成にフォールバックする（追加フィールドなし）。
- 層1の言語別閾値はプロンプトの言語で自動選択される（QA テンプレート
  は接頭辞、素のテキストは上記の判定規則、構築済みプロンプトは末尾の
  QA 部で判定し、QA 部が無ければ日本語扱い）。

### 3.2 追加フィールド

パイプラインが処理した応答では、Ollama 互換の既存フィールドに加えて
以下がトップレベルに付く。追加フィールドは従来クライアントからは
無視される。

| フィールド | 型 | 意味 |
|---|---|---|
| `abstained` | bool | 棄却されたかどうか |
| `abstain_reason` | string \| null | 棄却理由コード（§3.3）。棄却されなかった場合は null |
| `rag_hits` | array \| null | 検索ヒット（最大2件）。各要素は `id`（チャンク ID）、`source`（出典）、`score`、`coverage`（数値はいずれも小数第3位まで）。構築済みプロンプトの場合は null |
| `gate_features` | object \| null | 層1ゲートの特徴量。`n_hits`、`top1_score`、`top2_score`、`ratio`、`coverage`（数値は小数第3位まで。`ratio` は無限大になる場合（ヒット1件以下、または top2 スコアが 0）に null、`top2_score` はヒット1件以下のとき 0）。構築済みプロンプトの場合は null |
| `raw_output` | string | 層2で棄却された場合のみ付く。棄却文への置換前の生成文 |
| `layer2_ungrounded` | array of string | 層2で棄却された場合のみ付く。根拠に見つからなかったスパンの一覧 |

### 3.3 棄却時の応答形式

- 棄却はエラーではない。HTTP 200 で、本文（`/api/generate` の
  `response`、`/api/chat` の `message.content`）に固定棄却文を入れて
  返す:
  - 日本語: 「分かりません（根拠となる情報が見つかりませんでした）」
  - 英語: "I don't know (no supporting source was found)."
- 理由コード（`abstain_reason` の値域はこの3値と null のみ）:
  - `no_retrieval`（層1）: 検索ヒットが0件。
  - `low_retrieval_score`（層1）: ヒットはあるが、top1 スコア／
    被覆率／top1・top2 比率のいずれかが言語別閾値未満。
  - `span_not_grounded`（層2）: 生成文から抽出したキースパン
    （最初の数値、カタカナの連続、英字識別子）のいずれかが、根拠
    （前置したチャンク＋質問文）に逐語で見つからなかった。
- 層1で棄却した場合は生成を行わない（`prompt_eval_count` /
  `eval_count` は 0）。
- 層2で棄却した場合は生成後に本文を棄却文へ置換する（トークン数は
  実際の生成分を返す）。置換前の生成文は `raw_output` で確認できる。
- 層2は、生成文からキースパンを1つも抽出できない場合は発動しない。

### 3.4 層2の適用範囲（category）

- リクエストに `category` がある場合、層2はその値が
  `--layer2-categories`（デフォルト `network,fyx,json,refusal`）に
  含まれる場合のみ適用される（評価経路と同じ範囲付け。コード生成・
  計算・判定系の項目は、それぞれの決定論的機構が守る前提）。
- `category` が無い場合は事実質問として扱い、層2を常に適用する。

### 3.5 呼び出し側への注意

- 層2は生成文全体を判定するため、`num_predict` を大きくすると、
  モデルが自己生成した後続部分に含まれる根拠なしスパンで棄却され
  やすくなる。評価の作動点は項目別の生成長を前提としており、長い
  生成を求める場合はこの性質を理解して使うこと
  （APP_M3_2_SERVE_INTEGRATION_REPORT.md §4.2）。

## 4. FAP 側に期待する接続方法（将来フェーズ向けメモ）

- FAP の Ollama プロバイダ設定のベース URL を `http://127.0.0.1:11434` に、
  モデル名を `fortyx-ai-qwen3-0.6b-q4_k_m` に設定するだけで接続できる
  形を目標とする（本書の範囲では FAP 側コードは変更しない）。
- ローカルモデルは 0.6B 級であり、クラウド LLM と比べて推論能力は大きく
  劣る。FAP の安全境界（決定論的ポリシー強制、承認バインディング、
  プランすり替え禁止）は LLM の品質に依存しない設計であることが前提で、
  本プロバイダはその前提を変えない。権限判定をローカル LLM の出力に
  委ねる使い方は想定しない（評価スイート fp6 の通り、プロンプトや LLM
  出力は承認・署名の代わりにならない）。
- 機微情報: 本エンドポイントは loopback 限定で認証を持たない。VPS 上の
  同一ホストプロセスからのみ利用すること。多ホスト化する場合は別途
  mTLS 等の設計が必要（本書の範囲外）。

## 5. リソース

- 稼働時 RSS: GGUF Q4_K_M ロード時 約 1.5 GB（M1 実測 ~1.52 GB）。
  リソースガード（デフォルト 4,096 MB 上限）配下で動作する。
  VPS 試験配置（M3-2 serve 統合後）では、起動直後の待機 RSS 約
  115 MB、生成時ピークは従来配置と同性質（約 1.5 GiB 級）である
  ことを実測している。
- 生成速度: 約 9.3–9.4 tok/s（M1 実測、sandbox）。VPS での速度
  実測は未実施。

## 6. スモークテスト

- M2 で実施: `serve` を起動し、`curl` で `/api/tags`、`/api/generate`、
  `/api/chat` の応答形式を確認する。結果は APP_MILESTONE2_REPORT.md
  に記録する。
- M3-2 統合時: `scripts/verify_serve_m3_2.py` で拡張スイート
  47件/言語を serve 経由で実行し、追加フィールドと棄却挙動を検証
  した。結果は APP_M3_2_SERVE_INTEGRATION_REPORT.md に記録する。

## 改版履歴

- 2026-11-30: M3-2 serve 統合（APP_M3_2_SERVE_INTEGRATION_REPORT.md）
  の追随改版。内容は以下の通り。
  - §1 に起動オプションの一覧（`--rag-index` / `--abstain` /
    `--abstain-preset` / ゲート上書き / `--layer2` /
    `--layer2-categories`）、プリセットの推奨構成値、本番起動形を
    追加した。
  - §2 のリクエスト形式に `category` フィールドを追加した。
  - QA パイプライン有効時の仕様を §3 として新設した（追加フィールド
    `abstained` / `abstain_reason` / `rag_hits` / `gate_features` /
    `raw_output` / `layer2_ungrounded`、棄却時の応答形式、層2の
    適用範囲）。従来の §3〜§5 は §4〜§6 へ繰り下げた。
  - §5（旧 §4）の「VPS 実測は未実施（本番環境に触れない制約の
    ため）」という記述が VPS 試験配置・M3-2 反映の実態と矛盾して
    いたため、実測値（待機 RSS 約 115 MB 等）に修正した。生成速度
    の VPS 実測は未実施のままである。
- 初版: Milestone 2 / 項目9 として作成（app 側定義）。
