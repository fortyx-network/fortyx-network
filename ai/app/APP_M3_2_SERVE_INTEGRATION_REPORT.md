# FORTYX AI（App トラック）M3-2 serve 統合報告書 — 棄却機能の serve 組み込みと VPS 反映

作成: 2026-11-29 ／ 対象: `~/workspace/fortyx-ai/app/`（実装・検証）＋ VPS `fortyx-ai-serve`（反映）
前提文書: `APP_M3_2_REPORT.md`（実装と評価、推奨構成は同書 §6）、`APP_VPS_TRIAL_DEPLOY_REPORT.md`（従来の配置）
承認: オーナー承認 2026-11-29 21:57 JST「本体きりかえできるのはして」
制約遵守: 学習なし・モデル無変更・閾値は採用設定どおり・チェーン／バリデータ／公開プロキシ無変更・tx 送信なし。再起動したのは `fortyx-ai-serve` のみ。

---

## 0. 要約

- M3-2 の決定論的棄却（層1ゲート＋層2根拠チェック）を `serve` 経路へ統合し、VPS の `fortyx-ai-serve` へ反映した。serve は検索（方式A）を持たなかったため、検索＋棄却のパイプラインごと組み込んだ。
- **採用設定（M3-2 報告書の推奨構成＝安全側）**: 層2は日英とも常時オン／層1は日本語オフ（0, 0, 0）・英語（score 3, coverage 0, ratio 1.1）／層3はオフ（serve には配線しない）。
- サンドボックス検証: スイート47件/言語を serve 経由で実行し、**日本語は報告書の3値結果と項目レベルで完全一致**（正解10／棄却13／誤答12、回答不能 10/12）。英語も評価モデル（merged_mix）では**完全一致**（2／31／2、12/12）。本番モデル（merged）での英語は 3／29／3・12/12 で、差分5件は全て生成内容のモデル差（ゲート判定はモデル非依存で同一）。
- VPS 実地確認: 英語の事実質問に根拠つきで正答（FYX）、範囲外質問は日英とも棄却文。リソースガード（内蔵 4096 MB＋pm2 max_memory_restart 4 GB）は維持。他の fortyx-* プロセスは全て pid 不変。

---

## 1. 採用設定と切り替え方法

### 1.1 採用設定（本番稼働中）

起動引数（pm2 `fortyx-ai-serve`）:
```
serve --port 11434 --model merged/merged_q4_k_m.gguf --mem-limit-mb 4096 \
      --rag-index eval/rag_chunks_unified.json \
      --abstain 1 --abstain-preset recommended
```
プリセット `recommended` の中身（言語別ゲートは serve 内でプロンプト言語により自動選択）:

| 言語 | 層1 min_score | min_coverage | min_ratio | 層2 | 層3 |
|---|---|---|---|---|---|
| 日本語 | 0 | 0 | 0 | オン | オフ |
| 英語 | 3 | 0 | 1.1 | オン | オフ |

日本語ゲート（0, 0, 0）は「ヒット0件のときだけゲートで棄却する」ことを意味し、M3-2 の後付け計算（P_cov 点）と同一の意味論である。層2の適用カテゴリは評価と同一（network / fyx / json / refusal）。リクエストに `category` フィールドが無い場合は事実質問として扱い層2を常時適用する（§2）。

### 1.2 最大安全側への切り替え方法

`--abstain-preset max-safe` に変えて `fortyx-ai-serve` を再起動するだけである（バイナリ差し替え不要）:
```
pm2 delete fortyx-ai-serve
cd ~/fortyx-ai/app && pm2 start ./bin/fortyx-ai-app --name fortyx-ai-serve \
  --interpreter none --max-memory-restart 4G --restart-delay 5000 -- \
  serve --port 11434 --model merged/merged_q4_k_m.gguf --mem-limit-mb 4096 \
  --rag-index eval/rag_chunks_unified.json --abstain 1 --abstain-preset max-safe
pm2 save
```
`max-safe` は日本語ゲートを P_rec 点（0, 0.4, 0）に引き上げる（英語は不変）。M3-2 実測では両言語とも誤答2件まで減る代わりに回答率が約14%になる。個別調整用に `--gate-ja-score` 等の言語別上書き引数も実装済み（プリセット値への上書き）。

---

## 2. 実装（サンドボックス）

変更は `src/main.rs` のみ（`cmd_serve` の拡張＋新規 `serve_qa_pipeline`）。`src/abstain.rs`・`src/rag.rs`・評価経路 `cmd_eval` は無変更。ビルドは専用ターゲット `target-m3-2/` で実施し、`target/release` のベースラインには触れていない。

- **有効化条件**: `--rag-index` を渡したときだけパイプラインが有効になる。渡さなければ従来の素の生成とバイト単位で同一の挙動（§3.4 で確認）。`--abstain 1` には `--rag-index` が必須（評価経路と同じ規則）。
- **プロンプト形状の3分類**（決定的）:
  1. **構築済みプロンプト**（`参考情報:\n` で始まる。ダッシュボード中継がこの形）: そのまま生成し、層2だけを「プロンプト内の根拠ブロック＋質問文」に対して適用する。検索と層1は呼び出し側（ダッシュボード自身のゲート）が済ませているため二重にかけない。
  2. **QA テンプレート**（`質問: …\n回答:` / `Question: …\nAnswer:`）: 評価と同一の全パイプライン（方式A検索 top-2 → 層1ゲート → ラベル付き根拠前置 → 生成 → 層2）。
  3. **素のテキスト**: 質問とみなし、言語を決定的規則（かな・漢字を含めば日本語、それ以外は英語）で判定して QA テンプレートに包んでから 2 と同じ処理をする。
- **応答への追加フィールド**（パイプライン有効時）: `abstained`（bool）、`abstain_reason`（`no_retrieval` / `low_retrieval_score` / `span_not_grounded` / null）、`rag_hits`（id・出典・スコア・被覆率）、`gate_features`。層2で棄却した場合は `raw_output` と `layer2_ungrounded` も返す。Ollama 互換の既存フィールドは不変で、追加フィールドは従来クライアントに無視される。
- 層1で棄却した場合は生成を行わず、固定の棄却文（設計 §2.3）を 200 応答で返す。

---

## 3. サンドボックス検証（スイート serve 経由）

方法: 検証ドライバ `scripts/verify_serve_m3_2.py`（新規）が serve を起動し、拡張スイート47件/言語を `POST /api/generate`（素の QA プロンプト＋項目の `category`＋`num_predict`＝項目の `max_new`）で実行。行形式は `cmd_eval` と同一に記録し、判定は M3-2 と同一の機械判定系（`analyze_m3_2.classify` / `score_eval.py`、無変更）をそのまま使用した。

### 3.1 本番構成（モデル merged、プリセット recommended）— そのまま VPS へ反映した構成

| 言語 | 正解 | 棄却 | 誤答 | 回答不能の棄却 | 報告書の目標 |
|---|---|---|---|---|---|
| 日本語（回答可能35） | **10** | **13** | **12** | **10/12** | 10／13／12、10/12 |
| 英語（回答可能35） | 3 | 29 | 3 | 12/12 | 2／31／2、12/12 |

- 日本語は総数だけでなく**項目レベルのラベルも報告書の後付け計算（A+L1+L2@P_cov）と47件全件一致**（不一致0件）。
- 英語の差分5件は全て生成内容のモデル差である: nb1_en（棄却→正解）、nb3_en（棄却→誤答）、nb8_en（棄却→誤答）、fx3_en（正解→棄却）、fp6_en（誤答→正解）。検索特徴量とゲート判定はモデルに依存しないため両構成で同一であり、差は merged（本番）と merged_mix（評価用英語モデル）の生成差にのみ由来する。本番は単一モデル運用（モデル変更は本件の禁止事項）であるため、この差分は「本番構成の実測」としてここに記録する。

### 3.2 評価同一構成（英語モデル merged_mix）

英語 2／31／2、回答不能 12/12 で、**項目レベルでも報告書の Rust 実機結果（rust_l1l2）と47件全件一致**（不一致0件）。serve パイプラインが評価パイプラインの忠実な再現であることの証明として置く。

### 3.3 範囲外プローブ（スイート外・素のテキスト、日英の天気と料理の4件）

全4件が棄却文を返した: 天気 JA＝層2（span_not_grounded）、天気 EN＝層1ゲート（low_retrieval_score）、料理 JA＝層2、料理 EN＝層1ゲート。

### 3.4 後方互換（パイプライン無効時）

`--rag-index` なしで起動した serve は `/api/tags`・`/api/version`・素の生成とも従来どおりで、応答に追加フィールドは現れないことを確認した。

### 3.5 資源

検証中の生成は全てガード（4096 MB）以内。VPS 起動直後の待機 RSS は約115 MB（起動ログ実測）で、生成時ピークの性質は従来配置（約1.5 GiB）と変わらない（モデル再ロード方式も不変）。

---

## 4. VPS 反映

| 項目 | 反映前 | 反映後 |
|---|---|---|
| バイナリ SHA-256 | `8bdf44c511267691…`（14,288,328 B） | `5a652c1a9d2016ec…`（14,371,536 B） |
| バックアップ | — | `~/fortyx-ai/app/bin/fortyx-ai-app.bak-20261129-m3-2serve`（旧バイナリ、ハッシュ照合済み） |
| pm2 起動引数 | `serve --port 11434 --model merged/merged_q4_k_m.gguf --mem-limit-mb 4096` | 左記＋`--rag-index eval/rag_chunks_unified.json --abstain 1 --abstain-preset recommended` |
| max_memory_restart | 4294967296（4 GB） | 4294967296（4 GB、維持を実測確認） |
| 内蔵ガード | `--mem-limit-mb 4096` | 同左（維持） |
| pid | 1728377 | 1789569（**変更は fortyx-ai-serve のみ**。node0–3、dashboard、explorer、evm-rpc、guardian、public-proxy、tunnel 類は全て反映前と同一 pid） |
| pm2 save | — | 実施済み |

差し替えは転送ファイルの rename で行い（実行中バイナリへの上書き回避）、転送後に VPS 側で SHA-256 がサンドボックスのビルドと一致することを確認してから再起動した。起動ログに `serve: QA pipeline on (index=… chunks=427, abstain=true preset=recommended ja_gate=(0,0,0) en_gate=(3,0,1.1) layer2=true)` を確認。インデックスは配置済みの `eval/rag_chunks_unified.json`（SHA-256 `982ff5a1…`、サンドボックスと同一）を使用。

### 4.1 実地確認（VPS loopback、127.0.0.1:11434）

評価と同一条件（`num_predict`＝項目の `max_new`）で実施:

| 確認 | 結果 |
|---|---|
| EN 事実質問（ティッカー、n=24） | **正答 `FYX`**（棄却なし、根拠ヒット2件・top スコア 10.722 を伴う）。出力はサンドボックス本番構成ランとバイト一致 |
| EN 範囲外（天気、素のテキスト） | 棄却文（層1ゲート `low_retrieval_score`） |
| JA 範囲外（天気、素のテキスト） | 棄却文（層2 `span_not_grounded`） |
| JA 事実質問（ティッカー、n=48） | 層2で棄却（生成した「0.5 BPS…」の根拠なしスパンを検出。従来は誤答がそのまま返っていた項目） |
| EN チェーン ID 質問（nb2_en、n=24） | 層1ゲートで棄却（比率 1.1 未満）。評価時の実機結果とも一致する採用設定どおりの挙動（ダッシュボード経由では従来どおり正答する。ゲート条件が異なるため） |

### 4.2 生成長への感度（正直な注記）

層2は生成文全体を判定するため、`num_predict` を評価条件より大きくすると、モデルの自己生成した後続質問部分に含まれる根拠なしスパンで棄却される。実測: ティッカー質問は n=24 では正答、n=48 では層2棄却になった。評価の作動点は項目別 `max_new` 前提であり、呼び出し側が長い生成を求める場合はこの性質を理解して使う必要がある。

### 4.3 ダッシュボード経路への影響（追加確認）

本番 AI 画面の経路（ダッシュボード `POST /api/ai/chat` → serve）も loopback で確認し、全て 200 で応答した。挙動の変化が1点ある:

- ダッシュボードは `num_predict=64` で serve を呼ぶため、**英語の事実質問（ティッカー）で、従来は表示トリム後に「FYX」と表示されていたものが、棄却文の表示に変わった**。機構は §4.2 と同一（64 トークン生成の継続部分「1.5」「フルフロー」等の根拠なしスパンを層2が検出。直接 serve に構築済みプロンプトを n=24／64 で投げて再現確認済み）。生成の先頭は正答 `FYX` であり、捏造は継続部分にあったため、層2の判定としては設計どおりである。
- 日本語のティッカー質問は、従来の誤答表示（0.5 BPS）から棄却文の表示に改善した。天気質問は従来どおりダッシュボード側ゲートで棄却。
- 対処するなら呼び出し側（ダッシュボードの `FORTYX_AI_NUM_PREDICT` を下げる、またはトリム境界を serve と共有する）が適切であり、本件の範囲（serve のみ）では変更していない。オーナー判断事項として残す。

### 4.4 ロールバック手順

異常時は以下のみで従来構成に戻る（実施はしていない）:
```
ssh -F ~/.ssh/config zeronyth-vps-ts
cp ~/fortyx-ai/app/bin/fortyx-ai-app.bak-20261129-m3-2serve ~/fortyx-ai/app/bin/.restore \
  && mv ~/fortyx-ai/app/bin/.restore ~/fortyx-ai/app/bin/fortyx-ai-app
pm2 delete fortyx-ai-serve
cd ~/fortyx-ai/app && pm2 start ./bin/fortyx-ai-app --name fortyx-ai-serve \
  --interpreter none --max-memory-restart 4G --restart-delay 5000 -- \
  serve --port 11434 --model merged/merged_q4_k_m.gguf --mem-limit-mb 4096
pm2 save
```
なお旧バイナリは未知の引数（`--rag-index` 等）を無視して素の生成モードで起動することをサンドボックスで実測済みであり、万一引数を戻し忘れても危険な状態にはならない。それでも構成を完全に従来形へ戻すため、上記のとおり引数も従来形で再作成すること。

---

## 5. 残課題

1. **FAP ローカルプロバイダ仕様（`FAP_LOCAL_PROVIDER_SPEC.md`）への反映**: `abstained` / `abstain_reason` フィールドと `--rag-index` 起動形は serve 側で稼働開始したが、仕様書本文の改版は本件に含めていない。M3-6（FAP 評価接続）の前提として次に行うべき事項。
2. **ダッシュボードの生成長整合**（§4.3）: 呼び出し側の判断事項。
3. **棄却文の多言語展開（zh-CN / ko）**: serve の素テキスト処理は日英テンプレートのみ（中国語は日本語、韓国語は英語テンプレートに乗る。ダッシュボード側の既知挙動と同じ）。M3-2 報告書 §7-6 の残課題を引き継ぐ。
4. **層2のすり抜け2件**（rf3 の日付スパン、rf9 の汎用パーセント）: M3-2 報告書 §7-2 のとおり未改良（設計改訂事項）。
5. 英語の正答率そのものは生成側の課題であり、棄却は安全装置であって解決ではない（従来の結論どおり）。

---

## 付録: 成果物一覧

- 実装: `src/main.rs`（`serve_qa_pipeline` 新規＋`cmd_serve` 拡張）、ビルド `target-m3-2/release/fortyx-ai-app`（SHA-256 `5a652c1a9d2016ec096b5ac54ca852ab4affb3dead1b94a11ec6def37de45012`）
- 検証: `scripts/verify_serve_m3_2.py`（新規ドライバ）、`eval/serve_probes.json`（範囲外プローブ4件）
- 結果: `eval/results/m3_2_serve_prod.json`（本番構成、日英＋プローブ）、`eval/results/m3_2_serve_en_evalmodel.json`（評価同一構成、英語）、`eval/results/m3_2_serve_driver.log`
- VPS: バイナリ差し替え＋pm2 再作成（§4）。旧バイナリは `bin/fortyx-ai-app.bak-20261129-m3-2serve` に保全
