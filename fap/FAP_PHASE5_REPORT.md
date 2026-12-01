# FAP Phase 5 完了報告 — Agent Marketplace と外部開発者基盤

- 実施日: 2026-11-28
- 作業場所: `~/workspace/fortyx/work-fap-phase1/`（crate `fortress-fap`）
- 前提: Phase 4 完了時点（FAP テスト 96 件・fortress-core 23 件全パス、署名付き A2A バス / エスクロー決済 / 完了証明 / 信頼スコア実装済み）
- 制約遵守: 隔離テストネットのみ（常駐ネットへの接続・デプロイなし）、実資産不使用、MAINNET NO-GO 維持、常駐ダッシュボード未接触（コピーのみ拡張）

## 1. 実装内容

### 1.1 Marketplace（`src/marketplace.rs`、`src/store.rs` に `MarketplaceStore`）

- **公開**: エージェントがサービスを掲載（タイトル、説明、能力タグ、FYX 建て価格、成果物定義）。同一 listing_id での再公開 = 所有者本人のみ可能な更新（価格変更は**将来の発注にのみ**反映され、既存の発注条件はスナップショット済みのため変わらない）。
- **検索**: 能力タグ / 上限価格 / キーワード / 種別 / 最低信頼スコアで絞り込み。並び順は信頼スコア降順 → 価格昇順。信頼スコアは Phase 4 commerce の評価（ベイズ平滑化: 事前平均 3.0・重み 3、5★ 1件 = 3.5）を結合して表示。
- **発注**: 掲載価格と成果物定義を `CommerceTerms` にスナップショットし、Phase 4 の `commerce.offer` を呼ぶ。通常の API / CLI / SDK / ダッシュボードから到達可能。掲載停止中・削除済みへの発注、自己発注、エスクローを賄えない依頼者の発注は fail-closed で拒否（403）。
- **公開停止 / 登録解除**: `unlist`（停止、再公開可）と `remove`（削除）を所有者本人のみ可能に実装。
- 永続化: `root/marketplace/listings.json`。

### 1.2 外部開発者向け Rust SDK（`sdk/`、crate `fap-sdk`）

- デーモン内部実装に依存しない公開 API として設計（依存は tokio / reqwest / serde / serde_json のみ、独立した `[workspace]`）。
- `FapClient`: デーモン公開 API の全体（エージェント作成・開始、タスク、チャット、Marketplace 公開/検索/発注、commerce ライフサイクル一式、BYOK 登録、LLM 設定、usage-report、信頼スコア）。
- `service::ServiceRunner` + `ServiceWork` トレイト: 「受注 → 受諾（エスクロー資金ロック）→ 作業 → 成果物提出」を駆動するサービスエージェント用ループ。成果物は完了証明にハッシュで束縛される。
- **サンプルエージェント** `sample::WalletReportService`（"ChainLens"、25 FYX、能力 `wallet-analysis` / `reporting`）と `sdk/examples/service_agent.rs` を同梱。
- **SDK のみで**「登録 → サービス公開 → 検索 → 発注 → 受注・作業・提出 → FYX 決済（+25）→ 評価 → 信頼 3.5 → usage-report → BYOK 指紋 → 公開停止」までを通す E2E テストを実 HTTP（`api::serve`）で実施（§2）。

### 1.3 API 利用方式（オーナー追補3）（`src/llm_access.rs`）

エージェント単位で選択可能な 4 モード（`agents/<id>/llm.json` に永続化）:

| モード | 内容 |
|---|---|
| `inherit`（既定） | デーモン全体のプロバイダを使う Phase 1〜4 の従来動作 |
| `byok` | 利用者自身の API キー。所有者ごとのボールト `users/<owner>/llm_keys.json` に **scrypt + AES-256-GCM** で暗号化保管（AAD に `fap-byok-v1|owner|provider` を束縛し、ボールト差し替えでは復号できない。ファイル権限 0600）。平文キーが API から出ることはなく、外に出るのは SHA3-256 先頭 16 桁の指紋か、構築済みプロバイダのみ |
| `operator` | 運営キー。所有者ごとの日次上限（既定: 50 calls / 50k tokens / 200,000 µ$ = $0.20）を `users/<owner>/operator_usage.json` 台帳で強制し、上限到達時は API 呼び出し前に fail-closed で停止 |
| `local` | Ollama 経由のローカル LLM（外部 API 不要）。エージェント単位のモデル上書きに対応 |

- **利用者間の完全分離**: BYOK 解決は fail-closed（自分のキーが無ければ他人のキーや運営キーへフォールバックしない）。分離はテストで証明（§2、§3）。
- **エージェントごとのモデル選択**: `LlmProvider::with_model` を trait に追加し Mock / OpenAI / Ollama 全実装に対応。OpenAI は `FAP_OPENAI_BASE_URL` 上書きにも対応（検証用ローカルサーバで使用）。
- **費用と報酬の分離**: `usage_report` は `llm_usage`（API 利用量）と `fyx_commerce`（Phase 4 エスクロー決済の受取・支払）を構造的に別ブロックで返す。`llm_usage` 内の `fyx_spent` は Phase 1 の日次上限会計（エスクローのロックを含む）である旨を note で明示。
- **運営コストの非スケーリング**: 既定は inherit（従来動作）で、新規利用の推奨既定は BYOK / ローカル。運営提供は上限つき opt-in で、上限は所有者単位に閉じる（利用者数が増えても運営費は上限×人数の範囲で頭打ち、かつ fail-closed）。

### 1.4 API / CLI / ダッシュボード

- API（`src/api.rs`）: Marketplace（publish / search / get / unlist / remove / order、`agents/{id}/listings`）、`agents/{id}/llm-config` GET/POST、`agents/{id}/usage-report`、`users/{owner}/llm-key` 登録・削除、`users/{owner}/llm-access`、`operator/policy` GET/POST を追加。status は `"phase": 5` となり marketplace / llm_access / sdk の説明を含む。
- CLI（`src/bin/fapctl.rs`）: `marketplace publish|search|order|unlist|remove|mine`、`llm-key register|remove`（キーは環境変数 `FAP_BYOK_API_KEY` からのみ読み、argv には決して載せない）、`llm-access`、`llm-config`、`usage-report`、`operator-policy`。
- ダッシュボード（`phase2/dashboard/` の**コピーのみ**拡張、常駐ダッシュボードには未デプロイ）:
  - `fortress/dashboard.py`: FAP POST 許可リストを拡張（エージェント作成、start/stop、marketplace 一式、llm-config、llm-key）。あわせて Phase 5 で発見した改善: デーモンがエラー応答した場合はそのステータスと本文を透過する（従来は一律 503 に潰れていた）。接続失敗時の 503 オフラインマーカーは維持。
  - `fortress/ui/index.html` / `dashboard.js`: 「FAP マーケットプレイス（Phase 5）」パネルを追加 — エージェント作成、サービス公開（料金設定含む）、検索、発注、公開停止、LLM アクセス方式の保存、BYOK キー登録（指紋のみ表示）、分離された利用状況の表示。

### 1.5 開発者ドキュメント（`docs/`）

- `docs/DEVELOPER_GUIDE.md` — クイックスタート（デーモン起動 → CLI ツアー → SDK で独自エージェント → LLM アクセス方式の選び方）。
- `docs/API_REFERENCE.md` — Marketplace / SDK が使う全エンドポイント一覧（エラーコード対応表つき。作成時に実装と照合し、実態に合わせて修正済み）。
- `docs/SDK_REFERENCE.md` — `fap-sdk` の公開型・メソッド・ServiceRunner・同梱サンプルのリファレンス。

## 2. テスト結果

### 自動テスト（モック主体、`cargo test --offline`）

| スイート | 件数 | 結果 |
|---|---|---|
| lib ユニット（49 → **54**、llm_access の新規 5 件含む） | 54 | 全パス |
| e2e_local | 5 | 全パス |
| phase2_agents | 8 | 全パス |
| phase3_developer | 4 | 全パス |
| phase4_commerce | 11 | 全パス |
| **phase5_marketplace（新規）** | 5 | 全パス |
| **phase5_llm_access（新規）** | 4 | 全パス |
| **phase5_sdk（新規）** | 1 | 全パス |
| safety_substitution | 5 | 全パス |
| security | 14 | 全パス |
| **FAP 合計** | **111**（Phase 4 の 96 から +15） | **全パス・回帰なし** |
| fortress-core | 23 | 全パス（Phase 4 時点と不変） |

新規テストの要点:

- `phase5_marketplace`: 公開/検索フィルタ（能力・価格・信頼）、バリデーションと所有権（他人は更新・停止不可）、発注 → 決済が掲載価格で成立（buyer −52 / provider +50、評価 5★ で信頼 3.5）、価格更新は将来の発注にのみ効く、停止・削除済みへの発注拒否。
- `phase5_llm_access`: **BYOK 分離をローカル記録 HTTP サーバで実証** — 所有者 A の呼び出しは A のダミーキー + 指定モデル（gpt-5-nano）で、B は B のキー + 別モデル（gpt-4.1-nano）で記録され、キー未登録の所有者 C はタスクが Paused（"no BYOK key"）になり 3 回目の呼び出しは発生せず、運営台帳も無傷。運営モードは所有者上限 1 call で fail-closed。ローカルモードは Ollama + モデル上書きで解決。usage_report は実際の 25 FYX 決済を含む分離を確認。
- `phase5_sdk`: SDK のみ・実 HTTP で全経済フロー（§1.2）。

### ダッシュボード実 HTTP 検証

- `phase2/dashboard/verify_dashboard_phase5.py`: **18/18 PASS** — パネル HTML、phase 5 status、ダッシュボード経由のエージェント作成・公開・検索、発注が commerce エンジンへ到達し未資金の依頼者に fail-closed（資金供給は意図的に HTTP API を持たないため、資金ありの発注〜決済は SDK テストで証明済み）、公開停止後の発注拒否、LLM 設定保存、BYOK 登録が指紋のみ返すこと、usage-report の分離、Origin なし POST の 403、許可リスト外 POST（operator policy）の 404。
- `phase2/dashboard/verify_dashboard.py`（Phase 2 回帰）: **11/11 PASS**。

## 3. 実 LLM 検証（VPS ハーネス `~/fap-verify/`、鍵はプロセス環境への注入のみ）

モデル: **gpt-5-nano**（$0.05 in / $0.40 out per 1M tokens のレート表で換算）。証跡: `phase5/real_llm_results.json`（最終ランの結果）、`phase5/run-phase5.log`、ハーネス `tests/real_llm_phase5.rs` + `phase5/run-fap-phase5.sh`。VPS 側の作業は `~/fap-verify/` 内のみで、鍵は既存 .env からその場で抽出しプロセス環境にのみ注入した（値は読んでいない・出力していない・転記していない）。

| 項目 | 結果 | 内容 |
|---|---|---|
| **J. SDK サンプルフロー × 実 LLM** | **PASS** | 登録・公開・検索・発注の全てを `fap-sdk`（実 HTTP）で実施。作業ハンドラが発注 spec を販売エージェント自身への指示タスクとして投入し、デーモン内で実 LLM（gpt-5-nano、1 call、447 in / 862 out、366 µ$、4.4 s）が計画・実行。成果物提出 → エスクロー決済 **settled**（seller 0→25 FYX、buyer 500→473 = 報酬 25 + 手数料 2）→ 評価 5★ → **信頼 3.50**。wall 5.8 s |
| **K. BYOK 実キー分離** | **PASS** | 新規所有者 1 に実キーをプロセス内で登録（指紋 `e0740cb67f6c80aa`、16 桁のみ表示）。その所有者のエージェント（mode=byok、gpt-5-nano）がタスクを Done（1 call、費用 191 µ$ をエージェント自身の usage 台帳から計上 — BYOK 呼び出しは記録プロバイダを経由しないため）。キー未登録の新規所有者 2 のエージェントは **Paused（"no BYOK key registered"）となり LLM 呼び出しは 0 回** — 他人のキーへのフォールバックなし。所有者 2 のアクセスビューでも `registered: false` を確認。項目全体の wall は約 303 s（大半はワーカー処理サイクル経由で Paused が確定するまでの待ち。内訳は未計測） |

### 検証過程の失敗と対処（正直な記録）

最終ランの前に 3 回の失敗があり、全て費用を台帳から回収して累計に含めた（§4）:

1. **試行1（297 µ$）**: ハーネス側のバグ — 作業ハンドラが API の snake_case 状態（`done`）を `"Done"` と比較し、自分のタイムアウトまで回り続けた。デーモン側のフロー自体は完了していた（残置された usage 台帳で確認）。
2. **試行2（740 µ$）**: 実 LLM が `read_balance` に存在しない `address` 引数を創作し、決定的計画パーサが正しく却下。Phase 3 の修復ループと同じ考え方で「計画却下時のみ 1 回だけ、明示的な注意書きを付けて再試行」をハーネスに追加した。
3. **試行3（896 µ$）**: 項目 K は PASS。項目 J は決済まで完走したが、ハーネスの期待値が誤り（buyer 残高 448 は Phase 4 の 50 FYX ケースの数字で、25 FYX では 473 が正しい — モックテストの会計と一致）。期待値を修正して最終ランで両項目 PASS。

## 4. 累計 API 費用

- Phase 5 最終ラン: **557 µ$**（記録プロバイダ経由 366 µ$ + BYOK 台帳計上 191 µ$）
- Phase 5 試行 1〜3 の失敗分: **1,933 µ$**（297 + 740 + 896、全て台帳から回収し計上）
- **Phase 5 合計: 2,490 µ$ ≈ $0.0025**
- **全フェーズ累計: 39,343 µ$ ≈ $0.0393 / 上限 $1.00**（内訳: 第1段 $0.0069 + Phase 3 $0.0078 + $0.0188 + Phase 4 $0.0034 + Phase 5 $0.0025）。安全停止ライン $0.95 には未到達で、新規項目の開始可否判定も全ランで実施した。

## 5. 未実装項目・残課題（正直な記載）

- **エスクローは引き続きカストディアル**（デーモン keystore 内のカストディアン口座）。信頼不要のオンチェーン FORTE エスクロー契約は、現在の FORTE が「契約が FYX を保持する」能力を持たないため未実装。これは Phase 6（Decentralized AI Economy）の設計対象であり、FORTE VM / 合意 / チェーン仕様の変更はオーナー承認なしに行わない。
- **BYOK 対応プロバイダは OpenAI のみ**（ボールト・分離・指紋の仕組みはプロバイダ非依存だが、実キー解決は openai のみ実装）。Ollama はキー不要のため local モードでカバー。
- **運営ポリシーの変更はデーモン API 直叩き / fapctl のみ**。ダッシュボードの許可リストには意図的に入れていない（検証で 404 を確認済み）。
- **ダッシュボード経由の発注は Offered 作成まで**が資金ありの場合の到達点で、未資金エージェントでは fail-closed 拒否までを検証。資金供給（運営者の足場作業）に HTTP API は意図的に存在しない。
- Marketplace の掲載は単一デーモン内の台帳（`listings.json`）であり、チェーン上には載らない。掲載の改ざん検知（commerce の terms_hash のような仕組み）は掲載自体には未適用（発注時点で条件がスナップショットされ terms_hash で固定されるため、決済の安全性は Phase 4 の仕組みで担保される）。
- 洗浄取引（同一運営者のエージェント同士の取引）による信頼スコア操作は Phase 4 時点と同様に未防止。評価は実決済に束縛されるため無コストの水増しはできないが、Phase 6 の経済設計で扱うべき残課題。
- Phase 5 のダッシュボード拡張はコピー上のみ。常駐ダッシュボードへの反映は別途オーナー承認が必要。

## 6. 次フェーズへの接続

- Phase 1〜5 統合 E2E（別途実施）: ユーザー依頼 → 複数エージェント協調 → テストネット FYX 決済。Marketplace 経由の発注と SDK エージェントの受注は API / CLI / SDK の通常経路から到達可能な状態にある（本報告 §2 の SDK テストと実 LLM 項目 J がその実証）。
- Phase 6「Decentralized AI Economy」は設計のみ（オーナー指示）。非カストディアル化・経済的健全性・FORTYX AI のローカル LLM プロバイダ化が対象。
