# FAP Phase 1 完了レポート（2026-11-28）

作業ディレクトリ: `~/workspace/fortyx/work-fap-phase1/`（新規クレート `fortress-fap`、約4,100行）
調査メモ: [FAP_PHASE1_SURVEY.md](sandbox://workspace/fortyx/work-fap-phase1/FAP_PHASE1_SURVEY.md)

## 1. 変更ファイル一覧

**すべて新規作成。既存ツリー（app-current-20261120 / work-stage4-prod / work-ecdsa / 常駐ネット）への変更はゼロ。**

| ファイル | 内容 |
|---|---|
| `Cargo.toml` / `Cargo.lock` | クレート定義。fortress-core へ path 依存のみで接続 |
| `FAP_PHASE1_SURVEY.md` | 調査メモ＋追加指示の設計反映（§5） |
| `README.md` | 起動・テスト手順 |
| `src/lib.rs`, `src/error.rs`, `src/convert.rs` | 基盤（エラー型、fortress Json ↔ serde 変換） |
| `src/model.rs` | AgentRecord（agent_id＋所有者）、Plan/PlannedAction、タスク状態機械、A2A メッセージ型、AgentKind trait＋レジストリ |
| `src/keystore.rs` | ML-DSA-65 / ed25519-demo 鍵生成（fortress-node の wallet 形式と同一）、scrypt+AES-256-GCM 暗号化保管（0600）、署名境界（秘密鍵アクセサ無し） |
| `src/capability.rs` | fortress-core の `AgentCallScope` を再利用し、日次支出上限・ローカル取消ラッチを上乗せ |
| `src/chain.rs` | ChainClient trait＋LocalChainClient（プロセス内隔離テストネット）。**常駐ネットへの接続実装は存在しない** |
| `src/store.rs` | エージェント単位の永続化（agent/tasks/audit/memory/usage/capability）、ハッシュチェーン監査ログ、原子的書き込み、ステップ冪等キー |
| `src/llm.rs` | LlmProvider trait（mock / OpenAI / Ollama）、実行時切替レジストリ、日次予算（コール数/トークン/推定費用） |
| `src/planner.rs` | プラン生成リクエスト＋厳格パーサ（未知フィールド拒否、アドレス/メソッド正規表現、fail-closed） |
| `src/policy.rs` | 決定論的ポリシーエンジン（緊急停止→稼働状態→ReadOnly ゲート→grant 実在→agent_id 紐付け→Capability→送金は要承認） |
| `src/payments.rs` | Escrow データモデル＋PaymentRail trait。実装は DisabledPaymentRail のみ（Phase 4） |
| `src/runtime.rs` | スーパーバイザ＋エージェント別 tokio ワーカー、タスクパイプライン（計画→ポリシー検証→シミュレーション→署名→送信→検証）、再起動復元とチェーン照合、A2A 配送 |
| `src/api.rs` | axum HTTP API（127.0.0.1 のみ）: status / mode / provider / emergency-stop / agents / capability / tasks / audit / messages |
| `src/main.rs` | `fap-agentd`（起動ごとに新規の隔離テストネットを生成する開発・検証用デーモン） |
| `src/bin/fapctl.rs` | 運用 CLI |
| `tests/common/mod.rs`, `tests/e2e_local.rs`, `tests/security.rs` | E2E 5件＋セキュリティ 14件 |

## 2. 実装内容（Phase 1 で実際に動くもの）

- **タスク一連フロー**: 指示 → LLM（モック）計画 → 厳格パース → ポリシー検証 → 署名済み tx のシミュレーション（apply_tx を複製 state で実行）→ 送信 → 結果検証（height/state_root/残高/grant）→ 監査記録。FORTE コントラクト呼び出し（agent_call_contract）と送金（agent_transfer、要承認）が隔離テストネット上で実際にコミットされる。
- **Capability 互換**: 検証は fortress-core の既存 Rust 実装（agent_capability.py と同一仕様・同一エラー文字列）をそのまま使用。FAP 側は日次 FYX 支出上限とローカル取消ラッチを追加。
- **安全側デフォルト**: 既定モード ReadOnly。書き込みは TestnetWrite＋有効 grant 時のみ。送金は金額不問で要承認。全体/個別の緊急停止（永続化）。LLM 障害時はタスクを安全に Paused（再開可能）。LLM 予算超過は Failed。
- **鍵隔離**: LLM/プランナーは秘密鍵に触れない。署名はポリシー通過後に keystore 境界内でのみ実行。LLM 出力・プロンプトを署名/承認として扱う経路は無い。
- **二重実行防止**: クライアント冪等キー＋ステップ冪等キー＋送信前マーカー。復元時はチェーン上の tx 有無で照合してから再開。チェーン nonce も二重防御。
- **A2A**: 型定義＋同一プロセス内配送（TaskRequest で受信側にタスク自動生成）。
- **ダッシュボード接続**: バックエンド API のみ実装（稼働状況・タスク・ログ・残高・権限・START/STOP/EMERGENCY STOP・モード/プロバイダー切替）。status は未実装項目を正直に申告する（`"payments": "disabled (Phase 4)"`、チェーンはローカルテストネットのみ）。**画面側（dashboard.py）の改修は未実施**（下記）。

## 3. テスト結果（全 41 件合格）

| 区分 | 件数 | 結果 |
|---|---|---|
| 単体テスト（lib） | 22 | 全合格 |
| E2E（tests/e2e_local.rs） | 5 | 全合格 |
| セキュリティ（tests/security.rs） | 14 | 全合格 |
| 既存回帰: fortress-core 自身のテスト | 23（単体14＋EVM 5＋python_vectors 4） | 全合格（スナップショットツリーは無変更、別 target dir で実行） |
| 既存回帰: Python agent_capability 拒否系 | 4 ケース | エラー文字列一致を確認 |

セキュリティテスト内訳（14件）: メソッド許可リスト外の拒否／ガス上限超過の拒否／コール回数予算枯渇の拒否／プロンプトインジェクション（上限超過送金計画→拒否、散文のみ→読み取り専用に劣化）／期限切れ grant の拒否／取消済み grant の拒否／署名済み tx リプレイの拒否（チェーン nonce）／同一冪等キーの二重投入で二重実行なし／全体緊急停止→一時停止→再開完了／LLM 予算キャップ発動／LLM 障害時の安全停止（チェーン書き込みゼロ）／ReadOnly モードでの書き込み拒否／ローカル取消ラッチの拒否／再起動復元で二重実行なし。

開発中に発見・修正した実バグ: **タスク ID 生成の衝突**（シード＋秒単位時刻のみで、同一秒・同一指示の投入が同 ID になり、2件目が1件目の完了記録を返す不具合。乱数を混合して修正し、上記セキュリティテストで回帰防止）。

## 4. 実測値（本サンドボックス、共有 1.5 CPU）

- デーモン起動→ `/api/fap/status` 応答: 6 秒以内（ML-DSA 鍵生成含む）
- HTTP API 経由の読み取りタスク（create→start→submit→Done）: 約 0.5 秒（ポーリング粒度 250ms 含む）
- E2E スイート 5 件: 2.0 秒／セキュリティ 14 件: 5.6 秒（ML-DSA 署名が支配的）
- 初回フルビルドは他作業の並列ビルドと競合し約 40 分を要した（依存キャッシュ後はテスト 1 周約 30 秒）

## 5. 未実装項目（Phase 2 以降）

- **実 LLM 接続 E2E: 未完了**。本環境に LLM API キーが未設定のため、指示どおり新規取得・課金は行わず、モック LLM で全フローを検証した。OpenAI/Ollama プロバイダー実装はあるが実接続の検証はキー設定後に必要。
- ダッシュボード画面側の統合（API は完成。dashboard.py への組み込みは別作業として切り分け）。
- 常駐ネットへの ChainClient 実装（Phase 2 の On-chain Agent で、別途承認のもとに）。
- FYX 決済・エスクローの実送金（Phase 4。モデルと trait のみ）。
- A2A のネットワーク越し配送・Agent Registry・評判・マーケットプレイス（Phase 4–5）。
- Developer / Coordinator 種別の専門化（レジストリには generic / wallet / network / security を登録済み。network/security は読み取り専用アクションに制限）。
- EVM コントラクト呼び出し、SLH-DSA の鍵生成（Rust ランタイム経路では未提供）、デーモン再起動をまたぐチェーン永続化（現状は起動ごとに新規テストネット。タスク側の状態は永続化され、新チェーンに対して安全に一時停止・照合される）。
- **FN-DSA-1024（Falcon）**: 既存実装に存在しない（crypto_router.py が将来候補として記録するのみで、署名を認可しない）。FAP も実在する 3 スキーム（ML-DSA-65 既定 / SLH-DSA / ed25519-demo）に限定し、未実装を実装済みと表示していない。

## 6. セキュリティ上の課題・残存リスク

- keystore のパスフレーズ管理は開発水準（環境変数 `FAP_KEYSTORE_PASSPHRASE`、未設定時は警告付きデフォルト）。本番投入前にシークレット管理の仕組みが必要。
- HTTP API は認証なし（127.0.0.1 バインド前提。既存ダッシュボードと同じ信頼モデル）。外部公開は不可。
- OpenAI の費用計上は公表単価による推定値（請求額とは一致しない）。予算キャップは暴走防止目的。
- 既存側の欠落（本作業起因ではない）: 現行スナップショットの `RUN_AI_AGENT_TEST.sh` が参照する `scripts/test_agent_network_v190.py` がツリー内に存在しない（v1.4 ツリーにのみ存在）。同等シナリオは FAP の E2E でカバー済み。
- ローカルテストネットは単一プロセス内の模擬であり、BFT 合意そのものの検証ではない（合意は既存 fortress-core 側の責務）。
