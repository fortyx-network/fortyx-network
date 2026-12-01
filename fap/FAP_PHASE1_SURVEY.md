# FAP Phase 1 調査メモ（2026-11-28）

対象ツリー: `~/workspace/fortyx/app-current-20261120`（現行スナップショット、v1.8.2系）
作業場所: `~/workspace/fortyx/work-fap-phase1/`（新規。work-stage4-prod / work-ecdsa には触らない）

## 1. 既存 Capability 機構の仕様

### 1.1 `fortress/agent_capability.py`（90行）
- `AgentCallScope`（frozen dataclass）: `allowed: ((contract, (methods…)), …)`, `max_calls`, `max_call_gas`。
- `from_grant(grant)`:
  - capability キー（`allowed_calls` / `max_calls` / `max_call_gas`）が1つも無ければ `None`（契約コール権限なし）。
  - 一部だけあれば `CapabilityError`（部分的な grant は fail-closed で拒否）。
  - `allowed_calls`: 1..8 件、各エントリは `{contract, methods}` のみ。contract は `fort1[0-9a-f]{40}`、重複不可。methods は 1..16 件、`[A-Za-z_][A-Za-z0-9_]{0,63}`、重複不可。
  - `max_calls`: 1..10_000。`max_call_gas`: 1..2048（`MAX_CALL_GAS`）。
  - grant JSON は「提出された形のまま署名される」ため正規化順序は不要。
- `authorize(contract, method, gas_limit, calls_used)`: allowlist 照合 → gas 上限 → `calls_used < max_calls` の順に検証。すべて型チェック付き（bool を int と扱わない等）。
- `authorize_call_graph(contracts, contract, method)`: 静的に到達可能な全 INVOKE 先を保守的に検証。深さ上限 4、未解決ターゲットは fail-closed。FORTE は動的コール禁止のため成立する設計。

### 1.2 Rust 側は移植済み（重要）
- `rust/fortress-core/src/capability.rs`（196行）が Python 版の完全移植。エラー文字列まで同一（"AI contract method not allowed" 等）。
- したがって FAP の Capability は「新規に Rust 化」するのではなく、**fortress-core の `AgentCallScope` を再利用**し、その外側に FAP 固有の拡張（日次上限・予算・取消・緊急停止・冪等）を層として足すのが互換性上正しい。

### 1.3 grant のオンチェーン・データモデル（`fortress/core.py` / Rust `core.rs`+`policy.rs`、両者同義）
- `state["agents"]` は **所有者アドレス → grant** のマップ。grant 本体:
  `{algorithm, public_key, max_transfer, expires_height, allow_recipients, max_total?, allowed_calls?, max_calls?, max_call_gas?, calls_used?}`
  - `algorithm` / `public_key` は**エージェント鍵**のもの。エージェントのアドレスは `address(algorithm, public_key)` で導出（ダッシュボード `/api/agents` の `agent_address`）。
  - `validate_agent`（policy）がスキーマ検証。grant は所有者署名の `grant_agent` tx で設置、`revoke_agent`（空ペイロード）で即時取消（`state["agents"]` から削除、`agent_spent` も削除）。
- tx 種別:
  - `agent_transfer`: 署名鍵 == grant 鍵、`block_height <= expires_height`、`amount <= max_transfer`、`allow_recipients`（空でなければ）照合、累積 `agent_spent + amount <= max_total`（未設定時は MAX_AMOUNT）。検証はすべて状態変更前に実施され、拒否時は nonce/残高とも無変更。
  - `agent_call_contract`: 上記に加え `AgentCallScope.from_grant` + `authorize` + `authorize_call_graph`。`calls_used` は成功時のみ +1。
  - エージェント tx は auth に `public_key` を**含まない**（解決は state の grant からのみ）。nonce は**所有者の nonce** を消費する（sender = 所有者アドレス、署名はエージェント鍵）。→ リプレイ対策はチェーン側 nonce が担保。
- `fortress/admission.py`: 上記の安価な事前チェック（auth 形状、grant 存在確認）を crypto 検証なしで実施。FAP のポリシーエンジンの決定順序の参考になる。
- `fortress/network.py` CLI: `wallet ai`（エージェント鍵生成）、`agent-grant` / `agent-send` / `agent-call` / `agent-revoke` が既存運用経路。

### 1.4 ダッシュボード
- `fortress/dashboard.py` `GET /api/agents`: grant の公開メタデータのみ（所有者、agent_algorithm、agent_address、expires_height、expired、max_transfer、max_total、spent、allowed_calls、max_calls、calls_used、remaining_calls、max_call_gas）。秘密鍵は出さない。note: "confirmed delegation state, read-only; no AI model runs on-chain"。
- UI `view-agents`（AIエージェント画面）はこの表の読み取り表示のみ。START/STOP 等のランタイム操作は存在しない。
- アドレス詳細 API にも `agent` / `agent_spent` / `agent_calls_used` が含まれる。

### 1.5 テスト資産の欠落（既存側のギャップ、本作業起因ではない）
- ルートの `RUN_AI_AGENT_TEST.sh` は `scripts/test_agent_network_v190.py` を指すが、**現行スナップショットの scripts/ に同ファイルが存在しない**（v1.4 ツリー `work/fortyx-v1.4-dev/scripts/` には存在）。4ノード mTLS/BFT ラボでの grant→call→replay の一撃テストが現行ツリーで再実行できない状態。FAP 側では同等シナリオを自前 E2E でカバーする。

## 2. 署名スキームの現状
- `fortress/crypto.py` / Rust `crypto.rs` とも対応は3種のみ: `ML-DSA-65`（既定、FIPS 204）、`SLH-DSA-SHA2-128s`（FIPS 205）、`ed25519-demo`（非PQ、明示オプトイン）。
- **FN-DSA-1024（Falcon-1024）は未実装**。`crypto_router.py` に「将来の選好として記録するが FN-DSA 署名を決して承認しない」旨のガードがあるのみ。→ FAP は署名を fortress-core の `sign/verify/address` に委譲し、対応3種に限定する。FN-DSA は「統合可能な形（trait/委譲境界）」に留め、実装済みとは表示しない。
- 鍵生成: Python は `pq_lib.keygen`、Rust は `fortress-node/src/wallet.rs::ml_dsa_keypair()`（ml-dsa crate、SPKI/PKCS#8 PEM → hex 化が core の wallet 形式）。保管は scrypt + AES-256-GCM の `fortress.vault.lock` 形式が既存前例。FAP keystore はこの形式・手順を踏襲する。
- アドレス: `fort1` + sha3系ダイジェスト40 hex。ウォレット固定ベクトルは既存テストで担保される側であり、FAP は導出ロジックを再実装しない。

## 3. EVM統合・全Rust化・Stage 4 との整合性／影響範囲
- FAP は**新規クレート `fortress-fap`** として独立に作り、`fortress-core` への path 依存（読み取り専用）でのみ既存コードを使う。既存クレート・Python パッケージ・ダッシュボードには**一切変更を加えない** → コンセンサス/RPC/FORTE/ダッシュボードへの回帰リスクは構造的にゼロ。
- チェーン実行は fortress-core の `proposal`/`commit`/`local_finalize`/`apply_tx` をそのまま使うため、隔離テストネットでも本番と同一の検証経路（capability・nonce・call graph）を通る。
- Stage 4（SEND_RESOURCE / forte_resources フラグ）は別作業で進行中。FAP はフラグ OFF の通常 genesis で動作し、Stage 4 の成果物には依存しない。将来 resource send をエージェント操作に含める場合は capability の allowed_calls と同じ枠組みで扱える。
- EVM: Phase 1 のエージェント操作はネイティブ tx（transfer / FORTE call）に限定。EVM コントラクト連携は Phase 2 以降（ChainClient trait の拡張点として残す）。
- ダッシュボード接続: 既存 `/api/agents`（オンチェーン grant の正）は変更せず、FAP は別ポート（127.0.0.1）で `/api/fap/*` ランタイム API を提供する。画面側が両者を併せて表示する改修は Phase 1 の範囲外として報告に分ける。

## 4. LLM 連携の現状
- FORTYX ツリー内に LLM 連携コードは存在しない（ダッシュボード note が明言するとおり「AIモデルはオンチェーンで動いていない」）。
- 本サンドボックス環境に `OPENAI_API_KEY` 等の LLM API キーは**未設定**。→ 追加指示の完了条件に従い、実 LLM の E2E は「未完了」として報告し、モック LLM での E2E を実施する。新規キー取得・課金は行わない。

## 5. 追加指示（2026-11-28）の設計への反映

| 考慮事項 | Phase 1 での反映 |
|---|---|
| エージェントごとの独立オンチェーンIDと所有者情報 | `AgentRecord { agent_id, owner, agent_address, algorithm, public_key }`。agent_id はエージェント鍵から導出される `fort1…` アドレス（= オンチェーン grant の `agent_address` と同一）を正規 ID とし、所有者アドレスと対で保持。オンチェーン grant と 1:1 で対応づく |
| エージェントごとの永続メモリとタスク履歴（永続化層を分離） | データルート配下に `agents/<agent_id>/` を切り、agent.json / tasks.json / audit.jsonl / memory.json / usage.json をエージェント単位で分離。プロセス内でもエージェントごとに Store インスタンスを分離 |
| 複数エージェントの並列実行 | Supervisor がエージェントごとに独立した tokio ワーカーを spawn。エージェント内は直列（nonce 競合回避）、エージェント間は並列。チェーン書き込みは ChainClient 内のロックで直列化（コンセンサス模擬として正しい粒度） |
| エージェント間通信の共通 IF | `AgentMessage` 型（TaskRequest / TaskResult / Info）と `AgentBus` trait を定義し、同一プロセス内は Supervisor ルーター（mpsc）で配送。送受信は双方の監査ログに記録。ネットワーク越し配送は Phase 4 |
| 外部開発者の拡張構造 | `AgentKind` trait + `AgentKindRegistry`（kind 名 → factory）。組み込みは wallet / network / security / generic。外部エージェントは factory を登録して追加する静的登録方式（動的ロードは対象外と明記） |
| FYX 決済・エスクローへの拡張性 | `payments.rs` に `EscrowRecord` データモデルと `PaymentRail` trait の置き場を用意。Phase 1 の実装は `DisabledPaymentRail`（全操作 NotEnabled を返す）。実送金は有効化しない |
| LLM プロバイダーの動的切り替え | `LlmProvider` trait + `ProviderRegistry`（RwLock で現在プロバイダーを保持）。API `POST /api/fap/provider` で実行時切替。mock / openai / ollama を登録 |
| エージェント単位の権限・予算・実行制限 | Capability・FYX 日次上限・LLM 予算（コール数/トークン/推定費用）はすべて agent_id に紐付けて Store に永続化し、ポリシーエンジンがタスク/ステップ単位で検証 |
| 再起動時のタスク復元と二重実行防止 | タスク状態を都度永続化。実行ステップには冪等キー `sha256(agent_id, task_id, step_idx, canonical(action))` を付け、送信前に「実行中マーカー」、送信後に tx ハッシュ付き完了マーカーを記録。復元時は Executing 中断タスクをマーカーとチェーン状態（nonce / calls_used / 残高）で照合してから再開可否を決める。チェーン側 nonce も二重送信を拒否する二重防御 |
| API 障害時の安全停止と復旧 | LLM 呼び出し失敗（ネットワーク/5xx/タイムアウト）は `LlmUnavailable` として区別し、タスクを `Paused(LlmUnavailable)` に遷移させて安全停止。リトライ暴走はせず、プロバイダー復旧/切替後に API の resume で再開可能にする。予算超過は Paused ではなく恒常エラーとして Failed(BudgetExceeded) |
| リソース分離（TPS へ影響させない） | FAP は独立クレート/独立プロセス（`fap-agentd`）であり、コンセンサス・ノードのプロセス/スレッド/メモリを共有しない。チェーンとは ChainClient trait 経由でのみ接する。LLM 推論はオフチェーン（外部 HTTP）のみ。ローカルテストネットは検証専用で本番ノードとは無関係 |

## 6. Phase 1 の安全側デフォルト
- ランタイムモード既定は `ReadOnly`（読み取りアクションのみ許可、書き込みはポリシーで拒否）。
- 書き込みは `TestnetWrite` モード + ローカル隔離チェーン + 有効な grant がある場合のみ。実資産（常駐ネット）への接続経路自体を Phase 1 では実装しない（ChainClient の実装は LocalChain のみ）。
- 送金（agent_transfer）は金額によらず要承認（AwaitingApproval で停止し、API/CLI の承認でのみ再開）。
- 緊急停止は全体/エージェント別の2層。永続化され、再起動後も維持される。
