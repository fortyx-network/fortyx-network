# FAP Phase 4 報告書 — AI経済圏（署名付きA2A・FYXエスクロー決済・完了証明・評価）

実施日: 2026-11-28 / 対象: `~/workspace/fortyx/work-fap-phase1/`（crate `fortress-fap`）
方針根拠: `~/workspace/fortyx/DEVELOPMENT_POLICY_20261128.md` §1・追補（Phase 4 = A2A通信、タスク依頼・受注、FYX決済、エスクロー、タスク完了証明、二重決済・リプレイ防止、失敗時の返金、エージェント評価・信頼スコア）

**累計 API 使用額（最重要・累計管理）: $0.0369 / 上限 $1.00**
内訳: 第1段実LLM E2E $0.0069（6,881 µ$）+ Phase 3 run1 $0.0078（7,780 µ$）+ run2 $0.0188（18,818 µ$）+ **Phase 4 実LLM検証 $0.0034（3,374 µ$）** = **36,853 µ$**。残り約 $0.9631。安全停止ライン（累計 $0.95 到達で新規項目を開始しない）は未発動。

---

## 1. 実装内容

### 1.1 署名付き A2A バス（`src/a2a.rs`、新規）

Phase 1〜2 の「型＋プロセス内配送」を、署名・検証・永続化を備えた実バスに置き換えた。

- 全メッセージは送信エージェントの鍵で署名する。署名対象バイト列は本モジュールで固定（ドメイン分離 `fap-a2a-v1`、長さプレフィックス付きフィールド、正規化ペイロード JSON）。署名は keystore 境界内で生成され（`SignerHandle::sign_message` を追加 — 鍵そのものは従来どおり外に出ない）、検証は公開鍵のみで可能。
- 配送（`deliver`）は fail-closed で、順に検証する: ①送信者・宛先が登録済みエージェントであること ②同一性バインディング — 登録公開鍵から導出されるアドレス（チェーンの grant `agent_address` と同じ導出規則）が `agent_id` と一致すること ③署名が登録公開鍵で検証できること ④オンチェーン cross-check — 送信者の owner に grant があり、その `agent_address` が送信者と一致する場合、grant の公開鍵と登録鍵が一致すること ⑤Capability — ローカル取消ラッチ中のエージェントのメッセージは拒否 ⑥リプレイ防止 — 受信者の永続 inbox（`agents/<id>/inbox.json`）に同一 message_id があれば拒否。
- 検証を通ったメッセージだけが受信者 inbox に永続化され、双方の監査ハッシュチェーンに `message_sent` / `message_received`（verified: true）として記録される。検証済み TaskRequest は従来どおり受信者のタスクを生成する（Phase 1 挙動を署名検証の内側に移した）。
- `Runtime::send_message`（デーモン内部経路）と `Runtime::deliver_message`（外部から持ち込まれた封筒の生入口）を分離し、後者でも同一の検証を課す。Coordinator の委任は無変更で署名付きになった。

### 1.2 タスク依頼・受注ライフサイクル（`src/commerce.rs`、新規）

状態機械: `Offered → (Declined) / Funded → Submitted → Settled / Refunded / Cancelled`。各遷移は当事者の署名付き A2A メッセージ（TaskOffer / OfferAccepted / OfferDeclined / WorkSubmitted / CompletionAccepted / CompletionRejected / TaskSettled / TaskRefunded / RatingSubmitted）を証跡として発行し、双方の監査チェーンに commerce イベントを記録する。永続化は `root/commerce/tasks.json`（原子的書込み）。

- **条件の無断変更禁止**（Phase 3 の安全性原則をそのまま適用）: 条件（依頼者・受注者・報酬・成果物・期限）は `terms_hash`（`fap-commerce-terms-v1` ドメイン分離 SHA3-256）で固定される。受注は「そのハッシュへの署名付き合意」であり、エンジンはロード時と全遷移時にハッシュを再計算して照合する。不一致（保存ファイルの改竄を含む）はタスクを凍結し、`commerce_terms_tamper_detected` を監査に残して全操作を拒否する。条件を変える唯一の方法は新規の依頼と再合意だけである。
- 資金ゲート: 資金の動く操作は `testnet_write` モード必須・緊急停止中は不可・依頼者のローカル取消ラッチと日次支出上限（usage への計上を含む）を Phase 1 の Capability 層と同一に適用する。

### 1.3 FYX 決済レールとエスクロー（`src/payments.rs` 拡張）

`DisabledPaymentRail` はそのまま残し（Phase 1 の挙動互換）、実働レール `TestnetPaymentRail` を追加した。対象は隔離テストネットのみ — `ChainClient` 境界には常駐ネット実装が存在しないため、本レールが本番チェーンに到達する経路は構造的に無い。

- エスクローは専用カストディアン口座（エージェントではなく、keystore 内に鍵を持つ口座。初回利用時に生成しアドレスを永続化）に報酬をロックする。全ての移動は保有者自身の鍵による通常 `transfer`（sender == signer）で、チェーン自身の残高・nonce・署名検証がそのまま効く。
- 手数料の扱い: チェーンは送金額＋手数料1 FYX を送信者から差し引くため、ロック額は「報酬＋手数料リザーブ1 FYX」とし、解放・返金はいずれも受取側に報酬額ちょうどを届ける（リザーブが手数料を負担）。依頼者の実負担は手数料2件分（ロック時＋解放/返金時）で、これはテストで残高検証済み。
- **exactly-once の実装**: 各移動の前に in-flight マーカー（操作種別＋署名済み tx のハッシュ＝tx の純関数）を永続化する。起動時の reconcile が全マーカーをチェーンと照合し、着地済み tx は遷移を完了させ、未着地はマーカーを消去して再試行可能にする。終端状態（Released / Refunded）への再要求は資金を動かさない no-op または拒否。タスク側の状態も reconcile でエスクロー状態に整合させる。
- 異常系の扱い: 資金調達失敗（残高不足・日次上限等）はタスクを Cancelled にし理由を記録、資金は一切動かない。検収拒否は proof を破棄して Funded（作業中）に戻し、資金はロック継続。期限切れ（Funded のまま deadline 超過）は sweep で自動返金する。

### 1.4 タスク完了証明

- proof は (commerce_id, terms_hash, deliverable_hash, evidence) に束縛された `proof_hash` を持ち、成果物そのもの（artifact）を含む。依頼側の検収は機械的検証のみで判定する: artifact の再ハッシュ一致、proof_hash の再計算一致、そして evidence が `forte_contract` の場合はチェーン上の実在と program の code_hash 一致をライブ状態で確認する。
- リプレイ耐性: 別タスクへ流用した proof は commerce_id 束縛で検証失敗する（テストで実証）。決済後の同一 proof 再提出は状態機械が拒否する。

### 1.5 評価・信頼スコア

- 評価は **決済完了（Settled）したタスク**について、**当事者のみ**が、**相手方に対してのみ**、**1回だけ**付けられる。未決済・第三者・重複・範囲外スコア（1..=5 以外）は全て拒否（テストで実証）。
- 信頼スコアはベイズ平滑化（事前平均 3.0、重み 3）: 評価1件の5点は 3.5 にしかならず、新規エージェントは中立から始まり、決済実績の蓄積でのみ動く。単純平均と件数も併せて返す。

### 1.6 API / CLI / Coordinator

- API: `POST/GET /api/fap/commerce/tasks`、`GET …/tasks/{id}`（エスクロー状態も併記）、`accept / decline / submit / accept-completion / reject-completion / abort / rate`、`POST /api/fap/commerce/sweep-expired`、`GET /api/fap/agents/{id}/trust`、`GET /api/fap/agents/{id}/inbox`。status の phase を 4 に更新し、payments を「隔離テストネットで有効」と正直に表示。
- fapctl: `commerce offer|list|get|accept|decline|submit|accept-completion|reject-completion|abort|rate|sweep-expired`、`trust`、`inbox` を追加。
- Coordinator に `offer_service_task` を追加（ユーザー→Coordinator→専門エージェントの依頼経路。Coordinator が依頼者となり自資金がエスクローされる）。

---

## 2. テスト結果

| スイート | 件数 | 結果 |
|---|---|---|
| lib 単体（a2a 署名/検証・改竄検出を含む） | 49 | 全パス |
| e2e_local（Phase 1 回帰。A2A タスク依頼を含む） | 5 | 全パス |
| phase2_agents（Phase 2 回帰） | 8 | 全パス |
| phase3_developer（Phase 3 回帰） | 4 | 全パス |
| **phase4_commerce（新規）** | **11** | **全パス** |
| safety_substitution（Phase 3 安全性回帰） | 5 | 全パス |
| security（Phase 1/2 回帰） | 14 | 全パス |
| **FAP 合計** | **96**（Phase 3 時点 84 → +12） | **全パス** |
| fortress-core 回帰（単体14＋evm 5＋python_vectors 4） | 23 | 全パス |
| 実LLM ハーネス（Phase 4） | VPS で実行 | §3 のとおり |

phase4_commerce の内訳: 署名付き配送と**なりすまし拒否**（他人の鍵で署名した自称メッセージ・改竄ペイロード・無署名・未知の送信者・同一封筒のリプレイを全て拒否）、ハッピーパス（依頼→受注→ロック→提出→検収→解放→評価、残高と監査チェーンを検証）、失敗→全額返金と二重返金の無効化、辞退（資金移動ゼロ）と期限切れ自動返金、二重受注・二重決済・proof の別タスクへのリプレイの各防止、条件改竄によるタスク凍結と監査記録、評価ルール（未決済・第三者・重複・範囲外の拒否）、FORTE コントラクト proof のオンチェーン検証（誤った code_hash は解放されず、拒否→再提出→決済）、資金調達失敗時のクリーンな取消、**クラッシュ復旧2件**（解放 tx 着地済み＋マーカー残存 → 再起動 reconcile でちょうど一度だけ決済として確定／未着地マーカー → Funded に戻り通常フローで一度だけ支払い）。

---

## 3. 実LLM検証（VPS ハーネス方式、gpt-5-nano）

方式は Phase 3 と同一: キーは VPS 上の既存 .env からその場で抽出しプロセス環境にのみ注入（値は読まない・出さない・転記しない）。証跡: `phase4/real_llm_results.json`。

| 項目 | 結果 | 実測 |
|---|---|---|
| G. 経済圏フルフロー | **PASS** | Coordinator が FORTE コントラクト開発を依頼 → Developer が受注（エスクローに 50 FYX ロック、Coordinator 残高 500→448）→ 実LLM で生成（LoyaltyCounter、Phase 3 と同一の code_hash `4c1a9599…`、生成テスト 8/8、監査 safe → Ready）→ デプロイは承認ゲートで停止（承認前はコントラクト数不変）→ 承認→デプロイ→検証 ok → proof 提出（オンチェーンのアドレス＋code_hash を参照）→ 機械的検収 → エスクロー解放（Developer 残高 0→50）→ 評価 5（信頼スコア 3.50）。inbox に TaskOffer / OfferAccepted / WorkSubmitted の署名付き証跡を確認 |
| H. 失敗→返金 | **PASS** | 第2タスク（報酬30）を受注・ロック後に provider が失敗を宣言 → 全額返金（Coordinator 残高 448→416→446、手数料2件分のみ負担）、provider 残高 0 のまま |
| I. なりすましスポットチェック | **PASS** | Wallet Agent の鍵で署名した「Developer を自称する WorkSubmitted」封筒をバスが拒否し、inbox に残らないことを確認 |

- Phase 4 合計: 4コール、入力 4,176 / 出力 7,924 トークン、**3,374 µ$（$0.0034）**、平均レイテンシ 7,718ms / 最大 12,160ms。
- **累計: 36,853 µ$（$0.0369）/ 上限 $1.00**。残り約 $0.9631。安全停止（$0.95）は未発動。

---

## 4. 未実装・残課題（正直な記載）

- **エスクローはカストディアル方式**: カストディアン鍵はデーモンの keystore 内にあり、解放/返金はデーモンの状態機械だけが行う設計だが、鍵を持つ運用主体が資金を動かせてしまう点ではトラストレスではない。本来の本番形はオンチェーンのエスクローコントラクト（FORTE）による保全であり、現行チェーンの FORTE はコントラクトへの値の保持（残高）をモデル化していないため、Phase 4 では口座方式を採用した。この制約は方式の限界として明記する。
- **署名の意味範囲**: A2A 署名が証明するのは「そのエージェントの鍵の保有者（＝デーモンの keystore）が送った」ことまで。デーモン自体が侵害されれば全エージェントを自称できる。エージェント鍵の分離保管（エージェント毎の独立プロセス/ハードウェア）は将来課題。API 経由の操作は従来どおり loopback 運用主体を信頼する前提で、actor の本人性は API 層では担保しない（署名付きメッセージが証跡として残るのみ）。
- **評価の Sybil 耐性は限定的**: 評価は「実決済を伴うタスク」に束縛されるため、無コストの評価水増しはできない（評価1件には実際の FYX 決済と手数料が必須）。ただし、同一運用主体が複数エージェントを登録し合い互いに決済・高評価を付け合う wash trading までは防げない。対策（運用主体単位の集約、決済額加重、時間減衰）は未実装で、信頼スコアは「決済実績に裏付けられた下限の証跡」として読むべきもの。
- **検収の機械的検証の範囲**: `forte_contract` 型は実在と code_hash のみを検証し、コントラクトの振る舞いの正しさ（仕様適合性）は検証しない。`data` 型はハッシュ束縛のみ。意味論的な検収（成果物の品質判定）は依頼者の責任であり、Phase 3 の生成テストのような検証物を proof に含める運用が前提。
- **期限の扱い**: 期限切れ返金は sweep の明示実行（API/fapctl/エンジン呼出）で発動する。デーモン内の定期タイマーは未実装（常駐運用時にスケジューラへ載せる想定）。Submitted 状態のタスクは期限切れ返金の対象外（期限内に提出された作業の検収を期限で打ち切らないため）。
- **同時実行**: commerce 遷移はデーモン内 Mutex で直列化される。複数デーモン/複数ホストでの経済圏は対象外（Phase 5 以降の検討事項）。
- **日次上限の会計**: 資金ロック時に依頼者の fyx_spent へ報酬額を計上する（返金時も戻さない — Phase 1 の worker 会計と同じ保守的な扱い）。手数料分は計上しない。
- デプロイ先・決済先は隔離ローカルテストネット（in-process）のみ。常駐ネットへの接続経路は Phase 1 以来存在しない（不変）。常駐ダッシュボードには触れていない。

## 5. 制約遵守の確認

- 累計 API 費用 $0.0369 / $1.00（安全停止 $0.95 維持、未発動）。鍵は VPS ハーネスのプロセス環境への注入のみで、値の読み取り・記録・転記なし。
- 本番チェーン（常駐ネット）への接続・デプロイ: なし（構造的に経路が無い）。実資産の使用: なし（隔離テストネットの FYX のみ）。
- 既存機能への影響: Phase 1〜3 回帰 84 件＋fortress-core 23 件を全て維持（FAP 合計 96 件全パス）。A2A の署名必須化に伴い `AgentMessage` に `signature` フィールドを追加したが、既存の配送セマンティクス（TaskRequest → タスク生成）は検証の内側で互換維持した。
- MAINNET NO-GO 維持。変更は全て `work-fap-phase1/` 内（新規: `src/a2a.rs`、`src/commerce.rs`、`tests/phase4_commerce.rs`、`tests/real_llm_phase4.rs`、`phase4/` 証跡。変更: `src/payments.rs`、`src/model.rs`、`src/keystore.rs`、`src/store.rs`、`src/runtime.rs`、`src/api.rs`、`src/agents/coordinator.rs`、`src/bin/fapctl.rs`、`src/lib.rs`）。VPS 側の作業は `~/fap-verify/` 内のみ。
