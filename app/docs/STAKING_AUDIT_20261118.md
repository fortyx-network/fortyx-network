# FORTYX ステーキング監査レポート (2026-11-18, Task STAKE-AUDIT)

結論を先に: **台帳レベルのステーキングは完成しており、実フローで全機能が動作した。不足していたのは「見える化」と「ブラウザ実行の一部」であり、本タスクで表示側の欠落をすべて埋めた。残る実装修正はゲートウェイ許可リスト1行（F1）と、ダッシュボードの KV ライブ読み取り（F2）の2件で、どちらも台帳変更ではない。**

監査範囲: 台帳 (core.py / delegated_staking.py)、CLI、ダッシュボード、ブラウザウォレット、エクスプローラ、ドキュメント。編集はスコープ内 (fortress/ui/*, fortress/dashboard.py は結果的に未変更, docs/) のみ。台帳モジュールは一切変更していない。

---

## 1. 台帳監査（実測ベース）

### 1.1 tx 種別とルール

| 種別 | 実装 | ルール要約 |
|---|---|---|
| `stake` / `unstake` / `withdraw_stake` | `fortress/core.py` apply_tx (エスクロー) | 自分宛て専用、policy なし、手数料最低1。アンボンディング **12ブロック** (`UNBONDING_BLOCKS`)、待ち行列上限32件。`withdraw_stake` は amount=0 で成熟分を全額回収。**投票力・報酬には無関係**（コード冒頭コメント明記） |
| `delegate` / `undelegate` / `withdraw_delegated` | `fortress/delegated_staking.py` `apply_staking` (core.py:231-232 から dispatch) | staking-v2 ジェネシス (state に `registry`) が必須、旧ジェネシスは拒否。policy は `{'validator_id'}` ちょうど一致が必須。ポジション上限64件、アンボンディング上限64件、12ブロック |
| `distribute_staking_rewards` | 同上 | **誰でも実行可**。10ブロック (`EPOCH_BLOCKS`) に1回。§1.2 参照 |
| `claim_staking_rewards` | 同上 | 積まれた請求可能報酬を残高へ移し0にリセット |
| `slash_equivocation` | 同上 | §1.3 参照 |

### 1.2 報酬: 実在する accrual パス（推測ではなく実測で確認）

- 原資は **fee_pool（徴収済み手数料）のみ。新規発行なし。**
- `distribute_staking_rewards`: `budget = min(fee_pool // 2, 10_000)`、前回分配から `EPOCH_BLOCKS=10` 経過が条件。全委任総額に対する按分（整数切り捨て）で `staking_rewards[owner]` に積算。
- 実測: 手数料プール17の状態で分配 → **8 FYX**（17//2）が唯一の委任者に積算され、`claim_staking_rewards` で残高 +8、請求可能額 0 に戻ることをライブチェーンで確認（§2）。

### 1.3 スラッシング

- `slash_equivocation`: `bft.prove_equivocation` で二重投票証拠を暗号学的に検証。証拠ダイジェストは単回使用（記録済みは再利用不可、上限1024件）。
- ペナルティ: 対象バリデータへの**全委任 + アンボンディング中残高の5%（切り上げ）**を没収し fee_pool へ。

### 1.4 投票力

- `delegated_staking.voting_weights`: weight = 自己委任 + 他者委任。ただし**自己委任 ≥ `MIN_VALIDATOR_SELF_STAKE=100`** のバリデータのみ。他者は自己委任不足のバリデータに委任しても重みにならない。
- レジストリなし/総重み0の場合は None（等重みブートストラップ）。quorum は `weighted_quorum(total) = (2t)//3 + 1`。

### 1.5 既存テスト

`tests/test_delegation_v130.py` + `tests/test_staking_voting_v240.py`: **12 passed**（本タスクで再実行）。

## 2. ライブ CLI フロー実測（使い捨てホーム /tmp/stake-audit-home、4ノード BFT、ML-DSA-65）

ホーム初期化 → faucet → stake 300 → unstake 100 → delegate 200 (validator 0) → 送金×11 → withdraw-stake (h16) → distribute (h17) → claim (h18) → undelegate 50 → 送金×12 → withdraw-delegated (h32)。**全ステップ成功、全残高が単位まで一致:**

- 分配額 8 = fee_pool 17 // 2（按分率100%、唯一の委任者）
- 最終状態 (h32): alice 残高 **604**、エスクロー **200**、委任 **{vid0: 150}**、委任アンボンディング []、請求可能 **0**、fee_pool **24**
- ノード API `GET /chain` で台帳状態を直接照合（chain.json は KV ホームでは h0 のままなので照合に使えない — F2 の傍証）

## 3. 監査表（機能 × 表面）

凡例: ✅動作（証拠あり） / ⚠️部分的 / ❌欠落・不具合

| 機能 | 台帳 | CLI | ダッシュボード | ブラウザウォレット | エクスプローラ |
|---|---|---|---|---|---|
| エスクロー stake/unstake/withdraw | ✅ | ✅ 実測 | ⚠️ CLIコマンド生成のみ（ブラウザ実行不可 = F1） | ❌ 実行不可（F1） | — |
| 委任 delegate/undelegate/withdraw | ✅ | ✅ 実測 | ✅ 実行可（ウォレット画面） | ✅ Vault署名で実行可 | — |
| 報酬分配の実行 | ✅ | ✅ 実測 | ❌ ブラウザ実行不可（F1） | ❌（F1） | — |
| 報酬請求 claim | ✅ | ✅ 実測 | ✅ | ✅ | — |
| 自分のロック/解除待ち表示 | ✅ | ✅ (status) | ✅ 照会フォーム（本タスクで委任分も追加） | ⚠️→✅ 本タスクで追加 | ✅（本タスクで解除待ち表を追加） |
| 自分の委任・請求可能報酬表示 | ✅ | ✅ | ⚠️→✅ 本タスクで追加 | ⚠️→✅ 本タスクで追加（従来はネットワーク合計のみ） | ✅ |
| ネットワーク合計表示 | ✅ | — | ⚠️→✅ 本タスクで委任合計・分配実績を追加 | ✅ 合計のみ | ✅ バリデータページ（ウェイト/シェア） |
| スラッシング | ✅ | ✅ | — (証拠提出 UI なし、妥当) | — | — |
| ドキュメント | — | README はエスクローの3行のみ ❌ | — | — | — → 本タスクで利用ガイド新設 |

## 4. 本タスクで実装したもの（すべて表示層、台帳変更ゼロ）

1. **ダッシュボード ステーキング概要** (`fortress/ui/fortyx.js` `refreshStaking`): `/api/staking` が返していたのに捨てていた `total_delegated` / `delegation_unbonding` / `claimable_rewards` / 分配実績件数を表示に追加。
2. **ダッシュボード アドレス照会** (同 inspect ハンドラ): 委任先ごとの金額、委任アンボンディング（金額+解放ブロック）、請求可能報酬を追加表示。従来はエスクローの3項目だけだった。
3. **ブラウザウォレット 自分の状況パネル** (`fortress/ui/index.html` に `#fyx-browser-delegate-position` を新設、`fyx_wallet_v13.js` に `refreshStakingPosition()` を追加し `refresh()` から呼出 — 委任操作後は signAndSend→refresh 経由で自動更新): エスクロー（ロック/引出可能/解除待ち合計）、委任、委任アンボンディング（解放ブロックつき）、請求可能報酬を `/api/staking/<自分のアドレス>` から表示。Vault/暗号コードには未接触。
4. **エクスプローラ アドレスページ** (`fortress/ui/explorer/explorer.js`): API が返していたのに描画していなかったエスクロー・アンボンディング表と委任アンボンディング表（金額+解放ブロック）を追加。
5. **i18n**: 新規16キー × 4言語 (JA/EN/ZH/KO)。`fx.staking.overview` のプレースホルダ拡張含む。辞書総数 758 → **774キー**。
6. **ドキュメント**: 本レポート + `docs/STAKING_GUIDE_20261118.md`（2系統の違い、報酬の原資と分配式、スラッシング、確認先を明記）。

## 5. 検証証拠

- `node --check`: fortyx.js / fyx_wallet_v13.js / explorer.js / i18n.js すべて OK
- `scripts/check_i18n.py`: **OK (774 keys × 4 languages)**、`node scripts/check_i18n_dom.mjs`: **ALL PASSED**
- ウォレット crosscheck 3種（PQ / Vault / WalletConnect）: **ALL PASSED**（固定ベクトル master 0001…1f → fort1124f26e… を含む PQ crosscheck 通過 — 導出コード無変更の確認）
- 状態リッチな単一チェーンホーム（stake 180 / 解除待ち120@16 / 委任150 / 委任解除待ち50@18 / 請求可能3）を生成しダッシュボードを実serve:
- `GET /api/staking/<alice>` が新UIの消費する全フィールドを返すことを確認
- DOMスタブハーネスで**実際の fortyx.js ハンドラを実行**し、レンダリング結果を確認（JA/EN）:
概要「委任合計: 150 FYX / 委任解除待ち: 50 FYX / 請求可能報酬（全口座）: 3 FYX / 手数料分配の実績: 1 回」、照会「委任: b350…: 150 FYX / 委任解除待ち: 50 FYX（18 ブロックで解放）/ 請求可能報酬: 3 FYX」
- **実際の `refreshStakingPosition()` ソースを抽出して実行**し、ウォレットパネルの描画を確認（JA/KO）
- エクスプローラも同ハーネス方式で `renderAddress` を実行し、新表2種の描画を確認。エクスプローラ実serve (KVネットワークホーム) の `/api/address/<alice>` でライブ値（locked_stake 200、委任150等）も確認
- pytest: UI/ダッシュボード/i18n/委任/投票の対象スイート **22 passed**。全スイート: **720 passed / 1 skipped / 6 failed**。失敗6件の内訳は本タスクと無関係: 4件は並行中のスワップチームの `fortress/amm.py` に対する `tests/test_amm_20261118.py`（本タスクは Python を一切変更していない）、残り2件 (`test_p2p_integration_20261117.py::test_bench_three_modes`, `test_parallel_network.py::test_batch_quorum_explorer_and_parallel_cli`) は既知のサンドボックス競合フレークで、単独再実行で両方とも pass を確認（後者は競合時 141 秒 → 静穏時 3.3 秒）。

## 6. 残存 findings（台帳変更なし。フォローアップ向け）

### F1 — ブラウザからエスクロー系と報酬分配が実行できない
- 場所: `fortress/fyx_gateway.py` 20–21行 `ALLOWED_BROWSER_KINDS = {'transfer', 'delegate', 'undelegate', 'withdraw_delegated', 'claim_staking_rewards'}`
- `DevnetGateway.submit` (135行) がこの集合外の kind を一律拒否。それ以外は汎用（precheck + apply_tx）なので、許可リストへの追加だけで通る。
- 修正案: 集合に `'stake', 'unstake', 'withdraw_stake', 'distribute_staking_rewards'` を追加。ウォレット側 `signAndSend(kind, to, amount, policy)` は既存の委任フォームと同形状で送信可能（エスクローは自己宛て+policy falsy、分配は amount 0 + policy {} で台帳条件を満たすことを実測フローで確認済み）。
- その後 UI 側に実行ボタン（委任フォームと同パターン）を足せばブラウザ完結になる。本タスクでは「押すと必ずエラーになるボタン」を置かない判断で見送り。

### F2 — ダッシュボードの台帳表示が KV ネットワークホームでジェネシス時点のまま
- 場所: `fortress/dashboard.py` `ChainCache._paths` (76–81行) は network モードでも `node{i}/chain.json` を読むが、KV ストア方式のノードは chain.json を更新しない（実測: ライブ h32 のホームでダッシュボード `/api/staking/<addr>` が height 0・全て空を返した）。
- 影響: ステーキングに限らず残高・履歴など全 state 表示。PCクイックスタートの標準フロー（ダッシュボード+KVネットワーク）が該当する。ライブ表示の正はエクスプローラ (8770、`explorer_service.load_chain` が KV を読む) — 本タスクのエクスプローラ側の追加はライブで機能する。
- 修正案: ChainCache に KV ソースを追加し `explorer_service.load_chain` 相当で読み、既存の `VerifiedHistoryCache` 検証を通す。検証規律（未検証フォールバック禁止）を崩さない形での実装が必要なため、本タスクでは応急処置を入れず finding として残す。

### F3 — その他（軽微）
- ダッシュボード `/api/staking/<addr>` の `withdrawable` は unlock_height ≤ 高度+1（次ブロックで確定する tx で引出可能な額）。実測 h15 / unlock 16 で 120 と表示。仕様として妥当だが直感とずれるためガイドに明記した。
- エクスプローラのバリデータページは API の `recent_distributions` を未描画（ダッシュボード概要には件数を表示済み）。優先度低。
- 「stake」という名称が投票力・報酬のないエスクローを指す点は誤解の元。UI文言では「エスクローロック」と「委任」を分離済み。台帳側の改名は互換性のため非推奨。
