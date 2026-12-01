# Ethereum Sepolia ↔ FORTYX ブリッジ構築 報告書

- 実施日: 2026-11-30
- オーナー指示: 2026-11-30 07:43 JST「Ethereum Sepoliaもブリッジできるようにして」
- 対象: Ethereum **Sepolia テストネットのみ**（chain ID 11155111）。mainnet・実資金は不使用。
- 作業ツリー: `~/workspace/fortyx/bridge-eth-sepolia/`（設計 `DESIGN.md`）
- 実走ホスト: VPS 上の隔離ディレクトリ `~/bridge-eth-sepolia-lab/`
  （サンドボックス egress からは第2エンドポイントに届かず、finalized 合意の
  要件を満たすため VPS 実行に切替えた。既存サービス・配置物には無接触）

## 結論

**Sepolia テストネットでの実往復が完走した。**
ゲートウェイのデプロイ → アテスター登録 → ETH ロック（0.01 ETH）→
finalized 観測（2エンドポイント合意）→ バリデータ・アテステーション →
ラボチェーンで wETH mint → burn → 二層アテステーション＋ECDSA 閾値署名 →
ゲートウェイ release で ETH が元のロッカーへ全額返還 → 同一 release の
再送はオンチェーンで revert（リプレイ拒否を実証）。
最終状態: ゲートウェイ残高 0、ラボ wETH 残高 0、ロック状態 Released、
台帳 invariants OK。

## 1. 設計要約（詳細は DESIGN.md）

- 資産モデル: Sepolia ETH をゲートウェイにロックし、FORTYX 側で
  wETH（wei 単位、1:1 裏付け）を mint する方向を主往復とした
  （Solana レグの lock → mint → burn → release の型を踏襲）。
- 二層アテステーション: 内部層＝バリデータ集合（ラボは DEMO Ed25519、
  閾値 3-of-4。コーディネータが強制し、満たさなければ外部送信を一切しない）、
  外部層＝ブリッジアテスター（secp256k1、閾値 2-of-3。ゲートウェイが
  ecrecover でオンチェーン検証）。内部アテステーションのメッセージ束縛は
  `fortress/bridge.py::attestation_message`（genesis / action / lock_id /
  amount / owner / dest_evm、正準 JSON＋ドメイン分離）を踏襲した。
- リプレイ・二重ミント対策: mint はコーディネータの処理済み管理＋台帳側の
  状態遷移で1回限り。release はゲートウェイの `released` フラグと
  ダイジェスト束縛（chainid・ゲートウェイ・lockId・受取人・金額）。
  release の金額と受取人はロック記録を正とし、引数で与えない
  （リレイヤーによるすり替えを構造的に排除）。
- 障害回復: コーディネータ状態は JSON に永続化し再開可能。
  アテスター鍵喪失時は owner の `setAttesters` でローテーション
  （owner 自身はエスクロー資金を直接動かせない）。

## 2. 実装物

| 物 | 場所 |
|---|---|
| ゲートウェイ（Solidity 0.8.26） | `contracts/FortyXSepoliaGateway.sol`（コンパイル済み bytecode/ABI は `build/`） |
| コーディネータ（Rust、新規クレート `fortyx-sepolia-bridge`） | `coordinator/`（eth / transport / rpc / gateway / lab / mock / coord / CLI） |
| 設計文書 | `DESIGN.md` |
| 実走の状態・ログ | `lab/state.json`, `lab/lab_chain.json`, `lab/*.log`（VPS から回収） |

共有クレート `rust-port/bridge-tools/` と VPS の既存配置物には触れていない
（読み取りのみ）。常駐チェーン・バリデータにも無接触で、FORTYX 側は
プロセス内ラボ台帳で処理した（Solana 前例どおり）。

## 3. テスト結果

- 単体テスト 3/3（署名・復元、レガシー tx の符号化・復号、金額パース）
- モック E2E 5/5（モックは実 tx バイト列を復号し Solidity と同じ規則を適用）:
  往復完走／inbound 再実行で二重 mint なし／release リプレイの revert／
  バリデータ閾値未満・未登録署名者・金額改竄の各拒否／アテスター閾値未満・
  非アテスター署名の各 revert／未知 dest ロックのスキップ（mint しない）／
  エンドポイント不一致時の inbound 停止

## 4. 実往復の証跡（Sepolia、実測）

- デプロイヤ／運用: `0x139F8A0CCF8E9EDEcf402C036958F9d96D23929A`
- **ゲートウェイ: `0x22444f69e33336a0a08124a0cfcc0076005cf083`**
- ロック ID: `0xeca3d8aeee781a2af961e0235875948ac089af979ce6e55390d0fb3564fb96b1`
- FORTYX 側受取人（ラボ）: `fort1cd180fa4274d9f5e313bb8543671834d0d5d9275`

| nonce | ステップ | tx | gasUsed | 結果 |
|---|---|---|---|---|
| 0 | ゲートウェイ deploy（1回目） | `0x95c0cc607186191188cf7bb929893bfbd6425c046489c61738a5d3bb7781ffb5` | 1,500,000 | revert（ガス上限不足） |
| 1 | 対照実験 Tiny deploy | `0x3957850cd8b9a42e20d8ce28194a8ba28786aacd877820cf00e2e28383802af1` | 470,935 | 成功 |
| 2 | ゲートウェイ deploy | `0x7aaaab342fb2580c0daa2169ecd1f80507d60093107349404ba06da1ab68a7db` | 6,333,842 | 成功 |
| 3 | setAttesters（1回目） | ハッシュ未記録（SSH 切断時に送信済み） | 約600,000 | revert（同上） |
| 4 | setAttesters（2回目） | `0x75530ee2d1f3d2566fbda5f01ddb4fcc346c8f2a29622ed9464f3a8243a4272e` | 600,000 | revert（同上） |
| 5 | setAttesters | `0xa1e315276224fbe439a8002e2b3a33d5d7636ee5fb3a6869156320f617928e43` | 907,262 | 成功（2-of-3 登録） |
| 6 | lock 0.01 ETH | `0x679967f0f14127304cca1977a930b74f2db3d806ba2c016cad17cb521a8364ae` | 467,146 | 成功（block 12,240,022） |
| — | finalized 観測＋mint | （オフチェーン）finalized 12,240,025 で合意、wETH 10^16 wei を mint | — | 成功 |
| — | burn | （ラボ台帳内）wETH 全額償却 | — | 成功 |
| 7 | release | `0xad7d5fb90c057ce9b88716bb91760c59589882e98765d034aa1078a3b77449d6` | 169,059 | 成功（0.01 ETH 全額返還） |
| 8 | release リプレイ | `0x0d2aa75a68d255940f2b6287ea52dc0809e908512e1d17122b630cabddb71a12` | 52,120 | **revert（拒否を実証）** |

残高整合: 開始 0.051353 ETH → 終了 **0.040252 ETH**。差分 0.011100 ETH は
上表のガス合計 11,100,364 gas × 1 gwei と一致（ロックした 0.01 ETH は
全額戻っており、移動した資産の過不足なし）。残りの 0.040252 ETH は
デプロイヤに残存（テストネット資金）。

## 5. 実走で見つけた環境特性と対処（正直な記録）

1. **この Sepolia のガス会計は通常の EVM モデルの数倍高い**。196 バイトの
   最小コントラクトの作成が実測 470,935 gas（ethereumjs のローカル実行では
   約9万相当）。ゲートウェイ作成は推定 6,382,846 に対し実測 6,333,842
   （推定誤差 約0.8%）。原因の特定はできていない（両エンドポイントで
   推定値が一致し、実測とも整合するため、実行系側の特性と判断）。
   対処: コーディネータのガス上限は固定値をやめ `eth_estimateGas × 1.3`
   で決める方式に変更した。固定上限のままでは deploy と setAttesters が
   ガス不足で revert した（上表 nonce 0, 3, 4）。
2. **finality の遅延**: ロック確定後、finalized がロックのブロックに
   届くまで約10分（エポック単位で段階的に進行）。観測は届くまで
   空結果を正常として待つ設計にした。
3. **RPC の制約**: eth_getLogs の範囲上限（50,000 ブロック）→ 走査開始を
   デプロイブロックに記録しウィンドウ分割。TLS の close_notify なし
   切断 → ボディ完結時点で切断を許容する読み取りに変更。
4. **サンドボックス egress の不安定さ**: 第2エンドポイント
   （tenderly 等）がサンドボックスから届かず、実走は VPS の隔離
   ディレクトリで実施した。VPS 側では publicnode / tenderly の
   2エンドポイントが両方応答し、合意確認が機能した。
   なお作業中、サンドボックス側の一部コマンド実行は承認応答の
   タイムアウトで未実施扱いになったものがある（エンドポイント探索の
   curl 等）。実走結果には影響していない。
5. SSH の長時間接続が切れる問題は、待機処理を VPS 側バックグラウンド
   スクリプト化して回避した。

## 6. 鍵の所在（値は記録しない）

- デプロイヤ鍵: サンドボックス `~/workspace/fortyx/bridge-eth-sepolia/.keys/deployer.key`
  および実走用に VPS `~/bridge-eth-sepolia-lab/.keys/`（いずれも 0600、テストネット専用）。
- バリデータ（Ed25519 ×4）／アテスター（secp256k1 ×3）鍵: 実走時に VPS の
  `~/bridge-eth-sepolia-lab/.keys/` で生成し、同所にのみ保管。
  ゲートウェイにはアテスターのアドレスのみ登録済み。
- 実験用に複製した鍵ファイル（Tiny 対照実験用ディレクトリ）は削除済み。

## 7. 常駐統合に残る判断点

1. **FORTYX 側の常駐接続**: 今回はラボ台帳。本番は常駐チェーンの
   bridge 状態機械（`apply_bridge`）への接続が別途の設計・承認事項。
2. **バリデータ署名の ML-DSA-65 化**: 現行の参照環境（Python / Rust とも）
   では ML-DSA-65 の署名・検証が動作せず、Solana / NEAR と同じ境界。
   コーディネータの閾値判定は方式非依存の形にしてある。
3. **アテスター集合のガバナンス**: 本番の集合選定・ローテーション手順・
   ゲートウェイ所有権の置き場は未決定。
4. **ゲートウェイの監査とアップグレード方針**: 本実装は監査未実施の
   ラボ版。再デプロイ＋移行を手作業とする現方針の是非は本番化時に判断。
5. **ガス特性の前提**: 本番相当の負荷では、このチェーンのガス実費が
   通常見積もりの数倍になり得ることを運用前提に置く必要がある。
6. 公開 UI 接続は今回の範囲外（未実施）。mainnet への展開は本作業の
   承認範囲に一切含まれない。
