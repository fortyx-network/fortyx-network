# 第三者セキュリティ監査・形式検証 依頼パッケージ（下書き・未送付）

**状態: 未送付。** 監査会社への連絡・依頼は行っていません（ユーザーの承認と送付が必要）。
本プロジェクトは第三者監査を受けておらず、`production_check` は **NO-GO** のままです。
自己作成テストや下記の機械検証は監査の代替になりません。

## 1. 対象（スコープ案）
| 領域 | ファイル | 重点 |
|---|---|---|
| 合意（BFT-lab） | fortress/network.py, fortress/bft.py, fortress/core.py | 等価投票・ロック・クォーラム証明・リーダー選出・再起動/同期・pending復旧 |
| 状態遷移 | fortress/core.py, fortress/parallel.py, fortress/sharding.py, fortress/commitments.py | 供給保存・nonce/リプレイ・手数料・state_root/shard_roots・並列実行の決定性 |
| FORTE VM | fortress/forte_contract.py, fortress/forte_runtime.py, fortress/native_bridge.py, rust/fortress-engine | 型/線形リソース・ガス・クロスコントラクト・Rust/Python差分 |
| EVM サブレジャー | fortress/evm_*.py, fortress/revm_ledger.py, rust/fortress-evm-revm（src/bin/revm_transfer.rs） | EIP-1559 署名回復・チェーンID・RLP正準性・revm 照合（fail-closed） |
| 暗号・鍵 | fortress/crypto.py, fortress/pq_native.py, fortress/vault.py, fortress/transport.py | 署名検証キャッシュ、ML-DSA、mTLS、鍵保管 |
| 永続化 | fortress/storage.py | 原子的書込み・fsync・ChainEncoder（2026-11-17追加） |
| 2026-11-17 性能変更 | proposal memo, fast_state_copy, history cache 共有, bft.json 剪定, precommit 単一書込み | 安全性に影響しないことの確認 |

除外（案）: 本番ネットワーク運用、ブリッジ、UI、MetaMask/RPC（未実装段階）。

## 2. 提供物
- ソース一式（本zip）、`docs/REPORT_20261117.md`、テスト（pytest 442件、差分テスト）
- 形式化資料: `proofs/lean/FortyxSafety.lean`（Lean 4、抽象モデル）、`proofs/*.smt2`（z3）
- 脅威モデル: docs/AUDIT_REQUEST_V110.md の記述を継承

## 3. 期待する成果物
重大度付き指摘と再現手順、修正確認（再テスト）、範囲・除外の明記、形式検証の場合は
実装との対応関係（refinement）を含む機械検証。

## 4. 候補（公開サイト。2026-11-17 に到達性のみ確認、空き状況・費用は未確認）
| 会社 | URL | 備考 |
|---|---|---|
| Trail of Bits | https://www.trailofbits.com | ブロックチェーン/暗号/Rust 監査 |
| NCC Group | https://www.nccgroup.com | 暗号・プロトコル監査（自動取得は403、ブラウザでは閲覧可の想定） |
| Least Authority | https://leastauthority.com | プロトコル・暗号監査 |
| Sigma Prime | https://sigmaprime.io | L1 クライアント/合意 |
| Runtime Verification | https://runtimeverification.com | 形式検証（K、Lean 等） |
| Informal Systems | https://informal.systems | BFT 合意・TLA+/形式手法 |
| OtterSec | https://osec.io | L1/VM 監査 |
| Zellic | https://www.zellic.io | L1/暗号/Rust |
| Halborn | https://www.halborn.com | ブロックチェーン監査 |
| Quantstamp | https://quantstamp.com | スマートコントラクト/L1 |
| CertiK | https://www.certik.com | 監査・形式検証 |

## 5. 問い合わせ文面（下書き・送付しない）
件名: FORTYX NETWORK（研究段階L1）セキュリティ監査・形式検証のお見積り依頼

本文:
FORTYX NETWORK（L1、通貨 FYX、コントラクト言語 FORTE）の研究段階実装について、
合意（BFT-lab）、状態遷移、FORTE VM（Python/Rust）、EIP-1559 サブレジャー（revm 照合）の
セキュリティ監査、および合意安全性/VM の機械検証のお見積りをお願いします。
コード規模・範囲は添付のスコープ資料をご参照ください。本番稼働・実資産は現時点でありません。
