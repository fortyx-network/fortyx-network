## 優先ロードマップ（2026-11-17 更新）

本セクションは現行の最優先エンジニアリング順序を示す。以下の旧フェーズ表は歴史的進捗記録として残す。

### 第1段階 — L1本体を完成に近づける
Rust VMとrevmを正式統合。4台の独立サーバーでBFT・P2P・分散シャーディングを実証する。  
**最優先。ほかの機能の信頼性を支える基盤。**

**2026-11-17 進捗（未完了項目の正直な境界）**  
- `fortress/forte_advancement.py` を追加。形式証明・独立監査・本番マルチアセット・真のクロスシャード原子性・ZK-STARK・Rust合意置換について、ローカルでできることと外部に必要なものを明示。  
- **これらは「完璧」には到達していない。自己宣言での監査完了や本番置換は行わない。production_check は NO-GO。**

### 第2段階 — FYXサービスを完成
安全なウォレット、公開用フォーセット、正式ステーキング、ブリッジ、取引履歴をWeb UIに統合。  
実資産を扱う機能は監査完了まで開発ネット限定。

**2026-11-17 進捗（研究レベル）**  
- Web UI（`fortress/ui/`）に研究用ウォレット・フォーセット・ステーキング・履歴が統合済み。  
- ブリッジは読み取り専用観察のみ（mint/lock/burn なし）。  
- 詳細は [docs/STAGES_2_3_4.md](STAGES_2_3_4.md) および `fortress/stage234_integration.py`。  
- **公開フォーセット・実資産運用は監査完了まで開発ネット限定。**

### 第3段階 — 量子耐性・FORTE・AI強化
PQCウォレット、Agent型、所有権の厳密化、FN-DSA、ZK-STARK、セキュリティ検証。

**2026-11-17 進捗（研究レベル）**  
- ML-DSA-65 研究署名、Agent capability（有界・非譲渡）、制限付き FORTE 所有権が存在。  
- FN-DSA 本番実装、ZK-STARK、ブラウザ PQC ウォレットは未完了。  
- 詳細は [docs/STAGES_2_3_4.md](STAGES_2_3_4.md)。

### 第4段階 — 10,000 TPS実測
1,000 → 3,000 → 5,000 → 10,000 TPSと段階的に計測。最終的に60秒で60万件の正常確定を目指す。

**2026-11-17 進捗（研究レベル）**  
- `sustained_bench_v200.py` で段階的目標 TPS を指定可能。60秒測定ツールあり。  
- 本番条件での 10,000 TPS 認証結果は未取得。  
- 詳細は [docs/STAGES_2_3_4.md](STAGES_2_3_4.md)。

---

## v0.5.0 FORTE language milestone

- Completed in the research devnet: separate typed stateful FORTE contract compiler/VM, deploy/call, bounded runtime, owner/private vs public functions, static verifier, checked arithmetic, short-circuit boolean logic, and contract-aware intra-block execution scheduling.
- Not yet complete: formal language specification/proof, contract-to-contract messages, native-asset transfer API, multi-asset issuance, ABI toolchain, debugging/source maps, cross-shard atomicity, ZK, complete BFT and real cross-chain bridges.
- v0.5 is a breaking genesis/chain-ID revision requiring new devnet initialization.

# FORTRESS roadmap, actual progress, no inflated percentage

| Phase | Target | 2026-11-16 current status |
|---|---|---|
| 0.1 | Self-contained ledger, signatures, local explorer, AI policy | **Implemented as prototype** |
| 0.2 | Real PQ signatures, separate node processes, durable vote lock, FORTE VM, multisig, Merkle commitments | **Implemented as research devnet** (not audited) |
| 0.3 | Production-oriented BFT: proposer rotation, view changes, safety/liveness proof, encrypted/authenticated P2P, independent operators | **Not implemented** |
| 0.4 | Full typed FORTE language, compiler, linear resources/ownership, memory-safe VM, formal verification | **Only restricted policy VM implemented** |
| 0.5 | STARK/zero-knowledge privacy, note commitments, nullifiers, asset shielded pools | **Not implemented** |
| 0.6 | Isolated EVM executor, NEAR/SOL/BTC light clients and proof-secured interop | **Design registry only** |
| 0.7 | NEAR-style execution shards, cross-shard receipts and data availability | **Four account-partition commitments only** |
| 0.8 | HSM/KMS, true MPC/threshold PQ cryptography, ML-KEM transport, AI attack alert sandbox | **AES-GCM key encryption and guardian multisig only** |
| 1.0 | Multi-operator testnet, third-party audits, measured throughput and recovery drills | **Not started** |

## Next highest-priority engineering steps

> 上記「優先ロードマップ（2026-11-17）」の第1〜4段階が現行の優先順序です。以下は旧フェーズ表に基づく歴史的メモです。

1. Formal state-machine model and failover rules for BFT. Adopt a reviewed design instead of pretending the one-round quorum demo is production BFT.
2. Build independently deployed nodes with authenticated peer identities and a robust durable store, state snapshots and view-change recovery.
3. Define a typed FORTE language and bytecode verifier, fuzz malformed bytecode and transaction parser, add property-based tests and formal invariants.
4. Integrate reviewed ML-KEM + classical hybrid transport. Maintain ML-DSA-65 as a signed transaction option, and test SLH-DSA as algorithm diversity; hold FN-DSA until acceptable implementations are available.
5. Isolate EVM execution and light-client verification. **Do not allow mint/burn across chains without audited end-to-end validity proofs.**
6. Only then test throughput, sustained TPS, finality p95, queue depth and state convergence under byzantine faults.

## v0.3.0 で追加済み（2026-11）

- [x] アカウント競合DAGに基づくintra-block並列処理
- [x] 逐次/スレッド/複数プロセス/自動切替
- [x] 原子的なstate差分マージ、nonceおよび共有残高競合の順序保存
- [x] 4論理シャード分割/クロスシャード取引の統計
- [x] 大きな状態で論理シャードMerkle root計算を並列化
- [x] バッチトランザクション生成・同時署名・複数バリデータへの並列投票依頼
- [x] Explorerに並列計画とAPIを追加
- [x] 耐量子署名の並列検証と逐次結果の一致試験
- [ ] 真の分散実行シャーディング/reshardingとシャード間receipt
- [ ] 検証済みの本格BFT view-changeを含む合意
- [ ] スマートコントラクトのdynamic read/write-setと実行依存性検出
- [ ] 独立ノードのネットワーク測定・p95レイテンシ・長期負荷・正式監査

---
*優先ロードマップは 2026-11-17 に追加。旧フェーズ表は歴史的記録として維持。*
