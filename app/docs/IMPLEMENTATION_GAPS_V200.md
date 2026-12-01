# 完成判定の境界 (v2.0)

| 分野 | 動くもの | 本番移行の必須条件 |
|---|---|---|
| Rust FORTE VM | RustソースとPython対比ハーネス | cargo実ビルド、全命令・INVOKE一致、fuzz、BFTへの適用、独立監査 |
| EVM | 単純EVM opcodeラボ、EIP-1559署名復元、単純送金シミュレータ | revm実行と台帳接続、完全ガス/プリコンパイル/EIP fork、JSON-RPC、receipts、Solidity tests |
| 二段並列 | 同一ホストの複数CPU、逐次照合モード | ロック・アクセス制御の形式仕様、WAN複数ホスト、障害注入 |
| 分散シャーディング | SQLite escrow、署名付き定足数証明の研究実験 | 検証済みBFTシャード最終性・独立決済・キャンセル安全性・状態証明 |
| 量子耐性 | ML-DSA-65による研究用送金と委員会型の検証API | HSM/KMS管理、FN-DSA検証済実装、運用鍵更新・認証の監査 |
| FORTE | 限定線形所有権・Borrow、AI capability、限定Z3モデル | 完全型システム・Borrow検査・形式証明・独立監査 |
| ZK-STARK/秘匿 | 旧版Schnorr知識証明デモのみ（量子耐性なし） | STARKの完全な証明器/検証器・遮蔽状態遷移・サウンドネス監査 |
| SVM・NEAR | アドレス検査/設計のみ | SBF/Solana accounts+CPI、NEAR WASM host functions/Promise receipts |
| BFT/P2P | 4プロセスmTLS・2段階研究合意 | multi-host Byzantine safety+liveness、再編成/分断/リーダー交代、公開P2PとDDoS試験 |
| 性能 | 3秒署名付きBFTラボ測定; 60秒測定ツール | 最終確定取引10,000 TPS×60秒、PQ署名+BFT+DB、p95/失敗率/キュー/全ノード一致 |
| 外部監査 | 監査依頼範囲の文書化 | 独立監査人が実施し、指摘対応+再監査完了 |

未完成項目を見栄えのために成功扱いしないこと。No-go判定は `python -m fortress.production_check` と Explorer `/api/readiness` で確認。
