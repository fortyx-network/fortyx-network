# FORTYX NETWORK v1.7.0 — FYX / FORTE 研究 L1

> **MAINNET NO-GO. 実資産・本番秘密鍵は絶対に使わないでください。**
> 本パッケージは研究用開発ネット（devnet）です。公開メインネットではなく、FYX に金銭的価値はありません。外部の第三者監査は未実施です（オーナー判断で監査は本パッケージのスコープ外）。

FORTYX NETWORK は、L1 プラットフォーム **FORTRESS** の上に構築された研究ネットワークです。独自言語 **FORTE** とネイティブ資産 **FYX** を持ち、Python の参照実装（パッケージ名 `fortress`）を正本とし、Rust 実装（台帳・BFT ノード・実行スケジューラ・FORTE VM・EVM・STARK・P2P）が差分検証でバイト単位の一致を維持しながら並走します。

- **公式 UI:** FORTYX ブラックレター版（銀の F コイン＋エレクトリックブルー、`fortress/ui/`）。旧 FORTRESS Control Center（teal）は legacy です（[UI 決定](docs/UI_DECISION_20261117.md)）。
- **FYX:** 500,000,000 FYX は新規・使い捨ての研究 genesis 専用の配分で、メインネット発行ではありません。
- **署名:** 既定は **ML-DSA-65**（FIPS 204）。Ed25519 は明示オプトインの「DEMO ONLY」で、ワイヤ互換のために残っています。FN-DSA は未実装です（FIPS 206 未確定のため保留）。
- **画面:** ダッシュボード `http://127.0.0.1:8765`、エクスプローラ `http://127.0.0.1:8770`（いずれも loopback 前提）。

## 名前の体系

| 名前 | 指すもの |
|---|---|
| **FORTRESS** | L1 プラットフォーム／フレームワーク本体（台帳・合意・実行エンジン・ノード実装） |
| **FORTYX NETWORK** | FORTRESS 上に構築されたネットワーク |
| **FYX** | FORTYX NETWORK のネイティブ資産 |
| **FORTE** | 契約言語 |

標準クレジット表記は **Powered by FORTRESS** です。命名の規定と「変えない識別子」の一覧は [プラットフォーム名の規定](docs/PLATFORM_NAME_20261118.md) を参照してください。

## コンポーネントと実装状況（正直な境界）

| 領域 | 状況 |
|---|---|
| 独立 L1 台帳（取引・nonce・手数料・署名・状態リプレイ・供給量保存検証） | 研究 devnet として動作。状態は SQLite KV ストア（WAL+FULL） |
| 合意（QBFT・ステーキング加重クォーラム） | 投票力はステーク連動（最小自己ステーク 100、加重クォーラム `(2t)//3+1`）。Python 実装と Rust ノード（`rust/fortress-node`）の混在 devnet で状態ルート一致を検証済み。**検証は同一ホスト loopback のみ。別マシンでの独立運用は未実施** |
| 実行エンジン | 統合実行エンジン（`fortress/exec_engine.py`、シャード分割＋並列ウェーブ＋逐次照合、ずれれば決定的フォールバック）が Python 提案パスの既定。Rust ノード内では `rust/fortress-exec` スケジューラが既定（`FORTYX_NODE_EXEC`） |
| FORTE（型付き契約言語・所有権ハンドル・契約間呼び出し・view 関数） | 動作。FORTE SDK v0.7.4 を `tools/forte-sdk/` にピン留め同梱し、コンパイラ出力のバイト一致を互換テストで担保。安全性ゲート（`fortress/forte_safety.py`）は助言専用で合意には未接続 |
| Rust FORTE VM（`rust/fortress-engine`） | Python と差分一致（ファズ含む）。状態は `READY_PENDING_EXTERNAL_AUDIT`。**既定実行はまだ Python**（既定切替はオーナー判断事項） |
| EVM | EIP-1559 サブレジャー（chain 913702）は合意に接続。revm バックエンドは `FORTRESS_EVM_BACKEND=revm-exec` のオプトインで実ガス計算。**コントラクト取引はまだ BFT 合意ブロックに入りません**（封筒拡張が別途必要） |
| ZK-STARK プール | devnet 実装済み（Winterfell、深さ 20 Merkle、deposit/spend/withdraw）。同一所有者 1-in/1-out のみ。証明 ≈57 KB のため 1 MB ブロック上限では証明 tx はブロックあたり ≲8 件 |
| シャーディング | 実シャーディング（N=4 既定、レシート方式クロスシャード、exactly-once）。Phase 0 で実行/保存の分割とレシート Merkle 証明を追加。**全バリデータが全シャードを保持する完全複製のまま**（委員会分担はバリデータ増員が前提の将来フェーズ） |
| FYX ウォレット | ブラウザウォレットは ML-DSA-65（Vault: PBKDF2-SHA256 600k → AES-256-GCM、パスワードメモリ保持のみ、自動ロック）。外部ウォレットは EIP-6963 汎用接続＋WalletConnect（EVM/ECDSA 専用、ネイティブ FYX 署名は不可） |
| ブリッジ（内部 EVM） | EVM サブレジャー 913702 との実送金を devnet で検証済み（escrow − wrapped を含む保存検証） |
| ブリッジ（Solana） | 設計＋プロトタイプ。モック RPC 上で実シリアライズ tx＋実 Ed25519 検証の往復 E2E 合格、実 SBF ビルド成功。**実 devnet 往復は未実施**（この検証環境では airdrop レート制限とローカルバリデータ不安定のため） |
| ブリッジ（NEAR） | 設計＋実装。near-sdk コントラクト（NEP-141 wFYX）の wasm ビルド成功、モック RPC E2E 合格、Borsh 構築は参照クレートとバイト一致。**実 testnet 往復は未実施**（この検証環境から testnet RPC に到達できず） |
| P2P 公開面（`rust/fortress-p2p`） | 下記「P2P とプライバシー」参照 |
| 本番判定 | `python -m fortress.production_check` は **NO-GO** を返します（想定どおり） |

## P2P とプライバシー（誇張なし）

公開面は **2 プレーン分離** が原則です。バリデータ間の投票は従来どおり mTLS の専用プレーンで、公開 P2P プレーン（libp2p: GossipSub の tx/block 告知、Kademlia 発見）が運ぶのは署名付き告知だけです。**公開プレーンに参加しても合意の投票権は一切得られません。**

モードは2つ:

- **HighSpeed:** QUIC＋GossipSub の直接接続。
- **Privacy:** **Dandelion++ ＋ Circuit Relay v2 のみ**。直接の発着信を開かず、リレーが取れなければ面は閉じたまま（Fail-Closed、直接接続への降格なし）。DCUtR（穴あけによる直接化）は無効。

**守れる範囲の正直な申告:** Privacy モードでは接続先ピアからあなたの IP は見えず（リレーの IP が見える）、tx の発信元は Dandelion++ の stem 経路で確率的に隠れます。ただし **リレー自身はあなたの IP と接続メタデータを見ます**（信頼がリレーに集中します。Tor のような複数ホップ分離ではありません — Tor/Arti はオーナー判断で不採用となり、コードは同梱されていません）。タイミング相関への耐性は限定的で、**匿名性の保証はしません**。Dandelion++ の観測者指標（発信元推定率）は負荷の高い検証環境では揺れており、静かな実機での再測定が残っています。詳細: [PRIVACY_LIGHT_20261117.md](docs/PRIVACY_LIGHT_20261117.md) / [P2P_INTEGRATION_20261117.md](docs/P2P_INTEGRATION_20261117.md)

ノードは `<home>/p2p_status.json` を原子的に書き出し、ダッシュボードの「P2Pネットワーク」パネルが実データを表示します。

## 性能（実測・同一検証環境での相対比較）

検証環境は共有 1.5 vCPU のサンドボックスであり、絶対値ではなく同一条件の相対比較として読んでください。

- 持続ベンチ（10 秒・40 tx/ブロック・mTLS・中央値）: Python Ed25519 約 376–388 TPS / フル Rust Ed25519 **428 TPS** / Python ML-DSA-65 24 TPS / フル Rust ML-DSA-65 **96 TPS（4.0 倍）**
- P2P 面のコスト（Rust ノード）: 面 OFF 248 → HighSpeed 228 / Privacy 228 TPS（約 8%）
- **10,000 TPS は未達成** です。構造変更（実機 4 コア以上での並列実行の再測定を含む）が必要で、誇張した数値は出しません。

## 動かし方

必要環境: Python 3.11+、Rust ツールチェーン（Rust 部分を使う場合）。

```bash
python -m pip install -e .
```

- **Windows:** `START_FORTYX_NETWORK.bat`（読み取り専用の既定起動）／サービス一式は `START_FORTYX_SERVICES_LOCAL.bat`
- **Linux/macOS:** `bash START_FORTYX_NETWORK.sh` ／ サービス一式は `bash START_FORTYX_SERVICES_LOCAL.sh`

Python 参照実装のローカルデモ:

```bash
python -m fortress.network --home .fortyx-fyx-devnet wallet alice
python -m fortress.network --home .fortyx-fyx-devnet faucet --to <fort1-recipient> --amount 100
python -m fortress.network --home .fortyx-fyx-devnet send --from-wallet alice --to <fort1-recipient> --amount 10
python -m fortress.network --home .fortyx-fyx-devnet stake --from-wallet alice --amount 30
python -m fortress.network --home .fortyx-fyx-devnet unstake --from-wallet alice --amount 10
# 12 ブロック以上進んだあと
python -m fortress.network --home .fortyx-fyx-devnet withdraw-stake --from-wallet alice
```

Rust ノード（ビルド後）: `rust/fortress-node` のバイナリがノード運用・シャドウ追随・ベンチ・Vault 鍵の検証（`verify-key`）を提供します。ダッシュボード/エクスプローラは各ホームに対して `fortress.dashboard` / `fortress.explorer_service` で起動します（既定ポート 8765 / 8770）。

### 主な環境フラグ

| フラグ | 既定 | 意味 |
|---|---|---|
| `FORTYX_EXEC_ENGINE` | 有効 | `0` で Python 提案パスを逐次実行に退避 |
| `FORTYX_NODE_EXEC` | `schedule` | Rust ノードの実行経路（`sequential` が退避路）。`FORTYX_NODE_EXEC_VALIDATE=1` で逐次照合を追加 |
| `FORTRESS_EVM_BACKEND` | Python | `revm-exec` で revm バックエンドに切替 |
| `FORTYX_P2P` | `off` | `on` で Rust ノードの公開 P2P 面を起動 |
| `FORTYX_P2P_MODE` | — | `highspeed` / `privacy`（`privacy-light` は旧別名として受理されログに残る。`tor` は誤表示防止のため拒否） |
| `FORTYX_P2P_BOOTNODES` / `FORTYX_P2P_LISTEN` / `FORTYX_P2P_GENESIS` | — | ブートノード（Privacy ではリレー）指定・待受・genesis 照合 |
| `FORTYX_ALLOW_PLAINTEXT_KEYS` | 無効 | `1` の場合のみ、非 loopback バインドでも平文鍵を許可（通常は拒否） |

## テスト・検証の回し方

```bash
python -m pytest -q tests
python -m fortress.production_check        # NO-GO（終了コード 2）が現状の正しい結果
python scripts/verify_source_manifest.py   # 配布マニフェストの SHA-256 照合

# Rust（全クレート）
for c in rust/*/Cargo.toml; do cargo test --manifest-path "$c"; done

# 差分検証
python scripts/test_rust_core_differential.py    # Rust コア 440 チェック
python scripts/test_rust_exec_differential.py    # 実行スケジュール三者 461 チェック
python scripts/test_rust_python_differential.py  # VM 差分 224 ケース（+ v2 拡張 197）
```

UI は日本語既定＋英語・中国語・韓国語の4言語対応です（`fortress/ui/i18n.js`、758 キー×4言語、言語設定はクッキーでダッシュボード/エクスプローラ間に共有）。

## ステータスと未検証事項

**研究 devnet / MAINNET NO-GO** は変わりません。以下は未検証・未実施として明示します:

- 別マシン・複数ホストでの独立 BFT 運用、NAT 越え挙動（検証は loopback のみ）
- Solana / NEAR ブリッジの実ネットワーク往復（安定したホストで `live_roundtrip` スクリプトを実行すれば到達可能な状態）
- WalletConnect の実セッション（実機モバイルウォレットでの確認はオーナー環境のみ）
- Dandelion++ 観測者指標の静かな実機での再測定
- 外部セキュリティ監査（未実施。Rust VM の既定切替はこの監査待ちとして `READY_PENDING_EXTERNAL_AUDIT`）
- ブリッジ本番堅牢化: 合意レベルの宛先 tx 種別、自動返金パス（現行はゲートウェイ＋アテステーション層の設計）

## ドキュメント

- [アーキテクチャ](docs/ARCHITECTURE.md) ／ [FORTE 言語](docs/FORTE_LANGUAGE.md) ／ [セキュリティ方針](SECURITY.md)
- 2026-11-17 の実装記録: [Rust コア Stage 2](docs/RUST_CORE_STAGE2_20261117.md) ／ [実行エンジン](docs/EXEC_ENGINE_20261117.md) ／ [ZK-STARK](docs/ZK_STARK_IMPL_20261117.md) ／ [Solana ブリッジ](docs/SOLANA_BRIDGE_DESIGN_20261117.md) ／ [NEAR ブリッジ](docs/NEAR_BRIDGE_20261117.md) ／ [P2P 統合](docs/P2P_INTEGRATION_20261117.md) ／ [シャーディング Phase 0](docs/SHARDING_PHASE0_20261117.md) ／ [多言語化](docs/I18N_20261117.md)
- [監査依頼パッケージ](docs/AUDIT_REQUEST_PACKAGE_20261117.md)
- **手元の PC で起動する手順: [PC クイックスタート](docs/PC_QUICKSTART_20261117.md)**（Windows ノートPC向け、ダブルクリック起動から実機ベンチの取り直しまで）

## ライセンス

**ライセンス:** MIT。オープンソースの研究用基盤で、監査済み製品・暗号資産向けインフラとしての適合性は保証しません。全文は [LICENSE](LICENSE) を参照してください。
