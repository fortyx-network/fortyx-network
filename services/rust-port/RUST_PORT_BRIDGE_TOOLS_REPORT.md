# ブリッジ・オフチェーン道具 Rust 移植報告書 — 2026-11-29

対象: FORTYX ブリッジのオフチェーン道具（Python）のうち、決定的に検証できる
命令構築・シリアライズ部分を Rust へ移植し、Python 版とのバイト一致を
モック／単体テストで確認した。**デプロイ・切替はしていない。実チェーン
（Solana／NEAR テストネット含む）への送信・操作は一切行っていない。
秘密鍵・鍵ファイルには触れていない（署名は固定した合成シードでモック）。**

成果物: `~/workspace/fortyx/rust-port/bridge-tools/`（新規クレート
`fortress-bridge-tools`、proxy クレートと同じく独立ワークスペース形式）。

## 1. 棚卸し（参照ツリー: `app-v182-src`、v1.8.2 系）

ブリッジ関連ファイルは v1.4-dev ツリーとバイト一致であることが
2026-11-28 の実走で確認済みで、System Program 修正は app-v182-src 側に
のみ入っている。本移植は **app-v182-src を正**とした。

| ファイル | 規模 | 用途 | 今回の扱い |
|---|---|---|---|
| `fortress/solana_bridge.py` | 1,259 行 / 58,730 B | Solana レグの調整層：base58、PDA、メッセージ形式、アカウントレイアウト、命令構築、tx 組立、RPC クライアント、コーディネータ、モック RPC | **決定的コアを移植**（§2） |
| `fortress/near_bridge.py` | 1,473 行 / 68,808 B | NEAR レグの調整層：アカウント ID、メッセージ形式、Borsh、tx 構築・署名、RPC クライアント、コーディネータ、モック RPC | **決定的コアを移植**（§2） |
| `fortress/bridge.py` | 192 行 / 9,819 B | 内部ブリッジ（コンセンサス内蔵のエスクロー）：lock_id、attestation メッセージ、状態遷移 `apply_bridge` | 決定的コア（lock_id／メッセージ／ゲートウェイアドレス）のみ移植。状態遷移はコンセンサス側の領分として対象外 |
| `fortress/native_bridge.py` | 204 行 / 10,181 B | FORTE ネイティブ実行の差分検証ハーネス（外部チェーンブリッジではない） | 対象外 |
| `fortress/external_bridge_watch.py` | 154 行 / 8,339 B | Ethereum ファイナライズドイベントの読み取り専用オブザーバ | 対象外（別チェーン・観測専用） |
| `fortress/bridge_receipt_lab.py` | 60 行 / 3,285 B | 包摂証明のラボ | 対象外 |
| `solana/wfyx-bridge/client/*.py` | 475 行（3 本） | deploy_program / live_roundtrip / relayer（RPC＋鍵ファイル駆動） | 対象外（§5） |
| `near/wfyx-bridge/client/*.py` | 509 行（3 本） | deploy_contract / live_roundtrip / relayer（同上） | 対象外（§5） |
| オンチェーン：Solana プログラム、NEAR コントラクト | — | Rust 実装済み | 変更なし |

依存の整理：Python 版は標準ライブラリ＋`cryptography`（Ed25519）のみ。
決定部分は fortress 内部の `core`（MAX_AMOUNT、min_quorum）、`crypto`
（canonical JSON、SHA3-256 digest）、`bridge`（lock_id_for、attest）に
依存する。Rust 側の依存は sha2 / sha3 / ed25519-dalek のみ
（オフラインキャッシュから解決、`--offline` ビルド確認済み）。

## 2. 移植内容（クレート構成）

| Rust モジュール | 行数 | Python 対応部分 |
|---|---|---|
| `src/base58.rs` | 73 | `b58encode` / `b58decode` / `b58decode_pubkey`（検証規則ごと移植） |
| `src/canonical.rs` | 135 | `crypto.canonical`（CPython `json.dumps(sort_keys, separators, ensure_ascii)` の完全再現：`\uXXXX` エスケープ、サロゲートペア含む）＋ `crypto.digest`（SHA3-256） |
| `src/internal.rs` | 76 | `bridge.lock_id_for`、`bridge.attestation_message`、両レグの `GATEWAY_EVM_ADDRESS` |
| `src/solana.rs` | 1,047 | 定数群、PDA 導出（ed25519 on-curve 判定は `[u64;4]` 多倍長で Python の曲線方程式チェックを再実装）、mint/release メッセージ＋パーサ、config エンコード／デコード、burn/lock レコードデコード、shortvec、命令構築（ed25519 検証命令、system create/transfer、ATA create、bridge initialize/mint/burn/update_attesters）、レガシー tx のコンパイル・署名・パース、AttesterSet の閾値計算 |
| `src/near.rs` | 645 | アカウント ID 文法検証、account_hash、mint/release メッセージ＋パーサ、Borsh（アクセスキー、アクション全種、tx 構築）、署名（sha256＋Ed25519）、署名済み tx パーサ |
| `src/lib.rs` | 108 | エラー型（Python の Reject 系に対応）、MAX_AMOUNT、min_quorum |

## 3. 一致検証（方法と結果）

方法：フィクスチャ生成器 `bridge-tools/tools/gen_fixtures.py` が
**実物の Python モジュール**（app-v182-src）を固定入力で実行し、全出力を
`tests/fixtures/parity.json`（44,370 B）に記録。Rust 側テスト
`tests/parity.rs` が同じ入力を再実行し、バイト単位で比較する。
署名鍵は固定した合成シードのみ（実鍵ではない）。

結果：**`cargo test` 13 件全合格**（内訳）：

- base58：エンコード 9 件・デコード 10 件（エラーケース含む）＋プログラム ID 定数 5 件
- PDA：名前付き 5 件（config / mint-authority / processed-lock / burn-record / ATA）
  ＋ストレス 49 件。多倍長フィールド演算が Python の bigint 実装と全件一致
- Solana メッセージ：mint / release の構築・パース往復＋エラー 5 件
  （金額 0、金額上限超過、不正 hex 等の拒否が一致）
- Solana レイアウト：config エンコード／デコード、burn / lock レコードデコード
- 命令構築 8 種：initialize（アテスター 3 件・4 件の 2 形態）、mint、burn、
  update_attesters、system create / transfer、ATA create
  —— アカウント列（ pubkey・signer・writable ）とデータバイト列が全件一致
- ed25519 検証命令：2 エントリの構築とパース往復が一致
- Solana tx：転送＋mint のトランザクション全体（署名込み）がバイト一致、
  パース結果（キー列・命令列・blockhash）も一致
- NEAR メッセージ：mint / release の構築・パース、アカウント ID 検証 8 件
- NEAR Borsh：アクション 9 種＋function-call 引数 JSON のバイト列が一致
- NEAR tx：未署名・署名済みトランザクション全体（署名・tx ハッシュ base58）が一致
- 内部ブリッジ：lock_id（genesis 有無 2 件）、attestation メッセージ 2 件、
  ゲートウェイアドレス 2 件、非 ASCII 文字列を含む digest（ensure_ascii 再現の確認）

参照側の健全性：既存 Python テスト（v1.4-dev ツリーの
test_solana_bridge_20261117 / test_near_bridge_20261117 /
test_bridge_devnet_v240）を app-v182-src に対して実行し **27/28 合格**。
唯一の失敗 `test_mldsa_attester_set_with_registered_bridge_keys` は
サンドボックスの OpenSSL が ML-DSA-65 に対応していない環境要因
（`fortress/crypto.py` の openssl CLI 経路）で、本移植の対象範囲とは無関係。

## 4. System Program 回帰（2026-11-28 修正の再発防止）

- フィクスチャの initialize 命令は **アカウント 7 件・末尾が System Program**
  （修正済み Python の挙動）で生成されており、パリティテストで一致を確認。
- さらにフィクスチャに依存しない専用テスト
  `initialize_carries_system_program_regression` を常設：
  アカウント数が 7 であること、7 件目が
  `(SYSTEM_PROGRAM_ID, 非署名, 読取専用)` であることを直接表明する。
  ソースにも回帰ガードのコメントを残した。

## 5. 未移植範囲（意図的に残したもの）

- **JSON-RPC クライアント**（SolanaRPC / NearRPC）：ネットワーク I/O。
  エンドポイント検証規則（loopback 以外 HTTP 不可、リダイレクト拒否等）は
  移植時にそのまま写す前提で、今回のバイト一致対象ではない。
- **コーディネータ**（SolanaBridgeCoordinator / NearBridgeCoordinator）と
  **モック RPC**：チェーン状態・RPC 応答に依存する運用ロジック。
  ただしコーディネータが組み立てる命令・メッセージ自体は移植済み部品で
  再現できる。
- **アテステーション検証**（check_attestations 等）：署名検証と
  FORTYX 側 `crypto.verify`（ML-DSA 等の多方式）への依存が本丸で、
  コンセンサス隣接領域のため今回は対象外。
- **クライアント／リレイヤースクリプト 6 本**：鍵ファイル読み込みと
  RPC 駆動の運用スクリプト。移植済み部品＋将来の RPC クライアント移植で
  置き換える想定。
- 既知の微差異 1 件：NEAR アカウント ID 検証で、CPython の正規表現 `$` が
  末尾改行の直前にもマッチするため Python 版は `"ab\n"` を受理するが、
  Rust 版は拒否する（安全側への意図的な差異として `validate_account_id`
  のドキュメントに明記）。

## 6. 実チェーンでしか検証できない残り項目

今回の一致は「同じ入力に対する構築結果」のモックレベル検証であり、
以下は実チェーン（またはローカルバリデータ）でしか確認できない：

- initialize 修正後の往復全体（lock → mint → burn → release）の確定：
  2026-11-28 時点で setup tx のプリフライト通過まで。残ブロッカーは
  従来どおり外部要因（サンドボックスのバリデータスロット生産、
  devnet の SOL 調達＝Web faucet、NEAR の資金つき作成者アカウント）。
- Rust 版ビルダーで組み立てた tx の実プログラム受理（モック RPC の
  プログラムモデルではなく実 SBF プログラム／実 NEAR コントラクト）。
- リレイヤーの実運用挙動（ガス実測、NEAR の MINT_GAS=100 TGas の妥当性、
  ストレージ預託フロート）。
- 設計側の残課題（BRIDGE_LIVE_RUN_20261128.md 記載）：自動返金パスの欠落、
  アテスター集合のローテーション手順、ブリッジ鍵のガバナンス束縛、
  アップグレード権限ポリシー。これらは移植ではなく設計・承認事項。

## 7. 切替（デプロイ）の前提と承認事項

今回の成果物は作業ツリー上の新規クレートであり、既存の Python ファイル・
常駐ネット・クライアントスクリプトには一切手を入れていない。切替には
以下が前提となる（いずれも未実施・要承認）：

1. RPC クライアントとコーディネータの移植（§5）— 少なくとも対象レグ分。
2. クライアントスクリプトの Rust バイナリへの置き換え方針の決定
   （引数・鍵ファイル形式の互換をどうするか）。
3. ローカルバリデータでの往復 E2E（実プログラム相手）を Rust 版で再実施し、
   Python 版のモック E2E 結果と突き合わせること。
4. 実テストネット往復は従来の外部ブロッカー解消（devnet SOL、
   NEAR 作成者アカウント、アテスター集合と閾値の決定）が前提で、
   実施自体が別途承認事項。

## 付記

- ビルド：`cargo build/test --offline -j2`（並行作業への配慮として
  並列度を抑制）。依存クレートは全てローカルキャッシュから解決。
- フィクスチャ再生成：`tools/gen_fixtures.py` の docstring 参照
  （`cryptography` 入りの Python 環境で app-v182-src を PYTHONPATH に）。
- Python ファイルは変更していない（読み取りのみ）。

## 追補（2026-11-30、フェーズ4 Solana 本番化）

オーナー指示（2026-11-30 07:42 JST）により、Solana 範囲についてフェーズ4（D層）の凍結を解除して実施した。詳細は `BRIDGE_SOLANA_PROD_REPORT.md`。

- 移植: `solana_relayer.rs`（relayer.py＋live_roundtrip の待機ヘルパー）、`solana_deploy.rs`（deploy_program.py）、CLI `src/bin/solana-bridge.rs`。クレート v0.3.0。
- パリティ: `tests/parity3.rs` 4/4（全 tx バイト一致）。既存 13＋12 と合わせ 29/29、回帰なし。
- 本番配置: バイナリを VPS `~/fortyx/bin-tools/solana-bridge` に配置（SHA-256 は報告書参照）。運用基盤 `~/fortyx/bridge-service/` を新設。
- 実証: Solana devnet の config アテスター集合を永続本番鍵（3-of-4）へローテーションし、Rust ツールで実往復を完走（二重ミント拒否を含む）。常駐チェーン側はフォセット資金入れまで到達し、bridge_lock 投入は公開リレーの種別許可リストと attestation 経路の不在で停止（不足物は報告書 §4・§5）。
- NEAR のフェーズ4は凍結のまま（G2 未達・オーナー指示で後回し）。
