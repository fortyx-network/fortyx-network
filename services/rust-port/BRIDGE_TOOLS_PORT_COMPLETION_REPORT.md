# ブリッジ系オフチェーンツール Rust 移植 完了報告

- 実施日: 2026-11-29（オーナー承認 2026-11-29 21:31 JST）
- 計画正本: `~/workspace/fortyx/rust-port/BRIDGE_TOOLS_PORT_PLAN.md`
- 進捗正本: `~/workspace/fortyx/rust-port/RUST_PORT_BRIDGE_TOOLS_REPORT.md`
- 成果物: `~/workspace/fortyx/rust-port/bridge-tools/`（クレート `fortress-bridge-tools` v0.2.0）
- 作業範囲: サンドボックス内のみ。**本番 VPS への配置はしていない**（配置は別途オーナー判断）。実資金・実送信は一切なし。検証はモック／スタブ／静的パリティの範囲。
- テスト結果: 既存フェーズ1 `tests/parity.rs` **13/13**（回帰なし）＋ 新規 `tests/parity2.rs` **12/12**、警告ゼロ。

---

## 1. 移植したツール一覧

フェーズ1（A層・純変換）で移植済みだった部分に加え、今回フェーズ2（B層・読み側）＋フェーズ3（C層・コーディネータ）＋ A層残りをすべて移植した。

| Python 原本 | Rust モジュール | 内容 |
|---|---|---|
| `fortress/solana_bridge.py`（RPC部） | `solana_rpc.rs` | `SolanaRPC` クライアント（トランスポート注入型）。エンドポイント検証・応答上限 2 MB・全メソッドラッパ（`get_latest_blockhash` / `get_balance` / `get_account_info` / `get_transaction` / `get_signature_status` / `send_transaction` / `request_airdrop` / `get_minimum_balance_for_rent_exemption`） |
| 同（モック部） | `solana_mock.rs` | `MockSolanaRPC`（実トランザクションを消費し Ed25519 署名・閾値・ワンショット PDA・SPL 残高を検証するインメモリモデル） |
| 同（コーディネータ部） | `solana_coord.rs` | `SolanaBridgeCoordinator` 全メソッド（intent 登録、mint パッケージ/トランザクション、burn 検証、release ポリシー） |
| 同（intent/attestation 残り） | `solana.rs` 追加部 | `sign_intent` / `verify_intent`、`attest_message` / `check_attestations`、`AttesterSet::from_chain_state` |
| `fortress/near_bridge.py`（RPC部） | `near_rpc.rs` | `NearRPC` クライアント（応答上限 4 MB、`status` / `latest_block_hash` / `view_account` / `view_access_key_nonce` / `call_function` / `broadcast_tx_commit` / `tx_status`、UNKNOWN_ACCOUNT・UNKNOWN_TRANSACTION の None 化含む） |
| 同（モック＋コントラクトモデル部） | `near_mock.rs` | `MockNearRPC` ＋ wFYX ブリッジコントラクトの Python モデル全メソッド（mint_wrapped / burn_for_release / ft_* / storage_* / update_attesters） |
| 同（コーディネータ部） | `near_coord.rs` | `NearBridgeCoordinator` 全メソッド（mint_call_args 含む） |
| 同（intent/attester 残り） | `near.rs` 追加部 | `NearAttesterSet`（native/bridge 二層、from_chain_state の bridge_keys 規則）、`intent_payload` / `sign_intent` / `verify_intent`、`attest_native` / `check_native_attestations`、`attest_bridge` / `check_bridge_attestations` |
| `fortress/crypto.py` | `wallet.rs` | `address` / `sign` / `verify`（DEMO=Ed25519 は完全移植。PQ は §4 参照） |
| `fortress/bridge.py`（内部 attestation） | `internal.rs` 追加部 | `attest`（DEMO 署名）、`ReleasePolicy` 型 |
| `fortress/external_bridge_watch.py` | `watch.rs` ＋ `src/bin/bridge-watch.rs` | `EthereumObserver`（2エンドポイント合意・finalized 観測・メソッド許可リスト）、`ObservationStore`（SQLite 追記専用台帳、body は Python `json.dumps(sort_keys=True)` とバイト一致）、CLI |
| `fortress/interop.py` | `interop.rs` | `validate_external_address`（eth/near/solana/bitcoin legacy）、`watch_request`、`submit_external_tx`（常に不可） |
| `fortress/commitments.py` | `commitments.rs` | SHA3-256 Merkle（root / inclusion_proof / verify_inclusion）。`cached_leaf` は純粋な高速化のため再現せず（結果同一） |
| `fortress/bridge_receipt_lab.py` | `receipt_lab.rs` | `proof_for` / `verify_receipt`（リプレイ検出含む）。`verify_chain`（コンセンサス再生）はチェーン側コードのため述語として注入（§4） |
| `fortress/svm_transfer_lab.py` | `svm_lab.rs` | `SVMTransferLab`（署名検証・ノンス・残高・供給量不変条件）、`transfer_message`、b58 入出力 |
| 共通基盤 | `jsonrpc.rs` / `transport.rs` / `pyjson.rs` / `chain_state.rs` | JSON-RPC 共通処理（ID 照合・エラー整形）、HTTP(S) トランスポート（TcpStream ＋ rustls）、Python 互換 JSON 整形（`repr` / `dumps` 再現）、チェーン状態の読み取りビュー |

## 2. ツール別パリティ結果

検証方法はフェーズ1と同水準：Python 原本から生成したフィクスチャ（`tools/gen_fixtures2.py` → `tests/fixtures/parity2.json`、71,345 バイト）と、同一操作列を Rust 側で再実行して全ステップの出力値・エラーメッセージ文字列を突き合わせるトレース比較。

| 対象 | 結果 |
|---|---|
| wallet（address/sign/verify、PQ address 含む） | 一致（エラー文字列含む） |
| Solana intent / attestation | 署名済み intent のバイト一致、改竄・別ネット・偽署名の各エラー一致、閾値・重複・部外者の各エラー一致 |
| Solana RPC クライアント | 10 ケース（正常系・エラー応答・ID 不一致・非 JSON・上限超過・HTTP 500・リダイレクト）＋ エンドポイント検証 4 ケース。リクエストペイロードも全件一致（HTTP 500 の自由文言のみ §4 の既知相違） |
| Solana コーディネータ＋モック シナリオ | 20 ステップ（setup 初期化→intent→mint→ATA→送金→リプレイ拒否→burn→burn 検証→release ポリシー）全一致。トランザクション署名までバイト一致 |
| NEAR intent / attester set | 署名・検証・改竄検出、集合構築エラー（重複・不正 bridge key・PQ 無登録）全一致 |
| NEAR RPC クライアント | 11 ケース ＋ エンドポイント検証 3 ケース、リクエストペイロード全件一致 |
| NEAR コーディネータ＋モック シナリオ | 24 ステップ（デプロイ→コントラクト初期化→storage 登録→mint→リプレイ拒否→burn→記録照合→burn 検証→release ポリシー→不正ノンス拒否）全一致。tx ハッシュまで一致 |
| external_bridge_watch | 観測成功・2プロバイダ不一致・チェーン ID 不一致の 3 バリアント一致。ObservationStore の挿入/重複/権限エラー、SQLite 行 body のバイト一致 |
| interop | アドレス検証 18 ケース、watch_request（request_id 含む）、各エラー一致 |
| svm_transfer_lab | 10 ステップ（送信・スナップショット・リプレイ/残高不足/書込権限/偽署名の各拒否）全一致 |
| bridge_receipt_lab ＋ commitments | 実チェーン（make_genesis ＋ local_finalize で構築、verify_chain=True を確認）から生成したレシート・unique_id・リプレイ検出・改竄拒否が一致。Merkle root/proof/検証（正・誤 root・誤 item）一致 |
| トランスポート実ソケット | ループバック HTTP（実 TcpListener）経由の Solana クライアント疎通を検証。HTTPS は §4 |

## 3. フェーズ1の潜在バグを発見・修正（重要）

シナリオ検証で、フェーズ1移植済みの `ed25519_verify_instruction`（`solana.rs`）が Python 原本の**同一メッセージ重複排除（dedup）を欠いている**ことが判明した。Python は同一 message を1コピーだけ格納し後続エントリはオフセット参照する（3-of-4 mint トランザクションが実クラスタの 1,232 バイト上限に収まるための仕様）。フェーズ1のフィクスチャはメッセージが相異なるエントリのみで構成されていたため 13/13 の範囲では検出できなかった。

- 修正済み：Rust 実装を Python と同一の dedup 方式に変更。mint トランザクションが Python と**バイト単位で完全一致**するようになった。
- 修正後もフェーズ1テスト 13/13 は維持（回帰なし）。
- 進捗正本側の「13/13 確認済み」という記述は、この dedup ケースを含まない範囲での確認だった点に留意されたい。

## 4. 未検証のまま残る範囲（正直な記録）

1. **フェーズ4（D層・送信系ツール）は未移植のまま凍結**。対象：`solana/wfyx-bridge/client/relayer.py`、`near/wfyx-bridge/client/relayer.py`、両 `live_roundtrip.py`、`deploy_program.py`、`deploy_contract.py`。理由：計画正本が定める着手ゲート **G1（Solana 実ラウンドトリップ完了）・G2（NEAR 実ラウンドトリップ完了）・G3（計画 §9 の設計判断）** がいずれも未達であり、計画は「ゲート未達の間は骨組みすら作らない」と明記しているため、計画どおり凍結を維持した。今回の完了は「計画が現時点で着手を許可する範囲（フェーズ0–3 ＋ A層残り）の完了」である。なお両 RPC クライアントの送信メソッド（`send_transaction` / `broadcast_tx_commit` 等）自体はフェーズ2のクライアント面として移植済みで、呼び出し側（relayer）の移植が残っている。
2. **PQ 署名（ML-DSA-65 / SLH-DSA-SHA2-128s）の sign / verify は未移植**（fail-closed：明示エラー／Unsupported を返す）。`address()` は純粋なハッシュ計算のため完全移植しパリティ確認済み。付記：参照 Python 環境でも OpenSSL が ML-DSA-65 非対応で鍵生成・署名が実行時エラーになることを 2026-11-29 に実測した（`Error initializing ML-DSA-65 context ... Algorithm (ML-DSA-65 : 0) unsupported`）。つまり現在の参照環境では PQ 署名は Python 側でも動作しておらず、実質的な乖離はエラーの出方のみ。NEAR native attestation の PQ バリデータ経路も同じ境界に含まれる。
3. **HTTPS トランスポート（rustls）の実接続は未検証**。スタブ応答とループバック HTTP では検証済みだが、実 TLS ハンドシェイク・実 RPC エンドポイント（Solana devnet / NEAR testnet）の応答形状は、実送信を伴うため本作業の範囲外（＝上記 G1/G2 で検証されるべき範囲）。
4. **HTTP エラー時のエラーメッセージ末尾**：Python は urllib の `HTTP Error 500: Internal Server Error` をラップするのに対し、Rust トランスポートは `HTTP status 500` を返す。接頭辞（`Solana RPC transport failure: HTTP ` 等）までは一致させ、末尾の自由文言は意図的に相違として記録する。
5. **`verify_chain`（コンセンサス再生）は注入方式**：`bridge_receipt_lab` の検証では、Python 側で実チェーンに対して `verify_chain == True` を確認した記録を述語として渡した。レシート生成・コミットメント照合・リプレイ検出など同モジュールの他の全ロジックは実チェーン fixture で検証済み。
6. **Python の例外型に依存する細部**：非 JSON 応答時の `JSONDecodeError` 等は CPython のメッセージ形式を近似再現した（フィクスチャ範囲では一致）。`bytes.fromhex` の空白許容など、フィクスチャ範囲外の極端な入力では Python と異なる場合がある。
7. **モックの簡略化は Python 原本由来のものをそのまま引き継ぐ**：Solana モックの「失敗時ロールバックなし」、NEAR モックの「ガス無計量・receipt/promise 無再現」等は原本の仕様として忠実に再現したもので、実クラスタとの等価を主張しない。

## 5. 既知の意図的微差

- NEAR `validate_account_id`：CPython の `$` アンカー都合で Python が受理する末尾改行（`"ab\n"`）を Rust は拒否する（フェーズ1から記録済みの既知相違）。
- Python の `bridge.py::apply_bridge` 等チェーン状態そのものの適用ロジックはチェーン側コードであり本クレートの範囲外。コーディネータは状態を読み取りビュー（`ChainStateView`）経由で参照する設計とした（Python が state dict を読む箇所と1対1対応）。

## 6. 残課題

1. フェーズ4（D層）は G1/G2/G3 の充足後に、別途オーナー判断で着手する（実送信を伴うため本報告の範囲外）。
2. フェーズ5（ラボ shell スクリプト群）は計画どおり後日判断。
3. 本番 VPS への配置は未実施（別途オーナー判断）。
4. `stage4-deploy/resident-fortress` ツリーの整合問題には本作業では触れていない（再デプロイ判断と一体の別件という指示どおり）。

## 7. 成果物

- クレート: `~/workspace/fortyx/rust-port/bridge-tools/`（`src/*.rs` 21 モジュール ＋ `src/bin/bridge-watch.rs`）
- フィクスチャ生成器: `~/workspace/fortyx/rust-port/bridge-tools/tools/gen_fixtures2.py`
- フィクスチャ: `~/workspace/fortyx/rust-port/bridge-tools/tests/fixtures/parity2.json`
- パリティテスト: `~/workspace/fortyx/rust-port/bridge-tools/tests/parity2.rs`（12 テスト）
- 再実行: `cd ~/workspace/fortyx/rust-port/bridge-tools && cargo test --offline`（13 ＋ 12 テスト全通過）
