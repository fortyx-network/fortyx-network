# Rust コア変換 ステージ2+3 実施報告（2026-11-17）

対象: `rust/fortress-node`（新規クレート）+ `rust/fortress-core` 拡張。
Python 実装は一切変更していない（ワイヤプロトコル = 現行 Python が仕様）。

## 結論（ゲート結果）

| ゲート | 結果 |
|---|---|
| 混合 devnet（Python×2 + Rust×2、Ed25519、mTLS） | ✅ 5ブロック確定、全4ノードで height/latest_hash/state 完全一致 |
| リーダー kill 活性（混合） | ✅ リーダー（Python ノード）を kill → round change（bft_round ≥ 1）で次ブロック確定、再起動＋`/sync` で追随し全ノード一致 |
| 混合 devnet（ML-DSA-65、Python/Rust 交互） | ✅ 3ブロック確定、全ノード一致。**プロトコル上のブロッカーなし** |
| フル Rust devnet（4ノード）+ Python リプレイ | ✅ Rust CLI で 3ブロック確定。生成チェーンを Python `verify_chain` が受理（state root 一致） |
| Shadow モード（Python devnet を Rust が追随） | ✅ 3ブロック全てで state_root == Python の state_root、tip 一致 |
| Python pytest | ✅ **642 passed / 0 failed / 1 skipped**（新規ゲートテスト3件含む） |
| cargo test | ✅ engine 68 / revm 3 / stark 18 / core 4 / **node 5（新規）** |
| ステージ1 differential | ✅ **339 checks / 0 failures**（不変） |

## TPS（repo の sustained bench プロトコル: 10秒・40tx/ブロック・mTLS・同一マシン）

| 構成 | confirmed TPS（中央値） | p50 |
|---|---|---|
| Python 4ノード（同日再測） | 376（既存基準 388） | ~98 ms |
| **フル Rust（Ed25519）** | **428**（416/428/428、保存 run 444） | ~90 ms |
| Python 4ノード（ML-DSA-65、同日） | 24 | ~776 ms |
| **フル Rust（ML-DSA-65）** | **96** | ~273 ms |

- Ed25519 で Python 比 +14%、ML-DSA では **4.0 倍**。ML-DSA の差は署名/検証の実装差（Rust ml-dsa クレート vs Python 経路）が支配的。
- ステージ別（フル Rust Ed25519、1ブロック平均）: leader_and_votes ~5.5 ms、proposal_and_auth ~7 ms、verified_peer_sync ~5 ms、peer_validation_and_commit ~2.7 ms、local_block_validation ~1.4 ms。
- ⚠️ サンドボックス注意: 共有 1.5 vCPU 環境の絶対値であり、本番性能の主張ではない。また bench home を workspace FS 上に置くと fsync 1回 ~20–40 ms が支配的になり両実装とも大幅に低下する（Python の repo bench も /tmp を使用。本測定も /tmp で統一）。

## 実装内容

### `rust/fortress-node`（バイナリ `fortress-node`、約5,100行）
- **node.rs**: バリデータノード本体。Python `network.py` の全ピアエンドポイント（`/chain`、`/chain/summary`、`/chain/blocks`、`/vote`、`/propose`、`/commit`、`/bft/propose`、`/bft/prevote`、`/bft/precommit`、`/bft/timeout`、`/sync`、`/submit`、`/submit/batch`）を実装。pre-vote の bft.json/locks.json fsync を署名返却前に実施（Python と同じ耐久性規則）。valid-round ロック解放は timeout 単独では行わない（Tendermint 式、Python と同一条件）。
- **coordinator.rs**: `finalize` / `finalize_bft` / `resume` の移植。Team P の票ステージ意味論（増分票蓄積、無効票で quorum を汚染しない、leader prevote の piggyback、軽量 precommit 形式 `{genesis_hash,height,round,block_hash,prevotes}` + full 形式リトライ）を再現。pending.json ジャーナルと resume 復旧も同一。
- **http.rs / tls.rs**: HTTP/1.1 keep-alive + 接続プール、rustls による mTLS（Python transport.py と同一の証明書体系: インメモリ EC P-256 CA、SAN = localhost/127.0.0.1 + ピア IP）。エラー文字列・再試行規則（再利用接続の失敗時のみ1回）まで Python と一致させた。
- **sjson.rs**: Python の strict JSON デコーダ（重複キー禁止・float 禁止・制限値）の移植。
- **guard.rs / admission.rs**: net_guard（IP 毎レート/接続数/深さ）と admission 事前チェック（安い検査を署名検証より先に、という順序とメッセージ）を移植。
- **wallet.rs**: 平文キーレコードのみ対応（下記ギャップ参照）。Ed25519 / ML-DSA-65 生成。
- **shadow.rs**: 読み取り専用追随モード。Python チェーンをブロック毎に取り込み state_root を照合。
- **bench.rs**: sustained bench の移植。
- CLI: `init / serve / send / sync / resume / status / shadow / bench`（Python CLI と同じ home 形式を読み書きする）。

### `rust/fortress-core` 拡張
- **store.rs**（新規）: sqlite KV ストアの書き込み側（WAL/FULL、ブロック単位の state-diff 追記、chain.json との相互運用）。Python が書いた home を Rust が開き、逆も可能。
- **bft.rs**: leader_index 等の補助。
- 性能のみの変更（意味論不変、differential 339/0 で証明）: 署名検証の陽性 LRU キャッシュ（Python の bounded cache と同じ）、proposal メモ化（Python の object-identity メモに対応）。

## 途中で見つけて直した不具合

1. **sjson の O(n²) パース（最重要）**: 文字列パースが1文字ごとに残り入力全体の UTF-8 検証を行っていた。500 KB の ML-DSA propose が 5 秒超過（Python クライアントのタイムアウト）したのはこのため。修正後は ML-DSA ベンチが完走。Ed25519 の TPS も 268 → 428 に改善した主因はこれ。
2. BFT proposer_auth の署名対象ドメイン取り違え（leader-request ペイロードではなく `FORTRESS/BFT-PROPOSER/V1` + signed fields が正）。
3. クライアント応答上限: Python `request()` のデフォルトは MAX_REQUEST ではなく MAX_CHAIN_SYNC（8 MB）。ML-DSA の履歴ページ（8ブロック ≈ 3.8 MB）で超過していたため Python に合わせて修正。
4. genesis の扱い: 永続化形式にのみ `origin` が付く（make_genesis の返値には無い）等、Python の意味論を再読して複数箇所を修正。

## 切替ランブック（Python → Rust、1台ずつ）

前提: 混合 devnet がゲート合格済みであり、chain home 形式（chain.json + sqlite KV + bft.json）は両実装で共通。

1. 対象バリデータの Python ノードを停止する。
2. **同じ home** で `fortress-node serve --home <home> --node <index>` を起動する（鍵・bft 状態・チェーンはそのまま引き継がれる）。
3. `/chain/summary` が他ノードと一致すること、次ブロックの確定に参加することを確認する。
4. 安定を確認してから次のバリデータを同様に置き換える（1台ずつ、Route-B 式）。
5. **ロールバック**: Rust ノードを止め、同じ home で Python ノードを再起動するだけ。フォーマット変換は不要（本報告のゲートテストが往復互換を実証）。

注意:
- 落ちた/遅れたノードの追随はプロトコル標準の `/sync`（CLI `sync --from-port/--to-port`）で行う。親ブロックを持たないノードは commit できないのが Python プロトコル自体の仕様。
- Vault 暗号化鍵のバリデータは、まず Python 側で平文レコード化するか、下記ギャップ解消まで Python のままにする。

## 残ギャップ（正直な一覧）

1. **Vault 暗号化されたバリデータ鍵は fortress-node で開けない**（Python の対話的 getpass 解錠は非対話プロセスでは使えない）。平文レコード（+ `FORTYX_ALLOW_PLAINTEXT_KEYS=1` の非 loopback 運用）前提。これは Python 側も同じ制約を抱える。
2. **SLH-DSA の署名は Rust 未対応**（検証のみ、ステージ1からの継続事項）。
3. **evm_raw_transfer は Python のみ**（ステージ1 §8 の除外事項、変更なし）。
4. 実機マルチホスト（非 loopback）での混合 devnet は未検証。本検証は loopback + mTLS のみ。マルチホスト BFT 自体がマシン不足で未実施なのは従来どおり。
5. TPS は 1.5 共有 vCPU サンドボックスでの相対比較値。実機での再測が必要。
6. fortress-node の単体テストは 5 件（sjson strictness / guard / admission）。カバレッジ拡充は今後の課題（統合ゲートは pytest 側 3 件が担う）。

## 成果物

- コード: `rust/fortress-node/`（新規）、`rust/fortress-core/src/store.rs` ほか拡張
- ゲートテスト: `tests/test_rust_node_stage2_20261117.py`（3件）
- ベンチ結果: `~/workspace/fortyx/work/bench-rust-ed-result.json` / `bench-rust-mldsa-result.json`

## 追補（2026-11-17）: Vault 暗号化バリデータ鍵の解錠対応 — 残ギャップ 1 を解消

ステージ2/3 完了時点の残ギャップ 1（Vault 暗号化鍵を fortress-node で開けない）を解消した。Python 側の形式・コードは一切変更していない（Rust が Python に合わせた）。

### 対応した形式（`fortress/vault.py`、`fortress-scrypt-aes256gcm-v1`）

ノード鍵の暗号化はブラウザウォレットの Vault（PBKDF2）とは別物で、以下の仕様:

- ファイル: canonical JSON、0600。トップレベルキーは `{algorithm, public_key, address, vault}` の正確な集合で、`vault = {format, salt, nonce, ciphertext}`（値はすべて hex 文字列）。
- KDF: **scrypt**、N=2^15、r=8、p=1、出力 32 バイト、salt は 16 バイト。パスフレーズは 12 UTF-8 バイト未満を拒否（Python `_kdf` の規則どおり）。
- 暗号: **AES-256-GCM**、nonce 12 バイト、AAD = `FORTRESS-DEVNET/WALLET-VAULT/V1`、ciphertext は CT‖タグ（16 バイト）の連結。長さゲート（16 < len < 100,000）も Python と同一。
- 平文: `{algorithm, public_key, private_key, address}` の canonical JSON。
- 解錠時の検証も Python `unlock` + `_assert_keypair` と 1 対 1 に対応: キー集合の厳密一致、format 識別子、復号後の identity 一致（algorithm/public_key/address が外側と一致）、アドレス再導出の一致、チャレンジ `FORTRESS/DEVNET/VAULT/KEYPAIR-CHECK/V1\0` への署名＋検証。パスフレーズ違い・改竄は Python と同じ文言 `wrong passphrase or tampered wallet` で fail-closed する。
- 唯一の意図的な差分: SLH-DSA ウォレットは Rust に署名器がない（残ギャップ 2）ため、署名半分の自己検証は行わずアドレス導出の検証のみで解錠する（平文 SLH 鍵が従来から「読めるが署名できない」挙動だったことと整合）。

### 解錠方法（`wallet::load_wallet` = Python `load_signer` 相当）

1. 環境変数 `FORTYX_VALIDATOR_PASSPHRASE` が設定されていればそれを使う（無人起動・devnet 自動化用。Python は対話 getpass のみで環境変数を意図的に避けているため、秘匿性ではプロンプトが上位 — 使い分けは運用判断）。
2. なければ端末プロンプト（エコーなし、Python と同一の文言 `Enter passphrase for <path>: `）。
3. どちらも得られなければ明確なエラーで起動を拒否する（パイプやファイルからは読まない）。
4. パスフレーズ・導出鍵は使用後にゼロ化し、復号した鍵はメモリ内のみに保持。ログには一切出さない。コマンドライン引数でパスフレーズを受け取る方法は Python と同様に提供しない。
5. 新規コマンド `fortress-node verify-key <wallet.json>`（`python -m fortress.vault verify` 相当）: 解錠と鍵ペア自己検証を行い、address / algorithm / encrypted のみを JSON で表示する（秘密情報は出さない）。

切替ランブックへの影響: Vault 暗号化したバリデータも、そのまま同じ home で fortress-node に置き換え可能になった（平文化は不要）。

### テスト証跡

- Rust 単体テスト（`wallet.rs`、新規 7 件）: Ed25519 / ML-DSA-65 の解錠往復、パスフレーズ違い、短すぎるパスフレーズ、ciphertext 改竄、外側 address 改竄（identity mismatch）、平文ロード不変＋環境変数経由の解錠。fortress-node の cargo テストは合計 **12 件全合格**（従来の 5 件を含む）。
- 実装間クロスチェック `scripts/test_node_vault_crosscheck.py`: Python `vault.lock` で暗号化したウォレット（Ed25519 / ML-DSA-65、実行毎に生成する使い捨てパスフレーズ）を `fortress-node verify-key` が解錠し、アドレスが Python 側と一致すること、誤パスフレーズが拒否されることを確認 — **全件 PASS**。
- serve E2E（/tmp 上の使い捨て home）: `fortress-node init` の home の node0 鍵を Python `vault.lock` で暗号化に置換し、`fortress-node serve` が環境変数のパスフレーズで解錠して起動・`/status` 応答（genesis 一致、委員会チェック通過）することを確認。誤パスフレーズでは非ゼロ終了、パスフレーズ供給源なし（stdin=/dev/null）でもハングせず fail-closed することを確認。
- Python ファイルは無変更のため pytest 642 件への影響なし。
