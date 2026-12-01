# Solana ブリッジ 本番化報告書 — 2026-11-30

- 実施日: 2026-11-30（オーナー指示 2026-11-30 07:42 JST「ニアは後回しでブリッジできるところまで本番にいれて」）
- 範囲: Solana レグのみ。**NEAR には一切触れていない**（ゲート G2 は後回しのまま維持）。
- 絶対条件の遵守: mainnet・実資金は不使用（Solana devnet のテスト SOL のみ）。常駐バリデータ・チェーン設定の変更なし、`fortyx-*` の再起動なし。秘密鍵の値は報告・ログに残していない（鍵は配置先で 0600 管理、公開鍵と tx 署名のみ記録）。

## 結論（要約）

| 対象 | 状態 |
|---|---|
| Solana 側プログラム／config | **本番形で稼働**。config のアテスター集合を、喪失した一時的鍵から**永続的な本番鍵セット（3-of-4）へローテーション完了**（§3 Run A） |
| Rust フェーズ4ツール（relayer／deployer／CLI） | **移植完了・本番配置・実往復で実証**（§2、§3 Run B） |
| Solana devnet 実往復（Rust ツール） | **完走**。mint→二重ミント拒否→burn→検証→release、残高整合・供給 0 復帰まで確認（§3 Run B） |
| 常駐チェーン側の接続 | **ロック手前で停止**。ブリッジ用デモ口座の作成とフォセット資金入れ（10 FYX、height 18 で確定）までは実チェーンで完了。`bridge_lock` の投入は、公開リレーの種別許可リスト（防御設計）と常駐側 attestation 経路の不在により**既存の正規経路では不可能**と実測で確定（§3 Run C、§5） |
| 公開 UI からのブリッジ開始 | **有効化していない**。必要な防御変更と attestation 経路が前提のため、不足物を明記して停止（§4） |

## 1. 調査結果（実施前に実物で再確認した現況）

### 1.1 公開ダッシュボードのブリッジ画面
- 実サイトのブリッジ画面は「開発ネット内（FORTYX⇔EVMサブ台帳）の実送金は実装済み。**外部チェーンとの資産ブリッジは未提供**」と明示する説明画面のみで、外部ブリッジの開始 UI・入力欄・送信ボタンは存在しない（稼働中フロントの文言を実測確認）。
- 公開プロキシの書き込み許可ルートは `POST /api/transactions/submit`（ブラウザ署名 tx のみ）、`POST /api/faucet/claim`、`POST /api/ai/chat` のみ。ブリッジ専用ルートはない。
- Explorer の `GET /api/bridge` は常駐チェーンの**内部ブリッジ**（native FYX ⇔ EVM サブ台帳 913702）の状態表示で、レスポンス自身が `"no real assets, no external chain"` と明記している。実施前: height 16、escrow 0、locks 0。

### 1.2 常駐チェーンのブリッジ機構
- 常駐 Rust コアは `bridge_lock / bridge_mint / bridge_burn / bridge_release` の状態機械を持つ（`fortress-core/src/bridge.rs` の `apply_bridge`）。遷移は lock→mint→burn→release の順序固定で、**mint と release にはレジストリ登録メンバーの閾値 attestation が必須**（`check_attestations`、quorum = min_quorum(4) = 3）。
- レジストリは常駐バリデータ 4 件、全て **ML-DSA-65**。attestation を生成するコンポーネント（ノード側・ダッシュボード側・運用ツール側）はコードベースのどこにも存在しない。内部ブリッジも未使用（locks_total 0 はこの帰結）。
- 投入経路の制約（Run C で実測、§3）: 公開リレー `DevnetGateway.submit` はブラウザ tx の種別許可リスト（transfer／stake 系 9 種のみ、**ブリッジ種別は全て不許可**）を持ち、これは稼働中の Rust バックエンドにも同一実装されている。

### 1.3 Solana devnet の現況（実施前）
- プログラム `D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD` デプロイ済み。config `HjwhpEgXJEEZJBuGWNKKEm2urJ6LEPmuzQZh4aj2FPZp`（authority = payer、mint `JCZ2XyN5VCgZUdeTU6yvyMoVaYrhY24YRFfGr5X8oYv6`、threshold 3）。
- **config のアテスター 4 鍵は 2026-11-29 Run 2 のプロセス内一時的鍵のまま（秘密鍵は喪失）**。このままでは将来の mint は誰にも実行できない状態だった。
- payer `3MrmGJBxWnxi58jBeoezMhoSu79VH67qJsrtrFaqpw2D` 残高 1,840,052,360 lamports、wFYX 供給 0（前回往復の最終状態と一致）。

### 1.4 ツール側の現況
- 配置済み Rust クレート v0.2.0 はコーディネータ・RPC・モックまでで、送信系（relayer／deploy／roundtrip）は未移植（フェーズ4凍結中）だった。
- VPS 本番 app ツリーの Python は正本 `app-v182-src` と乖離（配置報告の記録どおり）。特に **Python ゲートウェイは現在の常駐チェーンを再生検証できない**ことを Run C で実測した（§3 Run C、履歴ブロック再生時に `invalid signature` で停止）。稼働中の書き込み経路は Rust バックエンド内部にのみ存在する。

## 2. Solana 側フェーズ4の移植（実施内容）

クレート `fortress-bridge-tools` を **v0.3.0** に更新（`~/workspace/fortyx/rust-port/bridge-tools/`）。

| Python 原本 | Rust | 内容 |
|---|---|---|
| `solana/wfyx-bridge/client/relayer.py` | `src/solana_relayer.rs` | `load_keypair`（CLI JSON 鍵ファイル検証付き読み込み）、`setup_bridge`、`ensure_ata`、`relay_mint`、`relay_burn`。加えて運用ヘルパー `update_attesters`（命令ビルダーは既存移植、駆動部を新規）と `live_roundtrip.py` の `wait_status`／`token_amount` |
| `solana/wfyx-bridge/client/deploy_program.py` | `src/solana_deploy.rs` | BPF ローダー命令ビルダー（InitializeBuffer／Write／Deploy）と、状態ファイルによる再開可能デプロイドライバ（再開時のオンチェーン照合・ペーシング・save ポイントまで原典どおり）。2026-11-29 の実バグ修正（Write の u64 長、Deploy のアカウント順序と事前作成）を含む形で移植 |
| （運用 CLI として新設） | `src/bin/solana-bridge.rs` | サブコマンド: gen-keypair／pubkey／config／balance／token-amount／setup／update-attesters／deploy／mint／burn／verify-burn。mint 系は実行前に**オンチェーン config のアテスター集合との照合**（提供鍵が集合の部分集合で閾値以上あること）を行い、不一致なら送信しない |

### パリティ検証（`tests/parity3.rs`、生成器 `tools/gen_fixtures3.py`）
Python 原本から生成したフィクスチャと全件バイト比較し **4/4 合格**：
- `load_keypair`: 正常系＋2 つの異常系（エラー文字列まで一致）
- `setup_bridge`＋`relay_mint`＋`relay_burn`: モッククラスタ上で setup→mint（ATA 作成含む）→burn の**全送信 tx がバイト一致**、署名・ATA 残高も一致
- `update_attesters`: 固定ブロックハッシュでの tx バイト一致
- デプロイドライバ: 新規デプロイ全 6 tx（作成／初期化／書込み×3／デプロイ）がバイト一致、再開時は残り書込みのみ送信、オンチェーン乖離時は Python と同一のエラー文で送信前に中止

既存スイートも全通過（parity 13/13＋parity2 12/12＋parity3 4/4 = **29/29、回帰なし、警告ゼロ**）。

### 本番配置
- バイナリ `solana-bridge` → VPS `~/fortyx/bin-tools/solana-bridge`（SHA-256 `54ec61dcede427fe0fe24cb3ab93497c03cb01f77f9ab4d5b1a94c67239d083f`、配置先で照合済み）。
- クレートソース v0.3.0 → VPS `~/fortyx/app/rust-bridge-tools/`（同期済み、`PLACEMENT.md` に追補）。
- 運用基盤を新設: `~/fortyx/bridge-service/`（`keys/` 0700・鍵ファイル 0600、`state/`、`lab/`）。**新規の常駐プロセスは追加していない**（ツールはオンデマンド実行）。既存プロセスの再起動なし。
- 副次的な実証: これまで未検証だった **Rust トランスポート（rustls）の実 HTTPS 接続が、VPS から devnet RPC に対して正常動作**することを本作業で確認した（config 読み取り・全送信がこの経路）。

## 3. 実往復の証跡

### Run A — アテスター集合の本番化（Solana config ローテーション）
- ブリッジサービス用に Ed25519 アテスター鍵 4 件を VPS 上で新規生成（`bridge-service/keys/attester0..3.json`、0600。秘密鍵は VPS 外に出していない）。
  - 公開鍵: `3X2i6hiktuvAQtpd6LKFW9egSsWPgySRBzUg9fgA6nvM` / `5b6zQahfcWN1WjUK3j2HupbWsHruxMWvL9zDustvtGy3` / `C6dj4bzsganmHg1n4rKvxkioaiNK4f6MVb8Xwco5uuuK` / `AVPwabMJaDLC3h6Xx96yheraeRfthP45r9RL2uR7P5m8`
- Rust CLI `update-attesters`（payer 署名）で config を更新: tx **`iy5Wub48Uq5k5GtWP2nxi1bXdVEeUxhosoa2NvtXmgywgB2TFUdrs4myfLBJTRcDadwCKgESRFJZ53DvzL87pe9`**
- 読み戻し検証: threshold 3 のまま、新集合 4 鍵に置換、authority（payer）・mint は不変。payer 手数料 5,000 lamports。

### Run B — Rust ツールでの実往復（Solana devnet、400 wFYX）
FORTYX 側は正本参照チェーン（`app-v182-src`、VPS `~/fortyx/bridge-lab/` に md5 照合のうえ配置）をプロセス内で駆動し、**バリデータ集合 = Run A の本番アテスター集合**とした（前回 2026-11-29 の一時的鍵構成との決定的な違い）。Solana 側の送信は**全て Rust CLI** が実行。ハーネス: `~/fortyx/bridge-service/lab/run_roundtrip_rust.py`、記録: `~/fortyx/bridge-service/state/runB-report.json`。

| ステップ | 結果 |
|---|---|
| FORTYX ロック＋内部 mint | lock_id `a96b0116025b798eb0efcdb23e28d3de4568b2b4601d38963a9d5e65a4393b2d`、escrow 400、status minted（genesis `7078b21c…` はこのラボチェーンのもの） |
| Solana mint（Rust） | tx **`xs8cKp8mP44HHWFPTRVYhC4wBaZXLTR6QCCS9wnUr29kYYCTEx7wKvEZ4ZwJEV4s1BnY5Q1LinzicTZU4tJ3w5D`**、ATA `23241gcC9Df49wK8tRGSfGRPJ9LuwMpoqZciz4ethgCV` 残高 **400** |
| **二重ミント試行（Rust で同一 mint を再送）** | **拒否を確認**。終了コード 1、オンチェーンエラー `AccountAlreadyInitialized`（処理済みロック PDA が既存）。ATA 残高は 400 のまま不変 |
| Solana burn（Rust） | tx **`3cu3qC3H9qytACbYwHDTt9ozdhKPz93hmD6fYsknZn7frg1nEZtucQDSbkzzXxVcB8FdZcjqeRPd6qL3mrc9iXu6`**、ATA 残高 **0** |
| burn 検証（Rust） | バーンパッケージ（burner `5BvDUrhBPhF1SupuAY6nvMP5ozNq8nk95Uz1ufFHy7Hq`、amount 400、owner 一致）が **Python コーディネータの検証結果と完全一致**（相互照合） |
| FORTYX 内部 burn＋release | status **released**、escrow **0**、owner 残高 9,998（10,000 − 手数料 1×2）、`verify_chain` 通過 |
| 残高整合 | payer 1,840,047,360 → 1,838,970,720（−1,076,640、手数料＋rent 実測）、user 48,608,160 → 47,216,320（−1,391,840）、**wFYX 供給は 0 に復帰** |

### Run C — 常駐チェーンへの接続（ロック手前まで到達、投入は防御で停止）
1. ブリッジ用デモ口座を作成（DEMO Ed25519、チェーン対応形式）: `fort14ee0c16b9b181cb1090e6c70afd3a771238780a3`（鍵は `bridge-service/keys/resident-demo-wallet.json` に 0600 で保管）。
2. **公開フォセットで 10 FYX を資金入れ — 常駐チェーンで確定**: tx `1bcc54bcc4d9c514aa08c2034d81db89e0045212ad6e46b1c41edfd0cb99be6b`、**height 18**（チェーンは 16→18 に進行）。口座残高 10、nonce 0 を確認。
3. `bridge_lock`（5 FYX、宛先 = Solana ゲートウェイ）の投入を試行し、2 経路とも実測で停止:
   - 公開 submit ルート → **400 `web relay accepts only allowlisted native FYX operations`**（§1.2 の種別許可リスト。ブリッジ種別は設計上不許可）。
   - 運用系の Python ゲートウェイ経由 → チェーン読み取り段階で**履歴再生が `invalid signature` で失敗**（§1.4。本番 Python ツリーは現在の常駐チェーンを再生できず、書き込み経路として使用不能）。
4. 結果: ロックは投入されていない（escrow 0、locks 0 のまま）。デモ口座の 10 FYX は未使用で残存し、投入経路が用意されれば即ロック可能な状態。想定 lock_id（nonce 1）: `fdb411a53c90404a2e00d47356b350964d6dba07fe67ffc6fb6c350b715089e8`。
5. なお、仮にロックが存在しても、現行コーディネータは status が `minted` でないロックへの Solana mint を**設計どおり拒否**する（内部 mint には §1.2 のバリデータ attestation が必要）。この安全ゲートは回避していない。

## 4. 公開 UI の接続状態

**有効化していない。** 現状のブリッジ画面は説明表示のみ（§1.1）で、利用者が Solana ブリッジを開始できる形にはなっていない。接続には以下の全てが前提となり、いずれも本作業の権限範囲（防御変更なし・サービス変更なし）を超えるため、実施せず不足物をここに明記する：

1. **常駐側 attestation 経路**（最重要）: `bridge_mint`／`bridge_release` に必要なバリデータ（ML-DSA）の attestation を生成する正規コンポーネントが存在しない。これがない限り、UI 以前に往復そのものが常駐チェーンでは完走しない。ノード側の署名機能追加か、ガバナンス束縛されたブリッジ鍵のレジストリ登録という**設計判断（旧 G3 の中核）**が必要。
2. **投入経路**: ブリッジ種別は公開リレーの許可リスト外。`bridge_lock` の追加は「送信者の自己資金をエスクローするだけ」という意味では比較的低リスクだが、公開書き込み面の防御変更であり、バックエンドの再ビルド・再配置とセットの**オーナー判断事項**。
3. **リレーサービス**: ロック検知→attestation 収集→Solana 送信を行う常駐リレーと、利用者の intent 提出フロー（Solana 宛先の指定と署名）が未設計。今回配置した CLI は運用者向けで、公開 UI の裏側にそのまま置ける形ではない。

## 5. 残課題（NEAR を除く）

1. **常駐チェーン往復の完走には attestation 経路の設計判断が必須**（§4-1）。これが決まれば、Run C のデモ口座（資金入れ済み）からロック→（内部 mint）→Solana mint→burn→release の常駐往復を、今回配置した Rust リレーでそのまま駆動できる。
2. **投入経路の判断**（§4-2）: 許可リストへの `bridge_lock` 追加の可否。追加する場合も mint／release は attestation 必須のため公開面のリスクは限定的だが、判断はオーナーに属する。
3. **本番 Python ツリーの陳腐化**: 本番 app ツリーの Python は常駐チェーンを再生検証できず（§1.4）、`solana_bridge.py` も dedup 修正前の旧版のまま。運用系が Python に触れる場面（障害対応等）では正本 `app-v182-src` を使うこと。再デプロイ判断と一体の別件として従来どおり分離する。
4. **自動返金パスの欠落**（旧 §9 から継続）: ロック後に Solana 側が失敗した場合の自動返金は未設計。現行はロックが残り続ける fail-stop 形で、資金はエスクローに保全される（消失はしない）が、解消は attestation 経路の実装待ち。
5. **アテスター鍵の運用**: ローテーション手順は Run A で実証済み（authority = payer の署名のみ）。鍵のバックアップ／継承方針（サービス鍵一式の保管ポリシー）は未定。紛失時は config が再び凍結するため、保管ポリシーの策定を推奨する。
6. **プログラムのアップグレード権限ポリシー**（旧 §9 から継続）: BPF アップグレード可能ローダーのまま。凍結（immutable 化）するか authority をどう持つかは未判断。
7. 細部: Rust トランスポートの HTTP エラー文言は Python と末尾が異なる（従来からの既知微差、接頭辞は一致）。`wait_status` の失敗時メッセージも JSON 形式で出す点が Python の dict 表記と異なる（いずれもエラーパスの文言のみで、tx バイト・判定には影響しない）。

## 6. 変更・配置の一覧（ロールバック用）

- VPS 追加: `~/fortyx/bin-tools/solana-bridge`、`~/fortyx/bridge-service/`（keys／state／lab）、`~/fortyx/bridge-lab/`（正本 Python ツリー＋クライアント、`bridge-service/lab/` のハーネス群）。
- VPS 更新: `~/fortyx/app/rust-bridge-tools/`（v0.2.0 → v0.3.0、追加・上書きはクレート内のみ）、同 `PLACEMENT.md` 追補。
- Solana devnet 変更: config のアテスター集合ローテーション（Run A tx）、Run B の mint／burn（供給は 0 に復帰、burn record と processed-lock PDA がロック単位で残存）。
- 常駐チェーン変更: フォセット請求 1 件（height 18、デモ口座 +10 FYX）のみ。バリデータ・チェーン設定・既存ファイルの変更なし、再起動なし。
- ロールバック: Solana 側は `update-attesters` で旧集合に戻すことが技術的には可能だが、旧鍵は喪失しているため戻す意味はない。VPS 側は追加ファイルの削除で原状に戻る。常駐チェーンのフォセット請求は通常 tx であり巻き戻し対象ではない。
