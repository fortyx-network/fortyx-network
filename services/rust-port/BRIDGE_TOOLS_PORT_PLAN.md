# FORTYX ブリッジ オフチェーン道具（Python）の Rust 化 — 棚卸しと移植計画

- 作成日: 2026-11-29（JST）
- 種別: **調査・計画のみ。本書の範囲では実装・ビルド・デプロイ・テストネット送信は一切行っていない**
- 基準ツリー: `~/workspace/fortyx/app-v182-src/`（v1.8.2 系。2026-11-28 のブリッジ実走作業ツリー）
- 証拠資料: `~/workspace/fortyx/BRIDGE_LIVE_RUN_20261128.md`、実験場 `~/workspace/fortyx/work/solana-bridge-lab/`、`docs/SOLANA_BRIDGE_DESIGN_20261117.md`、`docs/NEAR_BRIDGE_20261117.md`（基準ツリー内）
- 鍵について: 本調査では秘密鍵等の**値は読んでいない**。存在・保管場所・ファイル権限の確認まで。

---

## 0. 結論（先に要点）

1. 移植対象の実体は **2 本の巨大ライブラリ（`fortress/solana_bridge.py` 1,259 行 + `fortress/near_bridge.py` 1,473 行）と、各チェーン 3 本のクライアント（計 6 本・984 行）** が中心。依存は標準ライブラリ + `cryptography`（Ed25519）のみで、外部 SDK（solana-py / near-api 等）は使っていない。Rust 化の技術的難度は「クレート選定とバイト列パリティ」に集中し、フレームワーク依存の困難はない。
2. **今すぐ移植して意味があるのは全体の約 6 割**（純粋なワイヤ形式・符号化・アテスタ検証・読み取り専用 RPC・監視）。残り約 4 割（リレーヤー／往復／デプロイ等の「鍵を持って送信する道具」）は、**Python 版でテストネット往復が一度も完走していない現状では移植を急ぐべきでない**。未証明のフローを Rust に写すと、2026-11-28 に見つかった initialize バグのような「モックでは検出できない実地バグ」を移植側に固定化する危険がある。
3. 移植着手前の必須前提が 1 つある: **正本ツリーの一本化**。initialize 修正は `app-v182-src` にのみあり、ブリッジのテスト一式（Solana 9 件 / NEAR 16 件ほか）は `work/fortyx-v1.4-dev/tests/` にのみある。このままではパリティ検証の基準（どちらが正か）が定まらない（§5 ゲート G0）。
4. 名前が紛らわしい 2 件は本計画の対象外: `fortress/bridge.py` はオフチェーン道具ではなく**コンセンサス適用経路**（`core.py` から呼ばれる）、`fortress/native_bridge.py` はクロスチェーンブリッジではなく **FORTE VM の Rust ランナー接続**（既に Rust 側が実体）。§1.3 で切り分けた。

---

## 1. 棚卸し

### 1.1 対象ファイル（基準ツリー `app-v182-src/`、行数・バイト数は実測）

#### A. コアライブラリ（`fortress/` 配下、他モジュールから import される）

| ファイル | 行数 / B | 役割 | 叩く RPC | 鍵を扱うか |
|---|---|---|---|---|
| `fortress/solana_bridge.py` | 1,259 / 58,730 | Solana レグの全基盤: base58、PDA 導出（Ed25519 曲線判定を自前実装）、mint/release 二進メッセージ、アテスター集合（Ed25519 閾値）、legacy トランザクション直列化、命令ビルダ群（initialize/mint/burn/update_attesters、Ed25519 検証命令、System/ATA）、`SolanaRPC`、`SolanaBridgeCoordinator`、`MockSolanaRPC` | Solana JSON-RPC（`getAccountInfo` / `getLatestBlockhash` / `sendTransaction` / `getSignatureStatuses` / `getBalance` / `requestAirdrop` 等、urllib・HTTPS 前提＋loopback 例外） | **扱う**: `sign_intent` / `attest_message` はウォレット秘密鍵で署名、`build_transaction` は seed 写像（pubkey→32B seed）を受けて Ed25519 署名 |
| `fortress/near_bridge.py` | 1,473 / 68,808 | NEAR レグの全基盤: アカウント ID 文法、二進メッセージ（mint/release）、intent 署名、アテスター集合（ネイティブ鍵＋Ed25519 ブリッジ鍵の二重管理）、Borsh 直列化（NEAR トランザクション V0、near-primitives 0.31.1 準拠を明記）、`NearRPC`、`NearBridgeCoordinator`、`MockNearRPC`＋NEAR コントラクトの Python モデル | NEAR JSON-RPC（`status` / `view_account` / `call_function` / `view_access_key_nonce` / `broadcast_tx_commit` 等、urllib） | **扱う**: `sign_intent`、`attest_bridge(bridge_seed)`、`sign_transaction(seed)` — いずれも 32B seed を直接受ける |
| `fortress/bridge.py` | 192 / 9,819 | **（対象外・§1.3）** 内部チェーンのブリッジ適用ロジック: `lock_id_for`、`attestation_message`、`attest`、`apply_bridge`。`solana_bridge` / `near_bridge` の双方が `attest` と `lock_id_for` を import する | なし | ウォレット dict の秘密鍵で内部アテスタ署名（コンセンサス文脈） |
| `fortress/bridge_receipt_lab.py` | 60 / 3,285 | チェーン内包証明（Merkle inclusion）付きレシートの生成・検証。`network.py` から使用 | なし | 扱わない（純関数） |
| `fortress/external_bridge_watch.py` | 154 / 8,339 | Ethereum 観測専用ウォッチャー: **2 つの独立 RPC** で finalized ブロックのレシート／ログを突合（「2 RPC 一致はライトクライアントではない」と明記）、SQLite に観測を保存、CLI あり | Ethereum JSON-RPC ×2（HTTPS 必須、ホスト名相異を強制、メソッド allowlist、リダイレクト拒否、応答サイズ上限） | **扱わない**（読み取り専用。今回の棚卸しで最も安全な部類） |
| `fortress/interop.py` | 93 / — | watch-only のマルチチェーン要求スキーマ（アドレス検証等）。送信・決済は未実装と明記 | なし | 扱わない |
| `fortress/svm_transfer_lab.py` | 111 / — | Solana 風 System 転送の研究用モデル（実 Solana ワイヤ形式・RPC は対象外と明記） | なし | Ed25519 検証のみ（署名はしない） |
| `fortress/near_wasm_lab.py` | 43 / 2,224 | **（対象外）** NEAR Wasm を Node ランナーで試す実験道具。ブリッジ運用とは無関係 | なし | 扱わない |

#### B. クライアント／運用スクリプト（実行入口、`solana/wfyx-bridge/client/` と `near/wfyx-bridge/client/`）

| ファイル | 行数 / B | 役割 | 叩く RPC | 鍵を扱うか |
|---|---|---|---|---|
| `solana/.../client/relayer.py` | 164 / 7,545 | Solana リレーヤー: `load_keypair`（CLI 形式 JSON＝64B 配列）、`setup_bridge`（mint 作成＋initialize）、`ensure_ata`、`relay_mint` / `relay_burn` / `relay_release_steps`、CLI（mock 対応） | Solana（上記ライブラリ経由） | **扱う（中核）**: payer / mint の seed を保持して署名・送信 |
| `solana/.../client/live_roundtrip.py` | 176 / 7,482 | 往復 E2E ドライバ: FORTYX 側でロック→Solana mint→burn→FORTYX release を逐次実行し残高を assert。`--cluster local/devnet/mock` | Solana（local は `127.0.0.1:8899`、devnet は `https://api.devnet.solana.com`）＋プロセス内 FORTYX チェーン | **扱う**: payer / user / mint の鍵ファイル読込。プロセス内で FORTYX ウォレットも生成 |
| `solana/.../client/deploy_program.py` | 135 / 5,604 | SBF プログラムのペース制御デプロイヤ（850B × チャンク書込み、BPF Loader Upgradeable 経由）。単一スレッド RPC を詰まらせないための実装 | Solana | **扱う**: payer / program / buffer の鍵ファイル読込・署名 |
| `near/.../client/relayer.py` | 172 / 7,654 | NEAR リレーヤー: `load_near_key` / `save_near_key`（NEAR CLI 形式 JSON、`ed25519:` base58）、nonce 取得、汎用 `send_actions`、ストレージ登録、`relay_mint` / `relay_burn` / `relay_release_steps`、CLI | NEAR testnet（`https://rpc.testnet.near.org`） | **扱う（中核）**: 署名者 seed を保持。`save_near_key` は**鍵ファイルの書出し**も行う |
| `near/.../client/live_roundtrip.py` | 194 / 8,993 | NEAR 往復 E2E ドライバ（mock / testnet）。未デプロイならデプロイも実行 | NEAR testnet ＋プロセス内 FORTYX チェーン | **扱う**: creator / user / contract の鍵ファイル読込。mock 時は固定 seed（`0x11*32` 等、テスト専用） |
| `near/.../client/deploy_contract.py` | 143 / 6,320 | NEAR コントラクトデプロイ: サブアカウント作成（既定 5 NEAR 資金付け）、Wasm 配置、初期化（owner / attesters / threshold 設定） | NEAR testnet | **扱う**: creator 鍵で署名、contract 鍵を生成・保存 |

#### C. テスト（移植時のパリティ資産。`work/fortyx-v1.4-dev/tests/` にのみ存在し、基準ツリーには無い）

| ファイル | テスト関数数 | 内容 |
|---|---|---|
| `tests/test_solana_bridge_20261117.py` | 9 | モック E2E 往復、ワイヤ形式、命令アカウント列照合など（initialize 修正後 9/9 合格が 2026-11-28 に確認済み） |
| `tests/test_near_bridge_20261117.py` | 16 | モック E2E、Borsh、コントラクトモデルのチェック対応 |
| `tests/test_bridge_devnet_v240.py` | 3 | devnet 向け前提チェック系 |
| `tests/test_external_bridge_watch_v130.py` | 3 | ウォッチャーの 2 RPC 突合・拒否系 |
| `tests/test_native_bridge_v180.py` | — | 対象外（FORTE VM 側） |

#### D. オンチェーン側（既に Rust。本計画の対象外だが移植の「正解データ」になる）

| ファイル | 行数 | 備考 |
|---|---|---|
| `solana/wfyx-bridge/program/src/lib.rs` | 613 | SBF プログラム。オフチェーン命令ビルダ／アカウント列の照合相手 |
| `near/wfyx-bridge/contract/src/lib.rs` | 865 | NEAR コントラクト。二進メッセージ形式・検証チェックの照合相手 |

#### E. 実験場の非 Python 資産（移植対象の洗い出し漏れ防止）

- `~/workspace/fortyx/work/solana-bridge-lab/`: シェルスクリプト 3 本（`run-roundtrip-loop.sh`、`run-deploy-loop.sh`、`start-validator.sh`。バリデータ起動・スロット前進待ち・往復リトライの運用ノウハウが詰まっている）、Solana リリース一式（外部バイナリ）、台帳、ログ群。**Python ではないが「運用スクリプト」としては移植計画の対象に含める**（§3 フェーズ 5 で扱う。シェルのまま残す選択肢も可）。
- `~/workspace/fortyx/work/near-bridge-lab/keys/`: **空**（2026-11-28 時点の記録と一致を実物で再確認）。

### 1.2 鍵の保管実態（値には触れていない）

| 保管場所 | 中身（存在のみ確認） | 権限 |
|---|---|---|
| `work/solana-bridge-lab/keys/` | `payer.json` / `user.json` / `mint.json` / `program.json` / `buffer.json`（Solana CLI 形式、いずれも秘密側を含む） | `0600`（適切） |
| 同上 | `payer-account.json` / `user-account.json`（ジェネシス配置用アカウント定義） | `0660`（グループ読取可。秘密を含む形式なら要是正 — 中身の判定は値を見ない本調査では未実施。移植時の安全ゲートで確認事項とする） |
| `work/near-bridge-lab/keys/` | 空（creator / contract 鍵は未作成） | — |
| プロセス内 | 往復ドライバは FORTYX バリデータウォレットをプロセス内で生成し、`bridge_seed = private_key` としてアテスタ署名に使う。永続化されない実験構成 | — |

現行の鍵モデルは「平文 JSON ファイルを読み、seed をメモリ内のタプル／dict で引き回す」が全レグ共通。環境変数・ヴォールト・HSM 等の仕組みは**存在しない**。

### 1.3 対象外の切り分け（重要）

- `fortress/bridge.py`: `core.py:399` が `apply_bridge` を import する**コンセンサス経路**。「オフチェーン道具の Rust 化」ではなく、内部チェーン本体の Rust 化（コア移植）の管轄。本計画では**インターフェースとしてのみ**扱う（Coordinator がその意味論に依存する。§2）。
- `fortress/native_bridge.py`（204 行）: 名前は bridge だが FORTE ネイティブ VM の Rust ランナー（`forte_runner`）接続であり、クロスチェーンブリッジとは無関係。既に Rust が実体で Python は参照実装。対象外。
- `tools/forte-sdk/src/forte_lang/near.py`（131 行）: FORTE SDK 側の NEAR 連携モジュール。FORTE はオーナーの独自言語で別ロードマップ管轄のため対象外（ブリッジ道具と混ぜない）。

### 1.4 ツリーの重複について

同一ファイル群のコピーが `app-current-20261120/`、`stage4-check/`、`staging*/`、`verify*/` 等に多数存在する（本調査の走査で 20 ツリー超を確認）。**棚卸し・移植の対象は正本 1 ツリーのみ**とし、他はアーカイブ扱いとする。コピーごとに移植・検証するのは工数の無駄であり、版ずれの温床になる。

---

## 2. ブリッジ本体の未完了部分との依存関係の切り分け

### 2.1 本体の現状（2026-11-28 実走ログ＋本調査の再確認）

| レグ | 状態 |
|---|---|
| Solana ローカル | initialize のアカウント不足バグを発見し**作業ツリーでのみ修正済み**（`app-v182-src` と `v1.4-dev` の diff は当該 1 箇所のみであることを本調査で再確認）。モック E2E 9/9 合格。実バリデータ往復はサンドボックスのバリデータ不安定（スロット停滞・無言終了）で未完 |
| Solana devnet | RPC 到達 OK。payer 残高 0、`requestAirdrop` は HTTP 410 で恒久閉鎖。**Web faucet での人手資金調達が唯一の次手** |
| NEAR testnet | RPC 到達回復（2026-11-17 の egress ブロック解消）。Wasm ビルド済み。**資金付き作成者アカウントが無く**（keys 空）、Web faucet フローのみが調達手段 |
| 設計側の残課題（`docs/NEAR_BRIDGE_20261117.md` §9） | 自動返金パスの欠落、アテスター集合のローテーション／停止手順、Ed25519 ブリッジ鍵のガバナンス束縛、コントラクトのアップグレード権限ポリシー、リレーヤーのストレージ預託フロートとガス実測（`MINT_GAS=100 TGas` は見積り） |

つまり **「一度も実地で往復していない」ことが全レグ共通の未確定事項**であり、未確定の中心はコードではなく (a) 外部資金調達、(b) 実環境でのみ分かる挙動（ガス、確定待ち、失敗時リカバリ）、(c) 上記 §9 の設計判断、の 3 点。

### 2.2 道具ごとの依存分類

| 分類 | 対象 | 本体未完了との関係 | 移植判断 |
|---|---|---|---|
| **A: 純粋変換層** | `solana_bridge.py` / `near_bridge.py` のうち符号化・復号・検証の純関数群（base58、PDA、アカウント ID 文法、二進メッセージ組立／解釈、Borsh、legacy tx 直列化、命令ビルダ、config/burn record 復号、Ed25519 検証命令）＋ `bridge_receipt_lab.py` | オンチェーン Rust（program 613 行 / contract 865 行）が既に確定した照合相手。実地往復を待たずにバイト列パリティで正しさを固定できる | **今すぐ移植可。むしろ先行すべき** — 移植過程の照合がオンチェーン側との形式不一致（initialize バグ型）を炙り出す副次効果がある |
| **B: 読み取り系** | `SolanaRPC` / `NearRPC` の参照系メソッド、`external_bridge_watch.py` 全体、`interop.py` | RPC の応答形式は公開仕様＋既存モックで固定可能。実地確認は読み取りのみで安全（送信なし） | **今すぐ移植可**。ただし最終確認に実 RPC への読み取り接続が 1 回要る（資金不要） |
| **C: Coordinator** | `SolanaBridgeCoordinator` / `NearBridgeCoordinator`（各約 190〜260 行相当） | 内部チェーンの状態 dict と `bridge.py::apply_bridge` の意味論に密結合。内部チェーン本体の Rust 化の進み方（状態表現の確定）に引きずられる | **A の後に移植可だが、内部状態の Rust 表現が固まってから**。先行すると二度手間になりやすい |
| **D: 送信系（鍵＋送信）** | 両 `relayer.py`、両 `live_roundtrip.py`、両 `deploy_*.py`、RPC の送信系メソッド | 実地往復が未完＝**正解の挙動がまだ存在しない**。ガス実測・失敗リカバリ・§9 設計判断（返金パス等）が入るとフロー自体が変わり得る | **本体確定後に移植**。順序を誤ると「未証明フローの Rust 写し」が正本化する危険が最大の区分 |
| **E: テスト資産** | `MockSolanaRPC` / `MockNearRPC`＋NEAR コントラクト Python モデル、テスト 4 本（§1.1-C） | 本番道具ではなく検証基盤。Rust 側では「移植対象」ではなく「検証用フィクスチャ／ゴールデンベクタ生成器」として Python 版を**残す**のが正しい | 移植しない。**検証基盤として凍結保存**（§4） |

---

## 3. 移植計画

### 3.1 配置と構成（案）

- 置き場: `~/workspace/fortyx/rust-port/bridge-tools/`（既存の proxy / UI バックエンド移植と同じ `rust-port/` 配下に新設。既存クレートには混ぜない）。
- 構成: ライブラリクレート 1 本（`bridge-core`: A 層＋B 層＋C 層）＋薄い CLI バイナリ群（`bridge-watch`（B）、将来の `solana-relayer` / `near-relayer` / `bridge-roundtrip`（D））。D のバイナリはフェーズ 4 まで雛形も作らない（先行実装の誘惑を断つ）。
- 依存クレートの選定基準（フェーズ 0 で確定し、本書では候補提示まで）:
  - Ed25519: `ed25519-dalek`（署名の決定性＝RFC 8032 により Python `cryptography` とバイト一致が期待できる。これがパリティ検証の要）
  - base58: `bs58`、SHA-256: `sha2`、JSON: `serde_json`、HTTP: `reqwest`（blocking）または `ureq` — 現行 Python が urllib の素朴な同期実装であること、リダイレクト拒否・サイズ上限等の細かい制御が要ることから、**制御の見通しが良い方をフェーズ 0 の試作照合で決める**
  - 秘密情報のメモリ処理: `zeroize`。鍵ファイル解析は自前（形式が単純な JSON のため）
  - **Solana / NEAR の公式 Rust SDK は採用しない前提**で計画する: 現行 Python が SDK なしでワイヤ形式を自前実装しており、パリティの基準はその自前形式とオンチェーン Rust。重量級 SDK を入れると形式の主導権が移り、差分の切り分けが困難になる

### 3.2 フェーズと順序

| フェーズ | 内容 | 前提ゲート | 完了条件 |
|---|---|---|---|
| **0. 正本一本化と凍結** | initialize 修正とテスト一式を 1 ツリーに統合し、対象ファイル群の SHA-256 清單を固定。Python 版を「参照実装」として凍結宣言（以後の仕様変更は先に Python＋オンチェーン側で確定させる運用） | なし（即時可） | ハッシュ清單と、統合ツリーでモック E2E 全合格（Solana 9/9、NEAR 16/16 等）の記録 |
| **1. A 層（純粋変換）** | base58 / PDA / メッセージ / Borsh / tx 直列化 / 命令ビルダ / 復号群 / `bridge_receipt_lab` 相当 | G0 | ゴールデンベクタ全一致（§4.1）＋既存 Python テストの純関数部分を Rust テストへ写経し全合格 |
| **2. B 層（読み取り）** | 両 RPC の参照系、`external_bridge_watch` 相当（2 RPC 突合・HTTPS 強制・SQLite 観測保存を含む） | フェーズ 1 | 記録済み RPC 応答フィクスチャでの出力一致（§4.2）。実 RPC 読み取り確認は別途オーナー承認の上で 1 回 |
| **3. C 層（Coordinator）** | 両 Coordinator。内部チェーン状態の Rust 表現との接続 | フェーズ 1 ＋ 内部状態表現の確定（コア移植側の判断） | モック E2E シナリオ（ロック→アテスト→mint→burn→release の状態遷移列）の一致 |
| **4. D 層（送信系）** | 両 relayer / deploy / roundtrip | **G1（Solana 往復完走）かつ G2（NEAR 往復完走）かつ G3（§9 設計判断）** を全て満たすこと | Python 版との「同一入力→同一署名 tx バイト列」一致（Ed25519 は決定的なので完全一致が要求できる）＋テストネットでの Rust 版往復（これは実施時に改めてオーナー承認） |
| **5. 運用スクリプト** | 実験場シェル 3 本の扱いを決める（Rust CLI への吸収／シェル存続／引退） | フェーズ 4 | 往復の定常運用がどちらの形で回るかで判断。先行決定しない |

工数の目安感（実測行数比からの概算であり、約束ではない）: フェーズ 1 が全体の約半分、フェーズ 2 が約 2 割、フェーズ 3 が約 1.5 割、フェーズ 4 が約 1.5 割。ただしフェーズ 4 は前提ゲート待ち時間が支配的で、コード量では測れない。

### 3.3 やらないこと（スコープの固定）

- オンチェーン Rust（program / contract）の変更はしない。照合で不一致が出たら、直すのはオフチェーン側か、別途オーナー判断を仰ぐ。
- `bridge.py`（コンセンサス経路）と FORTE SDK は本計画に含めない（§1.3）。
- Python 版の削除はどのフェーズでも行わない。切替判断は移植完了後の別判断とし、ロールバック先として Python を保持する（proxy 移植時の前例と同じ）。

---

## 4. 検証方法（Python との出力一致）

既存の Rust 移植前例（公開プロキシ: パリティ 98/98 一致を経て切替／`rust-port/tools/parity.py`、`scripts/test_rust_python_differential*.py` 群）の流儀をそのまま適用する。

### 4.1 ゴールデンベクタ（フェーズ 1 の主検証）

- Python 参照実装から、入力→出力バイト列のベクタを機械生成する: base58 の往復、PDA 導出（seed 組合せ網羅＋bump 探索）、mint/release メッセージ組立と解釈の往復、Borsh（NEAR tx の各 Action 種別）、legacy tx の compile/build/parse、命令ビルダ全種（**アカウント列と順序を含む** — initialize バグの再発防止として最重要）、config/burn record 復号（実バイト列フィクスチャ）。
- Rust 側はベクタを読み、全件バイト一致を CI 的に再実行可能にする。1 件でも不一致があれば移植側のバグとして扱い、Python 側が疑わしい場合はオンチェーン Rust との三方照合で正を決める。
- ランダム差分テスト: 既存 `fuzz_rust_python_differential.py` の流儀で、ランダム入力（金額、lock_id、アカウント ID、seed 群）に対する両実装の一致を大量に回す。例外の種類（拒否理由）まで一致対象に含める。

### 4.2 RPC / 監視（フェーズ 2）

- 実 RPC には何度も当たらない: 応答 JSON を 1 回記録してフィクスチャ化し、以後はフィクスチャで差分検証する（記録の実施自体は読み取りのみ・資金不要だが、実施時にオーナーへ一報する）。
- `external_bridge_watch` は「2 RPC の不一致時に拒否する」等の分岐が本質なので、フィクスチャは正常系＋意図的な不一致系のペアで用意する。SQLite 観測 DB のスキーマと行内容も一致対象。

### 4.3 署名・送信（フェーズ 4）

- Ed25519 署名は決定的（同一 seed・同一メッセージ→同一署名）であるため、**固定 blockhash / nonce の下で署名済み tx のバイト列完全一致**を合格条件にできる。これが D 層の最強のパリティ証拠になる。
- 実地の往復確認は Python 版で先に完走させ（ゲート G1/G2）、Rust 版の実地確認はその再演として最小回数で行う。

### 4.4 合格の記録形式

- フェーズごとに「対象ファイルのハッシュ、ベクタ件数、一致件数、不一致の内容と処置」を移植レポート（`rust-port/` 配下、前例の `RUST_PORT_PROXY_REPORT.md` と同形式）に残す。一致率の数字なしに「移植完了」と言わない。

---

## 5. 前提条件（ゲート）

| ゲート | 内容 | 誰が解くか |
|---|---|---|
| **G0. 正本一本化** | initialize 修正（`app-v182-src` のみ）とブリッジテスト一式（`v1.4-dev/tests/` のみ）を統合し、対象のハッシュを固定する。**全フェーズの前提** | Muse 側作業（オーナー承認は不要な整理作業だが、着手時に一報） |
| **G1. Solana 往復完走** | Web faucet で payer に devnet SOL（目安 2 SOL）を用意し、Python 版 `live_roundtrip.py --cluster devnet` を完走させる。代替: 安定ホストでの隔離ローカル往復（2026-11-28 に VPS 並行作業のため見送った経緯あり、要調整） | faucet 操作は人手（ブラウザ）。**実資金ではなくテストネットだが、送信を伴うため実施はオーナーの指示後** |
| **G2. NEAR 往復完走** | 資金付き作成者アカウント（目安 5 NEAR の testnet 資金）＋鍵ファイルを faucet フローで用意し、Python 版往復を完走させる | 同上（人手＋オーナー指示） |
| **G3. §9 設計判断** | 自動返金パス、アテスター・ローテーション、アップグレード権限、ガス実測値の確定。フェーズ 4（D 層）の前提 | オーナー判断＋実装は本体作業側 |
| **G4. クレート確定** | §3.1 の依存クレートをフェーズ 0 で確定（新規費用ゼロ、オフラインでビルド可能なこと） | Muse 側提案→オーナー承認 |

**ブリッジ作業との兼ね合い（従来方針「ブリッジ作業と同時に実施」の読み替え）**: 本計画のフェーズ 0〜2 はブリッジ本体の進捗と独立に進められ、本体作業の邪魔にもならない（読み取りと純関数のみ）。フェーズ 4 は本体作業の**成果を受けて最後に**行う。「同時に」とは「同一期間に並行して」ではなく「本体の確定マイルストーンにフェーズを紐付ける」と解釈するのが安全であり、この解釈自体、実施前にオーナーの確認を取る。

---

## 6. 鍵を扱う部分の安全要件（フェーズ 4 の設計条件）

現行 Python の鍵モデル（§1.2）をそのまま Rust に写すのではなく、移植を機に以下を必須要件とする。

1. **ファイル権限の強制**: 鍵ファイルは `0600` 以外（グループ／他者読取可）を**読込拒否**する。現行の `payer-account.json` / `user-account.json`（`0660`）が秘密を含む形式かどうかを、フェーズ 0 で（値を表示・記録せず）形式だけ確認し、含む場合は権限是正を先行させる。
2. **メモリ衛生**: seed は `zeroize` 対象の型に格納し、`Drop` で消去。`Debug` 実装からの漏出を防ぐ（秘密型に `Debug` を付けない／付けても伏字）。seed を `String` / 素の `Vec<u8>` で関数間に引き回す現行方式は採らない。
3. **ログ・エラーへの混入禁止**: seed・秘密鍵・署名材料をログ、エラーメッセージ、パニック出力、状態ファイル（deploy-state.json 等）に一切含めない。現行の deploy 系が state ファイルへ書くのは公開情報（アカウント ID、tx ハッシュ、プログラム ID）のみであることをフェーズ 4 の照合項目に入れる。
4. **鍵の書出しの分離**: NEAR の `save_near_key` のような鍵生成・保存機能は、署名・送信機能とは別バイナリ／別サブコマンドに分離し、通常のリレーヤー実行経路から到達不能にする。保存時は排他作成＋`0600` を強制し、上書きを拒否する。
5. **署名対象の表示と確認**: 送信系 CLI は、署名前に「チェーン、宛先、金額、lock_id、手数料見積り」を人が読める形で表示する。テストネット以外（mainnet 系 RPC URL）が指定された場合は**既定で拒否**し、解除は明示フラグ＋オーナー承認を要する（現行 Python は URL をそのまま受けるため、この点は移植側の新規安全策としてオーナー確認を取る）。
6. **アテスター鍵の分離**: バリデータのアテスタ署名（ブリッジ鍵）はフェーズ 4 でもプロセス内生成の実験構成を引き継がない。本番形（鍵の保管場所・ガバナンス束縛）は G3 の設計判断に従い、未確定の間は D 層にアテスタ署名機能を含めない。
7. **監査可能性**: 署名・送信のたびに、秘密を含まない監査レコード（時刻、チェーン、tx ハッシュ、金額、lock_id、結果）を追記専用ログに残す。

---

## 7. リスクと未確定事項

- **モックの忠実度**: 現行モックはオンチェーン Rust の「Python による写し」であり、initialize バグが示す通りモック通過≠実地通過。フェーズ 1 の三方照合（Python ⇔ Rust 移植 ⇔ オンチェーン Rust）でこの隙間を狭めるが、ゼロにはならない。最終証拠は G1/G2 の実地往復。
- **版ずれの継続リスク**: G0 を解くまで、他ラインの作業が別ツリーで進むと基準が再びずれる。一本化後は「ブリッジの仕様変更は正本ツリー経由」を運用ルールとして明記する必要がある。
- **NEAR Borsh の参照元**: near-primitives 0.31.1 のレイアウトに依拠する旨がコード内明記されている。将来 NEAR 側の形式が変われば A 層の該当部は追随作業になる（移植の有無とは無関係に存在するリスク）。
- **本書の未確認事項**: `payer-account.json` 等の `0660` ファイルが秘密を含むか（§6-1）、RPC 応答フィクスチャの既存有無（本調査では記録済みフィクスチャは見つからなかった。フェーズ 2 で新規に作る前提）。

---

## 8. 推奨する次の一手（オーナー判断用）

1. **G0（正本一本化＋凍結）だけ先に実施**するのが最も費用対効果が高い。小作業で、以後の全てのブリッジ作業（移植・本体の往復リトライ双方）の基準が固定される。
2. フェーズ 1〜2 は本体の往復完走を待たずに並行実施できる。ただし着手は本書へのオーナー承認後。
3. フェーズ 4 は G1〜G3 が揃うまで**計画のまま凍結**。揃っていない状態での先行着手は推奨しない。
