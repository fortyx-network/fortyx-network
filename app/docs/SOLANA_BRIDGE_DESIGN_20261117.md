# FORTYX ⇄ Solana ブリッジ設計（devnet プロトタイプ）— 2026-11-17

**ステータス：研究 devnet プロトタイプ。実資産は一切扱わない。**
対象は Solana **devnet**（およびローカル test validator）のみ。FORTYX 側も
研究 devnet である。本書は設計・信頼モデル・実装境界を定める。
実装：`fortress/solana_bridge.py`（FORTYX 側コーディネータ＋Solana
クライアント）、`solana/wfyx-bridge/program/`（Solana プログラム）、
`solana/wfyx-bridge/client/`（リレーヤー／往復ドライバ）。

---

## 1. 全体像

```
FORTYX (native FYX)                                   Solana (wFYX, SPL)
───────────────────                                   ──────────────────
bridge_lock ──► escrow ──► bridge_mint(内部)
   dest_evm = GATEWAY                       ┌──► Ed25519 ix + MintWrapped
        │                                   │    (閾値アテステーション検証)
        │        コーディネータ/リレーヤー ──┘    wFYX mint ──► ユーザー ATA
        │
        │        ユーザーが Solana で BurnForRelease (BurnRecord PDA)
        │                                   │
   bridge_burn(内部) ◄── バーン証明パッケージ検証 ◄──┘
   bridge_release ──► escrow から所有者へ返却
```

往路（FORTYX → Solana）:

1. 所有者はロックに先立ち **インテント** に署名する
   （`FORTYX/SOLANA-BRIDGE/INTENT/V1` ドメイン、所有者ウォレット署名）。
   `{genesis, lock_id, amount, owner, dest_address(base58), dest_mint}` を束縛。
   lock_id は `{genesis, sender, nonce}` のダイジェストで決定的なため、
   ロック送信前に計算・署名できる。
2. 所有者は `bridge_lock` を送る。宛先は **ゲートウェイ EVM アドレス**
   （`GATEWAY_EVM_ADDRESS`、定数）。FYX は `bridge_escrow` に入る。
3. リレーヤーが内部 `bridge_mint` を送り、内部ラップド請求権は
   ゲートウェイにクレジットされる（ユーザーが EVM 側で直接使える
   請求権は生まれない。二重請求の防止）。
4. アテスターが **バイナリ mint メッセージ** に署名し、リレーヤーが
   Ed25519 検証 instruction + `MintWrapped` instruction の tx を Solana
   へ送る。プログラムが閾値を検証し、wFYX を所有者の Solana ATA へ mint
   する。`ProcessedLock` PDA（lock_id キー）が再 mint を防ぐ。

復路（Solana → FORTYX）:

5. 所有者は Solana で `BurnForRelease` を呼ぶ。プログラムが wFYX を
   バーンし、`BurnRecord` PDA に `{lock_id, amount, burner, fortyx_owner}`
   を記録する（PDA は1回限り。再バーン不可）。
6. リレーヤーが **バーン証明パッケージ** を組み立て、コーディネータが検証する
   （§4）。アテスターは **バイナリ release メッセージ**（Solana バーン tx
   署名そのものを束縛）に署名する。
7. 所有者が内部 `bridge_burn`（ゲートウェイの内部請求権をバーン）、
   リレーヤーが内部バリデータ・アテステーション付き `bridge_release`
   を送り、escrow が所有者へ返却される。

## 2. なぜ新規 tx 種別を作らないのか（重要な制約）

`fortress/bridge.py` のポリシー形式は厳密である：

- `bridge_lock` のポリシーは **ちょうど `{"dest_evm"}`** でなければならない。
  `{"dest_chain": "solana-devnet", ...}` のような宛先はコンセンサスに拒否される
  （テスト `test_consensus_rejects_solana_policy_on_bridge_lock` が実証）。
- `bridge_release` は内部ステータス `burned` を要求する。

したがって Solana 宛先をオンチェーンに載せることは既存種別では不可能であり、
本プロトタイプは **ゲートウェイ・パターン** を採る：内部ブリッジを
エスクロー・エンジンとして再利用し、Solana 固有の束縛（宛先・バーン証明）は
オフチェーンのコーディネータ層が担う。core.py / bridge.py / Rust コアは
一切変更していない（Rust 移植との乖離を防ぐため）。

**本番化の際の正しい形**：`bridge_lock` の宛先を判別共用体化する
新 tx 種別（例 `bridge_lock_external`）をコンセンサスに追加し、宛先チェーンと
宛先アドレスをオンチェーンに束縛すること。これはジェネシス／ハードフォーク
級の変更であり、Rust コアとの同時再検証が前提になる。

## 3. 信頼モデル

### 3.1 アテスター集合

内部ブリッジのモデル（バリデータ・レジストリの閾値アテステーション、
quorum = `min_quorum(n) = 2n//3+1`）をそのまま外部チェーンへ拡張する。

- Solana 側の検証は Ed25519 しか使えない（Ed25519 検証 instruction）。
  FORTYX バリデータが **Ed25519 の devnet では、レジストリそのものが
  アテスター集合** になる（`AttesterSet.from_chain_state`）。
- バリデータが ML-DSA 等の PQ 鍵を使うチェーンでは、バリデータごとの
  **ブリッジ専用 Ed25519 鍵** を別途登録する方式に切り替える。登録は
  ガバナンス行為であり、本番では FORTYX 側ガバナンス tx で
  バリデータ⇔ブリッジ鍵の対応をオンチェーンに固定すべきである
  （プロトタイプではコーディネータ設定とプログラム初期化で与える）。
- Solana プログラム側のアテスター集合は `Config` PDA に保持され、
  **ガバナンス権限（config authority）の署名でのみ更新** できる
  （`UpdateAttesters`）。FORTYX 側のレジストリ変更と Solana 側の更新は
  別々の操作であり、乖離するとブリッジは止まる（安全性側に倒れる：
  mint は閾値未達で失敗する）。

### 3.2 何を検証し、何を検証しないか

| 検証者 | 検証内容 |
|---|---|
| Solana プログラム | Ed25519 ix 内の署名のうち、アテスター集合に属し、期待 mint メッセージと完全一致するものの相異なる数が閾値以上か。署名自体の正しさは Ed25519 プログラムが保証（不正な署名は tx 全体が失敗）。ProcessedLock PDA の一回性。 |
| コーディネータ（復路） | バーン tx の存在・成功・該当 instruction の含有、BurnRecord PDA の内容一致、アテスター閾値の release メッセージ署名（バーン tx 署名を束縛）。 |
| FORTYX コンセンサス | 内部ブリッジの従来規則のみ（escrow、ステータス遷移、内部アテステーション）。 |

**検証しないもの**：コーディネータは Solana のライトクライアントではない。
RPC の応答を信頼する（ただし BurnRecord は PDA であり、書き込めるのは
プログラムだけ、という性質に依拠する）。本番では複数 RPC の一致確認
（`external_bridge_watch` の2エンドポイント方式の Solana 版）や、
スロット確定性（finalized）の要求を追加すること。本プロトタイプの
`get_transaction` / `get_account_info` は commitment=confirmed で読む。

### 3.3 残余の信頼仮定（正直な限界）

内部 `bridge_release` のアテステーションはロック記録だけを束縛し、
Solana バーンを束縛しない。バーンとの束縛は **アテスター／コーディネータの
ポリシー層** が担う：正直な閾値のアテスターは、バーン証明パッケージを
検証するまで release メッセージにも内部 release アテステーションにも
署名しない。閾値以上のアテスターが結託すれば、バーンなしに escrow を
解放できてしまう — これは内部ブリッジのアテステーション自体が持つ
仮定と同種だが、外部チェーンが絡む分だけ攻撃面は広い。本番では
§2 の新 tx 種別でバーン束縛をコンセンサスに取り込むか、Solana 側の
状態証明を検証する設計に置き換えること。

## 4. メッセージ形式（リプレイ耐性）

### 4.1 mint メッセージ（161 バイト、固定長）

```
"FORTYX/SOL-BRIDGE-MINT/V1" (25) || genesis_hash (32) || lock_id (32)
|| amount (u64 LE) || dest_pubkey (32) || mint_pubkey (32)
```

- genesis と lock_id の束縛により、別チェーン・別ロックへの流用不可。
- amount と宛先はプログラムが instruction 引数から再構成した期待値と
  完全一致を要求するため、署名後に書き換えられない。
- 再実行は ProcessedLock PDA の存在で拒否される。

### 4.2 release メッセージ（可変長）

```
"FORTYX/SOL-BRIDGE-RELEASE/V1" (28) || genesis_hash (32) || lock_id (32)
|| amount (u64 LE) || solana_burn_tx_signature (64) || owner_len (u8)
|| owner (ASCII, FORTYX アドレス)
```

- バーン tx 署名（Solana の tx ID）そのものを束縛するため、別のバーンや
  別のロックへの流用はできない。同一バーンの再利用は、内部ステータス
  遷移（released は終端）と BurnRecord PDA の一回性で二重に防がれる。

### 4.3 インテント

所有者の FORTYX 署名（`DOMAIN_INTENT + canonical(payload)`）。
宛先 Solana アドレスと金額をロック前に固定し、リレーヤーやアテスターが
宛先を差し替えることを防ぐ。署名者は payload の owner と一致しなければ
ならず、コーディネータは登録時に検証する。

## 5. Solana プログラム

ネイティブ `solana-program` クレート（Anchor 不使用）。プログラム ID は
devnet プロトタイプ専用（鍵は配布ツリー外で管理）。

アカウント：

| アカウント | seeds | 内容 |
|---|---|---|
| Config PDA | `["config"]` | authority、mint、threshold、アテスター鍵（最大16）、bump 群。588 バイト固定長。 |
| Mint authority PDA | `["mint-authority"]` | wFYX mint の唯一の mint 権限。 |
| ProcessedLock PDA | `["lock", lock_id]` | mint 済みロックの記録（80 バイト）。存在＝処理済み。 |
| BurnRecord PDA | `["burn", lock_id]` | バーン記録（145 バイト）。存在＝バーン済み。 |

instruction：

| # | 名前 | 要点 |
|---|---|---|
| 0 | Initialize | Config PDA を作成し、SPL mint を初期化（decimals=0、mint 権限=PDA、freeze 権限なし）。authority = 支払者。 |
| 1 | UpdateAttesters | authority 署名必須。閾値と集合を置換。重複鍵・閾値>件数は拒否。 |
| 2 | MintWrapped | §4.1 の検証を通過した場合のみ mint。宛先トークン口座は引数 dest_owner の ATA であることをクライアント側で組み立て、プログラムは mint 先口座の所有者を token プログラム側の規則に委ねる（CPI MintTo は口座所有者を検証しないため、リレーヤーは必ず ATA を渡すこと。悪意あるリレーヤーが別口座を渡しても、その口座の所有者だけが wFYX を使える）。 |
| 3 | BurnForRelease | ユーザー署名で自分の口座からバーン（CPI Burn）→ BurnRecord を作成。二重作成は PDA 初期化の失敗により拒否。 |

wFYX は decimals=0：ネイティブ FYX の整数単位と 1:1 で対応し、
端数の換算誤差が原理的に生じない。

## 6. リレーヤーと失敗モード

リレーヤーは資金を持たない（手数料支払い用の SOL を除く）。できることは
「正直な転送の遅延」までで、盗難は閾値署名なしにはできない。

| 失敗 | 挙動 | 復旧 |
|---|---|---|
| ロック後にリレーヤー停止 | 資金は escrow に滞留。所有者の損失なし。 | 別リレーヤーが同じインテントとロックから再開（mint パッケージは決定的に再構成可能）。 |
| Solana mint tx の二重送信 | 2件目は ProcessedLock PDA の初期化済みで失敗。手数料のみ損。 | なし（冪等）。 |
| バーン後にリレーヤー停止 | BurnRecord はオンチェーンに残る。 | 誰でも（所有者自身でも）パッケージを組み立てて release を進められる。検証は公開情報のみで行う。 |
| アテスター集合の乖離（FORTYX 側と Solana 側） | mint が閾値未達で失敗し続ける。 | ガバナンスが `UpdateAttesters` で同期。資金は escrow に留まり安全。 |
| Solana RPC の嘘（復路） | コーディネータが偽のバーンを信じる可能性。 | 本番では複数 RPC 一致＋finalized 必須化（§3.2）。プロトタイプでは単一 RPC を明示的に信頼。 |
| 返金パス | mint 前なら、所有者は何も失っていない（escrow は内部ブリッジの規則に従う）。mint 後に Solana 側で詰まった場合の **自動返金は存在しない**：wFYX をバーンするのが唯一の復路。これは本番化前に「タイムアウト付き返金（一定高さまでに mint されなければロックを取消可能にする）」を新 tx 種別とセットで設計すべき未解決事項である。 | 手動運用のみ。 |

## 7. プロトタイプと本番の境界

プロトタイプに **ある** もの：閾値アテステーションの両方向の束縛、
一回性 PDA によるリプレイ耐性、整数 1:1 の供給対応、失敗モードの列挙。

本番に **必要な** もの（未実装）：

1. コンセンサス変更：外部宛先をオンチェーン束縛する新 tx 種別、
   バーン束縛のコンセンサス取り込み、タイムアウト返金。
2. アテスター運用：ブリッジ鍵のガバナンス登録・ローテーション手順、
   鍵の HSM/分散保管、アテスターの独立ホスト配置（単一ホスト集中の解消）。
3. Solana 側：プログラムの外部監査、アップグレード権限の
   マルチシグ／放棄、デプロイ鍵の管理。
4. 観測：複数 RPC 一致、finalized 確定性、監視とアラート、
   レート制限と上限（1ロック上限、日次上限）。
5. 経済面：手数料 SOL の調達、FORTYX 側手数料との整合、decimals の最終決定。

## 8. NEAR への展開

同じ設計がそのまま写る：

- エスクロー・エンジン（内部ブリッジ＋ゲートウェイ宛先）は再利用。
- 宛先チェーン固有なのは「検証可能な閾値署名の提示形式」だけ。
  NEAR ではコントラクトが Ed25519 署名を検証できるため、mint メッセージ
  形式と閾値規則は同一で、検証器がオンチェーン・コントラクトになる
  （Solana の Ed25519 ix に相当する仕組みは不要）。
- インテント／release メッセージ／バーン記録の三点セットは
  チェーン非依存に設計してある（`dest_chain` フィールドで判別）。
- 相違点：NEAR のアカウントは名前付き（implicit は16進64文字）で、
  base58 32 バイト前提の宛先フィールドは可変長化が要る。mint メッセージは
  固定長バイナリなので、NEAR 版では宛先を「アカウント ID の sha256」に
  束縛する変種を定義すること。

## 9. 検証レベル（正直な記録）

**到達レベル: (c) を大きく超えたが (b)(a) には到達しなかった。**

到達したもの:

- FORTYX 側 E2E（`tests/test_solana_bridge_20261117.py` 9 件）:
  モック Solana RPC は実シリアライズ済みトランザクションを消費し、
  Ed25519 署名を暗号学的に検証する。往復・リプレイ拒否・過半数未満の
  解放拒否・偽バーン拒否・残高一致まで確認。
- Solana プログラムは **実 SBF バイトコードにビルド成功**
  （Agave v2.1.21 の cargo-build-sbf、118,144 バイト）。ホスト単体
  テスト 5/5（アカウントレイアウトのゴールデンベクタが Python 側と
  バイト一致を含む）。
- Python トランザクションビルダは **実 Solana CLI 2.1.21 と
  バイト完全一致**（メッセージ・署名とも。`solana transfer
  --sign-only --dump-transaction-message` との突き合わせ）。
  この照合で「命令数 shortvec の欠落」というモックでは検出不能な
  実バグを発見・修正し、ゴールデンテストで固定した。
- devnet RPC は到達可能（getHealth "ok"）。

到達しなかったものと理由:

- (b) ローカル往復: solana-test-validator は起動しジェネシス資金
  （faucet がサンドボックス内で機能しないため `--account` で事前
  資金供給）も確認できたが、プロセスがサンドボックス内で
  2〜4 分ごとに無言で終了する（ログに panic なし。リソース制約に
  よる kill と推定）。`solana program deploy` は 3 回、ペース制御
  付き再開可能デプロイヤ（`client/deploy_program.py`）も 2 回
  試行したが、118KB のバッファ書き込みを完走できなかった。
- (a) devnet 往復: airdrop がレート制限で 3/3 失敗（残高 0 SOL）。
  サンドボックスの共有 egress IP では faucet 枠が枯渇している。

オーナーのマシン等、安定したホストでは同梱の
`client/deploy_program.py` → `client/live_roundtrip.py --cluster local`
（または devnet で SOL を用意できれば `--cluster devnet`）で
そのまま往復を実行できる設計にしてある。モック E2E は「実ワイヤ
形式と署名規則の検証」であって、実プログラムの実行証明ではない —
その一線は引いたまま報告する。
