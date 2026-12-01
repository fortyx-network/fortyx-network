# FORTYX ⇔ NEAR ブリッジ設計・実装記録（2026-11-17）

対象: FORTYX 研究 devnet ⇔ NEAR **testnet**。実資産は扱わない。
Solana 版（`docs/SOLANA_BRIDGE_DESIGN_20261117.md`）の設計をそのまま写し、
§8 の NEAR 展開方針（宛先は sha256 束縛・Ed25519 検証はコントラクト側）
を実装したもの。ドラフト `NEAR_BRIDGE_DESIGN_DRAFT_20261117.md` からの
逸脱は §10 に明記する。

## 1. 全体像

```
FORTYX (内部ブリッジ = エスクロー・エンジン)
  owner ─ bridge_lock(dest_evm = GATEWAY) ─▶ escrow にロック
        ─ bridge_mint(内部アテステーション) ─▶ ゲートウェイ宛 wrapped claim
  コーディネータ (fortress/near_bridge.py)
        ネイティブ閾値 (ML-DSA-65) + Ed25519 ブリッジ署名を収集・検証
  リレーヤー (鍵なし) ─ NEAR tx を中継 ─▶
NEAR testnet: wFYX コントラクト (near/wfyx-bridge/contract)
        mint_wrapped: Ed25519 閾値検証 + one-shot 処理記録 → wFYX 発行
        burn_for_release: 焼却 + one-shot バーン記録
  戻り: コーディネータがバーン証明一式を検証
        ─ owner bridge_burn ─ relayer bridge_release(内部アテステーション)
        ─▶ escrow から owner へ返還
```

- ゲートウェイ EVM アドレス: `0x87038172525af0f3d989fad3dfac7db042036eb5`
  （`digest({"bridge": "fortyx-near-gateway-v1"})` 由来。Solana 版とは別値で、
  両レッグが同一ロックの内部 claim を共有することはない）
- wFYX: decimals 0（1 FYX = 1 wFYX、整数厳密）。開始額は小さく（テストは 400）。

## 2. なぜ新規 tx 種別を作らないのか

Solana 版 §2 と同一の制約。合意層の `bridge_lock` ポリシーは
`{"dest_evm"}` のみを受け付ける（`fortress/bridge.py` の仕様で固定）。
NEAR 宛先を合意に表現できないため、内部ブリッジをエスクロー・エンジン
として再利用し、lock_id ⇔ NEAR 宛先の束縛はオフチェーンの
コーディネータ＋署名付きインテントが担う。**core.py / bridge.py の
合意挙動は一切変更していない**（テストで `dest_near` ポリシーが合意に
拒否されることも確認）。

## 3. 信頼モデル（二層アテステーション）

NEAR コントラクトは ML-DSA を検証できない（ホスト関数にあるのは
Ed25519 検証のみ。NEAR Chain Signatures も ECDSA/Ed25519 のみ）。
一方ドラフトは「ML-DSA-65 閾値アテステーション（新ドメイン
`FORTRESS/BRIDGE-ATTEST-NEAR/V1`）」を要求する。両立させるため、
**同一のバイナリメッセージに対する二層**にした:

- **ネイティブ層（コーディネータが検証）**: バリデータが自チェーンの
  鍵（PQ チェーンでは ML-DSA-65）で署名。コーディネータは閾値
  （min_quorum = 2n/3+1）を満たすまで中継しない。これが「誰が承認したか」
  の本丸。
- **ブリッジ鍵層（NEAR コントラクトがオンチェーン検証）**: バリデータ
  ごとに登録された Ed25519 ブリッジ鍵で署名。コントラクトは
  `env::ed25519_verify` で検証し、重複を除いた distinct 数が閾値以上で
  初めて mint する。Ed25519 チェーン（demo）ではブリッジ鍵 = ネイティブ鍵。
  PQ チェーンではブリッジ鍵の登録が別途必要で、`NearAttesterSet.
  from_chain_state` は未登録の PQ バリデータがいると **生成を拒否**する
  （黙って Ed25519 にフォールバックしない）。

残余の信頼仮定は Solana 版 §3.3 と同じ: バーン⇔解放の束縛は合意では
なくアテスター／コーディネータのポリシー層が強制する。本番化には
合意レベルの tx 種別が要る（§9）。

## 4. メッセージ形式

ドメイン: `FORTRESS/BRIDGE-ATTEST-NEAR/V1`（30 バイト、両層共通）。

### 4.1 mint メッセージ（167 バイト固定長）

```
domain(30) || 0x01 || genesis(32) || lock_id(32) || amount(u64 LE)
           || sha256(dest_account_id) || sha256(contract_account_id)
```

NEAR のアカウント ID は可変長文字列なので、Solana 版 §8 の規定どおり
sha256 で束縛する。コントラクト側は `env::current_account_id()` から
自アカウントのハッシュを再構成するため、他コントラクトへのリプレイは
成立しない。Python 実装と Rust 実装の一致はゴールデンベクタで固定
（Rust 側単体テスト `mint_message_layout_matches_python` と Python 側
`test_mint_message_golden_vector` が同じバイト列を独立に構成）。

### 4.2 release メッセージ（可変長）

```
domain(30) || 0x02 || genesis(32) || lock_id(32) || amount(u64 LE)
           || burn_tx_hash(32) || owner_len(u8) || owner(ASCII)
```

burn_tx_hash は「未署名 NEAR トランザクションの borsh 直列化の sha256」
（near-primitives の `SignedTransaction` ハッシュ意味論そのもの）。

### 4.3 インテント

Solana 版と同型。所有者が FORTYX ウォレットで署名し、`dest_account` /
`dest_contract` / amount / lock_id を束縛する。コーディネータは
対象コントラクトが自設定と一致しないインテントを拒否する。

## 5. NEAR コントラクト（near/wfyx-bridge/contract）

手書き Rust + near-sdk **5.17.2**（§6 の検証結果により SDK 生成は不採用）。
単一コントラクトに NEP-141 トークンとブリッジロジックを同居させた
（NEAR では通常の形。Solana の mint + program 分離とは異なる）。

- `mint_wrapped(genesis, lock_id, amount, dest, attestations)`:
  メッセージ再構成 → distinct なアテスター Ed25519 署名を数え閾値判定 →
  one-shot の `processed_locks` で再生拒否 → **宛先のストレージ登録
  （NEP-145）を必須**とし、未登録なら失敗 → 加算。
- `burn_for_release(lock_id, amount, fortyx_owner)`: one-shot の
  `burn_records` に記録し、呼び出し者の残高を焼却。
  fortyx_owner は 1–64 文字の ASCII 英数字に制限（FORTYX アドレス形式）。
- NEP-141: `ft_transfer` / `ft_transfer_call`（ft_on_transfer 呼び出し +
  `ft_resolve_transfer` コールバック）/ `ft_balance_of` /
  `ft_total_supply` / `ft_metadata`（decimals 0）。1 yocto 必須を強制。
- NEP-145: `storage_deposit` / `storage_withdraw` / `storage_unregister`
  / `storage_balance_of` / `storage_balance_bounds`。
  最小預託 = 125 バイト × `env::storage_byte_cost()`。
  注意: この実装では withdraw / unregister は `#[payable]` ではなく
  預託 0 が前提（標準の 1 yocto 方式ではない）。unregister は残高が
  あると `false` を返して何もしない（force=true で焼却して解除）。
- ガバナンス: `new` / `update_attesters` は owner のみ。アテスターは
  最大 16、閾値 1..=N、重複鍵は初期化時に拒否。

ビルド: `cargo +1.87 build --locked --target wasm32-unknown-unknown
--release` → **wfyx_bridge_near.wasm 333,794 バイト**。
単体テスト 7/7（`cargo +stable test`、debug プロファイル。
release プロファイルは wasm 用に `panic = "abort"` で、near-sdk の
panic 捕捉型テストハーネスと両立しないためテストは debug で回す）。

ツールチェーンの注意（実測）:

- rustc **1.100 では wasm リンクが失敗**する（NEAR ホストシンボル
  未定義）。FORTE 生成物のビルドでも同一症状を確認済みで、
  コード生成の問題ではなくツールチェーン側の不整合。
  **1.87 ピン留めツールチェーンで成功**する。
- Cargo.lock は SDK 生成プロジェクトの lock を種にしている
  （near-sys **0.2.9** を保持）。新規解決だと near-sys 0.2.14 が
  rustc 1.93 を要求し、unit-testing 側の一部クレートも 1.88+ を
  要求するため、1.87 では解決できない。

## 6. FORTE→NEAR 再検証（ドラフト step 1）— 判定: 手書きが本線

SDK バックエンド（`tools/forte-sdk/src/forte_lang/near.py`）を実地検証した:

- `secure_counter_v05.forte` → Rust 生成成功（`write_project` 一式）。
- wasm ビルド: 1.100 では上記のリンク失敗。**1.87 では成功
  （150,426 バイト）**。
- SDK 同梱の `check-near-wasm.cjs`（Node のモックホストハーネス）は
  その wasm に対して **合格**。
- 制限の実地確認: invariant/event/view を含むサンプルは
  `NearUnsupported` で生成拒否。string 状態は FORTE 側コンパイルで拒否。
  生成プロファイルは u64/bool のみ・policy バージョン制約あり。

判定: **SDK バックエンドは単純なスカラ状態コントラクトについては
本物**（生成→コンパイル→モックホスト実行まで自分の手で確認）。
しかしブリッジには Map/コレクション、バイト列、Ed25519 ホスト検証、
view 群が必須で、生成プロファイルでは表現できない。よって §5 の
手書きコントラクトが本線。なお SDK の言う「NEAR testnet で検証済み」は
**独自には再検証していない**（再実行したのはモックホストハーネスまで）。
NEAR Chain Signatures が ECDSA/Ed25519 のみで ML-DSA 署名に使えない点は
ドラフト記載どおりで、本設計でもその前提（§3）で組んである。

## 7. コーディネータとトランザクション（fortress/near_bridge.py）

- 状態機械は Solana 版と同型: インテント登録 → ロック確認 →
  mint パッケージ（両層の閾値検証）→ NEAR mint → バーン観測
  （tx 実在＋成功＋引数一致＋バーン記録 view 一致＋release メッセージの
  ネイティブ閾値）→ 内部 release ポリシー生成（バーン検証済みでないと
  生成自体を拒否）。
- NEAR トランザクションは **実 Borsh 直列化**（V0 レイアウト:
  signer_id / public_key / nonce / receiver_id / block_hash / actions）。
  署名対象と tx ハッシュはともに `sha256(borsh(unsigned tx))`。
  形式は near-primitives **0.31.1** のソース
  （transaction.rs / action/mod.rs）とフィールド単位で照合し、
  さらに near-primitives 自体で組んだプローブ
  （`~/workspace/fortyx/work/near-bridge-lab/tx-probe/`、出荷ツリー外）
  が出力したゴールデンベクタと **バイト完全一致**を pytest で固定した
  （function_call+transfer の tx と、create+add_key+deploy の tx の
  2 本、署名込み）。サンドボックスに NEAR CLI は存在しないため、
  CLI との突き合わせではなく参照実装クレートとの突き合わせである。
- RPC クライアントは stdlib のみ（HTTPS、ループバックのみ HTTP 可、
  リダイレクト拒否、応答サイズ上限）。`broadcast_tx_commit` の
  params 形状は near-api-js に倣った。
- MockNearRPC は同じ直列化 tx を消費し、Ed25519 署名を暗号学的に検証、
  アクセスキー nonce（保存値+1 必須）を強制し、コントラクトの
  Python モデルをチェック単位で Rust 実装に一致させて適用する。
  モックの簡略化（正直な限界）: ガスは計量しない、receipt/promise は
  模倣しない（ft_transfer_call は送金して未使用 0 を返す）、失敗 tx は
  nonce 含め全体ロールバック、アカウント作成時のサブアカウント
  命名規則は強制しない。

## 8. リレーヤーと失敗モード

`near/wfyx-bridge/client/` に Solana 版と同じ三点セット:

- `deploy_contract.py`: tx1（作成者署名: CreateAccount + Transfer +
  AddKey で新アカウントに自鍵を付与）→ tx2（コントラクト自身の署名:
  DeployContract + `new`）。状態ファイルで再開可能。chain_id が
  testnet でない RPC にはデプロイを拒否する。
- `relayer.py`: ストレージ登録の保証、mint/burn の中継、内部 release
  手順。リレーヤーはブリッジに関して鍵を持たない（ガス支払いのみ）。
- `live_roundtrip.py`: `--cluster mock` で全工程をインプロセス実行
  （実行確認済み: ROUND TRIP OK）。`--cluster testnet` は実 RPC へ。

失敗モードの扱いは Solana 版 §6 と同じ（中継の再試行は one-shot 記録が
冪等性を担保、閾値未満は安全側に停止、アテスター集合の不一致は
mint 失敗として現れる）。

## 9. プロトタイプと本番の境界（残課題）

Solana 版 §7 と共通:

1. 合意レベルの NEAR 宛先 tx 種別（現状はポリシー層の束縛）。
2. 自動返金パスの欠落（ロック後に NEAR 側が失敗し続けた場合の
   エスクロー解放手順がない）。
3. 本番アテスター集合のローテーション／鍵侵害時の停止手順。

NEAR 固有:

4. Ed25519 ブリッジ鍵の登録・束縛を FORTYX 側のガバナンス記録に
   置くこと（現状はコーディネータ設定＋コントラクト初期化パラメータ）。
5. コントラクトのアップグレード権限ポリシー（現状は owner 鍵のみ）。
6. リレーヤーのストレージ預託フロートとガス実測（`MINT_GAS = 100
   TGas` は見積り。実測は testnet 到達後）。
7. 古いバーン証明の参照にはアーカイブ RPC が要る場合がある。

## 10. ドラフトからの逸脱

1. **アテステーションの二層化**（§3）: ドラフトの「ML-DSA-65 閾値
   アテステーション」を、コーディネータ検証のネイティブ層＋
   コントラクト検証の Ed25519 層として実装。理由は NEAR が ML-DSA を
   検証できないため。ドメインは指定どおり新規の
   `FORTRESS/BRIDGE-ATTEST-NEAR/V1`。
2. **ファイナリティ確認**: ドラフトで「現地確認」とされた点。
   コーディネータは RPC の `tx` 応答で SuccessValue /
   SuccessReceiptId を確認する方式を採用（testnet の実務標準）。
   ファイナリティ・ガジェットの別途ポーリングはしていない。
3. **トークンとブリッジの単一コントラクト化**（§5）。Solana の
   mint/program 分離は NEAR のアカウントモデルの都合で写さなかった。

## 11. 検証レベル（正直な記録）

Solana 版 §9 の枠組み（(a) 実チェーン往復 / (b) ローカル往復 /
(c) モック E2E）で記録する。

**到達レベル: (c) を大きく超えたが (b)(a) には到達しなかった。**

到達したもの:

- FORTYX 側 E2E（`tests/test_near_bridge_20261117.py` **16 件**）:
  往復・mint 再生拒否・ストレージ未登録の拒否・閾値未満の拒否
  （コーディネータ層とコントラクト層の両方）・金額改竄の拒否・
  偽バーン拒否・バーン記録の再生拒否・release ゲート・ML-DSA
  アテスター集合（ブリッジ鍵登録つき）・残高保存。全 pytest は
  **686 passed / 1 skipped**（初回フル実行で無関係な多プロセス系
  テスト `test_batch_quorum_explorer_and_parallel_cli` が 1 件
  競合フレークしたが、単独再実行で 2.6 秒合格。本変更のコード
  パス外であり、既知のサンドボックス競合フレークと同型）。
- NEAR コントラクトは **実 wasm にビルド成功**（333,794 バイト、
  §5）。near-sdk 単体テスト 7/7 は実コントラクトコードに対するもの。
- Python トランザクションビルダは **near-primitives 0.31.1 と
  バイト完全一致**（§7、署名込みゴールデンベクタ 2 本）。
- クライアント脚本の mock 往復（`live_roundtrip.py --cluster mock`）
  がデプロイ→登録→ロック→mint→burn→検証→解放を通しで完走。
- FORTE→NEAR の再検証（§6）: SDK 生成物の実 wasm ビルドと
  モックホスト実行まで到達。

到達しなかったものと理由:

- (b) ローカル往復: NEAR のローカルノード（nearcore）はサンドボックス
  で起動していない。モックは「実ワイヤ形式と署名規則の検証」であって
  実コントラクト実行の証明ではない — その一線は引いたまま報告する
  （wasm の実在と単体テストが、その手前までの担保）。
- (a) testnet 往復: **RPC 自体に到達できなかった**。試行ログ:
  - 初期プローブ 2 回: `https://rpc.testnet.near.org` への POST status /
    GET /status が空応答・ハング（判定不能）。
  - 2026-11-17 夜: 本番クライアント（`NearRPC`）で POST status を
    実行 → **読み取りタイムアウト（30 秒）**。サンドボックスの
    egress プロキシ（198.19.0.1:3128）経由で接続が止まる。
  - したがってアカウント作成・faucet・デプロイには進めなかった。
    NEAR testnet の資金調達はそもそも Web faucet フローであり、
    到達できたとしても作成済み資金つきアカウントが前提になる
    （`deploy_contract.py` / `live_roundtrip.py --cluster testnet` は
    その前提で実行可能に用意してある。資金不足時は理由を明示して
    停止する）。

安定したホストでは: testnet ウォレットで作成者アカウントを用意 →
`deploy_contract.py` → `live_roundtrip.py --cluster testnet` で
往復を実行できる。
