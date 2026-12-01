# FORTYX 24時間安定性検証 — 計測方法と閾値定義

開始: 2026-11-28 20:30 JST（ベースライン採取）／ 終了・最終報告: 2026-11-29 20:30 JST
対象: 常駐ネット（genesis `f3ff0538a119ad09b85ade47c9c96de85bc28e81da6fdc88a36c06c41cac4aa9`、node0–3 + EVM RPC）
原則: **読み取り専用**。ノード再起動・設定変更・強制切断テストは行わない。ピア切断/再接続は自然発生イベントの観測（p2p_status カウンタ、peers_connected 推移、ノードログ）で代替する。

## 採取方法

- `sample.py`（このディレクトリ）が SSH 経由で VPS 上の読み取り専用プローブを実行し、結果を `samples.jsonl` に追記する。異常は `anomalies.jsonl` にも記録する。
- プローブの読み取り手段: 各ノードの `chain.kv.sqlite3` を SQLite `mode=ro` で開く／EVM RPC（127.0.0.1:18745）への JSON-RPC 読み取り／`ps`・`openssl x509 -enddate`・`p2p_status.json`・`/proc` の読み取り。VPS 側への書き込みは一切しない。
- 頻度: ベースライン1回 + 1時間ごと（cron `fortyx-stability-24h-sample`）。

## 指標の定義

- **ブロック生成間隔**: FORTYX のブロックにはタイムスタンプが含まれず、ブロック生産は tx 投入駆動（finalize_bft）。したがって間隔は「サンプリング間で観測された height 増分の発生時刻差」（分解能1時間）で測る。ベースライン時点の blocks 1–5 は投入後確認セッション中（2026-11-28 20:18–20:23 JST）に生成された検証txブロックである。
- **ファイナリティ**: BFT（bft-v1）ではクォーラム証明書（precommits）を持つブロックはコミット時点で final であり、reorg は起きない。運用指標として **finalized_height = 全4ノードが同一 state_root で保持する最大 height**、**finality lag = tip_max − finalized_height**（0 が完全伝播）と定義する。tip ブロックの証明書（mode/prevotes/precommits数）も毎回記録する。
- **state root 一致**: 全ノードの heights テーブルを全高で突合し、不一致 height を列挙する。一致率 = 一致した（height×node）組の割合。
- **CPU・メモリ**: `ps` の %CPU（生涯平均）と RSS をノード別＋EVM RPC で記録。システム全体の MemAvailable と loadavg も併記。
- **RPC応答時間**: VPS ローカルから eth_chainId / eth_blockNumber を各5回計測し中央値・最大値を ms で記録。
- **証明書**: node0 リーフと CA の notAfter から残り日数を算出。
- **継続動作（読み取り範囲）**: ECDSA = テスト口座 `fort17eca40f…48363` の鍵登録（ECDSA-secp256k1）・残高・ステークが state に存在すること。Stage 4 = asset_policy を持つコントラクトが state に存在すること。EVM = eth_blockNumber がチェーン tip と一致し eth_chainId が 0xdf126（913702）であること。

## 異常閾値（anomalies として記録）

| kind | 条件 | 備考 |
|---|---|---|
| root_mismatch | ある height でノード間の state_root が不一致 | 重大 |
| tip_height_divergence | ノード間で tip height が相違 | 重大 |
| finality_lag | tip_max > finalized_height | 伝播遅延 |
| height_regressed | 前回より tip が後退 | 重大（通常あり得ない） |
| no_new_blocks | 前回から tip 不変 | severity=info。tx 駆動生産のため無トラフィック時は正常であり得る。RPC無応答やピア0と複合した場合に重大とみなす |
| evm_rpc_unreachable / evm_rpc_height_mismatch / evm_chain_id_changed | RPC 無応答・高さ不一致・chainId 変化 | 重大 |
| peers_below_3 | peers_connected < 3 | |
| cert_days_drop | リーフ残り日数が前回比で2日超減少 | 証明書差し替え/時計異常の検出 |
| cert_expiry_within_1y | リーフ残り < 365日 | |
| ecdsa_registration_missing / stage4_policy_missing | state 内の登録・ポリシーが消失 | 重大 |
| process_missing | node/evm-rpc プロセス不在 | 重大 |
