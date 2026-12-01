# FORTYX 安定性サンプラー Rust 版への切替 実施報告

- 実施日: 2026-11-29（JST）
- オーナー承認: 2026-11-29 21:31 JST
- 手順の正本: `~/workspace/fortyx/rust-port/RUST_PORT_SAMPLER_REPORT.md` §4（24時間安定性検証の最終報告は 2026-11-29 20:30 JST に完了済み・重大異常0件で、ゲート条件を満たしてから実施）

## 1. 切替内容

| 項目 | 内容 |
|---|---|
| 配置先 | `~/workspace/fortyx/stability-24h/fortyx-stability-sampler` |
| バイナリ SHA-256 | `ff1ba46a646d9af3d1136ebee86ceee14f6677d8170604fff55619ae421bff6f`（790,000 bytes、配置後に照合済み） |
| 呼び出し方法 | `~/workspace/fortyx/stability-24h/fortyx-stability-sampler --label <label>`（出力先は実行ファイルのあるディレクトリ＝従来どおり同ディレクトリの `samples.jsonl` / `anomalies.jsonl` へ追記） |
| Python 版 | `sample.py` は無変更で残置（ロールバック用）。SHA-256 `a270b7eeba951f0ead774b3384e4b7e3e1bfa24b4361ca9735701d851e16ed15`（切替前後で同一） |

### 配置前の注意点（再ビルドの記録）
§4-1 が指すビルド成果物 `rust-port/sampler/target/` は、2026-11-29 のコードベース整理で削除されており存在しなかった。ソース（`sampler/src/`・`probe.py`・`Cargo.toml`）は無傷だったため、移植レポート §6 の条件（`cargo build --release --offline -j2`）で再ビルドしたところ、**790,000 bytes・SHA-256 `ff1ba46a…` ともに検証済みバイナリとバイト単位で完全一致**した。再現性が確認できたため、そのまま配置に使用した。

## 2. 検証結果

### 2.1 replay 疎通確認（§4-2、読み取り専用）
配置したバイナリで実ファイルに対して `--replay` を実行：
- JSON ラウンドトリップ **27/27 行一致**
- `evaluate()` 再現 **27/27 サンプル一致**
- anomalies.jsonl 再構成 **24/24 行一致**
- ファイルは無変更（実行前後とも samples 27行 / anomalies 24行）

### 2.2 cron（§4-3）
毎時サンプリング cron `fortyx-stability-24h-sample` は最終報告後に役目を終えており、定義は削除済み（status 上は無効・次回実行なし、view では定義なし）であることを確認した。§4-3 のただし書き（ジョブが継続運用される場合のみコマンド差し替え）に従い、**cron 側の変更は行っていない**。今後サンプリングを再開する場合は、本 Rust バイナリをコマンドとして新規にジョブを作成すること。

### 2.3 初回ライブ実行（§4-4）
`fortyx-stability-sampler --label rust-switch` を1回実行（2026-11-29 21:33 JST、終了コード 0）：
- サマリ行: `[rust-switch] 2026-11-29T12:33:05.579268+00:00 tip=16 finalized=16 mismatch=[] peers=3 evm_block_ms_med=0.44 cert_days=3648.95 anomalies=['no_new_blocks']` — Python 時代と同一形式
- 追記されたサンプル行は直前の Python 時代の行（label=final）と **キー集合・キー順序が完全一致**
- 実測値のチェーン状態との一致:
  - genesis `f3ff0538a119ad09b85ade47c9c96de85bc28e81da6fdc88a36c06c41cac4aa9`（常駐チェーンと一致）
  - 全4ノード tip=16、finalized=16、tip_lag=0、state root 不一致 height なし（`mismatch_heights: []`）
  - EVM RPC: eth_chainId `0xdf126`（全プローブ一致）、eth_blockNumber `0x10`（=16、tip 追随）、中央値 0.47 ms
  - ECDSA 登録セクションあり、Stage 4 asset_policy は2コントラクト分を記録
  - 証明書残り 3648.95 日（最終報告時 3648.99 日から経過分のみ減少）
  - 記録された異常は `no_new_blocks`（severity=info）のみで、detail 文も Python 時代と同一。samples.jsonl は 27→28行、anomalies.jsonl は 24→25行

## 3. ロールバック方法
データ形式がバイト互換のため移行は不要。Python 版に戻す場合は呼び出しを `python3 ~/workspace/fortyx/stability-24h/sample.py --label <label>` に戻すだけ。切替期間中のサンプル（label=rust-switch の行を含む）も Python 版が前回値としてそのまま読み込める。配置したバイナリは消しても残してもよい（実行しなければ無害）。

## 4. 残課題・引き継ぎ
- サンプラー自体の切替は完了。残課題なし。
- 移植レポート §3.3 の既知の微差（プローブ timeout 時の stderr 文面のみ Python と異なる等、実害なしと判断済み）はそのまま引き継ぐ。
- ノード・ダッシュボード・プロキシ等の再起動や設定変更、チェーンへの tx 送信は一切行っていない。VPS への接続はサンプラー自身の読み取り専用プローブ（SSH 経由）のみ。
