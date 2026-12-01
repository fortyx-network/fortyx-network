# FORTYX 安定性サンプラー Python → Rust 移植レポート

- 実施日: 2026-11-29（JST）
- 対象: `~/workspace/fortyx/stability-24h/sample.py`（261行、cron `fortyx-stability-24h-sample` が毎時実行中）
- 成果物: Rust クレート `~/workspace/fortyx/rust-port/sampler/`（バイナリ `fortyx-stability-sampler`）
  - バイナリ SHA-256: `ff1ba46a646d9af3d1136ebee86ceee14f6677d8170604fff55619ae421bff6f`（790,000 bytes、release ビルド）
  - **本番切替は行っていない。** 実行中の24時間検証（〜2026-11-29 20:30 JST 最終報告）には一切干渉していない（ライブ実行なし、cron 変更なし、実ファイルへの書き込みなし）

## 1. 移植の範囲

`sample.py` の構造は「ローカル側ドライバ」と「VPS 側プローブ」の2層である。

| 部分 | 内容 | 移植方針 |
|---|---|---|
| VPS 側プローブ（`PROBE` 文字列、約7.1 KB） | SSH 先の `~/fortyx/venv/bin/python -` の stdin に流し込まれ、sqlite mode=ro 読み取り・EVM RPC 読み取り・ps/openssl//proc 読み取りを行い JSON を1行返す | **Python のまま存置**。文字列をバイト単位で抽出した `sampler/probe.py` を `include_str!` で埋め込み、そのまま stdin に流す。測定そのものの同一性を保つため（プローブ SHA-256: `19128b93…`、抽出後に `sample.py` の `PROBE` とバイト一致を機械確認済み） |
| ローカル側ドライバ（`main()` + `evaluate()`） | ssh 実行（`ssh -F ~/.ssh/config zeronyth-vps-ts`、timeout 120s）、前回サンプル読み取り、異常判定14種、samples.jsonl／anomalies.jsonl への追記、1行サマリ出力 | **Rust に移植**（今回の本体） |

異常判定（`evaluate()`）は全14種を Python の dict 生成順（`kind` → `severity` → `detail`）まで含めて忠実に移植した: root_mismatch / finality_lag / tip_height_divergence / height_regressed / no_new_blocks（severity=info）/ cert_days_drop / cert_expiry_within_1y / evm_rpc_unreachable / evm_rpc_height_mismatch / evm_chain_id_changed / peers_below_3 / ecdsa_registration_missing / stage4_policy_missing / process_missing。

出力先ディレクトリは Python 版の「スクリプトのある場所」意味論を再現し、**実行ファイルのあるディレクトリ**を既定とした（`--dir <path>` で上書き可能）。これによりバイナリを `stability-24h/` に置けば Python 版と全く同じ場所に追記する。`--label` の既定値 `hourly` も同一。

## 2. 実装上の要点（既存移植の流儀に合わせた点）

- クレート構成は公開プロキシ移植（`rust-port/proxy/`）と同じ独立クレート形式（`[workspace]` + `[package]`、release プロファイル `debug = false`）。
- 依存は `serde_json`（`preserve_order` feature）のみ。キー順序の保持が JSONL バイト一致の前提になるため必須。SSH 実行は `std::process`、UTC 時刻整形（`datetime.now(timezone.utc).isoformat()` 相当）は依存追加なしに自前実装した。
- CPython とのバイト一致のために2つの小モジュールを自作した（プロキシ移植の `pyjson.rs` と同じ方針）:
  - `pydump.rs` — `json.dumps`（既定セパレータ `", "` / `": "`、`ensure_ascii=True` の `\uXXXX` エスケープ＋サロゲートペア）互換ライタ。float は ryu の最短表現で CPython の `repr` と一致させる。
  - `pyrepr.rs` — detail 文字列とサマリに埋め込まれる Python の `str()` / `repr()`（`{'node0': 16}` 形式の dict repr、`['no_new_blocks']` 形式の list repr、`None` 等）を再現。
- サマリ行の形式は Python の f 文字列とバイト単位で同一:
  `[{label}] {ts_utc} tip=… finalized=… mismatch=… peers=… evm_block_ms_med=… cert_days=… anomalies=[…]`

## 3. オフライン検証の結果（実 VPS・実ファイル不使用）

検証は `samples.jsonl` / `anomalies.jsonl` の **/tmp へのコピー** に対してのみ行った。Rust バイナリの `--replay` モード（SSH を一切使わず何も書かない）が担い、期待値は原版 `sample.py` の `evaluate()` とサマリ整形をそのまま使う Python ハーネスで生成した。

### 3.1 実績フィクスチャ（実データ17サンプル）
| 検査 | 結果 |
|---|---|
| JSON ラウンドトリップ（parse → CPython 形式 dumps が元行とバイト一致） | **17/17** |
| `evaluate()` が記録済み anomalies を再現 | **17/17**（Python ハーネス側の再計算でも 0 件不一致を確認） |
| anomalies.jsonl の再構成（ts_utc 結合・追記順） | **14/14 行一致** |
| サマリ行（Python 生成 vs Rust 生成） | **17/17 完全一致**（diff 空） |

### 3.2 合成フィクスチャ（全異常分岐の網羅）
実データは健全系（anomalies は no_new_blocks のみ）しか含まないため、実サンプルを変異させて **全14種の異常** を発火させる合成 samples.jsonl（10サンプル・異常22行）を別途作成し、同様に検証した。

| 検査 | 結果 |
|---|---|
| JSON ラウンドトリップ | **10/10** |
| `evaluate()` 再現（全14種の kind・detail 文字列・出現順を含む） | **10/10** |
| anomalies.jsonl 再構成 | **22/22 行一致** |
| サマリ行 | **10/10 完全一致** |

### 3.3 既知の微差（データ範囲外・実害なしと判断）
- float の指数表記域：CPython の `repr` は絶対値が 1e-4 未満または 1e16 以上で指数表記（`1e+20` 等）に切り替わるが、本サンプラーの記録値（残り日数・ms・CPU%）はその域に達しない。域内では全て一致することを上記フィクスチャで確認済み。
- プローブ失敗時の振る舞い：Python は timeout 時に未捕捉例外のトレースバックで終了する。Rust 版は `PROBE FAILED: …` を stderr に出して終了コード 1（通常のプローブ失敗時は Python と同じ文言・同じ末尾500文字）。終了コードと「サンプルを追記しない」点は同一で、stderr の文面のみ timeout 時に異なる。
- プローブが空出力を返した場合：Python は IndexError、Rust 版は終了コード 1。いずれも追記なしで失敗する。

## 4. 切替手順（今夜 20:30 の最終報告の後に行うこと）

前提： 最終報告 cron（`fortyx-stability-24h-final-report`）が完了し、毎時サンプリング cron の役目が終わっていること。本手順は **cron 定義の実行コマンド差し替えのみ** で、データ移行は不要（JSONL 形式がバイト互換のため、そのまま同じファイルへ追記を継続できる）。

1. バイナリ配置： `cp ~/workspace/fortyx/rust-port/sampler/target/release/fortyx-stability-sampler ~/workspace/fortyx/stability-24h/`（SHA-256 `ff1ba46a…` を配置後に照合）。出力先＝実行ファイルのディレクトリ、という意味論により `samples.jsonl` / `anomalies.jsonl` は従来どおり同ディレクトリへ追記される。
2. 疎通確認（任意・読み取り専用）： 配置したバイナリで `--replay ~/workspace/fortyx/stability-24h/samples.jsonl --anomalies ~/workspace/fortyx/stability-24h/anomalies.jsonl` を実行し、全行一致のままであることを再確認する（ファイルは変更されない）。
3. cron 切替： ジョブ `fortyx-stability-24h-sample` の実行コマンドを `python3 ~/workspace/fortyx/stability-24h/sample.py --label hourly` から `~/workspace/fortyx/stability-24h/fortyx-stability-sampler --label hourly` に変更する（ジョブ自体が継続運用される場合のみ。24時間検証の終了とともにジョブを止める判断なら、この切替自体が不要）。
4. 初回ライブ実行の確認： 切替後の最初の1サンプルについて、サマリ行の形式と追記された JSON 行が Python 時代の行と同形式であること、異常判定が従来どおり（健全時は no_new_blocks のみ等）であることを目視確認する。
5. 巻き戻し： cron の実行コマンドを `python3 …/sample.py --label hourly` に戻すだけ。`sample.py` は無変更で残してあり、データ形式も互換のため、切替期間中のサンプルも Python 版がそのまま前回値として読み込める。配置したバイナリは消しても残してもよい（残す場合は実行しなければ無害）。

## 5. 残りの Python 検証スクリプト類の棚卸しと優先順位案

ツリー全体には Python ファイルが約7,300件あるが、大半はスナップショットツリー（`app-current-20261120/`、`app-v182-src/`、`stage4-check/`、`work/verify*-extract/` 等）に重複収録された製品コード（`fortress/` ライブラリ）であり、「検証スクリプト」ではない。製品コード側の `vm_parity.py`、`formal_checks.py`、`transfer_verify.py` 等の同名モジュールは FORTE／コンパイラ正本化（A0〜A1）の文脈で扱うべきもので、本棚卸しの対象外とする。運用・検証目的の独立スクリプトは以下のとおり。

| スクリプト | 行数 | 用途 | 状態・性質 |
|---|---|---|---|
| `stability-24h/sample.py` | 261 | 常駐ネット安定性サンプラー（cron 常時稼働） | **本レポートで移植完了**（切替は最終報告後） |
| `work-ecdsa/ecdsa_diff_driver.py` | 160 | ネイティブ ECDSA の Py/Rust 差分ドライバ | 差分検証系。今後の FORTE A3 互換性検証でも同種の需要あり |
| `public-live-ops/fyx_e2e_test.py` | 45 | 公開経路の E2E 確認 | 公開環境の節目確認用 |
| `public-live-ops/fyx_replay_test.py` | 32 | 公開経路のリプレイ拒否確認 | 同上 |
| `rust-port/tools/parity.py` | 213 | Py/Rust レスポンスパリティ検査（プロキシ・UI 移植で使用） | 移植作業用。残る移植（ブリッジ道具等）でも再利用可 |
| `work-fap-phase1/phase2/dashboard/verify_dashboard.py` 他1件 | — | FAP ダッシュボード統合コピーの HTTP 検証 | FAP 側の検証資産 |
| `rust-port/spec/probe_live.py` / `probe_edge.py` | 49 / 32 | プロキシ移植時のライブ probe | 一回性・履歴的 |
| `work/verify_v176.py` | 171 | v1.7.6 / TX-SLIM v2 のライブ検証 | 一回性・履歴的 |
| `work-fullnode/fixture/tamper_server.py` | 66 | フルノード follower 検証用フィクスチャサーバ | テスト専用 |
| `scripts/verify_source_manifest.py`（各リリースツリー内） | 32 | リリースの SHA-256 マニフェスト検証 | リリース時に同梱バンドルで実行される小さな独立スクリプト |

優先順位案：
1. **sample.py** — 完了（本レポート）。cron で常時稼働する唯一の検証スクリプトであり、移植の実益が最も大きい。
2. **ecdsa_diff_driver.py** — 次点。FORTE A3 の差分検証が始まると同種ドライバの需要が再発するため、その時点で共通基盤ごと Rust 化するのが効率的。単独の先行移植は不要。
3. **fyx_e2e_test.py / fyx_replay_test.py** — 公開環境の定期確認を自動化する判断があれば、その時点で。現状は節目の手動実行で足りている。
4. **parity.py** — 残る移植作業（ブリッジ道具）の完了までは Python のままが合理的（検査対象と比較するための基準側ツールであるため）。
5. **それ以外**（probe_live/probe_edge、verify_v176、tamper_server、verify_dashboard 系、verify_source_manifest）— 一回性・テスト専用・同梱バンドルのため **移植しない** 判断を推奨。特に `verify_source_manifest.py` は「抽出したリリース側で動く」ことが要件であり、配布形態上 Python のままが適切。

## 6. 制約の遵守状況

- 本番切替・cron 変更・VPS への接続/書き込み： **いずれも行っていない**（検証は全て /tmp 上のフィクスチャコピーで実施）
- 既存ファイル（sample.py、samples.jsonl、anomalies.jsonl）： **無変更**（検証用ハーネスの import で生成された `__pycache__` は除去済み。samples.jsonl / anomalies.jsonl の更新時刻は定時 cron の 10:46 JST サンプルによるもの）
- ビルド： `cargo build --release --offline -j2`（並列度を絞り、ローカルキャッシュ済みクレートのみ使用）
- 追加費用ゼロ。ZERONYTH には触れていない
