# FORTYX NETWORK v1.8.1 — EVM（v1.8.0）を v1.7.8 に移植し、常駐ネットを EVM 有効ジェネシスで立て直し（2026-11-18）

オーナー承認: 「今のFORTYXチェーンをEVM有効のジェネシスで立て直して」。
ジェネシスに `evm_mode: "evm-cancun-v1"` を加える変更だけが承認の対象。チェーン ID、ブランド、署名方式、バリデータ集合、鍵、初期配分はすべて変えていない。

## 1. 移植（v1.7.8 + EVM → v1.8.1）
- v1.7.8（9b00de1）に EVM のコミットを cherry-pick した。衝突は `core.rs` の proposal と `pyproject.toml` の 2 か所。
- proposal は v1.7.8 の高速化経路（fix1: 履歴をコピーせず借用、fix5: エンコード済み tx を再利用し、ヘッダを部品から正規化）をそのまま残した。`evm_receipts_root` は、フラグ ON のときだけ正規化ヘッダの部品に加える。
- `EvmBlockCtx::from_chain` が行っていたブロック履歴のディープコピーをやめ、借用に変えた（fix1 と同じ考え方）。
- Python 側の修正（本番投入時に見つかった不具合）:
  - `fortress/verified_history.py`: ジェネシスを再構築するときに `evm_mode` を渡していなかった。このため、EVM ジェネシスのチェーンが `untrusted genesis commitment` で拒否されていた。
  - `fortress/parallel.py`: `evm_raw_*` の tx（送信者が 0x アドレス）を含むブロックについて、ダッシュボードのプレビューが `malformed sender` で 503 を返していた。このようなブロックは逐次プランを返すように直した（コンセンサスでも EVM ブロックは逐次実行している）。
- バージョン: pyproject 1.8.1、`fortress-evm-rpc/1.8.1`。

## 2. テスト（ボックス）
- cargo: p2p 以外は 168 passed / 0 failed / 1 ignored。fortress-p2p は 53 passed / 1 failed。落ちるのは既知の不安定なテスト（dandelion）で、実行するたびに落ちるテストが変わる（1 回目は observer_first_seen_fractions、2 回目は fluff_delivers_to_all）。p2p のコードは v1.7.8 から変えていない。
- pytest `tests/test_evm_v180.py`: 6 passed。
- EEST Cancun state tests: 15,931 pass / 15 fail / 898 + 3 skip。fail の 15 件は v1.8.0 と同じ EIP-7610 で、revm 43.0.3 側の未実装によるもの。
- フラグ OFF のバイト同一性: 常駐チェーン（45 ブロック、移行前のもの）と v1.8.0 のフラグ OFF コーパス 3 本を、v1.7.8 と v1.8.1 の `fortress-core-cli verify-chain` で検証した。どれも ok で、最終 digest と state_roots 列が完全に一致した。さらに v1.8.1 で、フラグなしのジェネシスから旧ジェネシス d8e89a98… をバイト単位で再現できた。
- 4 ノードのローカルテストネット（フラグ ON、ML-DSA-65、mTLS）: ethers の e2e（deploy / get / set(42) / revert / 送金）が OK。node2 を止めて 3/4 で書き込み、再起動して /sync で追いつかせた後も、4 台の state root が一致した。RPC を再起動して再索引した後も、過去の receipt を返した。
- ベンチ（30 秒、各 1 回、同じ箱で順に実行。回数が少ないため参考値）:

| 構成 | 40tx TPS | 40tx p50 ms | 70tx TPS | 70tx p50 ms |
|---|---|---|---|---|
| v1.7.8 フラグ OFF | 398.7 | 95.5 | 490.0 | 140.6 |
| v1.8.1 フラグ OFF | 394.7 | 100.2 | 459.7 | 148.6 |
| v1.8.1 フラグ ON（ネイティブ送金） | 297.3 | 96.1 | 445.7 | 150.1 |

すべての回で失敗 tx は 0、ヘッダは一致・検証済み。フラグ OFF の差は 1〜6% で、ノイズの範囲とみられる（1 回ずつしか測っていないため断定はできない）。フラグ ON の 40tx では約 25% 下がった。原因（EVM のアカウントレコードがマークル木に加わることなど）はまだ切り分けていない。

## 3. 常駐ネットの立て直し（VPS、2026-11-18 19:42 JST）
- 旧ジェネシス: d8e89a981dfa545ef07ad4863c7a37fec07b0f1ff4cab07c60954406bb1a92b8（高さ 49 で停止）。
- 新ジェネシス: **38e3a66978f93f2ae504e9fa8654141740d3aa0c815c816283781d7c63ebc095**（fortress-local-devnet-10、FYX、slim-v2、ML-DSA-65、stake-weighted-v1、evm_mode evm-cancun-v1）。
- 生成は `fortress-core-cli genesis` で行った。入力は旧 chain.json の origin と validator_set（公開鍵のみ）。同じ入力で evm_mode を付けずに生成すると、旧ジェネシスと完全に一致することを確認した。state の非 EVM フィールドも完全に一致する。
- 鍵ファイル（validator.json、wallets、tls）はその場に残し、移動もコピーもしていない。
- EVM RPC: pm2 アプリ `fortyx-evm-rpc` が 127.0.0.1:18745 で待ち受ける（ループバックのみ。バイナリが非ループバックへの bind を拒否する）。
- 手順: `scripts/vps_regen_evm_v181.sh`。戻し方: `scripts/vps_rollback_evm_v181.sh`（TS=20261118-194224）。
