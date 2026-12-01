# 独立4ホスト BFT-lab 実施手順（未実施・ユーザー提供ホスト待ち）

2026-11-17 時点で、別IPの独立ホスト4台での試験は **未実施** です。作業環境は1台のみのため、
同一ホスト上の「別ループバックIP（127.0.0.11〜14）」によるリハーサルのみ行いました
（`scripts/rehearse_bft_distinct_ip_samehost.py`、結果 `docs/run_20261117/bft_rehearsal_samehost.json`）。
これは **独立ホスト要件を満たしません**（同一カーネル・CPU・ディスク、実ネットワークなし）。

> 注意: 本番稼働中のホスト（例: ZERONYTH チェーンが動いている VPS）は使用しないでください。
> 使い捨ての研究用ホスト4台（同一プライベートネットワーク）を用意してください。

## 必要なもの
- Linux ホスト4台、相互に到達可能な **プライベートIPv4**（10/8, 172.16/12, 192.168/16 のみ許可。公開IPはコードで拒否されます）
- 各ホストに Python 3.11+ と `pip install cryptography`、本プロジェクトのソース
- TCP `BASE_PORT`〜`BASE_PORT+3`（既定 18711〜18714）をホスト間で許可、インターネットには公開しない
- ネットワークバンドル（鍵を含む）を安全な経路で配布する手段（scp 等）

## 手順
例: `PEER_HOSTS="10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4"`

1. コーディネータ（どれか1台、例 10.0.0.1）で初期化（1回だけ）
   ```bash
   INIT_ONLY=1 PEER_HOSTS="10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4" FORTRESS_HOME=$HOME/fortyx-coord \
     bash scripts/launch_independent_node.sh
   tar czf network-bundle.tgz -C $HOME/fortyx-coord .
   ```
2. `network-bundle.tgz` を4台へ安全に配布（鍵を含むため取り扱い注意）
3. 各ホスト i（0..3）でノード起動
   ```bash
   NODE_INDEX=i NETWORK_BUNDLE=network-bundle.tgz \
     PEER_HOSTS="10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4" FORTRESS_HOME=$HOME/fortyx-node \
     bash scripts/launch_independent_node.sh
   ```
4. コーディネータで確定・障害・同期を確認（リハーサルスクリプトと同じ手順）
   ```bash
   cd <project>; python3 - <<'PY'
   from pathlib import Path
   from fortress.network import configure_transport, configure_peers, finalize_bft, request, _ports
   from fortress.storage import load
   home=Path.home()/'fortyx-coord'; cfg=load(home/'network.json')
   configure_transport(home); configure_peers(cfg)
   print([request(p,'/status')['height'] for p in _ports(cfg['base_port'],4)])
   PY
   ```
   - 4台稼働で `finalize_bft` を数ブロック実行 → 全ノードの height / latest_hash 一致
   - ホスト3でノードを停止（`kill` / `systemctl stop`）→ 3台で `finalize_bft` が確定すること
     （停止ノードがリーダーの高さでは round=1 以降でタイムアウト証明付き再提案が必要）
   - ホスト3を再起動 → `python3 -m fortress.network --home $HOME/fortyx-coord sync --from-port 18711 --to-port 18714`
     → 4台の head 一致、次ブロックで4台目もコミットに参加すること
5. ログ・各ノードの `/status`・`chain.json` のハッシュを保存して報告

## 既知の制約（残課題）
- 再起動ノードの追従は手動 `sync`（自動キャッチアップは未実装）
- コーディネータ集中型（faucet鍵で提案要求を認証）であり本番BFTではない
- リーダー停止時の round change はコーディネータ側の再試行に依存
