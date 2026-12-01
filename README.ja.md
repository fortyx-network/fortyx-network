# FORTYX NETWORK

**耐量子・AIネイティブ Layer 1 ブロックチェーン**（研究開発用 devnet）

FORTYX は、耐量子セキュリティを核にした独立系 Layer 1 です。ネイティブ資産
**FYX**、デフォルト署名 **ML-DSA-65**（FIPS 204）、devnet 上で稼働中の
**zk-STARK シールドプール**、独自コントラクト言語 **FORTE**、EVM 互換実行
（Cancun、chain ID **913702**）、AI エージェント経済基盤（FAP）、
FORTYX AI ローカル推論サーブを含みます。

> **状態：研究開発用 devnet。メインネットは NO-GO です。**
> このリポジトリおよび公開 devnet で**実資産を使わないでください**。
> 外部セキュリティ監査は**未実施**です。
> ブリッジは Solana **devnet** と Ethereum **Sepolia テストネット**専用です。

## 公式サイト

- ダッシュボード: https://fortyx-dashboard.zerolayer-tools-01.workers.dev
- エクスプローラ: https://fortyx-explorer.zerolayer-tools-01.workers.dev

## コミュニティ

- Discord（FORTYX 公式サーバー）: https://discord.gg/gVXJcrQcP

## ダウンロード

- フルリリースパッケージ（v1.9、863,567,670 バイト、
  SHA-256 `a2c45c41ace57aaf61dd4139c96c323fab421305b395921258780a86760f1fc5`）:
  https://fortyx-dashboard.zerolayer-tools-01.workers.dev/downloads/FORTYX-NETWORK-v1.9-20261201.zip
- フルノードパッケージ（v0.1.1、10,822,692 バイト、
  SHA-256 `fb95d673d3ca7606c0e3dc98c7bc0a47ffa74597c0a726208325e78c2a3e2c9d`）:
  https://fortyx-dashboard.zerolayer-tools-01.workers.dev/downloads/fortyx-fullnode-v0.1.1-linux-x86_64.tar.gz
- フルノード導入ガイド:
  https://fortyx-dashboard.zerolayer-tools-01.workers.dev/downloads/FULLNODE_INSTALL_GUIDE_JA.md

フルノードパッケージは**未署名**です。利用前に必ず SHA-256 を照合してください。
公開同期リレーは未設置のため、同期元は運用者が用意する必要があります（導入ガイド参照）。

## このリポジトリについて

FORTYX NETWORK **v1.9 リリースパッケージ**から、本番で実際に動いている
コードとそのテスト一式を選別して収録したリポジトリです。zip との差分は
次のとおりです。

- 本ファイルと README.md 冒頭の案内を追加
- GitHub の1ファイル100 MB制限を超える AI モデル2点
  （`ai/app/models/qwen3-0.6b-q4_k_m.gguf`、`ai/app/merged/merged_q4_k_m.gguf`）は
  git 管理外（zip または GitHub Release の資産から取得し、同じパスに配置）
- その除外を記録する `.gitignore` を追加
- zip に含まれる重複コピー、差し替え済みの旧系譜、日付付きスナップショット、
  ラボ専用の実験コード、実行時生成物は除外（完全なツリーはリリース zip に
  そのまま残っています）
- クレート間の Cargo パス依存は、本番系譜である単一のチェーンソース
  （`chain/rust/`）へ付け替え済みで、このツリーだけで全クレートが
  ビルドできます

なお `SOURCE_MANIFEST_SHA256.json` と `scripts/verify_source_manifest.py` は
**リリース zip** の検証用です。このリポジトリに対して実行すると、選別で
除外したファイルが「不足」と報告されるのが正常です。

## 導入・ビルド

- ローカル4ノードテストネットのクイックスタート、構成、ビルド方法は
  英語版 [README.md](README.md) を参照してください（ビルド済みバイナリが
  `bin/` に同梱されており、動かすだけならビルド不要です）。
- 公開 devnet に接続するフルノードの導入は上記の導入ガイドを参照してください。
- リリースの変更点は [RELEASE_NOTES.md](RELEASE_NOTES.md) にあります。

## ライセンス

MIT License — [`app/LICENSE`](app/LICENSE) を参照
（Copyright (c) 2026 FORTRESS prototype contributors）。
