# FORTYX Guardian

FORTYX NETWORK 公式 Discord サーバーのコミュニティ＆セキュリティ Bot。
Rust（Serenity + Tokio）製、状態は SQLite に保存し、pm2 での常駐運用を想定しています。

**この Bot はウォレット接続・秘密鍵・シードフレーズを決して要求しません。**
This bot never asks for a wallet connection, a private key, or a seed phrase.

## 実装されている機能

| 領域 | 内容 |
|---|---|
| 多言語 | en / ja / zh-CN / ko。文言は `locales/<lang>.json` のフラットなキー管理（en がフォールバック）。コマンド説明も4言語にローカライズ |
| Verify 認証 | 参加時に Newcomer 付与 → パネル Button / `/verify` → **複合リスク判定**（アカウント年齢・アイコン未設定・失敗履歴・参加直後・不審なユーザー名）→ 低リスクはランダム算数課題、高リスクは **Rust 生成の画像 CAPTCHA**（歪み・回転・ノイズ線入り、回答は SHA-256 ハッシュで保存）→ 成功で Verified + Member 付与・Newcomer 解除 |
| 認証の堅牢性 | 試行回数制限（3回/課題）、有効期限（既定5分）、失敗が続くとクールダウン（既定1時間）、全ステップ監査ログ（SQLite + #moderation-logs）。Button / Modal / Select の custom_id はステートレス設計で **Bot 再起動後も動作**。パネルは起動時に存在確認して自動再設置 |
| 手動認証 | 画像が読めない人向けの代替経路として、運営専用のユーザーコンテキストメニュー **「Guardian: Manual Verify」** を用意 |
| 言語選択 | 認証直後・#choose-language パネル・`/language` から選択。1人1言語ロール（変更時は旧ロール解除）、SQLite に保存 |
| Security Guardian | 連続投稿・同一内容の繰り返し・大量メンション・招待リンク・フィッシング系 URL（Punycode / IP リテラル / ブランドなりすまし / 短縮 URL）・新規メンバーの外部リンクを検出。信頼ドメインと運営は例外。処分は段階制：**警告 → 10分タイムアウト → 60分タイムアウト＋運営通知**。理由つきで監査ログに記録 |
| Network Monitor | VPS の loopback プロキシ（8781 Dashboard 系 / 8782 Explorer 系）の **読み取り許可ルートのみ** を定期取得し、#network-status の常設メッセージを更新。異常時は #network-alerts へ通知（クールダウン＋復旧通知つき）。**ブロック生成時刻・生成間隔はチェーンのデータに存在しないため「取得不可」と表示**（誤認表示をしない）。EVM RPC の読み取りチェックは任意（既定 OFF） |
| スラッシュコマンド | 一般11種：`/help` `/verify` `/language` `/status` `/network` `/block` `/validators` `/docs` `/roadmap` `/ask` `/report`。運営6種：`/announce` `/maintenance` `/warn` `/timeout` `/unverify` `/guardian-status`。運営コマンドは Discord の権限設定（MODERATE_MEMBERS）と Bot 内のスタッフロール認可の **二重チェック** |
| コミュニティ交流 | #gm-gn で GM 系の挨拶に **自動リアクション**（GM→☀️💙🚀、GN→🌙✨。テキスト返信はしない）。Bot 自身・他 Bot の投稿は対象外、同一メッセージへの重複防止、ユーザー単位（既定10分）とチャンネル単位（既定10秒）のクールダウンつき。1日の GM 参加人数を **UTC 基準のユニークユーザー数** で SQLite に集計し、`/gm-stats` で表示（個人ランキングは既定 OFF、`GM_RANKING_ENABLED` でのみ有効化）。#global-chat 向けにメッセージのコンテキストメニュー **「Guardian: Translate」**（対象メッセージを自分の言語へ翻訳。AI Support と同じ上限・レート制限を通し、キー未設定時は利用不可と正直に返す）。Security Guardian は添付ファイルも検査対象とし、実行・スクリプト系拡張子は不審ファイルとして段階制処分の対象（#media-share を含む全チャンネル） |
| 公式アナウンス | `/announce` で下書きを作成（AI 翻訳は下書きのみ）→ 運営の **承認ボタン** を押したものだけが #announcements へ投稿される。却下・二重承認防止つき |
| AI Support | `/ask`。**API キーが無ければ無効化され、Bot 本体は正常動作**。月額ハードキャップ（既定 $5、SQLite で実績集計、上限到達で定型文に切替＝fail-closed）、ユーザー単位レート制限、FAQ キャッシュ、モデル名は環境変数で差し替え可能（既定 gpt-5-nano）。システムプロンプトで「検証済み事実のみ・未実装を完成済みと言わない・メインネット未開始」を固定 |
| デザイン | Embed は FORTYX 基調（黒 #0B0E13 / シルバー #C7CEDA / ネオンブルー #5CC9FF） |

## 構成

```
bot/
  Cargo.toml
  .env.example        # 設定サンプル（実値は書かない）
  assets/DejaVuSans-Bold.ttf   # CAPTCHA 画像生成用フォント（DejaVu ライセンス、後述）
  locales/            # en.json / ja.json / zh.json(= zh-CN) / ko.json
  src/
    main.rs      # エントリ、イベント振り分け
    config.rs    # 環境変数の読み込み（秘密情報はログに出さない）
    i18n.rs      # 4言語ローダ
    db.rs        # SQLite スキーマと永続化
    state.rs     # 共有状態
    util.rs      # 名前→ID 解決、スタッフ判定、Embed ヘルパ
    captcha.rs   # リスク判定・簡易課題・画像 CAPTCHA 生成
    verify.rs    # Verify フロー、言語選択、参加時処理、パネル維持
    security.rs  # メッセージ検査と段階制処分
    community.rs # GM/GN リアクション・集計、メッセージ翻訳
    monitor.rs   # チェーン監視（読み取り専用）
    ai.rs        # AI サポート（上限・レート制限・キャッシュ）
    commands.rs  # コマンド定義と一般コマンド
    admin.rs     # 運営コマンド、アナウンス承認フロー
```

チャンネル／ロールの ID はコードに固定していません。起動時に名前から解決し、
SQLite（`name_cache`）にキャッシュします。名前の照合は絵文字プレフィックス等を
除去した正規化名で行います。解決できないチャンネル／ロールがある場合、その機能
だけが安全に無効化されます（Discord 側の構築は別工程）。

## 設定（環境変数）

必須は `DISCORD_TOKEN` のみ。その他は `.env.example` を参照してください。
主なもの：

| 変数 | 既定値 | 説明 |
|---|---|---|
| `DISCORD_TOKEN` | （必須） | Bot トークン。ログ・コードに出力されません |
| `GUILD_ID` | なし | 設定時はコマンドをそのサーバー専用に登録 |
| `DATABASE_PATH` | `data/guardian.sqlite3` | SQLite の配置先 |
| `LOCALES_DIR` | `locales` | ロケールファイルの置き場 |
| `DASHBOARD_API_BASE` | `http://127.0.0.1:8781` | 監視用（読み取り専用プロキシ） |
| `EXPLORER_API_BASE` | `http://127.0.0.1:8782` | 監視用（読み取り専用プロキシ） |
| `MONITOR_EVM_ENABLED` | `false` | EVM RPC 読み取りチェックの有効化 |
| `MONITOR_INTERVAL_SECS` | `60` | 監視間隔 |
| `OPENAI_API_KEY` | なし | 無ければ AI 機能だけが無効化 |
| `OPENAI_MODEL` | `gpt-5-nano` | AI モデル名（差し替え可能） |
| `AI_MONTHLY_CAP_USD` | `5` | AI の月額ハードキャップ |
| `CAPTCHA_RISK_THRESHOLD` | `40` | この値以上のリスクで画像 CAPTCHA |
| `GM_USER_COOLDOWN_SECS` | `600` | GM/GN リアクションのユーザー単位クールダウン |
| `GM_CHANNEL_COOLDOWN_SECS` | `10` | GM/GN リアクションのチャンネル単位クールダウン |
| `GM_RANKING_ENABLED` | `false` | `/gm-stats` の個人ランキング表示（既定 OFF） |
| `STAFF_ROLE_NAMES` | `Founder,Administrator,Moderator,Core Developer` | Bot 内認可で使う運営ロール名 |
| `TRUSTED_DOMAINS` | `.env.example` 参照 | リンク検査の信頼ドメイン |

`.env` ファイルがカレントディレクトリにあれば自動で読みます（既存の環境変数が優先）。
トークンは `.env`（権限 0600）にのみ置き、ソース・ログ・Git に含めないでください。

## 必要な Discord 側の前提（別工程で実施）

- Developer Portal で **Server Members Intent** と **Message Content Intent** を有効化
- Bot ロールの権限是正（Administrator を外し、最小権限で再招待。推奨権限値 1411165318352）
- Guardian ロールを自動付与対象ロールより上に配置
- 7カテゴリー・37チャンネルと不足14ロールの作成（#faucet / #bridges / #dex は非公開で準備）

## ビルド

```bash
cargo build --release --locked
# バイナリ: target/release/fortyx-guardian
```

VPS には Rust ツールチェーンがないため、サンドボックス（glibc / アーキテクチャが
VPS と一致）でビルドしてバイナリのみを配置する運用です。配置・pm2 登録の手順は
`../SURVEY_VPS.md` の §3 を参照してください。

## ライセンスメモ

同梱フォント DejaVu Sans Bold は DejaVu Fonts License（パブリックドメインに近い
寛容なライセンス）に基づきます。本プロジェクト自体のライセンスは Cargo.toml を参照。
