# FORTYX 公開プロキシ Python → Rust 移植レポート

- 実施日: 2026-11-28（JST）
- 対象: VPS `~/fortyx/public/public_proxy.py`（pm2 アプリ `fortyx-public-proxy`）
- 成果物: Rust バイナリ `~/fortyx/public/fortyx-public-proxy`（VPS 配置済・本番稼働中）
  - SHA-256: `5a2be80fa2fba8a22ce96c45932187acb709bb759353bb32218364bcd7048609`
  - ソース: `~/workspace/fortyx/rust-port/proxy/`（Cargo プロジェクト）
- 結論: **パリティ検証 98/98 完全一致 + 補足検証一致を経て本番切替完了。実経路 E2E（faucet claim + 署名 tx submit + replay 拒否）も Rust 版経由で成功。**

---

## 1. 抽出した仕様（現行 Python 版の全挙動）

元ファイル: 397 行 / 22,752 B / md5 `1bdc15fc1592eacab43df4e0d18d6ed4`（切替直前にも同一 md5 を再確認 — 他ラインの変更なし）。
詳細な抽出仕様は `~/workspace/fortyx/rust-port/spec/SPEC_EXTRACTED.md`、検証に使った実ファイル控えは `spec/public_proxy_live.py`。

### 構成
- 1 プロセス 2 リスナー（状態は両サイト共有: レートバケット、API キャッシュ、同時実行セマフォ 12、inflight 集合、faucet DB）
  - dashboard: listen `127.0.0.1:8781` → target `127.0.0.1:8765`
  - explorer: listen `127.0.0.1:8782` → target `100.125.204.125:8770`
- 起動時 stdout: `[fortyx-public-proxy] {name} on {ip}:{port}`（dashboard → explorer の順）
- `Server: fortyx-public ` ヘッダ（末尾スペースあり）は Python 実装由来の癖ごと再現。

### GET / HEAD
- パス検査（クエリ含む raw path）: 600 文字超 / `/` で始まらない / `\` または `..` を含む → 400 `{"error":"bad path","public":"live-ops"}`
- allowlist: 静的ファイル集合 ∪ API 正規表現群。それ以外 → 403 `{"error":"not allowed on the public site",...}`。メソッド不一致 → 405（`Allow: GET, HEAD, POST` 付き）
- レート制限: IP 別 15/s・バースト 120（キー = `X-Fyx-Client-IP` または接続元、64 文字切詰、IPv6 は /64 文字列キー）、全体 100/s・バースト 300。バケット総数 >20,000 で全消去
- dashboard `/api/services` は upstream を引かず合成ボディ（251 B 固定）を返す
- API マイクロキャッシュ: キー = raw path 全体、TTL 2.0 s、200 のみ、両サイト共有、>2,000 件で全消去。HIT 時は `Cache-Control: public, max-age=2` + `X-Cache: HIT` のみ追加
- 同時実行セマフォ 12（非ブロッキング取得、失敗 → 503）
- upstream GET: ヘッダ `Accept-Encoding: identity` / `Host` / `Accept: */*` / `User-Agent: fortyx-public-proxy`、タイムアウト 20 s、読取上限 8,000,001 B（>8,000,000 → 502）
- HTML 加工: 最初の `<body[^>]*>` の直後にバナー挿入。dashboard のみ最初の `</body>` の前に LIVE_SCRIPT 挿入
- 応答ヘッダ順序: `Server`, `Date`, `Content-Type`, `Content-Length`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`、続いて extras（`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, upstream CSP 透過、`Cache-Control: public, max-age=2|60` — 結果として Cache-Control が二重に出る癖も再現）

### POST /api/faucet/claim（dashboard のみ、パス完全一致）
- `X-Fyx-Client-IP` を `ipaddress` 互換に正規化（IPv4 は正規形、IPv6 は /48 ネットワーク文字列）必須。欠如・不正 → 400 `client address unavailable`（fail-closed）
- Content-Type が `application/json`（`;` 以前、strip 後）でなく Transfer-Encoding がある場合も → 415。Content-Length は 1..200（数字以外・範囲外 → 413）
- 寛容 JSON parse。オブジェクトのキーはちょうど `{"address"}` のみ。アドレスは `fort1[0-9a-f]{40}` 完全一致（不一致 → 400 `bad_address`）
- 順序: レート（429 `burst` / retry 60）→ inflight（同一 ip_key+address が処理中 → 429 `burst` / 30）→ SQLite チェック
- SQLite `faucet_public.sqlite3`（claims/attempts、操作ごとに新規接続・autocommit）: attempts は 86,400 s で prune し**チェック前に記録**、600 s 内 ≥5 件 → `burst`（retry 600）/ IP またはアドレスで 86,400 s 内 claim あり → `ip_cooldown` / `address_cooldown` / 86,400 s 内 claim ≥100 → `global_cap`。拒否は 429 `{"error","code","retry_after": max(1,…)}`
- 転送: compact JSON `{"address":…}`、ヘッダ Host/Origin/Content-Type/Content-Length/`X-Fyx-Public-Client-IP`（ip_key の `/` より前）/UA、タイムアウト 60 s、読取上限 20,000 B。例外 → 502 `faucet service unavailable`
- upstream JSON が dict でない → ハンドラ異常終了（**無応答切断**を再現）。200 かつ truthy な `tx_hash` → claim 記録し 200 `{"tx_hash","height","block_hash","amount":10}`。他は err = `str(error or "faucet request rejected")` の先頭 160 文字、code は err に "already" を含めば `already_claimed`  else `rejected`、ステータスは upstream <500 → 400 / ≥500 → 503

### POST /api/transactions/submit（dashboard のみ）
- **厳密 JSON**: 重複キー（任意の深さ）、浮動小数・指数リテラル、NaN/Infinity → 400 `invalid JSON`。任意精度整数は可
- 形状はちょうど `{"tx": {…}}` のみ。Content-Length 1..120,000（上限 = 指示の 120 KB）
- レート: 共通 allow_rate（429 / retry 60）→ submit 専用（submit:ip 0.2/s・バースト 6、submit 全体 1.0/s・バースト 20 → 429 `rate_limited` / retry 10）
- dedup: sha256(raw body) が inflight にあれば 429 `in_progress` / retry 5
- 転送は raw バイトそのまま（Host/Origin/CT/CL/UA、60 s、読取上限 65,537）。接続例外 → 502 `submission service unavailable` / >65,536 → 502 `upstream response too large` / 非 JSON → 502 `upstream error`（いずれも code `upstream`）。成功時は upstream のステータス + ボディを verbatim 返却

### HTTP パーサ層（CPython `BaseHTTPRequestHandler` の癖まで再現）
- リクエスト行のパース段階エラー（文法不正、バージョン不正、バージョン ≥2.0、行 >65,536、2 ワード非 GET 行）は、プロキシの `log_message` オーバーライドが `self.path` 未設定で AttributeError を起こすため **全て無応答切断**（実プロキシの pm2 エラーログの traceback と生プローブで確認）
- ヘッダ段階エラーは応答する: ヘッダ行 >65,536 → 431 "Line too long"（explain は `got more than 65536 bytes when reading header line`）、ヘッダ行数（終端空行含む）>100 → 431 "Too many headers"
- 未知メソッド → 501 HTML ページ `Unsupported method ('{method}')`（Python repr 形式）
- **`send_error` は常に接続を閉じる**: `send_error` は内部で `send_header('Connection','close')` を送る副作用を持つため、エラー応答の後は常に接続が閉じられる（CPython 3.12.3 のソースで裏取り）。431 / 501 等のエラー応答後の接続クローズ挙動もこの癖に従う

上記のパーサ層の癖は、いずれも実プローブに加えて CPython 3.12.3 のソースで根拠を確認した上で再現した。

---

## 2. 実装

- 方式: FORTYX 既存 Rust 資産と同じ **std スレッド + 手書き HTTP/1.1**。ヘッダの順序・重複をバイト単位で制御する必要があるため、hyper / axum 等のフレームワークは不採用とした
- 新規依存は **rusqlite + sha2 のみ**（faucet の SQLite 操作と submit の dedup ハッシュ用）
- CPython 互換の JSON パーサ / 整形（厳密モードの重複キー・浮動小数・NaN 拒否、寛容モードの受理範囲を含む）と、`ipaddress` 互換のアドレス正規化を自前実装した
- ソース: `~/workspace/fortyx/rust-port/proxy/`（Cargo プロジェクト）

## 3. パリティ検証（切替の前提条件）

- 方法: VPS ステージングでモック upstream を相手に、Python 版と Rust 版へ同一リクエスト群を生ソケットで送り、応答をバイト単位で diff（正規化は `Date` と `retry_after` のみ）
- 結果: **98/98 完全一致**
  - 初回は 96/98 で、差分2件（431 の explain 文言、501 応答後の接続クローズ）はいずれも CPython ソースで根拠を確認して Rust 側を修正し、最終的に全件一致した
- 補足検証（いずれも Python 版と一致）:
  - 同時実行上限: 12 件が 200、超過 2 件が 503
  - レート制限: バースト 120 の受理と、時間経過後の補充回復
  - upstream 停止時: 502 を返す

## 4. 本番切替

- pm2 `fortyx-public-proxy` を Rust バイナリ（sha256 `5a2be80fa2fba8a22ce96c45932187acb709bb759353bb32218364bcd7048609`）へ差し替え済み（新 id 103 / pid 1567786、`pm2 save` 済み）
- メモリ: **25.2 MB → 4.4 MB**
- **fortyx-node0..3 は無再起動**（切替前後で pid 不変を確認）
- Python 版ファイル `public_proxy.py` は無変更で保持（ロールバック用）

## 5. ロールバック手順

1. `pm2 delete fortyx-public-proxy` で Rust 版アプリを削除する
2. 従来の Python interpreter 起動コマンドで `public_proxy.py` を再登録・起動する
3. `pm2 save` を実行する

## 6. 実経路検証（切替後）

- ループバック origin 経由で、読取ルートと拒否系バッテリー（allowlist 外・ヘッダ欠如・不正 JSON 等）が全て通過
- 既存テスト手順で実フローを確認:
  - **faucet claim 実成功**（height 11、+10 FYX）
  - **署名済み tx submit 実成功**（height 12、`quorum_committed: true`、残高遷移一致）
  - **replay 拒否**（400 nonce mismatch）
- チェーン高は切替前の 10 から連続している

## 7. 残課題

- JSON の lone-surrogate / UTF-16、UTF-32 BOM、深さ 500 超の3点は、Python 版と Rust 版で内部経路は異なるものの、結果的に同じ無応答切断・拒否に収まる**受容済み微差異**として明記する
- レート枯渇点での 429 件数の差は、同一パラメータ下での処理速度差（壁時計によるバケット補充）に由来するものであり、仕様差ではない
- ステージング用の一時プロセスは全て停止済み