# public_proxy.py 仕様抽出（2026-11-28、実ソース + VPS 実挙動プローブ + CPython 3.12.3 stdlib ソースで確定）

## 全体
- 1プロセス2リスナ: dashboard 127.0.0.1:8781 → 127.0.0.1:8765 / explorer 127.0.0.1:8782 → 100.125.204.125:8770
- 起動時 stdout: `[fortyx-public-proxy] {name} on {ip}:{port}`（dashboard→explorer の順）
- 状態は両サイト共有: レートバケット、APIキャッシュ、同時実行セマフォ(12)、inflight 集合、faucet DB

## GET/HEAD
- 検証順: (1) raw(=self.path、'//'正規化後) が長さ>600 / '/'始まりでない / '\\'含む / '..'含む → 400 {"error":"bad path","public":"live-ops"}
  (2) 静的集合 or API正規表現に一致しなければ 403 "not allowed on the public site"
  (3) レート制限（後述）超過 → 429 "rate limited"
- dashboard の /api/services は合成応答（上流へ行かない・キャッシュ対象外）:
  {"network": "FYX research-only", "web_signed_transactions": true, "faucet_claims": true, "production_ready": false, "public_read_only": false, "public_faucet": {"amount": 10, "per_ip_seconds": 86400, "per_address_seconds": 86400, "global_daily": 100}} (251 bytes, CT=application/json; charset=utf-8)
- API パスは micro-cache（キー=raw 全体、TTL 2.0s、200のみ保存、>2000件で全消去、両サイト共有）。HIT 時は X-Frame-Options 等を付けず Cache-Control: public, max-age=2 + X-Cache: HIT のみ
- 上流取得: GET、ヘッダ順 = リクエスト行, Accept-Encoding: identity, Host: {target}, Accept: */*, User-Agent: fortyx-public-proxy。timeout 20s。読取上限 8,000,001 bytes、超過 → 502 "upstream response too large"。例外 → 502 "upstream unavailable"
- HTML 書換: CT が text/html で始まり status 200 のとき、最初の `<body[^>]*>` の直後に BANNER を挿入。dashboard はさらに最初の `</body>` の直前に LIVE_SCRIPT を挿入
- 応答ヘッダ（_send）: Server: "fortyx-public "（末尾スペース）, Date, Content-Type, Content-Length, X-Content-Type-Options: nosniff, Cache-Control: no-store, 続いて extras 順 = X-Frame-Options: DENY, Referrer-Policy: no-referrer, [上流CSPがあれば Content-Security-Policy], [API: Cache-Control: public, max-age=2 / 静的200: max-age=60]（Cache-Control が二重に出るのが正）
- _deny 系 CT は application/json（charset なし）。405 のみ Allow: GET, HEAD, POST が付く

## allowlist
- SEG = [A-Za-z0-9_.:x-]{1,140}
- dashboard 静的: /, /assets/dashboard.css, /assets/dashboard.js, /assets/i18n.js, /assets/fortyx.css, /assets/fortyx.js, /assets/fyx_wallet_v13.js, /assets/wallet_connect.js, /assets/wallet_connect_wc.js, /assets/fortyx-coin.webp, /assets/fortyx-wordmark.svg, /favicon.svg
- dashboard API: /api/(overview|status|nodes|health|blocks|transactions|staking|amm|amm/quote|agents|contracts|shards|parallel|interop|search|compatibility|readiness|auto|p2p/status|services|wallet/derive) / /api/(block|tx|account|staking|contract|wallet/history)/SEG / /api/parallel/\d{1,9} / /api/proof/\d{1,9}/\d{1,6}
- explorer 静的: /, /index.html, /assets/explorer.css, /assets/explorer.js, /assets/i18n.js, /assets/fortyx.css, /assets/fortyx-coin.webp, /assets/fortyx-wordmark.svg, /favicon.svg
- explorer API: /api/(health|stats|blocks|txs|validators|bridge|stark-pool|pool|evm|search) / /api/(block|tx|address)/SEG

## レート制限（token bucket, monotonic, f64）
- allow_rate(client): client = X-Fyx-Client-IP ヘッダ or 接続元IP、64文字切り捨て。':' を含めば先頭4グループ + "::/64" をキー化。per-IP 15/s burst 120、global 100/s burst 300（IP 側を先に消費、失敗時は global を消費しない）。バケット総数 >20000 で全消去
- allow_submit(ip): "submit:"+ip で 0.2/s burst 6、"submit:*global*" で 1.0/s burst 20（同一バケット表を共有）

## POST 共通（dashboard のみ、パス完全一致・クエリ含む）
- ip_key = _norm_ip(X-Fyx-Client-IP) — ヘッダ必須。欠如/不正 → 400 {"error":"client address unavailable","code":"bad_request"}
  _norm_ip: IPv4 は正規形、IPv6 は /48 ネットワーク文字列（例 2001:db8:abcd::/48）
- CT が application/json（';'前を strip）でない or Transfer-Encoding あり → 415 "JSON body required"
- Content-Length が数字でない or 範囲外 → 413 "request body too large"（faucet: 1..200 / submit: 1..120000）
- POST 系のエラー/成功は _fj 形式: CT=application/json; charset=utf-8、ボディは {"error":..., "code":...} 等

## faucet (POST /api/faucet/claim)
- JSON parse（通常の json.loads、重複キーは後勝ち）失敗 → 400 "invalid JSON"
- obj が dict でキー集合がちょうど {"address"}、値が str で `fort1[0-9a-f]{40}` 全体一致 → でなければ 400 {"error":"address must be fort1 followed by 40 hex characters","code":"bad_address"}
- allow_rate(ip_key) 失敗 → 429 {"error":"rate limited","code":"burst","retry_after":60}
- inflight（ip_key と addr を同一集合で管理）重複 → 429 {"error":"a claim from this network is already in progress","code":"burst","retry_after":30}
- faucet_check (sqlite faucet_public.sqlite3、claims/attempts、毎回新規接続・autocommit):
  attempts の 86400s 超を削除 → 同 ip の直近600s の attempts 数 n を数え今回分を INSERT → n>=5 なら ("burst","too many faucet attempts from this network; wait 10 minutes",600)
  → ip の直近86400s の claim があれば ("ip_cooldown","this network already claimed test FYX in the last 24 hours", last+86400-now)
  → address 同様 ("address_cooldown", ...)
  → 直近86400s の claims 総数 >=100 なら ("global_cap","the public faucet daily limit has been reached", min_created+86400-now)
  拒否時: 429 {"error":msg,"code":code,"retry_after":max(1,retry)}
- 転送: POST 上流 /api/faucet/claim、ボディ {"address":"..."}（compact）、ヘッダ Host/Origin: http://{target}, CT json, CL, X-Fyx-Public-Client-IP: ip_key の '/' 前、UA。timeout 60s、応答読取上限 20000 bytes。例外 → 502 {"error":"faucet service unavailable","code":"upstream"}
- 応答 JSON（dict でなければハンドラ異常終了＝無応答切断）: status 200 かつ tx_hash が真 → claims に記録し 200 {"tx_hash":...,"height":...,"block_hash":...,"amount":10}
  それ以外: err = str(error フィールド or "faucet request rejected")[:160]、"already" を含めば code="already_claimed"  else "rejected"、ステータスは上流<500→400 / >=500→503

## submit (POST /api/transactions/submit)
- 厳密 JSON: 重複キー（全階層）/ 小数・指数リテラル / NaN・Infinity は全て 400 "invalid JSON"。整数は任意精度で可
- 形状: dict でキー集合がちょうど {"tx"}、tx が dict → でなければ 400 "expected a JSON object with a single 'tx' object"
- allow_rate → 429 {"error":"rate limited","code":"burst","retry_after":60}
- allow_submit → 429 {"error":"too many submissions from this network; wait a few seconds","code":"burst","retry_after":10}
- dedup: sha256(raw body) が処理中と重複 → 429 {"error":"this transaction is already being submitted","code":"in_progress","retry_after":5}
- 転送: raw body そのまま、ヘッダ Host/Origin/CT/CL/UA、timeout 60s、応答上限 65537 bytes 読取
  例外 → 502 "submission service unavailable" / >65536 → 502 "upstream response too large" / JSON として読めない → 502 "upstream error"（いずれも code:"upstream"）
  成功時: 上流ステータスとボディをそのまま返却（CT=application/json; charset=utf-8）

## HTTP サーバ挙動（BaseHTTPRequestHandler 3.12.3 の再現点）
- 応答ステータス行は常に HTTP/1.1。Server ヘッダは "fortyx-public "（末尾スペースあり）
- リクエスト行 >65536 bytes → **無応答切断**（send_error 内の log_message が self.path 未設定で AttributeError になるため。以後のパース段エラーも同経路は全て無応答切断）
- 単語数が 2/3 以外、バージョン不正（HTTP/ 始まりでない・数値でない・要素数≠2・要素>10桁）、バージョン >= 2.0、2単語で GET 以外 → 全て無応答切断
- 2単語 GET は HTTP/0.9 扱い: ステータス行・ヘッダを一切付けずボディのみ返して切断
- パス先頭の '//' は '/' 1個に正規化（gh-87389）
- ヘッダ行 >65536 bytes → 431 "Line too long"（explain "header line"）/ ヘッダ行数（終端空行を含む）>100 → 431 "Too many headers"（explain "got more than 100 headers"）。この段では self.path 設定済みのため通常の HTML エラー応答になる
- 未知メソッド → 501 HTML（メッセージ "Unsupported method ('{method}')"- %r 表記）。send_error は Connection: close ヘッダを付けるが close_connection フラグは変えない（HTTP/1.1 では接続が維持されうる）
- send_error の HTML テンプレートは実解釈系の DEFAULT_ERROR_MESSAGE（<!DOCTYPE HTML> 版、末尾 \n）。message/explain は html.escape(quote=False)
- Connection 判定はヘッダ値の完全一致（lower 後 == 'close' / 'keep-alive'、トークン分割なし）。最初の同名ヘッダが有効
- Expect: 100-continue（lower 完全一致、要求バージョン >= HTTP/1.1 の文字列比較）→ パース直後に "HTTP/1.1 100 Continue\r\n\r\n" を送る
- GET 系はリクエストボディを読まない。POST の 405 経路も読まない
- ログ（stderr）: `[{name}] {command} {path(?以降除去,120字)} {code}`、send_error 時は message 版＋code 版の2行
