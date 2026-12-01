#!/usr/bin/env python3
"""FORTYX public filter proxy (stdlib only).

Listens ONLY on 127.0.0.1 and is reached solely through the outbound
Cloudflare Tunnel (Workers VPC). Forwards GET/HEAD for an allowlist of UI
pages, static assets and read-only /api routes. Writable surface is exactly
two dashboard POST routes, both forwarded under strict proxy-side checks:
  - /api/faucet/claim          (owner-approved 2026-11-18, quota-limited)
  - /api/transactions/submit   (browser-signed txs only; the server never
                                signs for visitors -- enabled 2026-11-28 on
                                the owner's "open the operations" order)
Everything else is 403/405. Host/operator functions (node & BFT ports,
EVM RPC, FAP daemon, backend direct ports) are never routed here.
  127.0.0.1:8781 -> dashboard  127.0.0.1:8765
  127.0.0.1:8782 -> explorer   100.125.204.125:8770 (its only bind)
"""
import hashlib, http.client, ipaddress, json, os, re, sqlite3, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEG = r"[A-Za-z0-9_.:x-]{1,140}"
SITES = {
    "dashboard": {
        "listen": ("127.0.0.1", 8781), "target": ("127.0.0.1", 8765),
        "static": {"/", "/assets/dashboard.css", "/assets/dashboard.js", "/assets/i18n.js",
                   "/assets/fortyx.css", "/assets/fortyx.js", "/assets/fyx_wallet_v13.js",
                   "/assets/wallet_connect.js", "/assets/wallet_connect_wc.js",
                   "/assets/fortyx-coin.webp", "/assets/fortyx-wordmark.svg", "/favicon.svg"},
        "api": [r"/api/(overview|status|nodes|health|blocks|transactions|staking|amm|amm/quote|agents|contracts|"
                r"shards|parallel|interop|search|compatibility|readiness|auto|p2p/status|services|wallet/derive)",
                rf"/api/(block|tx|account|staking|contract|wallet/history)/{SEG}",
                r"/api/parallel/\d{1,9}", r"/api/proof/\d{1,9}/\d{1,6}"],
    },
    "explorer": {
        "listen": ("127.0.0.1", 8782), "target": ("100.125.204.125", 8770),
        "static": {"/", "/index.html", "/assets/explorer.css", "/assets/explorer.js", "/assets/i18n.js",
                   "/assets/fortyx.css", "/assets/fortyx-coin.webp", "/assets/fortyx-wordmark.svg",
                   "/favicon.svg"},
        "api": [r"/api/(health|stats|blocks|txs|validators|bridge|stark-pool|pool|evm|search)",
                rf"/api/(block|tx|address)/{SEG}"],
    },
}
for s in SITES.values():
    s["api_re"] = re.compile("^(?:" + "|".join(s["api"]) + ")$")

MAX_PATH, MAX_RESP = 600, 8_000_000
RATE, BURST = 15.0, 120.0         # per client IP (IPv6 keyed by /64)
G_RATE, G_BURST = 100.0, 300.0    # global cap across all clients          # per client IP (X-Fyx-Client-IP set by the Worker)
GLOBAL_CONCURRENCY = threading.BoundedSemaphore(12)
API_CACHE_TTL = 2.0              # micro-cache to shield the backend
BANNER = (b'<div role="status" class="fyx-public-live" '
          b'style="margin:0;padding:8px 14px;background:#0a1628;color:#9fd0ff;'
          b'font:13px/1.5 system-ui,sans-serif;border-bottom:1px solid #1d3a5f;text-align:center">'
          b'PUBLIC LIVE &middot; FORTYX NETWORK research devnet &middot; '
          b'browser-wallet operations are enabled on this site; operator / host functions are not exposed here; '
          b'the test-FYX faucet is limited to 1 claim per day</div>')
# Dashboard-only fixups replacing the old read-only branch in dashboard.js
# (which keys off .fyx-public-readonly): keep the public faucet panel layout
# (operator CLI panel hidden, public claim note shown) now that the wallet
# itself is enabled. Runs on window load, after dashboard.js init.
LIVE_SCRIPT = (b'<script>(function(){function adj(){var fv=document.getElementById("view-faucet");'
               b'if(!fv)return;var f=document.getElementById("fyx-faucet-form");'
               b'if(f&&f.closest("article"))f.closest("article").classList.add("hidden");'
               b'fv.querySelectorAll(\'.section-intro .tag,[data-i18n="idx.faucet.002"],[data-i18n="idx.faucet.010"]\')'
               b'.forEach(function(el){el.classList.add("hidden")});'
               b'var pn=document.getElementById("fyx-public-faucet-note");if(pn)pn.hidden=false;'
               b'var fr=document.getElementById("fyx-browser-faucet-result");if(fr)fr.textContent="";}'
               b'if(document.readyState==="complete")adj();else window.addEventListener("load",adj);})();</script>')

# ---- public submit (owner order 2026-11-28): browser-signed tx submission ----
# The visitor's browser wallet signs; this proxy only forwards the signed
# tx to the dashboard gateway, which verifies the signature itself. No key
# material ever reaches the server side of this route.
SUBMIT_PATH = "/api/transactions/submit"
SUBMIT_MAX_BODY = 120000             # mirrors the dashboard gateway's own cap
SUBMIT_RATE, SUBMIT_BURST = 0.2, 6   # per client IP: ~12/min sustained
SUBMIT_G_RATE, SUBMIT_G_BURST = 1.0, 20  # global submit cap
_submit_inflight = set()

def allow_submit(ip):
    now = time.monotonic()
    with _lock:
        return _take("submit:" + ip, SUBMIT_RATE, SUBMIT_BURST, now) and \
               _take("submit:*global*", SUBMIT_G_RATE, SUBMIT_G_BURST, now)

# ---- public faucet (owner-approved 2026-11-18) ----
FAUCET_PATH = "/api/faucet/claim"
FAUCET_AMOUNT = 10                   # fixed; dashboard gateway is started with faucet_amount=10
FAUCET_IP_WINDOW = 86400             # 1 successful claim per client IP (IPv4 /32, IPv6 /48) per 24h
FAUCET_ADDR_WINDOW = 86400           # proxy-side; the gateway enforces the same 24h per-address window
FAUCET_ATTEMPTS = (5, 600)           # max 5 attempts per IP per 10 min (burst)
FAUCET_GLOBAL_DAILY = 100            # max successful public claims per rolling 24h (all visitors)
FAUCET_MAX_BODY = 200
FAUCET_ADDR_RE = re.compile(r"fort1[0-9a-f]{40}")
FAUCET_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "faucet_public.sqlite3")
_flock = threading.Lock()
_inflight = set()

def _fdb():
    db = sqlite3.connect(FAUCET_DB, timeout=5, isolation_level=None)
    db.execute("CREATE TABLE IF NOT EXISTS claims (ip TEXT, address TEXT, created INTEGER, tx_hash TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS attempts (ip TEXT, created INTEGER)")
    return db

def _norm_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.version == 6:
        return str(ipaddress.ip_network(f"{a}/48", strict=False))
    return str(a)

def faucet_check(ip_key, addr, now):
    """Return (code, message, retry_after) if refused, else None. Records the attempt."""
    with _flock, _fdb() as db:
        db.execute("DELETE FROM attempts WHERE created < ?", (now - 86400,))
        n = db.execute("SELECT COUNT(*) FROM attempts WHERE ip=? AND created>=?", (ip_key, now - FAUCET_ATTEMPTS[1])).fetchone()[0]
        db.execute("INSERT INTO attempts VALUES (?,?)", (ip_key, now))
        if n >= FAUCET_ATTEMPTS[0]:
            return ("burst", "too many faucet attempts from this network; wait 10 minutes", FAUCET_ATTEMPTS[1])
        row = db.execute("SELECT MAX(created) FROM claims WHERE ip=? AND created>=?", (ip_key, now - FAUCET_IP_WINDOW)).fetchone()
        if row[0]:
            return ("ip_cooldown", "this network already claimed test FYX in the last 24 hours", row[0] + FAUCET_IP_WINDOW - now)
        row = db.execute("SELECT MAX(created) FROM claims WHERE address=? AND created>=?", (addr, now - FAUCET_ADDR_WINDOW)).fetchone()
        if row[0]:
            return ("address_cooldown", "this address already claimed test FYX in the last 24 hours", row[0] + FAUCET_ADDR_WINDOW - now)
        g = db.execute("SELECT COUNT(*), MIN(created) FROM claims WHERE created>=?", (now - 86400,)).fetchone()
        if g[0] >= FAUCET_GLOBAL_DAILY:
            return ("global_cap", "the public faucet daily limit has been reached", (g[1] or now) + 86400 - now)
    return None

def faucet_record(ip_key, addr, now, tx_hash):
    with _flock, _fdb() as db:
        db.execute("INSERT INTO claims VALUES (?,?,?,?)", (ip_key, addr, now, tx_hash))
_buckets, _lock, _cache = {}, threading.Lock(), {}

def _take(key, rate, burst, now):
    tokens, last = _buckets.get(key, (burst, now))
    tokens = min(burst, tokens + (now - last) * rate)
    if tokens < 1:
        _buckets[key] = (tokens, now); return False
    _buckets[key] = (tokens - 1, now); return True

def allow_rate(ip):
    if ":" in ip:
        ip = ":".join(ip.split(":")[:4]) + "::/64"
    now = time.monotonic()
    with _lock:
        if len(_buckets) > 20000:
            _buckets.clear()
        return _take(ip, RATE, BURST, now) and _take("*global*", G_RATE, G_BURST, now)

def make_handler(name, site):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "fortyx-public"; sys_version = ""
        def log_message(self, fmt, *a):
            sys.stderr.write(f"[{name}] {self.command} {self.path.split('?')[0][:120]} {a[1] if len(a) > 1 else ''}\n")
        def _send(self, code, body, ctype="application/json", extra=None, head=False):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if not head:
                self.wfile.write(body)
        def _deny(self, code, msg):
            self._send(code, json.dumps({"error": msg, "public": "live-ops"}).encode(),
                       extra={"Allow": "GET, HEAD, POST"} if code == 405 else None,
                       head=self.command == "HEAD")
        def _client(self):
            return (self.headers.get("X-Fyx-Client-IP") or self.client_address[0])[:64]
        def do_GET(self, head=False):
            raw = self.path
            if len(raw) > MAX_PATH or not raw.startswith("/") or "\\" in raw or ".." in raw:
                return self._deny(400, "bad path")
            path, _, query = raw.partition("?")
            if not (path in site["static"] or site["api_re"].match(path)):
                return self._deny(403, "not allowed on the public site")
            if not allow_rate(self._client()):
                return self._deny(429, "rate limited")
            if name == "dashboard" and path == "/api/services":
                body = json.dumps({"network": "FYX research-only", "web_signed_transactions": True,
                                   "faucet_claims": True, "production_ready": False,
                                   "public_read_only": False,
                                   "public_faucet": {"amount": FAUCET_AMOUNT, "per_ip_seconds": FAUCET_IP_WINDOW,
                                                     "per_address_seconds": FAUCET_ADDR_WINDOW, "global_daily": FAUCET_GLOBAL_DAILY}}).encode()
                return self._send(200, body, "application/json; charset=utf-8", head=head)
            is_api = path.startswith("/api/")
            key = raw
            if is_api:
                hit = _cache.get(key)
                if hit and time.monotonic() - hit[0] < API_CACHE_TTL:
                    return self._send(hit[1], hit[3], hit[2], {"Cache-Control": "public, max-age=2", "X-Cache": "HIT"}, head)
            if not GLOBAL_CONCURRENCY.acquire(timeout=10):
                return self._deny(503, "busy")
            try:
                conn = http.client.HTTPConnection(*site["target"], timeout=20)
                conn.request("GET", raw, headers={"Host": "%s:%d" % site["target"], "Accept": "*/*",
                                                  "User-Agent": "fortyx-public-proxy"})
                resp = conn.getresponse()
                body = resp.read(MAX_RESP + 1)
                status, ctype = resp.status, resp.getheader("Content-Type", "application/octet-stream")
                csp = resp.getheader("Content-Security-Policy")
                conn.close()
            except (OSError, http.client.HTTPException):
                return self._deny(502, "upstream unavailable")
            finally:
                GLOBAL_CONCURRENCY.release()
            if len(body) > MAX_RESP:
                return self._deny(502, "upstream response too large")
            if ctype.startswith("text/html") and status == 200:
                body = re.sub(rb"(<body[^>]*>)", lambda m: m.group(1) + BANNER, body, count=1)
                if name == "dashboard":
                    body = re.sub(rb"</body>", lambda m: LIVE_SCRIPT + m.group(0), body, count=1)
            extra = {"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}
            if csp:
                extra["Content-Security-Policy"] = csp
            if is_api:
                extra["Cache-Control"] = "public, max-age=2"
                if status == 200:
                    if len(_cache) > 2000:
                        _cache.clear()
                    _cache[key] = (time.monotonic(), status, ctype, body)
            elif status == 200:
                extra["Cache-Control"] = "public, max-age=60"
            self._send(status, body, ctype, extra, head)
        def do_HEAD(self):
            self.do_GET(head=True)
        def _no(self):
            self._deny(405, "method not allowed on the public site")
        def _fj(self, code, obj):
            self._send(code, json.dumps(obj).encode(), "application/json; charset=utf-8")
        def do_POST(self):
            # Writable public routes (dashboard only): browser-signed tx
            # submission and the quota-limited faucet claim. Everything
            # else stays 405, on both sites.
            if name == "dashboard" and self.path == SUBMIT_PATH:
                return self._submit_post()
            if name != "dashboard" or self.path != FAUCET_PATH:
                return self._no()
            ip_key = _norm_ip(self.headers.get("X-Fyx-Client-IP") or "")
            if not ip_key:
                return self._fj(400, {"error": "client address unavailable", "code": "bad_request"})
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json" or self.headers.get("Transfer-Encoding"):
                return self._fj(415, {"error": "JSON body required", "code": "bad_request"})
            cl = self.headers.get("Content-Length", "")
            if not cl.isdigit() or not 1 <= int(cl) <= FAUCET_MAX_BODY:
                return self._fj(413, {"error": "request body too large", "code": "bad_request"})
            raw = self.rfile.read(int(cl))
            try:
                obj = json.loads(raw)
            except ValueError:
                return self._fj(400, {"error": "invalid JSON", "code": "bad_request"})
            addr = obj.get("address") if type(obj) is dict and set(obj) == {"address"} else None
            if type(addr) is not str or not FAUCET_ADDR_RE.fullmatch(addr):
                return self._fj(400, {"error": "address must be fort1 followed by 40 hex characters", "code": "bad_address"})
            if not allow_rate(ip_key):
                return self._fj(429, {"error": "rate limited", "code": "burst", "retry_after": 60})
            now = int(time.time())
            with _flock:
                busy = ip_key in _inflight or addr in _inflight
                if not busy:
                    _inflight.update((ip_key, addr))
            if busy:
                return self._fj(429, {"error": "a claim from this network is already in progress", "code": "burst", "retry_after": 30})
            try:
                return self._faucet_forward(ip_key, addr, now)
            finally:
                with _flock:
                    _inflight.discard(ip_key); _inflight.discard(addr)
        def _faucet_forward(self, ip_key, addr, now):
            refused = faucet_check(ip_key, addr, now)
            if refused:
                code, msg, retry = refused
                return self._fj(429, {"error": msg, "code": code, "retry_after": max(1, int(retry))})
            if not GLOBAL_CONCURRENCY.acquire(timeout=10):
                return self._fj(503, {"error": "busy", "code": "busy"})
            try:
                body = json.dumps({"address": addr}, separators=(",", ":")).encode()
                conn = http.client.HTTPConnection(*site["target"], timeout=60)
                tgt = "%s:%d" % site["target"]
                conn.request("POST", FAUCET_PATH, body=body, headers={
                    "Host": tgt, "Origin": "http://" + tgt, "Content-Type": "application/json",
                    "Content-Length": str(len(body)), "X-Fyx-Public-Client-IP": ip_key.split("/")[0],
                    "User-Agent": "fortyx-public-proxy"})
                resp = conn.getresponse()
                rbody = resp.read(20000)
                status = resp.status
                conn.close()
            except (OSError, http.client.HTTPException):
                return self._fj(502, {"error": "faucet service unavailable", "code": "upstream"})
            finally:
                GLOBAL_CONCURRENCY.release()
            try:
                r = json.loads(rbody)
            except ValueError:
                r = {}
            if status == 200 and r.get("tx_hash"):
                faucet_record(ip_key, addr, now, r["tx_hash"])
                return self._fj(200, {"tx_hash": r["tx_hash"], "height": r.get("height"), "block_hash": r.get("block_hash"),
                                      "amount": FAUCET_AMOUNT})
            err = str(r.get("error") or "faucet request rejected")[:160]
            code = "already_claimed" if "already" in err else "rejected"
            return self._fj(400 if status < 500 else 503, {"error": err, "code": code})
        def _submit_post(self):
            # Forward ONE browser-signed tx to the dashboard gateway. The
            # gateway re-checks Host/Origin itself, so -- exactly like the
            # Tailscale proxy and the faucet forwarder -- this proxy asserts
            # the loopback origin on the forwarded request and compensates
            # with its own strict checks here: Worker client-IP header
            # required, JSON shape pinned to {"tx": {...}}, duplicate JSON
            # keys and non-finite numbers rejected, per-IP + global submit
            # rate limits, and identical-body in-flight dedup.
            ip_key = _norm_ip(self.headers.get("X-Fyx-Client-IP") or "")
            if not ip_key:
                return self._fj(400, {"error": "client address unavailable", "code": "bad_request"})
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json" or self.headers.get("Transfer-Encoding"):
                return self._fj(415, {"error": "JSON body required", "code": "bad_request"})
            cl = self.headers.get("Content-Length", "")
            if not cl.isdigit() or not 1 <= int(cl) <= SUBMIT_MAX_BODY:
                return self._fj(413, {"error": "request body too large", "code": "bad_request"})
            raw = self.rfile.read(int(cl))
            def _unique(pairs):
                out = {}
                for k, v in pairs:
                    if k in out:
                        raise ValueError("duplicate key")
                    out[k] = v
                return out
            def _bad_const(_v):
                raise ValueError("invalid number")
            try:
                obj = json.loads(raw, object_pairs_hook=_unique, parse_constant=_bad_const,
                                 parse_float=_bad_const, parse_int=int)
            except ValueError:
                return self._fj(400, {"error": "invalid JSON", "code": "bad_request"})
            if type(obj) is not dict or set(obj) != {"tx"} or type(obj["tx"]) is not dict:
                return self._fj(400, {"error": "expected a JSON object with a single 'tx' object", "code": "bad_request"})
            if not allow_rate(ip_key):
                return self._fj(429, {"error": "rate limited", "code": "burst", "retry_after": 60})
            if not allow_submit(ip_key):
                return self._fj(429, {"error": "too many submissions from this network; wait a few seconds", "code": "burst", "retry_after": 10})
            digest = hashlib.sha256(raw).hexdigest()
            with _flock:
                busy = digest in _submit_inflight
                if not busy:
                    _submit_inflight.add(digest)
            if busy:
                return self._fj(429, {"error": "this transaction is already being submitted", "code": "in_progress", "retry_after": 5})
            try:
                return self._submit_forward(raw)
            finally:
                with _flock:
                    _submit_inflight.discard(digest)
        def _submit_forward(self, raw):
            if not GLOBAL_CONCURRENCY.acquire(timeout=10):
                return self._fj(503, {"error": "busy", "code": "busy"})
            try:
                conn = http.client.HTTPConnection(*site["target"], timeout=60)
                tgt = "%s:%d" % site["target"]
                conn.request("POST", SUBMIT_PATH, body=raw, headers={
                    "Host": tgt, "Origin": "http://" + tgt, "Content-Type": "application/json",
                    "Content-Length": str(len(raw)), "User-Agent": "fortyx-public-proxy"})
                resp = conn.getresponse()
                rbody = resp.read(65537)
                status = resp.status
                conn.close()
            except (OSError, http.client.HTTPException):
                return self._fj(502, {"error": "submission service unavailable", "code": "upstream"})
            finally:
                GLOBAL_CONCURRENCY.release()
            if len(rbody) > 65536:
                return self._fj(502, {"error": "upstream response too large", "code": "upstream"})
            try:
                json.loads(rbody)
            except ValueError:
                return self._fj(502, {"error": "upstream error", "code": "upstream"})
            return self._send(status, rbody, "application/json; charset=utf-8")
        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _no
    return H

def main():
    servers = []
    for name, site in SITES.items():
        srv = ThreadingHTTPServer(site["listen"], make_handler(name, site))
        srv.daemon_threads = True
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"[fortyx-public-proxy] {name} on {site['listen'][0]}:{site['listen'][1]}", flush=True)
    threading.Event().wait()

if __name__ == "__main__":
    main()
