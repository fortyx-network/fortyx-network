
import json, sqlite3, subprocess, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path

HOME = Path("/home/solbot/fortyx/home")
TEST_ADDR = "fort17eca40f6adff864012ecaf3c2c3cf1f67a748363"
out = {"ts_utc": datetime.now(timezone.utc).isoformat()}

net = json.loads((HOME / "network.json").read_text())
out["genesis_hash"] = net["genesis_hash"]
out["flags"] = {k: net.get(k) for k in ("forte_resources", "ecdsa_mode", "evm_mode", "tx_format")}

nodes = {}
for i in range(4):
    con = sqlite3.connect(f"file:{HOME}/node{i}/chain.kv.sqlite3?mode=ro", uri=True)
    roots = dict(con.execute("SELECT height, state_root FROM heights").fetchall())
    tip_h = max(roots) if roots else 0
    tip_block = None
    if tip_h:
        row = con.execute("SELECT block FROM blocks WHERE height=?", (tip_h,)).fetchone()
        if row:
            b = json.loads(row[0])
            cert = b.get("certificate", {})
            pv = cert.get("prevotes")
            tip_block = {"hash": b.get("hash"),
                         "cert_mode": cert.get("mode"),
                         "n_prevotes": len(pv) if isinstance(pv, list) else pv,
                         "n_precommits": len(cert.get("precommits", [])),
                         "round": cert.get("round"),
                         "n_tx": len(b.get("transactions", []))}
    nodes[f"node{i}"] = {"tip_height": tip_h,
                         "tip_root": roots.get(tip_h),
                         "roots": {str(k): v for k, v in roots.items()},
                         "tip_block": tip_block}
    con.close()
out["nodes"] = nodes

# cross-node agreement / finality (BFT: committed block w/ quorum cert is final)
all_heights = sorted({int(h) for n in nodes.values() for h in n["roots"]})
mismatch = []
finalized = 0
for h in all_heights:
    rs = {n["roots"].get(str(h)) for n in nodes.values()}
    if len(rs) > 1:
        mismatch.append(h)
    if all(str(h) in n["roots"] for n in nodes.values()) and len(rs) == 1 and None not in rs:
        finalized = h
tips = [n["tip_height"] for n in nodes.values()]
out["agreement"] = {"mismatch_heights": mismatch,
                    "finalized_height": finalized,
                    "tip_min": min(tips), "tip_max": max(tips),
                    "tip_lag": max(tips) - finalized}

# node0 state spot checks (ECDSA registry / Stage 4 asset_policy / flags)
con = sqlite3.connect(f"file:{HOME}/node0/chain.kv.sqlite3?mode=ro", uri=True)
def kv(field, key):
    r = con.execute("SELECT value FROM state_kv WHERE field=? AND key=?", (field, key)).fetchone()
    return r[0].decode() if r else None
key_entry = kv("keys", TEST_ADDR)
out["ecdsa"] = {"registered": key_entry is not None,
                "entry": json.loads(key_entry) if key_entry else None,
                "balance": kv("balances", TEST_ADDR),
                "stake": kv("stakes", TEST_ADDR)}
pol = []
for (k,) in con.execute("SELECT key FROM state_kv WHERE field='contracts'").fetchall():
    v = kv("contracts", k)
    if v and "asset_policy" in v:
        cj = json.loads(v)
        pol.append({"contract": k, "asset_policy": cj.get("asset_policy"),
                    "last_call": cj.get("last_call")})
out["stage4_asset_policy"] = pol
scalars = dict(con.execute("SELECT field, value FROM state_scalar").fetchall())
out["state_scalars"] = {k: v.decode() for k, v in scalars.items()}
con.close()

# p2p status (written by the node/coordinator plane; read-only for us)
try:
    p2p = json.loads((HOME / "p2p_status.json").read_text())
    out["p2p"] = {k: p2p.get(k) for k in ("peers_connected", "peers_discovered",
                                          "block_announced", "block_received",
                                          "tx_announced", "tx_received",
                                          "dropped_invalid", "dropped_replay",
                                          "updated_at")}
except Exception as e:
    out["p2p"] = {"error": str(e)}

# peer-event hints from node error logs (natural events only; no forced tests)
hints = {}
for i in range(4):
    log = Path.home() / ".pm2" / "logs" / f"fortyx-node{i}-error.log"
    try:
        lines = log.read_text(errors="replace").splitlines()
        hits = [ln for ln in lines if any(w in ln.lower() for w in
                ("disconnect", "peer", "error", "warn", "fail", "timeout"))]
        hints[f"node{i}"] = {"log_lines": len(lines), "hint_lines": len(hits),
                             "last_hints": hits[-3:]}
    except Exception as e:
        hints[f"node{i}"] = {"error": str(e)}
out["log_hints"] = hints

# certificates
certs = {}
for name in ("node0.pem", "ca.pem"):
    p = subprocess.run(["openssl", "x509", "-in", str(HOME / "tls" / name),
                        "-noout", "-enddate"], capture_output=True, text=True)
    end = p.stdout.strip().split("=", 1)[-1]
    dt = datetime.strptime(end, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    certs[name] = {"not_after": dt.isoformat(),
                   "days_remaining": round((dt - datetime.now(timezone.utc)).total_seconds() / 86400, 2)}
out["certs"] = certs

# processes + system
ps = subprocess.run(["ps", "-eo", "pid,%cpu,rss,etime,args"], capture_output=True, text=True).stdout
procs = {}
for ln in ps.splitlines():
    if "fortress-node serve" in ln and "--node" in ln:
        parts = ln.split(None, 4)
        procs[f"node{parts[4].split('--node')[-1].strip()}"] = {
            "pid": int(parts[0]), "cpu_pct": float(parts[1]),
            "rss_kb": int(parts[2]), "etime": parts[3]}
    elif "fortress-evm-rpc serve" in ln:
        parts = ln.split(None, 4)
        procs["evm_rpc"] = {"pid": int(parts[0]), "cpu_pct": float(parts[1]),
                            "rss_kb": int(parts[2]), "etime": parts[3]}
out["processes"] = procs
mem = {}
for ln in Path("/proc/meminfo").read_text().splitlines():
    if ln.startswith(("MemTotal", "MemAvailable", "SwapTotal", "SwapFree")):
        k, v = ln.split(":")
        mem[k] = int(v.split()[0])
out["system"] = {"mem_kb": mem,
                 "loadavg": Path("/proc/loadavg").read_text().split()[:3]}

# EVM RPC latency (from VPS loopback, 5 reps each)
def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request("http://127.0.0.1:18745", data=body,
                                 headers={"Content-Type": "application/json"})
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=5) as r:
        resp = json.loads(r.read())
    return resp.get("result"), (time.perf_counter() - t0) * 1000
evm = {}
for method in ("eth_chainId", "eth_blockNumber"):
    vals, times = [], []
    err = None
    for _ in range(5):
        try:
            v, ms = rpc(method, [])
            vals.append(v); times.append(round(ms, 2))
        except Exception as e:
            err = str(e)
    evm[method] = {"values": vals, "ms": times,
                   "ms_median": sorted(times)[len(times) // 2] if times else None,
                   "ms_max": max(times) if times else None, "error": err}
out["evm_rpc"] = evm
print(json.dumps(out))
