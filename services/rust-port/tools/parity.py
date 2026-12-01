#!/usr/bin/env python3
"""Response parity checker: Python (reference) vs Rust (candidate) services.

Compares status codes and bodies for the same request set. JSON bodies are
compared semantically after masking volatile fields (timestamps) and with a
small float tolerance; static files are compared byte-for-byte (SHA-256).

Usage:
    parity.py <kind> <ref_base> <new_base>
      kind = explorer | dashboard
"""
import hashlib
import json
import sys
import urllib.request
import urllib.error

VOLATILE_KEYS = {"sampled_at", "last_refresh_at"}


def fetch(base, method, path, headers=None, body=None):
    req = urllib.request.Request(base + path, method=method, data=body, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            return res.status, res.headers.get("Content-Type", ""), res.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", ""), exc.read()


def deep_diff(a, b, path="$", out=None):
    if out is None:
        out = []
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            if key in VOLATILE_KEYS:
                continue
            if key not in a:
                out.append(f"{path}.{key}: only in NEW")
            elif key not in b:
                out.append(f"{path}.{key}: only in REF")
            else:
                deep_diff(a[key], b[key], f"{path}.{key}", out)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(f"{path}: list length {len(a)} != {len(b)}")
        for i, (x, y) in enumerate(zip(a, b)):
            deep_diff(x, y, f"{path}[{i}]", out)
    elif isinstance(a, float) or isinstance(b, float):
        try:
            if abs(float(a) - float(b)) > 1e-9 * max(1.0, abs(float(a))):
                out.append(f"{path}: {a!r} != {b!r}")
        except (TypeError, ValueError):
            out.append(f"{path}: {a!r} != {b!r}")
    else:
        if a != b or type(a) is not type(b) and not (isinstance(a, int) and isinstance(b, int)):
            out.append(f"{path}: {a!r} != {b!r}")
    return out


def compare(name, ref, new, binary=False):
    rs, rct, rb = ref
    ns, nct, nb = new
    problems = []
    if rs != ns:
        problems.append(f"status {rs} != {ns}")
    if rct != nct:
        problems.append(f"content-type {rct!r} != {nct!r}")
    if binary:
        if hashlib.sha256(rb).hexdigest() != hashlib.sha256(nb).hexdigest():
            problems.append(f"bytes differ ({len(rb)} vs {len(nb)})")
    else:
        try:
            rj = json.loads(rb)
            nj = json.loads(nb)
            problems += deep_diff(rj, nj)
        except ValueError:
            if rb != nb:
                problems.append(f"non-JSON bytes differ: {rb[:80]!r} vs {nb[:80]!r}")
    tag = "PASS" if not problems else "DIFF"
    print(f"[{tag}] {name}")
    for p in problems[:12]:
        print(f"       {p}")
    return not problems


def main():
    kind, ref_base, new_base = sys.argv[1], sys.argv[2], sys.argv[3]
    results = []

    def get(name, path, binary=False):
        results.append(compare(name, fetch(ref_base, "GET", path), fetch(new_base, "GET", path), binary))

    if kind == "explorer":
        for p in ["/", "/index.html", "/assets/explorer.css", "/assets/explorer.js",
                  "/assets/i18n.js", "/assets/fortyx.css", "/assets/fortyx-coin.webp",
                  "/assets/fortyx-wordmark.svg", "/favicon.svg"]:
            get(f"GET {p}", p, binary=True)
        for p in ["/api/health", "/api/stats", "/api/blocks", "/api/blocks?limit=5&page=1",
                  "/api/blocks?limit=5&page=3", "/api/blocks?limit=0", "/api/blocks?limit=abc",
                  "/api/blocks?limit=101", "/api/block/1", "/api/block/999", "/api/block/xyz",
                  "/api/txs", "/api/txs?limit=5&page=2", "/api/validators", "/api/bridge",
                  "/api/bridge?limit=3", "/api/stark-pool", "/api/pool", "/api/evm",
                  "/api/search?q=1", "/api/search?q=garbage!!", "/api/search",
                  "/api/nonexistent", "/nonexistent"]:
            get(f"GET {p}", p)
        # Dynamic needles from the reference service itself.
        _, _, raw = fetch(ref_base, "GET", "/api/stats")
        stats = json.loads(raw)
        tip = stats["latest_block"]["hash"] if stats.get("latest_block") else None
        if tip:
            get("GET /api/block/<tip hash>", f"/api/block/{tip}")
            get("GET /api/search?q=<tip hash>", f"/api/search?q={tip}")
        _, _, raw = fetch(ref_base, "GET", "/api/txs?limit=1")
        txs = json.loads(raw)
        if txs.get("items"):
            tx = txs["items"][0]
            get("GET /api/tx/<hash>", f"/api/tx/{tx['hash']}")
            get("GET /api/search?q=<tx hash>", f"/api/search?q={tx['hash']}")
            sender = tx.get("sender")
            if sender:
                get("GET /api/address/<sender>", f"/api/address/{sender}")
                get("GET /api/txs?address=<sender>", f"/api/txs?address={sender}")
                get("GET /api/search?q=<sender>", f"/api/search?q={sender}")
            get("GET /api/txs?kind=<kind>", f"/api/txs?kind={tx['kind']}")
        get("GET /api/tx/<zero hash>", "/api/tx/" + "0" * 64)
        get("GET /api/address/<bad>", "/api/address/fort1" + "0" * 40)
        get("GET /api/address/<evm>", "/api/address/0x" + "ab" * 20)
        results.append(compare("POST /api/stats (405)",
                                 fetch(ref_base, "POST", "/api/stats", body=b"{}"),
                                 fetch(new_base, "POST", "/api/stats", body=b"{}")))
    elif kind == "dashboard":
        for p in ["/", "/assets/dashboard.css", "/assets/dashboard.js", "/assets/i18n.js",
                  "/assets/fortyx.css", "/assets/fortyx.js", "/assets/fyx_wallet_v13.js",
                  "/assets/wallet_connect.js", "/assets/wallet_connect_wc.js",
                  "/assets/fortyx-coin.webp", "/assets/fortyx-wordmark.svg", "/favicon.svg"]:
            get(f"GET {p}", p, binary=True)
        for p in ["/api/overview", "/api/status", "/api/health", "/api/nodes",
                  "/api/p2p/status", "/api/readiness", "/api/compatibility", "/api/auto",
                  "/api/services", "/api/blocks", "/api/blocks?limit=3&page=2",
                  "/api/blocks?limit=0", "/api/block/1", "/api/block/999", "/api/block/xyz",
                  "/api/transactions", "/api/transactions?limit=5&page=1",
                  "/api/staking", "/api/amm", "/api/agents", "/api/contracts",
                  "/api/shards", "/api/parallel", "/api/parallel/1", "/api/parallel/999",
                  "/api/parallel/abc", "/api/interop", "/api/search?q=1",
                  "/api/search?q=garbage!!", "/api/tx/" + "0" * 64,
                  "/api/wallet/derive?public_key=" + "ab" * 32,
                  "/api/wallet/derive?public_key=zz",
                  "/api/nonexistent", "/nonexistent"]:
            get(f"GET {p}", p)
        _, _, raw = fetch(ref_base, "GET", "/api/overview")
        overview = json.loads(raw)
        latest = overview.get("latest_hash")
        if latest:
            get("GET /api/block/<latest hash>", f"/api/block/{latest}")
            get("GET /api/search?q=<latest hash>", f"/api/search?q={latest}")
        _, _, raw = fetch(ref_base, "GET", "/api/transactions?limit=1")
        txs = json.loads(raw)
        height = overview.get("height", 0)
        if txs.get("items"):
            tx = txs["items"][0]
            get("GET /api/tx/<hash>", f"/api/tx/{tx['hash']}")
            sender = tx.get("sender")
            if sender:
                get("GET /api/account/<sender>", f"/api/account/{sender}")
                get("GET /api/wallet/history/<sender>", f"/api/wallet/history/{sender}")
                get("GET /api/staking/<sender>", f"/api/staking/{sender}")
        # A proof for the newest block's first tx (if any).
        _, _, raw = fetch(ref_base, "GET", f"/api/block/{height}")
        blk = json.loads(raw)
        if blk.get("txs"):
            get("GET /api/proof/<h>/0", f"/api/proof/{height}/0")
        get("GET /api/proof/<h>/99 (404)", f"/api/proof/{height}/99")
        # POST negative paths (no state mutation): strict origin/host rules
        # are port-specific, so exercise them per service with its own port.
        def post_neg(base, path, payload, port):
            headers = {"Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}",
                       "Content-Type": "application/json"}
            return fetch(base, "POST", path, headers=headers, body=payload)
        ref_port = ref_base.rsplit(":", 1)[1]
        new_port = new_base.rsplit(":", 1)[1]
        results.append(compare(
            "POST /api/transactions/submit {bad kind}",
            post_neg(ref_base, "/api/transactions/submit",
                     json.dumps({"tx": {"kind": "bogus_kind"}}).encode(), ref_port),
            post_neg(new_base, "/api/transactions/submit",
                     json.dumps({"tx": {"kind": "bogus_kind"}}).encode(), new_port)))
        results.append(compare(
            "POST /api/transactions/submit {wrong shape}",
            post_neg(ref_base, "/api/transactions/submit", b'{"nope":1}', ref_port),
            post_neg(new_base, "/api/transactions/submit", b'{"nope":1}', new_port)))
        results.append(compare(
            "POST /api/faucet/claim {bad address}",
            post_neg(ref_base, "/api/faucet/claim", b'{"address":"fort1xyz"}', ref_port),
            post_neg(new_base, "/api/faucet/claim", b'{"address":"fort1xyz"}', new_port)))
        results.append(compare(
            "POST /api/unknown (404)",
            post_neg(ref_base, "/api/unknown", b'{}', ref_port),
            post_neg(new_base, "/api/unknown", b'{}', new_port)))
        # Origin denial parity (no Origin header at all).
        results.append(compare(
            "POST /api/faucet/claim (no origin -> 403)",
            fetch(ref_base, "POST", "/api/faucet/claim", body=b'{"address":"x"}'),
            fetch(new_base, "POST", "/api/faucet/claim", body=b'{"address":"x"}')))
    else:
        print(f"unknown kind {kind}")
        return 2
    passed = sum(results)
    print(f"\n{kind}: {passed}/{len(results)} PASS")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
