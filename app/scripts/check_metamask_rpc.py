#!/usr/bin/env python3
"""Read-only preflight for a public FORTYX EVM JSON-RPC. No keys or tx broadcast."""
import json
import sys
from urllib.request import Request, urlopen
from urllib.parse import urlsplit

EXPECTED_CHAIN_ID = 913702
METHODS = [
    ("eth_chainId", []),
    ("net_version", []),
    ("eth_blockNumber", []),
    ("eth_gasPrice", []),
    ("eth_getBalance", ["0x0000000000000000000000000000000000000000", "latest"]),
    ("eth_getBlockByNumber", ["latest", False]),
    ("eth_feeHistory", ["0x1", "latest", [50]]),
]

def rpc(url, name, params):
    req = Request(url, data=json.dumps({"jsonrpc":"2.0","id":1,"method":name,"params":params}).encode(),
                  headers={"content-type":"application/json"}, method="POST")
    with urlopen(req, timeout=8) as response:
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}")
        result=json.load(response)
    if "error" in result:
        raise RuntimeError(str(result["error"]))
    if "result" not in result:
        raise RuntimeError("missing result")
    return result["result"]

def main():
    if len(sys.argv)!=2:
        print("Usage: python3 scripts/check_metamask_rpc.py https://your-rpc-endpoint/")
        return 2
    url=sys.argv[1]
    p=urlsplit(url)
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.fragment:
        print("ERROR: only HTTPS RPC without URL-embedded credentials is accepted")
        return 2
    ok=True
    for method,params in METHODS:
        try:
            result=rpc(url,method,params)
            if method == "eth_chainId" and int(result,16)!=EXPECTED_CHAIN_ID:
                raise RuntimeError(f"Wrong chain: {result}, expected {EXPECTED_CHAIN_ID:#x}")
            if method == "net_version" and result != str(EXPECTED_CHAIN_ID):
                raise RuntimeError(f"Wrong network: {result}")
            print("OK", method, str(result)[:160])
        except Exception as exc:
            print("FAIL", method, str(exc)[:180]);ok=False
    if ok:
        print("PASS: read-only EVM RPC compatibility smoke check. Not a real MetaMask send test.")
    return 0 if ok else 1

if __name__=="__main__":
    raise SystemExit(main())
