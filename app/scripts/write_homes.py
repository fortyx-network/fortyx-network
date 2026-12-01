import json, os, sys
from pathlib import Path
H = Path(sys.argv[1]); chain = json.load(open(sys.argv[2]))
def save(p, v):
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(v, sort_keys=True, separators=(",", ":")))
    os.chmod(tmp, 0o644); os.replace(tmp, p)
for i in range(4):
    d = H / f"node{i}"
    assert (d / "validator.json").exists() and not (d / "chain.kv.sqlite3").exists()
    save(d / "chain.json", chain)
    save(d / "locks.json", {})
    save(d / "bft.json", {"locked": {}, "locked_round": {}, "votes": {}})
net = json.load(open(H / "network.json"))
net["genesis_hash"] = chain["genesis"]["hash"]; net["evm_mode"] = chain["genesis"]["evm_mode"]
save(H / "network.json", net)
print("homes written; network.json genesis_hash", net["genesis_hash"])
