"""Native slim-v2 transfer <from_wallet> -> <to_wallet> <amount> through BFT (prints receipt only)."""
import json, sys
sys.path.insert(0, "/home/solbot/fortyx/app")
from pathlib import Path
from fortress.core import create_signed_tx_v2
from fortress.network import configure_peers, configure_transport, finalize_bft, request
from fortress.storage import load
from fortress.vault import load_signer
HOME = Path("/home/solbot/fortyx/home")
cfg = load(HOME / "network.json"); configure_transport(HOME); configure_peers(cfg)
ports = [cfg["base_port"] + i for i in range(cfg["validator_count"])]
src = load_signer(HOME / "wallets" / f"{sys.argv[1]}.json"); dst = load_signer(HOME / "wallets" / f"{sys.argv[2]}.json")
amt = int(sys.argv[3])
st = request(ports[0], "/chain")["state"]
n = st["nonces"].get(src["address"], 0) + 1
reg = src["address"] in (st.get("keys") or {})
tx = create_signed_tx_v2(src, dst["address"], amt, n, include_public_key=not reg)
r = finalize_bft(HOME, tx, ports)
print(json.dumps({k: r.get(k) for k in ("height", "hash", "quorum_committed", "round_attempts")}))
