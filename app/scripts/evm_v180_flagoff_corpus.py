"""v1.8.0 flag-off regression corpus (no evm_mode).

Builds chains on flag-OFF geneses (v1, slim-v2, FYX+slim-v2) with native
transfers, evm_fund and legacy evm_raw_transfer txs using the current
Python core, and writes them as chain JSON files. The files are then
verified by BOTH the v1.7.7 and v1.8.0 Rust cores (fortress-core-cli
verify-chain) and the v1.7.7 Python core: identical acceptance and
roots prove the flag-off consensus is unchanged.

    python3 scripts/evm_v180_flagoff_corpus.py OUT_DIR
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from fortress import core, crypto

HERE = Path(__file__).resolve().parent.parent
PLAIN = json.loads((HERE / "tests" / "fixtures" / "evm_plain_transfers.json").read_text())


def ident(w):
    return {"algorithm": w["algorithm"], "public_key": w["public_key"]}


def build(tx_format, native_symbol):
    validators = [crypto.new_wallet(crypto.DEMO) for _ in range(4)]
    faucet = crypto.new_wallet(crypto.DEMO)
    users = [crypto.new_wallet(crypto.DEMO) for _ in range(3)]
    supply = 500_000_000 if native_symbol == "FYX" else 1_000_000
    chain = core.make_genesis(faucet["address"], [ident(v) for v in validators], supply,
                              native_symbol=native_symbol, tx_format=tx_format)
    chain["origin"] = {"initial_address": faucet["address"], "supply": supply}
    v2 = tx_format == "slim-v2"
    nonces = {}

    def tx(wallet, recipient, amount, kind="transfer", policy=None):
        n = nonces.get(wallet["address"], 0) + 1
        nonces[wallet["address"]] = n
        if v2:
            return core.create_signed_tx_v2(wallet, recipient, amount, n, kind=kind, policy=policy,
                                            include_public_key=n == 1)
        return core.create_signed_tx(wallet, recipient, amount, n, kind=kind, policy=policy)

    blocks = [
        [tx(faucet, u["address"], 10_000) for u in users],
        [tx(users[0], users[1]["address"], 123), tx(users[1], users[2]["address"], 45),
         tx(faucet, faucet["address"], 200_000, kind="evm_fund", policy={"evm_address": PLAIN["address"]})],
        [core.wrap_evm_transaction(bytes.fromhex(PLAIN["txs"][0][2:])),
         core.wrap_evm_transaction(bytes.fromhex(PLAIN["txs"][1][2:])),
         tx(users[2], users[0]["address"], 7)],
        [core.wrap_evm_transaction(bytes.fromhex(PLAIN["txs"][2][2:])),
         tx(faucet, users[0]["address"], 1), tx(users[0], faucet["address"], 2)],
    ]
    for txs in blocks:
        core.local_finalize(chain, txs, validators)
    assert core.verify_chain(json.loads(json.dumps(chain)))
    assert "evm_mode" not in chain["genesis"] and "evm_receipts_root" not in chain["blocks"][-1]
    return chain


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, fmt, sym in (("v1", None, None), ("slimv2", "slim-v2", None), ("fyx_slimv2", "slim-v2", "FYX")):
        chain = build(fmt, sym)
        (out / f"flagoff_{name}.json").write_text(json.dumps(chain))
        print(name, len(chain["blocks"]), chain["blocks"][-1]["state_root"])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
