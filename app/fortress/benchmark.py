"""Reproducible *local execution* microbenchmark. This is NOT network TPS.

Measures tx authentication + state transitions; excludes signed-transaction
creation, networking, consensus, persistence and Merkle/block hashing.
"""
from __future__ import annotations
import argparse
import json
import os
import platform
import statistics
import time

from .core import create_signed_tx, local_finalize, make_genesis
from .crypto import DEMO, new_wallet
from .parallel import execute_transactions, execution_plan


def run(n: int = 60, repeat: int = 2, workers: tuple[int, ...] = (1, 2, 4),
        backend: str = "thread") -> dict:
    if not 1 <= n <= 99 or not 1 <= repeat <= 5:
        raise ValueError("transactions must be 1..99, repeats must be 1..5")
    if not workers or any(w not in range(1, 17) for w in workers):
        raise ValueError("workers must be 1..16")
    if backend not in ("thread", "process"):
        raise ValueError("invalid backend")
    faucet = new_wallet(DEMO)
    senders = [new_wallet(DEMO) for _ in range(n)]
    receivers = [new_wallet(DEMO) for _ in range(n)]
    vals = [new_wallet(DEMO) for _ in range(4)]
    chain = make_genesis(faucet["address"],
            [{"algorithm": v["algorithm"], "public_key": v["public_key"]} for v in vals])
    chain["origin"] = {"initial_address": faucet["address"], "supply": chain["total_supply"]}
    funding = [create_signed_tx(faucet, w["address"], 100, i + 1)
               for i, w in enumerate(senders)]
    local_finalize(chain, funding, vals)
    txs = [create_signed_tx(w, r["address"], 2, 1)
           for w, r in zip(senders, receivers)]
    plan = execution_plan(txs)
    baseline, _ = execute_transactions(chain["state"], txs,
                          block_height=2, workers=1, backend="serial")
    variants = [("serial", 1)] + [(backend, w) for w in workers if w != 1]
    results = []
    for mode, count in variants:
        measures = []
        for _ in range(repeat):
            start = time.perf_counter()
            state, _ = execute_transactions(chain["state"], txs,
                                           block_height=2, workers=count, backend=mode)
            elapsed = time.perf_counter() - start
            if state != baseline:
                raise RuntimeError("parallel result differs from serial reference")
            measures.append(elapsed)
        median = statistics.median(measures)
        results.append({"backend": mode, "workers": count,
                        "seconds_median": round(median, 6),
                        "local_execution_txs_per_second": round(n / median, 1)})
    ref = results[0]["seconds_median"]
    for r in results:
        r["speedup_vs_serial"] = round(ref / r["seconds_median"], 3)
    return {
        "warning": "NOT confirmed network TPS; excludes signing, quorum, I/O, hashing and disk persistence",
        "configuration": {"python": platform.python_version(), "platform": platform.platform(),
                          "cpu_count": os.cpu_count(), "signature": "Ed25519 dev mode", 
                          "transactions": n, "repetitions": repeat,
                          "workload": "independent-funded-wallet to independent-recipient transfers"},
        "plan": {"waves": plan["wave_count"], "peak_parallel": plan["peak_parallel"],
                 "cross_shard_transfers": plan["cross_shard_transfers"]},
        "results": results,
        "all_results_match_serial_state": True,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description="FORTRESS local parallel-execution microbenchmark (NOT chain TPS)")
    p.add_argument("--transactions", type=int, default=60)
    p.add_argument("--repeat", type=int, default=2)
    p.add_argument("--workers", default="1,2,4")
    p.add_argument("--backend", choices=["thread", "process"], default="thread")
    p.add_argument("--output")
    args = p.parse_args(argv)
    workers = tuple(int(x) for x in args.workers.split(","))
    output = run(args.transactions, args.repeat, workers, args.backend)
    result = json.dumps(output, indent=2, ensure_ascii=False)
    print(result)
    if args.output:
        from pathlib import Path
        Path(args.output).write_text(result + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
