"""v1.8.0 EVM integration: Python core <-> Rust core differential.

The Python core has NO EVM implementation; on flag-on chains it executes the
EVM kinds through revm_exec (`fortyx-apply`), i.e. the Rust consensus code.
These tests check that every Python-built block header is byte-identical to
the header the Rust core (`fortress-core-cli propose`) computes for the same
parent chain and transactions, that both verify the resulting chain, and that
flag-off geneses / rejects are unchanged.

Needs the release binaries `revm_exec` and `fortress-core-cli`
(FORTRESS_REVM_EXEC / FORTRESS_CORE_CLI or $CARGO_TARGET_DIR/release).
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from fortress import core, crypto
from fortress.revm_exec import RevmExecError, binary

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / "fixtures" / "evm_v180_vectors.json").read_text())


def _cli() -> Path | None:
    env = os.environ.get("FORTRESS_CORE_CLI")
    cands = [Path(env)] if env else []
    if os.environ.get("CARGO_TARGET_DIR"):
        cands.append(Path(os.environ["CARGO_TARGET_DIR"]) / "release" / "fortress-core-cli")
    cands.append(HERE.parent / "rust" / "target-build" / "release" / "fortress-core-cli")
    return next((c for c in cands if c.is_file()), None)


try:
    binary()
    HAVE_REVM = True
except RevmExecError:
    HAVE_REVM = False
CLI = _cli()
pytestmark = pytest.mark.skipif(not HAVE_REVM or CLI is None,
                                reason="revm_exec / fortress-core-cli release binaries not built")


def rust(mode: str, payload: dict | None = None, *extra: str) -> dict:
    with tempfile.TemporaryDirectory() as d:
        args = [str(CLI), mode]
        if payload is not None:
            path = Path(d) / "in.json"
            path.write_text(json.dumps(payload))
            args += ["--input", str(path)]
        args += list(extra)
        out = subprocess.run(args, capture_output=True, text=True, timeout=120)
    return json.loads(out.stdout)


def ident(w):
    return {"algorithm": w["algorithm"], "public_key": w["public_key"]}


def new_chain(evm: bool):
    validators = [crypto.new_wallet(crypto.DEMO) for _ in range(4)]
    faucet = crypto.new_wallet(crypto.DEMO)
    chain = core.make_genesis(faucet["address"], [ident(v) for v in validators], 1_000_000,
                              tx_format="slim-v2", evm_mode=core.EVM_MODE_V1 if evm else None)
    chain["origin"] = {"initial_address": faucet["address"], "supply": 1_000_000}
    return chain, validators, faucet


def env(kind, raw):
    return {"chain_id": core.CHAIN_ID, "kind": kind, "raw": raw}


def fund(faucet, evm_addr, amount, nonce):
    return core.create_signed_tx_v2(faucet, faucet["address"], amount, nonce, kind="evm_fund",
                                    policy={"evm_address": evm_addr}, include_public_key=nonce == 1)


def finalize_both(chain, validators, txs):
    """Python proposal == Rust proposal (byte-identical header), then commit."""
    py_header, _ = core.proposal(chain, txs)
    rs = rust("propose", {"chain": chain, "txs": txs})
    assert rs.get("ok") is True, rs
    assert core.canonical(rs["header"]) == core.canonical(py_header)
    return core.local_finalize(chain, txs, validators)


def test_genesis_python_equals_rust_flag_on_and_off():
    for evm in (False, True):
        chain, _, faucet = new_chain(evm)
        payload = {"initial_address": faucet["address"], "validators": chain["genesis"]["validator_set"],
                   "supply": 1_000_000, "tx_format": "slim-v2"}
        if evm:
            payload["evm_mode"] = core.EVM_MODE_V1
        rs = rust("genesis", payload)
        assert core.canonical(rs["genesis"]) == core.canonical(chain["genesis"])
        assert core.canonical(rs["state"]) == core.canonical(chain["state"])
        assert ("evm_mode" in chain["genesis"]) is evm


def test_flag_off_genesis_unchanged_by_v180_code():
    chain, _, faucet = new_chain(False)
    again = core.make_genesis(faucet["address"], chain["genesis"]["validator_set"], 1_000_000,
                              tx_format="slim-v2")
    assert again["genesis"] == chain["genesis"]
    for key in ("evm_mode", "evm_codes", "evm_code_hash", "evm_storage"):
        assert key not in chain["state"]


def test_unknown_mode_and_missing_slim_rejected():
    _, validators, faucet = new_chain(False)
    ids = [ident(v) for v in validators]
    with pytest.raises(ValueError, match="unknown evm mode"):
        core.make_genesis(faucet["address"], ids, 1_000_000, tx_format="slim-v2", evm_mode="evm-x")
    with pytest.raises(ValueError, match="requires tx format slim-v2"):
        core.make_genesis(faucet["address"], ids, 1_000_000, evm_mode=core.EVM_MODE_V1)


def test_flag_off_rejects_contract_kind_same_as_rust():
    chain, _, _ = new_chain(False)
    txs = [env("evm_raw_contract", VECTORS["txs"][0]["raw"])]
    with pytest.raises(core.Reject) as exc:
        core.proposal(chain, txs)
    rs = rust("propose", {"chain": chain, "txs": txs})
    assert rs["ok"] is False and rs["error"] == str(exc.value)


def test_deploy_call_revert_oog_transfer_legacy_python_equals_rust():
    chain, validators, faucet = new_chain(True)
    me, contract = VECTORS["address"], VECTORS["contract"]
    t = [env(v["kind"], v["raw"]) for v in VECTORS["txs"]]
    finalize_both(chain, validators, [fund(faucet, me, 900_000, 1)])
    groups = [[t[0]], [t[1], t[2], t[3]], [t[4], t[5], t[6]]]
    statuses = []
    for txs in groups:
        _, _, receipts = core.proposal_with_receipts(chain, txs)
        statuses += [r["status"] for r in receipts]
        block = finalize_both(chain, validators, txs)
        assert block["evm_receipts_root"] == core.merkle_root(receipts)
    assert statuses == [1, 1, 0, 0, 1, 1, 1]
    st = chain["state"]
    assert st["evm_storage"][contract]["0x" + "00" * 32] == "0x" + "00" * 31 + "07"
    assert st["evm_balances"]["0x000000000000000000000000000000000000beef"] == 1234
    assert st["evm_nonces"][me] == 7 and st["evm_nonces"][contract] == 1
    # receipt tx hashes are keccak(raw), as ethers computes them
    assert [r["tx_hash"] for r in receipts] == [v["hash"] for v in VECTORS["txs"][4:]]
    # invalid: evm_raw_transfer into a contract makes the block invalid in both
    bad = [env("evm_raw_transfer", VECTORS["bad_transfer_to_contract"])]
    with pytest.raises(core.Reject) as exc:
        core.proposal(chain, bad)
    rs = rust("propose", {"chain": chain, "txs": bad})
    assert rs["ok"] is False and rs["error"] == str(exc.value)
    assert "use evm_raw_contract" in rs["error"]
    # full replay: Python and Rust verify the same chain to the same state
    assert core.verify_chain(copy.deepcopy(chain)) is True
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "chain.json"
        path.write_text(json.dumps(chain))
        rs = rust("verify-chain", None, "--chain", str(path))
    assert rs["ok"] is True and rs["blocks"] == 4
    assert rs["final_state_digest"] == core.digest(chain["state"])


def test_tampered_evm_receipts_root_rejected():
    chain, validators, faucet = new_chain(True)
    core.local_finalize(chain, [fund(faucet, VECTORS["address"], 900_000, 1)], validators)
    txs = [env("evm_raw_contract", VECTORS["txs"][0]["raw"])]
    block, _ = core.proposal(chain, txs)
    block = copy.deepcopy(block)
    block["evm_receipts_root"] = "00" * 32
    block["certificate"] = [core.sign_vote(v, block["hash"]) for v in validators]
    with pytest.raises(core.Reject):
        core.commit(chain, block)
