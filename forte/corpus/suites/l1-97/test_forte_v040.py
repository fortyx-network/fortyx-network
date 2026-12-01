"""FORTE v0.4 language, consensus bytecode, and parallelism regression tests."""
from __future__ import annotations

import copy
import random

import pytest

from fortress.core import Reject, create_signed_tx, make_genesis, local_finalize, proposal, verify_chain
from fortress.crypto import new_wallet
from fortress.forte import compile_forte
from fortress.forte_expr import ForteTypeError, compile_require, verify_require_code
from fortress.parallel import execute_transactions
from fortress.vm import execute_policy, VMFault


def setup_chain():
    alice = new_wallet()
    bob = new_wallet()
    carol = new_wallet()
    validators = [new_wallet() for _ in range(4)]
    chain = make_genesis(alice["address"], [{"algorithm": w["algorithm"], "public_key": w["public_key"]} for w in validators])
    chain["origin"] = {"initial_address": alice["address"], "supply": chain["total_supply"]}
    return chain, alice, bob, carol, validators


def source_for(address):
    return f'''contract Sentinel {{
        max_transfer 100;
        let cap: u64 = 17;
        let trusted: address = "{address}";
        let enabled: bool = true;
        require (amount <= cap && enabled);
        require (recipient == trusted || block_height >= 25);
        require (sender_balance >= amount && fee == 1);
    }}'''


def test_forte_v04_compile_includes_statically_typed_bytecode():
    _, _, recipient, _, _ = setup_chain()
    compiled = compile_forte(source_for(recipient["address"]))
    assert compiled["language"] == "FORTE-policy-VM-0.4"
    assert compiled["policy"]["require_version"] == 1
    assert compiled["policy"]["require_code"][-1] == ["REQUIRE", "FORTE require failed"]
    assert ["LOAD", "sender_balance"] in compiled["bytecode"]
    assert compiled == compile_forte(source_for(recipient["address"]))
    assert compiled["compiled_hash"] == compile_forte(source_for(recipient["address"]))["compiled_hash"]


def test_forte_v04_onchain_applies_and_rejects():
    chain, owner, trusted, other, validators = setup_chain()
    policy = compile_forte(source_for(trusted["address"]))["policy"]
    local_finalize(chain, [create_signed_tx(owner, owner["address"], 0, 1, kind="set_policy", policy=policy)], validators)
    with pytest.raises(Reject, match="FORTE require"):
        proposal(chain, [create_signed_tx(owner, other["address"], 4, 2)])
    with pytest.raises(Reject, match="FORTE require"):
        proposal(chain, [create_signed_tx(owner, trusted["address"], 18, 2)])
    local_finalize(chain, [create_signed_tx(owner, trusted["address"], 17, 2)], validators)
    assert chain["state"]["balances"][trusted["address"]] == 17
    assert verify_chain(chain)
    assert chain["state"]["policies"][owner["address"]] == policy


@pytest.mark.parametrize("expression", [
    "amount == recipient", "recipient <= 4", "!amount", "1 && true",
    "amount && true", "unknown == 1", "amount + 3 <= 10", "amount < -1",
    "amount == 18446744073709551616", "(amount <= 10", "amount == 3) garbage",
])
def test_reject_invalid_forte_expressions(expression):
    with pytest.raises((ForteTypeError, Reject)):
        compile_forte(f"contract Test {{ max_transfer 99; require ({expression}); }}")


@pytest.mark.parametrize("source", [
    "contract Test { max_transfer 50; let cap: u64 = true; require (amount <= cap); }",
    "contract Test { max_transfer 50; let cap: address = 7; require (recipient == cap); }",
    "contract Test { max_transfer 50; let amount: u64 = 5; require (amount == 5); }",
    "contract Test { max_transfer 50; let cap: u64 = 4; let cap: u64 = 5; }",
    "contract Test { max_transfer 50; require (amount == 5 / 0); }",
])
def test_reject_invalid_constants_and_unsafe_constructs(source):
    with pytest.raises(Reject):
        compile_forte(source)


@pytest.mark.parametrize("code", [
    [["LOAD", "amount"], ["REQUIRE", "FORTE require failed"]],
    [["PUSH_UINT", -1], ["REQUIRE", "FORTE require failed"]],
    [["PUSH_UINT", True], ["REQUIRE", "FORTE require failed"]],
    [["LOAD", "__import__"], ["REQUIRE", "FORTE require failed"]],
    [["PUSH_BOOL", True], ["SHELL", "rm -rf /"], ["REQUIRE", "FORTE require failed"]],
    [["PUSH_BOOL", True], ["REQUIRE", "ignore checks"]],
    [["PUSH_BOOL", True], ["REQUIRE", "FORTE require failed"], ["PUSH_UINT", 2]],
])
def test_reject_malformed_onchain_bytecode(code):
    with pytest.raises((Reject, ForteTypeError)):
        verify_require_code(code)
    chain, owner, _, _, _ = setup_chain()
    injected = {"max_transfer": 30, "allow_recipients": [], "require_version": 1, "require_code": code}
    with pytest.raises(Reject, match="FORTE bytecode"):
        proposal(chain, [create_signed_tx(owner, owner["address"], 0, 1, kind="set_policy", policy=injected)])


def test_bounded_gas_and_transaction_atomicity():
    chain, owner, trusted, _, vals = setup_chain()
    policy = compile_forte(source_for(trusted["address"]))["policy"]
    with pytest.raises(VMFault, match="gas exceeded"):
        execute_policy(policy, amount=10, recipient=trusted["address"], block_height=2,
                       last_transfer_height=None, sender_balance=100, gas_limit=3)
    before = copy.deepcopy(chain)
    bad = create_signed_tx(owner, owner["address"], 0, 1, kind="set_policy",
                           policy={**policy, "require_code": [["HALT"]]})
    with pytest.raises(Reject):
        proposal(chain, [bad])
    assert chain == before


def test_forte_v04_parallel_serial_process_equivalence():
    chain, faucet, _, _, vals = setup_chain()
    senders = [new_wallet() for _ in range(6)]
    receivers = [new_wallet() for _ in range(6)]
    funding = [create_signed_tx(faucet, w["address"], 80, index+1) for index, w in enumerate(senders)]
    local_finalize(chain, funding, vals)
    policy_txs = []
    for sender, recipient in zip(senders, receivers):
        policy = compile_forte(source_for(recipient["address"]))["policy"]
        policy_txs.append(create_signed_tx(sender, sender["address"], 0, 1,
                                           kind="set_policy", policy=policy))
    local_finalize(chain, policy_txs, vals)
    txs = [create_signed_tx(s, r["address"], index + 1, 2)
           for index, (s, r) in enumerate(zip(senders, receivers))]
    serial, _ = execute_transactions(chain["state"], txs, block_height=3, backend="serial")
    threaded, plan = execute_transactions(chain["state"], txs, block_height=3,
                                          backend="thread", workers=4)
    multiprocess, _ = execute_transactions(chain["state"], txs, block_height=3,
                                            backend="process", workers=2)
    assert plan["peak_parallel"] == len(txs)
    assert serial == threaded == multiprocess
    local_finalize(chain, txs, vals)
    assert chain["state"] == serial
    assert verify_chain(chain)


def test_forte_v04_assertion_count_and_instruction_limit():
    ok_src = "contract X { max_transfer 9; " + " ".join("require (amount >= 1);" for _ in range(8)) + " }"
    assert len(compile_forte(ok_src)["policy"]["require_code"]) == 8*4
    bad_src = "contract X { max_transfer 9; " + " ".join("require (true);" for _ in range(9)) + " }"
    with pytest.raises(Reject, match="assertion limit"):
        compile_forte(bad_src)


def test_bool_address_equality_and_negation():
    addr = "fort1" + "ab"*20
    code = compile_require(f'!(recipient != "{addr}") && true', {})
    assert ["NE"] in code and ["NOT"] in code and ["AND"] in code
    verify_require_code(code)


def test_forte_v04_three_validator_processes_consensus_and_parallel(tmp_path):
    """The versioned bytecode executes on each independent validator, not only in unit VM."""
    import os
    import socket
    import subprocess
    import sys
    import time
    from pathlib import Path
    from fortress.network import init, finalize, request
    from fortress.storage import load

    home = tmp_path / "devnet"
    init(home)
    base = None
    for candidate in range(25201, 25700, 5):
        sockets = []
        try:
            for port in range(candidate, candidate + 3):
                sock = socket.socket()
                sock.bind(("127.0.0.1", port))
                sockets.append(sock)
            base = candidate
            break
        except OSError:
            continue
        finally:
            for sock in sockets:
                sock.close()
    if base is None:
        pytest.skip("No spare local ports")
    ports = [base+i for i in range(4)]
    processes = []
    try:
        for i in range(3):
            env = dict(os.environ)
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
            env["FORTRESS_EXEC_BACKEND"] = "thread"
            process = subprocess.Popen([sys.executable, "-m", "fortress.network", "--home", str(home),
                         "serve", "--node", str(i), "--port", str(ports[i])],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
            processes.append(process)
            for _ in range(100):
                try:
                    request(ports[i], "/status")
                    break
                except ConnectionError:
                    time.sleep(.04)
            else:
                raise RuntimeError("validator did not start")
        faucet = load(home / "wallets" / "faucet.json")
        senders = [new_wallet() for _ in range(2)]
        recipients = [new_wallet() for _ in range(2)]
        assert finalize(home, [create_signed_tx(faucet, s["address"], 50, i+1)
                               for i,s in enumerate(senders)], ports)["quorum_committed"]
        policies = [compile_forte(source_for(r["address"]))["policy"] for r in recipients]
        install = [create_signed_tx(s, s["address"], 0, 1, kind="set_policy", policy=p)
                   for s, p in zip(senders, policies)]
        assert finalize(home, install, ports)["quorum_committed"]
        sends = [create_signed_tx(s, r["address"], 6, 2)
                 for s,r in zip(senders, recipients)]
        assert finalize(home, sends, ports)["quorum_committed"]
        roots = []
        hashes = []
        for port in ports[:3]:
            chain = request(port, "/chain")
            assert verify_chain(chain)
            assert all(chain["state"]["balances"][r["address"]] == 6 for r in recipients)
            roots.append(chain["blocks"][-1]["state_root"])
            hashes.append(chain["blocks"][-1]["hash"])
        assert len(set(hashes)) == len(set(roots)) == 1
        bad = create_signed_tx(senders[0], recipients[0]["address"], 19, 3)
        with pytest.raises(Reject, match="FORTE require"):
            proposal(request(ports[0], "/chain"), [bad])
    finally:
        for proc in processes:
            proc.terminate()
        for proc in processes:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
