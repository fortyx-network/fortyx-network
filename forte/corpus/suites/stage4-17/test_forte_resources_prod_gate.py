"""Stage 4 production gate: FORTE resource sends behind the genesis flag.

The fixture programs are the ones from scripts/check_forte_send_resource.py
(SDK-compiled Source/Receiver), re-targeted at the contract addresses the
test chain actually derives.  Flag ON: SEND_RESOURCE settles through the
registry-resolved asset policies.  Flag OFF (absent): behaviour is the
pre-Stage-4 one -- an asset_policy deploy payload is rejected, and a
deployed send faults at call time like any unsupported opcode.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/forte-sdk/src"))
sys.path.insert(0, str(ROOT))

from forte_lang.contract import compile_contract  # noqa: E402
from forte_lang.network import execute_network  # noqa: E402

from fortress import core, crypto  # noqa: E402
from fortress.forte_contract import derived_address  # noqa: E402

GAS_LIMIT = 200


def _validator_set(validators):
    return [{"algorithm": v["algorithm"], "public_key": v["public_key"]}
            for v in validators]


def _genesis(*, flagged: bool):
    validators = [crypto.new_wallet(crypto.DEMO) for _ in range(4)]
    faucet = crypto.new_wallet(crypto.DEMO)
    chain = core.make_genesis(
        faucet["address"], _validator_set(validators), 1_000_000,
        forte_resources="send-resource-v1" if flagged else None)
    return chain, faucet


def _programs(receiver_address: str):
    """The check_forte_send_resource fixture programs, re-targeted."""
    source = compile_contract(f"""
        contract Source {{
            state vault: resource = 10;
            event Sent(amount: u64);
            fn pay(amount: u64) -> u64 {{
                send vault -> "{receiver_address}".vault(amount);
                emit Sent(amount);
                require(true);
                return balance(vault);
            }}
        }}
    """)
    receiver = compile_contract("""
        contract Receiver {
            state vault: resource = 0;
            invariant (balance(vault) <= 10);
            pub fn confirm(expected: u64) { require(balance(vault) == expected); }
        }
    """)
    return source, receiver


def _deploy(chain, wallet, nonce, program, asset_policy=None):
    policy = {"program": program}
    if asset_policy is not None:
        policy["asset_policy"] = asset_policy
    tx = core.create_signed_tx(wallet, wallet["address"], 0, nonce,
                               kind="deploy_contract", policy=policy)
    core.apply_tx(chain["state"], tx, block_height=1)
    return derived_address(wallet["address"], nonce)


def _deploy_pair(chain, faucet, *, with_policies: bool):
    receiver_addr = derived_address(faucet["address"], 1)
    source_addr = derived_address(faucet["address"], 2)
    source_program, receiver_program = _programs(receiver_addr)
    receiver_policy = {"asset": "Gold", "accept_from": [source_addr]} if with_policies else None
    source_policy = {"asset": "Gold", "accept_from": []} if with_policies else None
    assert _deploy(chain, faucet, 1, receiver_program, receiver_policy) == receiver_addr
    assert _deploy(chain, faucet, 2, source_program, source_policy) == source_addr
    return source_addr, receiver_addr, source_program, receiver_program


def _call_pay(chain, faucet, source_addr, nonce=3):
    tx = core.create_signed_tx(
        faucet, source_addr, 0, nonce, kind="call_contract",
        policy={"function": "pay", "args": {"amount": 3}, "gas_limit": GAS_LIMIT})
    core.apply_tx(chain["state"], tx, block_height=2)


def test_flagged_resource_send_settles():
    chain, faucet = _genesis(flagged=True)
    state = chain["state"]
    source_addr, receiver_addr, source_program, receiver_program = _deploy_pair(
        chain, faucet, with_policies=True)
    # The signed policies are recorded in the registry alongside the record.
    assert state["contracts"][receiver_addr]["asset_policy"] == {
        "asset": "Gold", "accept_from": [source_addr]}
    assert state["contracts"][source_addr]["asset_policy"] == {
        "asset": "Gold", "accept_from": []}

    _call_pay(chain, faucet, source_addr)

    assert state["contracts"][source_addr]["storage"] == {"vault": 7}
    assert state["contracts"][receiver_addr]["storage"] == {"vault": 3}
    last = state["contracts"][source_addr]["last_call"]
    assert last["return_value"] == 7
    assert last["events"] == [{"event": "Sent", "fields": {"amount": 3}}]
    # Gas as exposed by the Python harness; it equals the SDK reference
    # implementation below.  (FORTE_STAGE4_ISOLATED.md's "gas 20" is the
    # Rust node E2E figure, metered in a different harness.)
    assert last["gas_used"] == 12

    # Cross-check against the SDK reference execution of the same fixture.
    expected = execute_network({
        "address": source_addr, "caller": faucet["address"], "block_height": 2,
        "function": "pay", "args": {"amount": 3}, "gas_limit": GAS_LIMIT,
        "contracts": {
            source_addr: {"program": source_program, "owner": faucet["address"],
                          "storage": {"vault": 10}},
            receiver_addr: {"program": receiver_program, "owner": faucet["address"],
                            "storage": {"vault": 0}},
        },
        "asset_policies": {
            source_addr: {"asset": "Gold", "accept_from": []},
            receiver_addr: {"asset": "Gold", "accept_from": [source_addr]},
        },
    })
    assert expected["writes"][source_addr] == {"vault": 7}
    assert expected["writes"][receiver_addr] == {"vault": 3}
    assert expected["gas_used"] == last["gas_used"]
    assert expected["return_value"] == last["return_value"]
    assert expected["events"] == last["events"]


def test_flagless_policy_rejected_and_send_faults():
    chain, faucet = _genesis(flagged=False)
    state = chain["state"]
    receiver_addr = derived_address(faucet["address"], 1)
    source_addr = derived_address(faucet["address"], 2)
    source_program, receiver_program = _programs(receiver_addr)

    # The pre-Stage-4 deploy rule is exact: policy keys == {"program"}.
    with pytest.raises(core.Reject, match="invalid FORTE deployment payload"):
        _deploy(chain, faucet, 1, receiver_program,
                {"asset": "Gold", "accept_from": [source_addr]})

    # Plain deploys still succeed (the rejected deploy consumed no nonce),
    # including the send-containing program.
    assert _deploy(chain, faucet, 1, receiver_program) == receiver_addr
    assert _deploy(chain, faucet, 2, source_program) == source_addr
    assert "asset_policy" not in state["contracts"][source_addr]

    # Calling the send faults exactly like an unsupported opcode, atomically.
    with pytest.raises(core.Reject, match="invalid opcode"):
        _call_pay(chain, faucet, source_addr)
    assert state["contracts"][source_addr]["storage"] == {"vault": 10}
    assert state["contracts"][receiver_addr]["storage"] == {"vault": 0}
    assert state["nonces"].get(faucet["address"], 0) == 2


def test_flagged_send_without_policy_rejected():
    chain, faucet = _genesis(flagged=True)
    receiver_addr = derived_address(faucet["address"], 1)
    source_addr = derived_address(faucet["address"], 2)
    source_program, receiver_program = _programs(receiver_addr)
    assert _deploy(chain, faucet, 1, receiver_program,
                   {"asset": "Gold", "accept_from": [source_addr]}) == receiver_addr

    with pytest.raises(core.Reject,
                       match="resource send contract requires a signed asset policy"):
        _deploy(chain, faucet, 2, source_program)

    # A policy that lists the contract itself as an accepted source is
    # invalid (mirror of Rust validate_asset_policy).
    with pytest.raises(core.Reject, match="invalid deployed asset policy"):
        _deploy(chain, faucet, 2, source_program,
                {"asset": "Gold", "accept_from": [source_addr]})


def test_genesis_shape_and_unknown_mode():
    chain_off, _ = _genesis(flagged=False)
    assert "forte_resources" not in chain_off["genesis"]
    assert "forte_resources" not in chain_off["state"]

    chain_on, faucet_on = _genesis(flagged=True)
    assert chain_on["genesis"]["forte_resources"] == "send-resource-v1"
    assert chain_on["state"]["forte_resources"] == "send-resource-v1"

    validators = [crypto.new_wallet(crypto.DEMO) for _ in range(4)]
    faucet = crypto.new_wallet(crypto.DEMO)
    with pytest.raises(core.Reject, match="unknown forte resources mode"):
        core.make_genesis(faucet["address"], _validator_set(validators),
                          1_000_000, forte_resources="bogus")

    # A state carrying an unknown mode fails closed on the apply path.
    chain_on["state"]["forte_resources"] = "bogus"
    recipient = crypto.new_wallet(crypto.DEMO)
    tx = core.create_signed_tx(faucet_on, recipient["address"], 1, 1)
    with pytest.raises(core.Reject, match="unknown forte resources mode"):
        core.apply_tx(chain_on["state"], tx, block_height=1)
