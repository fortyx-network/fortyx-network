"""Local devnet CLI. Do not transfer anything of real value."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from .crypto import DEMO, PQC, SLH, new_wallet
from .core import make_genesis, local_finalize, create_signed_tx, verify_chain, Reject, payload_tx
from .storage import save, load
from .vault import load_signer
from .forte import compile_forte
from .forte_contract import compile_contract, execute_contract_result, derived_address, MAX_GAS
from .dashboard import serve
from .interop import SUPPORT_PLAN


def wallet_path(home: Path, name: str) -> Path:
    if not name.isidentifier() or len(name) > 40:
        raise ValueError("wallet name must be <=40 letters/numbers/underscores")
    return home / "wallets" / (name + ".json")


def fresh_wallet(home: Path, name: str, algorithm: str) -> dict:
    path = wallet_path(home, name)
    if path.exists():
        raise ValueError("wallet exists already")
    w = new_wallet(algorithm)
    save(path, w, secret=True)
    return w


def init(home: Path, algorithm: str | None = None, *, tx_format: str | None = None) -> None:
    if any(home.glob("*.json")) or (home / "wallets").exists():
        raise ValueError("directory already has a chain or wallets; init refuses overwrite")
    if algorithm is None:
        # v1.4 default: ML-DSA-65 when a PQ engine is available; fail closed
        # instead of silently downgrading to the demo algorithm.
        from .identity import resolve_algorithm
        algorithm = resolve_algorithm()
    faucet = fresh_wallet(home, "faucet", algorithm)
    validator_wallets = [new_wallet(algorithm) for _ in range(4)]
    validators = [{"algorithm": w["algorithm"], "public_key": w["public_key"]} for w in validator_wallets]
    genesis = make_genesis(faucet["address"], validators, tx_format=tx_format)
    genesis["origin"] = {"initial_address": faucet["address"], "supply": genesis["total_supply"]}
    save(home / "chain.json", genesis)
    save(home / "validators-DEMO-PRIVATE.json", validator_wallets, secret=True)
    from .identity import algorithm_label
    print("Signature algorithm:", algorithm_label(algorithm))
    print("Created local devnet:", home.resolve())
    print("Faucet:", faucet["address"], "| supply:", genesis["total_supply"])
    print("WARNING: all four validator signing keys are on this ONE machine; no real distributed consensus.")
    print("WARNING: development private keys are stored locally unencrypted; do not put funds on this chain.")


def resolve_recipient(home: Path, value: str) -> str:
    path = wallet_path(home, value) if value.isidentifier() and len(value) <= 40 else None
    if path and path.exists():
        return load(path)["address"]
    return value


def execute(home: Path, who: str, recipient: str, amount: int, *, kind: str = "transfer", policy: dict | None = None, cosigners: list[str] | None = None) -> dict:
    wallet = load_signer(wallet_path(home, who))
    chain = load(home / "chain.json")
    verify_chain(chain)
    current_nonce = chain["state"]["nonces"].get(wallet["address"], 0)
    guardian_wallets = [load_signer(wallet_path(home, n)) for n in cosigners] if cosigners else None
    tx = create_signed_tx(wallet, recipient, amount, current_nonce + 1, kind=kind,
                          policy=policy, guardian_wallets=guardian_wallets)
    vals = load(home / "validators-DEMO-PRIVATE.json")
    block = local_finalize(chain, [tx], vals)
    save(home / "chain.json", chain)
    return block


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="FORTRESS v0.7 / local devnet (NOT production)")
    parser.add_argument("--home", default=".fortress-devnet", help="local chain directory")
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("init", help="initialize independent chain and 4 local demo validators")
    p.add_argument("--algorithm", choices=[DEMO, PQC, SLH], default=None,
                   help="default: ML-DSA-65 when a PQ engine is available (fail closed otherwise); ed25519-demo is an explicit dev opt-in only")
    p.add_argument("--tx-format", choices=["slim-v2"], default=None,
                   help="TX-SLIM transaction format for the NEW genesis (default: v1)")
    p = sub.add_parser("wallet", help="make new demo wallet")
    p.add_argument("name")
    p = sub.add_parser("send", help="sign transfer + simulate quorum voting + commit")
    p.add_argument("--from-wallet", required=True, dest="who")
    p.add_argument("--to", required=True)
    p.add_argument("--amount", required=True, type=int)
    p.add_argument("--cosigner", action="append", default=[])
    p = sub.add_parser("agent-grant", help="owner signs a scoped, expiring AI-agent delegation")
    p.add_argument("--owner", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--limit", type=int, required=True)
    p.add_argument("--total-limit", type=int, default=None, help="maximum cumulative amount for this delegation")
    p.add_argument("--expires-height", type=int, required=True)
    p.add_argument("--allow", action="append", default=[], help="optional allowlisted wallet/address; repeatable")
    p.add_argument("--cosigner", action="append", default=[])
    p.add_argument("--contract-call", action="append", default=[], metavar="ADDRESS:METHOD", help="allow AI contract calls, repeatable")
    p.add_argument("--max-calls", type=int, help="bounded calls per grant")
    p.add_argument("--max-call-gas", type=int, help="maximum gas per call")
    p = sub.add_parser("agent-call", help="AI agent invokes explicitly allowlisted public FORTE method")
    p.add_argument("--owner", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--contract", required=True)
    p.add_argument("--method", required=True)
    p.add_argument("--args", default="{}")
    p.add_argument("--gas-limit", type=int, default=MAX_GAS)
    p.add_argument("--cosigner", action="append", default=[])
    p = sub.add_parser("agent-send", help="send from owner balance using delegated agent key")
    p.add_argument("--owner", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--to", required=True)
    p.add_argument("--amount", required=True, type=int)
    p.add_argument("--cosigner", action="append", default=[])
    p = sub.add_parser("agent-revoke", help="owner revokes AI-agent delegation")
    p.add_argument("--owner", required=True)
    p.add_argument("--cosigner", action="append", default=[])
    p = sub.add_parser("balance")
    p.add_argument("name_or_address")
    p = sub.add_parser("forte", help="check or deploy FORTE policy program")
    p.add_argument("mode", choices=["check", "deploy"])
    p.add_argument("file")
    p.add_argument("--owner", default="faucet")
    p = sub.add_parser("contract", help="FORTE v0.5 typed contract: check/deploy/call/info")
    p.add_argument("mode", choices=["check", "deploy", "call", "info", "query"])
    p.add_argument("file_or_address")
    p.add_argument("--from-wallet", dest="who", default="faucet")
    p.add_argument("--method")
    p.add_argument("--args", default="{}", help="JSON object with typed method parameters")
    p.add_argument("--gas-limit", type=int, default=MAX_GAS)
    p.add_argument("--cosigner", action="append", default=[])
    p = sub.add_parser("verify", help="replay and verify every block")
    p = sub.add_parser("status")
    p = sub.add_parser("explorer")
    p.add_argument("--port", type=int, default=8765)
    p = sub.add_parser("interop")
    args = parser.parse_args(argv)
    home = Path(args.home)
    try:
        if args.action == "init":
            init(home, args.algorithm, tx_format=args.tx_format)
        elif args.action == "wallet":
            alg = load(home / "wallets" / "faucet.json")["algorithm"]
            w = fresh_wallet(home, args.name, alg)
            print(json.dumps({k: w[k] for k in ("algorithm", "address", "public_key")}, indent=2))
        elif args.action == "send":
            addr = resolve_recipient(home, args.to)
            block = execute(home, args.who, addr, args.amount, cosigners=args.cosigner)
            print(json.dumps({"height": block["height"], "hash": block["hash"], "quorum_votes": len(block["certificate"]), "recipient": addr, "amount": args.amount}, indent=2))
        elif args.action == "agent-grant":
            agent = load_signer(wallet_path(home, args.agent))
            owner = load_signer(wallet_path(home, args.owner))
            delegation = {"algorithm": agent["algorithm"], "public_key": agent["public_key"],
                          "max_transfer": args.limit, "expires_height": args.expires_height,
                          "allow_recipients": [resolve_recipient(home, v) for v in args.allow]}
            if args.total_limit is not None:
                delegation["max_total"] = args.total_limit
            if args.contract_call or args.max_calls is not None or args.max_call_gas is not None:
                scopes = {}
                for spec in args.contract_call:
                    address_and_method = spec.rsplit(":", 1)
                    if len(address_and_method) != 2:
                        raise ValueError("--contract-call expects ADDRESS:METHOD")
                    contract_addr, method = address_and_method
                    scopes.setdefault(resolve_recipient(home, contract_addr), []).append(method)
                delegation.update(allowed_calls=[{'contract': contract, 'methods': methods} for contract, methods in scopes.items()],
                                  max_calls=args.max_calls, max_call_gas=args.max_call_gas)
            block = execute(home, args.owner, owner["address"], 0, kind="grant_agent", policy=delegation, cosigners=args.cosigner)
            print(json.dumps({"height": block["height"], "owner": owner["address"], "agent": args.agent,
                              "scope": delegation}, indent=2))
        elif args.action == "agent-revoke":
            owner = load_signer(wallet_path(home, args.owner))
            block = execute(home, args.owner, owner["address"], 0, kind="revoke_agent", cosigners=args.cosigner)
            print(json.dumps({"height": block["height"], "revoked": args.owner}, indent=2))
        elif args.action == "agent-call":
            owner = load_signer(wallet_path(home, args.owner))
            agent = load_signer(wallet_path(home, args.agent))
            chain = load(home / "chain.json")
            verify_chain(chain)
            nonce = chain["state"]["nonces"].get(owner["address"], 0) + 1
            recipient = resolve_recipient(home, args.contract)
            guardians = [load_signer(wallet_path(home, n)) for n in args.cosigner] if args.cosigner else None
            tx = create_signed_tx(agent, recipient, 0, nonce, kind="agent_call_contract",
                                  policy={"function": args.method, "args": json.loads(args.args), "gas_limit": args.gas_limit},
                                  owner_address=owner["address"], guardian_wallets=guardians)
            block = local_finalize(chain, [tx], load(home / "validators-DEMO-PRIVATE.json"))
            save(home / "chain.json", chain)
            print(json.dumps({"height": block["height"], "contract": recipient,
                              "owner": owner["address"], "agent": agent["address"],
                              "method": args.method}, indent=2))
        elif args.action == "agent-send":
            owner = load_signer(wallet_path(home, args.owner))
            agent = load_signer(wallet_path(home, args.agent))
            chain = load(home / "chain.json")
            verify_chain(chain)
            nonce = chain["state"]["nonces"].get(owner["address"], 0) + 1
            recipient = resolve_recipient(home, args.to)
            cosigners = [load_signer(wallet_path(home, n)) for n in args.cosigner] if args.cosigner else None
            tx = create_signed_tx(agent, recipient, args.amount, nonce, kind="agent_transfer",
                                  owner_address=owner["address"], guardian_wallets=cosigners)
            block = local_finalize(chain, [tx], load(home / "validators-DEMO-PRIVATE.json"))
            save(home / "chain.json", chain)
            print(json.dumps({"height": block["height"], "agent": args.agent, "owner": args.owner,
                              "recipient": recipient, "amount": args.amount}, indent=2))
        elif args.action == "balance":
            chain = load(home / "chain.json")
            verify_chain(chain)
            addr = resolve_recipient(home, args.name_or_address)
            print(json.dumps({"address": addr, "balance": chain["state"]["balances"].get(addr, 0), "nonce": chain["state"]["nonces"].get(addr, 0), "policy": chain["state"]["policies"].get(addr), "agent": chain["state"]["agents"].get(addr), "agent_spent": chain["state"].get("agent_spent", {}).get(addr, 0)}, indent=2))
        elif args.action == "forte":
            compiled = compile_forte(Path(args.file).read_text(encoding="utf-8"))
            if args.mode == "check":
                print(json.dumps(compiled, indent=2))
            else:
                w = load_signer(wallet_path(home, args.owner))
                block = execute(home, args.owner, w["address"], 0, kind="set_policy", policy=compiled["policy"], cosigners=args.cosigner)
                print(json.dumps({"contract": compiled["name"], "hash": compiled["compiled_hash"], "deployed_policy_at_height": block["height"]}, indent=2))
        elif args.action == "contract":
            if args.mode == "check":
                program = compile_contract(Path(args.file_or_address).read_text(encoding="utf-8"))
                print(json.dumps({"name": program["name"], "code_hash": program["code_hash"],
                                  "functions": {f: v["visibility"] for f, v in program["functions"].items()},
                                  "initial_state": {k: v["initial"] for k, v in program["state"].items()}}, indent=2))
            elif args.mode == "info":
                chain = load(home / "chain.json")
                verify_chain(chain)
                instance = chain["state"]["contracts"].get(args.file_or_address)
                if instance is None:
                    raise ValueError("contract not found")
                print(json.dumps(instance, indent=2))
            elif args.mode == "query":
                if not args.method: raise ValueError("--method is required")
                chain = load(home / "chain.json")
                verify_chain(chain)
                instance = chain["state"]["contracts"].get(args.file_or_address)
                if instance is None: raise ValueError("contract not found")
                caller = load_signer(wallet_path(home, args.who))["address"]
                state, gas, value, events = execute_contract_result(
                    instance["program"], instance["storage"], args.method,
                    json.loads(args.args), caller=caller, owner=instance["owner"],
                    block_height=len(chain["blocks"]), gas_limit=args.gas_limit, readonly=True)
                print(json.dumps({"return_value": value, "gas_estimate": gas,
                                  "storage_unchanged": state == instance["storage"],
                                  "events": events}, indent=2))
            elif args.mode == "deploy":
                program = compile_contract(Path(args.file_or_address).read_text(encoding="utf-8"))
                chain = load(home / "chain.json")
                verify_chain(chain)
                sender = load_signer(wallet_path(home, args.who))["address"]
                nonce = chain["state"]["nonces"].get(sender, 0) + 1
                block = execute(home, args.who, sender, 0, kind="deploy_contract",
                                policy={"program": program}, cosigners=args.cosigner)
                print(json.dumps({"height": block["height"], "contract_address": derived_address(sender, nonce),
                                  "code_hash": program["code_hash"]}, indent=2))
            else:
                if not args.method:
                    raise ValueError("--method is required")
                params = json.loads(args.args)
                block = execute(home, args.who, args.file_or_address, 0,
                                kind="call_contract", policy={"function": args.method,
                                "args": params, "gas_limit": args.gas_limit}, cosigners=args.cosigner)
                chain = load(home / "chain.json")
                print(json.dumps({"height": block["height"], "storage":
                                  chain["state"]["contracts"][args.file_or_address]["storage"], "receipt":
                                  chain["state"]["contracts"][args.file_or_address].get("last_call")}, indent=2))
        elif args.action == "verify":
            chain = load(home / "chain.json")
            verify_chain(chain)
            print(f"OK: genesis + {len(chain['blocks'])} verified blocks, supply conserved")
        elif args.action == "status":
            chain = load(home / "chain.json")
            verify_chain(chain)
            print(json.dumps({"chain_id": chain["genesis"]["chain_id"], "height": len(chain["blocks"]), "mode": "single-process simulated committee (use network CLI for multi-process)", "signatures": chain["genesis"]["validator_set"][0]["algorithm"], "total_supply": chain["total_supply"], "fee_pool": chain["state"]["fee_pool"]}, indent=2))
        elif args.action == "explorer":
            if not 1024 <= args.port <= 65535:
                raise ValueError("invalid explorer port")
            serve(home, args.port)
        elif args.action == "interop":
            print(json.dumps(SUPPORT_PLAN, indent=2))
    except (ValueError, OSError, KeyError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
