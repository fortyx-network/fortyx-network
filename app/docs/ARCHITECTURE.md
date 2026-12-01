# FORTRESS v0.5.0 architecture update

The base ledger and quorum model are still experimental. New FORTE typed contract calls are state transitions protected by signed transactions and full on-chain bytecode verification. `state.contracts[contract_address]` stores contract code, immutable owner and mutable typed storage. All contract writes are included in global state root and logical shard roots. The account-aware scheduler includes contract addresses in conflict detection, ensuring same-contract transactions have a deterministic order; independent contract state changes may be executed in parallel on one host.

**Protocol incompatibility:** v0.5 uses `fortress-local-devnet-2` and a new genesis state layout. It does not import v0.4 chain directories. No production Byzantine liveness protocol, real execution shards, native-asset contract withdrawals, formal verification proof, or permissionless mainnet has been added. See `FORTE_CONTRACT_V050.md` for the updated contract toolchain.

---

# FORTRESS v0.3.0 architecture

```text
Untrusted wallets / dApps / AI bots
            │
     signed transaction + nonce + chain ID
            │
            ▼
    [signature scheme dispatch]
        Ed25519 (demo-only)
        ML-DSA-65 (OpenSSL >=3.5)
        SLH-DSA-SHA2-128s (OpenSSL >=3.5)
            │
            ▼
   [optional guardian m-of-n signatures]
            │
            ▼
    [delegated AI permission validation]
        max_transfer, max_total, expiry, allowlist
            │
            ▼
        [FORTE v0.2 VM]
        amount, allowlist, cooldown
        restricted bytecode, gas cap, no host IO
            │
            ▼
          [deterministic conflict DAG]
        account dependencies -> execution waves
             /          |          \
          worker 0    worker 1    worker N
          sparse isolated account snapshots
             \          |          /
          [deterministic state delta merge]
        balance, nonce, fee pool, total supply
            │
            ▼
        [proposal and commitments]
       SHA3 state hash, 4 logical shard roots,
       independently hash large shard buckets,
       Merkle transaction root
            │
            ▼
       [localhost validator node 0,1,2,3]
       own private keys, own disk state
       one-vote-per-height durable locks
            │
       Signed quorum certificate (3 of 4)
            │
            ▼
       append-only verified local chain
            │
     [Explorer / Merkle proof / monitoring]
```

## Consensus demo vs production BFT

`fortress/network.py` runs **separate HTTP processes**. The coordinator constructs a deterministic candidate, asks each validator to independently validate and sign, verifies signature membership and a 2/3+1 quorum, persists a pending certificate, then broadcasts a block. Validators independently re-execute, verify the quorum certificate and persist state. On restart, they retain a durable one-vote-per-height lock. Offline nodes can catch up by verifying an append-only sync with an identical trusted genesis and prefix.

**Not production BFT:** No proposer leader rotation, round changes, pre-vote/pre-commit BFT phases, fork-choice, peer discovery, anti-eclipse protection, gossip/mesh topology, untrusted internet RPC, or protocol liveness under Byzantine scheduling. A malicious proposer can cause halted progress by wasting the locked round. Local HTTP can be sniffed/abused by local privileged processes. Running processes on the same machine does not create multiple trust domains.

## Crypto interfaces

- `ed25519-demo` is not resistant to future large-scale quantum computers.
- `ML-DSA-65` uses OpenSSL `genpkey` / `pkeyutl` via subprocess. `SLH-DSA-SHA2-128s` is an alternative PQ signature scheme and has also been smoke-tested.
- OpenSSL key **type** is explicitly checked to prevent an Ed25519 PEM key being accepted by `pkeyutl` under an ML-DSA label.
- Signatures are bound to separate transaction, guardian, and block-vote domains; domains all include FORTRESS version labels.
- The prototype uses temporary files for OpenSSL key operations. This is unsuitable for hardened signing, key isolation or regulated custody. Test passwords are encrypted with scrypt/AES-GCM only when explicitly locked.
- **FN-DSA not implemented.** A standard and reviewed implementation is required before it may become enabled. Do not replace it with homemade Falcon cryptography.
- **ML-KEM not wired to transport.** HTTP loopback is not quantum-resistant transport.

## FORTE v0.2 language

Accepted declarations inside `contract ContractName { ... }`:

- `max_transfer <uint>;` mandatory
- `allow_recipient "<fort1...>";` 0 to 32
- `cooldown_blocks <uint>;` optional, 0 to 1,000,000
- `guardian_threshold <uint>;` optional, 1 to number of guardians
- `guardian <algorithm> "<hex public key>";` 1 to 5 if guardians enabled

Parser validates static schema, generates immutable policy and a bounded instruction list. The stack VM only executes `LOAD`, `PUSH_UINT`, `PUSH_ALLOWLIST`, `LE`, `IN`, `REQUIRE`, and `HALT`; no recursion, loops, external calls, unbounded allocation, disk/network access or clock calls. It is **not** a general-purpose smart contract language. Any future generalized VM should use capability isolation, resource ownership, compiler verification, memory safety and deterministic gas.

## Guardians vs MPC

Guardian multi-signature approvals are **separate, individually verifiable signatures**. The private key is not split and there is no threshold-signature/MPC protocol. Existing guardian approval remains mandatory for every transfer, agent action and policy update, including attempts to remove the requirement. Guardians cannot be the owner itself and duplicates do not count twice.

## Merkle and shards

The block commits to `tx_root` and four `shard_roots`. Merkle proofs prove inclusion in the transaction list, but are **not zero knowledge**. `partition_roots` constructs four deterministic logical account commitments; all accounts are still executed by one monolithic state machine, not by parallel shard workers. Real NEAR-like sharding requires data-availability, cross-shard receipts, atomicity and separate verification.

## External interoperability

`fortress/interop.py` exposes a fail-closed design registry for EVM, NEAR, Solana and Bitcoin. No live bridge, token mint, remote RPC, NEAR Intents integration, EVM bytecode execution or chain-signature mechanism is included. This ensures the prototype cannot claim to transfer external user funds.

## v0.3.0 account-conflict execution engine

`fortress/parallel.py` builds a deterministic dependency DAG by reserving *both*
`tx.sender` and `tx.recipient` for each transaction (including administrative and
AI-agent transactions). It assigns a wave to each transaction one greater than
its latest predecessor touching either account. Consequently all conflicted
state operations preserve transaction-list order, while independent ones may
execute concurrently.

Every worker gets only the isolated, deeply copied state submaps for its two
accounts. It performs full on-chain signature and policy checks, nonce checks,
amount checks, and balance updates via the *same* `core.apply_tx` as serial
execution. The global `fee_pool` is accumulated as an integer sum during merge.
Deltas are merged in ascending original transaction order. An exception in any
worker discards the unpublished candidate and rejects the whole block. A strict
state schema check prevents future state fields from silently bypassing conflict
declarations.

Supports `auto`, `serial`, `thread` or `process` execution. Process mode uses
spawn and has nontrivial startup costs; it is intended for experimenting with
CPU-heavy workloads. Each validator independently obtains the same block hash
regardless of mode or worker count, and the trusted chain replay executes the
same consensus logic. **This does not make 4 independent consensus shards.**

Validator HTTP vote requests and commit broadcasts happen concurrently but
certificates are assembled in fixed port order. Consensus remains the same
single-round 3/4 quorum experiment; concurrency is not a BFT protocol upgrade.
