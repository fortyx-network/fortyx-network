> v0.4の**送金ポリシー言語**の説明です。
> v0.5で追加された状態変更型スマートコントラクト言語は [`FORTE_CONTRACT_V050.md`](FORTE_CONTRACT_V050.md) を参照。

# FORTE v0.4 — language and deterministic bytecode

FORTE is an **original, intentionally restricted smart-account policy language**, not a general-purpose language, complete smart-contract platform, or EVM. The VM is written in Python. The *FORTE source* is separate from Python and executes only its limited, statically checked opcodes in every node's consensus state transition. Existing v0.2 policies remain valid.

## Example

```forte
contract ParallelSafe {
    max_transfer 100;
    let max_safe_amount: u64 = 25;
    let earliest_height: u64 = 2;
    let enabled: bool = true;
    require (enabled && amount <= max_safe_amount);
    require (block_height >= earliest_height);
    require (sender_balance >= amount && fee == 1);
}
```

Compile/check:

```sh
python -m fortress.network --home .fortress-network forte check examples/forte_v04_guard.forte
```

After starting and initializing the local network, deploy the policy to your **local test faucet**. The `set_policy` transaction signs the complete, validated bytecode-bearing policy. Every node validates the same bounded instructions before permitting subsequent transfers.

```sh
python -m fortress.network --home .fortress-network forte deploy examples/forte_v04_guard.forte --owner faucet
```

### Static types and contextual fields

- `u64`: unsigned 64-bit constant; `0..18446744073709551615`. Runtime chain amount and balance currently cap at `2^63-1`.
- `bool`: literal `true` or `false`.
- `address`: a quoted `fort1` address with 40 lowercase hexadecimal characters.
- `let name: TYPE = LITERAL;` — immutable compile-time constant, maximum 16 declarations. Not mutable storage.
- Runtime fields: `amount: u64`, `block_height: u64`, `sender_balance: u64`, `fee: u64`, `recipient: address`, `cooldown_ok: bool`.
- Operators: `!`, `<`, `<=`, `>`, `>=` on u64, `==`, `!=` on same types, `&&`, `||` on bool, and parentheses. `&&` and `||` evaluate both operands: both are side-effect-free.
- `require (BOOLEAN_EXPR);` emits statically type-checked, deterministic bytecode. Failing requirements reject the transaction.
- Existing policy declarations `max_transfer`, `cooldown_blocks`, `allow_recipient`, `guardian_threshold`, and `guardian` remain supported. `max_transfer` is mandatory.

### Syntax and safety limits

- Maximum 64KB source, 64 statements, 16 constants, 8 require expressions, 128 custom instructions, 32 stack slots and 256 executed instructions in total per policy check (gas limit).
- No loops, recursion, mutable locals, arbitrary Python calls, imports, arbitrary host IO, `eval`, time-of-day, randomness, floating point or cross-contract calls.
- Every bytecode instruction in the signed policy is independently checked for opcode, arity, type safety and stack depth by the chain. Unknown or malformed opcodes fail closed.
- Policy bytecode is part of the transaction payload and state commitment. Proof of verification occurs by all nodes replaying the same deterministic rules — **not formal mathematical verification**.
- `require` evaluates during transfers after signature, guardian approval and nonce validation. It reads current ledger state, not outside AI output.
- The runtime VM interpreter is **Python**, so this is not yet a native FORTE compiler executable, standalone virtual machine, general-purpose smart-contract runtime or independent language used for the whole blockchain implementation.

### Design boundaries / planned language roadmap

1. Versioned deterministic bytecode schema and execution semantics (v0.4 subset now).
2. Syntax tree with limited function definitions, explicit resource ownership types, total execution guarantees.
3. Capability tokens and programmable state only after model checking and differential/fuzz testing.
4. Separate bytecode runtime (e.g. Rust), secure serialization, consensus migration and independent security audit before any public deployment.

### Compatibility

This change extends accepted transaction policy shapes and thus **changes consensus validation**. It is suitable only for fresh, local devnets. It does not silently update an existing v0.3 public network, and consensus upgrades would need an explicit activation mechanism before use across independently operated nodes.
