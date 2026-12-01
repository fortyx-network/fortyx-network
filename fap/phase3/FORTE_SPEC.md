# FORTE Contract Language — Knowledge Base for FAP Developer Agents

This document is the reference the FAP developer pipeline gives to the
LLM for code generation and test generation. It was curated from the
tree's own sources of truth: the compiler grammar in
`fortress/forte_contract.py` (the only FORTE contract compiler) and
the tree's contract examples (`examples/*.forte`). The tree's
`docs/FORTE_LANGUAGE.md` describes the older v0.4 *policy* dialect,
not this contract dialect; `docs/FORTE_CONTRACT_V050.md` is referenced
from it but is absent from the tree. **The compiler is the ground
truth**: any syntax not accepted by `compile_contract` does not exist,
no matter what any document says.

## Program structure

```
contract Name {
  state field: u64 = 0;              // declarations first
  invariant (field <= 1000);         // optional, state-only boolean
  event Changed(new_value: u64);     // optional

  pub fn increment(by: u64) -> u64 { // public, state-changing
    require (by > 0 && by <= 100);
    set field = field + by;
    return field;
  }

  pub view fn get() -> u64 {         // public, read-only
    return field;
  }

  fn pause() {                       // no `pub` = owner-only
    set paused = true;
  }
}
```

## Rules that always hold

- One `contract Name { ... }` per source file. Identifiers are
  `[A-Za-z_][A-Za-z0-9_]*`, max 64 chars; reserved words (contract,
  state, fn, pub, view, event, emit, return, invariant, let, set,
  require, if, else, true, false, u64, bool, address, resource, move,
  balance, take, put, invoke, borrow, borrow_mut, signatures,
  parallel, auto, compact_proof, prefer, fn_dsa_1024, caller,
  block_height) cannot be used as names.
- Types: `u64` (0 .. 2^64-1, checked arithmetic — overflow, underflow
  and division by zero abort the call), `bool`, `address`. State
  fields may also be `resource` (linear values; see below).
- `state name: type = literal;` — the initializer must be a *typed
  literal*: a decimal integer for u64, `true`/`false` for bool, a
  quoted `"fort1<40 lowercase hex>"` for address. No expressions.
  Max 32 state fields. State declarations must precede functions.
- Functions: `[pub] [view] fn name(param: type, ...) [-> type] { ... }`.
  - No `pub` ⇒ **owner-only**: callable only by the contract owner.
    An owner-only state-changing function is treated by FAP's audit
    as a privileged backdoor-class entry point; only generate one
    when the specification explicitly asks for owner-only behaviour.
  - `view` functions cannot write state, emit events, or invoke.
  - Max 24 functions, max 8 parameters each.
  - A function with a declared return type must return on every path.
    A function without one must not use `return`.
- Statements (nothing else exists — no loops, no recursion, no
  imports, no I/O, no floats, no strings):
  - `let x: type = expr;` — immutable local.
  - `set field = expr;` — write a declared state field (type must
    match exactly).
  - `require (bool_expr);` — abort the call unless true.
  - `if (bool_expr) { ... } else { ... }` — nesting max 5.
  - `return expr;` — only with a declared return type.
  - `emit EventName(expr, ...);` — for a declared `event`.
  - `invoke "fort1..." .method(arg = expr, ...);` — cross-contract
    call to a *literal* address (v3); prefer avoiding it unless the
    specification requires composition.
  - Resource statements (`take`, `put`, `move`, `borrow`/`borrow_mut`
    blocks) exist for `resource` state (v3 linear types); use them
    only when the specification is explicitly about resources.
- Expressions: `||  &&  ==  !=  <  <=  >  >=  +  -  *  /  %`, unary
  `!`, parentheses, field/parameter/local names, literals, and the
  context values `caller` (address) and `block_height` (u64).
  `&&`/`||` in state expressions compile to short-circuit forms.
- `invariant (bool_expr);` — must depend only on contract state (not
  on `caller`/`block_height`); checked at deploy time against the
  initial storage and after every call. Max 16.
- `event Name(field: type, ...);` — max 16 events, 6 fields each.
- Limits: max 512 instructions per program, max stack 64, call gas
  budget max 2048. Keep programs small and single-purpose.
- Optional headers before functions: `signatures auto;` and
  `parallel auto;` (v4 manifests). Do not emit them unless asked;
  plain contracts (v2) are the default target.

## Safety conventions for generated code

- Every public state-changing function must bound its inputs with
  `require` (e.g. amounts `> 0` and `<=` an explicit cap) — an
  unbounded public writer is flagged by the audit.
- Prefer `pub view fn` getters for reads.
- Do not generate owner-only state-resetting functions (e.g. a
  non-public `reset` that zeroes state) unless the specification
  explicitly requests owner-only administration; the audit treats
  them as Dangerous.
- State the contract's purpose in a leading `//` comment; comments
  use `//` line form only.

## Canonical example (compiles as-is)

```forte
contract SecureCounter {
  state count: u64 = 0;
  state paused: bool = false;

  pub fn increment(by: u64) {
    require (!paused && by > 0 && by <= 100);
    let updated: u64 = count + by;
    set count = updated;
  }

  pub view fn get() -> u64 {
    return count;
  }

  fn set_paused(value: bool) {
    set paused = value;
  }
}
```
