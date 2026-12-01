//! zk-STARKs Stage 2 — **B1 native form** (owner decision D1, 2026-11-30).
//!
//! A native transaction family (`starkx_configure`, `starkx_deposit`,
//! `starkx_sync`, `starkx_transfer`, `starkx_withdraw`) whose pool
//! state machine is a line-by-line port of the Stage 1 EVM pool
//! contract `PrivatePoolV2Fyx.sol` (v2 amount-hiding pool, depth-10
//! Poseidon tree), while **proof verification is executed by the
//! canonical EVM verifier contracts** — the StarkEx `CpuVerifier` and
//! `MemoryPageFactRegistry` deployed on the same chain — through
//! internal EVM calls (`evm_contract::internal_call` for the
//! state-changing page registration, `evm_contract::call_readonly`
//! for fact checks and the proof verification itself). No second
//! verifier implementation exists: if the contracts reject, the gate
//! rejects.
//!
//! Deliberate, documented deviations from the EVM contract (see the
//! Stage 2 audit package):
//! 1. Withdraw pays the **native** account whose 20 bytes equal the
//!    proof-bound EVM recipient (the contract pays the EVM account).
//!    FYX is the native asset; the 20-byte identity is the same.
//! 2. Cheap deterministic checks (root / nullifier / batch binding)
//!    run **before** the expensive verification instead of after. An
//!    EVM transaction is atomic, so the contract's verify-first order
//!    has the same net state effect; the gate's order only changes
//!    which rejection fires first and avoids polluting the fact
//!    registry with pages for statements that cannot apply anyway.
//! 3. One-time `starkx_configure` (genesis origin only) replaces the
//!    contract constructor for pinning the verifier/registry
//!    addresses. The Cairo program images are pinned by hash
//!    constants in this module, exactly as the contract pins them as
//!    immutables.
//!
//! Statement bundles follow the Stage 1 wire shape: the client
//! computes the Fiat-Shamir `(z, alpha)` exactly as Stage 1 did
//! (`starkflow2.channel_z_alpha`) and carries them in the policy; the
//! registration call returns `prod`, which the gate appends as public
//! input word 22 before verification. A wrong `(z, alpha, prod)`
//! makes the canonical verification fail, so carrying them in the
//! transaction is safe.
//!
//! Policy word encoding (keeps a full statement tx ≈ 0.7 MB
//! canonical, inside the Stage 2 size policy):
//! * `proof`: one hex string, the concatenated 32-byte words.
//! * `proof_params`, `public_input`: lists of `0x`-prefixed word hex.
//! * `pairs`: list of `[address, value]` — address a JSON integer,
//!   value a `0x`-prefixed word hex (the Stage 1 bundle shape).
//! * `z`, `alpha`: `0x`-prefixed word hex.

use crate::evm::keccak256;
use crate::evm_contract::{self, EvmBlockCtx};
use crate::json::{digest, Json};
use crate::policy::MAX_AMOUNT;
use crate::Reject;
use fortress_evm::{Address, U256};
use std::collections::BTreeMap;

pub const MIN_FEE: i128 = 1;
/// Pool tree depth (D2: start at depth 10, 1,024 leaves).
pub const TREE_DEPTH: u64 = 10;
pub const MAX_LEAVES: i128 = 1 << TREE_DEPTH;

/// Cairo prime (starkflow2.PRIME), passed to the fact registry.
pub const CAIRO_PRIME_HEX: &str =
    "0800000000000011000000000000000000000000000000000000000000000001";
/// Poseidon depth-10 empty-tree root (Stage 1 pool meta `empty_root`,
/// the contract constructor's `initialRoot_`).
pub const EMPTY_ROOT_HEX: &str =
    "04a21358c3e754766216b4c93ecfae222e86822f746e706e563f3a05ef398959";
/// Pinned program images (keccak256 of the concatenated program words,
/// computed exactly as Stage 1 `pool_e2e.py::prog_hash`).
pub const SPEND_PROGRAM_HASH_HEX: &str =
    "a2ab6e2be2458fbcc286c325bc91c455e8b53ad34f5841a4acfc1a85d15d1b7a";
pub const SPEND_PROGRAM_LEN: u64 = 5148;
pub const FRONTIER_PROGRAM_HASH_HEX: &str =
    "014bb83e218fc3106a870b3c8a814288d230316170852e640f2c1a1065e8487f";
pub const FRONTIER_PROGRAM_LEN: u64 = 6143;

// Function selectors (keccak256 of the signature, first 4 bytes).
const SEL_VERIFY: [u8; 4] = [0x1c, 0xb7, 0xdd, 0x79]; // verifyProofExternal(uint256[],uint256[],uint256[])
const SEL_REGISTER: [u8; 4] = [0x40, 0x5a, 0x63, 0x62]; // registerRegularMemoryPage(uint256[],uint256,uint256,uint256)
const SEL_IS_VALID: [u8; 4] = [0x6a, 0x93, 0x85, 0x67]; // isValid(bytes32)

/// Gas limit for internal verifier calls (the chain per-tx EVM cap).
const INTERNAL_GAS: u64 = evm_contract::TX_GAS_CAP;

fn err(msg: &str) -> Reject {
    Reject::new(msg.to_string())
}

// ---------------------------------------------------------------------------
// Small state helpers (mirrors of the stark family's local helpers).
// ---------------------------------------------------------------------------

fn balance_of(state: &Json, account: &str) -> i128 {
    state
        .get("balances")
        .and_then(|b| b.get(account))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn set_balance(state: &mut Json, account: &str, value: i128) {
    if let Some(map) = state.get_mut("balances").and_then(|b| b.as_map_mut()) {
        map.insert(account.to_string(), Json::Int(value));
    }
}

/// The native escrow account of the B1 pool (mirrors
/// `stark_v2::pool_v2_address`'s derivation shape).
pub fn pool_x_address() -> String {
    let mut obj = BTreeMap::new();
    obj.insert("fortyx".into(), Json::Str("starkx-pool/v1".to_string()));
    format!("fort1{}", &digest(&Json::Object(obj))[..40])
}

/// The pool's EVM-form address: the same 20 bytes as the native
/// escrow account. Internal verifier calls are sent from it.
fn pool_evm_address() -> Address {
    let native = pool_x_address();
    let bytes = hex::decode(&native[5..]).unwrap_or_default();
    Address::from_slice(&bytes)
}

/// Stage 4 (resident deployment): the pool is NOT born at genesis on
/// the resident lineage — its genesis predates the pool, and every
/// reconstruction path must reproduce that genesis byte-identically.
/// Instead the pool is initialized by the activation transition in
/// `core::proposal_full` at exactly this block height (see
/// `maybe_activate`). `None` disables activation entirely (the
/// transition is then the identity, as in the pre-starkx code). The
/// height is a compile-time constant on purpose: it is a consensus
/// parameter, and a per-node env/config value could diverge between
/// validators and fork the chain at the activation block. The value
/// is set per deployment build and recorded in the deployment
/// manifest. (Builds: the history-replay verification used
/// Some(1_000_000), above the resident tip; this activation-lab
/// build uses Some(6).)
pub const STARKX_ACTIVATION_HEIGHT: Option<i128> = Some(100);

/// The activation transition, called once per block application from
/// `core::proposal_full` before any transaction is applied. Fires
/// only when the block being applied is exactly the activation
/// height and the pool is absent; the pool's one-time configure admin
/// is the genesis origin (`chain.origin.initial_address`). Any other
/// height, an already-present pool, or a disabled constant is a
/// no-op, so replay of pre-activation history is byte-identical to
/// the pre-starkx code. Fails closed if the genesis origin is
/// unavailable at the activation height.
pub fn maybe_activate(state: &mut Json, chain: &Json, height: i128) -> Result<(), Reject> {
    let Some(activation) = STARKX_ACTIVATION_HEIGHT else {
        return Ok(());
    };
    if height != activation || state.get("starkx_pool").is_some() {
        return Ok(());
    }
    let admin = chain
        .get("origin")
        .and_then(|o| o.get("initial_address"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("starkx activation requires the genesis origin"))?;
    init_pool_x(state, admin)
}

/// Genesis construction (called from `core::make_genesis_ext` on the
/// FYX path, like the v1/v2 pools): the pool is born with the chain.
pub fn init_pool_x(state: &mut Json, admin: &str) -> Result<(), Reject> {
    let mut frontier = Vec::new();
    for _ in 0..TREE_DEPTH {
        frontier.push(Json::Str(word_hex(&[0u8; 32])));
    }
    let mut pool = BTreeMap::new();
    pool.insert("admin".into(), Json::Str(admin.to_string()));
    pool.insert("configured".into(), Json::Bool(false));
    pool.insert("verifier".into(), Json::Str(String::new()));
    pool.insert("registry".into(), Json::Str(String::new()));
    pool.insert("frontier".into(), Json::List(frontier));
    pool.insert("leaf_count".into(), Json::Int(0));
    pool.insert(
        "current_root".into(),
        Json::Str(format!("0x{EMPTY_ROOT_HEX}")),
    );
    pool.insert(
        "accepted_roots".into(),
        Json::List(vec![Json::Str(format!("0x{EMPTY_ROOT_HEX}"))]),
    );
    pool.insert("commitments".into(), Json::List(Vec::new()));
    pool.insert("nullifiers".into(), Json::List(Vec::new()));
    pool.insert("total_shielded".into(), Json::Int(0));
    if let Some(map) = state.as_map_mut() {
        map.insert("starkx_pool".into(), Json::Object(pool));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Word handling.
// ---------------------------------------------------------------------------

type Word = [u8; 32];

fn word_hex(w: &Word) -> String {
    format!("0x{}", hex::encode(w))
}

fn parse_word(value: &Json) -> Result<Word, Reject> {
    let text = value
        .as_str()
        .ok_or_else(|| err("starkx word must be a hex string"))?;
    let text = text.strip_prefix("0x").unwrap_or(text);
    let bytes = hex::decode(text).map_err(|_| err("starkx word is not valid hex"))?;
    if bytes.len() != 32 {
        return Err(err("starkx word must be 32 bytes"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_word_list(value: &Json) -> Result<Vec<Word>, Reject> {
    let list = value
        .as_list()
        .ok_or_else(|| err("starkx word list must be a list"))?;
    list.iter().map(parse_word).collect()
}

/// `proof` travels as one concatenated hex string.
fn parse_word_blob(value: &Json) -> Result<Vec<Word>, Reject> {
    let text = value
        .as_str()
        .ok_or_else(|| err("starkx proof must be a hex string"))?;
    let text = text.strip_prefix("0x").unwrap_or(text);
    let bytes = hex::decode(text).map_err(|_| err("starkx proof is not valid hex"))?;
    if bytes.is_empty() || bytes.len() % 32 != 0 {
        return Err(err("starkx proof must be a non-empty multiple of 32 bytes"));
    }
    Ok(bytes.chunks_exact(32).map(|c| {
        let mut w = [0u8; 32];
        w.copy_from_slice(c);
        w
    }).collect())
}

/// `pairs`: list of `[address:int, value:word-hex]`, flattened.
fn parse_pairs(value: &Json) -> Result<Vec<Word>, Reject> {
    let list = value
        .as_list()
        .ok_or_else(|| err("starkx pairs must be a list"))?;
    let mut flat = Vec::with_capacity(list.len() * 2);
    for pair in list {
        let pair = pair
            .as_list()
            .ok_or_else(|| err("starkx pair must be [address, value]"))?;
        if pair.len() != 2 {
            return Err(err("starkx pair must be [address, value]"));
        }
        let addr = pair[0]
            .as_int()
            .ok_or_else(|| err("starkx pair address must be an integer"))?;
        if !(0..=u32::MAX as i128).contains(&addr) {
            return Err(err("starkx pair address out of range"));
        }
        let mut word = [0u8; 32];
        word[28..].copy_from_slice(&(addr as u32).to_be_bytes());
        flat.push(word);
        flat.push(parse_word(&pair[1])?);
    }
    Ok(flat)
}

fn word_to_u64(w: &Word) -> Option<u64> {
    if w[..24].iter().any(|b| *b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..]);
    Some(u64::from_be_bytes(buf))
}

fn word_to_i128(w: &Word) -> Option<i128> {
    let v = word_to_u64(w)?;
    i128::try_from(v).ok()
}

fn parse_evm_address(value: &Json) -> Result<Address, Reject> {
    let text = value
        .as_str()
        .ok_or_else(|| err("starkx address must be a hex string"))?;
    let text = text.strip_prefix("0x").unwrap_or(text);
    let bytes = hex::decode(text).map_err(|_| err("starkx address is not valid hex"))?;
    if bytes.len() != 20 {
        return Err(err("starkx address must be 20 bytes"));
    }
    Ok(Address::from_slice(&bytes))
}

// ---------------------------------------------------------------------------
// ABI encoding for the verifier contracts.
// ---------------------------------------------------------------------------

fn enc_word(w: &Word) -> [u8; 32] {
    *w
}

fn enc_array(words: &[Word]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 * (1 + words.len()));
    out.extend_from_slice(&U256::from(words.len()).to_be_bytes::<32>());
    for w in words {
        out.extend_from_slice(&enc_word(w));
    }
    out
}

/// ABI-encode a call whose arguments are three dynamic arrays
/// (verifyProofExternal).
fn enc_call_3arrays(selector: [u8; 4], a: &[Word], b: &[Word], c: &[Word]) -> Vec<u8> {
    let ea = enc_array(a);
    let eb = enc_array(b);
    let ec = enc_array(c);
    let off_a = 96usize;
    let off_b = off_a + ea.len();
    let off_c = off_b + eb.len();
    let mut out = Vec::with_capacity(4 + 96 + ea.len() + eb.len() + ec.len());
    out.extend_from_slice(&selector);
    for off in [off_a, off_b, off_c] {
        out.extend_from_slice(&U256::from(off).to_be_bytes::<32>());
    }
    out.extend_from_slice(&ea);
    out.extend_from_slice(&eb);
    out.extend_from_slice(&ec);
    out
}

/// ABI-encode registerRegularMemoryPage(uint256[], uint256, uint256, uint256).
fn enc_call_register(flat_pairs: &[Word], z: &Word, alpha: &Word, prime: &Word) -> Vec<u8> {
    let ea = enc_array(flat_pairs);
    let mut out = Vec::with_capacity(4 + 128 + ea.len());
    out.extend_from_slice(&SEL_REGISTER);
    out.extend_from_slice(&U256::from(128usize).to_be_bytes::<32>());
    out.extend_from_slice(z);
    out.extend_from_slice(alpha);
    out.extend_from_slice(prime);
    out.extend_from_slice(&ea);
    out
}

fn cairo_prime() -> Word {
    let bytes = hex::decode(CAIRO_PRIME_HEX).unwrap_or_default();
    let mut w = [0u8; 32];
    w.copy_from_slice(&bytes);
    w
}

// ---------------------------------------------------------------------------
// Statement verification — the port of `_extractOutputs` +
// `_verifyStatement`, executed against the canonical contracts.
// ---------------------------------------------------------------------------

/// Faithful port of `PrivatePoolV2Fyx._extractOutputs`.
fn extract_outputs(
    public_input: &[Word],
    pairs: &[Word],
    expected_program_hash: &Word,
    program_length: u64,
    n_outputs: usize,
) -> Result<Vec<Word>, Reject> {
    if public_input.len() != 22 {
        return Err(err("starkx publicInput must have 22 words (1 page)"));
    }
    if word_to_u64(&public_input[18]) != Some(1) {
        return Err(err("starkx exactly one memory page supported"));
    }
    if pairs.len() % 2 != 0 {
        return Err(err("starkx pairs must be even"));
    }
    // Bind the supplied pairs to the verified statement via the page hash.
    let mut packed = Vec::with_capacity(pairs.len() * 32);
    for w in pairs {
        packed.extend_from_slice(w);
    }
    if keccak256(&packed) != public_input[20] {
        return Err(err("starkx page hash mismatch"));
    }
    // Pin the program image: values at addresses [1, 1+programLength).
    let mut prog_bytes = vec![0u8; program_length as usize * 32];
    let mut found: u64 = 0;
    let out_begin = word_to_u64(&public_input[8]).ok_or_else(|| err("starkx bad output range"))?;
    let out_stop = word_to_u64(&public_input[9]).ok_or_else(|| err("starkx bad output range"))?;
    let mut outputs: Vec<Word> = Vec::new();
    let mut i = 0usize;
    while i < pairs.len() {
        let a = word_to_u64(&pairs[i]);
        let v = pairs[i + 1];
        if let Some(a) = a {
            if a >= 1 && a < 1 + program_length {
                let off = (a as usize - 1) * 32;
                prog_bytes[off..off + 32].copy_from_slice(&v);
                found += 1;
            }
            if a >= out_begin && a < out_stop {
                if outputs.len() >= n_outputs {
                    return Err(err("starkx too many outputs"));
                }
                outputs.push(v);
            }
        }
        i += 2;
    }
    if found != program_length {
        return Err(err("starkx program image incomplete"));
    }
    if keccak256(&prog_bytes) != *expected_program_hash {
        return Err(err("starkx program hash mismatch"));
    }
    if outputs.len() != n_outputs {
        return Err(err("starkx output count mismatch"));
    }
    Ok(outputs)
}

struct Verified {
    outputs: Vec<Word>,
    register_gas: u64,
    verify_gas: u64,
}

/// Register the statement's memory page (if its fact is not already
/// valid) and run the canonical proof verification. Runs against the
/// draft state; the registration commits into the draft, exactly as
/// the separate registration transaction did in Stage 1's EVM flow.
/// Returns the extracted outputs plus the measured internal gas.
#[allow(clippy::too_many_arguments)]
fn verify_statement(
    draft: &mut Json,
    ctx: &mut EvmBlockCtx,
    verifier: Address,
    registry: Address,
    program_hash: &Word,
    program_length: u64,
    n_outputs: usize,
    policy: &Json,
) -> Result<Verified, Reject> {
    let proof_params = parse_word_list(
        policy
            .get("proof_params")
            .ok_or_else(|| err("starkx policy missing proof_params"))?,
    )?;
    let proof = parse_word_blob(
        policy
            .get("proof")
            .ok_or_else(|| err("starkx policy missing proof"))?,
    )?;
    let public_wo = parse_word_list(
        policy
            .get("public_input")
            .ok_or_else(|| err("starkx policy missing public_input"))?,
    )?;
    if public_wo.len() != 21 {
        return Err(err("starkx public_input must carry 21 words (prod is appended by the gate)"));
    }
    let pairs = parse_pairs(
        policy
            .get("pairs")
            .ok_or_else(|| err("starkx policy missing pairs"))?,
    )?;
    let z = parse_word(policy.get("z").ok_or_else(|| err("starkx policy missing z"))?)?;
    let alpha = parse_word(
        policy
            .get("alpha")
            .ok_or_else(|| err("starkx policy missing alpha"))?,
    )?;

    // Extraction runs on the 22-word shape with the prod slot zeroed;
    // _extractOutputs never reads word 21, so this is equivalent.
    let mut public_full = public_wo.clone();
    public_full.push([0u8; 32]);
    let outputs = extract_outputs(&public_full, &pairs, program_hash, program_length, n_outputs)?;

    // Page registration: read the would-be (fact, memHash, prod) with
    // a read-only call, check the fact registry, and only then commit
    // the registration with a state-changing internal call.
    let from = pool_evm_address();
    let reg_data = enc_call_register(&pairs, &z, &alpha, &cairo_prime());
    let reg_view = evm_contract::call_readonly(draft, ctx, from, Some(registry), reg_data.clone(), U256::ZERO, INTERNAL_GAS)
        .map_err(|e| err(&e))?;
    if !reg_view.success || reg_view.output.len() < 96 {
        return Err(err("starkx page registration dry-run failed"));
    }
    let mut fact = [0u8; 32];
    fact.copy_from_slice(&reg_view.output[0..32]);
    let mut prod = [0u8; 32];
    prod.copy_from_slice(&reg_view.output[64..96]);

    let mut is_valid_data = Vec::with_capacity(36);
    is_valid_data.extend_from_slice(&SEL_IS_VALID);
    is_valid_data.extend_from_slice(&fact);
    let valid_view = evm_contract::call_readonly(draft, ctx, from, Some(registry), is_valid_data, U256::ZERO, INTERNAL_GAS)
        .map_err(|e| err(&e))?;
    let already_valid = valid_view.success
        && valid_view.output.len() >= 32
        && valid_view.output[31] == 1;
    let mut register_gas = 0u64;
    if !already_valid {
        let reg_out = evm_contract::internal_call(draft, ctx, from, registry, reg_data, INTERNAL_GAS)?;
        register_gas = reg_out.gas_used;
        if reg_out.output.len() < 96 {
            return Err(err("starkx page registration returned short output"));
        }
        let mut committed_prod = [0u8; 32];
        committed_prod.copy_from_slice(&reg_out.output[64..96]);
        if committed_prod != prod {
            return Err(err("starkx page registration prod mismatch"));
        }
    }

    // Canonical verification: verifyProofExternal reverts on any
    // invalidity (StarkEx CpuVerifier semantics), so a successful
    // read-only execution is the acceptance proof.
    public_full[21] = prod;
    let verify_data = enc_call_3arrays(SEL_VERIFY, &proof_params, &proof, &public_full);
    let ver = evm_contract::call_readonly(draft, ctx, from, Some(verifier), verify_data, U256::ZERO, INTERNAL_GAS)
        .map_err(|e| err(&e))?;
    if !ver.success {
        return Err(err("starkx proof verification failed"));
    }
    Ok(Verified {
        outputs,
        register_gas,
        verify_gas: ver.gas_used,
    })
}

// ---------------------------------------------------------------------------
// Pool state accessors (on the draft).
// ---------------------------------------------------------------------------

fn pool(draft: &Json) -> Result<Json, Reject> {
    draft
        .get("starkx_pool")
        .cloned()
        .ok_or_else(|| err("starkx pool not initialized"))
}

fn pool_mut<'a>(draft: &'a mut Json) -> Result<&'a mut BTreeMap<String, Json>, Reject> {
    draft
        .get_mut("starkx_pool")
        .and_then(|p| p.as_map_mut())
        .ok_or_else(|| err("starkx pool not initialized"))
}

fn pool_list(pool: &Json, field: &str) -> Vec<Json> {
    pool.get(field)
        .and_then(|v| v.as_list())
        .cloned()
        .unwrap_or_default()
}

fn list_contains(list: &[Json], word: &Word) -> bool {
    let target = word_hex(word);
    list.iter().any(|v| v.as_str() == Some(target.as_str()))
}

// ---------------------------------------------------------------------------
// The gate.
// ---------------------------------------------------------------------------

/// Entry point mirroring `stark_v2::apply_stark_v2`'s shape: shared
/// head checks, per-kind application on a draft, then the common
/// fee + nonce tail inside the draft swap.
pub fn apply_starkx(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    ctx: Option<&mut EvmBlockCtx>,
) -> Result<(), Reject> {
    if state.get("starkx_pool").is_none() {
        return Err(err("starkx pool not initialized"));
    }
    if state.get("evm_mode").and_then(|v| v.as_str()) != Some(evm_contract::EVM_MODE_V1) {
        return Err(err("starkx requires an EVM-mode chain (canonical verifier contracts)"));
    }
    let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("");
    if tx.get("recipient").and_then(|v| v.as_str()) != Some(sender)
        || tx.get("policy").and_then(|p| p.as_map()).is_none()
    {
        return Err(err("starkx transactions require signed self-recipient and policy object"));
    }
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let amount = tx
        .get("amount")
        .and_then(|v| v.as_int())
        .ok_or_else(|| err("invalid starkx amount"))?;
    if !(0..=MAX_AMOUNT).contains(&amount) {
        return Err(err("invalid starkx amount"));
    }
    let policy = tx.get("policy").unwrap().clone();

    // Configure is gated on the genesis-origin admin before any fee
    // accounting (cheap-first, and it keeps the rejection reason
    // unambiguous for a non-admin attempt).
    if kind == "starkx_configure" {
        let current = pool(state)?;
        if current.get("configured").and_then(|v| v.as_bool()) == Some(true) {
            return Err(err("starkx pool already configured"));
        }
        if current.get("admin").and_then(|v| v.as_str()) != Some(sender) {
            return Err(err("starkx configure is restricted to the genesis origin"));
        }
    }

    let balance = balance_of(state, sender);
    let fee_pool = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if balance < MIN_FEE || fee_pool >= MAX_AMOUNT {
        return Err(err("insufficient starkx fee balance"));
    }

    // Effective EVM context: the block's own when the caller supplies
    // one (proposal/submit paths on EVM chains), otherwise a local
    // height-only context. The verifier contracts read no block
    // context (no BLOCKHASH/TIMESTAMP/PREVRANDAO), so verification
    // results are identical either way; the context only carries the
    // measured gas accounting.
    let mut fallback_ctx;
    let ctx: &mut EvmBlockCtx = match ctx {
        Some(c) => c,
        None => {
            fallback_ctx = EvmBlockCtx {
                height: block_height.max(0) as u64,
                parent_hash: [0u8; 32],
                hashes: BTreeMap::new(),
                gas_used: 0,
                receipts: Vec::new(),
            };
            &mut fallback_ctx
        }
    };

    let mut draft = state.clone();
    let mut gas_note = String::new();
    match kind {
        "starkx_configure" => {
            if !policy.key_set_eq(&["registry", "verifier"]) {
                return Err(err("starkx_configure requires exactly verifier and registry"));
            }
            if amount != 0 {
                return Err(err("starkx_configure amount must be zero"));
            }
            let verifier = parse_evm_address(
                policy.get("verifier").ok_or_else(|| err("missing verifier"))?,
            )?;
            let registry = parse_evm_address(
                policy.get("registry").ok_or_else(|| err("missing registry"))?,
            )?;
            // Both targets must be deployed contracts on this chain —
            // configuring against an empty address would brick the
            // gate's verification path.
            for (label, addr) in [("verifier", verifier), ("registry", registry)] {
                let key = evm_contract::hex_addr(&addr);
                if draft.get("evm_code_hash").and_then(|m| m.get(&key)).is_none() {
                    return Err(err(match label {
                        "verifier" => "starkx verifier address has no deployed code",
                        _ => "starkx registry address has no deployed code",
                    }));
                }
            }
            let pool = pool_mut(&mut draft)?;
            pool.insert(
                "verifier".into(),
                Json::Str(format!("0x{}", hex::encode(verifier.as_slice()))),
            );
            pool.insert(
                "registry".into(),
                Json::Str(format!("0x{}", hex::encode(registry.as_slice()))),
            );
            pool.insert("configured".into(), Json::Bool(true));
        }
        "starkx_deposit" => {
            if !policy.key_set_eq(&["commitment"]) {
                return Err(err("starkx_deposit requires exactly a commitment policy"));
            }
            // Contract: require(msg.value > 0). The chain-wide amount
            // cap (2^63-1) binds before the D5 statement cap (2^64).
            if amount <= 0 {
                return Err(err("starkx_deposit amount must be positive"));
            }
            if balance < amount + MIN_FEE {
                return Err(err("insufficient starkx deposit balance"));
            }
            let commitment = parse_word(
                policy.get("commitment").ok_or_else(|| err("missing commitment"))?,
            )?;
            let escrow = pool_x_address();
            set_balance(&mut draft, sender, balance - amount);
            let escrow_balance = balance_of(&draft, &escrow);
            set_balance(&mut draft, &escrow, escrow_balance + amount);
            let pool = pool_mut(&mut draft)?;
            let mut commitments = pool_list(&Json::Object(pool.clone()), "commitments");
            commitments.push(Json::Str(word_hex(&commitment)));
            let total = pool.get("total_shielded").and_then(|v| v.as_int()).unwrap_or(0);
            pool.insert("commitments".into(), Json::List(commitments));
            pool.insert("total_shielded".into(), Json::Int(total + amount));
        }
        "starkx_sync" | "starkx_transfer" | "starkx_withdraw" => {
            let is_sync = kind == "starkx_sync";
            let expected_keys: &[&str] = if is_sync {
                &["alpha", "k", "pairs", "proof", "proof_params", "public_input", "z"]
            } else {
                &["alpha", "pairs", "proof", "proof_params", "public_input", "z"]
            };
            if !policy.key_set_eq(expected_keys) {
                return Err(err("starkx statement policy shape mismatch"));
            }
            if amount != 0 {
                return Err(err("starkx statement amount must be zero"));
            }
            let current = pool(&draft)?;
            if current.get("configured").and_then(|v| v.as_bool()) != Some(true) {
                return Err(err("starkx pool not configured"));
            }
            let verifier = parse_evm_address(
                current.get("verifier").ok_or_else(|| err("missing verifier"))?,
            )?;
            let registry = parse_evm_address(
                current.get("registry").ok_or_else(|| err("missing registry"))?,
            )?;
            let (program_hash_hex, program_len, n_outputs) = if is_sync {
                (FRONTIER_PROGRAM_HASH_HEX, FRONTIER_PROGRAM_LEN, 16usize)
            } else {
                (SPEND_PROGRAM_HASH_HEX, SPEND_PROGRAM_LEN, 6usize)
            };
            let mut program_hash = [0u8; 32];
            program_hash.copy_from_slice(&hex::decode(program_hash_hex).unwrap_or_default());
            let verified = verify_statement(
                &mut draft, ctx, verifier, registry, &program_hash, program_len, n_outputs, &policy,
            )?;
            let out = &verified.outputs;
            gas_note = format!(
                "register_gas={} verify_gas={}",
                verified.register_gas, verified.verify_gas
            );
            ctx.gas_used = ctx
                .gas_used
                .saturating_add(verified.register_gas)
                .saturating_add(verified.verify_gas);
            if is_sync {
                apply_sync(&mut draft, &policy, out)?;
            } else if kind == "starkx_transfer" {
                apply_transfer(&mut draft, out)?;
            } else {
                apply_withdraw(&mut draft, out)?;
            }
        }
        _ => return Err(err("unknown starkx operation")),
    }

    // Common tail (mirrors apply_stark_v2): fee + nonce inside the draft.
    let sender_balance = balance_of(&draft, sender);
    set_balance(&mut draft, sender, sender_balance - MIN_FEE);
    let draft_fee_pool = draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if let Some(map) = draft.as_map_mut() {
        map.insert("fee_pool".into(), Json::Int(draft_fee_pool + MIN_FEE));
    }
    if draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0) > MAX_AMOUNT {
        return Err(err("starkx fee pool overflow"));
    }
    let nonce = tx.get("nonce").cloned().unwrap_or(Json::Null);
    if let Some(map) = draft.get_mut("nonces").and_then(|v| v.as_map_mut()) {
        map.insert(sender.to_string(), nonce);
    }
    *state = draft;
    if std::env::var_os("FORTYX_STARKX_TRACE").is_some() {
        eprintln!("starkx {kind} applied {gas_note}");
    }
    Ok(())
}

/// Port of the `syncRoot` state transition (checks run on the
/// extracted outputs; verification already happened in
/// `verify_statement` — see the module doc for the ordering note).
fn apply_sync(draft: &mut Json, policy: &Json, out: &[Word]) -> Result<(), Reject> {
    let k = policy
        .get("k")
        .and_then(|v| v.as_int())
        .ok_or_else(|| err("starkx_sync requires k"))?;
    if k != 1 && k != 2 {
        return Err(err("starkx batch must be 1 or 2"));
    }
    if word_to_i128(&out[0]) != Some(k) {
        return Err(err("starkx k mismatch"));
    }
    let current = pool(draft)?;
    let leaf_count = current
        .get("leaf_count")
        .and_then(|v| v.as_int())
        .unwrap_or(0);
    if leaf_count + k > MAX_LEAVES {
        return Err(err("starkx tree full"));
    }
    let commitments = pool_list(&current, "commitments");
    let at = |idx: i128| -> Option<&Json> { commitments.get(idx as usize) };
    if at(leaf_count).and_then(|v| v.as_str()) != Some(word_hex(&out[1]).as_str()) {
        return Err(err("starkx batch0 is not the next commitment"));
    }
    if k == 2 && at(leaf_count + 1).and_then(|v| v.as_str()) != Some(word_hex(&out[2]).as_str()) {
        return Err(err("starkx batch1 mismatch"));
    }
    if word_to_i128(&out[3]) != Some(leaf_count) {
        return Err(err("starkx start index mismatch"));
    }
    let current_root = current
        .get("current_root")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if word_hex(&out[4]) != current_root {
        return Err(err("starkx prev root mismatch"));
    }
    let new_root = out[5];
    let pool = pool_mut(draft)?;
    let mut frontier = Vec::with_capacity(TREE_DEPTH as usize);
    for i in 0..TREE_DEPTH as usize {
        frontier.push(Json::Str(word_hex(&out[6 + i])));
    }
    pool.insert("frontier".into(), Json::List(frontier));
    pool.insert("leaf_count".into(), Json::Int(leaf_count + k));
    let mut roots = pool_list(&Json::Object(pool.clone()), "accepted_roots");
    if !list_contains(&roots, &new_root) {
        roots.push(Json::Str(word_hex(&new_root)));
    }
    pool.insert("accepted_roots".into(), Json::List(roots));
    pool.insert("current_root".into(), Json::Str(word_hex(&new_root)));
    Ok(())
}

/// Port of `_applyTransfer`.
fn apply_transfer(draft: &mut Json, out: &[Word]) -> Result<(), Reject> {
    if word_to_i128(&out[0]) != Some(1) {
        return Err(err("starkx mode must be 1 (transfer)"));
    }
    let current = pool(draft)?;
    let roots = pool_list(&current, "accepted_roots");
    if !list_contains(&roots, &out[1]) {
        return Err(err("starkx root not accepted"));
    }
    let nullifiers = pool_list(&current, "nullifiers");
    if list_contains(&nullifiers, &out[2]) {
        return Err(err("starkx nullifier already spent"));
    }
    if out[3] != [0u8; 32] {
        return Err(err("starkx transfer must not carry a public amount"));
    }
    let pool = pool_mut(draft)?;
    let mut nullifiers = pool_list(&Json::Object(pool.clone()), "nullifiers");
    nullifiers.push(Json::Str(word_hex(&out[2])));
    pool.insert("nullifiers".into(), Json::List(nullifiers));
    let mut commitments = pool_list(&Json::Object(pool.clone()), "commitments");
    commitments.push(Json::Str(word_hex(&out[4])));
    commitments.push(Json::Str(word_hex(&out[5])));
    pool.insert("commitments".into(), Json::List(commitments));
    Ok(())
}

/// Port of `_applyWithdraw`, with the native payout (module doc,
/// deviation 1): the recipient is the native account whose 20 bytes
/// are the proof-bound recipient's bytes.
fn apply_withdraw(draft: &mut Json, out: &[Word]) -> Result<(), Reject> {
    if word_to_i128(&out[0]) != Some(2) {
        return Err(err("starkx mode must be 2 (withdraw)"));
    }
    let current = pool(draft)?;
    let roots = pool_list(&current, "accepted_roots");
    if !list_contains(&roots, &out[1]) {
        return Err(err("starkx root not accepted"));
    }
    let nullifiers = pool_list(&current, "nullifiers");
    if list_contains(&nullifiers, &out[2]) {
        return Err(err("starkx nullifier already spent"));
    }
    if out[5] != [0u8; 32] {
        return Err(err("starkx withdraw must not create a note"));
    }
    let amount = word_to_i128(&out[3]).ok_or_else(|| err("starkx withdraw amount out of range"))?;
    let total = current
        .get("total_shielded")
        .and_then(|v| v.as_int())
        .unwrap_or(0);
    if amount < 0 || amount > total {
        return Err(err("starkx insolvent pool"));
    }
    let recipient = format!("fort1{}", hex::encode(&out[4][12..]));
    let escrow = pool_x_address();
    let escrow_balance = balance_of(draft, &escrow);
    if escrow_balance < amount {
        return Err(err("starkx escrow underflow"));
    }
    set_balance(draft, &escrow, escrow_balance - amount);
    let recipient_balance = balance_of(draft, &recipient);
    set_balance(draft, &recipient, recipient_balance + amount);
    let pool = pool_mut(draft)?;
    let mut nullifiers = pool_list(&Json::Object(pool.clone()), "nullifiers");
    nullifiers.push(Json::Str(word_hex(&out[2])));
    pool.insert("nullifiers".into(), Json::List(nullifiers));
    pool.insert("total_shielded".into(), Json::Int(total - amount));
    Ok(())
}
