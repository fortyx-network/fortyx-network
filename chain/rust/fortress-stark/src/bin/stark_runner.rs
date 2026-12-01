//! JSON-over-stdin/stdout CLI for the FORTYX STARK shielded pool,
//! following the same pattern as `forte_runner`. Research devnet tool;
//! never expose it as a network service.
//!
//! Requests (one JSON object on stdin):
//! * `{"op":"prove","witness":{...}}` — witness fields: `sk`, `r_in`,
//!   `r_out`, `recipient` as decimal strings (field elements),
//!   `v_in`, `v_out`, `fee`, `payout`, `leaf_index` as numbers,
//!   `path` as an array of digests (4 decimal strings each); the path
//!   length is the tree depth (1..=20, pool default 20). Responds
//!   with the proof (hex), the derived public inputs, proof size and
//!   proving time.
//! * `{"op":"verify","proof_hex":"...","public_inputs":{...}}` —
//!   public inputs: `root`, `nullifier`, `out_commitment` digests,
//!   `fee`, `payout`, `recipient` decimal strings, `depth` number.
//!   Responds `{"valid":true|false}`.
//! * `{"op":"hash_elements","elements":["1","2",...]}` — Rp64_256
//!   hash of the given field elements (decimal strings), for
//!   cross-checking the Python Rescue implementation.
//! * `{"op":"root_from_path","leaf":[...],"leaf_index":n,"path":[[...],...]}`
//!   — native Merkle root recomputation, for cross-checking the
//!   Python pool tree.
//! * `{"op":"constants"}` — the Rp64_256 MDS / ARK1 / ARK2 constants
//!   as decimal strings (used to generate the Python constants file).
//! * `{"op":"bench","iters":3,"depth":8,"payout":0}` — proves and
//!   verifies the deterministic demo witness at the given depth and
//!   payout and reports median timings and the proof size.
//! * `{"op":"demo_witness","depth":8,"payout":0}` — the demo witness
//!   itself (depth defaults to 8, payout to 0).
//!
//! Pool-v2 ops (1-in / 2-out, hidden-amount transfers; see
//! `docs/STARK_POOL_V2_20261118.md`):
//! * `{"op":"prove_v2","witness":{...}}` — witness fields: `mode`
//!   (1 = transfer, 2 = withdraw) as a number, `sk`, `r_in`,
//!   `sk_payee`, `r_payee`, `sk_change`, `r_change`, `recipient` as
//!   decimal strings, `v_in`, `amt_payee`, `amt_change`,
//!   `leaf_index` as numbers, `path` as in v1. Responds like
//!   `prove`, with v2 public inputs (`mode`, `root`, `nullifier`,
//!   `out_amount`, `aux1`, `aux2`, `recipient`, `depth`).
//! * `{"op":"verify_v2","proof_hex":"...","public_inputs":{...}}`.
//! * `{"op":"bench_v2","iters":3,"depth":20,"mode":1}` — like
//!   `bench`, plus the v2 trace dimensions.
//! * `{"op":"demo_witness_v2","depth":8,"mode":1}`.

use std::io::{self, Read};
use std::time::Instant;

use winterfell::{
    crypto::hashers::Rp64_256,
    math::{fields::f64::BaseElement, FieldElement, StarkField},
    Proof,
};
use winter_utils::{Deserializable, Serializable, SliceReader};

use fortress_stark::{
    demo_witness_at, demo_witness_v2_at, hash_elements, prove_spend, prove_spend_v2,
    root_from_path, verify_spend, verify_spend_v2, NoteOpening, PoolPublicInputs,
    PoolV2PublicInputs, Witness, WitnessV2, TREE_DEPTH,
};

fn main() {
    let mut src = String::new();
    if io::stdin().take(4 << 20).read_to_string(&mut src).is_err() {
        eprintln!("failed to read request");
        std::process::exit(2);
    }
    let request: serde_json::Value = match serde_json::from_str(&src) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid JSON request: {e}");
            std::process::exit(2);
        },
    };
    match run(&request) {
        Ok(out) => println!("{out}"),
        Err(message) => {
            eprintln!("stark_runner: {message}");
            std::process::exit(1);
        },
    }
}

fn run(request: &serde_json::Value) -> Result<String, String> {
    match request.get("op").and_then(|v| v.as_str()) {
        Some("prove") => op_prove(request),
        Some("verify") => op_verify(request),
        Some("bench") => op_bench(request),
        Some("hash_elements") => op_hash_elements(request),
        Some("root_from_path") => op_root_from_path(request),
        Some("constants") => op_constants(),
        Some("demo_witness") => {
            let depth = request
                .get("depth")
                .and_then(|v| v.as_u64())
                .unwrap_or(TREE_DEPTH as u64) as usize;
            let payout = request.get("payout").and_then(|v| v.as_u64()).unwrap_or(0);
            Ok(serde_json::json!({
                "witness": witness_json(&demo_witness_at(depth, payout)),
            })
            .to_string())
        },
        Some("prove_v2") => op_prove_v2(request),
        Some("verify_v2") => op_verify_v2(request),
        Some("bench_v2") => op_bench_v2(request),
        Some("demo_witness_v2") => {
            let depth = request
                .get("depth")
                .and_then(|v| v.as_u64())
                .unwrap_or(TREE_DEPTH as u64) as usize;
            let mode = request.get("mode").and_then(|v| v.as_u64()).unwrap_or(1);
            Ok(serde_json::json!({
                "witness": witness_v2_json(&demo_witness_v2_at(depth, mode)),
            })
            .to_string())
        },
        other => Err(format!("unknown op: {other:?}")),
    }
}

// OPS
// ===============================================================================================

fn op_prove(request: &serde_json::Value) -> Result<String, String> {
    let witness = parse_witness(request.get("witness").ok_or("missing witness")?)?;
    let started = Instant::now();
    let (proof, pub_inputs) = prove_spend(&witness)?;
    let prove_ms = started.elapsed().as_secs_f64() * 1000.0;
    let mut bytes = Vec::new();
    proof.write_into(&mut bytes);
    let out = serde_json::json!({
        "proof_hex": to_hex(&bytes),
        "proof_bytes": bytes.len(),
        "prove_ms": prove_ms,
        "public_inputs": pub_inputs_json(&pub_inputs),
    });
    Ok(out.to_string())
}

fn op_verify(request: &serde_json::Value) -> Result<String, String> {
    let proof_hex = request
        .get("proof_hex")
        .and_then(|v| v.as_str())
        .ok_or("missing proof_hex")?;
    let proof_bytes = from_hex(proof_hex).map_err(|e| format!("bad proof_hex: {e}"))?;
    // Deserialization of untrusted bytes can panic inside Winterfell
    // (e.g. corrupted proof options); treat that as a malformed proof.
    let proof = std::panic::catch_unwind(|| {
        Proof::read_from(&mut SliceReader::new(&proof_bytes))
    })
    .map_err(|_| "proof deserialization panicked (corrupt proof)".to_string())?
    .map_err(|e| format!("proof deserialization failed: {e:?}"))?;
    let pub_inputs = parse_pub_inputs(
        request.get("public_inputs").ok_or("missing public_inputs")?,
    )?;
    let started = Instant::now();
    // The proof bytes are untrusted input: a corrupted proof can make
    // AIR construction panic inside Winterfell. Map any panic to a
    // plain rejection instead of crashing the runner.
    let result = std::panic::catch_unwind(move || verify_spend(proof, pub_inputs))
        .unwrap_or_else(|_| Err("verification panicked (corrupt proof)".to_string()));
    let verify_ms = started.elapsed().as_secs_f64() * 1000.0;
    let out = match result {
        Ok(()) => serde_json::json!({"valid": true, "verify_ms": verify_ms}),
        Err(e) => serde_json::json!({"valid": false, "verify_ms": verify_ms, "error": e}),
    };
    Ok(out.to_string())
}

fn op_bench(request: &serde_json::Value) -> Result<String, String> {
    let iters = request.get("iters").and_then(|v| v.as_u64()).unwrap_or(3).max(1);
    let depth = request
        .get("depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(TREE_DEPTH as u64) as usize;
    let payout = request.get("payout").and_then(|v| v.as_u64()).unwrap_or(0);
    let witness = demo_witness_at(depth, payout);
    let mut prove_times = Vec::new();
    let mut verify_times = Vec::new();
    let mut proof_bytes = 0usize;
    for _ in 0..iters {
        let started = Instant::now();
        let (proof, pub_inputs) = prove_spend(&witness)?;
        prove_times.push(started.elapsed().as_secs_f64() * 1000.0);
        let mut bytes = Vec::new();
        proof.write_into(&mut bytes);
        proof_bytes = bytes.len();
        let started = Instant::now();
        verify_spend(proof, pub_inputs)?;
        verify_times.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    prove_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    verify_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = |v: &[f64]| v[v.len() / 2];
    let out = serde_json::json!({
        "iters": iters,
        "depth": depth,
        "payout": payout,
        "prove_ms_median": median(&prove_times),
        "verify_ms_median": median(&verify_times),
        "proof_bytes": proof_bytes,
    });
    Ok(out.to_string())
}

fn op_prove_v2(request: &serde_json::Value) -> Result<String, String> {
    let witness = parse_witness_v2(request.get("witness").ok_or("missing witness")?)?;
    let started = Instant::now();
    let (proof, pub_inputs) = prove_spend_v2(&witness)?;
    let prove_ms = started.elapsed().as_secs_f64() * 1000.0;
    let mut bytes = Vec::new();
    proof.write_into(&mut bytes);
    let out = serde_json::json!({
        "proof_hex": to_hex(&bytes),
        "proof_bytes": bytes.len(),
        "prove_ms": prove_ms,
        "public_inputs": pub_inputs_v2_json(&pub_inputs),
    });
    Ok(out.to_string())
}

fn op_verify_v2(request: &serde_json::Value) -> Result<String, String> {
    let proof_hex = request
        .get("proof_hex")
        .and_then(|v| v.as_str())
        .ok_or("missing proof_hex")?;
    let proof_bytes = from_hex(proof_hex).map_err(|e| format!("bad proof_hex: {e}"))?;
    let proof = std::panic::catch_unwind(|| {
        Proof::read_from(&mut SliceReader::new(&proof_bytes))
    })
    .map_err(|_| "proof deserialization panicked (corrupt proof)".to_string())?
    .map_err(|e| format!("proof deserialization failed: {e:?}"))?;
    let pub_inputs = parse_pub_inputs_v2(
        request.get("public_inputs").ok_or("missing public_inputs")?,
    )?;
    let started = Instant::now();
    let result = std::panic::catch_unwind(move || verify_spend_v2(proof, pub_inputs))
        .unwrap_or_else(|_| Err("verification panicked (corrupt proof)".to_string()));
    let verify_ms = started.elapsed().as_secs_f64() * 1000.0;
    let out = match result {
        Ok(()) => serde_json::json!({"valid": true, "verify_ms": verify_ms}),
        Err(e) => serde_json::json!({"valid": false, "verify_ms": verify_ms, "error": e}),
    };
    Ok(out.to_string())
}

fn op_bench_v2(request: &serde_json::Value) -> Result<String, String> {
    let iters = request.get("iters").and_then(|v| v.as_u64()).unwrap_or(3).max(1);
    let depth = request
        .get("depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(TREE_DEPTH as u64) as usize;
    let mode = request.get("mode").and_then(|v| v.as_u64()).unwrap_or(1);
    let witness = demo_witness_v2_at(depth, mode);
    let mut prove_times = Vec::new();
    let mut verify_times = Vec::new();
    let mut proof_bytes = 0usize;
    for _ in 0..iters {
        let started = Instant::now();
        let (proof, pub_inputs) = prove_spend_v2(&witness)?;
        prove_times.push(started.elapsed().as_secs_f64() * 1000.0);
        let mut bytes = Vec::new();
        proof.write_into(&mut bytes);
        proof_bytes = bytes.len();
        let started = Instant::now();
        verify_spend_v2(proof, pub_inputs)?;
        verify_times.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    prove_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    verify_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = |v: &[f64]| v[v.len() / 2];
    let out = serde_json::json!({
        "iters": iters,
        "depth": depth,
        "mode": mode,
        "prove_ms_median": median(&prove_times),
        "verify_ms_median": median(&verify_times),
        "proof_bytes": proof_bytes,
        "trace_width": fortress_stark::air_v2::TRACE_WIDTH,
        "trace_len": fortress_stark::air_v2::TRACE_LEN,
    });
    Ok(out.to_string())
}

fn op_hash_elements(request: &serde_json::Value) -> Result<String, String> {
    let items = request
        .get("elements")
        .and_then(|v| v.as_array())
        .ok_or("elements must be an array of decimal strings")?;
    if items.len() > 64 {
        return Err("too many elements".to_string());
    }
    let mut elements = Vec::with_capacity(items.len());
    for item in items {
        elements.push(parse_field(item, "element")?);
    }
    Ok(serde_json::json!({"digest": digest_json(&hash_elements(&elements))}).to_string())
}

fn op_root_from_path(request: &serde_json::Value) -> Result<String, String> {
    let leaf = parse_digest(request.get("leaf").ok_or("missing leaf")?, "leaf")?;
    let leaf_index = parse_u64(request.get("leaf_index").ok_or("missing leaf_index")?, "leaf_index")?;
    let path = parse_path(request.get("path").ok_or("missing path")?)?;
    let root = root_from_path(leaf, leaf_index as u32, &path);
    Ok(serde_json::json!({"root": digest_json(&root)}).to_string())
}

fn op_constants() -> Result<String, String> {
    let matrix = |m: &[[BaseElement; 12]]| -> serde_json::Value {
        serde_json::Value::Array(
            m.iter()
                .map(|row| {
                    serde_json::Value::Array(
                        row.iter()
                            .map(|x| serde_json::Value::String(x.as_int().to_string()))
                            .collect(),
                    )
                })
                .collect(),
        )
    };
    Ok(serde_json::json!({
        "mds": matrix(&Rp64_256::MDS),
        "ark1": matrix(&Rp64_256::ARK1),
        "ark2": matrix(&Rp64_256::ARK2),
    })
    .to_string())
}

// PARSING / FORMATTING
// ===============================================================================================

fn parse_field(value: &serde_json::Value, name: &str) -> Result<BaseElement, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{name} must be a decimal string"))?;
    let n: u64 = text
        .parse()
        .map_err(|_| format!("{name} is not a valid u64 decimal"))?;
    if n >= BaseElement::MODULUS {
        return Err(format!("{name} is not a field element (>= modulus)"));
    }
    Ok(BaseElement::new(n))
}

fn parse_u64(value: &serde_json::Value, name: &str) -> Result<u64, String> {
    value
        .as_u64()
        .ok_or_else(|| format!("{name} must be a non-negative integer"))
}

fn parse_digest(value: &serde_json::Value, name: &str) -> Result<[BaseElement; 4], String> {
    let items = value
        .as_array()
        .ok_or_else(|| format!("{name} must be an array of 4 decimal strings"))?;
    if items.len() != 4 {
        return Err(format!("{name} must have exactly 4 elements"));
    }
    let mut out = [BaseElement::ZERO; 4];
    for (i, item) in items.iter().enumerate() {
        out[i] = parse_field(item, name)?;
    }
    Ok(out)
}

fn parse_path(value: &serde_json::Value) -> Result<Vec<[BaseElement; 4]>, String> {
    let items = value
        .as_array()
        .ok_or("path must be an array of digests")?;
    if items.is_empty() || items.len() > 20 {
        return Err("path length must be 1..=20 (the tree depth)".to_string());
    }
    let mut path = Vec::with_capacity(items.len());
    for item in items {
        path.push(parse_digest(item, "path element")?);
    }
    Ok(path)
}

fn parse_witness(value: &serde_json::Value) -> Result<Witness, String> {
    let sk = parse_field(&value["sk"], "sk")?;
    let r_in = parse_field(&value["r_in"], "r_in")?;
    let r_out = parse_field(&value["r_out"], "r_out")?;
    let v_in = parse_u64(&value["v_in"], "v_in")?;
    let v_out = parse_u64(&value["v_out"], "v_out")?;
    let fee = parse_u64(&value["fee"], "fee")?;
    let payout = value
        .get("payout")
        .map(|v| parse_u64(v, "payout"))
        .transpose()?
        .unwrap_or(0);
    let recipient = value
        .get("recipient")
        .map(|v| parse_field(v, "recipient"))
        .transpose()?
        .unwrap_or(BaseElement::ZERO);
    let leaf_index = parse_u64(&value["leaf_index"], "leaf_index")?;
    let path = parse_path(value.get("path").ok_or("missing path")?)?;
    if let Some(declared) = value.get("depth") {
        let declared = parse_u64(declared, "depth")? as usize;
        if declared != path.len() {
            return Err("depth does not match path length".to_string());
        }
    }
    Ok(Witness {
        note_in: NoteOpening { sk, r: r_in, v: v_in },
        r_out,
        v_out,
        fee,
        payout,
        recipient,
        leaf_index: u32::try_from(leaf_index).map_err(|_| "leaf_index too large")?,
        path,
    })
}

fn parse_witness_v2(value: &serde_json::Value) -> Result<WitnessV2, String> {
    let mode = parse_u64(value.get("mode").ok_or("missing mode")?, "mode")?;
    let sk = parse_field(&value["sk"], "sk")?;
    let r_in = parse_field(&value["r_in"], "r_in")?;
    let v_in = parse_u64(&value["v_in"], "v_in")?;
    let sk_payee = parse_field(&value["sk_payee"], "sk_payee")?;
    let r_payee = parse_field(&value["r_payee"], "r_payee")?;
    let amt_payee = parse_u64(&value["amt_payee"], "amt_payee")?;
    let sk_change = parse_field(&value["sk_change"], "sk_change")?;
    let r_change = parse_field(&value["r_change"], "r_change")?;
    let amt_change = parse_u64(&value["amt_change"], "amt_change")?;
    let recipient = value
        .get("recipient")
        .map(|v| parse_field(v, "recipient"))
        .transpose()?
        .unwrap_or(BaseElement::ZERO);
    let leaf_index = parse_u64(&value["leaf_index"], "leaf_index")?;
    let path = parse_path(value.get("path").ok_or("missing path")?)?;
    if let Some(declared) = value.get("depth") {
        let declared = parse_u64(declared, "depth")? as usize;
        if declared != path.len() {
            return Err("depth does not match path length".to_string());
        }
    }
    Ok(WitnessV2 {
        mode,
        note_in: NoteOpening { sk, r: r_in, v: v_in },
        sk_payee,
        r_payee,
        amt_payee,
        sk_change,
        r_change,
        amt_change,
        recipient,
        leaf_index: u32::try_from(leaf_index).map_err(|_| "leaf_index too large")?,
        path,
    })
}

fn parse_pub_inputs_v2(value: &serde_json::Value) -> Result<PoolV2PublicInputs, String> {
    let depth = parse_u64(value.get("depth").ok_or("missing depth")?, "depth")?;
    let mode = parse_u64(value.get("mode").ok_or("missing mode")?, "mode")?;
    Ok(PoolV2PublicInputs {
        mode: BaseElement::new(mode),
        root: parse_digest(&value["root"], "root")?,
        nullifier: parse_digest(&value["nullifier"], "nullifier")?,
        out_amount: parse_field(&value["out_amount"], "out_amount")?,
        aux1: parse_digest(&value["aux1"], "aux1")?,
        aux2: parse_digest(&value["aux2"], "aux2")?,
        recipient: parse_field(&value["recipient"], "recipient")?,
        depth: BaseElement::new(depth),
    })
}

fn parse_pub_inputs(value: &serde_json::Value) -> Result<PoolPublicInputs, String> {
    let depth = parse_u64(value.get("depth").ok_or("missing depth")?, "depth")?;
    Ok(PoolPublicInputs {
        root: parse_digest(&value["root"], "root")?,
        nullifier: parse_digest(&value["nullifier"], "nullifier")?,
        out_commitment: parse_digest(&value["out_commitment"], "out_commitment")?,
        fee: parse_field(&value["fee"], "fee")?,
        payout: parse_field(&value["payout"], "payout")?,
        recipient: parse_field(&value["recipient"], "recipient")?,
        depth: BaseElement::new(depth),
    })
}

fn digest_json(digest: &[BaseElement; 4]) -> serde_json::Value {
    serde_json::Value::Array(
        digest
            .iter()
            .map(|x| serde_json::Value::String(x.as_int().to_string()))
            .collect(),
    )
}

fn witness_json(w: &Witness) -> serde_json::Value {
    serde_json::json!({
        "sk": w.note_in.sk.as_int().to_string(),
        "r_in": w.note_in.r.as_int().to_string(),
        "v_in": w.note_in.v,
        "r_out": w.r_out.as_int().to_string(),
        "v_out": w.v_out,
        "fee": w.fee,
        "payout": w.payout,
        "recipient": w.recipient.as_int().to_string(),
        "leaf_index": w.leaf_index,
        "depth": w.depth(),
        "path": w.path.iter().map(|d| digest_json(d)).collect::<Vec<_>>(),
    })
}

fn witness_v2_json(w: &WitnessV2) -> serde_json::Value {
    serde_json::json!({
        "mode": w.mode,
        "sk": w.note_in.sk.as_int().to_string(),
        "r_in": w.note_in.r.as_int().to_string(),
        "v_in": w.note_in.v,
        "sk_payee": w.sk_payee.as_int().to_string(),
        "r_payee": w.r_payee.as_int().to_string(),
        "amt_payee": w.amt_payee,
        "sk_change": w.sk_change.as_int().to_string(),
        "r_change": w.r_change.as_int().to_string(),
        "amt_change": w.amt_change,
        "recipient": w.recipient.as_int().to_string(),
        "leaf_index": w.leaf_index,
        "depth": w.depth(),
        "path": w.path.iter().map(|d| digest_json(d)).collect::<Vec<_>>(),
    })
}

fn pub_inputs_v2_json(pi: &PoolV2PublicInputs) -> serde_json::Value {
    serde_json::json!({
        "mode": pi.mode.as_int(),
        "root": digest_json(&pi.root),
        "nullifier": digest_json(&pi.nullifier),
        "out_amount": pi.out_amount.as_int().to_string(),
        "aux1": digest_json(&pi.aux1),
        "aux2": digest_json(&pi.aux2),
        "recipient": pi.recipient.as_int().to_string(),
        "depth": pi.depth.as_int(),
    })
}

fn pub_inputs_json(pi: &PoolPublicInputs) -> serde_json::Value {
    serde_json::json!({
        "root": digest_json(&pi.root),
        "nullifier": digest_json(&pi.nullifier),
        "out_commitment": digest_json(&pi.out_commitment),
        "fee": pi.fee.as_int().to_string(),
        "payout": pi.payout.as_int().to_string(),
        "recipient": pi.recipient.as_int().to_string(),
        "depth": pi.depth.as_int(),
    })
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn from_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err("odd-length hex string".to_string());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).ok_or("invalid hex digit")?;
        let lo = (bytes[i + 1] as char).to_digit(16).ok_or("invalid hex digit")?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}
