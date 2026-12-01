//! Port of `fortress.sustained_bench_v200.benchmark`: the repo's
//! sustained finalized-TPS protocol — pre-funded independent senders,
//! a virtual producer at the target rate, batches submitted through
//! the real BFT coordinator, and end-of-run verification that every
//! node's independently verified head is identical and every timed
//! batch is present verbatim in the final chain.
//!
//! Deviation from the Python original (documented in the stage-2
//! report): the target rate is not restricted to {1000, 3000, 5000,
//! 10000}; the virtual producer cap is a pacing device only and does
//! not change what is measured.

use crate::coordinator::Coordinator;
type Timings = std::collections::BTreeMap<String, f64>;
use crate::wallet;
use fortress_core::core;
use fortress_core::json::Json;
use fortress_core::Reject;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

fn reject(message: &str) -> Reject {
    Reject::new(message.to_string())
}

fn get_str<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    value.get(key).and_then(|v| v.as_str())
}

fn get_int(value: &Json, key: &str) -> Option<i128> {
    value.get(key).and_then(|v| v.as_int())
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn percentile(sorted: &[f64], fraction: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((fraction * sorted.len() as f64).ceil() as usize).max(1) - 1;
    Some(round3(sorted[idx.min(sorted.len() - 1)] * 1000.0))
}

/// One batch element, fully determined before any signing happens.
/// Job construction (sender selection, nonce assignment, contract-call
/// rotation) is stateful and stays sequential in the bench loop; the
/// signing of a job is a pure function of (sender wallet, job).
struct SignJob {
    sender_index: usize,
    nonce: i128,
    recipient: String,
    amount: i128,
    kind: &'static str,
    policy: Json,
    /// TX-SLIM v2 only: carry the sender public key in auth
    /// (registration carriage).  Job construction marks each sender's
    /// FIRST job when the bench format is v2; ignored for v1 jobs.
    include_public_key: bool,
}

fn sign_one(senders: &[Json], job: &SignJob, v2: bool) -> Result<Json, Reject> {
    if v2 {
        core::create_signed_tx_v2(
            &senders[job.sender_index],
            &job.recipient,
            job.amount,
            job.nonce,
            job.kind,
            job.policy.clone(),
            None,
            None,
            job.include_public_key,
        )
    } else {
        core::create_signed_tx(
            &senders[job.sender_index],
            &job.recipient,
            job.amount,
            job.nonce,
            job.kind,
            job.policy.clone(),
            None,
            None,
        )
    }
}

/// Sign one tx from an explicit wallet (faucet funding / setup
/// deploys), in the bench's transaction format.
#[allow(clippy::too_many_arguments)]
fn sign_as(
    wallet: &Json,
    recipient: &str,
    amount: i128,
    nonce: i128,
    kind: &str,
    policy: Json,
    v2: bool,
    include_public_key: bool,
) -> Result<Json, Reject> {
    if v2 {
        core::create_signed_tx_v2(
            wallet,
            recipient,
            amount,
            nonce,
            kind,
            policy,
            None,
            None,
            include_public_key,
        )
    } else {
        core::create_signed_tx(wallet, recipient, amount, nonce, kind, policy, None, None)
    }
}

/// Sign a whole batch, using every core for batches of 8+ jobs.
///
/// Output parity with the previous serial loop is exact, not just
/// outcome-equivalent: ML-DSA-65 signing on this path is the
/// deterministic FIPS 204 variant and Ed25519 is RFC 8032
/// deterministic (see fortress-core `crypto::sign`), so the same
/// (wallet, job) always yields the same signature bytes; jobs are
/// signed in static contiguous chunks and collected back by index,
/// so the returned vector is byte-identical to serial signing in job
/// order, and the first error in job order is the one returned —
/// exactly what the serial `?` loop produced.
fn sign_jobs(senders: &[Json], jobs: &[SignJob], v2: bool) -> Result<Vec<Json>, Reject> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    if threads <= 1 || jobs.len() < 8 {
        return jobs.iter().map(|job| sign_one(senders, job, v2)).collect();
    }
    let chunk = jobs.len().div_ceil(threads);
    let results: Vec<Result<Json, Reject>> = std::thread::scope(|scope| {
        let handles: Vec<_> = jobs
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .map(|job| sign_one(senders, job, v2))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut out: Vec<Result<Json, Reject>> = Vec::with_capacity(jobs.len());
        for handle in handles {
            match handle.join() {
                Ok(part) => out.extend(part),
                Err(_) => return vec![Err(reject("batch signing worker panicked"))],
            }
        }
        out
    });
    results.into_iter().collect()
}

pub struct BenchParams {
    pub seconds: u64,
    pub target_tps: i128,
    pub txs_per_block: usize,
    pub concentrated: bool,
    /// Contract-heavy variant: the timed loop submits `call_contract`
    /// txs against two FORTE contracts deployed in an untimed setup
    /// block (the Two/Vault pair from the fortress-exec apply-level
    /// corpus, scripts/bench_rust_exec_20261117.py — disjoint-field
    /// calls + resource moves), instead of plain transfers.  The
    /// sustained protocol (pre-funding, virtual producer, coordinator
    /// finalization, end-of-run head verification) is unchanged.
    pub contract_heavy: bool,
}

/// Compiled FORTE programs (fortress.forte_contract.compile_contract
/// output) for the contract-heavy setup block; verified by
/// forte::verify_program at deploy time like any other deployment.
const TWO_PROGRAM: &str = r#"{"code_hash":"c8bef3feb71ef2f82e3202747a64a479a3495dfb2d05f9f194f228688a8e8b51","events":{},"functions":{"incx":{"code":[["LOAD_STATE","x"],["LOAD_ARG","n"],["ADD"],["STORE_STATE","x"],["LOAD_STATE","x"],["RETURN"]],"effects":{"events":[],"reads":["x"],"writes":["x"]},"mode":"write","params":{"n":"u64"},"return_type":"u64","visibility":"public"},"incy":{"code":[["LOAD_STATE","y"],["LOAD_ARG","n"],["ADD"],["STORE_STATE","y"],["LOAD_STATE","y"],["RETURN"]],"effects":{"events":[],"reads":["y"],"writes":["y"]},"mode":"write","params":{"n":"u64"},"return_type":"u64","visibility":"public"}},"invariants":[],"name":"Two","state":{"x":{"initial":0,"type":"u64"},"y":{"initial":0,"type":"u64"}},"version":2}"#;
const VAULT_PROGRAM: &str = r#"{"code_hash":"15e3a16053f7ffa43197740ac0db2c75739895d5ed357d70f926e12725bb8b32","events":{},"functions":{"lock":{"code":[["LOAD_ARG","n"],["TAKE_RESOURCE","free","ticket"],["PUT_RESOURCE","ticket","locked"],["LOAD_RESOURCE_BALANCE","locked"],["RETURN"]],"effects":{"events":[],"reads":["free","locked"],"writes":["free","locked"]},"mode":"write","params":{"n":"u64"},"return_type":"u64","visibility":"public"},"unlock":{"code":[["LOAD_ARG","n"],["TAKE_RESOURCE","locked","ticket"],["PUT_RESOURCE","ticket","free"],["LOAD_RESOURCE_BALANCE","free"],["RETURN"]],"effects":{"events":[],"reads":["free","locked"],"writes":["free","locked"]},"mode":"write","params":{"n":"u64"},"return_type":"u64","visibility":"public"}},"invariants":[[["LOAD_RESOURCE_BALANCE","free"],["LOAD_RESOURCE_BALANCE","locked"],["ADD"],["PUSH_UINT",100000],["EQ"],["REQUIRE"]]],"name":"Vault","state":{"free":{"initial":100000,"type":"resource"},"locked":{"initial":0,"type":"resource"}},"version":3}"#;

pub fn run_bench(home: &Path, params: &BenchParams) -> Result<serde_json::Value, Reject> {
    if !(3..=300).contains(&params.seconds) {
        return Err(reject("duration must be 3..300 seconds; official certification uses 60"));
    }
    if params.txs_per_block == 0 || params.txs_per_block > 100 {
        return Err(reject("block size must be 1..100"));
    }
    let mut coord = Coordinator::open(home)?;
    let network = coord.network.clone();
    let algorithm = get_str(&network, "algorithm").unwrap_or("").to_string();
    let consensus_mode = get_str(&network, "consensus").unwrap_or("").to_string();
    let transport = get_str(&network, "transport").unwrap_or("").to_string();
    let anchor = coord.client.get_json(coord.ports[0], "/chain")?;
    if anchor
        .get("genesis")
        .and_then(|g| get_str(g, "hash"))
        .unwrap_or("")
        != coord.genesis_hash()
    {
        return Err(reject("invalid start chain"));
    }
    crate::exec::verify_chain(&anchor).map_err(|_| reject("invalid start chain"))?;
    // Transaction format (TX-SLIM design §2.1): the bench env flag
    // FORTYX_BENCH_TX_FORMAT selects v2 for bench homes (whose
    // genesis was created with the same flag — see run_init); with
    // the flag unset, the format follows the home's genesis.
    let tx_format_v2 = match std::env::var("FORTYX_BENCH_TX_FORMAT") {
        Ok(v) if !v.is_empty() => v == "slim-v2",
        _ => anchor
            .get("genesis")
            .and_then(|g| get_str(g, "tx_format"))
            == Some("slim-v2"),
    };
    let faucet = coord.faucet.clone();
    let faucet_address = get_str(&faucet, "address").unwrap_or("").to_string();
    let n_senders = if params.concentrated { 1 } else { params.txs_per_block };
    let mut senders: Vec<Json> = Vec::new();
    let mut receivers: Vec<String> = Vec::new();
    for _ in 0..n_senders {
        let sender = wallet::new_wallet(&algorithm)?;
        receivers.push(get_str(&sender, "address").unwrap_or("").to_string());
        senders.push(sender);
    }
    let initial_nonce = anchor
        .get("state")
        .and_then(|s| s.get("nonces"))
        .and_then(|n| n.get(&faucet_address))
        .and_then(|v| v.as_int())
        .unwrap_or(0);
    let funding_each = 2 * (params.target_tps * params.seconds as i128 / n_senders as i128 + 20);
    let faucet_balance = anchor
        .get("state")
        .and_then(|s| s.get("balances"))
        .and_then(|b| b.get(&faucet_address))
        .and_then(|v| v.as_int())
        .unwrap_or(0);
    if funding_each * n_senders as i128 * 2 > faucet_balance {
        return Err(reject("insufficient testnet faucet to pre-fund benchmark"));
    }
    let mut funding: Vec<Json> = Vec::new();
    // The faucet is a sender like any other: on a v2 home its first
    // funding tx carries its key (registration), later ones do not.
    let mut faucet_key_carried = false;
    for (i, sender) in senders.iter().enumerate() {
        let include_public_key = tx_format_v2 && !faucet_key_carried;
        faucet_key_carried = true;
        funding.push(sign_as(
            &faucet,
            get_str(sender, "address").unwrap_or(""),
            funding_each,
            initial_nonce + i as i128 + 1,
            "transfer",
            Json::obj(),
            tx_format_v2,
            include_public_key,
        )?);
    }
    let mut timings = Timings::new();
    let funding_receipt = submit(&mut coord, &funding, &consensus_mode, &mut timings)?;
    if funding_receipt.get("quorum_committed") != Some(&Json::Bool(true)) {
        return Err(reject("sender pre-funding did not finalize"));
    }
    // Contract-heavy setup (untimed): deploy Two + Vault from the
    // faucet in one block.  Call targets for the timed loop are the
    // derived contract addresses.
    let mut two_addr = String::new();
    let mut vault_addr = String::new();
    if params.contract_heavy {
        let mut deploys: Vec<Json> = Vec::new();
        let mut deploy_nonce = initial_nonce + n_senders as i128;
        for (program_json, slot) in [(TWO_PROGRAM, &mut two_addr), (VAULT_PROGRAM, &mut vault_addr)] {
            deploy_nonce += 1;
            let program = crate::sjson::parse_strict(
                program_json.as_bytes(),
                crate::sjson::Limits::network(),
            )?;
            let mut policy = BTreeMap::new();
            policy.insert("program".into(), program);
            // The faucet registered with its first funding tx above.
            deploys.push(sign_as(
                &faucet,
                &faucet_address,
                0,
                deploy_nonce,
                "deploy_contract",
                Json::Object(policy),
                tx_format_v2,
                false,
            )?);
            *slot = fortress_core::forte::derived_address(&faucet_address, deploy_nonce)?;
        }
        let deploy_receipt = submit(&mut coord, &deploys, &consensus_mode, &mut timings)?;
        if deploy_receipt.get("quorum_committed") != Some(&Json::Bool(true)) {
            return Err(reject("contract deployment did not finalize"));
        }
    }
    // Independent per-peer baselines (fresh caches: full replay).
    let mut initial_heads: Vec<(i128, String, String)> = Vec::new();
    for port in coord.ports.clone() {
        let verified = coord.verify_peer_independent(port)?;
        let blocks = verified.get("blocks").and_then(|b| b.as_list()).cloned().unwrap_or_default();
        let last = blocks.last().cloned().unwrap_or(Json::Null);
        initial_heads.push((
            blocks.len() as i128,
            get_str(&last, "hash").unwrap_or("").to_string(),
            get_str(&last, "state_root").unwrap_or("").to_string(),
        ));
    }
    if initial_heads.iter().any(|h| h != &initial_heads[0]) {
        return Err(reject("prefunding caused divergent initial validator heads"));
    }

    let mut submitted: i128 = 0;
    let mut confirmed: i128 = 0;
    let mut failures: i128 = 0;
    let mut timed_batches: Vec<(i128, String, Vec<Json>)> = Vec::new();
    let mut measurements: Vec<f64> = Vec::new();
    let mut signing_seconds = 0.0f64;
    let mut phase_totals: BTreeMap<String, f64> = BTreeMap::new();
    let mut queue_samples: Vec<serde_json::Value> = Vec::new();
    let mut next_sample = 0.0f64;
    let mut sender_nonces = vec![0i128; senders.len()];
    // TX-SLIM v2: each sender's first timed job carries its key.
    let mut sender_key_carried = vec![false; senders.len()];
    let mut call_counter: i128 = 0;
    let mut pending_max: i128 = 0;
    let mut stop_reason = "duration_elapsed".to_string();
    // Job construction (sender nonces, key carriage, contract-call
    // rotation) stays sequential and in the original order.
    let mut make_jobs = |count: usize| -> Vec<SignJob> {
            let mut jobs: Vec<SignJob> = Vec::with_capacity(count);
            for index in 0..count {
                let sender_index = if params.concentrated { 0 } else { index };
                sender_nonces[sender_index] += 1;
                let nonce = sender_nonces[sender_index];
                let include_public_key = tx_format_v2 && !sender_key_carried[sender_index];
                sender_key_carried[sender_index] = true;
                if params.contract_heavy {
                    // Deterministic rotation over the deployed contracts:
                    // Two.incx / Two.incy (disjoint storage fields) and
                    // Vault.lock (resource move).  Total locked across a
                    // run is bounded by ~confirmed/3 * 5 << 100000, so the
                    // Vault can never drain.
                    let (target, function, n) = match call_counter % 3 {
                        0 => (two_addr.as_str(), "incx", (call_counter % 9) + 1),
                        1 => (two_addr.as_str(), "incy", (call_counter % 9) + 1),
                        _ => (vault_addr.as_str(), "lock", (call_counter % 5) + 1),
                    };
                    call_counter += 1;
                    let mut args = BTreeMap::new();
                    args.insert("n".into(), Json::Int(n));
                    let mut policy = BTreeMap::new();
                    policy.insert("function".into(), Json::Str(function.to_string()));
                    policy.insert("args".into(), Json::Object(args));
                    policy.insert("gas_limit".into(), Json::Int(2048));
                    jobs.push(SignJob {
                        sender_index,
                        nonce,
                        recipient: target.to_string(),
                        amount: 0,
                        kind: "call_contract",
                        policy: Json::Object(policy),
                        include_public_key,
                    });
                } else {
                    jobs.push(SignJob {
                        sender_index,
                        nonce,
                        recipient: receivers[sender_index].clone(),
                        amount: 1,
                        kind: "transfer",
                        policy: Json::obj(),
                        include_public_key,
                    });
                }
            }
            jobs
    };
    // v1.7.8 (fix 3): FORTYX_BENCH_PIPELINE = off | presign | full
    // (default full).  off = the previous strictly serial loop; presign =
    // the next batch is signed in the background while the current block
    // is in consensus (load-generator side only); full = presign + the
    // coordinator prepares the next proposal during the commit fan-out.
    let pipeline = std::env::var("FORTYX_BENCH_PIPELINE").unwrap_or_else(|_| "full".to_string());
    let pipelined = pipeline == "presign" || pipeline == "full";
    let overlap = pipeline == "full";
    let shared_senders = std::sync::Arc::new(senders.clone());
    let mut presigned: Option<Vec<Json>> = None;
    let mut retried_blocks: i64 = 0;
    let mut slowest_block: f64 = 0.0;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(params.seconds);
    let total_virtual = params.target_tps * params.seconds as i128;
    while Instant::now() < deadline {
        let now = Instant::now();
        let elapsed = (now - started).as_secs_f64();
        let virtual_produced = ((elapsed * params.target_tps as f64) as i128).min(total_virtual);
        let backlog = (virtual_produced - submitted).max(0);
        if elapsed >= next_sample {
            queue_samples.push(serde_json::json!({
                "seconds": round3(elapsed),
                "virtual_unsent": backlog as i64,
            }));
            next_sample = elapsed.floor() + 1.0;
        }
        pending_max = pending_max.max(backlog);
        if backlog < params.txs_per_block as i128 && elapsed < params.seconds as f64 - 0.05 {
            std::thread::sleep(Duration::from_micros(500));
            continue;
        }
        if backlog <= 0 {
            continue;
        }
        if presigned.is_some() && backlog < params.txs_per_block as i128 {
            // Deadline tail: the pre-signed full batch exceeds the
            // remaining virtual backlog; stop like the window would.
            break;
        }
        let count = (params.txs_per_block as i128).min(backlog) as usize;
        let signed_begin = Instant::now();
        // v1.7.8 (fix 3): a batch pre-signed during the previous block's
        // consensus is used as is (always a full batch; see the tail
        // rule above); otherwise sign now, exactly as before.
        let txs = match presigned.take() {
            Some(txs) => txs,
            None => {
                let jobs = make_jobs(count);
                sign_jobs(&senders, &jobs, tx_format_v2)?
            }
        };
        let count = txs.len();
        signing_seconds += signed_begin.elapsed().as_secs_f64();
        let began = Instant::now();
        if began >= deadline {
            break;
        }
        submitted += count as i128;
        let mut batch_timings = Timings::new();
        let receipt = if pipelined && consensus_mode == "bft-lab" {
            let jobs = make_jobs(params.txs_per_block);
            let signers = shared_senders.clone();
            let mut handle = Some(std::thread::spawn(move || {
                let begin = Instant::now();
                let signed = sign_jobs(&signers, &jobs, tx_format_v2);
                (signed, begin.elapsed().as_secs_f64())
            }));
            let mut next_batch: Option<Result<Vec<Json>, Reject>> = None;
            let mut background_signing = 0.0f64;
            let mut collect = |handle: &mut Option<std::thread::JoinHandle<(Result<Vec<Json>, Reject>, f64)>>,
                               next_batch: &mut Option<Result<Vec<Json>, Reject>>,
                               background_signing: &mut f64| {
                if let Some(h) = handle.take() {
                    let (signed, secs) = h
                        .join()
                        .unwrap_or_else(|_| (Err(reject("batch signing worker panicked")), 0.0));
                    *background_signing += secs;
                    *next_batch = Some(signed);
                }
            };
            let receipt = if overlap {
                let mut supplier = || {
                    collect(&mut handle, &mut next_batch, &mut background_signing);
                    match &next_batch {
                        Some(Ok(txs)) => Some(txs.clone()),
                        _ => None,
                    }
                };
                coord.finalize_bft_pipelined(&txs, &mut batch_timings, Some(&mut supplier))
            } else {
                coord.finalize_bft_pipelined(&txs, &mut batch_timings, None)
            };
            collect(&mut handle, &mut next_batch, &mut background_signing);
            signing_seconds += background_signing;
            match next_batch {
                Some(Ok(next)) => presigned = Some(next),
                Some(Err(exc)) => return Err(exc),
                None => {}
            }
            receipt
        } else {
            submit(&mut coord, &txs, &consensus_mode, &mut batch_timings)
        };
        match receipt {
            Ok(receipt) if receipt.get("quorum_committed") == Some(&Json::Bool(true)) => {
                let acknowledged = Instant::now();
                // v1.7.8 diagnostics: rounds > 0 and the slowest block.
                if get_int(&receipt, "round_attempts").unwrap_or(1) > 1 {
                    retried_blocks += 1;
                }
                slowest_block = slowest_block.max((acknowledged - began).as_secs_f64());
                if acknowledged <= deadline {
                    timed_batches.push((
                        get_int(&receipt, "height").unwrap_or(0),
                        get_str(&receipt, "hash").unwrap_or("").to_string(),
                        txs,
                    ));
                    for _ in 0..count {
                        measurements.push((acknowledged - began).as_secs_f64());
                    }
                    confirmed += count as i128;
                    for (stage, duration) in batch_timings.iter() {
                        *phase_totals.entry(stage.clone()).or_insert(0.0) += duration;
                    }
                }
            }
            Ok(_) => {
                failures += count as i128;
                stop_reason = "consensus_error:RuntimeError".to_string();
                break;
            }
            Err(exc) => {
                failures += count as i128;
                stop_reason = format!("consensus_error:{}", exc.0);
                break;
            }
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    let measured_window = (params.seconds as f64).min(elapsed);
    // v1.7.8 (fix 6): wait for /commit deliveries still in flight after
    // early quorum returns, so every validator is checked at its final head.
    coord.settle_commits(Some(std::time::Duration::from_secs(30)));
    let mut heads: Vec<(i128, String, String)> = Vec::new();
    let mut final_chain: Option<std::sync::Arc<Json>> = None;
    for port in coord.ports.clone() {
        let chain = coord.verify_peer_independent(port)?;
        let blocks = chain.get("blocks").and_then(|b| b.as_list()).cloned().unwrap_or_default();
        let last = blocks.last().cloned().unwrap_or(Json::Null);
        heads.push((
            blocks.len() as i128,
            get_str(&last, "hash").unwrap_or("").to_string(),
            get_str(&last, "state_root").unwrap_or("").to_string(),
        ));
        final_chain = Some(chain);
    }
    let equal = heads.iter().all(|h| h == &heads[0]);
    if !equal {
        return Err(reject("validator states diverged"));
    }
    let final_chain = final_chain.unwrap();
    let final_blocks = final_chain
        .get("blocks")
        .and_then(|b| b.as_list())
        .cloned()
        .unwrap_or_default();
    for (height, block_hash, txs) in &timed_batches {
        let observed = &final_blocks[(height - 1) as usize];
        if get_str(observed, "hash") != Some(block_hash.as_str())
            || observed.get("transactions") != Some(&Json::List(txs.clone()))
        {
            return Err(reject("confirmed batch differs from verified block"));
        }
    }
    let mut sorted = measurements.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let actual_tps = if measured_window > 0.0 {
        confirmed as f64 / measured_window
    } else {
        0.0
    };
    let stage_totals: serde_json::Map<String, serde_json::Value> = phase_totals
        .into_iter()
        .map(|(k, v)| (k, serde_json::json!(round3(v))))
        .collect();
    let out = serde_json::json!({
        "benchmark": "FORTRESS single-host devnet finalized signed transaction saturation",
        "duration_requested_sec": params.seconds,
        "duration_actual_sec": round3(elapsed),
        "target_generated_tps": params.target_tps as i64,
        "target_tps_met": params.seconds == 60 && actual_tps >= params.target_tps as f64 && failures == 0,
        "confirmed_tps": round3(actual_tps),
        "confirmed_transactions": confirmed as i64,
        "measurement_window_sec": round3(measured_window),
        "submitted_transactions": submitted as i64,
        "failed_transactions": failures as i64,
        "submission_failure_rate": if submitted > 0 { serde_json::json!(failures as f64 / submitted as f64) } else { serde_json::Value::Null },
        "confirmed_after_deadline": (submitted - confirmed - failures) as i64,
        "measured_blocks": timed_batches.len(),
        "tx_submit_to_quorum_p50_ms": percentile(&sorted, 0.5),
        "tx_submit_to_quorum_p95_ms": percentile(&sorted, 0.95),
        "coordinator_stage_total_seconds": stage_totals,
        "queue_samples": queue_samples,
        "workload": if params.concentrated { "single-sender" } else { "independent-senders" },
        "tx_kind": if params.contract_heavy { "call_contract" } else { "transfer" },
        "max_virtual_unsent_backlog": pending_max as i64,
        "final_virtual_unsent_backlog": (((measured_window * params.target_tps as f64) as i128 - submitted).max(0)) as i64,
        "signature_creation_s_within_window": round3(signing_seconds),
        "node_heads_equal_and_verified": equal,
        "late_commit_deliveries_ok": coord.late_commits.0,
        "blocks_needing_extra_rounds": retried_blocks,
        "slowest_block_seconds": round3(slowest_block),
        "late_commit_deliveries_failed": coord.late_commits.1,
        "validator_count": coord.ports.len(),
        "algorithm": algorithm,
        "consensus": consensus_mode,
        "transport": transport,
        "host": std::env::consts::OS,
        "cpu_count": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "stop_reason": stop_reason,
        "not_measured": "WAN multi-server latency, HSM, byzantine attack, full EVM throughput, independent shard consensus",
        "release_certification": false,
        "coordinator_implementation": "rust (fortress-node)",
        "exec_route": match crate::exec::route() {
            Ok(crate::exec::ExecRoute::Schedule) => "schedule",
            Ok(crate::exec::ExecRoute::Sequential) => "sequential",
            Err(_) => "invalid",
        },
        "exec_validate": crate::exec::validate_enabled(),
    });
    Ok(out)
}

fn submit(
    coord: &mut Coordinator,
    txs: &[Json],
    consensus_mode: &str,
    timings: &mut Timings,
) -> Result<Json, Reject> {
    if consensus_mode == "bft-lab" {
        coord.finalize_bft(txs, timings, None, None)
    } else {
        coord.finalize(txs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parallel batch signing must be byte-identical to the serial
    /// loop it replaced: same jobs in, same signed txs out, in order.
    /// This also pins the determinism property it relies on — signing
    /// the same job twice yields the same signature bytes (FIPS 204
    /// deterministic variant for ML-DSA-65).
    #[test]
    fn batch_signing_matches_serial_and_is_deterministic() {
        let mut senders = Vec::new();
        for _ in 0..4 {
            senders.push(wallet::new_wallet("ML-DSA-65").unwrap());
        }
        let recipient = get_str(&senders[0], "address").unwrap().to_string();
        let jobs: Vec<SignJob> = (0..32)
            .map(|i| SignJob {
                sender_index: i % 4,
                nonce: (i / 4 + 1) as i128,
                recipient: recipient.clone(),
                amount: 1,
                kind: "transfer",
                policy: Json::obj(),
                include_public_key: false,
            })
            .collect();
        let serial: Vec<Json> = jobs
            .iter()
            .map(|job| sign_one(&senders, job, false).unwrap())
            .collect();
        let parallel = sign_jobs(&senders, &jobs, false).unwrap();
        assert_eq!(parallel, serial);
        let parallel_again = sign_jobs(&senders, &jobs, false).unwrap();
        assert_eq!(parallel_again, serial);
    }

    /// TX-SLIM v2 analogue: parallel v2 signing is byte-identical to
    /// serial v2 signing, and exactly each sender's first job carries
    /// the public key (registration carriage); later jobs omit it.
    #[test]
    fn batch_signing_v2_matches_serial_and_carries_first_key_only() {
        let mut senders = Vec::new();
        for _ in 0..4 {
            senders.push(wallet::new_wallet("ML-DSA-65").unwrap());
        }
        let recipient = get_str(&senders[0], "address").unwrap().to_string();
        let jobs: Vec<SignJob> = (0..32)
            .map(|i| SignJob {
                sender_index: i % 4,
                nonce: (i / 4 + 1) as i128,
                recipient: recipient.clone(),
                amount: 1,
                kind: "transfer",
                policy: Json::obj(),
                include_public_key: i < 4,
            })
            .collect();
        let serial: Vec<Json> = jobs
            .iter()
            .map(|job| sign_one(&senders, job, true).unwrap())
            .collect();
        let parallel = sign_jobs(&senders, &jobs, true).unwrap();
        assert_eq!(parallel, serial);
        for (i, tx) in serial.iter().enumerate() {
            let auth = tx.get("auth").unwrap();
            assert_eq!(
                auth.get("public_key").is_some(),
                i < 4,
                "job {i}: carriage only on each sender's first job"
            );
            assert!(auth.get("algorithm").is_some() && auth.get("signature").is_some());
        }
    }
}
