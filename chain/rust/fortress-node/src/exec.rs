//! Node-local execution routing — ONE route for every block execution
//! in this binary.
//!
//! fortress-node historically executed every block through
//! `fortress_core::core::proposal` (sequential `apply_tx`), both when
//! creating its own proposals and when validating/committing peer
//! blocks (including `core::commit`, which re-executes internally, and
//! `core::verify_chain`, which replays through `commit`).  This module
//! interposes a single routing layer at exactly those points:
//!
//!   * `FORTYX_NODE_EXEC=schedule` (DEFAULT): block execution runs
//!     through `fortress_exec::engine::execute_block` — the unified
//!     schedule (cross-shard receipt segments with synchronous
//!     settlement, key-level parallel wave segments with intrinsic
//!     write-set verification + serial re-execution, serial barriers).
//!   * `FORTYX_NODE_EXEC=sequential`: the historical route,
//!     `fortress_core::core::proposal` everywhere.  Escape hatch.
//!   * Any other value fails closed with a Reject.
//!
//! Proposal creation, peer-proposal validation, commit, chain replay
//! (`verify_chain`) and shadow re-execution ALL go through this module,
//! so a node can never propose with one engine and validate with
//! another: the route is a single process-wide setting, resolved from
//! the environment at every call (the same pattern as Python's
//! `FORTYX_EXEC_ENGINE` / `FORTYX_PARALLEL_EXEC` flags).
//!
//! `FORTYX_NODE_EXEC_VALIDATE=1` (default off) additionally runs the
//! sequential reference on every proposal and compares (header,
//! candidate state) — the Rust analogue of Python's `validate=True`.
//! On any divergence (different result, or one side rejecting while
//! the other accepts) the sequential outcome wins and the divergence
//! is recorded.  It is off by default because the schedule's output is
//! already proven identical to sequential execution by the 461-check
//! three-way differential (docs/RUST_EXEC_SCHEDULE_20261117.md) plus
//! the wave scheduler's intrinsic write-set verification; and a
//! hypothetical schedule bug on a validate-off node is a SAFE failure:
//! the node computes a state root no honest peer shares, its proposals
//! are rejected and its votes are never counted toward a wrong root —
//! it can stall itself, it cannot fork the chain, because a block is
//! only committed when a quorum of independently executing validators
//! certifies the SAME hash.  See docs/NODE_EXEC_INTEGRATION_20261117.md.
//!
//! `commit` and `verify_chain` below are line-level mirrors of
//! `fortress_core::core::commit` / `::verify_chain` with the single
//! internal `proposal()` call routed through this module; every check,
//! message and mutation order is identical, so the sequential route is
//! behaviourally indistinguishable from calling fortress-core directly
//! (asserted by the unit tests).

use fortress_core::bft;
use fortress_core::core::{self, CHAIN_ID, DOMAIN_VOTE};
use fortress_core::crypto::verify;
use fortress_core::json::{digest, Json};
use fortress_core::merkle::{merkle_root, partition_roots};
use fortress_core::staking;
use fortress_core::Reject;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Shard count / wave workers for the schedule route — the same values
/// Python's consensus wiring uses (`fortress/exec_engine.py` via
/// core.py: shards=4, workers=4) and the fortress-exec differential
/// was proven with.
const SCHEDULE_SHARDS: usize = 4;
const SCHEDULE_WORKERS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExecRoute {
    Schedule,
    Sequential,
}

/// Resolve the process-wide execution route from `FORTYX_NODE_EXEC`.
/// Unset means the schedule (the default route).  Unknown values fail
/// closed — a mistyped route must never silently pick an engine.
pub fn route() -> Result<ExecRoute, Reject> {
    match std::env::var("FORTYX_NODE_EXEC") {
        Err(_) => Ok(ExecRoute::Schedule),
        Ok(value) => match value.as_str() {
            "schedule" => Ok(ExecRoute::Schedule),
            "sequential" => Ok(ExecRoute::Sequential),
            other => Err(Reject::new(format!(
                "invalid FORTYX_NODE_EXEC value: {other:?} (expected \"schedule\" or \"sequential\")"
            ))),
        },
    }
}

/// `FORTYX_NODE_EXEC_VALIDATE=1` enables per-proposal sequential
/// cross-validation on the schedule route.
pub fn validate_enabled() -> bool {
    std::env::var("FORTYX_NODE_EXEC_VALIDATE").map(|v| v == "1").unwrap_or(false)
}

static VALIDATE_DIVERGENCES: AtomicU64 = AtomicU64::new(0);

/// Number of schedule/sequential divergences the validate cross-check
/// has caught in this process (always 0 unless `FORTYX_NODE_EXEC_VALIDATE=1`
/// ran and the engines disagreed — in which case the sequential result
/// was used).
#[allow(dead_code)]
pub fn validate_divergences() -> u64 {
    VALIDATE_DIVERGENCES.load(Ordering::Relaxed)
}

fn record_divergence(context: &str) {
    let n = VALIDATE_DIVERGENCES.fetch_add(1, Ordering::Relaxed) + 1;
    eprintln!(
        "fortress-node exec: VALIDATE DIVERGENCE #{n} at {context}: \
         schedule and sequential execution disagree; sequential result used"
    );
}

fn err(msg: &str) -> Reject {
    Reject::new(msg.to_string())
}

/// Execute `txs` against `chain`'s state through the configured route
/// and build the block header — the routed replacement for
/// `fortress_core::core::proposal`.  Returns (header, candidate_state).
pub fn proposal(chain: &Json, txs: &[Json]) -> Result<(Json, Json), Reject> {
    proposal_with(route()?, validate_enabled(), chain, txs)
}

pub fn proposal_with(
    route: ExecRoute,
    validate: bool,
    chain: &Json,
    txs: &[Json],
) -> Result<(Json, Json), Reject> {
    // v1.8.0: flag-on (evm_mode) chains always execute sequentially — the
    // EVM kinds need the per-block EVM context (gas, receipts root) that
    // only `core::proposal` threads through. Flag-off routing is unchanged.
    let evm_chain = match chain.get("state") {
        Some(state) => fortress_core::evm_contract::evm_enabled(state)?,
        None => false,
    };
    if evm_chain {
        return core::proposal(chain, txs);
    }
    match route {
        ExecRoute::Sequential => core::proposal(chain, txs),
        ExecRoute::Schedule => {
            let scheduled = schedule_proposal(chain, txs);
            if !validate {
                return scheduled;
            }
            // Cross-validation: the sequential reference is ground
            // truth.  Any disagreement — value or accept/reject — is
            // a recorded divergence and the sequential outcome wins.
            let sequential = core::proposal(chain, txs);
            match (&sequential, &scheduled) {
                (Ok(seq), Ok(sched)) if seq == sched => scheduled,
                (Ok(_), _) => {
                    record_divergence("proposal value mismatch");
                    sequential
                }
                (Err(_), Ok(_)) => {
                    record_divergence("proposal accept/reject mismatch");
                    sequential
                }
                (Err(_), Err(_)) => sequential,
            }
        }
    }
}

/// The schedule route's proposal: `fortress_exec::execute_block` for
/// the candidate state, then a header built byte-identically to
/// `fortress_core::core::proposal_uncached` (same fields, same roots,
/// same hash).  The tx-count / block-bytes caps are enforced first,
/// mirroring `core::proposal` (the engine enforces the count cap too,
/// but not the bytes cap).
fn schedule_proposal(chain: &Json, txs: &[Json]) -> Result<(Json, Json), Reject> {
    if txs.len() > 100 {
        return Err(err("block transaction cap exceeded"));
    }
    let txs_json = Json::List(txs.to_vec());
    // STAGE4 PORT (Stage 1 lab patch): mirrors the core block bytes cap.
    if txs_json.canonical().len() > 4_000_000 {
        return Err(err("block bytes cap exceeded"));
    }
    // v1.7.8 (fix 1): borrow, do not deep-copy the history.
    let no_blocks: Vec<Json> = Vec::new();
    let blocks: &Vec<Json> = chain.get("blocks").and_then(|b| b.as_list()).unwrap_or(&no_blocks);
    let genesis_hash = chain
        .get("genesis")
        .and_then(|g| g.get("hash"))
        .and_then(|h| h.as_str())
        .unwrap_or("")
        .to_string();
    let height = blocks.len() as i128 + 1;
    let mut state = chain.get("state").cloned().unwrap_or(Json::Null);
    // STAGE4: the height-gated starkx activation is part of the block
    // transition; apply it to the pre-state so the schedule route
    // produces the same candidate as the sequential route (which runs
    // the hook inside core::proposal_full). No-op at other heights.
    fortress_core::starkx::maybe_activate(&mut state, chain, height)?;
    let (candidate, _info) = fortress_exec::engine::execute_block(
        &state,
        txs,
        height,
        Some(&genesis_hash),
        SCHEDULE_SHARDS,
        SCHEDULE_WORKERS,
    )?;
    let parent = if let Some(last) = blocks.last() {
        last.get("hash").and_then(|h| h.as_str()).unwrap_or("").to_string()
    } else {
        genesis_hash
    };
    let mut header = BTreeMap::new();
    header.insert("chain_id".into(), Json::Str(CHAIN_ID.to_string()));
    header.insert("height".into(), Json::Int(height));
    header.insert("parent_hash".into(), Json::Str(parent));
    header.insert("transactions".into(), txs_json);
    header.insert("tx_root".into(), Json::Str(merkle_root(txs)?));
    header.insert(
        "shard_roots".into(),
        Json::List(
            partition_roots(&candidate, 4)?
                .into_iter()
                .map(Json::Str)
                .collect(),
        ),
    );
    header.insert("state_root".into(), Json::Str(core::state_root(&candidate)));
    let hash = digest(&Json::Object(header.clone()));
    header.insert("hash".into(), Json::Str(hash));
    Ok((Json::Object(header), candidate))
}

fn fee_pool_of(state: &Json) -> i128 {
    state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0)
}

/// Routed replacement for `fortress_core::core::commit`: a line-level
/// mirror of that function with its internal re-execution routed
/// through this module's `proposal_with`, so the commit path always
/// uses the node's single execution route.
pub fn commit(chain: &mut Json, block: &Json) -> Result<(), Reject> {
    commit_with(route()?, validate_enabled(), chain, block)
}

pub fn commit_with(
    route: ExecRoute,
    validate: bool,
    chain: &mut Json,
    block: &Json,
) -> Result<(), Reject> {
    // v1.8.0: v1.7.x field set, plus `evm_receipts_root` on flag-on chains.
    if !core::block_keys_ok(chain, block)? {
        return Err(err("malformed block"));
    }
    let txs = block
        .get("transactions")
        .and_then(|t| t.as_list())
        .cloned()
        .unwrap_or_default();
    let (p, next_state) = proposal_with(route, validate, chain, &txs)?;
    for (key, value) in p.as_map().unwrap() {
        if block.get(key) != Some(value) {
            return Err(err("invalid proposal / parent / state root"));
        }
    }
    let genesis = chain.get("genesis").unwrap().clone();
    let validators: Vec<Json> = genesis
        .get("validator_set")
        .and_then(|v| v.as_list())
        .cloned()
        .unwrap_or_default();
    let mut validator_set = std::collections::BTreeSet::new();
    for v in &validators {
        if let (Some(a), Some(pk)) = (
            v.get("algorithm").and_then(|x| x.as_str()),
            v.get("public_key").and_then(|x| x.as_str()),
        ) {
            validator_set.insert((a.to_string(), pk.to_string()));
        }
    }
    let cert = block.get("certificate").unwrap().clone();
    let weights = core::consensus_weights(chain);
    let block_hash = block.get("hash").and_then(|h| h.as_str()).unwrap_or("");
    if cert.as_map().is_some() {
        bft::verify_bft_certificate(
            &cert,
            &validators,
            genesis.get("hash").and_then(|h| h.as_str()).unwrap_or(""),
            block.get("height").and_then(|h| h.as_int()).unwrap_or(0),
            block_hash,
            weights.as_ref(),
        )?;
    } else {
        let votes = cert
            .as_list()
            .ok_or_else(|| err("invalid certificate"))?;
        if votes.len() > validator_set.len() {
            return Err(err("invalid certificate"));
        }
        let mut seen: Vec<(String, String)> = Vec::new();
        let mut message = DOMAIN_VOTE.to_vec();
        message.extend_from_slice(block_hash.as_bytes());
        for vote in votes {
            if !vote.key_set_eq(&["algorithm", "public_key", "signature"]) {
                return Err(err("malformed vote"));
            }
            let key = (
                vote.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                vote.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            );
            if !validator_set.contains(&key) || seen.contains(&key) {
                return Err(err("unauthorized or duplicated vote"));
            }
            let sig = vote.get("signature").and_then(|v| v.as_str()).unwrap_or("");
            if !verify(&key.0, &key.1, &message, sig) {
                return Err(err("bad validator signature"));
            }
            seen.push(key);
        }
        if let Some(weights) = &weights {
            let total: i128 = validator_set
                .iter()
                .map(|m| weights.get(m).copied().unwrap_or(0))
                .sum();
            let got: i128 = seen.iter().map(|m| weights.get(m).copied().unwrap_or(0)).sum();
            if got < staking::weighted_quorum(total)? {
                return Err(err("weighted quorum not reached"));
            }
        } else if seen.len() < core::min_quorum(validator_set.len()) {
            return Err(err("quorum not reached"));
        }
    }
    // Supply conservation (core.commit's exact accounting identity).
    let total = |field: &str| -> i128 {
        next_state
            .get(field)
            .and_then(|m| m.as_map())
            .map(|m| m.values().filter_map(|v| v.as_int()).sum())
            .unwrap_or(0)
    };
    let unbonding_total: i128 = next_state
        .get("unbonding")
        .and_then(|m| m.as_map())
        .map(|m| {
            m.values()
                .filter_map(|entries| entries.as_list())
                .flat_map(|entries| {
                    entries
                        .iter()
                        .filter_map(|x| x.get("amount").and_then(|v| v.as_int()))
                })
                .sum()
        })
        .unwrap_or(0);
    let delegations_total: i128 = next_state
        .get("delegations")
        .and_then(|m| m.as_map())
        .map(|m| {
            m.values()
                .filter_map(|rows| rows.as_map())
                .flat_map(|rows| rows.values().filter_map(|v| v.as_int()))
                .sum()
        })
        .unwrap_or(0);
    let delegation_unbonding_total: i128 = next_state
        .get("delegation_unbonding")
        .and_then(|m| m.as_map())
        .map(|m| {
            m.values()
                .filter_map(|entries| entries.as_list())
                .flat_map(|entries| {
                    entries
                        .iter()
                        .filter_map(|x| x.get("amount").and_then(|v| v.as_int()))
                })
                .sum()
        })
        .unwrap_or(0);
    let supply = total("balances")
        + total("evm_balances")
        + fee_pool_of(&next_state)
        + total("stakes")
        + unbonding_total
        + delegations_total
        + delegation_unbonding_total
        + total("staking_rewards")
        + (next_state.get("bridge_escrow").and_then(|v| v.as_int()).unwrap_or(0)
            - next_state.get("bridge_wrapped").and_then(|v| v.as_int()).unwrap_or(0));
    if supply != chain.get("total_supply").and_then(|v| v.as_int()).unwrap_or(0) {
        return Err(err("supply conservation violated"));
    }
    if let Some(blocks) = chain.get_mut("blocks").and_then(|b| b.as_list_mut()) {
        blocks.push(block.clone());
    }
    if let Some(map) = chain.as_map_mut() {
        map.insert("state".into(), next_state);
    }
    Ok(())
}

/// Routed replacement for `fortress_core::core::verify_chain`: a
/// line-level mirror with the replay routed through this module's
/// `commit_with`.
pub fn verify_chain(chain: &Json) -> Result<(), Reject> {
    verify_chain_with(route()?, validate_enabled(), chain)
}

pub fn verify_chain_with(route: ExecRoute, validate: bool, chain: &Json) -> Result<(), Reject> {
    let genesis = chain.get("genesis").cloned().unwrap_or(Json::Null);
    let supply = chain.get("total_supply").and_then(|v| v.as_int()).unwrap_or(0);
    let origin = chain.get("origin").ok_or_else(|| err("missing trusted genesis origin"))?;
    if !origin.key_set_eq(&["initial_address", "supply"])
        || origin.get("supply").and_then(|v| v.as_int()) != Some(supply)
    {
        return Err(err("missing trusted genesis origin"));
    }
    let initial = origin
        .get("initial_address")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let validators = genesis
        .get("validator_set")
        .and_then(|v| v.as_list())
        .cloned()
        .unwrap_or_default();
    let native_symbol = genesis.get("native_symbol").and_then(|v| v.as_str());
    let tx_format = genesis.get("tx_format").and_then(|v| v.as_str());
    let evm_mode = genesis.get("evm_mode").and_then(|v| v.as_str());
    let forte_resources = genesis.get("forte_resources").and_then(|v| v.as_str());
    let ecdsa_mode = genesis.get("ecdsa_mode").and_then(|v| v.as_str());
    let mut replay = core::make_genesis_ext(
        initial,
        &validators,
        supply,
        native_symbol,
        tx_format,
        evm_mode,
        forte_resources,
        ecdsa_mode,
    )?;
    if replay.get("genesis") != Some(&genesis) {
        return Err(err("genesis tampered"));
    }
    // STAGE4: carry the trusted origin into the replay chain so the
    // height-gated starkx activation hook can resolve the pool admin
    // during replay (mirrors fortress-core verify_chain).
    if let Some(map) = replay.as_map_mut() {
        map.insert("origin".into(), origin.clone());
    }
    let blocks = chain.get("blocks").and_then(|b| b.as_list()).cloned().unwrap_or_default();
    for block in &blocks {
        commit_with(route, validate, &mut replay, block)?;
    }
    if replay.get("state") != chain.get("state") {
        return Err(err("final state mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sjson;
    use crate::wallet;

    const COUNTER_PROGRAM: &str = r#"{"code_hash":"148322ef97e4fe6f8e3fc64e70671f0606fd77538fa79c35fc7bd4ea9cbddbcc","events":{},"functions":{"add":{"code":[["LOAD_STATE","n"],["LOAD_ARG","m"],["ADD"],["STORE_STATE","n"],["LOAD_STATE","n"],["RETURN"]],"effects":{"events":[],"reads":["n"],"writes":["n"]},"mode":"write","params":{"m":"u64"},"return_type":"u64","visibility":"public"}},"invariants":[],"name":"Counter","state":{"n":{"initial":0,"type":"u64"}},"version":2}"#;

    struct Fixture {
        chain: Json,
        validators: Vec<Json>,
        faucet: Json,
        intra: Json,
        cross: Json,
    }

    fn wallet_on_partition(reference: &str, want_same: bool) -> Json {
        let reference_partition =
            fortress_exec::sharded::partition(reference, SCHEDULE_SHARDS).unwrap();
        loop {
            let candidate = wallet::new_wallet("ed25519-demo").unwrap();
            let address = candidate.get("address").and_then(|v| v.as_str()).unwrap();
            let same =
                fortress_exec::sharded::partition(address, SCHEDULE_SHARDS).unwrap()
                    == reference_partition;
            if same == want_same {
                return candidate;
            }
        }
    }

    fn fixture() -> Fixture {
        let faucet = wallet::new_wallet("ed25519-demo").unwrap();
        let faucet_address = faucet.get("address").and_then(|v| v.as_str()).unwrap().to_string();
        let mut validators = Vec::new();
        let mut identities = Vec::new();
        for _ in 0..4 {
            let v = wallet::new_wallet("ed25519-demo").unwrap();
            let mut identity = BTreeMap::new();
            identity.insert(
                "algorithm".into(),
                v.get("algorithm").cloned().unwrap_or(Json::Null),
            );
            identity.insert(
                "public_key".into(),
                v.get("public_key").cloned().unwrap_or(Json::Null),
            );
            identities.push(Json::Object(identity));
            validators.push(v);
        }
        let mut chain = core::make_genesis(&faucet_address, &identities, 1_000_000, None, None).unwrap();
        // make_genesis returns the in-memory shape; the persisted chain
        // additionally carries the origin record verify_chain needs.
        let mut origin = BTreeMap::new();
        origin.insert("initial_address".into(), Json::Str(faucet_address.clone()));
        origin.insert("supply".into(), Json::Int(1_000_000));
        if let Some(map) = chain.as_map_mut() {
            map.insert("origin".into(), Json::Object(origin));
        }
        let intra = wallet_on_partition(&faucet_address, true);
        let cross = wallet_on_partition(&faucet_address, false);
        Fixture { chain, validators, faucet, intra, cross }
    }

    fn addr(wallet: &Json) -> String {
        wallet.get("address").and_then(|v| v.as_str()).unwrap().to_string()
    }

    fn transfer(from: &Json, to: &Json, amount: i128, nonce: i128) -> Json {
        core::create_signed_tx(from, &addr(to), amount, nonce, "transfer", Json::obj(), None, None)
            .unwrap()
    }

    fn finalize_with(
        route: ExecRoute,
        validate: bool,
        fx: &Fixture,
        chain: &mut Json,
        txs: &[Json],
    ) -> Json {
        let (header, _) = proposal_with(route, validate, chain, txs).unwrap();
        let hash = header.get("hash").and_then(|v| v.as_str()).unwrap().to_string();
        let mut votes = Vec::new();
        for v in &fx.validators {
            votes.push(core::sign_vote(v, &hash).unwrap());
        }
        let mut block = header.as_map().cloned().unwrap();
        block.insert("certificate".into(), Json::List(votes));
        let block = Json::Object(block);
        commit_with(route, validate, chain, &block).unwrap();
        block
    }

    #[test]
    fn routes_produce_identical_chains() {
        let fx = fixture();
        let mut chains: Vec<Json> = Vec::new();
        for (route, validate) in [
            (ExecRoute::Sequential, false),
            (ExecRoute::Schedule, false),
            (ExecRoute::Schedule, true),
        ] {
            let mut chain = fx.chain.clone();
            let txs = vec![
                transfer(&fx.faucet, &fx.intra, 1000, 1),
                transfer(&fx.faucet, &fx.cross, 2000, 2),
            ];
            // Proposal headers must be byte-identical across routes.
            let (header, candidate) = proposal_with(route, validate, &chain, &txs).unwrap();
            let (ref_header, ref_candidate) = core::proposal(&chain, &txs).unwrap();
            assert_eq!(header, ref_header, "header mismatch for {route:?}");
            assert_eq!(candidate, ref_candidate, "candidate mismatch for {route:?}");
            finalize_with(route, validate, &fx, &mut chain, &txs);
            chains.push(chain);
        }
        assert_eq!(chains[0], chains[1]);
        assert_eq!(chains[1], chains[2]);
    }

    #[test]
    fn full_history_agrees_across_routes() {
        // Same-fixture multi-block drive: rebuild the fixture once and
        // replay identical signed txs under each route.
        let fx = fixture();
        let program = sjson::parse_strict(COUNTER_PROGRAM.as_bytes(), sjson::Limits::network())
            .unwrap();
        let mut policy = BTreeMap::new();
        policy.insert("program".into(), program);
        let deploy = core::create_signed_tx(
            &fx.faucet,
            &addr(&fx.faucet),
            0,
            3,
            "deploy_contract",
            Json::Object(policy),
            None,
            None,
        )
        .unwrap();
        let contract = fortress_core::forte::derived_address(&addr(&fx.faucet), 3).unwrap();
        let mut args = BTreeMap::new();
        args.insert("m".into(), Json::Int(5));
        let mut call_policy = BTreeMap::new();
        call_policy.insert("function".into(), Json::Str("add".to_string()));
        call_policy.insert("args".into(), Json::Object(args));
        call_policy.insert("gas_limit".into(), Json::Int(2048));
        let call = |from: &Json, nonce: i128| {
            core::create_signed_tx(
                from,
                &contract,
                0,
                nonce,
                "call_contract",
                Json::Object(call_policy.clone()),
                None,
                None,
            )
            .unwrap()
        };
        let blocks: Vec<Vec<Json>> = vec![
            vec![
                transfer(&fx.faucet, &fx.intra, 1000, 1),
                transfer(&fx.faucet, &fx.cross, 2000, 2),
            ],
            vec![
                transfer(&fx.cross, &fx.intra, 500, 1),
                transfer(&fx.intra, &fx.cross, 300, 1),
                deploy,
            ],
            vec![
                call(&fx.intra, 2),
                call(&fx.cross, 2),
                transfer(&fx.faucet, &fx.intra, 7, 4),
            ],
        ];
        let mut finals = Vec::new();
        for (route, validate) in [
            (ExecRoute::Sequential, false),
            (ExecRoute::Schedule, false),
            (ExecRoute::Schedule, true),
        ] {
            let mut chain = fx.chain.clone();
            for txs in &blocks {
                finalize_with(route, validate, &fx, &mut chain, txs);
            }
            verify_chain_with(route, validate, &chain).unwrap();
            finals.push(chain);
        }
        assert_eq!(finals[0], finals[1]);
        assert_eq!(finals[1], finals[2]);
        // And the reference verifier accepts the schedule-produced chain.
        core::verify_chain(&finals[1]).unwrap();
    }

    #[test]
    fn v2_register_then_spend_agrees_across_routes() {
        // TX-SLIM v2 under the schedule route: a register->spend pair
        // from one sender in a single block must produce exactly the
        // sequential result (the ("keys", sender) access entries order
        // the pair and materialise the registry entry in projections).
        let faucet = wallet::new_wallet("ed25519-demo").unwrap();
        let faucet_address = addr(&faucet);
        let mut validators = Vec::new();
        let mut identities = Vec::new();
        for _ in 0..4 {
            let v = wallet::new_wallet("ed25519-demo").unwrap();
            let mut identity = BTreeMap::new();
            identity.insert(
                "algorithm".into(),
                v.get("algorithm").cloned().unwrap_or(Json::Null),
            );
            identity.insert(
                "public_key".into(),
                v.get("public_key").cloned().unwrap_or(Json::Null),
            );
            identities.push(Json::Object(identity));
            validators.push(v);
        }
        let fx = Fixture {
            chain: core::make_genesis(
                &faucet_address,
                &identities,
                1_000_000,
                None,
                Some("slim-v2"),
            )
            .unwrap(),
            validators,
            faucet,
            intra: wallet::new_wallet("ed25519-demo").unwrap(),
            cross: wallet::new_wallet("ed25519-demo").unwrap(),
        };
        let mut chain_template = fx.chain.clone();
        let mut origin = BTreeMap::new();
        origin.insert("initial_address".into(), Json::Str(faucet_address.clone()));
        origin.insert("supply".into(), Json::Int(1_000_000));
        if let Some(map) = chain_template.as_map_mut() {
            map.insert("origin".into(), Json::Object(origin));
        }
        let v2_transfer = |from: &Json, to: &Json, amount: i128, nonce: i128, carry: bool| {
            core::create_signed_tx_v2(
                from,
                &addr(to),
                amount,
                nonce,
                "transfer",
                Json::obj(),
                None,
                None,
                carry,
            )
            .unwrap()
        };
        // Block 1: faucet registers (carriage) funding `intra`.
        // Block 2: intra registers and spends in the SAME block.
        let blocks: Vec<Vec<Json>> = vec![
            vec![v2_transfer(&fx.faucet, &fx.intra, 1000, 1, true)],
            vec![
                v2_transfer(&fx.intra, &fx.cross, 100, 1, true),
                v2_transfer(&fx.intra, &fx.cross, 50, 2, false),
            ],
        ];
        let mut finals = Vec::new();
        for (route, validate) in [
            (ExecRoute::Sequential, false),
            (ExecRoute::Schedule, false),
            (ExecRoute::Schedule, true),
        ] {
            let mut chain = chain_template.clone();
            for txs in &blocks {
                let (header, candidate) = proposal_with(route, validate, &chain, txs).unwrap();
                let (ref_header, ref_candidate) = core::proposal(&chain, txs).unwrap();
                assert_eq!(header, ref_header, "v2 header mismatch for {route:?}");
                assert_eq!(candidate, ref_candidate, "v2 state mismatch for {route:?}");
                finalize_with(route, validate, &fx, &mut chain, txs);
            }
            verify_chain_with(route, validate, &chain).unwrap();
            finals.push(chain);
        }
        assert_eq!(finals[0], finals[1]);
        assert_eq!(finals[1], finals[2]);
        // The registry holds both the faucet and intra after the run.
        let keys = finals[0]
            .get("state")
            .and_then(|s| s.get("keys"))
            .cloned()
            .unwrap();
        assert!(keys.get(&faucet_address).is_some());
        assert!(keys.get(&addr(&fx.intra)).is_some());
        // The reference verifier accepts the schedule-produced v2 chain.
        core::verify_chain(&finals[1]).unwrap();
    }

    #[test]
    fn reject_parity_on_overspend() {
        let fx = fixture();
        let txs = vec![transfer(&fx.faucet, &fx.intra, 2_000_000, 1)];
        let seq = proposal_with(ExecRoute::Sequential, false, &fx.chain, &txs);
        let sched = proposal_with(ExecRoute::Schedule, false, &fx.chain, &txs);
        let sched_validated = proposal_with(ExecRoute::Schedule, true, &fx.chain, &txs);
        assert!(seq.is_err() && sched.is_err() && sched_validated.is_err());
        assert_eq!(seq.unwrap_err().0, sched.unwrap_err().0);
    }
}
