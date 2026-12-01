//! Native ECDSA four-node lab: drives an ECDSA (secp256k1) account
//! through a live BFT network — faucet funding, first-tx key
//! registration, a registry-resolved transfer and a stake — and
//! checks the committed state. Requires a NEW four-validator genesis
//! carrying `tx_format = "slim-v2"` and
//! `ecdsa_mode = "ecdsa-secp256k1-v1"` (init with
//! FORTYX_BENCH_TX_FORMAT=slim-v2 and
//! FORTYX_GENESIS_ECDSA_MODE=ecdsa-secp256k1-v1). The account key is
//! the published fixed test vector from
//! docs/NATIVE_ECDSA_DESIGN_20261128.md §9 (a throwaway test key).
use crate::{core, get_str, Coordinator, Json, Reject, Timings};
use fortress_core::{crypto, json::digest};
use std::collections::BTreeMap;
use std::path::Path;

const TEST_PRIV: &str = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29";
const TEST_ADDR: &str = "fort17eca40f6adff864012ecaf3c2c3cf1f67a748363";

fn check(ok: bool, why: &str) -> Result<(), Reject> {
    if ok { Ok(()) } else { Err(Reject::new(why)) }
}

fn ecdsa_wallet() -> Result<Json, Reject> {
    let public = hex::encode(
        crypto::ecdsa_public_key(&hex::decode(TEST_PRIV).map_err(|_| Reject::new("bad test key"))?)
            .ok_or_else(|| Reject::new("bad test key"))?,
    );
    let mut w = BTreeMap::new();
    w.insert("algorithm".into(), Json::Str(crypto::ECDSA.to_string()));
    w.insert("public_key".into(), Json::Str(public.clone()));
    w.insert("private_key".into(), Json::Str(TEST_PRIV.to_string()));
    w.insert("address".into(), Json::Str(crypto::address(crypto::ECDSA, &public)?));
    Ok(Json::Object(w))
}

fn balance(state: &Json, addr: &str) -> i128 {
    state
        .get("balances")
        .and_then(|b| b.get(addr))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

pub fn run(home: &Path) -> Result<Json, Reject> {
    let mut coord = Coordinator::open(home)?;
    let chain = coord.verified_chain()?;
    let genesis = chain.get("genesis").cloned().unwrap_or(Json::Null);
    check(
        get_str(&genesis, "chain_id") == Some(core::CHAIN_ID)
            && get_str(&genesis, "tx_format") == Some("slim-v2")
            && get_str(&genesis, "ecdsa_mode") == Some(core::ECDSA_MODE_V1)
            && chain.get("blocks").and_then(Json::as_list).is_some_and(Vec::is_empty)
            && coord.ports.len() == 4,
        "ecdsa lab requires a new four-validator slim-v2 genesis with ecdsa_mode enabled",
    )?;
    let faucet = coord.faucet.clone();
    let faucet_addr = get_str(&faucet, "address").ok_or_else(|| Reject::new("missing faucet"))?;
    let ec = ecdsa_wallet()?;
    check(get_str(&ec, "address") == Some(TEST_ADDR), "test vector address drifted")?;
    let mut timings = Timings::default();

    // Block 1: faucet funds the ECDSA account (the faucet's own first
    // tx carries its key). The funding lands alone: admission checks
    // each distinct sender's balance against the pre-batch state, so
    // the ECDSA account can only spend from the next block on.
    let fund = core::create_signed_tx_v2(&faucet, TEST_ADDR, 10_000, 1, "transfer", Json::obj(), None, None, true)?;
    let receipt = coord.finalize_bft(&[fund], &mut timings, None, None)?;
    check(receipt.get("quorum_committed") == Some(&Json::Bool(true)), "funding block did not reach quorum")?;

    // Block 2: the ECDSA account's first tx carries its key and
    // registers it; the follow-ups resolve through the registry
    // (no key carried) — a transfer and a stake.
    let register = core::create_signed_tx_v2(&ec, faucet_addr, 100, 1, "transfer", Json::obj(), None, None, true)?;
    let spend = core::create_signed_tx_v2(&ec, faucet_addr, 50, 2, "transfer", Json::obj(), None, None, false)?;
    let stake = core::create_signed_tx_v2(&ec, TEST_ADDR, 1_000, 3, "stake", Json::obj(), None, None, false)?;
    let receipt = coord.finalize_bft(&[register, spend, stake], &mut timings, None, None)?;
    check(receipt.get("quorum_committed") == Some(&Json::Bool(true)), "ECDSA block did not reach quorum")?;

    let chain = coord.verified_chain()?;
    let state = chain.get("state").ok_or_else(|| Reject::new("missing final state"))?;
    let entry = state
        .get("keys")
        .and_then(|k| k.get(TEST_ADDR))
        .ok_or_else(|| Reject::new("ECDSA account was not registered"))?;
    check(
        get_str(entry, "algorithm") == Some(crypto::ECDSA)
            && get_str(entry, "public_key") == get_str(&ec, "public_key"),
        "registry entry does not match the ECDSA test key",
    )?;
    // 10_000 funded; 100 + 50 transferred out; 1_000 staked; 3 fees.
    check(balance(state, TEST_ADDR) == 10_000 - 150 - 1_000 - 3, "unexpected ECDSA balance")?;
    check(
        state.get("stakes").and_then(|m| m.get(TEST_ADDR)).and_then(|v| v.as_int()) == Some(1_000),
        "ECDSA stake was not recorded",
    )?;
    Json::from_serde(&serde_json::json!({
        "ecdsa_address": TEST_ADDR,
        "registered": true,
        "balance": balance(state, TEST_ADDR),
        "stake": 1_000,
        "blocks": chain.get("blocks").and_then(Json::as_list).map(|b| b.len()),
        "state_digest": digest(state),
    }))
    .map_err(Reject::new)
}
