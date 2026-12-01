//! BFT certificate verification — port of the verification half of
//! `fortress/bft.py` (msg / certificate / verify_bft_certificate /
//! prove_equivocation). Vote *production* and the coordinator live in the
//! network layer (stage 2); only the deterministic checks are here.

use crate::crypto::verify;
use crate::json::Json;
use crate::staking::{weighted_quorum, Weights};
use crate::Reject;
use std::collections::BTreeMap;

pub const DOMAIN: &[u8] = b"FORTRESS/BFT-DEVNET/V1\0";
pub const PHASES: [&str; 3] = ["prevote", "precommit", "timeout"];

fn is_hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// `bft.msg` — the domain-separated vote payload.
pub fn msg(
    genesis_hash: &str,
    height: i128,
    round: i128,
    phase: &str,
    block_hash: &str,
) -> Result<Vec<u8>, Reject> {
    if !PHASES.contains(&phase) || height < 1 || !(0..=1000).contains(&round) {
        return Err(Reject::new("invalid BFT phase/height/round"));
    }
    if !is_hex64(genesis_hash) || !is_hex64(block_hash) {
        return Err(Reject::new("invalid BFT digest"));
    }
    let mut payload = BTreeMap::new();
    payload.insert("genesis".into(), Json::Str(genesis_hash.to_string()));
    payload.insert("height".into(), Json::Int(height));
    payload.insert("round".into(), Json::Int(round));
    payload.insert("phase".into(), Json::Str(phase.to_string()));
    payload.insert("block_hash".into(), Json::Str(block_hash.to_string()));
    let mut out = DOMAIN.to_vec();
    out.extend_from_slice(&Json::Object(payload).canonical());
    Ok(out)
}

pub fn min_quorum(n: usize) -> usize {
    (2 * n) / 3 + 1
}

/// `bft.leader_index` — the elected proposer for (height, round).
pub fn leader_index(height: i128, round: i128, count: usize) -> Result<usize, Reject> {
    if height < 1 || !(0..=1000).contains(&round) || ![4usize, 7].contains(&count) {
        return Err(Reject::new("invalid proposer rotation settings"));
    }
    Ok(((height - 1 + round) as usize) % count)
}

/// `bft.vote` — sign one phase vote with a validator wallet record
/// ({algorithm, public_key, private_key, address}).
pub fn vote(
    wallet: &Json,
    genesis_hash: &str,
    height: i128,
    round: i128,
    phase: &str,
    block_hash: &str,
) -> Result<Json, Reject> {
    let data = msg(genesis_hash, height, round, phase, block_hash)?;
    let algorithm = wallet
        .get("algorithm")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Reject::new("wallet missing algorithm"))?;
    let public_key = wallet
        .get("public_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Reject::new("wallet missing public_key"))?;
    let private_key = wallet
        .get("private_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Reject::new("wallet missing private_key"))?;
    let signature = crate::crypto::sign(algorithm, private_key, &data)?;
    let mut out = BTreeMap::new();
    out.insert("algorithm".into(), Json::Str(algorithm.to_string()));
    out.insert("public_key".into(), Json::Str(public_key.to_string()));
    out.insert("signature".into(), Json::Str(signature));
    Ok(Json::Object(out))
}

fn member_set(validators: &[Json]) -> Vec<(String, String)> {
    validators
        .iter()
        .filter_map(|v| {
            Some((
                v.get("algorithm")?.as_str()?.to_string(),
                v.get("public_key")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

/// `bft.certificate`.
#[allow(clippy::too_many_arguments)]
pub fn certificate(
    votes: &Json,
    validators: &[Json],
    genesis_hash: &str,
    height: i128,
    round: i128,
    phase: &str,
    block_hash: &str,
    weights: Option<&Weights>,
) -> Result<(), Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    let members = member_set(validators);
    let mut member_lookup = std::collections::BTreeSet::new();
    for m in &members {
        member_lookup.insert(m.clone());
    }
    if member_lookup.len() != validators.len() || ![4usize, 7].contains(&member_lookup.len()) {
        return Err(err("duplicate or invalid BFT committee"));
    }
    let vote_list = votes
        .as_list()
        .ok_or_else(|| err("bad BFT vote list"))?;
    if vote_list.len() > validators.len() {
        return Err(err("bad BFT vote list"));
    }
    let data = msg(genesis_hash, height, round, phase, block_hash)?;
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut checks: Vec<(String, String, String)> = Vec::new();
    for record in vote_list {
        if !record.key_set_eq(&["algorithm", "public_key", "signature"]) {
            return Err(err("malformed BFT vote"));
        }
        let member = (
            record.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            record.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        );
        if !member_lookup.contains(&member) || seen.contains(&member) {
            return Err(err("duplicate or unauthorized BFT vote"));
        }
        checks.push((
            member.0.clone(),
            member.1.clone(),
            record
                .get("signature")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ));
        seen.push(member);
    }
    for (alg, pk, sig) in &checks {
        if !verify(alg, pk, &data, sig) {
            return Err(err("invalid BFT signature"));
        }
    }
    if let Some(weights) = weights {
        let total: i128 = members.iter().map(|m| weights.get(m).copied().unwrap_or(0)).sum();
        if total <= 0 {
            return Err(err("non-positive total voting weight"));
        }
        let got: i128 = seen.iter().map(|m| weights.get(m).copied().unwrap_or(0)).sum();
        if got < weighted_quorum(total)? {
            return Err(err("BFT weighted quorum not reached"));
        }
    } else if seen.len() < min_quorum(members.len()) {
        return Err(err("BFT quorum not reached"));
    }
    Ok(())
}

/// `bft.verify_bft_certificate`.
pub fn verify_bft_certificate(
    cert: &Json,
    validators: &[Json],
    genesis_hash: &str,
    height: i128,
    block_hash: &str,
    weights: Option<&Weights>,
) -> Result<(), Reject> {
    if !cert.key_set_eq(&["mode", "round", "prevotes", "precommits"])
        || cert.get("mode").and_then(|v| v.as_str()) != Some("bft-v1")
    {
        return Err(Reject::new("invalid BFT certificate"));
    }
    let round = cert
        .get("round")
        .and_then(|v| v.as_int())
        .ok_or_else(|| Reject::new("invalid BFT certificate"))?;
    for (phase, key) in [("prevote", "prevotes"), ("precommit", "precommits")] {
        certificate(
            cert.get(key).unwrap_or(&Json::Null),
            validators,
            genesis_hash,
            height,
            round,
            phase,
            block_hash,
            weights,
        )?;
    }
    Ok(())
}

/// `bft.prove_equivocation` — returns the verified evidence record.
#[allow(clippy::too_many_arguments)]
pub fn prove_equivocation(
    vote_a: &Json,
    hash_a: &str,
    vote_b: &Json,
    hash_b: &str,
    validators: &[Json],
    genesis_hash: &str,
    height: i128,
    round: i128,
    phase: &str,
) -> Result<Json, Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    if hash_a == hash_b {
        return Err(err("identical block hashes are not equivocation"));
    }
    for record in [vote_a, vote_b] {
        if !record.key_set_eq(&["algorithm", "public_key", "signature"]) {
            return Err(err("malformed vote evidence"));
        }
    }
    let member = (
        vote_a.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        vote_a.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    );
    let member_b = (
        vote_b.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        vote_b.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    );
    if member != member_b {
        return Err(err("votes belong to different validators"));
    }
    if !member_set(validators).contains(&member) {
        return Err(err("voter is not a committee member"));
    }
    let sig_a = vote_a.get("signature").and_then(|v| v.as_str()).unwrap_or("");
    let sig_b = vote_b.get("signature").and_then(|v| v.as_str()).unwrap_or("");
    if !verify(
        &member.0,
        &member.1,
        &msg(genesis_hash, height, round, phase, hash_a)?,
        sig_a,
    ) {
        return Err(err("first evidence signature invalid"));
    }
    if !verify(
        &member.0,
        &member.1,
        &msg(genesis_hash, height, round, phase, hash_b)?,
        sig_b,
    ) {
        return Err(err("second evidence signature invalid"));
    }
    let mut hashes = vec![hash_a.to_string(), hash_b.to_string()];
    hashes.sort();
    let mut validator = BTreeMap::new();
    validator.insert("algorithm".into(), Json::Str(member.0));
    validator.insert("public_key".into(), Json::Str(member.1));
    let mut out = BTreeMap::new();
    out.insert("type".into(), Json::Str("equivocation-evidence-v1".to_string()));
    out.insert("validator".into(), Json::Object(validator));
    out.insert("genesis_hash".into(), Json::Str(genesis_hash.to_string()));
    out.insert("height".into(), Json::Int(height));
    out.insert("round".into(), Json::Int(round));
    out.insert("phase".into(), Json::Str(phase.to_string()));
    out.insert(
        "hashes".into(),
        Json::List(hashes.into_iter().map(Json::Str).collect()),
    );
    out.insert("status".into(), Json::Str("verified-observation-only".to_string()));
    Ok(Json::Object(out))
}
