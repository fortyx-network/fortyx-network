//! Port of the coordinator half of `fortress.network` plus
//! `fortress.verified_history`: the verified peer-history cache, the
//! incremental vote accumulator (Team P semantics: each vote verified
//! once on arrival; an invalid vote is dropped and never poisons the
//! gather), timeout gathering, the single-round `finalize`, the BFT
//! `finalize_bft` / `finalize_bft_batch` with round escalation and
//! phase timings, and the pending-block journal (`resume`).
//!
//! Python fans requests out on a thread pool and processes replies in
//! arrival order; this port issues them sequentially in port order.
//! The resulting certificates contain the same votes (order inside a
//! certificate is not consensus-visible: commit() verifies set-wise),
//! so blocks and state roots are identical.

use crate::http::Client;
use crate::node::{BFT_LEADER_REQUEST_DOMAIN, BFT_TIMEOUT_TRIGGER_DOMAIN};
use crate::sjson;
use crate::wallet;
use fortress_core::bft;
use fortress_core::core::{self, DOMAIN_PROPOSAL, DOMAIN_VOTE};
use fortress_core::crypto::{self, sign, verify};
use fortress_core::json::Json;
use fortress_core::staking::Weights;
use fortress_core::Reject;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn reject(message: &str) -> Reject {
    Reject::new(message.to_string())
}

fn get_str<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    value.get(key).and_then(|v| v.as_str())
}

fn get_int(value: &Json, key: &str) -> Option<i128> {
    value.get(key).and_then(|v| v.as_int())
}

fn set_key(obj: &mut Json, key: &str, value: Json) {
    if let Some(map) = obj.as_map_mut() {
        map.insert(key.to_string(), value);
    }
}

fn sign_with(wallet: &Json, data: &[u8]) -> Result<String, Reject> {
    sign(
        get_str(wallet, "algorithm").unwrap_or(""),
        get_str(wallet, "private_key").unwrap_or(""),
        data,
    )
}

fn auth_json(wallet: &Json, signature: String) -> Json {
    let mut out = BTreeMap::new();
    out.insert(
        "algorithm".into(),
        Json::Str(get_str(wallet, "algorithm").unwrap_or("").to_string()),
    );
    out.insert(
        "public_key".into(),
        Json::Str(get_str(wallet, "public_key").unwrap_or("").to_string()),
    );
    out.insert("signature".into(), Json::Str(signature));
    Json::Object(out)
}

/// v1.7.8: restore a chain extended in place to its first `length`
/// blocks and the given state (exec::commit only ever appends a block
/// and replaces the state, so this is an exact undo).
pub(crate) fn truncate_chain(chain: &mut Json, length: usize, state: Json) {
    if let Some(blocks) = chain.get_mut("blocks").and_then(|b| b.as_list_mut()) {
        blocks.truncate(length);
    }
    set_key(chain, "state", state);
}

fn chain_height(chain: &Json) -> i128 {
    chain
        .get("blocks")
        .and_then(|b| b.as_list())
        .map(|b| b.len() as i128)
        .unwrap_or(0)
}

fn chain_tip(chain: &Json) -> String {
    chain
        .get("blocks")
        .and_then(|b| b.as_list())
        .and_then(|b| b.last())
        .and_then(|b| get_str(b, "hash"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            chain
                .get("genesis")
                .and_then(|g| get_str(g, "hash"))
                .unwrap_or("")
                .to_string()
        })
}

fn validator_set(chain: &Json) -> Vec<Json> {
    chain
        .get("genesis")
        .and_then(|g| g.get("validator_set"))
        .and_then(|v| v.as_list())
        .cloned()
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Vote accumulator (Team P)
// ---------------------------------------------------------------------------

pub struct VoteAccumulator {
    members: BTreeSet<(String, String)>,
    weights: Option<BTreeMap<(String, String), i128>>,
    data: Vec<u8>,
    quorum: i128,
    seen: BTreeSet<(String, String)>,
    pub votes: Vec<Json>,
    tally: i128,
    pub last_error: Option<String>,
}

impl VoteAccumulator {
    pub fn new(
        validators: &[Json],
        genesis_hash: &str,
        height: i128,
        round: i128,
        phase: &str,
        block_hash: &str,
        weights: Option<&Weights>,
    ) -> Result<VoteAccumulator, Reject> {
        let mut members = BTreeSet::new();
        for v in validators {
            members.insert((
                get_str(v, "algorithm").unwrap_or("").to_string(),
                get_str(v, "public_key").unwrap_or("").to_string(),
            ));
        }
        if members.len() != validators.len() || ![4usize, 7].contains(&members.len()) {
            return Err(reject("duplicate or invalid BFT committee"));
        }
        let data = bft::msg(genesis_hash, height, round, phase, block_hash)?;
        let quorum = match weights {
            Some(weights) => {
                let total: i128 = members
                    .iter()
                    .map(|member| weights.get(member).copied().unwrap_or(0))
                    .sum();
                if total <= 0 {
                    return Err(reject("non-positive total voting weight"));
                }
                fortress_core::staking::weighted_quorum(total)?
            }
            None => core::min_quorum(validators.len()) as i128,
        };
        Ok(VoteAccumulator {
            members,
            weights: weights.cloned(),
            data,
            quorum,
            seen: BTreeSet::new(),
            votes: Vec::new(),
            tally: 0,
            last_error: None,
        })
    }

    /// Returns true once quorum is reached. A malformed/foreign/duplicate
    /// or badly signed vote is dropped (last_error records why) and never
    /// poisons the gather.
    pub fn add(&mut self, record: &Json) -> bool {
        if !record.key_set_eq(&["algorithm", "public_key", "signature"]) {
            self.last_error = Some("malformed BFT vote".to_string());
            return false;
        }
        let member = (
            get_str(record, "algorithm").unwrap_or("").to_string(),
            get_str(record, "public_key").unwrap_or("").to_string(),
        );
        if !self.members.contains(&member) || self.seen.contains(&member) {
            self.last_error = Some("duplicate or unauthorized BFT vote".to_string());
            return false;
        }
        if !verify(
            &member.0,
            &member.1,
            &self.data,
            get_str(record, "signature").unwrap_or(""),
        ) {
            self.last_error = Some("invalid BFT signature".to_string());
            return false;
        }
        self.seen.insert(member.clone());
        self.votes.push(record.clone());
        self.tally += match &self.weights {
            Some(weights) => weights.get(&member).copied().unwrap_or(0),
            None => 1,
        };
        self.tally >= self.quorum
    }

    pub fn reached(&self) -> bool {
        self.tally >= self.quorum
    }
}

// ---------------------------------------------------------------------------
// Verified history cache (one shared cache, as in Python)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct HistoryCache {
    trusted: Option<std::sync::Arc<Json>>,
    pub full_replays: u64,
    pub incremental_blocks: u64,
}

impl HistoryCache {
    pub fn verify(&mut self, received: &Json) -> Result<bool, Reject> {
        let genesis_hash = received
            .get("genesis")
            .and_then(|g| get_str(g, "hash"))
            .unwrap_or("")
            .to_string();
        let cached_hash = self
            .trusted
            .as_ref()
            .and_then(|c| c.get("genesis"))
            .and_then(|g| get_str(g, "hash"))
            .map(|s| s.to_string());
        if self.trusted.is_none() || cached_hash.as_deref() != Some(genesis_hash.as_str()) {
            crate::exec::verify_chain(received)?;
            self.trusted = Some(std::sync::Arc::new(received.clone()));
            self.full_replays += 1;
            return Ok(true);
        }
        let cached = self.trusted.clone().unwrap();
        if received.get("genesis") != cached.get("genesis")
            || received.get("origin") != cached.get("origin")
            || received.get("total_supply") != cached.get("total_supply")
        {
            return Err(reject("trusted history identity mismatch"));
        }
        let old = cached
            .get("blocks")
            .and_then(|b| b.as_list())
            .cloned()
            .unwrap_or_default();
        let new = match received.get("blocks").and_then(|b| b.as_list()) {
            Some(new) if new.len() >= old.len() && new[..old.len()] == old[..] => new.clone(),
            _ => return Err(reject("rollback or historical block mutation/fork")),
        };
        if received.get("state").and_then(|s| s.as_map()).is_none() {
            return Err(reject("missing final state"));
        }
        let mut work = BTreeMap::new();
        work.insert("genesis".into(), cached.get("genesis").cloned().unwrap_or(Json::Null));
        work.insert("origin".into(), cached.get("origin").cloned().unwrap_or(Json::Null));
        work.insert(
            "total_supply".into(),
            cached.get("total_supply").cloned().unwrap_or(Json::Null),
        );
        work.insert("state".into(), cached.get("state").cloned().unwrap_or(Json::Null));
        work.insert("blocks".into(), Json::List(old.clone()));
        let mut work = Json::Object(work);
        let mut added = 0u64;
        for block in &new[old.len()..] {
            crate::exec::commit(&mut work, block)?;
            added += 1;
        }
        if work.get("state") != received.get("state") {
            return Err(reject("reported final state differs from verified transition"));
        }
        self.trusted = Some(std::sync::Arc::new(work));
        self.incremental_blocks += added;
        Ok(true)
    }

    pub fn synchronize(&mut self, client: &PeerClient, port: u16) -> Result<std::sync::Arc<Json>, Reject> {
        let summary = client.get_json(port, "/chain/summary");
        self.synchronize_with_summary(client, port, summary)
    }

    /// v1.7.8 (fix 2): `synchronize` with the peer's `/chain/summary`
    /// already fetched (the coordinator fetches all peers' summaries
    /// concurrently); every check below is unchanged.
    pub fn synchronize_with_summary(
        &mut self,
        client: &PeerClient,
        port: u16,
        summary: Result<Json, Reject>,
    ) -> Result<std::sync::Arc<Json>, Reject> {
        let summary = summary?;
        if !summary.key_set_eq(&[
            "genesis",
            "origin",
            "total_supply",
            "height",
            "latest_hash",
            "state",
        ]) {
            return Err(reject("invalid summary shape"));
        }
        let height = match get_int(&summary, "height") {
            Some(h) if (0..=10_000_000).contains(&h) => h,
            _ => return Err(reject("invalid announced chain height")),
        };
        let summary_genesis_hash = summary
            .get("genesis")
            .and_then(|g| get_str(g, "hash"))
            .unwrap_or("")
            .to_string();
        let cached_genesis_hash = self
            .trusted
            .as_ref()
            .and_then(|c| c.get("genesis"))
            .and_then(|g| get_str(g, "hash"))
            .map(|s| s.to_string());
        // Fast path: the peer announces exactly the trusted tip.  Verify
        // the announcement against the trusted chain WITHOUT cloning it
        // (the Python cache shares references the same way).
        if let Some(cached) = &self.trusted {
            if cached_genesis_hash.as_deref() == Some(summary_genesis_hash.as_str())
                && height == chain_height(cached)
                && summary.get("genesis") == cached.get("genesis")
                && summary.get("origin") == cached.get("origin")
                && summary.get("total_supply") == cached.get("total_supply")
            {
                if chain_tip(cached) != get_str(&summary, "latest_hash").unwrap_or("")
                    || cached.get("state") != summary.get("state")
                {
                    return Err(reject("head/claimed state inconsistent with verified history"));
                }
                return Ok(cached.clone());
            }
        }
        let mut reinitializing = false;
        let mut work;
        // v1.7.8 (fix 1): when the trusted chain is extended in place
        // (no full copy), remember how to restore it exactly if the
        // extension fails, so a failed sync leaves the cache identical
        // to what it was before (same contract as the old copy-based
        // code, where the cache was never touched on error).
        let mut rollback: Option<(usize, Json)> = None;
        if self.trusted.is_none()
            || cached_genesis_hash.as_deref() != Some(summary_genesis_hash.as_str())
        {
            let origin = summary.get("origin").cloned().unwrap_or(Json::Null);
            if !origin.key_set_eq(&["initial_address", "supply"])
                || origin.get("supply") != summary.get("total_supply")
            {
                return Err(reject("invalid genesis origin"));
            }
            let validators = validator_set(&summary);
            let native_symbol = summary
                .get("genesis")
                .and_then(|g| g.get("native_symbol"))
                .and_then(|v| v.as_str());
            let tx_format = summary
                .get("genesis")
                .and_then(|g| g.get("tx_format"))
                .and_then(|v| v.as_str());
            let evm_mode = summary
                .get("genesis")
                .and_then(|g| g.get("evm_mode"))
                .and_then(|v| v.as_str());
            let forte_resources = summary
                .get("genesis")
                .and_then(|g| g.get("forte_resources"))
                .and_then(|v| v.as_str());
            let ecdsa_mode = summary
                .get("genesis")
                .and_then(|g| g.get("ecdsa_mode"))
                .and_then(|v| v.as_str());
            let mut built = core::make_genesis_ext(
                get_str(&origin, "initial_address").unwrap_or(""),
                &validators,
                get_int(&summary, "total_supply").unwrap_or(0),
                native_symbol,
                tx_format,
                evm_mode,
                forte_resources,
                ecdsa_mode,
            )?;
            if built.get("genesis") != summary.get("genesis") {
                return Err(reject("untrusted genesis commitment"));
            }
            set_key(&mut built, "origin", origin);
            work = built;
            reinitializing = true;
        } else {
            {
                let cached = self.trusted.as_ref().unwrap();
                if summary.get("genesis") != cached.get("genesis")
                    || summary.get("origin") != cached.get("origin")
                    || summary.get("total_supply") != cached.get("total_supply")
                    || height < chain_height(cached)
                {
                    return Err(reject("cached chain identity/height mismatch"));
                }
            }
            // v1.7.8 (fix 1): take the trusted chain by value instead of
            // deep-copying every block (O(chain length) per sync).  If
            // another holder still shares it, fall back to the copy.
            let cached = self.trusted.take().unwrap();
            let mut owned = std::sync::Arc::try_unwrap(cached).unwrap_or_else(|a| (*a).clone());
            // Same key set the old rebuilt `work` map had.
            if let Some(map) = owned.as_map_mut() {
                map.retain(|k, _| {
                    matches!(k.as_str(), "genesis" | "origin" | "total_supply" | "state" | "blocks")
                });
                for key in ["genesis", "origin", "total_supply", "state"] {
                    map.entry(key.to_string()).or_insert(Json::Null);
                }
                map.entry("blocks".to_string()).or_insert(Json::List(vec![]));
            }
            rollback = Some((
                chain_height(&owned) as usize,
                owned.get("state").cloned().unwrap_or(Json::Null),
            ));
            work = owned;
        }
        let starting = chain_height(&work);
        let extended = (|| -> Result<(), Reject> {
            while chain_height(&work) < height {
                let start = chain_height(&work);
                let page = std::cmp::min(8, height - start);
                let path = format!("/chain/blocks/{start}/{page}");
                let response = client.get_json(port, &path)?;
                let blocks = response.get("blocks").and_then(|b| b.as_list());
                let valid = response.key_set_eq(&["from", "blocks"])
                    && get_int(&response, "from") == Some(start)
                    && blocks
                        .map(|b| !b.is_empty() && (b.len() as i128) <= page)
                        .unwrap_or(false);
                if !valid {
                    return Err(reject("missing/malformed historical page"));
                }
                for block in blocks.unwrap() {
                    crate::exec::commit(&mut work, block)?;
                }
            }
            if chain_tip(&work) != get_str(&summary, "latest_hash").unwrap_or("")
                || work.get("state") != summary.get("state")
            {
                return Err(reject("head/claimed state inconsistent with verified history"));
            }
            Ok(())
        })();
        if let Err(exc) = extended {
            if let Some((length, state)) = rollback {
                truncate_chain(&mut work, length, state);
                self.trusted = Some(std::sync::Arc::new(work));
            }
            return Err(exc);
        }
        let snapshot = std::sync::Arc::new(work);
        self.trusted = Some(snapshot.clone());
        self.incremental_blocks += (height - starting) as u64;
        if reinitializing {
            self.full_replays += 1;
        }
        Ok(snapshot)
    }
}

// ---------------------------------------------------------------------------
// Coordinator
// ---------------------------------------------------------------------------

/// Port-addressed JSON client over the pooled HTTP(S) transport:
/// mirrors `network.request` (canonical JSON; the response cap is
/// MAX_CHAIN_SYNC, Python's request() default).
#[derive(Clone)]
pub struct PeerClient {
    client: std::sync::Arc<Client>,
    targets: std::sync::Arc<std::collections::HashMap<u16, String>>,
}

impl PeerClient {
    pub fn get_json(&self, port: u16, path: &str) -> Result<Json, Reject> {
        let host = self
            .targets
            .get(&port)
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string());
        self.client
            .request(&host, port, path, None, crate::http::MAX_CHAIN_SYNC)
    }

    /// GET with the sync-sized response cap (for /chain).
    pub fn get_json_large(&self, port: u16, path: &str) -> Result<Json, Reject> {
        let host = self
            .targets
            .get(&port)
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string());
        self.client
            .request(&host, port, path, None, crate::http::MAX_CHAIN_SYNC)
    }

    pub fn post_json(&self, port: u16, path: &str, value: &Json) -> Result<Json, Reject> {
        let host = self
            .targets
            .get(&port)
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string());
        self.client.request(
            &host,
            port,
            path,
            Some(&value.canonical()),
            crate::http::MAX_CHAIN_SYNC,
        )
    }

    /// POST a body that is already in canonical form. The wire bytes
    /// are exactly what `post_json` would send for the value these
    /// bytes were canonicalized from; this exists so a fan-out can
    /// canonicalize a large request once instead of once per target.
    pub fn post_bytes(&self, port: u16, path: &str, body: &[u8]) -> Result<Json, Reject> {
        let host = self
            .targets
            .get(&port)
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string());
        self.client
            .request(&host, port, path, Some(body), crate::http::MAX_CHAIN_SYNC)
    }
}

pub struct Coordinator {
    pub home: PathBuf,
    pub network: Json,
    pub faucet: Json,
    pub ports: Vec<u16>,
    pub client: PeerClient,
    history: HistoryCache,
    /// v1.7.8 (fix 3): the next block's proposal, prepared while the
    /// previous block's commit was being delivered: (canonical bytes of
    /// the next batch, the chain it was built on, the proposal).
    prepared_next: Option<(Vec<u8>, std::sync::Arc<Json>, Json)>,
    /// v1.7.8 (fix 6): /commit deliveries still in flight after an
    /// early quorum return: (receiver, expected hash, outstanding count).
    inflight_commits: Vec<(std::sync::mpsc::Receiver<(u16, Result<Json, Reject>)>, String, usize)>,
    /// v1.7.8 (fix 6): late deliveries observed so far (ok, failed).
    pub late_commits: (u64, u64),
}

/// v1.7.8 (fix 3): supplies the next batch while the current block's
/// commit is in flight (returns None when there is no next batch).
pub type NextBatch<'a> = &'a mut dyn FnMut() -> Option<Vec<Json>>;

/// Post `request` to `path` on every port concurrently; results arrive
/// in completion order over the returned receiver.
fn fan_out(
    client: &PeerClient,
    ports: &[u16],
    path: &str,
    request: &Json,
) -> std::sync::mpsc::Receiver<(u16, Result<Json, Reject>)> {
    // The request is identical for every target, so canonicalize it
    // once here and share the bytes: previously each spawned post
    // re-serialized the full (block-sized) request value. Canonical
    // form is a pure function of the value, so every target receives
    // exactly the bytes post_json would have produced for it.
    let bytes: std::sync::Arc<Vec<u8>> = std::sync::Arc::new(request.canonical());
    let (tx, rx) = std::sync::mpsc::channel();
    for port in ports {
        let client = client.clone();
        let path = path.to_string();
        let bytes = bytes.clone();
        let port = *port;
        let tx = tx.clone();
        std::thread::spawn(move || {
            let result = client.post_bytes(port, &path, bytes.as_slice());
            let _ = tx.send((port, result));
        });
    }
    rx
}

/// v1.7.8 (fix 6): when true, published BFT attempts return once a
/// quorum of validators acknowledged the commit (see `resume_with`).
/// Implemented and measured, but REVERTED (false) in the v1.7.8
/// release: in two interleaved A/B runs it was neutral at 40 tx and
/// slower at 70 tx sustained (the next block's sync waits for the slow
/// validator's pooled connection anyway).  With false, receipts and
/// commit semantics are exactly v1.7.7's (wait for every validator).
const EARLY_QUORUM_RETURN: bool = false;

/// v1.7.8 (fix 6): a coordinator never drops /commit deliveries that
/// are still in flight (a short-lived CLI process would otherwise kill
/// them on exit); bounded wait.
impl Drop for Coordinator {
    fn drop(&mut self) {
        if !self.inflight_commits.is_empty() {
            self.settle_commits(Some(std::time::Duration::from_secs(30)));
        }
    }
}

pub struct RoundFailure(pub Reject);

pub type Timings = BTreeMap<String, f64>;

impl Coordinator {
    pub fn open(home: &Path) -> Result<Coordinator, Reject> {
        let network = sjson::load_file(&home.join("network.json"))?;
        let faucet = wallet::load_wallet(&home.join("wallets").join("faucet.json"))?;
        let count = get_int(&network, "validator_count").unwrap_or(0);
        let base_port = get_int(&network, "base_port").unwrap_or(0);
        let hosts = network
            .get("peer_hosts")
            .and_then(|h| h.as_list())
            .cloned()
            .unwrap_or_default();
        let mtls = get_str(&network, "transport") == Some("mtls");
        let tls = if mtls {
            Some(crate::tls::client_config(home)?)
        } else {
            None
        };
        let mut ports = Vec::new();
        let mut targets = std::collections::HashMap::new();
        for i in 0..count {
            let port = (base_port + i) as u16;
            ports.push(port);
            let host = hosts
                .get(i as usize)
                .and_then(|h| h.as_str())
                .unwrap_or("127.0.0.1")
                .to_string();
            targets.insert(port, host);
        }
        Ok(Coordinator {
            home: home.to_path_buf(),
            network,
            faucet,
            ports,
            client: PeerClient {
                client: std::sync::Arc::new(Client::new(tls)),
                targets: std::sync::Arc::new(targets),
            },
            history: HistoryCache::default(),
            prepared_next: None,
            inflight_commits: Vec::new(),
            late_commits: (0, 0),
        })
    }

    pub fn genesis_hash(&self) -> String {
        get_str(&self.network, "genesis_hash").unwrap_or("").to_string()
    }

    fn pending_path(&self) -> PathBuf {
        self.home.join("pending.json")
    }

    /// Verify one peer's announced history with a FRESH cache (full
    /// replay) — used by the bench's end-of-run head verification.
    pub fn verify_peer_independent(&self, port: u16) -> Result<std::sync::Arc<Json>, Reject> {
        let mut cache = HistoryCache::default();
        cache.synchronize(&self.client, port)
    }

    /// The longest verified peer chain (used by the CLI helpers).
    pub fn verified_chain(&mut self) -> Result<Json, Reject> {
        Ok((*self.best_peer_chain()?).clone())
    }

    fn best_peer_chain(&mut self) -> Result<std::sync::Arc<Json>, Reject> {
        let mut chain: Option<std::sync::Arc<Json>> = None;
        let mut errors: Vec<String> = Vec::new();
        // v1.7.8 (fix 2): fetch every peer's summary concurrently, then
        // verify them one by one exactly as before (previously the four
        // ~450 KB summary GETs ran back to back).
        let ports = self.ports.clone();
        let summaries: Vec<Result<Json, Reject>> = {
            let client = &self.client;
            std::thread::scope(|scope| {
                let handles: Vec<_> = ports
                    .iter()
                    .map(|&port| scope.spawn(move || client.get_json(port, "/chain/summary")))
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_else(|_| Err(reject("summary fetch failed"))))
                    .collect()
            })
        };
        for (port, summary) in ports.into_iter().zip(summaries) {
            match self.history.synchronize_with_summary(&self.client, port, summary) {
                Ok(candidate) => {
                    if candidate
                        .get("genesis")
                        .and_then(|g| get_str(g, "hash"))
                        .unwrap_or("")
                        != self.genesis_hash()
                    {
                        errors.push(format!("{port}: untrusted proposal chain"));
                        continue;
                    }
                    match &chain {
                        None => chain = Some(candidate),
                        Some(current) => {
                            if chain_height(&candidate) > chain_height(current) {
                                chain = Some(candidate);
                            } else if chain_height(&candidate) == chain_height(current)
                                && (chain_tip(&candidate) != chain_tip(current)
                                    || candidate.get("state") != current.get("state"))
                            {
                                // Python compares the full block lists;
                                // the tip hash binds the whole history
                                // through parent hashes, so tip + state
                                // equality is the same check.
                                return Err(reject(
                                    "conflicting certified BFT chain at same height",
                                ));
                            }
                        }
                    }
                }
                Err(exc) => errors.push(format!("{port}: {}", exc.0)),
            }
        }
        chain.ok_or_else(|| {
            Reject::new(format!(
                "no trusted validator chain available: {}",
                errors.join("; ").chars().take(240).collect::<String>()
            ))
        })
    }

    pub fn resume(&mut self) -> Result<Json, Reject> {
        self.resume_with(None, false, &mut || {})
    }

    /// v1.7.8 (fix 6): collect the outcome of /commit deliveries that
    /// were still in flight when an earlier block returned at quorum.
    /// `wait` = None polls without blocking; Some(d) waits up to `d`.
    pub fn settle_commits(&mut self, wait: Option<std::time::Duration>) {
        let deadline = wait.map(|d| Instant::now() + d);
        let mut still = Vec::new();
        for (rx, hash, mut outstanding) in std::mem::take(&mut self.inflight_commits) {
            while outstanding > 0 {
                use std::sync::mpsc::{RecvTimeoutError, TryRecvError};
                let got = match deadline {
                    None => match rx.try_recv() {
                        Ok(v) => Ok(v),
                        Err(TryRecvError::Empty) => Err(false),
                        Err(TryRecvError::Disconnected) => Err(true),
                    },
                    Some(deadline) => {
                        let left = deadline.saturating_duration_since(Instant::now());
                        match rx.recv_timeout(left) {
                            Ok(v) => Ok(v),
                            Err(RecvTimeoutError::Timeout) => Err(false),
                            Err(RecvTimeoutError::Disconnected) => Err(true),
                        }
                    }
                };
                let (_port, result) = match got {
                    Ok(v) => v,
                    Err(disconnected) => {
                        if disconnected {
                            self.late_commits.1 += outstanding as u64;
                            outstanding = 0;
                        }
                        break;
                    }
                };
                outstanding -= 1;
                match result {
                    Ok(r) if get_str(&r, "latest_hash") == Some(hash.as_str()) => self.late_commits.0 += 1,
                    _ => self.late_commits.1 += 1,
                }
            }
            if outstanding > 0 {
                if wait.is_some() {
                    self.late_commits.1 += outstanding as u64;
                } else {
                    still.push((rx, hash, outstanding));
                }
            }
        }
        self.inflight_commits = still;
    }

    /// `resume`, running `during` while the /commit fan-out is in
    /// flight (v1.7.8 fix 3; `during` never touches node state).
    ///
    /// v1.7.8 (fix 4, REVERTED in release: callers pass None): `journalled` is the pending record that was just
    /// written to pending.json by `journal`; using it avoids re-reading
    /// and re-parsing the block-sized file.  The disk journal is still
    /// written first and is still what the CLI `resume` reloads.
    ///
    /// v1.7.8 (fix 6): with `early_quorum`, return as soon as a quorum
    /// (2/3+1) of validators acknowledged the commit of exactly this
    /// block.  The remaining /commit deliveries keep running on their
    /// own threads; their ports are listed in `nodes_commit_in_flight`
    /// and `nodes_committed` lists only the acknowledgements received
    /// before returning.  The block is already final (2/3+1 precommit
    /// certificate) before any /commit is sent, so finality is unchanged.
    fn resume_with(
        &mut self,
        journalled: Option<Json>,
        early_quorum: bool,
        during: &mut dyn FnMut(),
    ) -> Result<Json, Reject> {
        let pending_path = self.pending_path();
        if !pending_path.exists() {
            return Err(reject("no pending block to resume"));
        }
        let pending = match journalled {
            Some(pending) => pending,
            None => sjson::load_file(&pending_path)?,
        };
        if get_str(&pending, "genesis_hash") != Some(self.genesis_hash().as_str()) {
            return Err(reject("pending genesis mismatch"));
        }
        let block = pending.get("block").cloned().unwrap_or(Json::Null);
        let mut good: Vec<Json> = Vec::new();
        let mut errors: Vec<Json> = Vec::new();
        let quorum = core::min_quorum(
            get_int(&self.network, "validator_count").unwrap_or(0) as usize,
        );
        self.settle_commits(None);
        let rx = fan_out(&self.client, &self.ports.clone(), "/commit", &pending);
        drop(pending);
        during();
        let mut answered_ports: Vec<u16> = Vec::new();
        let mut answered = 0usize;
        while answered < self.ports.len() {
            if early_quorum && quorum > 0 && good.len() >= quorum {
                break;
            }
            let Ok((port, result)) = rx.recv() else { break };
            answered += 1;
            answered_ports.push(port);
            match result {
                Ok(result) => {
                    if get_str(&result, "latest_hash") == get_str(&block, "hash") {
                        good.push(Json::Int(port as i128));
                    } else {
                        errors.push(Json::Str(format!("node {port}: unexpected commit hash")));
                    }
                }
                Err(exc) => errors.push(Json::Str(format!("node {port}: {}", exc.0))),
            }
        }
        let quorum_committed = good.len() >= quorum;
        if answered < self.ports.len() {
            self.inflight_commits.push((
                rx,
                get_str(&block, "hash").unwrap_or("").to_string(),
                self.ports.len() - answered,
            ));
        }
        let in_flight: Vec<Json> = self
            .ports
            .iter()
            .filter(|p| !answered_ports.contains(p))
            .map(|p| Json::Int(*p as i128))
            .collect();
        if quorum_committed {
            let _ = std::fs::remove_file(&pending_path);
        }
        let mut out = BTreeMap::new();
        out.insert("height".into(), Json::Int(get_int(&block, "height").unwrap_or(0)));
        out.insert(
            "hash".into(),
            Json::Str(get_str(&block, "hash").unwrap_or("").to_string()),
        );
        out.insert(
            "vote_count".into(),
            Json::Int(match block.get("certificate") {
                Some(Json::List(votes)) => votes.len() as i128,
                Some(Json::Object(map)) => map.len() as i128,
                _ => 0,
            }),
        );
        out.insert("nodes_committed".into(), Json::List(good));
        out.insert("quorum_committed".into(), Json::Bool(quorum_committed));
        out.insert(
            "pending_recovery".into(),
            Json::Bool(pending_path.exists()),
        );
        out.insert("errors".into(), Json::List(errors));
        if early_quorum {
            out.insert("nodes_commit_in_flight".into(), Json::List(in_flight));
        }
        Ok(Json::Object(out))
    }

    fn journal(&self, block: &Json) -> Result<Json, Reject> {
        let mut pending = BTreeMap::new();
        pending.insert("genesis_hash".into(), Json::Str(self.genesis_hash()));
        pending.insert("block".into(), block.clone());
        let pending = Json::Object(pending);
        sjson::save_file(&self.pending_path(), &pending, true)?;
        Ok(pending)
    }

    // -- single-round finalize -------------------------------------------------

    pub fn finalize(&mut self, txs: &[Json]) -> Result<Json, Reject> {
        if txs.is_empty() || txs.len() > 100 {
            return Err(reject("batch must contain 1..100 signed transactions"));
        }
        let chain = self.client.get_json(self.ports[0], "/chain")?;
        if chain
            .get("genesis")
            .and_then(|g| get_str(g, "hash"))
            .unwrap_or("")
            != self.genesis_hash()
        {
            return Err(reject("untrusted chain from proposer"));
        }
        crate::exec::verify_chain(&chain).map_err(|_| reject("untrusted chain from proposer"))?;
        if self.pending_path().exists() {
            return Err(reject("pending commit exists; use 'resume' before next send"));
        }
        let (proposal, _) = crate::exec::proposal(&chain, txs)?;
        let faucet_address = crypto::address(
            get_str(&self.faucet, "algorithm").unwrap_or(""),
            get_str(&self.faucet, "public_key").unwrap_or(""),
        )
        .unwrap_or_default();
        if faucet_address
            != chain
                .get("origin")
                .and_then(|o| get_str(o, "initial_address"))
                .unwrap_or("")
        {
            return Err(reject("local coordinator key does not match trusted genesis"));
        }
        let mut signed = BTreeMap::new();
        signed.insert("genesis_hash".into(), Json::Str(self.genesis_hash()));
        signed.insert("proposal".into(), proposal.clone());
        let mut payload = DOMAIN_PROPOSAL.to_vec();
        payload.extend_from_slice(&Json::Object(signed).canonical());
        let signature = sign_with(&self.faucet, &payload)?;
        let mut request = BTreeMap::new();
        request.insert("genesis_hash".into(), Json::Str(self.genesis_hash()));
        request.insert("proposal".into(), proposal.clone());
        request.insert("proposer_auth".into(), auth_json(&self.faucet, signature));
        let request = Json::Object(request);
        let members: BTreeSet<(String, String)> = validator_set(&chain)
            .iter()
            .map(|v| {
                (
                    get_str(v, "algorithm").unwrap_or("").to_string(),
                    get_str(v, "public_key").unwrap_or("").to_string(),
                )
            })
            .collect();
        let mut votes: Vec<Json> = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        let mut errors: Vec<String> = Vec::new();
        let mut vote_data = DOMAIN_VOTE.to_vec();
        vote_data.extend_from_slice(get_str(&proposal, "hash").unwrap_or("").as_bytes());
        let rx = fan_out(&self.client, &self.ports.clone(), "/vote", &request);
        let mut answered = 0usize;
        while answered < self.ports.len() {
            let Ok((port, result)) = rx.recv() else { break };
            answered += 1;
            match result {
                Ok(vote) => {
                    let key = (
                        get_str(&vote, "algorithm").unwrap_or("").to_string(),
                        get_str(&vote, "public_key").unwrap_or("").to_string(),
                    );
                    if !members.contains(&key) || seen.contains(&key) {
                        errors.push(format!(
                            "node {port}: unexpected or duplicated validator response"
                        ));
                        continue;
                    }
                    if !verify(
                        &key.0,
                        &key.1,
                        &vote_data,
                        get_str(&vote, "signature").unwrap_or(""),
                    ) {
                        errors.push(format!("node {port}: invalid validator signature from node"));
                        continue;
                    }
                    seen.insert(key);
                    votes.push(vote);
                }
                Err(exc) => errors.push(format!("node {port}: {}", exc.0)),
            }
        }
        let weights = core::consensus_weights(&chain);
        match &weights {
            Some(weights) => {
                let total: i128 = members
                    .iter()
                    .map(|m| weights.get(m).copied().unwrap_or(0))
                    .sum();
                let got: i128 = votes
                    .iter()
                    .map(|v| {
                        let key = (
                            get_str(v, "algorithm").unwrap_or("").to_string(),
                            get_str(v, "public_key").unwrap_or("").to_string(),
                        );
                        weights.get(&key).copied().unwrap_or(0)
                    })
                    .sum();
                let quorum = fortress_core::staking::weighted_quorum(total)?;
                if got < quorum {
                    return Err(Reject::new(format!(
                        "only {got}/{quorum} weighted validator votes (of total weight {total}); {}",
                        errors.join("; ").chars().take(300).collect::<String>()
                    )));
                }
            }
            None => {
                let quorum = core::min_quorum(members.len());
                if votes.len() < quorum {
                    return Err(Reject::new(format!(
                        "only {}/{} validator votes; {}",
                        votes.len(),
                        quorum,
                        errors.join("; ").chars().take(300).collect::<String>()
                    )));
                }
            }
        }
        let mut block = proposal.as_map().cloned().unwrap_or_default();
        block.insert("certificate".into(), Json::List(votes));
        let block = Json::Object(block);
        let mut expected = chain.clone();
        crate::exec::commit(&mut expected, &block)?;
        self.journal(&block)?;
        self.resume()
    }

    // -- BFT finalize ------------------------------------------------------------

    pub fn gather_timeouts(&mut self, chain: &Json, round: i128) -> Result<Vec<Json>, Reject> {
        let mut signed = BTreeMap::new();
        signed.insert("genesis_hash".into(), Json::Str(self.genesis_hash()));
        signed.insert("height".into(), Json::Int(chain_height(chain) + 1));
        signed.insert("round".into(), Json::Int(round));
        let mut payload = BFT_TIMEOUT_TRIGGER_DOMAIN.to_vec();
        payload.extend_from_slice(&Json::Object(signed.clone()).canonical());
        let signature = sign_with(&self.faucet, &payload)?;
        let mut request = signed;
        request.insert("request_auth".into(), auth_json(&self.faucet, signature));
        let request = Json::Object(request);
        let validators = validator_set(chain);
        let weights = core::consensus_weights(chain);
        let mut accumulator = VoteAccumulator::new(
            &validators,
            &self.genesis_hash(),
            chain_height(chain) + 1,
            round,
            "timeout",
            &"0".repeat(64),
            weights.as_ref(),
        )?;
        let rx = fan_out(&self.client, &self.ports.clone(), "/bft/timeout", &request);
        let mut answered = 0usize;
        while answered < self.ports.len() {
            let Ok((_port, result)) = rx.recv() else { break };
            answered += 1;
            if let Ok(vote) = result {
                if accumulator.add(&vote) {
                    break;
                }
            }
        }
        if !accumulator.reached() {
            return Err(Reject::new(format!(
                "timeout quorum not reached for round {round}: {}",
                accumulator
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "no votes".to_string())
            )));
        }
        Ok(accumulator.votes)
    }

    #[allow(clippy::too_many_arguments)]
    fn gather_votes(
        &mut self,
        path: &str,
        request: &Json,
        validators: &[Json],
        height: i128,
        round: i128,
        phase: &str,
        block_hash: &str,
        weights: Option<&Weights>,
        seed: Option<&Json>,
        skip: Option<u16>,
    ) -> Result<Vec<Json>, RoundFailure> {
        let mut accumulator = VoteAccumulator::new(
            validators,
            &self.genesis_hash(),
            height,
            round,
            phase,
            block_hash,
            weights,
        )
        .map_err(RoundFailure)?;
        if let Some(vote) = seed {
            if accumulator.add(vote) {
                return Ok(accumulator.votes);
            }
        }
        let targets: Vec<u16> = self
            .ports
            .iter()
            .copied()
            .filter(|port| Some(*port) != skip)
            .collect();
        let rx = fan_out(&self.client, &targets, path, request);
        let mut answered = 0usize;
        while answered < targets.len() {
            let Ok((_port, result)) = rx.recv() else { break };
            answered += 1;
            if let Ok(vote) = result {
                if accumulator.add(&vote) {
                    break;
                }
            }
        }
        if !accumulator.reached() {
            return Err(RoundFailure(Reject::new(format!(
                "round {round}: {phase} quorum not reached: {}",
                accumulator
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "no votes".to_string())
            ))));
        }
        Ok(accumulator.votes)
    }

    /// One BFT round attempt. Returns (receipt, checked_chain); with
    /// publish=false the receipt is None and the caller must resume().
    #[allow(clippy::too_many_arguments)]
    fn finalize_bft_attempt(
        &mut self,
        txs: &[Json],
        round: i128,
        timings: &mut Timings,
        publish: bool,
        valid_proof: Option<&Json>,
        prepared: Option<(std::sync::Arc<Json>, Json)>,
        mut next: Option<NextBatch<'_>>,
    ) -> Result<Option<Json>, RoundFailure> {
        if !(0..=1000).contains(&round) {
            return Err(RoundFailure(reject("invalid BFT round")));
        }
        let mut phase_start = Instant::now();
        let (chain, proposal) = match prepared {
            Some((prepared_chain, prepared_proposal)) => {
                // v1.7.8 (fix 3): the peer sync and all its checks still
                // run; the prepared proposal is used only if it was built
                // on exactly the chain the sync just verified.
                let chain = self.best_peer_chain().map_err(RoundFailure)?;
                timings.insert(
                    "verified_peer_sync".to_string(),
                    phase_start.elapsed().as_secs_f64(),
                );
                phase_start = Instant::now();
                let same_base = std::sync::Arc::ptr_eq(&prepared_chain, &chain)
                    || (chain_height(&prepared_chain) == chain_height(&chain)
                        && chain_tip(&prepared_chain) == chain_tip(&chain)
                        && prepared_chain.get("state") == chain.get("state"));
                drop(prepared_chain);
                let proposal = if same_base {
                    prepared_proposal
                } else {
                    crate::exec::proposal(&chain, txs).map_err(RoundFailure)?.0
                };
                (chain, proposal)
            }
            None => {
                let chain = self.best_peer_chain().map_err(RoundFailure)?;
                timings.insert(
                    "verified_peer_sync".to_string(),
                    phase_start.elapsed().as_secs_f64(),
                );
                phase_start = Instant::now();
                let (proposal, _) = crate::exec::proposal(&chain, txs).map_err(RoundFailure)?;
                (chain, proposal)
            }
        };
        let height = get_int(&proposal, "height").unwrap_or(0);
        let proposal_hash = get_str(&proposal, "hash").unwrap_or("").to_string();
        let validators = validator_set(&chain);
        let weights = core::consensus_weights(&chain);
        let leader_idx = bft::leader_index(height, round, validators.len()).map_err(RoundFailure)?;
        let leader_port = self.ports[leader_idx];
        let timeouts = if round > 0 {
            match self.gather_timeouts(&chain, round - 1) {
                Ok(timeouts) => timeouts,
                Err(exc) => {
                    return Err(RoundFailure(Reject::new(format!(
                        "round {round}: timeout certificate unavailable: {}",
                        exc.0
                    ))));
                }
            }
        } else {
            Vec::new()
        };
        let mut signed_request = BTreeMap::new();
        signed_request.insert("genesis_hash".into(), Json::Str(self.genesis_hash()));
        signed_request.insert("proposal".into(), proposal.clone());
        signed_request.insert("round".into(), Json::Int(round));
        signed_request.insert("timeouts".into(), Json::List(timeouts));
        if let Some(proof) = valid_proof {
            signed_request.insert("valid_proof".into(), proof.clone());
        }
        let faucet_address = crypto::address(
            get_str(&self.faucet, "algorithm").unwrap_or(""),
            get_str(&self.faucet, "public_key").unwrap_or(""),
        )
        .unwrap_or_default();
        if faucet_address
            != chain
                .get("origin")
                .and_then(|o| get_str(o, "initial_address"))
                .unwrap_or("")
        {
            return Err(RoundFailure(reject("coordinator genesis identity mismatch")));
        }
        let mut payload = BFT_LEADER_REQUEST_DOMAIN.to_vec();
        payload.extend_from_slice(&Json::Object(signed_request.clone()).canonical());
        let signature = sign_with(&self.faucet, &payload).map_err(RoundFailure)?;
        let mut envelope = signed_request.clone();
        envelope.insert("request_auth".into(), auth_json(&self.faucet, signature));
        let reply = self
            .client
            .post_json(leader_port, "/bft/propose", &Json::Object(envelope))
            .map_err(|exc| {
                RoundFailure(Reject::new(format!(
                    "round {round}: elected leader unavailable: {}",
                    exc.0
                )))
            })?;
        let reply_keys_ok = reply.as_map().map(|m| {
            signed_request.keys().all(|k| m.contains_key(k))
                && m.contains_key("proposer_auth")
                && m.keys().all(|k| {
                    signed_request.contains_key(k)
                        || k == "proposer_auth"
                        || k == "leader_prevote"
                })
        }) == Some(true);
        let signed_part_matches = signed_request
            .iter()
            .all(|(k, v)| reply.get(k) == Some(v));
        if !reply_keys_ok || !signed_part_matches {
            return Err(RoundFailure(Reject::new(format!(
                "round {round}: unexpected BFT leader proposal reply"
            ))));
        }
        let leader_prevote = reply.get("leader_prevote").cloned();
        timings.insert(
            "proposal_and_auth".to_string(),
            phase_start.elapsed().as_secs_f64(),
        );
        phase_start = Instant::now();

        // Leader prevote seed: only used after passing the same checks as
        // any gathered vote (probe accumulator); the leader is then
        // skipped in the fan-out.
        let (seed, skip) = match &leader_prevote {
            Some(vote) => {
                let mut probe = VoteAccumulator::new(
                    &validators,
                    &self.genesis_hash(),
                    height,
                    round,
                    "prevote",
                    &proposal_hash,
                    weights.as_ref(),
                )
                .map_err(RoundFailure)?;
                probe.add(vote);
                if !probe.votes.is_empty() {
                    (Some(vote.clone()), Some(leader_port))
                } else {
                    (None, None)
                }
            }
            None => (None, None),
        };
        let mut prevote_request = signed_request.clone();
        prevote_request.insert(
            "proposer_auth".into(),
            reply.get("proposer_auth").cloned().unwrap_or(Json::Null),
        );
        let prevotes = self.gather_votes(
            "/bft/prevote",
            &Json::Object(prevote_request),
            &validators,
            height,
            round,
            "prevote",
            &proposal_hash,
            weights.as_ref(),
            seed.as_ref(),
            skip,
        )?;
        let mut light = BTreeMap::new();
        light.insert("genesis_hash".into(), Json::Str(self.genesis_hash()));
        light.insert("height".into(), Json::Int(height));
        light.insert("round".into(), Json::Int(round));
        light.insert("block_hash".into(), Json::Str(proposal_hash.clone()));
        light.insert("prevotes".into(), Json::List(prevotes.clone()));
        let precommits = match self.gather_votes(
            "/bft/precommit",
            &Json::Object(light),
            &validators,
            height,
            round,
            "precommit",
            &proposal_hash,
            weights.as_ref(),
            None,
            None,
        ) {
            Ok(votes) => votes,
            Err(_) => {
                let mut full = BTreeMap::new();
                full.insert("genesis_hash".into(), Json::Str(self.genesis_hash()));
                full.insert("proposal".into(), proposal.clone());
                full.insert("round".into(), Json::Int(round));
                full.insert("prevotes".into(), Json::List(prevotes.clone()));
                self.gather_votes(
                    "/bft/precommit",
                    &Json::Object(full),
                    &validators,
                    height,
                    round,
                    "precommit",
                    &proposal_hash,
                    weights.as_ref(),
                    None,
                    None,
                )?
            }
        };
        timings.insert(
            "leader_and_votes".to_string(),
            phase_start.elapsed().as_secs_f64(),
        );
        phase_start = Instant::now();

        let mut certificate = BTreeMap::new();
        certificate.insert("mode".into(), Json::Str("bft-v1".to_string()));
        certificate.insert("round".into(), Json::Int(round));
        certificate.insert("prevotes".into(), Json::List(prevotes));
        certificate.insert("precommits".into(), Json::List(precommits));
        let mut block = proposal.as_map().cloned().unwrap_or_default();
        block.insert("certificate".into(), Json::Object(certificate));
        let block = Json::Object(block);
        // v1.7.8 (fix 1): validate the block on the trusted chain itself
        // instead of on a deep copy of the whole history.  The cache's
        // reference is parked so the Arc becomes unique; exec::commit
        // leaves the chain untouched on error, and on success the block
        // is undone again (exact undo: truncate + previous state) before
        // the chain goes back into the cache, so the cache content is
        // exactly what it was before this attempt.
        let cache_shares = self
            .history
            .trusted
            .as_ref()
            .map(|t| std::sync::Arc::ptr_eq(t, &chain))
            .unwrap_or(false);
        if cache_shares {
            self.history.trusted = None;
        }
        let mut checked = std::sync::Arc::try_unwrap(chain).unwrap_or_else(|a| (*a).clone());
        let base_length = chain_height(&checked) as usize;
        let base_state = checked.get("state").cloned().unwrap_or(Json::Null);
        if let Err(exc) = crate::exec::commit(&mut checked, &block) {
            if cache_shares {
                self.history.trusted = Some(std::sync::Arc::new(checked));
            }
            return Err(RoundFailure(exc));
        }
        // From here `checked` = trusted chain + this locally validated
        // block.  Every exit below either adopts it (quorum commit
        // confirmed, fix 2) or undoes the block and parks the chain back.
        let mut park = Some((checked, base_length, base_state, cache_shares));
        timings.insert(
            "local_block_validation".to_string(),
            phase_start.elapsed().as_secs_f64(),
        );
        phase_start = Instant::now();
        // v1.7.8: fix 4 (in-memory pending) was measured worse in the
        // interleaved A/B and is reverted: resume re-reads pending.json
        // exactly as v1.7.7 did.
        let _journalled = match self.journal(&block) {
            Ok(pending) => pending,
            Err(exc) => {
                self.park_back(park.take());
                return Err(RoundFailure(exc));
            }
        };
        timings.insert(
            "pending_journal_write".to_string(),
            phase_start.elapsed().as_secs_f64(),
        );
        phase_start = Instant::now();
        if !publish {
            self.park_back(park.take());
            return Ok(None);
        }
        // v1.7.8 (fix 3): while the /commit fan-out is in flight, build
        // the next block's proposal on the locally validated chain (pure
        // execution: signature pre-verification + state application on a
        // copy; nothing is sent and no node state changes).  It is used
        // only after this block's quorum commit is confirmed.
        let mut next_prepared: Option<(Vec<Json>, Json)> = None;
        let receipt = {
            let base = &park.as_ref().unwrap().0;
            let mut during = || {
                if let Some(supplier) = next.as_mut() {
                    if let Some(next_txs) = supplier() {
                        if let Ok((p, _)) = crate::exec::proposal(base, &next_txs) {
                            next_prepared = Some((next_txs, p));
                        }
                    }
                }
            };
            self.resume_with(None, EARLY_QUORUM_RETURN, &mut during)
        };
        let mut receipt = match receipt {
            Ok(receipt) => receipt,
            Err(exc) => {
                self.park_back(park.take());
                return Err(RoundFailure(exc));
            }
        };
        // v1.7.8 (fix 2): once a quorum of validators acknowledged the
        // commit of exactly this block, the coordinator's own validated
        // chain (exec::commit incl. the BFT certificate) becomes the
        // trusted history, so the next sync verifies each peer's
        // announced tip/state against it (fast path) instead of
        // re-downloading and re-executing the block it just built.
        if receipt.get("quorum_committed") == Some(&Json::Bool(true)) {
            if let Some((adopted, _, _, _)) = park.take() {
                let adopted = std::sync::Arc::new(adopted);
                if let Some((next_txs, p)) = next_prepared.take() {
                    self.prepared_next =
                        Some((Json::List(next_txs).canonical(), adopted.clone(), p));
                }
                self.history.trusted = Some(adopted);
                self.history.incremental_blocks += 1;
            }
        } else {
            self.park_back(park.take());
        }
        if let Some(map) = receipt.as_map_mut() {
            map.insert("bft_round".into(), Json::Int(round));
            map.insert(
                "consensus".into(),
                Json::Str("two-phase BFT lab".to_string()),
            );
        }
        timings.insert(
            "peer_validation_and_commit".to_string(),
            phase_start.elapsed().as_secs_f64(),
        );
        Ok(Some(receipt))
    }

    /// v1.7.8: undo the locally validated block (exact undo) and put
    /// the chain back into the history cache if it came from there.
    fn park_back(&mut self, parked: Option<(Json, usize, Json, bool)>) {
        if let Some((mut chain, length, state, cache_shares)) = parked {
            if cache_shares {
                truncate_chain(&mut chain, length, state);
                self.history.trusted = Some(std::sync::Arc::new(chain));
            }
        }
    }

    /// v1.7.8 (fix 3): `finalize_bft` for a stream of batches.  Round 0
    /// uses the proposal prepared during the previous block's commit when
    /// it was built for exactly these transactions (on the chain the
    /// sync verifies), and prepares the next batch's proposal while this
    /// block's commit is in flight.  Any failure falls back to the
    /// unchanged `finalize_bft` round loop (fresh proposal, no overlap).
    pub fn finalize_bft_pipelined(
        &mut self,
        txs: &[Json],
        timings: &mut Timings,
        next: Option<NextBatch<'_>>,
    ) -> Result<Json, Reject> {
        if get_str(&self.network, "consensus") != Some("bft-lab") {
            return Err(reject("this devnet is not in BFT-lab mode"));
        }
        if self.pending_path().exists() {
            return Err(reject("port count mismatch or pending commit; resume first"));
        }
        let prepared = match self.prepared_next.take() {
            Some((encoded, chain, proposal)) if encoded == Json::List(txs.to_vec()).canonical() => {
                Some((chain, proposal))
            }
            _ => None,
        };
        match self.finalize_bft_attempt(txs, 0, timings, true, None, prepared, next) {
            Ok(Some(mut receipt)) => {
                if let Some(map) = receipt.as_map_mut() {
                    map.insert("round_attempts".into(), Json::Int(1));
                }
                Ok(receipt)
            }
            Ok(None) => Err(reject("internal: unpublished attempt")),
            Err(RoundFailure(exc)) => {
                self.prepared_next = None;
                let budget = get_int(&self.network, "validator_count").unwrap_or(0);
                if budget < 1 {
                    return Err(exc);
                }
                self.finalize_bft_rounds(txs, timings, None, None, 1)
            }
        }
    }

    pub fn finalize_bft(
        &mut self,
        txs: &[Json],
        timings: &mut Timings,
        max_rounds: Option<i128>,
        valid_proof: Option<&Json>,
    ) -> Result<Json, Reject> {
        if get_str(&self.network, "consensus") != Some("bft-lab") {
            return Err(reject("this devnet is not in BFT-lab mode"));
        }
        if self.pending_path().exists() {
            return Err(reject("port count mismatch or pending commit; resume first"));
        }
        self.finalize_bft_rounds(txs, timings, max_rounds, valid_proof, 0)
    }

    /// The round loop of `finalize_bft`, starting after `start` failed
    /// rounds (v1.7.8: the pipelined path continues at round 1 when its
    /// round-0 attempt failed, exactly as finalize_bft itself would).
    fn finalize_bft_rounds(
        &mut self,
        txs: &[Json],
        timings: &mut Timings,
        max_rounds: Option<i128>,
        valid_proof: Option<&Json>,
        start: i128,
    ) -> Result<Json, Reject> {
        let budget = max_rounds.unwrap_or(get_int(&self.network, "validator_count").unwrap_or(0));
        let mut attempts: i128 = start;
        let mut current: i128 = start;
        loop {
            match self.finalize_bft_attempt(txs, current, timings, true, valid_proof, None, None) {
                Ok(Some(mut receipt)) => {
                    if let Some(map) = receipt.as_map_mut() {
                        map.insert("round_attempts".into(), Json::Int(attempts + 1));
                    }
                    return Ok(receipt);
                }
                Ok(None) => return Err(reject("internal: unpublished attempt")),
                Err(RoundFailure(exc)) => {
                    attempts += 1;
                    if attempts > budget || current >= 1000 {
                        return Err(exc);
                    }
                    current += 1;
                }
            }
        }
    }

    /// Sequential equivalent of Python's pipelined batch: each block is
    /// journalled unpublished, then published via resume() before the
    /// next block's proposal is prepared on the locally checked chain.
    pub fn finalize_bft_batch(
        &mut self,
        batches: &[Vec<Json>],
        timings: &mut Timings,
    ) -> Result<Vec<Json>, Reject> {
        if get_str(&self.network, "consensus") != Some("bft-lab") {
            return Err(reject("this devnet is not in BFT-lab mode"));
        }
        if self.pending_path().exists() {
            return Err(reject("port count mismatch or pending commit; resume first"));
        }
        let mut receipts: Vec<Json> = Vec::new();
        for txs in batches {
            match self.finalize_bft_attempt(txs, 0, timings, false, None, None, None) {
                Ok(None) => {
                    let receipt = self.resume()?;
                    if receipt.get("quorum_committed") != Some(&Json::Bool(true)) {
                        return Err(reject(
                            "pipelined commit lost quorum; batch aborted, use resume",
                        ));
                    }
                    receipts.push(receipt);
                }
                Ok(Some(_)) => return Err(reject("internal: published attempt in batch")),
                Err(RoundFailure(_)) => {
                    let receipt = self.finalize_bft(txs, timings, None, None)?;
                    receipts.push(receipt);
                }
            }
        }
        Ok(receipts)
    }
}
