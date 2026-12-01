//! Port of `fortress.network.Node` + the `serve()` HTTP routing: the
//! validator's proposal/vote/commit/sync handlers with byte-identical
//! wire behaviour (canonical JSON, same Reject messages on the paths
//! honest peers exercise, same durable-write ordering: bft.json /
//! locks.json are persisted BEFORE a signature is returned, the KV
//! store append is a single WAL transaction, locks clear only after a
//! durable commit).

use crate::admission::{self, SenderRateLimiter};
use crate::guard::RequestGuard;
use crate::http::{Handler, Request, Response, MAX_CHAIN_SYNC, MAX_REQUEST};
use crate::sjson::{self, Limits};
use crate::wallet;
use fortress_core::bft;
use fortress_core::core::{self, DOMAIN_PROPOSAL};
use fortress_core::crypto::{self, sign, verify};
use fortress_core::json::{digest, Json};
use fortress_core::store::{self, NodeStore};
use fortress_core::Reject;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const BFT_PROPOSER_DOMAIN: &[u8] = b"FORTRESS/BFT-PROPOSER/V1\0";
pub const BFT_LEADER_REQUEST_DOMAIN: &[u8] = b"FORTRESS/BFT-LEADER-REQUEST/V1\0";
pub const BFT_TIMEOUT_TRIGGER_DOMAIN: &[u8] = b"FORTRESS/BFT-TIMEOUT-TRIGGER/V1\0";

pub fn algorithm_label(algorithm: &str) -> String {
    match algorithm {
        crypto::PQC => "ML-DSA-65 (post-quantum; default for new networks)".to_string(),
        crypto::SLH => "SLH-DSA-SHA2-128s (post-quantum; experimental backup)".to_string(),
        crypto::DEMO => {
            "ed25519-demo (DEMO ONLY -- NOT post-quantum; explicit dev opt-in)".to_string()
        }
        other => other.to_string(),
    }
}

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

fn sub_object<'a>(obj: &'a Json, key: &str) -> Option<&'a std::collections::BTreeMap<String, Json>> {
    obj.get(key).and_then(|v| v.as_map())
}

fn proposal_from(chain: &Json, txs: Option<&Json>) -> Result<(Json, Json), Reject> {
    match txs {
        Some(Json::List(items)) => crate::exec::proposal(chain, items),
        _ => Err(reject("block transaction cap exceeded")),
    }
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64
        && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A locally originated fact the public P2P plane should announce.
/// Produced by the node on local events only (a tx entering the
/// pending pool, a block becoming final locally); consumed by the
/// plane bridge in `crate::p2p`. The plane is a consumer of node
/// events, never a producer of consensus input: nothing here is read
/// by any voting/commit path.
#[derive(Debug, Clone)]
pub enum Announce {
    Tx(Json),
    Block(i128, String),
}

/// Bounded hand-off queue from the node to the P2P plane bridge.
/// Pushes never block: when the queue is full the oldest entries are
/// dropped (announcements are hints; the ledger never depends on
/// them).
#[derive(Debug)]
pub struct AnnounceBus {
    queue: Mutex<std::collections::VecDeque<Announce>>,
}

impl AnnounceBus {
    pub fn new() -> AnnounceBus {
        AnnounceBus {
            queue: Mutex::new(std::collections::VecDeque::new()),
        }
    }

    pub fn push(&self, item: Announce) {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if queue.len() >= 4096 {
            queue.pop_front();
        }
        queue.push_back(item);
    }

    pub fn drain(&self) -> Vec<Announce> {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.drain(..).collect()
    }
}

impl Default for AnnounceBus {
    fn default() -> Self {
        Self::new()
    }
}

/// Cap on the gossip-fed pending pool. The pool is an optimisation
/// (candidate txs for future proposals), never a correctness input:
/// every entry passed full ledger validation at insert time and is
/// re-validated after every commit.
pub const PENDING_CAP: usize = 1024;

pub struct Node {
    pub path: PathBuf,
    pub validator: Json,
    pub chain: Json,
    store: NodeStore,
    locks: Json,
    bft_state: Json,
    pub consensus_mode: String,
    limiter: SenderRateLimiter,
    /// Candidate transactions admitted via /submit (local or via the
    /// P2P plane). Invariant: the pool, applied in order on top of
    /// the current state with `core::apply_tx`, succeeds in full.
    pending: Vec<Json>,
    pending_digests: std::collections::HashSet<String>,
    announce: Option<Arc<AnnounceBus>>,
}

impl Node {
    pub fn new(
        path: &Path,
        trusted_genesis_hash: &str,
        consensus_mode: &str,
    ) -> Result<Node, Reject> {
        if consensus_mode != "single-round" && consensus_mode != "bft-lab" {
            return Err(Reject::new("invalid consensus mode"));
        }
        let validator = wallet::load_wallet(&path.join("validator.json"))?;
        let (chain, store) = store::open_node_chain(path)?;
        crate::exec::verify_chain(&chain)?;
        if chain.get("genesis").and_then(|g| g.as_map()).is_none() {
            return Err(reject("missing genesis"));
        }
        let genesis_hash = chain
            .get("genesis")
            .and_then(|g| get_str(g, "hash"))
            .unwrap_or("")
            .to_string();
        if genesis_hash != trusted_genesis_hash {
            return Err(reject("trusted genesis hash mismatch"));
        }
        let locks = sjson::load_file(&path.join("locks.json"))?;
        let bft_path = path.join("bft.json");
        let mut bft_state = if bft_path.exists() {
            sjson::load_file(&bft_path)?
        } else {
            let mut map = BTreeMap::new();
            map.insert("votes".into(), Json::obj());
            map.insert("locked".into(), Json::obj());
            Json::Object(map)
        };
        if bft_state.get("locked_round").is_none() {
            set_key(&mut bft_state, "locked_round", Json::obj());
        }
        let auth = (
            get_str(&validator, "algorithm").unwrap_or("").to_string(),
            get_str(&validator, "public_key").unwrap_or("").to_string(),
        );
        let members: Vec<(String, String)> = self::validator_set(&chain)
            .iter()
            .filter_map(|v| {
                Some((
                    get_str(v, "algorithm")?.to_string(),
                    get_str(v, "public_key")?.to_string(),
                ))
            })
            .collect();
        if !members.contains(&auth) {
            return Err(reject("validator key not in trusted committee"));
        }
        Ok(Node {
            path: path.to_path_buf(),
            validator,
            chain,
            store,
            locks,
            bft_state,
            consensus_mode: consensus_mode.to_string(),
            limiter: SenderRateLimiter::default_limiter(),
            pending: Vec::new(),
            pending_digests: std::collections::HashSet::new(),
            announce: None,
        })
    }

    /// Attach the public-plane announcement bus (called once by
    /// `serve` before the HTTP server starts). Without a bus the node
    /// behaves exactly as before: announcements are simply not made.
    pub fn set_announce_bus(&mut self, bus: Arc<AnnounceBus>) {
        self.announce = Some(bus);
    }

    fn note_announce(&self, item: Announce) {
        if let Some(bus) = &self.announce {
            bus.push(item);
        }
    }

    // -- pending pool (gossip-fed candidate transactions) -------------------

    /// The pooled candidate transactions, in admission order.

    /// Stage 4 port (Stage 2 lab observability, node-local API like
    /// /pending): the B1 pool state plus the tip's state root and the
    /// nonce map. Before activation `starkx_pool` is null.
    pub fn starkx_state(&self) -> Json {
        let blocks = self.chain.get("blocks").and_then(|b| b.as_list());
        let tip = blocks.and_then(|b| b.last()).cloned().unwrap_or(Json::Null);
        let state = self.chain.get("state").cloned().unwrap_or(Json::Null);
        let mut out = BTreeMap::new();
        out.insert("height".into(), Json::Int(self.height()));
        out.insert(
            "tip_hash".into(),
            tip.get("hash").cloned().unwrap_or(Json::Null),
        );
        out.insert(
            "state_root".into(),
            tip.get("state_root").cloned().unwrap_or(Json::Null),
        );
        out.insert(
            "starkx_pool".into(),
            state.get("starkx_pool").cloned().unwrap_or(Json::Null),
        );
        out.insert(
            "nonces".into(),
            state.get("nonces").cloned().unwrap_or(Json::Null),
        );
        out.insert(
            "balances".into(),
            state.get("balances").cloned().unwrap_or(Json::Null),
        );
        Json::Object(out)
    }

    pub fn pending_txs(&self) -> Json {
        let mut out = BTreeMap::new();
        out.insert("pending".into(), Json::List(self.pending.clone()));
        Json::Object(out)
    }

    /// Admit a candidate transaction to the pending pool. This is the
    /// ONLY way a gossiped tx can influence a future proposal, and it
    /// is deliberately the full validation path, never a shortcut:
    ///
    /// 1. exact-duplicate suppression by canonical digest;
    /// 2. the cheap admission precheck (schema, chain id, sender
    ///    binding, nonce window with progression over the sender's
    ///    pooled txs, balance precheck for the sender's first pooled
    ///    tx, per-sender rate limit);
    /// 3. full ledger validation: the pool plus the candidate is
    ///    replayed with `core::apply_tx` on a scratch copy of the
    ///    current state — signature verification and guardian policy
    ///    included. The candidate enters the pool only if the whole
    ///    sequence applies.
    ///
    /// `evm_raw_transfer` candidates are refused: their admission
    /// precheck is envelope-only, so the pool's full-validation
    /// invariant could not be established cheaply here.
    pub fn submit_tx(&mut self, tx: &Json) -> Result<Json, Reject> {
        if tx.as_map().is_none() {
            return Err(reject("transaction must be an object"));
        }
        // v1.8.0: on flag-on (evm_mode) chains both EVM kinds are pooled and
        // fully validated below with the next block's EVM context. Flag-off
        // chains keep the v1.7.x refusal.
        let evm_chain = match self.chain.get("state") {
            Some(state) => fortress_core::evm_contract::evm_enabled(state)?,
            None => false,
        };
        if !evm_chain && tx.get("kind").and_then(|v| v.as_str()) == Some("evm_raw_transfer") {
            return Err(reject(
                "evm_raw_transfer is not accepted into the pending pool",
            ));
        }
        let tx_digest = digest(tx);
        if self.pending_digests.contains(&tx_digest) {
            let mut out = BTreeMap::new();
            out.insert("accepted".into(), Json::Bool(true));
            out.insert("duplicate".into(), Json::Bool(true));
            out.insert("pending".into(), Json::Int(self.pending.len() as i128));
            return Ok(Json::Object(out));
        }
        if self.pending.len() >= PENDING_CAP {
            return Err(reject("pending pool full"));
        }
        let state = self.chain.get("state").cloned().unwrap_or(Json::Null);
        // Cheap precheck with the sender's pooled nonce progression.
        let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("");
        let mut expected: Option<i128> = None;
        let mut sender_seen = false;
        for pooled in &self.pending {
            if pooled.get("sender").and_then(|v| v.as_str()) == Some(sender) {
                sender_seen = true;
                if let Some(nonce) = pooled.get("nonce").and_then(|v| v.as_int()) {
                    expected = Some(nonce + 1);
                }
            }
        }
        admission::precheck_tx(&state, tx, &self.limiter, expected, !sender_seen)?;
        // Full validation: replay pool + candidate on a scratch state.
        let mut scratch = state;
        let height = self.height() + 1;
        let genesis = self.genesis_hash();
        if evm_chain {
            let mut ctx = fortress_core::evm_contract::EvmBlockCtx::from_chain(&self.chain)?;
            for pooled in &self.pending {
                core::apply_tx_with_ctx(&mut scratch, pooled, height, Some(&genesis), Some(&mut ctx))
                    .map_err(|_| reject("pending pool revalidation failed"))?;
            }
            core::apply_tx_with_ctx(&mut scratch, tx, height, Some(&genesis), Some(&mut ctx))?;
        } else {
            for pooled in &self.pending {
                core::apply_tx(&mut scratch, pooled, height, Some(&genesis))
                    .map_err(|_| reject("pending pool revalidation failed"))?;
            }
            core::apply_tx(&mut scratch, tx, height, Some(&genesis))?;
        }
        self.pending.push(tx.clone());
        self.pending_digests.insert(tx_digest);
        self.note_announce(Announce::Tx(tx.clone()));
        let mut out = BTreeMap::new();
        out.insert("accepted".into(), Json::Bool(true));
        out.insert("pending".into(), Json::Int(self.pending.len() as i128));
        Ok(Json::Object(out))
    }

    /// Re-establish the pool invariant after the chain advanced:
    /// drop transactions included in the committed block, then keep
    /// only the prefix-valid remainder (entries that no longer apply
    /// — e.g. their nonce was consumed by a different tx — are
    /// dropped in order; later entries are re-checked after them).
    fn prune_pending(&mut self, included: &[Json]) {
        if self.pending.is_empty() {
            return;
        }
        if !included.is_empty() {
            let included: std::collections::HashSet<String> =
                included.iter().map(digest).collect();
            self.pending.retain(|tx| !included.contains(&digest(tx)));
        }
        let mut scratch = self.chain.get("state").cloned().unwrap_or(Json::Null);
        let height = self.height() + 1;
        let genesis = self.genesis_hash();
        let mut kept: Vec<Json> = Vec::new();
        for tx in std::mem::take(&mut self.pending) {
            if core::apply_tx(&mut scratch, &tx, height, Some(&genesis)).is_ok() {
                kept.push(tx);
            }
        }
        self.pending_digests = kept.iter().map(digest).collect();
        self.pending = kept;
    }

    pub fn genesis_hash(&self) -> String {
        self.chain
            .get("genesis")
            .and_then(|g| get_str(g, "hash"))
            .unwrap_or("")
            .to_string()
    }

    pub fn height(&self) -> i128 {
        self.chain
            .get("blocks")
            .and_then(|b| b.as_list())
            .map(|b| b.len() as i128)
            .unwrap_or(0)
    }

    fn validator_set(&self) -> Vec<Json> {
        validator_set(&self.chain)
    }

    fn weights(&self) -> Option<fortress_core::staking::Weights> {
        core::consensus_weights(&self.chain)
    }

    fn origin_address(&self) -> String {
        self.chain
            .get("origin")
            .and_then(|o| get_str(o, "initial_address"))
            .unwrap_or("")
            .to_string()
    }

    pub fn status(&self) -> Json {
        let blocks = self.chain.get("blocks").and_then(|b| b.as_list());
        let latest = blocks
            .and_then(|b| b.last())
            .and_then(|b| get_str(b, "hash"))
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.genesis_hash());
        let mut out = BTreeMap::new();
        out.insert(
            "mode".into(),
            Json::Str(if self.consensus_mode == "bft-lab" {
                "two-phase BFT lab (NOT production liveness)".to_string()
            } else {
                "signed quorum devnet (NOT full BFT)".to_string()
            }),
        );
        out.insert("height".into(), Json::Int(self.height()));
        out.insert("genesis_hash".into(), Json::Str(self.genesis_hash()));
        out.insert("latest_hash".into(), Json::Str(latest));
        out.insert(
            "validator_key".into(),
            Json::Str(get_str(&self.validator, "public_key").unwrap_or("").to_string()),
        );
        let algorithm = get_str(&self.validator, "algorithm").unwrap_or("").to_string();
        out.insert("signature_label".into(), Json::Str(algorithm_label(&algorithm)));
        out.insert("algorithm".into(), Json::Str(algorithm));
        out.insert(
            "locked_heights".into(),
            Json::Int(self.locks.as_map().map(|m| m.len() as i128).unwrap_or(0)),
        );
        Json::Object(out)
    }

    // -- single-round voting ------------------------------------------------

    fn verify_proposer_request(&self, data: &Json, trusted_address: &str) -> Result<(), Reject> {
        if !data.key_set_eq(&["genesis_hash", "proposal", "proposer_auth"]) {
            return Err(reject("missing authorized proposal signature"));
        }
        let auth = data.get("proposer_auth").cloned().unwrap_or(Json::Null);
        if !auth.key_set_eq(&["algorithm", "public_key", "signature"]) {
            return Err(reject("invalid proposer authorization"));
        }
        let (alg, pk, sig) = (
            get_str(&auth, "algorithm").unwrap_or(""),
            get_str(&auth, "public_key").unwrap_or(""),
            get_str(&auth, "signature").unwrap_or(""),
        );
        let proposer_address =
            crypto::address(alg, pk).map_err(|_| reject("invalid proposer authorization"))?;
        let mut signed = BTreeMap::new();
        signed.insert(
            "genesis_hash".into(),
            data.get("genesis_hash").cloned().unwrap_or(Json::Null),
        );
        signed.insert("proposal".into(), data.get("proposal").cloned().unwrap_or(Json::Null));
        let mut payload = DOMAIN_PROPOSAL.to_vec();
        payload.extend_from_slice(&Json::Object(signed).canonical());
        let valid = verify(alg, pk, &payload, sig);
        if proposer_address != trusted_address {
            return Err(reject("unauthorized proposer"));
        }
        if !valid {
            return Err(reject("invalid proposal signature"));
        }
        Ok(())
    }

    pub fn vote(&mut self, data: &Json) -> Result<Json, Reject> {
        if self.consensus_mode == "bft-lab" {
            return Err(reject("single-round voting disabled in BFT lab mode"));
        }
        self.verify_proposer_request(data, &self.origin_address())?;
        if get_str(data, "genesis_hash") != Some(self.genesis_hash().as_str()) {
            return Err(reject("wrong genesis"));
        }
        let candidate = data.get("proposal").cloned().unwrap_or(Json::Null);
        if candidate.as_map().is_none() {
            return Err(reject("malformed proposal"));
        }
        let (fresh, _) = proposal_from(&self.chain, candidate.get("transactions"))?;
        if candidate != fresh {
            return Err(reject("invalid proposed block"));
        }
        let height = get_int(&fresh, "height").unwrap_or(0).to_string();
        let fresh_hash = get_str(&fresh, "hash").unwrap_or("").to_string();
        if let Some(locked) = self.locks.get(&height) {
            if get_str(locked, "hash") != Some(fresh_hash.as_str()) {
                return Err(reject(
                    "equivocation: validator already voted for another block at this height",
                ));
            }
            return Ok(locked.get("vote").cloned().unwrap_or(Json::Null));
        }
        let signed = core::sign_vote(&self.validator, &fresh_hash)?;
        let mut locks = self.locks.clone();
        let mut entry = BTreeMap::new();
        entry.insert("hash".into(), Json::Str(fresh_hash));
        entry.insert("vote".into(), signed.clone());
        set_key(&mut locks, &height, Json::Object(entry));
        sjson::save_file(&self.path.join("locks.json"), &locks, false)?;
        self.locks = locks;
        Ok(signed)
    }

    // -- BFT lab --------------------------------------------------------------

    fn sign_bft_once(
        &mut self,
        height: i128,
        round: i128,
        phase: &str,
        hash_: &str,
    ) -> Result<Json, Reject> {
        let key = format!("{height}:{round}:{phase}");
        if let Some(stored) = sub_object(&self.bft_state, "votes")
            .and_then(|votes| votes.get(&key))
            .cloned()
        {
            if get_str(&stored, "hash") != Some(hash_) {
                return Err(reject("BFT equivocation rejected"));
            }
            return Ok(stored.get("vote").cloned().unwrap_or(Json::Null));
        }
        let signed = bft::vote(&self.validator, &self.genesis_hash(), height, round, phase, hash_)?;
        let mut changed = self.bft_state.clone();
        let mut entry = BTreeMap::new();
        entry.insert("hash".into(), Json::Str(hash_.to_string()));
        entry.insert("vote".into(), signed.clone());
        if let Some(votes) = changed
            .get_mut("votes")
            .and_then(|v| v.as_map_mut())
        {
            votes.insert(key, Json::Object(entry));
        }
        sjson::save_file(&self.path.join("bft.json"), &changed, false)?;
        self.bft_state = changed;
        Ok(signed)
    }

    fn check_lock(
        &self,
        height: i128,
        round: i128,
        candidate_hash: Option<&Json>,
        valid_proof: Option<&Json>,
    ) -> Result<(), Reject> {
        let height_key = height.to_string();
        let locked = sub_object(&self.bft_state, "locked")
            .and_then(|locked| locked.get(&height_key))
            .cloned();
        let locked = match locked {
            None => return Ok(()),
            Some(value) => value,
        };
        if Some(&locked) == candidate_hash {
            return Ok(());
        }
        let lock_round = sub_object(&self.bft_state, "locked_round")
            .and_then(|rounds| rounds.get(&height_key))
            .and_then(|v| v.as_int());
        let proof = match (lock_round, valid_proof) {
            (Some(_), Some(proof)) => proof,
            _ => {
                return Err(reject(
                    "locked to a different candidate; safety before liveness",
                ))
            }
        };
        let lock_round = lock_round.unwrap();
        if !proof.key_set_eq(&["round", "prevotes"]) {
            return Err(reject(
                "locked to a different candidate; malformed valid-round proof",
            ));
        }
        let vr = get_int(proof, "round");
        let vr = match vr {
            Some(vr) if lock_round <= vr && vr < round => vr,
            _ => {
                return Err(reject(
                    "locked to a different candidate; valid-round proof out of range",
                ))
            }
        };
        let candidate_str = candidate_hash
            .and_then(|v| v.as_str())
            .unwrap_or("");
        bft::certificate(
            proof.get("prevotes").unwrap_or(&Json::Null),
            &self.validator_set(),
            &self.genesis_hash(),
            height,
            vr,
            "prevote",
            candidate_str,
            self.weights().as_ref(),
        )
    }

    fn verify_bft_request(&self, data: &Json) -> Result<(Json, i128), Reject> {
        if self.consensus_mode != "bft-lab" {
            return Err(reject("BFT voting disabled in single-round mode"));
        }
        let keys_ok = data.as_map().map(|m| {
            ["genesis_hash", "proposal", "round", "timeouts", "proposer_auth"]
                .iter()
                .all(|k| m.contains_key(*k))
                && m.keys().all(|k| {
                    ["genesis_hash", "proposal", "round", "timeouts", "proposer_auth", "valid_proof"]
                        .contains(&k.as_str())
                })
        }) == Some(true);
        if !keys_ok {
            return Err(reject("invalid BFT proposal envelope"));
        }
        if get_str(data, "genesis_hash") != Some(self.genesis_hash().as_str()) {
            return Err(reject("wrong genesis"));
        }
        let p = data.get("proposal").cloned().unwrap_or(Json::Null);
        let r = get_int(data, "round");
        let r = match (r, p.as_map()) {
            (Some(r), Some(_)) if (0..=1000).contains(&r) => r,
            _ => return Err(reject("bad BFT round / proposal")),
        };
        if get_int(&p, "height") != Some(self.height() + 1) {
            return Err(reject("invalid BFT proposal height"));
        }
        let members = self.validator_set();
        let leader_idx = bft::leader_index(get_int(&p, "height").unwrap(), r, members.len())?;
        let leader = members[leader_idx].clone();
        let mut signed = BTreeMap::new();
        for key in ["genesis_hash", "proposal", "round", "timeouts"] {
            signed.insert(key.into(), data.get(key).cloned().unwrap_or(Json::Null));
        }
        if let Some(proof) = data.get("valid_proof") {
            signed.insert("valid_proof".into(), proof.clone());
        }
        let auth = data.get("proposer_auth").cloned().unwrap_or(Json::Null);
        if !auth.key_set_eq(&["algorithm", "public_key", "signature"])
            || (get_str(&auth, "algorithm"), get_str(&auth, "public_key"))
                != (get_str(&leader, "algorithm"), get_str(&leader, "public_key"))
        {
            return Err(reject("not the elected BFT leader"));
        }
        let mut payload = BFT_PROPOSER_DOMAIN.to_vec();
        payload.extend_from_slice(&Json::Object(signed).canonical());
        if !verify(
            get_str(&auth, "algorithm").unwrap_or(""),
            get_str(&auth, "public_key").unwrap_or(""),
            &payload,
            get_str(&auth, "signature").unwrap_or(""),
        ) {
            return Err(reject("invalid BFT leader signature"));
        }
        let timeouts = data.get("timeouts").cloned().unwrap_or(Json::Null);
        if r == 0 {
            if timeouts != Json::List(vec![]) {
                return Err(reject("unexpected timeout certificate in initial round"));
            }
        } else {
            bft::certificate(
                &timeouts,
                &members,
                &self.genesis_hash(),
                get_int(&p, "height").unwrap(),
                r - 1,
                "timeout",
                &"0".repeat(64),
                self.weights().as_ref(),
            )?;
        }
        self.check_lock(
            get_int(&p, "height").unwrap(),
            r,
            p.get("hash"),
            data.get("valid_proof"),
        )?;
        let (fresh, _) = proposal_from(&self.chain, p.get("transactions"))?;
        if p != fresh {
            return Err(reject("invalid BFT candidate"));
        }
        Ok((p, r))
    }

    pub fn bft_propose(&mut self, data: &Json) -> Result<Json, Reject> {
        let keys_ok = self.consensus_mode == "bft-lab"
            && data.as_map().map(|m| {
                ["genesis_hash", "proposal", "round", "timeouts", "request_auth"]
                    .iter()
                    .all(|k| m.contains_key(*k))
                    && m.keys().all(|k| {
                        ["genesis_hash", "proposal", "round", "timeouts", "request_auth", "valid_proof"]
                            .contains(&k.as_str())
                    })
            }) == Some(true);
        if !keys_ok {
            return Err(reject("invalid leader-proposal request"));
        }
        let p = data.get("proposal").cloned().unwrap_or(Json::Null);
        let r = get_int(data, "round");
        let height_ok = get_int(&p, "height") == Some(self.height() + 1);
        let (r, _) = match (r, p.as_map(), height_ok) {
            (Some(r), Some(_), true) if (0..=1000).contains(&r) => (r, ()),
            _ => return Err(reject("invalid leader proposal height/round/genesis")),
        };
        if get_str(data, "genesis_hash") != Some(self.genesis_hash().as_str()) {
            return Err(reject("invalid leader proposal height/round/genesis"));
        }
        let height = get_int(&p, "height").unwrap();
        let members = self.validator_set();
        let elected = members[bft::leader_index(height, r, members.len())?].clone();
        if (get_str(&self.validator, "algorithm"), get_str(&self.validator, "public_key"))
            != (get_str(&elected, "algorithm"), get_str(&elected, "public_key"))
        {
            return Err(reject("this validator is not elected leader"));
        }
        let mut signed_request = BTreeMap::new();
        for key in ["genesis_hash", "proposal", "round", "timeouts"] {
            signed_request.insert(key.into(), data.get(key).cloned().unwrap_or(Json::Null));
        }
        if let Some(proof) = data.get("valid_proof") {
            signed_request.insert("valid_proof".into(), proof.clone());
        }
        // The canonical form of the signed request is needed twice
        // below (leader-request verification and the proposer
        // signature, differing only in domain prefix): compute it
        // once. Canonical form is a pure function of the value, so
        // both payloads are byte-identical to the previous code.
        let signed_canonical = Json::Object(signed_request.clone()).canonical();
        let auth = data.get("request_auth").cloned().unwrap_or(Json::Null);
        let mut payload = BFT_LEADER_REQUEST_DOMAIN.to_vec();
        payload.extend_from_slice(&signed_canonical);
        let auth_ok = auth.key_set_eq(&["algorithm", "public_key", "signature"])
            && crypto::address(
                get_str(&auth, "algorithm").unwrap_or(""),
                get_str(&auth, "public_key").unwrap_or(""),
            )
            .map(|a| a == self.origin_address())
            .unwrap_or(false)
            && verify(
                get_str(&auth, "algorithm").unwrap_or(""),
                get_str(&auth, "public_key").unwrap_or(""),
                &payload,
                get_str(&auth, "signature").unwrap_or(""),
            );
        if !auth_ok {
            return Err(reject("unauthenticated leader request"));
        }
        let timeouts = data.get("timeouts").cloned().unwrap_or(Json::Null);
        if r == 0 {
            if timeouts != Json::List(vec![]) {
                return Err(reject("unexpected initial timeout certificate"));
            }
        } else {
            bft::certificate(
                &timeouts,
                &members,
                &self.genesis_hash(),
                height,
                r - 1,
                "timeout",
                &"0".repeat(64),
                self.weights().as_ref(),
            )?;
        }
        self.check_lock(height, r, p.get("hash"), data.get("valid_proof"))?;
        let (fresh, _) = proposal_from(&self.chain, p.get("transactions"))?;
        if p != fresh {
            return Err(reject("invalid leader candidate"));
        }
        let p_hash = get_str(&p, "hash").unwrap_or("").to_string();
        let key = format!("{height}:{r}");
        if let Some(recorded) = sub_object(&self.bft_state, "proposals")
            .and_then(|proposals| proposals.get(&key))
            .cloned()
        {
            if get_str(&recorded, "hash") != Some(p_hash.as_str()) {
                return Err(reject("leader equivocation rejected"));
            }
            let mut reply = recorded.get("envelope").cloned().unwrap_or(Json::Null);
            let vote_key = format!("{height}:{r}:prevote");
            if let Some(prevote) = sub_object(&self.bft_state, "votes")
                .and_then(|votes| votes.get(&vote_key))
                .cloned()
            {
                if get_str(&prevote, "hash") == Some(p_hash.as_str()) {
                    set_key(
                        &mut reply,
                        "leader_prevote",
                        prevote.get("vote").cloned().unwrap_or(Json::Null),
                    );
                }
            }
            return Ok(reply);
        }
        let mut proposer_payload = BFT_PROPOSER_DOMAIN.to_vec();
        proposer_payload.extend_from_slice(&signed_canonical);
        let signature = sign(
            get_str(&self.validator, "algorithm").unwrap_or(""),
            get_str(&self.validator, "private_key").unwrap_or(""),
            &proposer_payload,
        )?;
        let mut envelope = signed_request.clone();
        let mut proposer_auth = BTreeMap::new();
        proposer_auth.insert(
            "algorithm".into(),
            Json::Str(get_str(&self.validator, "algorithm").unwrap_or("").to_string()),
        );
        proposer_auth.insert(
            "public_key".into(),
            Json::Str(get_str(&self.validator, "public_key").unwrap_or("").to_string()),
        );
        proposer_auth.insert("signature".into(), Json::Str(signature));
        envelope.insert("proposer_auth".into(), Json::Object(proposer_auth));
        let envelope = Json::Object(envelope);
        let mut durable = self.bft_state.clone();
        let mut record = BTreeMap::new();
        record.insert("hash".into(), Json::Str(p_hash.clone()));
        record.insert("envelope".into(), envelope.clone());
        {
            if durable.get("proposals").is_none() {
                set_key(&mut durable, "proposals", Json::obj());
            }
            if let Some(proposals) = durable.get_mut("proposals").and_then(|v| v.as_map_mut()) {
                proposals.insert(key, Json::Object(record));
            }
        }
        let vote_key = format!("{height}:{r}:prevote");
        let existing = sub_object(&durable, "votes")
            .and_then(|votes| votes.get(&vote_key))
            .cloned();
        let own_vote = match existing {
            Some(existing) => {
                if get_str(&existing, "hash") != Some(p_hash.as_str()) {
                    return Err(reject("BFT equivocation rejected"));
                }
                existing.get("vote").cloned().unwrap_or(Json::Null)
            }
            None => {
                let vote = bft::vote(
                    &self.validator,
                    &self.genesis_hash(),
                    height,
                    r,
                    "prevote",
                    &p_hash,
                )?;
                let mut entry = BTreeMap::new();
                entry.insert("hash".into(), Json::Str(p_hash.clone()));
                entry.insert("vote".into(), vote.clone());
                if let Some(votes) = durable.get_mut("votes").and_then(|v| v.as_map_mut()) {
                    votes.insert(vote_key, Json::Object(entry));
                }
                vote
            }
        };
        sjson::save_file(&self.path.join("bft.json"), &durable, false)?;
        self.bft_state = durable;
        let mut reply = envelope;
        set_key(&mut reply, "leader_prevote", own_vote);
        Ok(reply)
    }

    pub fn bft_prevote(&mut self, data: &Json) -> Result<Json, Reject> {
        let (p, r) = self.verify_bft_request(data)?;
        let hash = get_str(&p, "hash").unwrap_or("").to_string();
        self.sign_bft_once(get_int(&p, "height").unwrap_or(0), r, "prevote", &hash)
    }

    fn sign_precommit(&mut self, height: i128, round: i128, hash_: &str) -> Result<Json, Reject> {
        let prevote_key = format!("{height}:{round}:prevote");
        let prevote = sub_object(&self.bft_state, "votes")
            .and_then(|votes| votes.get(&prevote_key))
            .cloned();
        match &prevote {
            Some(prevote) if get_str(prevote, "hash") == Some(hash_) => {}
            _ => return Err(reject("validator did not prevote for this value")),
        }
        let key = format!("{height}:{round}:precommit");
        let stored = sub_object(&self.bft_state, "votes")
            .and_then(|votes| votes.get(&key))
            .cloned();
        if let Some(stored) = &stored {
            if get_str(stored, "hash") != Some(hash_) {
                return Err(reject("BFT equivocation rejected"));
            }
        }
        let mut state = self.bft_state.clone();
        if let Some(locked) = state.get_mut("locked").and_then(|v| v.as_map_mut()) {
            locked.insert(height.to_string(), Json::Str(hash_.to_string()));
        }
        if state.get("locked_round").is_none() {
            set_key(&mut state, "locked_round", Json::obj());
        }
        if let Some(rounds) = state.get_mut("locked_round").and_then(|v| v.as_map_mut()) {
            rounds.insert(height.to_string(), Json::Int(round));
        }
        if stored.is_none() {
            let signed = bft::vote(
                &self.validator,
                &self.genesis_hash(),
                height,
                round,
                "precommit",
                hash_,
            )?;
            let mut entry = BTreeMap::new();
            entry.insert("hash".into(), Json::Str(hash_.to_string()));
            entry.insert("vote".into(), signed);
            if let Some(votes) = state.get_mut("votes").and_then(|v| v.as_map_mut()) {
                votes.insert(key.clone(), Json::Object(entry));
            }
        }
        sjson::save_file(&self.path.join("bft.json"), &state, false)?;
        self.bft_state = state;
        Ok(sub_object(&self.bft_state, "votes")
            .and_then(|votes| votes.get(&key))
            .and_then(|entry| entry.get("vote"))
            .cloned()
            .unwrap_or(Json::Null))
    }

    pub fn bft_precommit(&mut self, data: &Json) -> Result<Json, Reject> {
        if data.key_set_eq(&["genesis_hash", "height", "round", "block_hash", "prevotes"]) {
            let h = get_int(data, "height");
            let r = get_int(data, "round");
            let hash_ = get_str(data, "block_hash").unwrap_or("");
            let valid = self.consensus_mode == "bft-lab"
                && get_str(data, "genesis_hash") == Some(self.genesis_hash().as_str())
                && h == Some(self.height() + 1)
                && r.map(|r| (0..=1000).contains(&r)).unwrap_or(false)
                && is_hex64(hash_);
            if !valid {
                return Err(reject("invalid BFT precommit metadata"));
            }
            let (h, r) = (h.unwrap(), r.unwrap());
            bft::certificate(
                data.get("prevotes").unwrap_or(&Json::Null),
                &self.validator_set(),
                &self.genesis_hash(),
                h,
                r,
                "prevote",
                hash_,
                self.weights().as_ref(),
            )?;
            return self.sign_precommit(h, r, hash_);
        }
        if !data.key_set_eq(&["genesis_hash", "proposal", "round", "prevotes"]) {
            return Err(reject("malformed BFT precommit request"));
        }
        let p = data.get("proposal").cloned().unwrap_or(Json::Null);
        let r = get_int(data, "round");
        if p.as_map().is_none()
            || r.map(|r| !(0..=1000).contains(&r)).unwrap_or(true)
            || get_str(data, "genesis_hash") != Some(self.genesis_hash().as_str())
        {
            return Err(reject("invalid BFT precommit metadata"));
        }
        let r = r.unwrap();
        let p_hash = get_str(&p, "hash").unwrap_or("");
        let mut header = p.as_map().cloned().unwrap_or_default();
        header.remove("hash");
        if get_int(&p, "height") != Some(self.height() + 1)
            || p_hash.is_empty()
            || digest(&Json::Object(header)) != p_hash
        {
            return Err(reject("tampered BFT precommit candidate"));
        }
        bft::certificate(
            data.get("prevotes").unwrap_or(&Json::Null),
            &self.validator_set(),
            &self.genesis_hash(),
            get_int(&p, "height").unwrap(),
            r,
            "prevote",
            p_hash,
            self.weights().as_ref(),
        )?;
        self.sign_precommit(get_int(&p, "height").unwrap(), r, p_hash)
    }

    pub fn bft_timeout(&mut self, data: &Json) -> Result<Json, Reject> {
        if self.consensus_mode != "bft-lab"
            || !data.key_set_eq(&["genesis_hash", "height", "round", "request_auth"])
        {
            return Err(reject("invalid BFT timeout request"));
        }
        let h = get_int(data, "height");
        let r = get_int(data, "round");
        let valid = h == Some(self.height() + 1)
            && r.map(|r| (0..=1000).contains(&r)).unwrap_or(false)
            && get_str(data, "genesis_hash") == Some(self.genesis_hash().as_str());
        if !valid {
            return Err(reject("invalid timeout height, round, or genesis"));
        }
        let (h, r) = (h.unwrap(), r.unwrap());
        let mut signed = BTreeMap::new();
        for key in ["genesis_hash", "height", "round"] {
            signed.insert(key.into(), data.get(key).cloned().unwrap_or(Json::Null));
        }
        let auth = data.get("request_auth").cloned().unwrap_or(Json::Null);
        if !auth.key_set_eq(&["algorithm", "public_key", "signature"]) {
            return Err(reject("unauthenticated BFT timeout trigger"));
        }
        let mut payload = BFT_TIMEOUT_TRIGGER_DOMAIN.to_vec();
        payload.extend_from_slice(&Json::Object(signed).canonical());
        let authorized = crypto::address(
            get_str(&auth, "algorithm").unwrap_or(""),
            get_str(&auth, "public_key").unwrap_or(""),
        )
        .map(|a| a == self.origin_address())
        .unwrap_or(false)
            && verify(
                get_str(&auth, "algorithm").unwrap_or(""),
                get_str(&auth, "public_key").unwrap_or(""),
                &payload,
                get_str(&auth, "signature").unwrap_or(""),
            );
        if !authorized {
            return Err(reject("unauthorized BFT timeout trigger"));
        }
        self.sign_bft_once(h, r, "timeout", &"0".repeat(64))
    }

    // -- commit / sync ---------------------------------------------------------

    pub fn accept_block(&mut self, data: &Json) -> Result<Json, Reject> {
        if !data.key_set_eq(&["genesis_hash", "block"])
            || get_str(data, "genesis_hash") != Some(self.genesis_hash().as_str())
        {
            return Err(reject("wrong genesis / commit request"));
        }
        let block = data.get("block").cloned().unwrap_or(Json::Null);
        if block.as_map().is_none() {
            return Err(reject("invalid block"));
        }
        if get_int(&block, "height") == Some(self.height()) {
            let last_hash = self
                .chain
                .get("blocks")
                .and_then(|b| b.as_list())
                .and_then(|b| b.last())
                .and_then(|b| get_str(b, "hash"));
            if last_hash.is_some() && last_hash == get_str(&block, "hash") {
                return Ok(self.status());
            }
        }
        let cert_is_dict = block.get("certificate").map(|c| c.as_map().is_some()).unwrap_or(false);
        if (self.consensus_mode == "bft-lab") != cert_is_dict {
            return Err(reject("block consensus mode mismatch"));
        }
        // exec::commit (the routed mirror of core::commit) performs
        // every fallible check before its only mutations (append block
        // + replace state), so it can run directly on the live chain:
        // on error the chain is untouched.  (Python copies the chain
        // dict shallowly for the same reason.)
        let prev_state = self.chain.get("state").cloned().unwrap_or(Json::Null);
        crate::exec::commit(&mut self.chain, &block)?;
        let next_state = self.chain.get("state").cloned().unwrap_or(Json::Null);
        if let Err(exc) = self.store.append_block(&block, &prev_state, &next_state) {
            // Roll the in-memory chain back so it never diverges from
            // the durable store (Python commits onto a copy and only
            // adopts it after the store append succeeds).
            if let Some(blocks) = self.chain.get_mut("blocks").and_then(|b| b.as_list_mut()) {
                blocks.pop();
            }
            set_key(&mut self.chain, "state", prev_state);
            return Err(exc);
        }
        if self.consensus_mode == "bft-lab" {
            let height = get_int(&block, "height").unwrap_or(0);
            let mut st = self.bft_state.clone();
            if let Some(locked) = st.get_mut("locked").and_then(|v| v.as_map_mut()) {
                locked.remove(&height.to_string());
            }
            if let Some(rounds) = st.get_mut("locked_round").and_then(|v| v.as_map_mut()) {
                rounds.remove(&height.to_string());
            }
            for section in ["votes", "proposals"] {
                if let Some(recs) = st.get_mut(section).and_then(|v| v.as_map_mut()) {
                    let keep: Vec<String> = recs
                        .keys()
                        .filter(|k| {
                            let prefix: String =
                                k.chars().take_while(|c| *c != ':').collect();
                            !(prefix.chars().all(|c| c.is_ascii_digit())
                                && !prefix.is_empty()
                                && prefix.parse::<i128>().unwrap_or(i128::MAX) < height)
                        })
                        .cloned()
                        .collect();
                    let mut pruned = BTreeMap::new();
                    for key in keep {
                        if let Some(value) = recs.get(&key) {
                            pruned.insert(key, value.clone());
                        }
                    }
                    *recs = pruned;
                }
            }
            sjson::save_file(&self.path.join("bft.json"), &st, false)?;
            self.bft_state = st;
        }
        // The block is locally final now: re-validate the pending
        // pool against the new state and announce the block on the
        // public plane (if attached). Neither affects the commit.
        let included = block
            .get("transactions")
            .and_then(|t| t.as_list())
            .cloned()
            .unwrap_or_default();
        self.prune_pending(&included);
        self.note_announce(Announce::Block(
            get_int(&block, "height").unwrap_or(0),
            get_str(&block, "hash").unwrap_or("").to_string(),
        ));
        Ok(self.status())
    }

    pub fn sync(&mut self, data: &Json) -> Result<Json, Reject> {
        if !data.key_set_eq(&["genesis_hash", "chain"]) {
            return Err(reject("invalid sync request"));
        }
        let incoming = data.get("chain").cloned().unwrap_or(Json::Null);
        if incoming.as_map().is_none()
            || get_str(data, "genesis_hash") != Some(self.genesis_hash().as_str())
        {
            return Err(reject("wrong trusted genesis"));
        }
        if incoming.get("genesis") != self.chain.get("genesis") {
            return Err(reject("genesis mismatch"));
        }
        let old_blocks = self
            .chain
            .get("blocks")
            .and_then(|b| b.as_list())
            .cloned()
            .unwrap_or_default();
        let incoming_blocks = incoming.get("blocks").and_then(|b| b.as_list()).cloned();
        let incoming_blocks = match incoming_blocks {
            Some(blocks) if blocks.len() >= old_blocks.len() => blocks,
            _ => return Err(reject("rollback forbidden")),
        };
        if incoming_blocks[..old_blocks.len()] != old_blocks[..] {
            return Err(reject("committed history divergence"));
        }
        if incoming.canonical().len() > MAX_CHAIN_SYNC {
            return Err(reject("sync payload too large"));
        }
        crate::exec::verify_chain(&incoming)?;
        if incoming_blocks.len() != old_blocks.len() {
            self.store.import_chain(&incoming)?;
            let fingerprint = store::export_chain_json(&self.path, &incoming)?;
            self.store
                .meta_set("chain_json_sha3", &Json::Str(fingerprint))?;
            self.chain = incoming;
            // Caught up via /sync: the new tip is locally final, so
            // re-validate the pool and announce the tip like a local
            // commit would.
            self.prune_pending(&[]);
            let tip = self
                .chain
                .get("blocks")
                .and_then(|b| b.as_list())
                .and_then(|b| b.last())
                .and_then(|b| get_str(b, "hash"))
                .unwrap_or("")
                .to_string();
            self.note_announce(Announce::Block(self.height(), tip));
        }
        Ok(self.status())
    }

    // -- public reads ------------------------------------------------------------

    pub fn public_summary(&self) -> Result<Json, Reject> {
        let mut out = BTreeMap::new();
        out.insert("genesis".into(), self.chain.get("genesis").cloned().unwrap_or(Json::Null));
        out.insert("origin".into(), self.chain.get("origin").cloned().unwrap_or(Json::Null));
        out.insert(
            "total_supply".into(),
            self.chain.get("total_supply").cloned().unwrap_or(Json::Null),
        );
        out.insert("height".into(), Json::Int(self.height()));
        let latest = self
            .chain
            .get("blocks")
            .and_then(|b| b.as_list())
            .and_then(|b| b.last())
            .and_then(|b| get_str(b, "hash"))
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.genesis_hash());
        out.insert("latest_hash".into(), Json::Str(latest));
        out.insert("state".into(), self.chain.get("state").cloned().unwrap_or(Json::Null));
        let out = Json::Object(out);
        if out.canonical().len() > MAX_CHAIN_SYNC {
            return Err(reject("summary too large for research protocol"));
        }
        Ok(out)
    }

    pub fn public_blocks(&self, start: i128, limit: i128) -> Result<Json, Reject> {
        if !(0..=10_000_000).contains(&start) || !(1..=8).contains(&limit) {
            return Err(reject("invalid historical range"));
        }
        if start > self.height() {
            return Err(reject("start beyond chain height"));
        }
        // v1.7.8 (fix 1): copy only the requested page (<= 8 blocks),
        // not the whole history, while holding the node lock.
        let slice: Vec<Json> = self
            .chain
            .get("blocks")
            .and_then(|b| b.as_list())
            .map(|blocks| {
                blocks
                    .iter()
                    .skip(start as usize)
                    .take(limit as usize)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let mut out = BTreeMap::new();
        out.insert("from".into(), Json::Int(start));
        out.insert("blocks".into(), Json::List(slice));
        let out = Json::Object(out);
        if out.canonical().len() > MAX_CHAIN_SYNC {
            return Err(reject("historical page exceeds bounded response"));
        }
        Ok(out)
    }

    pub fn public_chain(&self) -> Result<Json, Reject> {
        if self.chain.canonical().len() > MAX_CHAIN_SYNC {
            return Err(reject("chain exceeds prototype sync cap"));
        }
        Ok(self.chain.clone())
    }
}

pub fn validator_set(chain: &Json) -> Vec<Json> {
    chain
        .get("genesis")
        .and_then(|g| g.get("validator_set"))
        .and_then(|v| v.as_list())
        .cloned()
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// HTTP routing (port of serve()'s Handler)
// ---------------------------------------------------------------------------

fn truncate_error(message: &str) -> String {
    message.chars().take(200).collect()
}

pub fn make_handler(node: Arc<Mutex<Node>>, guard: Arc<RequestGuard>) -> Handler {
    Arc::new(move |req: &Request| {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            route(&node, &guard, req)
        }));
        match result {
            Ok(response) => response,
            Err(_) => Response::error(409, "internal error"),
        }
    })
}

fn route(node: &Arc<Mutex<Node>>, guard: &Arc<RequestGuard>, req: &Request) -> Response {
    if req.method == "GET" {
        if let Err(exc) = guard.check_request(&req.client_ip) {
            return Response::error(429, &exc.0);
        }
        let node = node.lock().unwrap_or_else(|e| e.into_inner());
        match req.path.as_str() {
            "/status" => Response::json(200, &node.status()),
            // Node-local API (not part of the Python wire protocol):
            // the pending pool of gossip-admitted candidate txs.
            "/pending" => Response::json(200, &node.pending_txs()),
            "/starkx" => Response::json(200, &node.starkx_state()),
            "/chain" => match node.public_chain() {
                Ok(chain) => Response::json(200, &chain),
                Err(exc) => Response::error(400, &truncate_error(&exc.0)),
            },
            "/chain/summary" => match node.public_summary() {
                Ok(summary) => Response::json(200, &summary),
                Err(exc) => Response::error(400, &truncate_error(&exc.0)),
            },
            path => {
                if let Some((start, count)) = parse_blocks_path(path) {
                    match node.public_blocks(start, count) {
                        Ok(page) => Response::json(200, &page),
                        Err(exc) => Response::error(400, &truncate_error(&exc.0)),
                    }
                } else {
                    Response::error(404, "not found")
                }
            }
        }
    } else if req.method == "POST" {
        let post_paths = [
            "/vote", "/commit", "/sync", "/bft/propose", "/bft/prevote", "/bft/precommit",
            "/bft/timeout", "/submit",
        ];
        if !post_paths.contains(&req.path.as_str()) {
            return Response::error(404, "not found");
        }
        if let Err(exc) = guard.check_request(&req.client_ip) {
            return Response::error(429, &exc.0);
        }
        let max_size = if req.path == "/sync" { MAX_CHAIN_SYNC } else { MAX_REQUEST };
        let size = req.body.len();
        if size == 0 || size > max_size {
            return Response::error(409, "request size invalid");
        }
        if let Err(exc) = guard.check_payload(&req.body) {
            return Response::error(409, &truncate_error(&exc.0));
        }
        let data = match sjson::parse_strict(&req.body, Limits::network()) {
            Ok(data) => data,
            Err(message) => return Response::error(409, &truncate_error(&message)),
        };
        if data.as_map().is_none() {
            return Response::error(409, "expected a JSON object");
        }
        let mut node = node.lock().unwrap_or_else(|e| e.into_inner());
        if ["/vote", "/bft/propose", "/bft/prevote", "/bft/precommit"].contains(&req.path.as_str())
        {
            if let Err(exc) = admission::guard_proposal(&node.chain, &data, &node.limiter) {
                return Response::error(409, &truncate_error(&exc.0));
            }
        }
        let result = match req.path.as_str() {
            // Node-local API (not part of the Python wire protocol):
            // admit a candidate tx to the pending pool through the
            // full validation path (see Node::submit_tx).
            "/submit" => node.submit_tx(&data),
            "/vote" => node.vote(&data),
            "/commit" => node.accept_block(&data),
            "/sync" => node.sync(&data),
            "/bft/propose" => node.bft_propose(&data),
            "/bft/prevote" => node.bft_prevote(&data),
            "/bft/precommit" => node.bft_precommit(&data),
            "/bft/timeout" => node.bft_timeout(&data),
            _ => unreachable!(),
        };
        match result {
            Ok(value) => Response::json(200, &value),
            Err(exc) => Response::error(409, &truncate_error(&exc.0)),
        }
    } else {
        Response::error(404, "not found")
    }
}

fn parse_blocks_path(path: &str) -> Option<(i128, i128)> {
    let rest = path.strip_prefix("/chain/blocks/")?;
    let mut parts = rest.split('/');
    let start = parts.next()?;
    let count = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if start.is_empty() || start.len() > 8 || !start.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if count.len() != 1 || !(b'1'..=b'8').contains(&count.as_bytes()[0]) {
        return None;
    }
    Some((start.parse().ok()?, count.parse().ok()?))
}
