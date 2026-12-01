//! Persistence, split per agent.
//!
//! Layout under the runtime data root:
//! ```text
//! runtime.json                  — mode, global emergency stop, LLM provider
//! agents/<agent_id>/agent.json  — AgentRecord
//! agents/<agent_id>/tasks.json  — all tasks (state machine + resume cursor
//!                                 + per-step idempotency markers)
//! agents/<agent_id>/audit.jsonl — append-only, hash-chained audit log
//! agents/<agent_id>/memory.json — agent persistent memory (local KV)
//! agents/<agent_id>/usage.json  — per-day LLM + FYX budget counters
//! agents/<agent_id>/capability.json — FAP-level capability extensions
//! keys/<agent_id>.vault.json    — encrypted agent key (see keystore.rs)
//! ```
//! Writes are atomic (tmp file + rename). The audit chain makes silent
//! tampering with the execution trail detectable.

use crate::capability::FapCapability;
use crate::error::FapResult;
use crate::model::{day_bucket, now_unix, AgentRecord, TaskRecord};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn atomic_write(path: &Path, bytes: &[u8]) -> FapResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> FapResult<Option<T>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)?;
    Ok(Some(serde_json::from_str(&raw)?))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeConfig {
    /// "read_only" (default) or "testnet_write".
    pub mode: String,
    pub global_emergency_stop: bool,
    pub llm_provider: String,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self { mode: "read_only".into(), global_emergency_stop: false, llm_provider: "mock".into() }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageCounters {
    pub day: u64,
    pub llm_calls: u64,
    pub llm_tokens_in: u64,
    pub llm_tokens_out: u64,
    pub llm_cost_micros: u64,
    pub fyx_spent: i64,
}

impl UsageCounters {
    /// Roll the counters into today's bucket if the day changed.
    pub fn roll(&mut self) {
        let today = day_bucket(now_unix());
        if self.day != today {
            *self = UsageCounters { day: today, ..Default::default() };
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts: u64,
    pub agent_id: String,
    pub event: String,
    pub details: serde_json::Value,
    pub prev_hash: String,
    pub hash: String,
}

pub struct AgentStore {
    dir: PathBuf,
    agent_id: String,
}

impl AgentStore {
    pub fn open(root: &Path, agent_id: &str) -> FapResult<Self> {
        let dir = root.join("agents").join(agent_id);
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir, agent_id: agent_id.to_string() })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn p(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    // -- agent record ------------------------------------------------------
    pub fn save_agent(&self, rec: &AgentRecord) -> FapResult<()> {
        atomic_write(&self.p("agent.json"), serde_json::to_string_pretty(rec)?.as_bytes())
    }
    pub fn load_agent(&self) -> FapResult<Option<AgentRecord>> {
        read_json(&self.p("agent.json"))
    }

    // -- FAP capability extensions ----------------------------------------
    pub fn save_capability(&self, cap: &FapCapability) -> FapResult<()> {
        atomic_write(&self.p("capability.json"), serde_json::to_string_pretty(cap)?.as_bytes())
    }
    pub fn load_capability(&self) -> FapResult<FapCapability> {
        Ok(read_json(&self.p("capability.json"))?.unwrap_or_default())
    }

    // -- tasks --------------------------------------------------------------
    pub fn save_tasks(&self, tasks: &[TaskRecord]) -> FapResult<()> {
        atomic_write(&self.p("tasks.json"), serde_json::to_string_pretty(tasks)?.as_bytes())
    }
    pub fn load_tasks(&self) -> FapResult<Vec<TaskRecord>> {
        Ok(read_json(&self.p("tasks.json"))?.unwrap_or_default())
    }

    // -- A2A inbox (Phase 4) --------------------------------------------------
    /// Delivered, signature-verified A2A messages. Presence in this file
    /// is the delivery record; message ids here are replay-protected.
    pub fn load_inbox(&self) -> FapResult<Vec<crate::model::AgentMessage>> {
        Ok(read_json(&self.p("inbox.json"))?.unwrap_or_default())
    }
    pub fn save_inbox(&self, msgs: &[crate::model::AgentMessage]) -> FapResult<()> {
        atomic_write(&self.p("inbox.json"), serde_json::to_string_pretty(msgs)?.as_bytes())
    }

    // -- memory ---------------------------------------------------------------
    pub fn load_memory(&self) -> FapResult<BTreeMap<String, String>> {
        Ok(read_json(&self.p("memory.json"))?.unwrap_or_default())
    }
    pub fn save_memory(&self, mem: &BTreeMap<String, String>) -> FapResult<()> {
        atomic_write(&self.p("memory.json"), serde_json::to_string_pretty(mem)?.as_bytes())
    }

    // -- usage ----------------------------------------------------------------
    pub fn load_usage(&self) -> FapResult<UsageCounters> {
        let mut u: UsageCounters = read_json(&self.p("usage.json"))?.unwrap_or_default();
        u.roll();
        Ok(u)
    }
    pub fn save_usage(&self, u: &UsageCounters) -> FapResult<()> {
        atomic_write(&self.p("usage.json"), serde_json::to_string_pretty(u)?.as_bytes())
    }

    // -- audit ----------------------------------------------------------------
    fn audit_tail(&self) -> FapResult<(u64, String)> {
        let path = self.p("audit.jsonl");
        if !path.exists() {
            return Ok((0, "GENESIS".to_string()));
        }
        let raw = std::fs::read_to_string(&path)?;
        let last = raw.lines().filter(|l| !l.trim().is_empty()).last();
        match last {
            None => Ok((0, "GENESIS".to_string())),
            Some(line) => {
                let e: AuditEntry = serde_json::from_str(line)?;
                Ok((e.seq, e.hash))
            }
        }
    }

    pub fn audit(&self, event: &str, details: serde_json::Value) -> FapResult<AuditEntry> {
        let (seq, prev_hash) = self.audit_tail()?;
        let mut entry = AuditEntry {
            seq: seq + 1,
            ts: now_unix(),
            agent_id: self.agent_id.clone(),
            event: event.to_string(),
            details,
            prev_hash,
            hash: String::new(),
        };
        entry.hash = audit_hash(&entry);
        let line = serde_json::to_string(&entry)?;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(self.p("audit.jsonl"))?;
        writeln!(f, "{line}")?;
        f.sync_data()?;
        Ok(entry)
    }

    pub fn read_audit(&self, limit: usize) -> FapResult<Vec<AuditEntry>> {
        let path = self.p("audit.jsonl");
        if !path.exists() {
            return Ok(vec![]);
        }
        let raw = std::fs::read_to_string(&path)?;
        let mut out = vec![];
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            out.push(serde_json::from_str(line)?);
        }
        if out.len() > limit {
            out = out[out.len() - limit..].to_vec();
        }
        Ok(out)
    }

    /// Verify the hash chain end-to-end (tamper evidence check).
    pub fn verify_audit_chain(&self) -> FapResult<bool> {
        let path = self.p("audit.jsonl");
        if !path.exists() {
            return Ok(true);
        }
        let raw = std::fs::read_to_string(&path)?;
        let mut prev = "GENESIS".to_string();
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let e: AuditEntry = serde_json::from_str(line)?;
            if e.prev_hash != prev || e.hash != audit_hash(&e) {
                return Ok(false);
            }
            prev = e.hash;
        }
        Ok(true)
    }
}

fn audit_hash(e: &AuditEntry) -> String {
    let body = serde_json::json!({
        "seq": e.seq, "ts": e.ts, "agent_id": e.agent_id, "event": e.event,
        "details": e.details, "prev_hash": e.prev_hash,
    });
    let mut h = Sha3_256::new();
    h.update(body.to_string().as_bytes());
    hex::encode(h.finalize())
}

pub struct RuntimeStore {
    root: PathBuf,
}

impl RuntimeStore {
    pub fn open(root: impl AsRef<Path>) -> FapResult<Self> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(root.join("agents"))?;
        std::fs::create_dir_all(root.join("keys"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn keys_dir(&self) -> PathBuf {
        self.root.join("keys")
    }

    pub fn config(&self) -> FapResult<RuntimeConfig> {
        Ok(read_json(&self.root.join("runtime.json"))?.unwrap_or_default())
    }

    pub fn save_config(&self, cfg: &RuntimeConfig) -> FapResult<()> {
        atomic_write(&self.root.join("runtime.json"), serde_json::to_string_pretty(cfg)?.as_bytes())
    }

    pub fn agent_store(&self, agent_id: &str) -> FapResult<AgentStore> {
        AgentStore::open(&self.root, agent_id)
    }

    pub fn list_agent_ids(&self) -> FapResult<Vec<String>> {
        let mut out = vec![];
        let dir = self.root.join("agents");
        if dir.exists() {
            for e in std::fs::read_dir(&dir)? {
                let e = e?;
                if e.path().join("agent.json").exists() {
                    out.push(e.file_name().to_string_lossy().to_string());
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

/// Phase 4 commerce persistence: service tasks, escrows and ratings
/// live at runtime scope (they span two agents), under
/// `root/commerce/`. Every write is atomic; state-machine transitions
/// are additionally recorded in both parties' audit chains.
pub struct CommerceStore {
    dir: PathBuf,
}

impl CommerceStore {
    pub fn open(root: &Path) -> FapResult<Self> {
        let dir = root.join("commerce");
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn p(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn load_tasks(&self) -> FapResult<Vec<crate::commerce::CommerceTask>> {
        Ok(read_json(&self.p("tasks.json"))?.unwrap_or_default())
    }
    pub fn save_tasks(&self, tasks: &[crate::commerce::CommerceTask]) -> FapResult<()> {
        atomic_write(&self.p("tasks.json"), serde_json::to_string_pretty(tasks)?.as_bytes())
    }

    pub fn load_escrows(&self) -> FapResult<Vec<crate::payments::EscrowRecord>> {
        Ok(read_json(&self.p("escrows.json"))?.unwrap_or_default())
    }
    pub fn save_escrows(&self, escrows: &[crate::payments::EscrowRecord]) -> FapResult<()> {
        atomic_write(&self.p("escrows.json"), serde_json::to_string_pretty(escrows)?.as_bytes())
    }

    pub fn load_ratings(&self) -> FapResult<Vec<crate::commerce::RatingRecord>> {
        Ok(read_json(&self.p("ratings.json"))?.unwrap_or_default())
    }
    pub fn save_ratings(&self, ratings: &[crate::commerce::RatingRecord]) -> FapResult<()> {
        atomic_write(&self.p("ratings.json"), serde_json::to_string_pretty(ratings)?.as_bytes())
    }

    /// Address of the escrow custodian account (a keystore-held account
    /// that is not an agent). Created lazily by the commerce engine.
    pub fn load_custodian(&self) -> FapResult<Option<String>> {
        let v: Option<serde_json::Value> = read_json(&self.p("custodian.json"))?;
        Ok(v.and_then(|v| v.get("address").and_then(|a| a.as_str()).map(|s| s.to_string())))
    }
    pub fn save_custodian(&self, address: &str) -> FapResult<()> {
        atomic_write(
            &self.p("custodian.json"),
            serde_json::to_string_pretty(&serde_json::json!({"address": address}))?.as_bytes(),
        )
    }
}

/// Phase 5 marketplace persistence: service listings live at runtime
/// scope under `root/marketplace/`. Orders are ordinary Phase 4
/// commerce tasks; the marketplace stores only the catalogue.
pub struct MarketplaceStore {
    dir: PathBuf,
}

impl MarketplaceStore {
    pub fn open(root: &Path) -> FapResult<Self> {
        let dir = root.join("marketplace");
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    pub fn load_listings(&self) -> FapResult<Vec<crate::marketplace::ServiceListing>> {
        Ok(read_json(&self.dir.join("listings.json"))?.unwrap_or_default())
    }
    pub fn save_listings(&self, listings: &[crate::marketplace::ServiceListing]) -> FapResult<()> {
        atomic_write(&self.dir.join("listings.json"), serde_json::to_string_pretty(listings)?.as_bytes())
    }
}

/// Idempotency key for one planned step.
pub fn step_idempotency_key(agent_id: &str, task_id: &str, index: usize, action: &crate::model::PlannedAction) -> String {
    let canonical = serde_json::to_string(action).unwrap_or_default();
    let mut h = Sha3_256::new();
    h.update(format!("{agent_id}|{task_id}|{index}|{canonical}").as_bytes());
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_chain_verifies_and_detects_tamper() {
        let root = std::env::temp_dir().join(format!("fap-store-test-{}", crate::model::make_id("t", "store")));
        let store = RuntimeStore::open(&root).unwrap();
        let a = store.agent_store("fort1abc").unwrap();
        a.audit("created", serde_json::json!({})).unwrap();
        a.audit("started", serde_json::json!({"x": 1})).unwrap();
        assert!(a.verify_audit_chain().unwrap());
        // Tamper with the file: chain must break.
        let p = a.dir().join("audit.jsonl");
        let raw = std::fs::read_to_string(&p).unwrap().replace("\"x\":1", "\"x\":2");
        std::fs::write(&p, raw).unwrap();
        assert!(!a.verify_audit_chain().unwrap());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn usage_rolls_to_today() {
        let mut u = UsageCounters { day: 1, llm_calls: 9, ..Default::default() };
        u.roll();
        assert_eq!(u.llm_calls, 0);
        assert_eq!(u.day, day_bucket(now_unix()));
    }
}
