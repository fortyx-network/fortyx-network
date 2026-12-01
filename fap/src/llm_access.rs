//! Phase 5: LLM access modes (owner addendum 3, 2026-11-28).
//!
//! Public operation needs three ways to reach an LLM, with the
//! operator's cost structurally bounded no matter how many users show
//! up:
//!
//! - **BYOK** — the user (an agent *owner*) registers their own API
//!   key. Keys are stored encrypted (scrypt + AES-256-GCM, the
//!   keystore scheme) in a per-owner vault file, with the owner and
//!   provider bound into the AEAD associated data: a vault entry
//!   copied into another user's file will not decrypt. No API returns
//!   key material — the only thing that ever leaves this module is a
//!   constructed provider value with the key sealed inside it, and a
//!   one-way fingerprint for identification.
//! - **Operator** — the daemon's own key (the registry's `openai`
//!   provider, from the operator's environment). Every call is
//!   charged to a *per-owner* operator ledger and checked against a
//!   per-owner daily policy before it is placed; at the cap the mode
//!   fails closed. Operator spend is therefore bounded by
//!   (per-user cap × users), never by user behaviour.
//! - **Local** — the Ollama provider: no external API, no key, no
//!   marginal cost.
//!
//! The default for every agent is `inherit` (the daemon-global
//! provider — the Phase 1–4 behaviour) and the recommended production
//! default is BYOK or Local; Operator is opt-in per agent.
//!
//! Ledger separation (addendum requirement): LLM usage is accounted
//! in the per-agent `usage.json` (calls/tokens/cost) and, for the
//! operator mode only, in the per-owner operator ledger. FYX service
//! rewards live in the Phase 4 commerce store. The two never mix:
//! `Runtime::usage_report` renders them as separate blocks.

use crate::error::{FapError, FapResult};
use crate::llm::{LlmBudget, LlmProvider, LlmUsage, OpenAiProvider, ProviderRegistry};
use crate::model::AgentRecord;
use crate::store::{atomic_write, read_json, AgentStore, UsageCounters};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::path::PathBuf;
use std::sync::Arc;

/// How one agent reaches its LLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Daemon-global provider (Phase 1–4 behaviour).
    #[default]
    Inherit,
    /// The agent owner's own registered API key.
    Byok,
    /// The operator's key, under a per-owner budget policy.
    Operator,
    /// Local inference via Ollama (no external API).
    Local,
}

impl AccessMode {
    pub fn parse(s: &str) -> FapResult<Self> {
        match s {
            "inherit" => Ok(AccessMode::Inherit),
            "byok" => Ok(AccessMode::Byok),
            "operator" => Ok(AccessMode::Operator),
            "local" => Ok(AccessMode::Local),
            other => Err(FapError::Invalid(format!(
                "unknown llm access mode: {other} (inherit|byok|operator|local)"
            ))),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            AccessMode::Inherit => "inherit",
            AccessMode::Byok => "byok",
            AccessMode::Operator => "operator",
            AccessMode::Local => "local",
        }
    }
}

/// Per-agent LLM selection: access mode plus optional provider/model
/// overrides. Persisted per agent (`agents/<id>/llm.json`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentLlmConfig {
    #[serde(default)]
    pub mode: AccessMode,
    /// Provider name for BYOK (Phase 5: "openai"). Ignored otherwise.
    #[serde(default)]
    pub provider: Option<String>,
    /// Model override for the resolved provider.
    #[serde(default)]
    pub model: Option<String>,
}

/// Per-owner daily caps for the operator-provided API. One policy for
/// all users; usage is tracked per owner, so total operator exposure
/// is bounded by cap × number of owners.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorPolicy {
    pub enabled: bool,
    pub max_calls_per_day: u64,
    pub max_tokens_per_day: u64,
    pub max_cost_micros_per_day: u64,
}

impl Default for OperatorPolicy {
    fn default() -> Self {
        // Conservative defaults: enough for light assistance, far too
        // small for a runaway loop or a free-rider to hurt the operator.
        Self {
            enabled: true,
            max_calls_per_day: 50,
            max_tokens_per_day: 50_000,
            max_cost_micros_per_day: 200_000, // $0.20 per user per day
        }
    }
}

impl OperatorPolicy {
    fn budget(&self) -> LlmBudget {
        LlmBudget {
            max_calls_per_day: self.max_calls_per_day,
            max_tokens_per_day: self.max_tokens_per_day,
            max_cost_micros_per_day: self.max_cost_micros_per_day,
        }
    }
}

/// The outcome of resolving an agent's LLM access: the provider to
/// call, and the mode it was resolved under (drives ledger charging).
#[derive(Clone)]
pub struct ResolvedLlm {
    pub provider: Arc<dyn LlmProvider>,
    pub mode: AccessMode,
    pub owner: String,
}

// ============================================================================
// BYOK vault (per owner, encrypted at rest)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ByokEntry {
    provider: String,
    /// One-way identification (first 16 hex of SHA3-256 of the key).
    /// Lets a user confirm *which* key is registered without the key
    /// ever being recoverable from the vault metadata.
    fingerprint: String,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
    created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ByokFile {
    owner: String,
    entries: Vec<ByokEntry>,
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Key<Aes256Gcm> {
    let params = scrypt::Params::new(15, 8, 1, 32).expect("valid scrypt params");
    let mut key = [0u8; 32];
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut key).expect("scrypt");
    *Key::<Aes256Gcm>::from_slice(&key)
}

fn key_fingerprint(api_key: &str) -> String {
    let mut h = Sha3_256::new();
    h.update(b"fap-byok-fingerprint-v1\0");
    h.update(api_key.as_bytes());
    hex::encode(&h.finalize()[..8])
}

fn aad(owner: &str, provider: &str) -> Vec<u8> {
    format!("fap-byok-v1|{owner}|{provider}").into_bytes()
}

/// Owner/agent ids become directory names; refuse anything that could
/// escape the users/ tree.
fn valid_principal_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

// ============================================================================
// Manager
// ============================================================================

pub struct LlmAccessManager {
    root: PathBuf,
    passphrase: String,
    registry: Arc<ProviderRegistry>,
}

impl LlmAccessManager {
    pub fn new(root: PathBuf, passphrase: String, registry: Arc<ProviderRegistry>) -> Self {
        Self { root, passphrase, registry }
    }

    fn user_dir(&self, owner: &str) -> FapResult<PathBuf> {
        if !valid_principal_id(owner) {
            return Err(FapError::Invalid(format!("invalid owner id: {owner}")));
        }
        Ok(self.root.join("users").join(owner))
    }

    // -- BYOK vault --------------------------------------------------------

    fn byok_path(&self, owner: &str) -> FapResult<PathBuf> {
        Ok(self.user_dir(owner)?.join("llm_keys.json"))
    }

    fn load_byok(&self, owner: &str) -> FapResult<ByokFile> {
        let path = self.byok_path(owner)?;
        let file: ByokFile = read_json(&path)?.unwrap_or_default();
        if !file.owner.is_empty() && file.owner != owner {
            return Err(FapError::Denied("byok vault owner mismatch".into()));
        }
        Ok(file)
    }

    fn save_byok(&self, owner: &str, file: &ByokFile) -> FapResult<()> {
        let path = self.byok_path(owner)?;
        atomic_write(&path, serde_json::to_string_pretty(file)?.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Register (or replace) the owner's API key for a provider. The
    /// key is encrypted before it touches disk; the plaintext exists
    /// only in this call frame and in constructed provider values.
    pub fn register_key(&self, owner: &str, provider: &str, api_key: &str) -> FapResult<String> {
        if provider != "openai" {
            return Err(FapError::NotEnabled(format!(
                "BYOK is implemented for provider 'openai' (got '{provider}')"
            )));
        }
        if api_key.trim().is_empty() {
            return Err(FapError::Invalid("api key must not be empty".into()));
        }
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new(&derive_key(&self.passphrase, &salt));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: api_key.as_bytes(), aad: &aad(owner, provider) },
            )
            .map_err(|_| FapError::Io("byok key encryption failed".into()))?;
        let fingerprint = key_fingerprint(api_key);
        let mut file = self.load_byok(owner)?;
        file.owner = owner.to_string();
        file.entries.retain(|e| e.provider != provider);
        file.entries.push(ByokEntry {
            provider: provider.to_string(),
            fingerprint: fingerprint.clone(),
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
            created_at: crate::model::now_unix(),
        });
        self.save_byok(owner, &file)?;
        Ok(fingerprint)
    }

    pub fn remove_key(&self, owner: &str, provider: &str) -> FapResult<bool> {
        let mut file = self.load_byok(owner)?;
        let before = file.entries.len();
        file.entries.retain(|e| e.provider != provider);
        if file.entries.len() == before {
            return Ok(false);
        }
        self.save_byok(owner, &file)?;
        Ok(true)
    }

    pub fn key_fingerprint(&self, owner: &str, provider: &str) -> FapResult<Option<String>> {
        let file = self.load_byok(owner)?;
        Ok(file.entries.iter().find(|e| e.provider == provider).map(|e| e.fingerprint.clone()))
    }

    /// Decrypt the owner's key for a provider. Module-private in
    /// effect: the plaintext is used only to construct a provider
    /// value inside `resolve`, and is never returned by any public
    /// API, logged, or serialised.
    fn load_key(&self, owner: &str, provider: &str) -> FapResult<String> {
        let file = self.load_byok(owner)?;
        let entry = file
            .entries
            .iter()
            .find(|e| e.provider == provider)
            .ok_or_else(|| FapError::NotFound(format!("no BYOK key registered for owner {owner} / provider {provider}")))?;
        let salt = hex::decode(&entry.salt_hex).map_err(|_| FapError::Invalid("bad byok salt".into()))?;
        let nonce = hex::decode(&entry.nonce_hex).map_err(|_| FapError::Invalid("bad byok nonce".into()))?;
        let ciphertext =
            hex::decode(&entry.ciphertext_hex).map_err(|_| FapError::Invalid("bad byok ciphertext".into()))?;
        let cipher = Aes256Gcm::new(&derive_key(&self.passphrase, &salt));
        let plain = cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ciphertext, aad: &aad(owner, provider) })
            .map_err(|_| {
                FapError::Denied(
                    "byok key decryption failed (wrong passphrase, corrupt vault, or key registered to a different owner)"
                        .into(),
                )
            })?;
        String::from_utf8(plain).map_err(|_| FapError::Invalid("byok key plaintext not utf8".into()))
    }

    // -- operator policy + per-owner operator ledger ------------------------

    fn policy_path(&self) -> PathBuf {
        self.root.join("operator_policy.json")
    }

    pub fn operator_policy(&self) -> FapResult<OperatorPolicy> {
        Ok(read_json(&self.policy_path())?.unwrap_or_default())
    }

    pub fn set_operator_policy(&self, policy: &OperatorPolicy) -> FapResult<()> {
        atomic_write(&self.policy_path(), serde_json::to_string_pretty(policy)?.as_bytes())
    }

    fn operator_usage_path(&self, owner: &str) -> FapResult<PathBuf> {
        Ok(self.user_dir(owner)?.join("operator_usage.json"))
    }

    pub fn operator_usage(&self, owner: &str) -> FapResult<UsageCounters> {
        let path = self.operator_usage_path(owner)?;
        let mut u: UsageCounters = read_json(&path)?.unwrap_or_default();
        u.roll();
        Ok(u)
    }

    fn save_operator_usage(&self, owner: &str, u: &UsageCounters) -> FapResult<()> {
        let path = self.operator_usage_path(owner)?;
        atomic_write(&path, serde_json::to_string_pretty(u)?.as_bytes())
    }

    // -- per-agent config ----------------------------------------------------

    pub fn agent_config(&self, store: &AgentStore) -> FapResult<AgentLlmConfig> {
        Ok(read_json(&store.dir().join("llm.json"))?.unwrap_or_default())
    }

    pub fn save_agent_config(&self, store: &AgentStore, cfg: &AgentLlmConfig) -> FapResult<()> {
        atomic_write(&store.dir().join("llm.json"), serde_json::to_string_pretty(cfg)?.as_bytes())
    }

    // -- resolution ----------------------------------------------------------

    /// Resolve the provider an agent's next LLM call must use,
    /// according to its per-agent config. Fail-closed: an unavailable
    /// mode (no BYOK key, operator key absent, policy disabled) is an
    /// error, never a silent fall-back to someone else's key.
    pub fn resolve(&self, store: &AgentStore, record: &AgentRecord) -> FapResult<ResolvedLlm> {
        let cfg = self.agent_config(store)?;
        let owner = record.owner.clone();
        let provider: Arc<dyn LlmProvider> = match cfg.mode {
            AccessMode::Inherit => self.registry.current()?,
            AccessMode::Local => {
                let base = self
                    .registry
                    .get("ollama")
                    .ok_or_else(|| FapError::NotEnabled("local llm provider (ollama) is not registered".into()))?;
                match &cfg.model {
                    Some(m) if Some(base.model()) != Some(m.as_str()) => base
                        .with_model(m)
                        .ok_or_else(|| FapError::NotEnabled("ollama provider cannot switch models".into()))?,
                    _ => base,
                }
            }
            AccessMode::Byok => {
                let provider_name = cfg.provider.as_deref().unwrap_or("openai");
                if provider_name != "openai" {
                    return Err(FapError::NotEnabled(format!(
                        "BYOK is implemented for provider 'openai' (got '{provider_name}')"
                    )));
                }
                // Isolation: the vault is keyed by the agent's owner.
                // There is no parameter by which another owner's key
                // could be selected here.
                let key = self.load_key(&owner, provider_name)?;
                let model = cfg
                    .model
                    .clone()
                    .or_else(|| std::env::var("FAP_LLM_MODEL").ok())
                    .unwrap_or_else(|| "gpt-4o-mini".to_string());
                Arc::new(OpenAiProvider::new(&model, key)?)
            }
            AccessMode::Operator => {
                let policy = self.operator_policy()?;
                if !policy.enabled {
                    return Err(FapError::NotEnabled(
                        "operator-provided API is disabled by the operator policy".into(),
                    ));
                }
                let base = self.registry.get("openai").ok_or_else(|| {
                    FapError::NotEnabled(
                        "operator-provided API is unavailable (no operator key configured on this daemon)".into(),
                    )
                })?;
                match &cfg.model {
                    Some(m) if base.model() != m.as_str() => base
                        .with_model(m)
                        .ok_or_else(|| FapError::NotEnabled("operator provider cannot switch models".into()))?,
                    _ => base,
                }
            }
        };
        Ok(ResolvedLlm { provider, mode: cfg.mode, owner })
    }

    /// Pre-call gate. For the operator mode this enforces the
    /// per-owner daily policy against the operator ledger (in addition
    /// to the per-agent budget the caller already checks). Other modes
    /// never touch the operator's money, so there is nothing to gate.
    pub fn precheck(&self, resolved: &ResolvedLlm) -> FapResult<()> {
        if resolved.mode == AccessMode::Operator {
            let policy = self.operator_policy()?;
            if !policy.enabled {
                return Err(FapError::NotEnabled("operator-provided API is disabled".into()));
            }
            let usage = self.operator_usage(&resolved.owner)?;
            policy.budget().check_before(&usage)?;
        }
        Ok(())
    }

    /// Post-call charging. Only the operator mode charges the
    /// per-owner operator ledger; BYOK and Local calls are the user's
    /// own cost and are accounted solely in the agent's usage ledger
    /// (by the caller). This asymmetry is exactly the non-scaling
    /// property: operator spend exists only where the policy allows.
    pub fn charge(&self, resolved: &ResolvedLlm, delta: &LlmUsage) -> FapResult<()> {
        if resolved.mode == AccessMode::Operator {
            let mut u = self.operator_usage(&resolved.owner)?;
            u.llm_calls += 1;
            u.llm_tokens_in += delta.tokens_in;
            u.llm_tokens_out += delta.tokens_out;
            u.llm_cost_micros += delta.cost_micros;
            self.save_operator_usage(&resolved.owner, &u)?;
        }
        Ok(())
    }

    // -- views ----------------------------------------------------------------

    /// What a user may see about their own LLM access: which modes are
    /// available, whether a BYOK key is registered (fingerprint only),
    /// and their operator-mode usage against the policy. Contains no
    /// key material.
    pub fn user_access_view(&self, owner: &str) -> FapResult<serde_json::Value> {
        let policy = self.operator_policy()?;
        let usage = self.operator_usage(owner)?;
        let byok_fp = self.key_fingerprint(owner, "openai")?;
        Ok(serde_json::json!({
            "owner": owner,
            "default_mode": "byok or local (operator API is opt-in and capped)",
            "byok": {
                "openai": {
                    "registered": byok_fp.is_some(),
                    "fingerprint": byok_fp,
                }
            },
            "operator": {
                "enabled": policy.enabled,
                "available_on_this_daemon": self.registry.get("openai").is_some(),
                "policy": {
                    "max_calls_per_day": policy.max_calls_per_day,
                    "max_tokens_per_day": policy.max_tokens_per_day,
                    "max_cost_micros_per_day": policy.max_cost_micros_per_day,
                },
                "usage_today": serde_json::to_value(&usage).unwrap_or_default(),
            },
            "local": {"available": self.registry.get("ollama").is_some(), "provider": "ollama"},
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager(root: PathBuf) -> LlmAccessManager {
        let registry = Arc::new(ProviderRegistry::with_providers(
            vec![Arc::new(crate::llm::MockProvider::new())],
            "mock",
        ));
        LlmAccessManager::new(root, "test-passphrase".into(), registry)
    }

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("fap-access-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn byok_roundtrip_and_fingerprint() {
        let root = temp_root("roundtrip");
        let m = manager(root.clone());
        let fp = m.register_key("fort1ownerA", "openai", "sk-dummy-A").unwrap();
        assert_eq!(m.key_fingerprint("fort1ownerA", "openai").unwrap().as_deref(), Some(fp.as_str()));
        assert_eq!(m.load_key("fort1ownerA", "openai").unwrap(), "sk-dummy-A");
        // A different owner has no key — there is no cross-owner read.
        assert!(m.load_key("fort1ownerB", "openai").is_err());
        assert_eq!(m.key_fingerprint("fort1ownerB", "openai").unwrap(), None);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn byok_vault_file_contains_no_plaintext() {
        let root = temp_root("plaintext");
        let m = manager(root.clone());
        m.register_key("fort1ownerA", "openai", "sk-super-secret-value").unwrap();
        let raw = std::fs::read_to_string(root.join("users/fort1ownerA/llm_keys.json")).unwrap();
        assert!(!raw.contains("sk-super-secret-value"), "vault must not contain the plaintext key");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn byok_swapped_vault_does_not_decrypt() {
        // Copy owner A's vault file over owner B's: the AEAD associated
        // data binds (owner, provider), so B's load must fail even
        // though the file itself is intact.
        let root = temp_root("swap");
        let m = manager(root.clone());
        m.register_key("fort1ownerA", "openai", "sk-dummy-A").unwrap();
        let a = root.join("users/fort1ownerA/llm_keys.json");
        let b_dir = root.join("users/fort1ownerB");
        std::fs::create_dir_all(&b_dir).unwrap();
        std::fs::copy(&a, b_dir.join("llm_keys.json")).unwrap();
        // load_byok also checks the file's recorded owner.
        assert!(m.load_key("fort1ownerB", "openai").is_err());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn operator_policy_default_is_capped_and_charge_accumulates() {
        let root = temp_root("operator");
        let m = manager(root.clone());
        let resolved = ResolvedLlm {
            provider: Arc::new(crate::llm::MockProvider::new()),
            mode: AccessMode::Operator,
            owner: "fort1ownerA".into(),
        };
        m.precheck(&resolved).unwrap();
        m.charge(&resolved, &LlmUsage { tokens_in: 10, tokens_out: 5, cost_micros: 7 }).unwrap();
        let u = m.operator_usage("fort1ownerA").unwrap();
        assert_eq!(u.llm_calls, 1);
        assert_eq!(u.llm_cost_micros, 7);
        // Another owner's ledger is untouched.
        assert_eq!(m.operator_usage("fort1ownerB").unwrap().llm_calls, 0);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn byok_charge_never_touches_operator_ledger() {
        let root = temp_root("byokcharge");
        let m = manager(root.clone());
        let resolved = ResolvedLlm {
            provider: Arc::new(crate::llm::MockProvider::new()),
            mode: AccessMode::Byok,
            owner: "fort1ownerA".into(),
        };
        m.charge(&resolved, &LlmUsage { tokens_in: 1, tokens_out: 1, cost_micros: 999 }).unwrap();
        assert_eq!(m.operator_usage("fort1ownerA").unwrap().llm_calls, 0);
        std::fs::remove_dir_all(&root).ok();
    }
}
