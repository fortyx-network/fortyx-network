//! LLM provider abstraction.
//!
//! Inference is off-chain only. Providers are interchangeable at runtime
//! through [`ProviderRegistry`]. Every provider failure is normalised to
//! `FapError::LlmUnavailable` so the runtime can pause tasks safely instead
//! of retry-looping against a dead API.
//!
//! The mock provider is deterministic and is what tests run against; it
//! also defines the offline behaviour of the daemon. A real provider's
//! output is parsed by the planner as *untrusted data*.

use crate::error::{FapError, FapResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub system: String,
    pub user: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmUsage {
    pub tokens_in: u64,
    pub tokens_out: u64,
    /// Estimated cost in micro-USD (provider list-price estimate; the mock
    /// and local providers report 0).
    pub cost_micros: u64,
}

#[derive(Debug, Clone)]
pub struct LlmResponse {
    pub text: String,
    pub usage: LlmUsage,
    pub provider: String,
    pub model: String,
}

pub type LlmFuture<'a> = Pin<Box<dyn Future<Output = FapResult<LlmResponse>> + Send + 'a>>;

pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;
    fn model(&self) -> &str;
    fn complete<'a>(&'a self, req: &'a LlmRequest) -> LlmFuture<'a>;
    /// Derive a provider identical except for the model, for per-agent
    /// model selection (Phase 5). The default returns `None` — the
    /// access layer then refuses a model override for this provider
    /// instead of silently ignoring it. Keys never leave the provider
    /// value: derivation happens inside the implementation.
    fn with_model(&self, _model: &str) -> Option<Arc<dyn LlmProvider>> {
        None
    }
}

/// Per-agent, per-day LLM budget. Enforced by the runtime against the
/// persisted usage counters before and after every call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmBudget {
    pub max_calls_per_day: u64,
    pub max_tokens_per_day: u64,
    pub max_cost_micros_per_day: u64,
}

impl Default for LlmBudget {
    fn default() -> Self {
        // Conservative Phase 1 defaults: plenty for read-only assistance,
        // far too small for a runaway loop to do damage.
        Self { max_calls_per_day: 200, max_tokens_per_day: 200_000, max_cost_micros_per_day: 5_000_000 }
    }
}

impl LlmBudget {
    pub fn check_before(&self, usage: &crate::store::UsageCounters) -> FapResult<()> {
        if usage.llm_calls >= self.max_calls_per_day {
            return Err(FapError::LlmBudgetExceeded(format!(
                "daily LLM call cap reached ({}/{})",
                usage.llm_calls, self.max_calls_per_day
            )));
        }
        if usage.llm_tokens_in + usage.llm_tokens_out >= self.max_tokens_per_day {
            return Err(FapError::LlmBudgetExceeded("daily LLM token cap reached".into()));
        }
        if usage.llm_cost_micros >= self.max_cost_micros_per_day {
            return Err(FapError::LlmBudgetExceeded("daily LLM cost cap reached".into()));
        }
        Ok(())
    }
}

/// Deterministic offline provider.
///
/// Behaviour:
/// - If the user prompt contains `PLAN:` followed by a JSON object, that
///   object is returned verbatim (lets tests and operators script exact
///   plans, including hostile ones for security tests).
/// - If the prompt contains `FORCE_LLM_OUTAGE`, the call fails with
///   `LlmUnavailable` (outage simulation for pause/resume tests).
/// - Otherwise it returns a read-only plan (chain status + owner balance),
///   the safe default behaviour for an agent with no better idea.
pub struct MockProvider {
    model: String,
}

impl MockProvider {
    pub fn new() -> Self {
        Self { model: "mock-1".into() }
    }
}

impl Default for MockProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl LlmProvider for MockProvider {
    fn name(&self) -> &str {
        "mock"
    }
    fn model(&self) -> &str {
        &self.model
    }
    fn with_model(&self, model: &str) -> Option<Arc<dyn LlmProvider>> {
        Some(Arc::new(MockProvider { model: model.to_string() }))
    }
    fn complete<'a>(&'a self, req: &'a LlmRequest) -> LlmFuture<'a> {
        Box::pin(async move {
            if req.user.contains("FORCE_LLM_OUTAGE") {
                return Err(FapError::LlmUnavailable("mock outage (forced)".into()));
            }
            // Phase 3 developer-pipeline fixtures: deterministic
            // canned replies so the generate → compile → test → audit
            // pipeline is exercisable without a real LLM. A spec
            // containing MOCK_BROKEN_ONCE first yields uncompilable
            // source; the repair retry (feedback present) yields the
            // corrected source — exercising the repair loop.
            if req.system.contains("Developer Agent generating a FORTE contract") {
                let broken = req.user.contains("MOCK_BROKEN_ONCE")
                    && !req.user.contains("previous attempt failed");
                let text = if broken {
                    "```forte\ncontract MockCounter {\n  state count: u64 = ;\n}\n```".to_string()
                } else {
                    "```forte\ncontract MockCounter {\n  state count: u64 = 0;\n\n  pub fn increment(by: u64) -> u64 {\n    require (by > 0 && by <= 100);\n    set count = count + by;\n    return count;\n  }\n\n  pub view fn get() -> u64 {\n    return count;\n  }\n}\n```".to_string()
                };
                return Ok(LlmResponse {
                    text,
                    usage: LlmUsage { tokens_in: 120, tokens_out: 90, cost_micros: 0 },
                    provider: "mock".into(),
                    model: self.model.clone(),
                });
            }
            if req.system.contains("You write unit tests for a compiled FORTE contract") {
                let text = serde_json::json!({"tests": [
                    {"name": "increment_adds", "function": "increment", "args": {"by": 5},
                     "caller": "anyone", "expect_return": 5, "expect_storage": {"count": 5}},
                    {"name": "increment_rejects_zero", "function": "increment", "args": {"by": 0},
                     "caller": "owner", "expect_failure": true},
                    {"name": "get_reads_back", "function": "get", "args": {},
                     "caller": "anyone", "expect_return": 5}
                ]})
                .to_string();
                return Ok(LlmResponse {
                    text,
                    usage: LlmUsage { tokens_in: 80, tokens_out: 60, cost_micros: 0 },
                    provider: "mock".into(),
                    model: self.model.clone(),
                });
            }
            let text = if let Some(idx) = req.user.find("PLAN:") {
                req.user[idx + 5..].trim().to_string()
            } else {
                serde_json::json!({
                    "rationale": "mock default: observe only",
                    "steps": [
                        {"action": "read_chain_status"},
                        {"action": "read_balance", "address": "OWNER"}
                    ]
                })
                .to_string()
            };
            let words = req.user.split_whitespace().count() as u64;
            Ok(LlmResponse {
                text,
                usage: LlmUsage { tokens_in: words * 2, tokens_out: 32, cost_micros: 0 },
                provider: "mock".into(),
                model: self.model.clone(),
            })
        })
    }
}

/// OpenAI chat-completions provider. The API key is read from the
/// `OPENAI_API_KEY` environment variable at construction and never stored.
pub struct OpenAiProvider {
    model: String,
    api_key: String,
    base_url: String,
    rate_in_micros_per_1k: u64,
    rate_out_micros_per_1k: u64,
    client: reqwest::Client,
}

/// OpenAI list-price estimates in micro-USD per 1k tokens, by model.
/// Sources (checked 2026-11-28): OpenAI pricing page as aggregated by
/// multiple trackers — gpt-5-nano $0.05 in / $0.40 out per 1M tokens,
/// gpt-4.1-nano $0.10 / $0.40, gpt-4o-mini $0.15 / $0.60. Unknown models
/// fall back to the gpt-4o-mini class so cost accounting over-estimates
/// rather than under-estimates for the cheap tier. Accounting is an
/// estimate (the provider's invoice is authoritative).
pub fn openai_rates_micros_per_1k(model: &str) -> (u64, u64) {
    if model.starts_with("gpt-5-nano") {
        (50, 400)
    } else if model.starts_with("gpt-4.1-nano") {
        (100, 400)
    } else if model.starts_with("gpt-4o-mini") {
        (150, 600)
    } else {
        (150, 600)
    }
}

impl OpenAiProvider {
    pub fn from_env() -> FapResult<Self> {
        let api_key = std::env::var("OPENAI_API_KEY")
            .map_err(|_| FapError::NotEnabled("OPENAI_API_KEY is not set".into()))?;
        if api_key.trim().is_empty() {
            return Err(FapError::NotEnabled("OPENAI_API_KEY is set but empty".into()));
        }
        let model = std::env::var("FAP_LLM_MODEL").unwrap_or_else(|_| "gpt-4o-mini".into());
        Self::new(&model, api_key)
    }

    /// Construct with an explicit key (Phase 5 BYOK / operator paths).
    /// The key lives only inside this provider value; it is never
    /// logged, serialised or returned by any accessor. The base URL
    /// defaults to the public OpenAI endpoint and can be overridden
    /// with `FAP_OPENAI_BASE_URL` (local gateways and tests).
    pub fn new(model: &str, api_key: String) -> FapResult<Self> {
        if api_key.trim().is_empty() {
            return Err(FapError::Invalid("openai api key must not be empty".into()));
        }
        let (rate_in_micros_per_1k, rate_out_micros_per_1k) = openai_rates_micros_per_1k(model);
        Ok(Self {
            model: model.to_string(),
            api_key,
            base_url: std::env::var("FAP_OPENAI_BASE_URL")
                .unwrap_or_else(|_| "https://api.openai.com/v1".into()),
            rate_in_micros_per_1k,
            rate_out_micros_per_1k,
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .map_err(|e| FapError::Io(e.to_string()))?,
        })
    }

    /// Same key and endpoint, different model (per-agent model
    /// selection without exposing the key to the caller).
    pub fn with_model(&self, model: &str) -> Self {
        let (rate_in_micros_per_1k, rate_out_micros_per_1k) = openai_rates_micros_per_1k(model);
        Self {
            model: model.to_string(),
            api_key: self.api_key.clone(),
            base_url: self.base_url.clone(),
            rate_in_micros_per_1k,
            rate_out_micros_per_1k,
            client: self.client.clone(),
        }
    }

    /// Same key and model, different endpoint (tests / local gateways).
    pub fn with_base_url(&self, base_url: &str) -> Self {
        Self {
            model: self.model.clone(),
            api_key: self.api_key.clone(),
            base_url: base_url.to_string(),
            rate_in_micros_per_1k: self.rate_in_micros_per_1k,
            rate_out_micros_per_1k: self.rate_out_micros_per_1k,
            client: self.client.clone(),
        }
    }
}

impl LlmProvider for OpenAiProvider {
    fn name(&self) -> &str {
        "openai"
    }
    fn model(&self) -> &str {
        &self.model
    }
    fn with_model(&self, model: &str) -> Option<Arc<dyn LlmProvider>> {
        Some(Arc::new(OpenAiProvider::with_model(self, model)))
    }
    fn complete<'a>(&'a self, req: &'a LlmRequest) -> LlmFuture<'a> {
        Box::pin(async move {
            let body = serde_json::json!({
                "model": self.model,
                "messages": [
                    {"role": "system", "content": req.system},
                    {"role": "user", "content": req.user},
                ],
            });
            let resp = self
                .client
                .post(format!("{}/chat/completions", self.base_url))
                .bearer_auth(&self.api_key)
                .json(&body)
                .send()
                .await
                .map_err(|e| FapError::LlmUnavailable(format!("openai request failed: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                return Err(FapError::LlmUnavailable(format!("openai http {status}")));
            }
            let v: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| FapError::LlmUnavailable(format!("openai decode failed: {e}")))?;
            let text = v["choices"][0]["message"]["content"]
                .as_str()
                .ok_or_else(|| FapError::LlmUnavailable("openai response missing content".into()))?
                .to_string();
            let tokens_in = v["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
            let tokens_out = v["usage"]["completion_tokens"].as_u64().unwrap_or(0);
            let cost = tokens_in * self.rate_in_micros_per_1k / 1000
                + tokens_out * self.rate_out_micros_per_1k / 1000;
            Ok(LlmResponse {
                text,
                usage: LlmUsage { tokens_in, tokens_out, cost_micros: cost },
                provider: "openai".into(),
                model: self.model.clone(),
            })
        })
    }
}

/// Local LLM via Ollama's chat API (no key, no cost).
pub struct OllamaProvider {
    model: String,
    base_url: String,
    client: reqwest::Client,
}

impl OllamaProvider {
    pub fn from_env() -> Self {
        Self {
            model: std::env::var("FAP_OLLAMA_MODEL").unwrap_or_else(|_| "llama3.1".into()),
            base_url: std::env::var("FAP_OLLAMA_URL").unwrap_or_else(|_| "http://127.0.0.1:11434".into()),
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(60))
                .build()
                .unwrap_or_default(),
        }
    }

    /// Same local endpoint, different model (per-agent model selection
    /// for the local-LLM access mode).
    pub fn with_model(&self, model: &str) -> Self {
        Self {
            model: model.to_string(),
            base_url: self.base_url.clone(),
            client: self.client.clone(),
        }
    }
}

impl LlmProvider for OllamaProvider {
    fn name(&self) -> &str {
        "ollama"
    }
    fn model(&self) -> &str {
        &self.model
    }
    fn with_model(&self, model: &str) -> Option<Arc<dyn LlmProvider>> {
        Some(Arc::new(OllamaProvider::with_model(self, model)))
    }
    fn complete<'a>(&'a self, req: &'a LlmRequest) -> LlmFuture<'a> {
        Box::pin(async move {
            let body = serde_json::json!({
                "model": self.model,
                "stream": false,
                "messages": [
                    {"role": "system", "content": req.system},
                    {"role": "user", "content": req.user},
                ],
            });
            let resp = self
                .client
                .post(format!("{}/api/chat", self.base_url))
                .json(&body)
                .send()
                .await
                .map_err(|e| FapError::LlmUnavailable(format!("ollama request failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(FapError::LlmUnavailable(format!("ollama http {}", resp.status())));
            }
            let v: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| FapError::LlmUnavailable(format!("ollama decode failed: {e}")))?;
            let text = v["message"]["content"]
                .as_str()
                .ok_or_else(|| FapError::LlmUnavailable("ollama response missing content".into()))?
                .to_string();
            Ok(LlmResponse {
                text,
                usage: LlmUsage {
                    tokens_in: v["prompt_eval_count"].as_u64().unwrap_or(0),
                    tokens_out: v["eval_count"].as_u64().unwrap_or(0),
                    cost_micros: 0,
                },
                provider: "ollama".into(),
                model: self.model.clone(),
            })
        })
    }
}

/// Runtime-switchable provider registry.
pub struct ProviderRegistry {
    providers: HashMap<String, Arc<dyn LlmProvider>>,
    current: RwLock<String>,
}

impl ProviderRegistry {
    pub fn new() -> Self {
        let mut providers: HashMap<String, Arc<dyn LlmProvider>> = HashMap::new();
        providers.insert("mock".into(), Arc::new(MockProvider::new()));
        providers.insert("ollama".into(), Arc::new(OllamaProvider::from_env()));
        if let Ok(p) = OpenAiProvider::from_env() {
            providers.insert("openai".into(), Arc::new(p));
        }
        Self { providers, current: RwLock::new("mock".into()) }
    }

    /// Registry with an explicitly injected provider set (tests).
    pub fn with_providers(list: Vec<Arc<dyn LlmProvider>>, initial: &str) -> Self {
        let mut providers = HashMap::new();
        for p in list {
            providers.insert(p.name().to_string(), p);
        }
        Self { providers, current: RwLock::new(initial.to_string()) }
    }

    pub fn current_name(&self) -> String {
        self.current.read().unwrap().clone()
    }

    pub fn current(&self) -> FapResult<Arc<dyn LlmProvider>> {
        let name = self.current_name();
        self.get(&name)
            .ok_or_else(|| FapError::NotEnabled(format!("llm provider {name} is not available")))
    }

    /// Look up a registered provider by name (Phase 5 access modes
    /// resolve per-agent providers from the registry).
    pub fn get(&self, name: &str) -> Option<Arc<dyn LlmProvider>> {
        self.providers.get(name).cloned()
    }

    pub fn switch(&self, name: &str) -> FapResult<()> {
        if !self.providers.contains_key(name) {
            return Err(FapError::NotEnabled(format!(
                "llm provider {name} is not available (registered: {})",
                self.available().join(", ")
            )));
        }
        *self.current.write().unwrap() = name.to_string();
        Ok(())
    }

    pub fn available(&self) -> Vec<String> {
        let mut v: Vec<String> = self.providers.keys().cloned().collect();
        v.sort();
        v
    }
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_default_plan_is_readonly() {
        let p = MockProvider::new();
        let r = p
            .complete(&LlmRequest { system: "s".into(), user: "check things".into() })
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&r.text).unwrap();
        for step in v["steps"].as_array().unwrap() {
            let a = step["action"].as_str().unwrap();
            assert!(a.starts_with("read_"), "mock default must be read-only, got {a}");
        }
    }

    #[tokio::test]
    async fn mock_outage_is_unavailable() {
        let p = MockProvider::new();
        let err = p
            .complete(&LlmRequest { system: "s".into(), user: "FORCE_LLM_OUTAGE".into() })
            .await
            .unwrap_err();
        assert!(matches!(err, FapError::LlmUnavailable(_)));
    }

    #[test]
    fn openai_rates_match_published_cheap_tier() {
        // $0.05/$0.40 per 1M tokens = 50/400 micro-USD per 1k.
        assert_eq!(openai_rates_micros_per_1k("gpt-5-nano"), (50, 400));
        assert_eq!(openai_rates_micros_per_1k("gpt-5-nano-2025-08-07"), (50, 400));
        assert_eq!(openai_rates_micros_per_1k("gpt-4.1-nano"), (100, 400));
        assert_eq!(openai_rates_micros_per_1k("gpt-4o-mini"), (150, 600));
        // Unknown models use the conservative 4o-mini class.
        assert_eq!(openai_rates_micros_per_1k("some-future-model"), (150, 600));
    }

    #[test]
    fn budget_check_trips() {
        let b = LlmBudget { max_calls_per_day: 2, max_tokens_per_day: 1000, max_cost_micros_per_day: 10 };
        let mut u = crate::store::UsageCounters::default();
        u.roll();
        assert!(b.check_before(&u).is_ok());
        u.llm_calls = 2;
        assert!(matches!(b.check_before(&u), Err(FapError::LlmBudgetExceeded(_))));
    }
}
