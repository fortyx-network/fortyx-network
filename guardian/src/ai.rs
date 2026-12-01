//! AI Support (spec section 11) and AI translation drafts for announcements
//! (section 12).
//!
//! Safety design:
//! - If OPENAI_API_KEY is not configured, the feature is disabled and the
//!   rest of the bot works normally.
//! - Hard monthly cap (default $5): usage is accounted in SQLite per call
//!   (actual token usage from the API response when available, conservative
//!   estimate otherwise). Once the cap is reached, /ask falls back to a
//!   fixed message — fail-closed, the same pattern as FAP.
//! - Per-user rate limits and a FAQ cache keep costs down.
//! - The model name is configurable (OPENAI_MODEL, default gpt-5-nano).
//! - The system prompt pins the assistant to verified facts: the network is
//!   a research devnet, mainnet has NOT launched, and unimplemented or
//!   unverified features must never be presented as complete.

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::db::now_ts;
use crate::state::BotState;

const API_URL: &str = "https://api.openai.com/v1/chat/completions";

const VERIFIED_FACTS: &str = "\
FORTYX NETWORK verified facts (state only what is listed here as fact; anything else is unknown):\n\
- FORTYX NETWORK is a quantum-resistant, AI-native Layer 1 blockchain. Native asset: FYX. Contract language: FORTE.\n\
- Default signature scheme: ML-DSA-65 (post-quantum). Native ECDSA (secp256k1) accounts also exist. An EVM sub-ledger exists with chain ID 913702.\n\
- The currently running network is a public research DEVNET. MAINNET HAS NOT LAUNCHED and no launch date has been announced.\n\
- Validators run an all-Rust implementation with BFT consensus (4 validators).\n\
- A public Dashboard and Explorer exist. A browser wallet supports ML-DSA-65 signatures.\n\
- FAP is an AI-agent platform built on FORTYX (phases 1-5 and an integrated end-to-end test are complete; escrow is custodial because FORTE contracts cannot yet hold ledger value).\n\
- A Solana bridge round trip has been verified on DEVNET only. The internal FYX/WFYX bridge is not open for general use. Swap/DEX execution is not open on the resident chain.\n\
- No token listing, airdrop, or price information has been announced. Never state prices, listings, or dates.\n\
- Measured performance: about 126 TPS sustained in past measurements; 10,000 TPS is a long-term target, NOT a current capability.\n\
Rules: answer in the user's language; be concise; if a question goes beyond these facts, say you do not know and point to /docs and the official channels; never ask for a wallet connection, private key, or seed phrase; never give financial advice.";

pub enum AskOutcome {
    Answered(String),
    Disabled,
    CapReached,
    RateLimited,
    Error,
}

fn month_key() -> String {
    chrono::Utc::now().format("%Y-%m").to_string()
}

fn normalize_question(q: &str) -> String {
    q.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(['.', '?', '!', '。', '？', '！'])
        .to_string()
}

struct ChatResult {
    content: String,
    prompt_tokens: i64,
    completion_tokens: i64,
    cost_usd: f64,
}

async fn chat_completion(
    state: &BotState,
    actor_user_id: u64,
    system: &str,
    user: &str,
    max_tokens: i64,
) -> Option<ChatResult> {
    let cfg = &state.config;
    let key = cfg.openai_api_key.as_ref()?;
    let body = json!({
        "model": cfg.openai_model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_completion_tokens": max_tokens,
    });
    let resp = state
        .http_client
        .post(API_URL)
        .bearer_auth(key)
        .json(&body)
        .timeout(std::time::Duration::from_secs(45))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        tracing::warn!("AI API returned status {}", resp.status());
        return None;
    }
    let value: Value = resp.json().await.ok()?;
    let content = value
        .get("choices")?
        .get(0)?
        .get("message")?
        .get("content")?
        .as_str()?
        .trim()
        .to_string();
    if content.is_empty() {
        return None;
    }
    let (mut pt, mut ct) = (0i64, 0i64);
    if let Some(usage) = value.get("usage") {
        pt = usage.get("prompt_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
        ct = usage
            .get("completion_tokens")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
    }
    if pt == 0 && ct == 0 {
        // Conservative fallback estimate (~4 chars per token).
        pt = ((system.len() + user.len()) / 4) as i64;
        ct = (content.len() / 4) as i64;
    }
    let cost = (pt as f64 / 1_000_000.0) * cfg.ai_input_price_per_m
        + (ct as f64 / 1_000_000.0) * cfg.ai_output_price_per_m;
    state
        .db
        .record_ai_usage(actor_user_id, &month_key(), &cfg.openai_model, pt, ct, cost);
    Some(ChatResult {
        content,
        prompt_tokens: pt,
        completion_tokens: ct,
        cost_usd: cost,
    })
}

fn cap_reached(state: &BotState) -> bool {
    state.db.ai_month_spend(&month_key()) >= state.config.ai_monthly_cap_usd
}

/// /ask implementation.
pub async fn ask(state: &BotState, user_id: u64, lang: &str, question: &str) -> AskOutcome {
    if !state.config.ai_enabled() {
        return AskOutcome::Disabled;
    }
    let norm = normalize_question(question);
    if let Some(cached) = state.db.faq_get(&norm, lang) {
        return AskOutcome::Answered(cached);
    }
    let now = now_ts();
    if state.db.ai_user_calls_since(user_id, now - 60) >= state.config.ai_rate_per_min
        || state.db.ai_user_calls_since(user_id, now - 86_400) >= state.config.ai_rate_per_day
    {
        return AskOutcome::RateLimited;
    }
    if cap_reached(state) {
        return AskOutcome::CapReached;
    }

    let mut system = VERIFIED_FACTS.to_string();
    if let Some(snap) = state.monitor.read().expect("monitor lock").clone() {
        if snap.reachable {
            system.push_str(&format!(
                "\nLive status: chain_id={:?}, height={:?}, validators_online={:?}/{:?}.",
                snap.chain_id, snap.height, snap.validators_online, snap.validators_total
            ));
        }
    }
    system.push_str(&format!(
        "\nThe user is writing in language '{lang}'. Answer in that language."
    ));

    match chat_completion(state, user_id, &system, question, 700).await {
        Some(result) => {
            tracing::debug!(
                "AI ask: {}+{} tokens, ${:.5}",
                result.prompt_tokens,
                result.completion_tokens,
                result.cost_usd
            );
            state.db.faq_put(&norm, lang, &result.content);
            AskOutcome::Answered(result.content)
        }
        None => AskOutcome::Error,
    }
}

/// Produces draft translations of an announcement into the other supported
/// languages. Returns None when AI is disabled, the cap is reached, or the
/// call fails — announcements must still work without AI.
pub async fn translate_announcement(
    state: &BotState,
    source_lang: &str,
    text: &str,
) -> Option<HashMap<String, String>> {
    if !state.config.ai_enabled() || cap_reached(state) {
        return None;
    }
    let targets: Vec<&str> = crate::i18n::LANGS
        .iter()
        .copied()
        .filter(|l| *l != source_lang)
        .collect();
    if targets.is_empty() {
        return None;
    }
    let system = "You are a professional translator for the FORTYX NETWORK community. \
Translate the announcement faithfully. Do not add claims, dates, prices, or promises that are not in the source. \
Respond with ONLY a JSON object mapping language codes to translations.";
    let user = format!(
        "Source language: {source_lang}. Translate into: {}. Source text:\n{text}",
        targets.join(", ")
    );
    let result = chat_completion(state, 0, system, &user, 1200).await?;
    let raw = result
        .content
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    let parsed: Value = serde_json::from_str(raw).ok()?;
    let mut out = HashMap::new();
    for t in targets {
        if let Some(s) = parsed.get(t).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                out.insert(t.to_string(), s.trim().to_string());
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

// ---------- message translation (#global-chat support) ----------

pub enum TranslateOutcome {
    Answered(String),
    Disabled,
    CapReached,
    RateLimited,
    Error,
}

fn lang_display_name(lang: &str) -> &'static str {
    match lang {
        "ja" => "Japanese",
        "zh" => "Simplified Chinese",
        "ko" => "Korean",
        _ => "English",
    }
}

/// Translates one chat message into the requesting user's language.
///
/// This deliberately goes through the exact same accounting path as /ask:
/// the call is recorded in `ai_usage`, the per-user rate limits apply, and
/// the monthly hard cap is checked first — when the cap is reached (or no
/// API key is configured) the feature fails closed with an honest message
/// instead of bypassing the budget.
pub async fn translate_text(
    state: &BotState,
    user_id: u64,
    target_lang: &str,
    text: &str,
) -> TranslateOutcome {
    if !state.config.ai_enabled() {
        return TranslateOutcome::Disabled;
    }
    let now = now_ts();
    if state.db.ai_user_calls_since(user_id, now - 60) >= state.config.ai_rate_per_min
        || state.db.ai_user_calls_since(user_id, now - 86_400) >= state.config.ai_rate_per_day
    {
        return TranslateOutcome::RateLimited;
    }
    if cap_reached(state) {
        return TranslateOutcome::CapReached;
    }
    let system = format!(
        "You are a professional translator for a multilingual community chat. \
Translate the user's message into {}. Preserve meaning, tone, mentions, links and formatting. \
Output ONLY the translation, with no commentary, quotes, or explanations.",
        lang_display_name(target_lang)
    );
    let snippet: String = text.chars().take(2_000).collect();
    match chat_completion(state, user_id, &system, &snippet, 1_000).await {
        Some(result) => TranslateOutcome::Answered(result.content),
        None => TranslateOutcome::Error,
    }
}
