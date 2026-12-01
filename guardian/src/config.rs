//! Runtime configuration, loaded exclusively from environment variables.
//! Secrets (bot token, API key) are read here and never logged or persisted.

use anyhow::{Context, Result};

#[derive(Debug, Clone)]
pub struct Config {
    /// Discord bot token (DISCORD_TOKEN). Required.
    pub discord_token: String,
    /// Optional guild ID; when set, slash commands are registered guild-scoped
    /// (instant availability). Otherwise they are registered globally.
    pub guild_id: Option<u64>,
    pub database_path: String,
    pub locales_dir: String,

    // --- Network monitor ---
    pub dashboard_api_base: String,
    pub explorer_api_base: String,
    pub evm_rpc_url: String,
    pub monitor_evm_enabled: bool,
    pub monitor_interval_secs: u64,
    pub monitor_alert_cooldown_secs: i64,

    // --- Public links ---
    pub public_dashboard_url: String,
    pub public_explorer_url: String,

    // --- AI support ---
    pub openai_api_key: Option<String>,
    pub openai_model: String,
    pub ai_monthly_cap_usd: f64,
    pub ai_input_price_per_m: f64,
    pub ai_output_price_per_m: f64,
    pub ai_rate_per_min: i64,
    pub ai_rate_per_day: i64,

    // --- Security / verification tuning ---
    pub staff_role_names: Vec<String>,
    pub trusted_domains: Vec<String>,
    pub captcha_risk_threshold: i64,
    pub verify_cooldown_secs: i64,
    pub verify_challenge_ttl_secs: i64,
    pub timeout_stage2_minutes: i64,
    pub timeout_stage3_minutes: i64,

    // --- Community (GM/GN reactions) ---
    /// Minimum seconds between GM/GN reactions for the same user.
    pub gm_user_cooldown_secs: i64,
    /// Minimum seconds between GM/GN reactions in the channel as a whole
    /// (keeps bursts of greetings from turning into reaction spam and
    /// stays well inside Discord's reaction rate limits).
    pub gm_channel_cooldown_secs: i64,
    /// Personal GM ranking in /gm-stats. OFF by default; the owner can
    /// enable it via GM_RANKING_ENABLED only.
    pub gm_ranking_enabled: bool,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => default,
    }
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<T>().ok())
        .unwrap_or(default)
}

fn env_list(key: &str, default: &[&str]) -> Vec<String> {
    match std::env::var(key) {
        Ok(v) => v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => default.iter().map(|s| s.to_string()).collect(),
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let discord_token = std::env::var("DISCORD_TOKEN")
            .context("DISCORD_TOKEN is not set; the bot cannot start without it")?;
        if discord_token.trim().is_empty() {
            anyhow::bail!("DISCORD_TOKEN is empty");
        }
        let openai_api_key = std::env::var("OPENAI_API_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        Ok(Self {
            discord_token,
            guild_id: std::env::var("GUILD_ID")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok()),
            database_path: env_or("DATABASE_PATH", "data/guardian.sqlite3"),
            locales_dir: env_or("LOCALES_DIR", "locales"),
            dashboard_api_base: env_or("DASHBOARD_API_BASE", "http://127.0.0.1:8781")
                .trim_end_matches('/')
                .to_string(),
            explorer_api_base: env_or("EXPLORER_API_BASE", "http://127.0.0.1:8782")
                .trim_end_matches('/')
                .to_string(),
            evm_rpc_url: env_or("EVM_RPC_URL", "http://127.0.0.1:18745"),
            monitor_evm_enabled: env_bool("MONITOR_EVM_ENABLED", false),
            monitor_interval_secs: env_parse("MONITOR_INTERVAL_SECS", 60),
            monitor_alert_cooldown_secs: env_parse("MONITOR_ALERT_COOLDOWN_SECS", 1800),
            public_dashboard_url: env_or(
                "PUBLIC_DASHBOARD_URL",
                "https://fortyx-dashboard.zerolayer-tools-01.workers.dev",
            ),
            public_explorer_url: env_or(
                "PUBLIC_EXPLORER_URL",
                "https://fortyx-explorer.zerolayer-tools-01.workers.dev",
            ),
            openai_api_key,
            openai_model: env_or("OPENAI_MODEL", "gpt-5-nano"),
            ai_monthly_cap_usd: env_parse("AI_MONTHLY_CAP_USD", 5.0),
            ai_input_price_per_m: env_parse("AI_INPUT_PRICE_PER_M", 0.05),
            ai_output_price_per_m: env_parse("AI_OUTPUT_PRICE_PER_M", 0.40),
            ai_rate_per_min: env_parse("AI_RATE_PER_MIN", 3),
            ai_rate_per_day: env_parse("AI_RATE_PER_DAY", 20),
            staff_role_names: env_list(
                "STAFF_ROLE_NAMES",
                &["Founder", "Administrator", "Moderator", "Core Developer"],
            ),
            trusted_domains: env_list(
                "TRUSTED_DOMAINS",
                &[
                    "fortyx.dpdns.org",
                    "zerolayer-tools-01.workers.dev",
                    "discord.com",
                    "discordapp.com",
                    "github.com",
                    "docs.rs",
                    "crates.io",
                    "solana.com",
                ],
            ),
            captcha_risk_threshold: env_parse("CAPTCHA_RISK_THRESHOLD", 40),
            verify_cooldown_secs: env_parse("VERIFY_COOLDOWN_SECS", 3600),
            verify_challenge_ttl_secs: env_parse("VERIFY_CHALLENGE_TTL_SECS", 300),
            timeout_stage2_minutes: env_parse("TIMEOUT_STAGE2_MINUTES", 10),
            timeout_stage3_minutes: env_parse("TIMEOUT_STAGE3_MINUTES", 60),
            gm_user_cooldown_secs: env_parse("GM_USER_COOLDOWN_SECS", 600),
            gm_channel_cooldown_secs: env_parse("GM_CHANNEL_COOLDOWN_SECS", 10),
            gm_ranking_enabled: env_bool("GM_RANKING_ENABLED", false),
        })
    }

    /// Whether the AI support feature can run at all.
    pub fn ai_enabled(&self) -> bool {
        self.openai_api_key.is_some()
    }
}
