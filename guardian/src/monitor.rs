//! FORTYX Network Monitor (spec section 9).
//!
//! Read-only polling of the VPS loopback proxies (127.0.0.1:8781 Dashboard
//! side / 8782 Explorer side). The proxy enforces a read-only allowlist, so
//! the monitor can never reach a write route. The backend on :8765 is NOT
//! used because it also serves write routes.
//!
//! Honesty rule: block generation time and block interval do not exist in
//! the chain's data (blocks carry no timestamps and the chain is
//! transaction-driven), so the UI displays them as "Unavailable" instead of
//! inventing values. `sampled_at`-style fields are never presented as block
//! times.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use serenity::builder::{CreateMessage, EditMessage};
use serenity::model::id::{GuildId, MessageId};
use serenity::prelude::Context;

use crate::db::now_ts;
use crate::state::BotState;
use crate::util;
use crate::util::{base_embed, COLOR_ALERT, COLOR_OK, COLOR_PRIMARY};

#[derive(Debug, Clone, Default)]
pub struct NodeInfo {
    pub index: u64,
    pub online: bool,
    pub height: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct MonitorSnapshot {
    pub fetched_at: i64,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub chain_id: Option<String>,
    pub height: Option<u64>,
    pub validators_total: Option<u64>,
    pub validators_online: Option<u64>,
    pub network_condition: Option<String>,
    pub nodes: Vec<NodeInfo>,
    pub explorer_indexed_height: Option<u64>,
    pub explorer_lag: Option<i64>,
    pub explorer_error: bool,
    pub evm_chain_id: Option<u64>,
    pub evm_height: Option<u64>,
    pub evm_syncing: Option<bool>,
    /// English problem descriptions (empty = healthy).
    pub problems: Vec<String>,
    pub healthy: bool,
}

fn j_u64(v: &Value, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(x) = v.get(k) {
            if let Some(n) = x.as_u64() {
                return Some(n);
            }
            if let Some(s) = x.as_str() {
                if let Ok(n) = s.parse::<u64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn j_str(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
            return Some(s.to_string());
        }
    }
    None
}

async fn get_json(client: &reqwest::Client, url: &str) -> Option<Value> {
    let resp = client
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<Value>().await.ok()
}

async fn evm_rpc(client: &reqwest::Client, base: &str, method: &str) -> Option<Value> {
    let resp = client
        .post(base)
        .timeout(Duration::from_secs(5))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}))
        .send()
        .await
        .ok()?;
    let body = resp.json::<Value>().await.ok()?;
    body.get("result").cloned()
}

fn parse_hex_u64(v: &Value) -> Option<u64> {
    v.as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
}

pub async fn fetch_snapshot(state: &BotState) -> MonitorSnapshot {
    let cfg = &state.config;
    let client = &state.http_client;
    let mut snap = MonitorSnapshot {
        fetched_at: now_ts(),
        ..Default::default()
    };
    let i18n = &state.i18n;

    let started = std::time::Instant::now();
    let status = get_json(client, &format!("{}/api/status", cfg.dashboard_api_base)).await;
    snap.latency_ms = Some(started.elapsed().as_millis() as u64);

    let status = match status {
        Some(s) => {
            snap.reachable = true;
            s
        }
        None => {
            snap.problems.push(i18n.t("en", "monitor.problem.api_unreachable"));
            snap.healthy = false;
            return snap;
        }
    };

    snap.chain_id = j_str(&status, &["chain_id", "chainId", "network"]);
    snap.height = j_u64(&status, &["height", "latest_height", "tip", "block_height"]);
    snap.network_condition = j_str(&status, &["network_condition", "condition"]);

    if let Some(nodes) = status.get("nodes").and_then(|n| n.as_array()) {
        for (i, n) in nodes.iter().enumerate() {
            snap.nodes.push(NodeInfo {
                index: j_u64(n, &["index", "id"]).unwrap_or(i as u64),
                online: n
                    .get("online")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false),
                height: j_u64(n, &["height", "latest_height"]),
            });
        }
    }
    snap.validators_total = match status.get("validators") {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::Array(a)) => Some(a.len() as u64),
        _ => {
            if snap.nodes.is_empty() {
                None
            } else {
                Some(snap.nodes.len() as u64)
            }
        }
    };
    snap.validators_online = j_u64(&status, &["online_nodes", "online_validators"]).or_else(|| {
        if snap.nodes.is_empty() {
            None
        } else {
            Some(snap.nodes.iter().filter(|n| n.online).count() as u64)
        }
    });

    if snap.chain_id.is_none() {
        if let Some(overview) =
            get_json(client, &format!("{}/api/overview", cfg.dashboard_api_base)).await
        {
            snap.chain_id = j_str(&overview, &["chain_id", "chainId", "network"]);
            if snap.height.is_none() {
                snap.height = j_u64(&overview, &["height", "latest_height"]);
            }
        }
    }

    // Explorer side: indexed height / error state.
    if let Some(health) = get_json(client, &format!("{}/api/health", cfg.explorer_api_base)).await
    {
        snap.explorer_indexed_height = j_u64(&health, &["indexed_height", "height"]);
        snap.explorer_error = health
            .get("last_error")
            .map(|e| !e.is_null())
            .unwrap_or(false);
        if let (Some(h), Some(idx)) = (snap.height, snap.explorer_indexed_height) {
            snap.explorer_lag = Some(h as i64 - idx as i64);
        }
    }

    // Optional EVM read-only checks (eth_chainId / eth_blockNumber /
    // eth_syncing only). Disabled by default.
    if cfg.monitor_evm_enabled {
        if let Some(v) = evm_rpc(client, &cfg.evm_rpc_url, "eth_chainId").await {
            snap.evm_chain_id = parse_hex_u64(&v);
        }
        if let Some(v) = evm_rpc(client, &cfg.evm_rpc_url, "eth_blockNumber").await {
            snap.evm_height = parse_hex_u64(&v);
        }
        if let Some(v) = evm_rpc(client, &cfg.evm_rpc_url, "eth_syncing").await {
            // eth_syncing returns `false` when not syncing, an object while syncing.
            snap.evm_syncing = Some(v.as_bool().unwrap_or(v.is_object()));
        }
    }

    // ---- health evaluation ----
    if let (Some(total), Some(online)) = (snap.validators_total, snap.validators_online) {
        if online < total {
            snap.problems.push(i18n.tf(
                "en",
                "monitor.problem.validators_offline",
                &[("online", &online.to_string()), ("total", &total.to_string())],
            ));
        }
    }
    if let Some(cond) = &snap.network_condition {
        if cond != "quorum_observed" {
            snap.problems.push(i18n.tf(
                "en",
                "monitor.problem.condition",
                &[("condition", cond)],
            ));
        }
    }
    if let Some(lag) = snap.explorer_lag {
        if lag > 5 {
            snap.problems.push(i18n.tf(
                "en",
                "monitor.problem.explorer_lag",
                &[("lag", &lag.to_string())],
            ));
        }
    }
    if snap.explorer_error {
        snap.problems.push(i18n.t("en", "monitor.problem.explorer_error"));
    }
    snap.healthy = snap.problems.is_empty();
    snap
}

/// Builds the status embed in the requested language. Block time / interval
/// are always rendered as "not recorded" — see the module docs.
pub fn status_embed(state: &BotState, snap: &MonitorSnapshot, lang: &str) -> serenity::builder::CreateEmbed {
    let i18n = &state.i18n;
    let una = i18n.t(lang, "unavailable");
    let opt = |v: Option<String>| v.unwrap_or_else(|| una.clone());
    let health = if snap.healthy {
        i18n.t(lang, "status.healthy")
    } else {
        i18n.t(lang, "status.unhealthy")
    };
    let validators = match (snap.validators_online, snap.validators_total) {
        (Some(o), Some(t)) => format!("{o}/{t}"),
        _ => una.clone(),
    };
    let updated = chrono::DateTime::from_timestamp(snap.fetched_at, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| una.clone());

    let mut embed = base_embed(
        if snap.healthy { COLOR_PRIMARY } else { COLOR_ALERT },
        i18n.t(lang, "status.title"),
        health,
    )
    .field(i18n.t(lang, "status.chain_id"), opt(snap.chain_id.clone()), true)
    .field(
        i18n.t(lang, "status.height"),
        opt(snap.height.map(|h| h.to_string())),
        true,
    )
    .field(i18n.t(lang, "status.validators"), validators, true)
    .field(
        i18n.t(lang, "status.condition"),
        opt(snap.network_condition.clone()),
        true,
    )
    .field(
        i18n.t(lang, "status.explorer_lag"),
        opt(snap.explorer_lag.map(|l| l.to_string())),
        true,
    )
    .field(
        i18n.t(lang, "status.latency"),
        opt(snap.latency_ms.map(|l| format!("{l} ms"))),
        true,
    )
    .field(
        i18n.t(lang, "status.block_time"),
        i18n.t(lang, "status.not_recorded"),
        true,
    )
    .field(
        i18n.t(lang, "status.block_interval"),
        i18n.t(lang, "status.not_recorded"),
        true,
    )
    .field(i18n.t(lang, "status.updated"), updated, false);

    if state.config.monitor_evm_enabled {
        embed = embed
            .field(
                i18n.t(lang, "status.evm_chain_id"),
                opt(snap.evm_chain_id.map(|c| c.to_string())),
                true,
            )
            .field(
                i18n.t(lang, "status.evm_height"),
                opt(snap.evm_height.map(|h| h.to_string())),
                true,
            )
            .field(
                i18n.t(lang, "status.evm_syncing"),
                opt(snap.evm_syncing.map(|s| s.to_string())),
                true,
            );
    }
    if !snap.problems.is_empty() {
        embed = embed.field("⚠", snap.problems.join("\n"), false);
    }
    embed
}

async fn update_status_message(ctx: &Context, state: &BotState, guild_id: GuildId, snap: &MonitorSnapshot) {
    let Some(ch) = util::channel_id(state, guild_id, "network-status") else {
        return;
    };
    let embed = status_embed(state, snap, "en");
    let key = format!("status_msg:{}", guild_id.get());
    let existing = state
        .db
        .get_setting(&key)
        .and_then(|v| v.parse::<u64>().ok())
        .map(MessageId::new);
    if let Some(mid) = existing {
        match ch
            .edit_message(&ctx.http, mid, EditMessage::new().embed(embed.clone()))
            .await
        {
            Ok(_) => return,
            Err(_) => {
                // Message deleted or inaccessible: recreate below.
            }
        }
    }
    if let Ok(msg) = ch
        .send_message(&ctx.http, CreateMessage::new().embed(embed))
        .await
    {
        state.db.set_setting(&key, &msg.id.get().to_string());
    }
}

async fn handle_alerts(ctx: &Context, state: &BotState, guild_id: GuildId, snap: &MonitorSnapshot) {
    let key = format!("monitor_healthy:{}", guild_id.get());
    let prev_healthy = state.db.get_setting(&key).map(|v| v == "1");
    let now = now_ts();

    if snap.healthy {
        if prev_healthy == Some(false) {
            util::post_to_channel(
                ctx,
                state,
                guild_id,
                "network-alerts",
                base_embed(
                    COLOR_OK,
                    state.i18n.t("en", "monitor.recovered.title"),
                    state.i18n.t("en", "monitor.recovered.body"),
                ),
            )
            .await;
        }
        state.db.set_setting(&key, "1");
        return;
    }

    // Unhealthy: alert on transition, then at most once per cooldown.
    let last_key = format!("monitor_last_alert:{}", guild_id.get());
    let last_alert: i64 = state
        .db
        .get_setting(&last_key)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let transition = prev_healthy != Some(false);
    if transition || now - last_alert >= state.config.monitor_alert_cooldown_secs {
        let body = format!(
            "{}\n{}",
            state.i18n.t("en", "monitor.alert.body"),
            snap.problems.join("\n")
        );
        util::post_to_channel(
            ctx,
            state,
            guild_id,
            "network-alerts",
            base_embed(COLOR_ALERT, state.i18n.t("en", "monitor.alert.title"), body),
        )
        .await;
        state.db.set_setting(&last_key, &now.to_string());
    }
    state.db.set_setting(&key, "0");
}

pub async fn run_loop(ctx: Context, state: Arc<BotState>, guild_id: GuildId) {
    let interval = state.config.monitor_interval_secs.max(15);
    loop {
        let snap = fetch_snapshot(&state).await;
        let healthy = snap.healthy;
        {
            let mut guard = state.monitor.write().expect("monitor lock poisoned");
            *guard = Some(snap.clone());
        }
        tracing::debug!(healthy, height = ?snap.height, "monitor snapshot");
        update_status_message(&ctx, &state, guild_id, &snap).await;
        handle_alerts(&ctx, &state, guild_id, &snap).await;
        tokio::time::sleep(Duration::from_secs(interval)).await;
    }
}
