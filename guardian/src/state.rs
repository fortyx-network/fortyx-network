//! Shared bot state, stored in Serenity's TypeMap.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use serenity::model::id::{ChannelId, RoleId};
use serenity::prelude::TypeMapKey;

use crate::config::Config;
use crate::db::Db;
use crate::i18n::I18n;
use crate::monitor::MonitorSnapshot;

/// Resolved channel/role IDs for one guild, keyed by canonical name.
#[derive(Debug, Default, Clone)]
pub struct NameCache {
    pub channels: HashMap<String, ChannelId>,
    pub roles: HashMap<String, RoleId>,
}

/// Runtime state for the GM/GN auto-reaction feature (#gm-gn).
#[derive(Debug, Default)]
pub struct GmState {
    /// user_id -> unix ts of the last reaction given to that user.
    pub last_user_react: HashMap<u64, i64>,
    /// Unix ts of the last reaction given in the channel at all.
    pub last_channel_react: i64,
    /// message_id -> unix ts when the bot reacted to it (duplicate guard).
    pub reacted_messages: HashMap<u64, i64>,
}

pub struct BotState {
    pub config: Config,
    pub i18n: I18n,
    pub db: Db,
    pub http_client: reqwest::Client,
    pub names: RwLock<HashMap<u64, NameCache>>,
    pub monitor: RwLock<Option<MonitorSnapshot>>,
    /// Per-user recent message stamps for spam detection:
    /// user_id -> list of (unix ms, content hash).
    pub spam: Mutex<HashMap<u64, Vec<(i64, u64)>>>,
    pub gm: Mutex<GmState>,
    pub started: Instant,
}

pub struct BotStateKey;

impl TypeMapKey for BotStateKey {
    type Value = Arc<BotState>;
}

pub async fn get_state(ctx: &serenity::prelude::Context) -> Arc<BotState> {
    let data = ctx.data.read().await;
    data.get::<BotStateKey>()
        .expect("BotState must be inserted at startup")
        .clone()
}
