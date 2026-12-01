//! Shared helpers: FORTYX-themed embeds, canonical channel/role names,
//! name -> ID resolution (never hardcoded IDs), staff checks, logging.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use serenity::builder::{CreateEmbed, CreateMessage};
use serenity::model::id::{ChannelId, GuildId, RoleId, UserId};
use serenity::prelude::Context;
use tracing::warn;

use crate::state::{BotState, NameCache};

// FORTYX palette: black / silver / neon blue (#5cc9ff accent).
pub const COLOR_PRIMARY: u32 = 0x5CC9FF;
pub const COLOR_SILVER: u32 = 0xC7CEDA;
pub const COLOR_DARK: u32 = 0x0B0E13;
pub const COLOR_ALERT: u32 = 0xFF5C7A;
pub const COLOR_OK: u32 = 0x3DDC97;

/// All channel names the bot knows about, per the approved server layout.
pub const CHANNEL_NAMES: &[&str] = &[
    "welcome",
    "rules",
    "verify",
    "choose-language",
    "announcements",
    "official-links",
    "roadmap",
    "general-en",
    "general-ja",
    "general-zh",
    "general-ko",
    "gm-gn",
    "global-chat",
    "media-share",
    "memes",
    "off-topic",
    "questions",
    "suggestions",
    "showcase",
    "developers",
    "rust-core",
    "forte-language",
    "evm-compatibility",
    "bug-reports",
    "github-updates",
    "network-status",
    "validators",
    "testnet-guide",
    "faucet",
    "testnet-feedback",
    "fyx-token",
    "staking",
    "bridges",
    "dex",
    "ecosystem",
    "support",
    "security-alerts",
    "guardian-commands",
    "staff-chat",
    "moderation-logs",
    "network-alerts",
    "bot-logs",
];

/// All role names the bot knows about, per the approved server layout.
pub const ROLE_NAMES: &[&str] = &[
    "Founder",
    "Administrator",
    "Moderator",
    "FORTYX Guardian",
    "Core Developer",
    "Validator",
    "Developer",
    "Testnet Participant",
    "Verified",
    "Member",
    "Newcomer",
    "English",
    "Japanese",
    "Chinese",
    "Korean",
];

pub const LANG_ROLE_NAMES: [(&str, &str); 4] = [
    ("en", "English"),
    ("ja", "Japanese"),
    ("zh", "Chinese"),
    ("ko", "Korean"),
];

pub fn lang_role_name(lang: &str) -> Option<&'static str> {
    LANG_ROLE_NAMES.iter().find(|(l, _)| *l == lang).map(|(_, n)| *n)
}

/// Normalise a Discord channel/role name for matching: lowercase, keep only
/// alphanumeric characters (drops emoji prefixes, spaces, punctuation).
pub fn normalize_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

pub fn base_embed(color: u32, title: impl Into<String>, description: impl Into<String>) -> CreateEmbed {
    CreateEmbed::new()
        .title(title)
        .description(description)
        .color(color)
}

pub fn content_hash(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

/// Resolve channel/role names to IDs for a guild via the REST API and cache
/// them in memory + SQLite. Missing entries are simply absent (callers must
/// degrade gracefully: the Discord-side construction is a separate phase).
pub async fn resolve_names(ctx: &Context, state: &BotState, guild_id: GuildId) {
    let mut cache = NameCache::default();

    // Seed from the persistent cache first (survives restarts even if the
    // REST fetch below fails).
    for name in CHANNEL_NAMES {
        if let Some(id) = state.db.cached_name(guild_id.get(), "channel", name) {
            cache.channels.insert(name.to_string(), ChannelId::new(id));
        }
    }
    for name in ROLE_NAMES {
        if let Some(id) = state.db.cached_name(guild_id.get(), "role", name) {
            cache.roles.insert(name.to_string(), RoleId::new(id));
        }
    }

    match guild_id.channels(&ctx.http).await {
        Ok(channels) => {
            let by_norm: std::collections::HashMap<String, ChannelId> = channels
                .values()
                .map(|c| (normalize_name(&c.name), c.id))
                .collect();
            for name in CHANNEL_NAMES {
                if let Some(id) = by_norm.get(&normalize_name(name)) {
                    cache.channels.insert(name.to_string(), *id);
                    state.db.cache_name(guild_id.get(), "channel", name, id.get());
                }
            }
        }
        Err(e) => warn!("failed to fetch channels for name resolution: {e}"),
    }

    match ctx.http.get_guild_roles(guild_id).await {
        Ok(roles) => {
            let by_norm: std::collections::HashMap<String, RoleId> = roles
                .iter()
                .map(|r| (normalize_name(&r.name), r.id))
                .collect();
            for name in ROLE_NAMES {
                if let Some(id) = by_norm.get(&normalize_name(name)) {
                    cache.roles.insert(name.to_string(), *id);
                    state.db.cache_name(guild_id.get(), "role", name, id.get());
                }
            }
        }
        Err(e) => warn!("failed to fetch roles for name resolution: {e}"),
    }

    tracing::info!(
        guild = guild_id.get(),
        channels = cache.channels.len(),
        roles = cache.roles.len(),
        "resolved guild names"
    );
    state
        .names
        .write()
        .expect("names lock poisoned")
        .insert(guild_id.get(), cache);
}

pub fn channel_id(state: &BotState, guild_id: GuildId, canonical: &str) -> Option<ChannelId> {
    state
        .names
        .read()
        .expect("names lock poisoned")
        .get(&guild_id.get())
        .and_then(|c| c.channels.get(canonical).copied())
}

pub fn role_id(state: &BotState, guild_id: GuildId, canonical: &str) -> Option<RoleId> {
    state
        .names
        .read()
        .expect("names lock poisoned")
        .get(&guild_id.get())
        .and_then(|c| c.roles.get(canonical).copied())
}

/// The user's effective language: stored preference first, then the locale
/// Discord reported for the interaction.
pub fn user_lang(state: &BotState, user_id: UserId, discord_locale: &str) -> String {
    state
        .db
        .user_lang(user_id.get())
        .unwrap_or_else(|| crate::i18n::normalize_locale(discord_locale).to_string())
}

/// Internal authorisation check (second layer on top of Discord's own
/// command permissions): guild owner, or holder of a configured staff role.
pub async fn is_staff(ctx: &Context, state: &BotState, guild_id: GuildId, user_id: UserId) -> bool {
    if let Ok(guild) = guild_id.to_partial_guild(&ctx.http).await {
        if guild.owner_id == user_id {
            return true;
        }
    }
    let member = match guild_id.member(&ctx.http, user_id).await {
        Ok(m) => m,
        Err(_) => return false,
    };
    let staff_ids: Vec<RoleId> = state
        .config
        .staff_role_names
        .iter()
        .filter_map(|n| role_id(state, guild_id, n))
        .collect();
    member.roles.iter().any(|r| staff_ids.contains(r))
}

pub fn has_role(state: &BotState, guild_id: GuildId, member_roles: &[RoleId], canonical: &str) -> bool {
    role_id(state, guild_id, canonical)
        .map(|id| member_roles.contains(&id))
        .unwrap_or(false)
}

/// Best-effort post of an embed to a named log channel (moderation-logs,
/// bot-logs, network-alerts, ...). Failures are logged locally only.
pub async fn post_to_channel(
    ctx: &Context,
    state: &BotState,
    guild_id: GuildId,
    canonical_channel: &str,
    embed: CreateEmbed,
) {
    let Some(ch) = channel_id(state, guild_id, canonical_channel) else {
        warn!("log channel #{canonical_channel} is not resolved; skipping post");
        return;
    };
    if let Err(e) = ch
        .send_message(&ctx.http, CreateMessage::new().embed(embed))
        .await
    {
        warn!("failed to post to #{canonical_channel}: {e}");
    }
}
