//! FORTYX Guardian — entry point and event dispatch.
//!
//! The bot never asks for wallet connections, private keys, or seed
//! phrases, and never logs secret values.

mod admin;
mod ai;
mod captcha;
mod commands;
mod community;
mod config;
mod db;
mod i18n;
mod monitor;
mod security;
mod state;
mod util;
mod verify;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serenity::async_trait;
use serenity::model::application::{Command, Interaction};
use serenity::model::gateway::Ready;
use serenity::model::guild::Member;
use serenity::model::id::GuildId;
use serenity::prelude::*;

use crate::config::Config;
use crate::db::Db;
use crate::i18n::I18n;
use crate::state::{BotState, BotStateKey};

struct Handler {
    ready_once: AtomicBool,
}

#[async_trait]
impl EventHandler for Handler {
    async fn ready(&self, ctx: Context, ready: Ready) {
        tracing::info!("connected as {}", ready.user.name);
        let state = state::get_state(&ctx).await;

        // Determine the guilds to work with.
        let mut guild_ids: Vec<GuildId> = ready.guilds.iter().map(|g| g.id).collect();
        if let Some(g) = state.config.guild_id {
            let gid = GuildId::new(g);
            if !guild_ids.contains(&gid) {
                guild_ids.push(gid);
            }
        }

        for gid in &guild_ids {
            util::resolve_names(&ctx, &state, *gid).await;
        }

        if !self.ready_once.swap(true, Ordering::SeqCst) {
            // Register slash commands (guild-scoped when GUILD_ID is set,
            // otherwise global).
            let cmds = commands::build_commands(&state);
            if let Some(g) = state.config.guild_id {
                match GuildId::new(g).set_commands(&ctx.http, cmds).await {
                    Ok(list) => tracing::info!("registered {} guild commands", list.len()),
                    Err(e) => tracing::error!("failed to register guild commands: {e}"),
                }
            } else {
                match Command::set_global_commands(&ctx.http, cmds).await {
                    Ok(list) => tracing::info!("registered {} global commands", list.len()),
                    Err(e) => tracing::error!("failed to register global commands: {e}"),
                }
            }

            for gid in &guild_ids {
                verify::ensure_panels(&ctx, &state, *gid).await;
                let ctx2 = ctx.clone();
                let state2 = state.clone();
                let gid2 = *gid;
                tokio::spawn(async move {
                    monitor::run_loop(ctx2, state2, gid2).await;
                });
            }
        }
    }

    async fn guild_member_addition(&self, ctx: Context, new_member: Member) {
        let state = state::get_state(&ctx).await;
        let gid = new_member.guild_id;
        let needs_resolve = {
            let names = state.names.read().expect("names lock");
            !names.contains_key(&gid.get())
        };
        if needs_resolve {
            util::resolve_names(&ctx, &state, gid).await;
        }
        verify::on_member_join(&ctx, &state, &new_member).await;
    }

    async fn message(&self, ctx: Context, msg: serenity::model::channel::Message) {
        let state = state::get_state(&ctx).await;
        security::on_message(&ctx, &state, &msg).await;
        community::on_message(&ctx, &state, &msg).await;
    }

    async fn interaction_create(&self, ctx: Context, interaction: Interaction) {
        let state = state::get_state(&ctx).await;
        match interaction {
            Interaction::Command(cmd) => {
                if cmd.data.kind == serenity::model::application::CommandType::User {
                    admin::handle_manual_verify(&ctx, &state, &cmd).await;
                    return;
                }
                if cmd.data.kind == serenity::model::application::CommandType::Message {
                    community::handle_translate(&ctx, &state, &cmd).await;
                    return;
                }
                match cmd.data.name.as_str() {
                    "help" => commands::handle_help(&ctx, &state, &cmd).await,
                    "verify" => commands::handle_verify(&ctx, &state, &cmd).await,
                    "language" => commands::handle_language(&ctx, &state, &cmd).await,
                    "status" => commands::handle_status(&ctx, &state, &cmd).await,
                    "network" => commands::handle_network(&ctx, &state, &cmd).await,
                    "block" => commands::handle_block(&ctx, &state, &cmd).await,
                    "validators" => commands::handle_validators(&ctx, &state, &cmd).await,
                    "docs" => commands::handle_docs(&ctx, &state, &cmd).await,
                    "roadmap" => commands::handle_roadmap(&ctx, &state, &cmd).await,
                    "ask" => commands::handle_ask(&ctx, &state, &cmd).await,
                    "report" => commands::handle_report(&ctx, &state, &cmd).await,
                    "gm-stats" => community::handle_gm_stats(&ctx, &state, &cmd).await,
                    "announce" => admin::handle_announce(&ctx, &state, &cmd).await,
                    "maintenance" => admin::handle_maintenance(&ctx, &state, &cmd).await,
                    "warn" => admin::handle_warn(&ctx, &state, &cmd).await,
                    "timeout" => admin::handle_timeout(&ctx, &state, &cmd).await,
                    "unverify" => admin::handle_unverify(&ctx, &state, &cmd).await,
                    "guardian-status" => admin::handle_guardian_status(&ctx, &state, &cmd).await,
                    other => tracing::warn!("unknown command: {other}"),
                }
            }
            Interaction::Component(comp) => {
                let custom_id = comp.data.custom_id.as_str();
                if custom_id == "verify:start" {
                    if let Some(guild_id) = comp.guild_id {
                        let msg = verify::start_verification(
                            &ctx,
                            &state,
                            guild_id,
                            &comp.user,
                            &comp.locale,
                        )
                        .await;
                        let _ = comp
                            .create_response(
                                &ctx.http,
                                serenity::builder::CreateInteractionResponse::Message(msg),
                            )
                            .await;
                    }
                } else if let Some(id) = custom_id.strip_prefix("verify:answer:") {
                    if let Ok(id) = id.parse::<i64>() {
                        verify::handle_answer_button(&ctx, &comp, id).await;
                    }
                } else if custom_id == "lang:select" {
                    verify::handle_language_select(&ctx, &comp).await;
                } else if let Some(rest) = custom_id.strip_prefix("announce:") {
                    let mut parts = rest.splitn(2, ':');
                    if let (Some(action), Some(id)) = (parts.next(), parts.next()) {
                        if let Ok(id) = id.parse::<i64>() {
                            admin::handle_announce_button(&ctx, &comp, action, id).await;
                        }
                    }
                }
            }
            Interaction::Modal(modal) => {
                if let Some(id) = modal.data.custom_id.strip_prefix("verify:modal:") {
                    if let Ok(id) = id.parse::<i64>() {
                        verify::handle_modal_submit(&ctx, &modal, id).await;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Minimal .env loader (KEY=VALUE lines) so the VPS deployment does not need
/// extra tooling. Existing environment variables take precedence. Values
/// are never printed.
fn load_dotenv() {
    let Ok(raw) = std::fs::read_to_string(".env") else {
        return;
    };
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = v.trim().trim_matches('"').trim_matches('\'');
            if std::env::var_os(k).is_none() {
                std::env::set_var(k, v);
            }
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    load_dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env()?;
    let i18n = I18n::load(&config.locales_dir)?;
    let db = Db::open(&config.database_path)?;
    let http_client = reqwest::Client::builder()
        .user_agent("FORTYX-Guardian/0.1")
        .build()?;

    tracing::info!(
        ai_enabled = config.ai_enabled(),
        model = %config.openai_model,
        guild_scoped = config.guild_id.is_some(),
        "starting FORTYX Guardian"
    );

    let state = Arc::new(BotState {
        config,
        i18n,
        db,
        http_client,
        names: std::sync::RwLock::new(Default::default()),
        monitor: std::sync::RwLock::new(None),
        spam: std::sync::Mutex::new(Default::default()),
        gm: std::sync::Mutex::new(Default::default()),
        started: std::time::Instant::now(),
    });
    let token = state.config.discord_token.clone();

    let intents = GatewayIntents::GUILDS
        | GatewayIntents::GUILD_MEMBERS
        | GatewayIntents::GUILD_MESSAGES
        | GatewayIntents::MESSAGE_CONTENT;

    let mut client = Client::builder(token, intents)
        .event_handler(Handler {
            ready_once: AtomicBool::new(false),
        })
        .type_map_insert::<BotStateKey>(state)
        .await?;

    client.start().await?;
    Ok(())
}
