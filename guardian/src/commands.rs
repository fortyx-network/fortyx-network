//! Slash-command definitions (with description localisation) and the
//! member-facing command handlers. Staff commands live in `admin.rs`;
//! their definitions are built here as well.

use serenity::builder::{
    CreateCommand, CreateCommandOption, CreateInteractionResponse,
    CreateInteractionResponseMessage,
};
use serenity::model::application::{
    CommandInteraction, CommandOptionType, CommandType, ResolvedValue, Unresolved,
};
use serenity::model::id::{ChannelId, UserId};
use serenity::model::Permissions;
use serenity::prelude::Context;

use crate::ai::{ask as ai_ask, AskOutcome};
use crate::monitor;
use crate::state::BotState;
use crate::util;
use crate::util::{base_embed, COLOR_PRIMARY, COLOR_SILVER};
use crate::verify;

fn desc(cmd: CreateCommand, state: &BotState, key: &str) -> CreateCommand {
    cmd.description(state.i18n.t("en", key))
        .description_localized("ja", state.i18n.t("ja", key))
        .description_localized("zh-CN", state.i18n.t("zh", key))
        .description_localized("ko", state.i18n.t("ko", key))
}

fn opt(
    state: &BotState,
    kind: CommandOptionType,
    name: &str,
    key: &str,
    required: bool,
) -> CreateCommandOption {
    CreateCommandOption::new(kind, name, state.i18n.t("en", key))
        .description_localized("ja", state.i18n.t("ja", key))
        .description_localized("zh-CN", state.i18n.t("zh", key))
        .description_localized("ko", state.i18n.t("ko", key))
        .required(required)
}

pub fn build_commands(state: &BotState) -> Vec<CreateCommand> {
    let staff_perms = Permissions::MODERATE_MEMBERS;
    vec![
        desc(CreateCommand::new("help"), state, "cmd.help.desc"),
        desc(CreateCommand::new("verify"), state, "cmd.verify.desc"),
        desc(CreateCommand::new("language"), state, "cmd.language.desc"),
        desc(CreateCommand::new("status"), state, "cmd.status.desc"),
        desc(CreateCommand::new("network"), state, "cmd.network.desc"),
        desc(
            CreateCommand::new("block").add_option(
                opt(state, CommandOptionType::Integer, "height", "cmd.block.opt.height", false)
                    .min_int_value(0),
            ),
            state,
            "cmd.block.desc",
        ),
        desc(CreateCommand::new("validators"), state, "cmd.validators.desc"),
        desc(CreateCommand::new("docs"), state, "cmd.docs.desc"),
        desc(CreateCommand::new("roadmap"), state, "cmd.roadmap.desc"),
        desc(
            CreateCommand::new("ask").add_option(opt(
                state,
                CommandOptionType::String,
                "question",
                "cmd.ask.opt.question",
                true,
            )),
            state,
            "cmd.ask.desc",
        ),
        desc(
            CreateCommand::new("report")
                .add_option(opt(state, CommandOptionType::User, "user", "cmd.report.opt.user", true))
                .add_option(opt(
                    state,
                    CommandOptionType::String,
                    "reason",
                    "cmd.report.opt.reason",
                    true,
                )),
            state,
            "cmd.report.desc",
        ),
        desc(CreateCommand::new("gm-stats"), state, "cmd.gm_stats.desc"),
        // ---- staff commands (Discord-side permission gate + internal check) ----
        desc(
            CreateCommand::new("announce")
                .add_option(opt(
                    state,
                    CommandOptionType::String,
                    "message",
                    "cmd.announce.opt.message",
                    true,
                ))
                .add_option(opt(
                    state,
                    CommandOptionType::Channel,
                    "channel",
                    "cmd.announce.opt.channel",
                    false,
                ))
                .default_member_permissions(staff_perms),
            state,
            "cmd.announce.desc",
        ),
        desc(
            CreateCommand::new("maintenance")
                .add_option(opt(
                    state,
                    CommandOptionType::Boolean,
                    "enabled",
                    "cmd.maintenance.opt.enabled",
                    true,
                ))
                .default_member_permissions(staff_perms),
            state,
            "cmd.maintenance.desc",
        ),
        desc(
            CreateCommand::new("warn")
                .add_option(opt(state, CommandOptionType::User, "user", "cmd.warn.opt.user", true))
                .add_option(opt(
                    state,
                    CommandOptionType::String,
                    "reason",
                    "cmd.warn.opt.reason",
                    true,
                ))
                .default_member_permissions(staff_perms),
            state,
            "cmd.warn.desc",
        ),
        desc(
            CreateCommand::new("timeout")
                .add_option(opt(state, CommandOptionType::User, "user", "cmd.timeout.opt.user", true))
                .add_option(
                    opt(
                        state,
                        CommandOptionType::Integer,
                        "minutes",
                        "cmd.timeout.opt.minutes",
                        true,
                    )
                    .min_int_value(0)
                    .max_int_value(40_320),
                )
                .add_option(opt(
                    state,
                    CommandOptionType::String,
                    "reason",
                    "cmd.timeout.opt.reason",
                    false,
                ))
                .default_member_permissions(staff_perms),
            state,
            "cmd.timeout.desc",
        ),
        desc(
            CreateCommand::new("unverify")
                .add_option(opt(state, CommandOptionType::User, "user", "cmd.unverify.opt.user", true))
                .add_option(opt(
                    state,
                    CommandOptionType::String,
                    "reason",
                    "cmd.unverify.opt.reason",
                    false,
                ))
                .default_member_permissions(staff_perms),
            state,
            "cmd.unverify.desc",
        ),
        desc(
            CreateCommand::new("guardian-status").default_member_permissions(staff_perms),
            state,
            "cmd.guardian_status.desc",
        ),
        // User context-menu command: manual verification (accessibility path).
        CreateCommand::new(state.i18n.t("en", "cmd.manual_verify.name"))
            .kind(CommandType::User)
            .default_member_permissions(staff_perms),
        // Message context-menu command: translate a message into the
        // invoking user's language (intended for #global-chat).
        CreateCommand::new(state.i18n.t("en", "cmd.translate.name"))
            .kind(CommandType::Message)
            .name_localized("ja", state.i18n.t("ja", "cmd.translate.name"))
            .name_localized("zh-CN", state.i18n.t("zh", "cmd.translate.name"))
            .name_localized("ko", state.i18n.t("ko", "cmd.translate.name")),
    ]
}

// ---------- option extraction helpers ----------

pub fn opt_string(cmd: &CommandInteraction, name: &str) -> Option<String> {
    cmd.data.options().iter().find_map(|o| {
        if o.name == name {
            match &o.value {
                ResolvedValue::String(s) => Some(s.to_string()),
                _ => None,
            }
        } else {
            None
        }
    })
}

pub fn opt_integer(cmd: &CommandInteraction, name: &str) -> Option<i64> {
    cmd.data.options().iter().find_map(|o| {
        if o.name == name {
            match &o.value {
                ResolvedValue::Integer(i) => Some(*i),
                _ => None,
            }
        } else {
            None
        }
    })
}

pub fn opt_bool(cmd: &CommandInteraction, name: &str) -> Option<bool> {
    cmd.data.options().iter().find_map(|o| {
        if o.name == name {
            match &o.value {
                ResolvedValue::Boolean(b) => Some(*b),
                _ => None,
            }
        } else {
            None
        }
    })
}

pub fn opt_user(cmd: &CommandInteraction, name: &str) -> Option<UserId> {
    cmd.data.options().iter().find_map(|o| {
        if o.name == name {
            match &o.value {
                ResolvedValue::User(u, _) => Some(u.id),
                ResolvedValue::Unresolved(Unresolved::User(id)) => Some(*id),
                _ => None,
            }
        } else {
            None
        }
    })
}

pub fn opt_channel(cmd: &CommandInteraction, name: &str) -> Option<ChannelId> {
    cmd.data.options().iter().find_map(|o| {
        if o.name == name {
            match &o.value {
                ResolvedValue::Channel(c) => Some(c.id),
                ResolvedValue::Unresolved(Unresolved::Channel(id)) => Some(*id),
                _ => None,
            }
        } else {
            None
        }
    })
}

pub async fn respond_ephemeral(ctx: &Context, cmd: &CommandInteraction, text: String) {
    let _ = cmd
        .create_response(
            &ctx.http,
            CreateInteractionResponse::Message(
                CreateInteractionResponseMessage::new()
                    .content(text)
                    .ephemeral(true),
            ),
        )
        .await;
}

pub async fn respond_embed(
    ctx: &Context,
    cmd: &CommandInteraction,
    embed: serenity::builder::CreateEmbed,
    ephemeral: bool,
) {
    let _ = cmd
        .create_response(
            &ctx.http,
            CreateInteractionResponse::Message(
                CreateInteractionResponseMessage::new()
                    .embed(embed)
                    .ephemeral(ephemeral),
            ),
        )
        .await;
}

fn lang_of(state: &BotState, cmd: &CommandInteraction) -> String {
    util::user_lang(state, cmd.user.id, &cmd.locale)
}

// ---------- member command handlers ----------

pub async fn handle_help(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    respond_embed(
        ctx,
        cmd,
        base_embed(
            COLOR_PRIMARY,
            state.i18n.t(&lang, "help.title"),
            state.i18n.t(&lang, "help.body"),
        ),
        true,
    )
    .await;
}

pub async fn handle_verify(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let Some(guild_id) = cmd.guild_id else {
        respond_ephemeral(ctx, cmd, state.i18n.t("en", "error.generic")).await;
        return;
    };
    let msg = verify::start_verification(ctx, state, guild_id, &cmd.user, &cmd.locale).await;
    let _ = cmd
        .create_response(&ctx.http, CreateInteractionResponse::Message(msg))
        .await;
}

pub async fn handle_language(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    let _ = cmd
        .create_response(
            &ctx.http,
            CreateInteractionResponse::Message(
                CreateInteractionResponseMessage::new()
                    .content(state.i18n.t(&lang, "lang.prompt"))
                    .components(vec![verify::language_select_menu(state, &lang)])
                    .ephemeral(true),
            ),
        )
        .await;
}

pub async fn handle_status(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    let snap = state.monitor.read().expect("monitor lock").clone();
    match snap {
        Some(s) => respond_embed(ctx, cmd, monitor::status_embed(state, &s, &lang), false).await,
        None => {
            respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "not_available_yet")).await;
        }
    }
}

pub async fn handle_network(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    let snap = state.monitor.read().expect("monitor lock").clone();
    match snap {
        Some(s) => {
            let mut embed = monitor::status_embed(state, &s, &lang);
            if !s.nodes.is_empty() {
                let lines: Vec<String> = s
                    .nodes
                    .iter()
                    .map(|n| {
                        state.i18n.tf(
                            &lang,
                            "validators.line",
                            &[
                                ("index", &n.index.to_string()),
                                (
                                    "state",
                                    &state.i18n.t(
                                        &lang,
                                        if n.online {
                                            "validators.online"
                                        } else {
                                            "validators.offline"
                                        },
                                    ),
                                ),
                                (
                                    "height",
                                    &n.height
                                        .map(|h| h.to_string())
                                        .unwrap_or_else(|| state.i18n.t(&lang, "unavailable")),
                                ),
                            ],
                        )
                    })
                    .collect();
                embed = embed.field(state.i18n.t(&lang, "validators.title"), lines.join("\n"), false);
            }
            respond_embed(ctx, cmd, embed, false).await;
        }
        None => {
            respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "not_available_yet")).await;
        }
    }
}

pub async fn handle_validators(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    // Prefer a live read; fall back to the monitor snapshot.
    let mut nodes: Vec<monitor::NodeInfo> = Vec::new();
    if let Ok(resp) = state
        .http_client
        .get(format!("{}/api/status", state.config.dashboard_api_base))
        .timeout(std::time::Duration::from_secs(8))
        .send()
        .await
    {
        if let Ok(v) = resp.json::<serde_json::Value>().await {
            if let Some(arr) = v.get("nodes").and_then(|n| n.as_array()) {
                for (i, n) in arr.iter().enumerate() {
                    nodes.push(monitor::NodeInfo {
                        index: n
                            .get("index")
                            .and_then(|x| x.as_u64())
                            .unwrap_or(i as u64),
                        online: n.get("online").and_then(|x| x.as_bool()).unwrap_or(false),
                        height: n.get("height").and_then(|x| x.as_u64()),
                    });
                }
            }
        }
    }
    if nodes.is_empty() {
        if let Some(s) = state.monitor.read().expect("monitor lock").clone() {
            nodes = s.nodes.clone();
        }
    }
    if nodes.is_empty() {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "not_available_yet")).await;
        return;
    }
    let lines: Vec<String> = nodes
        .iter()
        .map(|n| {
            state.i18n.tf(
                &lang,
                "validators.line",
                &[
                    ("index", &n.index.to_string()),
                    (
                        "state",
                        &state.i18n.t(
                            &lang,
                            if n.online {
                                "validators.online"
                            } else {
                                "validators.offline"
                            },
                        ),
                    ),
                    (
                        "height",
                        &n.height
                            .map(|h| h.to_string())
                            .unwrap_or_else(|| state.i18n.t(&lang, "unavailable")),
                    ),
                ],
            )
        })
        .collect();
    respond_embed(
        ctx,
        cmd,
        base_embed(
            COLOR_PRIMARY,
            state.i18n.t(&lang, "validators.title"),
            lines.join("\n"),
        ),
        false,
    )
    .await;
}

pub async fn handle_block(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    let _ = cmd.defer(&ctx.http).await;
    let height = match opt_integer(cmd, "height") {
        Some(h) => Some(h as u64),
        None => state
            .monitor
            .read()
            .expect("monitor lock")
            .clone()
            .and_then(|s| s.height),
    };
    let Some(height) = height else {
        let _ = cmd
            .edit_response(
                &ctx.http,
                serenity::builder::EditInteractionResponse::new()
                    .content(state.i18n.t(&lang, "block.not_found")),
            )
            .await;
        return;
    };
    let url = format!("{}/api/block/{height}", state.config.explorer_api_base);
    let block = state
        .http_client
        .get(url)
        .timeout(std::time::Duration::from_secs(8))
        .send()
        .await
        .ok()
        .and_then(|r| if r.status().is_success() { Some(r) } else { None });
    let parsed = match block {
        Some(r) => r.json::<serde_json::Value>().await.ok(),
        None => None,
    };
    let Some(v) = parsed else {
        let _ = cmd
            .edit_response(
                &ctx.http,
                serenity::builder::EditInteractionResponse::new()
                    .content(state.i18n.t(&lang, "block.not_found")),
            )
            .await;
        return;
    };
    let una = state.i18n.t(&lang, "unavailable");
    let hash = ["hash", "block_hash", "id"]
        .iter()
        .find_map(|k| v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string()))
        .unwrap_or_else(|| una.clone());
    let txs = ["tx_count", "transaction_count", "txs_count"]
        .iter()
        .find_map(|k| v.get(k).and_then(|x| x.as_u64()))
        .or_else(|| {
            v.get("transactions")
                .and_then(|t| t.as_array())
                .map(|a| a.len() as u64)
        })
        .or_else(|| v.get("txs").and_then(|t| t.as_array()).map(|a| a.len() as u64));
    let embed = base_embed(
        COLOR_PRIMARY,
        state
            .i18n
            .tf(&lang, "block.title", &[("height", &height.to_string())]),
        "",
    )
    .field(state.i18n.t(&lang, "block.hash"), format!("`{hash}`"), false)
    .field(
        state.i18n.t(&lang, "block.txs"),
        txs.map(|t| t.to_string()).unwrap_or(una.clone()),
        true,
    )
    .field(
        state.i18n.t(&lang, "status.block_time"),
        state.i18n.t(&lang, "status.not_recorded"),
        true,
    );
    let _ = cmd
        .edit_response(
            &ctx.http,
            serenity::builder::EditInteractionResponse::new().embed(embed),
        )
        .await;
}

pub async fn handle_docs(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    let body = state.i18n.tf(
        &lang,
        "docs.body",
        &[
            ("dashboard", &state.config.public_dashboard_url),
            ("explorer", &state.config.public_explorer_url),
        ],
    );
    respond_embed(
        ctx,
        cmd,
        base_embed(COLOR_SILVER, state.i18n.t(&lang, "docs.title"), body),
        false,
    )
    .await;
}

pub async fn handle_roadmap(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    respond_embed(
        ctx,
        cmd,
        base_embed(
            COLOR_SILVER,
            state.i18n.t(&lang, "roadmap.title"),
            state.i18n.t(&lang, "roadmap.body"),
        ),
        false,
    )
    .await;
}

pub async fn handle_ask(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    let Some(question) = opt_string(cmd, "question") else {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        return;
    };
    let _ = cmd.defer_ephemeral(&ctx.http).await;
    let text = match ai_ask(state, cmd.user.id.get(), &lang, &question).await {
        AskOutcome::Answered(a) => {
            let truncated: String = a.chars().take(1800).collect();
            let _ = cmd
                .edit_response(
                    &ctx.http,
                    serenity::builder::EditInteractionResponse::new().embed(
                        base_embed(COLOR_PRIMARY, state.i18n.t(&lang, "ask.title"), truncated)
                            .footer(serenity::builder::CreateEmbedFooter::new(
                                state.i18n.t(&lang, "ask.footer"),
                            )),
                    ),
                )
                .await;
            return;
        }
        AskOutcome::Disabled => state.i18n.t(&lang, "ask.disabled"),
        AskOutcome::CapReached => state.i18n.t(&lang, "ask.cap"),
        AskOutcome::RateLimited => state.i18n.t(&lang, "ask.rate"),
        AskOutcome::Error => state.i18n.t(&lang, "ask.error"),
    };
    let _ = cmd
        .edit_response(
            &ctx.http,
            serenity::builder::EditInteractionResponse::new().content(text),
        )
        .await;
}

pub async fn handle_report(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = lang_of(state, cmd);
    let (Some(target), Some(reason)) = (opt_user(cmd, "user"), opt_string(cmd, "reason")) else {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        return;
    };
    let Some(guild_id) = cmd.guild_id else {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        return;
    };
    if util::channel_id(state, guild_id, "moderation-logs").is_none() {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.channel_missing")).await;
        return;
    }
    let embed = base_embed(
        COLOR_SILVER,
        state.i18n.t("en", "report.title"),
        format!(
            "{}: <@{}>\n{}: <@{}>\n{}: {}",
            state.i18n.t("en", "report.reporter"),
            cmd.user.id.get(),
            state.i18n.t("en", "report.target"),
            target.get(),
            state.i18n.t("en", "report.reason"),
            reason
        ),
    );
    util::post_to_channel(ctx, state, guild_id, "moderation-logs", embed).await;
    state.db.audit(
        &cmd.user.id.get().to_string(),
        "user_report",
        &target.get().to_string(),
        &reason,
        "",
    );
    respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "report.done")).await;
}
