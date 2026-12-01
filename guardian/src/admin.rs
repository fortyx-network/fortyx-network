//! Staff-only features: announcements with approval (spec section 12),
//! maintenance mode, warn / timeout / unverify, guardian status, and the
//! manual-verify context-menu command (the accessibility alternative to
//! the CAPTCHA path).
//!
//! Every staff action is protected twice: Discord-side via
//! `default_member_permissions` on the command definitions, and bot-side
//! via `util::is_staff` (guild owner or configured staff role).

use std::collections::HashMap;

use serenity::builder::{
    CreateActionRow, CreateButton, CreateEmbed, CreateInteractionResponse,
    CreateInteractionResponseMessage, CreateMessage, EditMessage,
};
use serenity::model::application::{CommandInteraction, ComponentInteraction};
use serenity::model::id::{GuildId, UserId};
use serenity::model::Timestamp;
use serenity::prelude::Context;
use serenity::model::application::ButtonStyle;
use tracing::warn;

use crate::ai;
use crate::commands::{opt_bool, opt_channel, opt_integer, opt_string, opt_user, respond_ephemeral};
use crate::db::now_ts;
use crate::i18n::{lang_flag, lang_native_name, LANGS};
use crate::state::BotState;
use crate::util;
use crate::util::{base_embed, COLOR_PRIMARY, COLOR_SILVER};
use crate::verify;

async fn require_staff(
    ctx: &Context,
    state: &BotState,
    cmd: &CommandInteraction,
) -> Option<GuildId> {
    let guild_id = cmd.guild_id?;
    if util::is_staff(ctx, state, guild_id, cmd.user.id).await {
        Some(guild_id)
    } else {
        respond_ephemeral(ctx, cmd, state.i18n.t("en", "error.not_staff")).await;
        None
    }
}

fn lang_of(state: &BotState, cmd: &CommandInteraction) -> String {
    util::user_lang(state, cmd.user.id, &cmd.locale)
}

// ---------- /announce ----------

pub async fn handle_announce(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let Some(guild_id) = require_staff(ctx, state, cmd).await else {
        return;
    };
    let lang = lang_of(state, cmd);
    let Some(text) = opt_string(cmd, "message") else {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        return;
    };
    let target = opt_channel(cmd, "channel")
        .or_else(|| util::channel_id(state, guild_id, "announcements"));
    let Some(target) = target else {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.channel_missing")).await;
        return;
    };

    let _ = cmd.defer(&ctx.http).await;

    let mut texts: HashMap<String, String> = HashMap::new();
    texts.insert(lang.clone(), text.clone());
    if let Some(translations) = ai::translate_announcement(state, &lang, &text).await {
        for (l, t) in translations {
            texts.entry(l).or_insert(t);
        }
    }
    let texts_json = serde_json::to_string(&texts).unwrap_or_else(|_| "{}".to_string());
    let draft_id = match state
        .db
        .create_draft(cmd.user.id.get(), target.get(), &lang, &texts_json)
    {
        Ok(id) => id,
        Err(e) => {
            warn!("failed to create announcement draft: {e}");
            let _ = cmd
                .edit_response(
                    &ctx.http,
                    serenity::builder::EditInteractionResponse::new()
                        .content(state.i18n.t(&lang, "error.generic")),
                )
                .await;
            return;
        }
    };

    let mut embeds: Vec<CreateEmbed> = vec![base_embed(
        COLOR_PRIMARY,
        state.i18n.t(&lang, "announce.draft.title"),
        state.i18n.t(&lang, "announce.draft.note"),
    )];
    for l in LANGS {
        let body = texts
            .get(l)
            .cloned()
            .unwrap_or_else(|| state.i18n.t(&lang, "announce.no_translation"));
        embeds.push(base_embed(
            COLOR_SILVER,
            format!("{} {}", lang_flag(l), lang_native_name(l)),
            body,
        ));
    }
    let row = CreateActionRow::Buttons(vec![
        CreateButton::new(format!("announce:approve:{draft_id}"))
            .label(state.i18n.t(&lang, "announce.approve"))
            .style(ButtonStyle::Success),
        CreateButton::new(format!("announce:reject:{draft_id}"))
            .label(state.i18n.t(&lang, "announce.reject"))
            .style(ButtonStyle::Danger),
    ]);
    let _ = cmd
        .edit_response(
            &ctx.http,
            serenity::builder::EditInteractionResponse::new()
                .embeds(embeds)
                .components(vec![row]),
        )
        .await;
    state.db.audit(
        &cmd.user.id.get().to_string(),
        "announce_draft_created",
        &draft_id.to_string(),
        "",
        "",
    );
}

/// "announce:approve:<id>" / "announce:reject:<id>" buttons.
pub async fn handle_announce_button(
    ctx: &Context,
    comp: &ComponentInteraction,
    action: &str,
    draft_id: i64,
) {
    let state = crate::state::get_state(ctx).await;
    let lang = util::user_lang(&state, comp.user.id, &comp.locale);
    let ephemeral = |text: String| {
        CreateInteractionResponseMessage::new()
            .content(text)
            .ephemeral(true)
    };
    let Some(guild_id) = comp.guild_id else {
        return;
    };
    if !util::is_staff(ctx, &state, guild_id, comp.user.id).await {
        let _ = comp
            .create_response(
                &ctx.http,
                CreateInteractionResponse::Message(ephemeral(
                    state.i18n.t(&lang, "error.not_staff"),
                )),
            )
            .await;
        return;
    }
    let Some(draft) = state.db.get_draft(draft_id) else {
        let _ = comp
            .create_response(
                &ctx.http,
                CreateInteractionResponse::Message(ephemeral(
                    state.i18n.t(&lang, "announce.not_pending"),
                )),
            )
            .await;
        return;
    };

    if action == "reject" {
        if !state.db.claim_draft(draft_id, "rejected") {
            let _ = comp
                .create_response(
                    &ctx.http,
                    CreateInteractionResponse::Message(ephemeral(
                        state.i18n.t(&lang, "announce.not_pending"),
                    )),
                )
                .await;
            return;
        }
        state.db.audit(
            &comp.user.id.get().to_string(),
            "announce_rejected",
            &draft_id.to_string(),
            "",
            "",
        );
        let _ = comp.defer(&ctx.http).await;
        let note = state.i18n.tf(
            &lang,
            "announce.rejected",
            &[("user", &format!("<@{}>", comp.user.id.get()))],
        );
        let mut msg = comp.message.clone();
        let _ = msg
            .edit(
                &ctx.http,
                EditMessage::new().content(note).components(vec![]),
            )
            .await;
        return;
    }

    // approve
    if !state.db.claim_draft(draft_id, "posted") {
        let _ = comp
            .create_response(
                &ctx.http,
                CreateInteractionResponse::Message(ephemeral(
                    state.i18n.t(&lang, "announce.not_pending"),
                )),
            )
            .await;
        return;
    }
    let texts: HashMap<String, String> =
        serde_json::from_str(&draft.texts_json).unwrap_or_default();
    let target = serenity::model::id::ChannelId::new(draft.target_channel_id as u64);
    let mut embeds: Vec<CreateEmbed> = Vec::new();
    for l in LANGS {
        if let Some(body) = texts.get(l) {
            embeds.push(base_embed(
                COLOR_PRIMARY,
                format!("{} {}", lang_flag(l), lang_native_name(l)),
                body.clone(),
            ));
        }
    }
    if embeds.is_empty() {
        embeds.push(base_embed(COLOR_PRIMARY, "FORTYX NETWORK", draft.texts_json.clone()));
    }
    match target
        .send_message(&ctx.http, CreateMessage::new().embeds(embeds))
        .await
    {
        Ok(_) => {
            state.db.audit(
                &comp.user.id.get().to_string(),
                "announce_posted",
                &draft_id.to_string(),
                "",
                "",
            );
            let _ = comp.defer(&ctx.http).await;
            let note = state.i18n.tf(
                &lang,
                "announce.approved",
                &[("user", &format!("<@{}>", comp.user.id.get()))],
            );
            let mut msg = comp.message.clone();
            let _ = msg
                .edit(
                    &ctx.http,
                    EditMessage::new().content(note).components(vec![]),
                )
                .await;
        }
        Err(e) => {
            warn!("announcement post failed: {e}");
            let _ = comp
                .create_response(
                    &ctx.http,
                    CreateInteractionResponse::Message(ephemeral(
                        state.i18n.t(&lang, "error.generic"),
                    )),
                )
                .await;
        }
    }
}

// ---------- /maintenance ----------

pub async fn handle_maintenance(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let Some(_guild_id) = require_staff(ctx, state, cmd).await else {
        return;
    };
    let lang = lang_of(state, cmd);
    let enabled = opt_bool(cmd, "enabled").unwrap_or(false);
    state
        .db
        .set_setting("maintenance", if enabled { "1" } else { "0" });
    state.db.audit(
        &cmd.user.id.get().to_string(),
        if enabled {
            "maintenance_on"
        } else {
            "maintenance_off"
        },
        "",
        "",
        "",
    );
    respond_ephemeral(
        ctx,
        cmd,
        state.i18n.t(
            &lang,
            if enabled {
                "maintenance.enabled"
            } else {
                "maintenance.disabled"
            },
        ),
    )
    .await;
}

// ---------- /warn ----------

pub async fn handle_warn(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let Some(_guild_id) = require_staff(ctx, state, cmd).await else {
        return;
    };
    let lang = lang_of(state, cmd);
    let (Some(target), Some(reason)) = (opt_user(cmd, "user"), opt_string(cmd, "reason")) else {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        return;
    };
    let count = state.db.add_strike(target.get(), "manual_warn", &reason);
    state.db.audit(
        &cmd.user.id.get().to_string(),
        "manual_warn",
        &target.get().to_string(),
        &reason,
        "",
    );
    let target_lang = util::user_lang(state, target, "en");
    if let Ok(user) = target.to_user(&ctx.http).await {
        let dm = state.i18n.tf(
            &target_lang,
            "security.dm.warn",
            &[("reason", &reason), ("count", &count.to_string())],
        );
        let _ = user
            .direct_message(&ctx.http, CreateMessage::new().content(dm))
            .await;
    }
    respond_ephemeral(
        ctx,
        cmd,
        state.i18n.tf(
            &lang,
            "staff.warn.done",
            &[
                ("user", &format!("<@{}>", target.get())),
                ("reason", &reason),
                ("count", &count.to_string()),
            ],
        ),
    )
    .await;
}

// ---------- /timeout ----------

pub async fn handle_timeout(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let Some(guild_id) = require_staff(ctx, state, cmd).await else {
        return;
    };
    let lang = lang_of(state, cmd);
    let (Some(target), Some(minutes)) = (opt_user(cmd, "user"), opt_integer(cmd, "minutes")) else {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        return;
    };
    let reason = opt_string(cmd, "reason").unwrap_or_default();
    let mut member = match guild_id.member(&ctx.http, target).await {
        Ok(m) => m,
        Err(_) => {
            respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "staff.user_not_found")).await;
            return;
        }
    };
    let mention = format!("<@{}>", target.get());
    if minutes <= 0 {
        match member
            .disable_communication_until_datetime(&ctx.http, Timestamp::now())
            .await
        {
            Ok(()) => {
                state.db.audit(
                    &cmd.user.id.get().to_string(),
                    "timeout_lifted",
                    &target.get().to_string(),
                    &reason,
                    "",
                );
                respond_ephemeral(
                    ctx,
                    cmd,
                    state
                        .i18n
                        .tf(&lang, "staff.timeout.lifted", &[("user", &mention)]),
                )
                .await;
            }
            Err(e) => {
                warn!("timeout lift failed: {e}");
                respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
            }
        }
        return;
    }
    let until = Timestamp::from_unix_timestamp(now_ts() + minutes * 60)
        .unwrap_or_else(|_| Timestamp::now());
    match member
        .disable_communication_until_datetime(&ctx.http, until)
        .await
    {
        Ok(()) => {
            state.db.audit(
                &cmd.user.id.get().to_string(),
                "timeout",
                &target.get().to_string(),
                &reason,
                &format!("minutes={minutes}"),
            );
            respond_ephemeral(
                ctx,
                cmd,
                state.i18n.tf(
                    &lang,
                    "staff.timeout.done",
                    &[
                        ("user", &mention),
                        ("minutes", &minutes.to_string()),
                        ("reason", &reason),
                    ],
                ),
            )
            .await;
        }
        Err(e) => {
            warn!("timeout failed: {e}");
            respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        }
    }
}

// ---------- /unverify ----------

pub async fn handle_unverify(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let Some(guild_id) = require_staff(ctx, state, cmd).await else {
        return;
    };
    let lang = lang_of(state, cmd);
    let Some(target) = opt_user(cmd, "user") else {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        return;
    };
    let reason = opt_string(cmd, "reason").unwrap_or_default();
    let member = guild_id.member(&ctx.http, target).await;
    if let Ok(member) = member {
        for role_name in ["Verified", "Member"] {
            if let Some(role) = util::role_id(state, guild_id, role_name) {
                if member.roles.contains(&role) {
                    let _ = ctx
                        .http
                        .remove_member_role(guild_id, target, role, None)
                        .await;
                }
            }
        }
        if let Some(newcomer) = util::role_id(state, guild_id, "Newcomer") {
            if !member.roles.contains(&newcomer) {
                let _ = ctx
                    .http
                    .add_member_role(guild_id, target, newcomer, None)
                    .await;
            }
        }
    }
    state.db.set_verified(target.get(), false);
    state.db.audit(
        &cmd.user.id.get().to_string(),
        "unverify",
        &target.get().to_string(),
        &reason,
        "",
    );
    respond_ephemeral(
        ctx,
        cmd,
        state.i18n.tf(
            &lang,
            "staff.unverify.done",
            &[("user", &format!("<@{}>", target.get()))],
        ),
    )
    .await;
}

// ---------- manual verify (user context menu) ----------

pub async fn handle_manual_verify(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let Some(guild_id) = require_staff(ctx, state, cmd).await else {
        return;
    };
    let lang = lang_of(state, cmd);
    let Some(target_id) = cmd.data.target_id else {
        respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        return;
    };
    let target = UserId::new(target_id.get());
    match verify::grant_verified(ctx, state, guild_id, target).await {
        Ok(()) => {
            state.db.set_verified(target.get(), true);
            state.db.audit(
                &cmd.user.id.get().to_string(),
                "manual_verify",
                &target.get().to_string(),
                "",
                "",
            );
            respond_ephemeral(
                ctx,
                cmd,
                state.i18n.tf(
                    &lang,
                    "staff.manual_verify.done",
                    &[("user", &format!("<@{}>", target.get()))],
                ),
            )
            .await;
        }
        Err(detail) => {
            warn!("manual verify failed: {detail}");
            respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.role_failed")).await;
        }
    }
}

// ---------- /guardian-status ----------

pub async fn handle_guardian_status(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let Some(guild_id) = require_staff(ctx, state, cmd).await else {
        return;
    };
    let lang = lang_of(state, cmd);
    let uptime_min = state.started.elapsed().as_secs() / 60;
    let month = chrono::Utc::now().format("%Y-%m").to_string();
    let ai_text = if state.config.ai_enabled() {
        format!(
            "${:.4} / ${:.2}",
            state.db.ai_month_spend(&month),
            state.config.ai_monthly_cap_usd
        )
    } else {
        state.i18n.t(&lang, "guardian.ai.disabled")
    };
    let monitor_text = match state.monitor.read().expect("monitor lock").clone() {
        Some(s) => format!(
            "{} (height: {})",
            if s.healthy { "OK" } else { "PROBLEM" },
            s.height
                .map(|h| h.to_string())
                .unwrap_or_else(|| state.i18n.t(&lang, "unavailable"))
        ),
        None => state.i18n.t(&lang, "not_available_yet"),
    };
    let (ch_count, role_count) = {
        let names = state.names.read().expect("names lock");
        names
            .get(&guild_id.get())
            .map(|c| (c.channels.len(), c.roles.len()))
            .unwrap_or((0, 0))
    };
    let embed = base_embed(
        COLOR_PRIMARY,
        state.i18n.t(&lang, "guardian.title"),
        "",
    )
    .field(state.i18n.t(&lang, "guardian.uptime"), uptime_min.to_string(), true)
    .field(
        state.i18n.t(&lang, "guardian.verified_count"),
        state.db.verified_count().to_string(),
        true,
    )
    .field(
        state.i18n.t(&lang, "guardian.strikes"),
        state.db.total_strikes_24h().to_string(),
        true,
    )
    .field(state.i18n.t(&lang, "guardian.monitor"), monitor_text, false)
    .field(state.i18n.t(&lang, "guardian.ai"), ai_text, true)
    .field(
        state.i18n.t(&lang, "guardian.maintenance"),
        state.i18n.t(
            &lang,
            if state.db.maintenance_on() {
                "guardian.on"
            } else {
                "guardian.off"
            },
        ),
        true,
    )
    .field(state.i18n.t(&lang, "guardian.channels"), ch_count.to_string(), true)
    .field(state.i18n.t(&lang, "guardian.roles"), role_count.to_string(), true);
    crate::commands::respond_embed(ctx, cmd, embed, true).await;
}
