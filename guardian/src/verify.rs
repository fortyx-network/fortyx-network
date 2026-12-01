//! Verification flow (spec section 5) and language selection (section 6).
//!
//! - Join -> Newcomer role.
//! - Verify panel button / /verify -> risk assessment -> simple challenge
//!   (low risk) or image CAPTCHA (high risk) -> modal answer -> Verified +
//!   Member roles, Newcomer removed -> language selection.
//! - All component custom_ids are stateless (`verify:answer:<id>`,
//!   `verify:modal:<id>`, `lang:select`), so panels keep working after a
//!   bot restart; challenge state lives in SQLite.
//! - Staff can verify manually via the "Guardian: Manual Verify" user
//!   context-menu command (accessibility alternative path).

use serenity::builder::{
    CreateActionRow, CreateAttachment, CreateButton, CreateEmbed, CreateInputText,
    CreateInteractionResponse, CreateInteractionResponseMessage, CreateMessage, CreateModal,
    CreateSelectMenu, CreateSelectMenuKind, CreateSelectMenuOption,
};
use serenity::model::application::{ComponentInteraction, ModalInteraction};
use serenity::model::application::ButtonStyle;
use serenity::model::guild::Member;
use serenity::model::id::{GuildId, MessageId, UserId};
use serenity::model::user::User;
use serenity::prelude::Context;
use tracing::warn;

use crate::captcha;
use crate::db::now_ts;
use crate::i18n::{lang_flag, lang_native_name, LANGS};
use crate::state::BotState;
use crate::util;
use crate::util::{base_embed, COLOR_OK, COLOR_PRIMARY, COLOR_SILVER};

fn answer_button(lang: &str, state: &BotState, challenge_id: i64) -> CreateActionRow {
    CreateActionRow::Buttons(vec![CreateButton::new(format!("verify:answer:{challenge_id}"))
        .label(state.i18n.t(lang, "verify.answer.button"))
        .style(ButtonStyle::Primary)])
}

pub fn language_select_menu(state: &BotState, lang: &str) -> CreateActionRow {
    let options: Vec<CreateSelectMenuOption> = LANGS
        .iter()
        .map(|l| {
            CreateSelectMenuOption::new(format!("{} {}", lang_flag(l), lang_native_name(l)), *l)
        })
        .collect();
    CreateActionRow::SelectMenu(
        CreateSelectMenu::new("lang:select", CreateSelectMenuKind::String { options })
            .placeholder(state.i18n.t(lang, "lang.select.placeholder")),
    )
}

/// The persistent #verify panel: all four languages stacked in one embed.
pub fn verify_panel(state: &BotState) -> (CreateEmbed, CreateActionRow) {
    let mut desc = String::new();
    for lang in LANGS {
        desc.push_str(&format!(
            "{} **{}**\n{}\n\n",
            lang_flag(lang),
            state.i18n.t(lang, "verify.panel.title"),
            state.i18n.t(lang, "verify.panel.body")
        ));
    }
    let embed = base_embed(COLOR_PRIMARY, "FORTYX Guardian — Verification", desc.trim_end());
    let row = CreateActionRow::Buttons(vec![CreateButton::new("verify:start")
        .label(format!(
            "{} / {}",
            state.i18n.t("en", "verify.panel.button"),
            state.i18n.t("ja", "verify.panel.button")
        ))
        .style(ButtonStyle::Primary)]);
    (embed, row)
}

/// The persistent #choose-language panel.
pub fn language_panel(state: &BotState) -> (CreateEmbed, CreateActionRow) {
    let mut desc = String::new();
    for lang in LANGS {
        desc.push_str(&format!(
            "{} **{}**\n{}\n\n",
            lang_flag(lang),
            state.i18n.t(lang, "lang.panel.title"),
            state.i18n.t(lang, "lang.panel.body")
        ));
    }
    let embed = base_embed(COLOR_SILVER, "FORTYX Guardian — Language", desc.trim_end());
    (embed, language_select_menu(state, "en"))
}

/// On startup, make sure the persistent panels exist in #verify and
/// #choose-language (their message IDs are kept in SQLite).
pub async fn ensure_panels(ctx: &Context, state: &BotState, guild_id: GuildId) {
    for (channel_name, key) in [
        ("verify", "panel_msg:verify"),
        ("choose-language", "panel_msg:choose-language"),
    ] {
        let Some(ch) = util::channel_id(state, guild_id, channel_name) else {
            continue;
        };
        let setting_key = format!("{key}:{}", guild_id.get());
        let exists = match state.db.get_setting(&setting_key) {
            Some(id_str) => match id_str.parse::<u64>() {
                Ok(mid) => ch.message(&ctx.http, MessageId::new(mid)).await.is_ok(),
                Err(_) => false,
            },
            None => false,
        };
        if exists {
            continue;
        }
        let (embed, row) = if channel_name == "verify" {
            verify_panel(state)
        } else {
            language_panel(state)
        };
        match ch
            .send_message(&ctx.http, CreateMessage::new().embed(embed).components(vec![row]))
            .await
        {
            Ok(msg) => {
                state
                    .db
                    .set_setting(&setting_key, &msg.id.get().to_string());
                tracing::info!("posted persistent panel in #{channel_name}");
            }
            Err(e) => warn!("failed to post panel in #{channel_name}: {e}"),
        }
    }
}

/// Grants Verified + Member and removes Newcomer. Returns Err(detail) on the
/// first failed role operation.
pub async fn grant_verified(
    ctx: &Context,
    state: &BotState,
    guild_id: GuildId,
    user_id: UserId,
) -> Result<(), String> {
    let member = guild_id
        .member(&ctx.http, user_id)
        .await
        .map_err(|e| format!("member fetch failed: {e}"))?;
    for role_name in ["Verified", "Member"] {
        if let Some(role) = util::role_id(state, guild_id, role_name) {
            if !member.roles.contains(&role) {
                ctx.http
                    .add_member_role(guild_id, user_id, role, None)
                    .await
                    .map_err(|e| format!("add role {role_name} failed: {e}"))?;
            }
        } else {
            return Err(format!("role {role_name} is not resolved"));
        }
    }
    if let Some(newcomer) = util::role_id(state, guild_id, "Newcomer") {
        if member.roles.contains(&newcomer) {
            ctx.http
                .remove_member_role(guild_id, user_id, newcomer, None)
                .await
                .map_err(|e| format!("remove Newcomer failed: {e}"))?;
        }
    }
    Ok(())
}

/// Core of the verification start; returns the (ephemeral) response message
/// to send back for both the panel button and the /verify command.
pub async fn start_verification(
    ctx: &Context,
    state: &BotState,
    guild_id: GuildId,
    user: &User,
    discord_locale: &str,
) -> CreateInteractionResponseMessage {
    let lang = util::user_lang(state, user.id, discord_locale);
    let reply = |text: String| {
        CreateInteractionResponseMessage::new()
            .content(text)
            .ephemeral(true)
    };

    if state.db.maintenance_on() {
        return reply(state.i18n.t(&lang, "verify.maintenance"));
    }
    state.db.upsert_user(user.id.get(), guild_id.get());
    if state.db.is_verified(user.id.get()) {
        return reply(state.i18n.t(&lang, "verify.already"));
    }

    let now = now_ts();
    let lockout_key = format!("verify_lockout:{}", user.id.get());
    if let Some(until) = state
        .db
        .get_setting(&lockout_key)
        .and_then(|v| v.parse::<i64>().ok())
    {
        if until > now {
            let minutes = ((until - now) + 59) / 60;
            return reply(state.i18n.tf(
                &lang,
                "verify.locked",
                &[("minutes", &minutes.to_string())],
            ));
        }
    }

    let member: Option<Member> = guild_id.member(&ctx.http, user.id).await.ok();
    if let Some(m) = &member {
        if util::has_role(state, guild_id, &m.roles, "Verified") {
            state.db.set_verified(user.id.get(), true);
            return reply(state.i18n.t(&lang, "verify.already"));
        }
    }
    let joined_at = member
        .as_ref()
        .and_then(|m| m.joined_at)
        .map(|t| t.unix_timestamp());
    let failed_24h = state.db.failed_attempts_since(user.id.get(), now - 86_400);
    let risk = captcha::assess_risk(user, joined_at, failed_24h, now, &state.config);
    let detail = format!("score={} reasons={}", risk.score, risk.reasons.join(","));

    if risk.high_risk {
        let (code, png) = captcha::image_captcha();
        match state.db.create_challenge(
            user.id.get(),
            "captcha",
            &captcha::hash_answer(&code),
            3,
            state.config.verify_challenge_ttl_secs,
        ) {
            Ok(id) => {
                state
                    .db
                    .record_verify_attempt(user.id.get(), "started", risk.score, &detail);
                state.db.audit(
                    "guardian",
                    "verify_challenge_started",
                    &user.id.get().to_string(),
                    "captcha",
                    &detail,
                );
                CreateInteractionResponseMessage::new()
                    .embed(base_embed(
                        COLOR_PRIMARY,
                        state.i18n.t(&lang, "verify.challenge.captcha.title"),
                        state.i18n.t(&lang, "verify.challenge.captcha.body"),
                    ))
                    .add_file(CreateAttachment::bytes(png, "captcha.png"))
                    .components(vec![answer_button(&lang, state, id)])
                    .ephemeral(true)
            }
            Err(e) => {
                warn!("failed to create captcha challenge: {e}");
                reply(state.i18n.t(&lang, "error.generic"))
            }
        }
    } else {
        let (question, answer) = captcha::simple_challenge();
        match state.db.create_challenge(
            user.id.get(),
            "simple",
            &captcha::hash_answer(&answer),
            3,
            state.config.verify_challenge_ttl_secs,
        ) {
            Ok(id) => {
                state
                    .db
                    .record_verify_attempt(user.id.get(), "started", risk.score, &detail);
                state.db.audit(
                    "guardian",
                    "verify_challenge_started",
                    &user.id.get().to_string(),
                    "simple",
                    &detail,
                );
                CreateInteractionResponseMessage::new()
                    .embed(base_embed(
                        COLOR_PRIMARY,
                        state.i18n.t(&lang, "verify.challenge.simple.title"),
                        state.i18n.tf(
                            &lang,
                            "verify.challenge.simple.body",
                            &[("question", &question)],
                        ),
                    ))
                    .components(vec![answer_button(&lang, state, id)])
                    .ephemeral(true)
            }
            Err(e) => {
                warn!("failed to create simple challenge: {e}");
                reply(state.i18n.t(&lang, "error.generic"))
            }
        }
    }
}

/// "verify:answer:<id>" button -> opens the answer modal.
pub async fn handle_answer_button(ctx: &Context, comp: &ComponentInteraction, challenge_id: i64) {
    let state = crate::state::get_state(ctx).await;
    let lang = util::user_lang(&state, comp.user.id, &comp.locale);
    let modal = CreateModal::new(
        format!("verify:modal:{challenge_id}"),
        state.i18n.t(&lang, "verify.modal.title"),
    )
    .components(vec![CreateActionRow::InputText(
        CreateInputText::new(
            serenity::model::application::InputTextStyle::Short,
            state.i18n.t(&lang, "verify.modal.label"),
            "answer",
        )
        .placeholder(state.i18n.t(&lang, "verify.modal.placeholder"))
        .required(true)
        .max_length(16),
    )]);
    let _ = comp
        .create_response(&ctx.http, CreateInteractionResponse::Modal(modal))
        .await;
}

/// "verify:modal:<id>" submit -> checks the answer and completes or fails.
pub async fn handle_modal_submit(ctx: &Context, modal: &ModalInteraction, challenge_id: i64) {
    let state = crate::state::get_state(ctx).await;
    let lang = util::user_lang(&state, modal.user.id, &modal.locale);
    let reply = |msg: CreateInteractionResponseMessage| {
        let ctx = ctx.clone();
        let modal = modal.clone();
        async move {
            let _ = modal
                .create_response(&ctx.http, CreateInteractionResponse::Message(msg))
                .await;
        }
    };
    let ephemeral = |text: String| {
        CreateInteractionResponseMessage::new()
            .content(text)
            .ephemeral(true)
    };

    let Some(guild_id) = modal.guild_id else {
        reply(ephemeral(state.i18n.t(&lang, "error.generic"))).await;
        return;
    };
    let Some(challenge) = state.db.get_challenge(challenge_id) else {
        reply(ephemeral(state.i18n.t(&lang, "verify.expired"))).await;
        return;
    };
    if challenge.user_id != modal.user.id.get() as i64 {
        reply(ephemeral(state.i18n.t(&lang, "error.generic"))).await;
        return;
    }
    if now_ts() > challenge.expires_at {
        state.db.delete_challenge(challenge_id);
        reply(ephemeral(state.i18n.t(&lang, "verify.expired"))).await;
        return;
    }

    let answer = modal
        .data
        .components
        .iter()
        .flat_map(|row| row.components.iter())
        .find_map(|c| match c {
            serenity::model::application::ActionRowComponent::InputText(it) => {
                it.value.clone()
            }
            _ => None,
        })
        .unwrap_or_default();

    if captcha::hash_answer(&answer) == challenge.answer_hash {
        state.db.delete_challenge(challenge_id);
        state
            .db
            .record_verify_attempt(modal.user.id.get(), "success", 0, &challenge.kind);
        match grant_verified(ctx, &state, guild_id, modal.user.id).await {
            Ok(()) => {
                state.db.set_verified(modal.user.id.get(), true);
                state.db.audit(
                    "guardian",
                    "verify_success",
                    &modal.user.id.get().to_string(),
                    &challenge.kind,
                    "",
                );
                util::post_to_channel(
                    ctx,
                    &state,
                    guild_id,
                    "moderation-logs",
                    base_embed(
                        COLOR_OK,
                        state.i18n.t("en", "verify.log.verified"),
                        format!("<@{}>", modal.user.id.get()),
                    ),
                )
                .await;
                reply(
                    CreateInteractionResponseMessage::new()
                        .embed(base_embed(
                            COLOR_OK,
                            state.i18n.t(&lang, "verify.success.title"),
                            state.i18n.t(&lang, "verify.success.body"),
                        ))
                        .components(vec![language_select_menu(&state, &lang)])
                        .ephemeral(true),
                )
                .await;
            }
            Err(detail) => {
                warn!("verify role grant failed for {}: {detail}", modal.user.id.get());
                state.db.audit(
                    "guardian",
                    "verify_role_failure",
                    &modal.user.id.get().to_string(),
                    "",
                    &detail,
                );
                reply(ephemeral(state.i18n.t(&lang, "error.role_failed"))).await;
            }
        }
        return;
    }

    // Wrong answer.
    let attempts = state.db.bump_challenge_attempts(challenge_id);
    let left = challenge.max_attempts - attempts;
    if left <= 0 {
        state.db.delete_challenge(challenge_id);
        state
            .db
            .record_verify_attempt(modal.user.id.get(), "fail", 0, &challenge.kind);
        state.db.audit(
            "guardian",
            "verify_failed",
            &modal.user.id.get().to_string(),
            &challenge.kind,
            "",
        );
        let now = now_ts();
        if state.db.failed_attempts_since(modal.user.id.get(), now - 3_600) >= 3 {
            state.db.set_setting(
                &format!("verify_lockout:{}", modal.user.id.get()),
                &(now + state.config.verify_cooldown_secs).to_string(),
            );
        }
        reply(ephemeral(state.i18n.t(&lang, "verify.failed"))).await;
    } else {
        reply(
            CreateInteractionResponseMessage::new()
                .content(state.i18n.tf(
                    &lang,
                    "verify.wrong",
                    &[("left", &left.to_string())],
                ))
                .components(vec![answer_button(&lang, &state, challenge_id)])
                .ephemeral(true),
        )
        .await;
    }
}

/// "lang:select" select menu (works from the persistent panel, the verify
/// success message, and the /language command).
pub async fn handle_language_select(ctx: &Context, comp: &ComponentInteraction) {
    let state = crate::state::get_state(ctx).await;
    let lang = util::user_lang(&state, comp.user.id, &comp.locale);
    let ephemeral = |text: String| {
        CreateInteractionResponseMessage::new()
            .content(text)
            .ephemeral(true)
    };
    let Some(guild_id) = comp.guild_id else {
        let _ = comp
            .create_response(
                &ctx.http,
                CreateInteractionResponse::Message(ephemeral(
                    state.i18n.t(&lang, "error.generic"),
                )),
            )
            .await;
        return;
    };
    let Some(chosen) = (match &comp.data.kind {
        serenity::model::application::ComponentInteractionDataKind::StringSelect { values } => {
            values.first().cloned()
        }
        _ => None,
    }) else {
        return;
    };
    let chosen = chosen.as_str();
    if !LANGS.contains(&chosen) {
        return;
    }
    let chosen = chosen.to_string();

    state.db.upsert_user(comp.user.id.get(), guild_id.get());
    state.db.set_user_lang(comp.user.id.get(), &chosen);

    // Swap language roles: add the chosen one, remove the others.
    let mut role_error = false;
    if let Ok(member) = guild_id.member(&ctx.http, comp.user.id).await {
        for (l, role_name) in util::LANG_ROLE_NAMES {
            let Some(role) = util::role_id(&state, guild_id, role_name) else {
                continue;
            };
            let has = member.roles.contains(&role);
            if l == chosen && !has {
                if ctx
                    .http
                    .add_member_role(guild_id, comp.user.id, role, None)
                    .await
                    .is_err()
                {
                    role_error = true;
                }
            } else if l != chosen && has {
                if ctx
                    .http
                    .remove_member_role(guild_id, comp.user.id, role, None)
                    .await
                    .is_err()
                {
                    role_error = true;
                }
            }
        }
    } else {
        role_error = true;
    }

    state.db.audit(
        "guardian",
        "language_set",
        &comp.user.id.get().to_string(),
        &chosen,
        "",
    );
    let text = if role_error {
        state.i18n.t(&chosen, "error.role_failed")
    } else {
        state.i18n.tf(
            &chosen,
            "lang.changed",
            &[("lang", lang_native_name(&chosen))],
        )
    };
    let _ = comp
        .create_response(
            &ctx.http,
            CreateInteractionResponse::Message(ephemeral(text)),
        )
        .await;
}

/// New member joined: record, grant Newcomer, post the welcome pointer.
pub async fn on_member_join(ctx: &Context, state: &BotState, member: &Member) {
    let guild_id = member.guild_id;
    state.db.upsert_user(member.user.id.get(), guild_id.get());
    if let Some(role) = util::role_id(state, guild_id, "Newcomer") {
        if ctx
            .http
            .add_member_role(guild_id, member.user.id, role, None)
            .await
            .is_err()
        {
            warn!("failed to add Newcomer role to {}", member.user.id.get());
        }
    }
    state.db.audit(
        "guardian",
        "member_join",
        &member.user.id.get().to_string(),
        "",
        "",
    );
    if let Some(ch) = util::channel_id(state, guild_id, "welcome") {
        let text = state.i18n.tf(
            "en",
            "welcome.message",
            &[("user", &format!("<@{}>", member.user.id.get()))],
        );
        let _ = ch
            .send_message(&ctx.http, CreateMessage::new().content(text))
            .await;
    }
}
