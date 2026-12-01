//! Community features for the GLOBAL COMMUNITY channels.
//!
//! - #gm-gn: GM/GN greetings get automatic emoji reactions (no text
//!   replies). GM -> ☀️ 💙 🚀, GN -> 🌙 ✨. Participation is counted as
//!   unique users per UTC day in SQLite. Reactions are guarded against
//!   duplicates and rate-limited with per-user and per-channel cooldowns,
//!   consistent with the Security Guardian's anti-spam posture.
//! - #global-chat: a message context-menu command ("Guardian: Translate")
//!   translates any message into the invoking user's language through the
//!   existing AI support accounting (monthly $5 hard cap, per-user rate
//!   limits, fail-closed when no API key is configured).

use serenity::builder::EditInteractionResponse;
use serenity::model::application::CommandInteraction;
use serenity::model::channel::{Message, ReactionType};
use serenity::prelude::Context;
use tracing::warn;

use crate::ai::{translate_text, TranslateOutcome};
use crate::commands;
use crate::db::now_ts;
use crate::state::BotState;
use crate::util;
use crate::util::{base_embed, COLOR_PRIMARY};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Greeting {
    Gm,
    Gn,
}

impl Greeting {
    fn kind(self) -> &'static str {
        match self {
            Greeting::Gm => "gm",
            Greeting::Gn => "gn",
        }
    }

    fn emojis(self) -> &'static [&'static str] {
        match self {
            Greeting::Gm => &["☀️", "💙", "🚀"],
            Greeting::Gn => &["🌙", "✨"],
        }
    }
}

/// Full greeting phrases, compared against the normalised message text
/// (lowercase, alphanumeric characters only). Longer phrases come first
/// so e.g. おはようございます wins over おはよう.
const GM_PHRASES: &[&str] = &[
    "おはようございます",
    "goodmorning",
    "おはよう",
    "좋은아침",
    "굿모닝",
    "早上好",
    "早安",
];
const GN_PHRASES: &[&str] = &[
    "おやすみなさい",
    "안녕히주무세요",
    "goodnight",
    "おやすみ",
    "잘자요",
    "굿나잇",
    "晚安",
];

fn normalize(content: &str) -> String {
    content
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn matches_phrases(norm: &str, phrases: &[&str]) -> bool {
    phrases.iter().any(|p| {
        if norm == *p {
            return true;
        }
        // Greeting at the start, followed by a short tail (a name, a
        // mention rendered as text, "everyone", …).
        match norm.strip_prefix(p) {
            Some(rest) => rest.chars().count() <= 12,
            None => false,
        }
    })
}

/// Detects whether a message is a GM- or GN-style greeting. Conservative
/// by design: it only fires on messages that *are* greetings, not on
/// messages that merely contain the words somewhere in a sentence.
pub fn detect_greeting(content: &str) -> Option<Greeting> {
    let norm = normalize(content);
    if norm.is_empty() {
        return None;
    }
    if matches_phrases(&norm, GM_PHRASES) {
        return Some(Greeting::Gm);
    }
    if matches_phrases(&norm, GN_PHRASES) {
        return Some(Greeting::Gn);
    }
    // Abbreviations: the first alphanumeric token must be exactly "gm" or
    // "gn", so unrelated words ("gman", "gnocchi") never match.
    let lowered = content.to_lowercase();
    let first_token = lowered
        .split(|c: char| !c.is_alphanumeric())
        .find(|t| !t.is_empty())?;
    match first_token {
        "gm" => Some(Greeting::Gm),
        "gn" => Some(Greeting::Gn),
        _ => None,
    }
}

/// Message hook for #gm-gn: records participation and adds the greeting
/// reactions. Runs after the Security Guardian in the event handler.
pub async fn on_message(ctx: &Context, state: &BotState, msg: &Message) {
    if msg.author.bot {
        return; // Never react to bots — including the Guardian itself.
    }
    let Some(guild_id) = msg.guild_id else {
        return;
    };
    let Some(gm_channel) = util::channel_id(state, guild_id, "gm-gn") else {
        return;
    };
    if msg.channel_id != gm_channel {
        return;
    }
    let Some(greeting) = detect_greeting(&msg.content) else {
        return; // Ordinary messages get no reaction.
    };

    // Participation is recorded for every detected greeting; the
    // (day, user, kind) primary key keeps the daily figure a unique-user
    // count even if the reaction itself is cooled down below.
    let day = chrono::Utc::now().format("%Y-%m-%d").to_string();
    state
        .db
        .record_gm_participant(&day, msg.author.id.get(), greeting.kind());

    // Duplicate + cooldown guards (checked and recorded atomically under
    // the lock, before any API call, so racing messages cannot double up).
    let now = now_ts();
    {
        let mut g = state.gm.lock().expect("gm lock poisoned");
        g.reacted_messages.retain(|_, ts| now - *ts <= 86_400);
        if g.reacted_messages.contains_key(&msg.id.get()) {
            return;
        }
        if let Some(last) = g.last_user_react.get(&msg.author.id.get()) {
            if now - *last < state.config.gm_user_cooldown_secs {
                return;
            }
        }
        if now - g.last_channel_react < state.config.gm_channel_cooldown_secs {
            return;
        }
        g.reacted_messages.insert(msg.id.get(), now);
        g.last_user_react.insert(msg.author.id.get(), now);
        g.last_channel_react = now;
    }

    // Reactions are added sequentially; Serenity honours Discord's 429
    // responses, and the cooldowns above keep us far from the limits.
    for emoji in greeting.emojis() {
        let reaction = ReactionType::Unicode((*emoji).to_string());
        if let Err(e) = msg.react(&ctx.http, reaction).await {
            warn!(
                "gm-gn: failed to add reaction {emoji} to message {}: {e}",
                msg.id.get()
            );
        }
    }
    tracing::debug!(
        "gm-gn: reacted {} to message {} by user {}",
        greeting.kind(),
        msg.id.get(),
        msg.author.id.get()
    );
}

/// /gm-stats — today's (UTC) unique GM participant count, in the user's
/// language. The personal ranking is only shown when the owner enables
/// GM_RANKING_ENABLED (off by default).
pub async fn handle_gm_stats(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = util::user_lang(state, cmd.user.id, &cmd.locale);
    let day = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let count = state.db.gm_count_for_day(&day);
    let mut body = state.i18n.tf(
        &lang,
        "gm.stats.today",
        &[("date", &day), ("count", &count.to_string())],
    );
    if state.config.gm_ranking_enabled {
        let ranking = state.db.gm_ranking(5);
        if !ranking.is_empty() {
            let lines: Vec<String> = ranking
                .iter()
                .enumerate()
                .map(|(i, (uid, days))| {
                    state.i18n.tf(
                        &lang,
                        "gm.stats.line",
                        &[
                            ("rank", &(i + 1).to_string()),
                            ("user", &format!("<@{uid}>")),
                            ("days", &days.to_string()),
                        ],
                    )
                })
                .collect();
            body.push_str(&format!(
                "\n\n**{}**\n{}",
                state.i18n.t(&lang, "gm.stats.ranking.title"),
                lines.join("\n")
            ));
        }
    }
    commands::respond_embed(
        ctx,
        cmd,
        base_embed(COLOR_PRIMARY, state.i18n.t(&lang, "gm.stats.title"), body),
        false,
    )
    .await;
}

/// Message context-menu command: translate the target message into the
/// invoking user's language. Intended for #global-chat (available on any
/// message; the accounting and cap machinery is shared with /ask).
pub async fn handle_translate(ctx: &Context, state: &BotState, cmd: &CommandInteraction) {
    let lang = util::user_lang(state, cmd.user.id, &cmd.locale);
    let Some(target) = cmd.data.resolved.messages.values().next() else {
        commands::respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "error.generic")).await;
        return;
    };
    let text = target.content.trim();
    if text.is_empty() {
        commands::respond_ephemeral(ctx, cmd, state.i18n.t(&lang, "translate.empty")).await;
        return;
    }
    let _ = cmd.defer_ephemeral(&ctx.http).await;
    let fallback = match translate_text(state, cmd.user.id.get(), &lang, text).await {
        TranslateOutcome::Answered(t) => {
            let truncated: String = t.chars().take(1_900).collect();
            let _ = cmd
                .edit_response(
                    &ctx.http,
                    EditInteractionResponse::new().embed(base_embed(
                        COLOR_PRIMARY,
                        state.i18n.t(&lang, "translate.title"),
                        truncated,
                    )),
                )
                .await;
            return;
        }
        TranslateOutcome::Disabled => state.i18n.t(&lang, "translate.unavailable"),
        TranslateOutcome::CapReached => state.i18n.t(&lang, "translate.cap"),
        TranslateOutcome::RateLimited => state.i18n.t(&lang, "translate.rate"),
        TranslateOutcome::Error => state.i18n.t(&lang, "translate.error"),
    };
    let _ = cmd
        .edit_response(&ctx.http, EditInteractionResponse::new().content(fallback))
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_gm_variants() {
        assert_eq!(detect_greeting("gm"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("GM"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("gm ☀️"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("gm everyone!"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("Good Morning"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("good morning FORTYX"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("おはよう"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("おはようございます！"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("早上好"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("早安"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("좋은 아침"), Some(Greeting::Gm));
        assert_eq!(detect_greeting("굿모닝"), Some(Greeting::Gm));
    }

    #[test]
    fn detects_gn_variants() {
        assert_eq!(detect_greeting("gn"), Some(Greeting::Gn));
        assert_eq!(detect_greeting("GN 🌙"), Some(Greeting::Gn));
        assert_eq!(detect_greeting("Good Night"), Some(Greeting::Gn));
        assert_eq!(detect_greeting("おやすみ"), Some(Greeting::Gn));
        assert_eq!(detect_greeting("おやすみなさい"), Some(Greeting::Gn));
        assert_eq!(detect_greeting("晚安"), Some(Greeting::Gn));
        assert_eq!(detect_greeting("안녕히 주무세요"), Some(Greeting::Gn));
        assert_eq!(detect_greeting("잘자요"), Some(Greeting::Gn));
    }

    #[test]
    fn ignores_non_greetings() {
        assert_eq!(detect_greeting(""), None);
        assert_eq!(detect_greeting("hello everyone"), None);
        assert_eq!(detect_greeting("gman streaming tonight"), None);
        assert_eq!(detect_greeting("gnocchi recipes"), None);
        assert_eq!(detect_greeting("the gm of the company announced..."), None);
        assert_eq!(
            detect_greeting("I said good morning to him yesterday at the office party"),
            None
        );
        assert_eq!(detect_greeting("🚀🚀🚀"), None);
    }
}
