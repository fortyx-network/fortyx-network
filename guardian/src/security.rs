//! Security Guardian (spec section 8): message screening with staged
//! enforcement — warn -> temporary restriction (timeout) -> longer timeout
//! + staff escalation. Every action is written to the audit log with its
//! reason, and mirrored to #moderation-logs / #security-alerts.
//!
//! Detection: burst posting, repeated identical content, mass mentions,
//! Discord invite links, phishing-style URLs (punycode, IP literals,
//! brand impersonation, shorteners) and external links from brand-new
//! members. Trusted domains and staff are exempt.

use std::collections::HashMap;
use std::net::IpAddr;

use serenity::builder::CreateMessage;
use serenity::model::channel::Message;
use serenity::model::id::GuildId;
use serenity::model::Timestamp;
use serenity::prelude::Context;
use tracing::warn;

use crate::db::now_ts;
use crate::state::BotState;
use crate::util;
use crate::util::{base_embed, COLOR_ALERT, COLOR_SILVER};

const BRAND_TOKENS: [&str; 6] = ["discord", "fortyx", "metamask", "steam", "binance", "coinbase"];
const SHORTENERS: [&str; 7] = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "s.id",
];

/// File extensions treated as executable / scriptable payloads. Sharing
/// media in #media-share (images, video, archives of artwork) never needs
/// these; they are the classic malware-delivery formats.
const DANGEROUS_EXTS: [&str; 34] = [
    "exe", "msi", "scr", "com", "bat", "cmd", "pif", "jar", "jse", "vbs", "vbe", "ps1", "hta",
    "lnk", "dll", "sys", "apk", "dmg", "pkg", "deb", "rpm", "run", "bin", "app", "iso", "cpl",
    "msc", "reg", "sh", "bash", "zsh", "command", "scpt", "gadget",
];

fn is_dangerous_filename(name: &str) -> bool {
    let lower = name.to_lowercase();
    let trimmed = lower.trim_end_matches(['.', ' ']);
    let ext = trimmed.rsplit('.').next().unwrap_or("");
    DANGEROUS_EXTS.contains(&ext)
}

#[derive(Debug, Clone)]
struct Violation {
    /// i18n key for the human-readable reason.
    reason_key: &'static str,
    kind: &'static str,
    detail: String,
}

fn extract_urls(content: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for (scheme, _) in content.match_indices("http") {
        let rest = &content[scheme..];
        if rest.starts_with("http://") || rest.starts_with("https://") {
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '"' || c == ')')
                .unwrap_or(rest.len());
            urls.push(rest[..end].to_string());
        }
    }
    urls
}

fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_lowercase()))
}

fn is_trusted(host: &str, trusted: &[String]) -> bool {
    trusted.iter().any(|d| {
        let d = d.to_lowercase();
        host == d || host.ends_with(&format!(".{d}"))
    })
}

pub async fn on_message(ctx: &Context, state: &BotState, msg: &Message) {
    if msg.author.bot {
        return;
    }
    let Some(guild_id) = msg.guild_id else {
        return; // DMs are out of scope.
    };

    // Staff exemption (uses the roles snapshot attached to the message when
    // available, falling back to a member fetch).
    let member_roles: Vec<serenity::model::id::RoleId> = match &msg.member {
        Some(m) => m.roles.clone(),
        None => guild_id
            .member(&ctx.http, msg.author.id)
            .await
            .map(|m| m.roles)
            .unwrap_or_default(),
    };
    let staff_role_ids: Vec<serenity::model::id::RoleId> = state
        .config
        .staff_role_names
        .iter()
        .filter_map(|n| util::role_id(state, guild_id, n))
        .collect();
    if member_roles.iter().any(|r| staff_role_ids.contains(r)) {
        return;
    }

    let now_ms = chrono::Utc::now().timestamp_millis();
    let content = msg.content.clone();
    let content_l = content.to_lowercase();
    let hash = util::content_hash(&content_l.trim().to_string());

    // --- rate / repetition tracking ---
    let (burst, duplicate) = {
        let mut map = state.spam.lock().expect("spam lock poisoned");
        let entry = map.entry(msg.author.id.get()).or_default();
        entry.push((now_ms, hash));
        entry.retain(|(ts, _)| now_ms - ts <= 120_000);
        let burst = entry.iter().filter(|(ts, _)| now_ms - ts <= 10_000).count() >= 6;
        let dup = entry.iter().filter(|(_, h)| *h == hash).count() >= 3;
        (burst, dup)
    };

    let mut violations: Vec<Violation> = Vec::new();
    if burst {
        violations.push(Violation {
            reason_key: "security.reason.burst",
            kind: "burst",
            detail: String::new(),
        });
    }
    if duplicate {
        violations.push(Violation {
            reason_key: "security.reason.duplicate",
            kind: "duplicate",
            detail: String::new(),
        });
    }
    if msg.mention_everyone || msg.mentions.len() >= 5 {
        violations.push(Violation {
            reason_key: "security.reason.mentions",
            kind: "mentions",
            detail: format!("mentions={}", msg.mentions.len()),
        });
    }
    if content_l.contains("discord.gg/")
        || content_l.contains("discord.com/invite")
        || content_l.contains("discordapp.com/invite")
    {
        violations.push(Violation {
            reason_key: "security.reason.invite",
            kind: "invite_link",
            detail: String::new(),
        });
    }

    // --- URL screening ---
    let joined_unix = msg
        .member
        .as_ref()
        .and_then(|m| m.joined_at)
        .map(|t| t.unix_timestamp());
    let new_member = joined_unix
        .map(|j| now_ts() - j < 7 * 86_400)
        .unwrap_or(false);
    let mut saw_untrusted = false;
    for url_str in extract_urls(&content) {
        let Some(host) = host_of(&url_str) else { continue };
        if is_trusted(&host, &state.config.trusted_domains) {
            continue;
        }
        saw_untrusted = true;
        let is_ip = host.parse::<IpAddr>().is_ok();
        let brand_hit = BRAND_TOKENS.iter().any(|b| host.contains(b));
        let shortener = SHORTENERS.contains(&host.as_str());
        if is_ip || host.contains("xn--") || brand_hit || (shortener && new_member) {
            violations.push(Violation {
                reason_key: "security.reason.phishing",
                kind: "suspicious_link",
                detail: host.clone(),
            });
            break;
        }
    }
    if saw_untrusted && new_member && violations.iter().all(|v| v.kind != "suspicious_link") {
        violations.push(Violation {
            reason_key: "security.reason.untrusted_link",
            kind: "untrusted_link_new_member",
            detail: String::new(),
        });
    }

    // --- attachment screening (applies in every channel, #media-share
    // included): executable / scriptable uploads are treated as a
    // suspicious-file violation and go through the same staged
    // enforcement as dangerous links. ---
    for att in &msg.attachments {
        if is_dangerous_filename(&att.filename) {
            violations.push(Violation {
                reason_key: "security.reason.suspicious_file",
                kind: "suspicious_file",
                detail: att.filename.clone(),
            });
            break;
        }
    }

    if violations.is_empty() {
        return;
    }
    enforce(ctx, state, guild_id, msg, violations).await;
}

async fn enforce(
    ctx: &Context,
    state: &BotState,
    guild_id: GuildId,
    msg: &Message,
    violations: Vec<Violation>,
) {
    let lang = util::user_lang(state, msg.author.id, "en");
    let first = violations[0].clone();
    let reason_text = state.i18n.t(&lang, first.reason_key);
    let kinds: Vec<&str> = violations.iter().map(|v| v.kind).collect();
    let detail = violations
        .iter()
        .map(|v| format!("{} {}", v.kind, v.detail))
        .collect::<Vec<_>>()
        .join("; ");

    if let Err(e) = msg.delete(&ctx.http).await {
        warn!("security: failed to delete message {}: {e}", msg.id.get());
    }

    let count = state
        .db
        .add_strike(msg.author.id.get(), first.kind, &detail);
    let user_mention = format!("<@{}>", msg.author.id.get());

    // DM the user (best effort; DMs may be closed).
    let dm_text = if count >= 2 {
        let minutes = if count >= 3 {
            state.config.timeout_stage3_minutes
        } else {
            state.config.timeout_stage2_minutes
        };
        state.i18n.tf(
            &lang,
            "security.dm.timeout",
            &[
                ("reason", &reason_text),
                ("minutes", &minutes.to_string()),
                ("count", &count.to_string()),
            ],
        )
    } else {
        state.i18n.tf(
            &lang,
            "security.dm.warn",
            &[("reason", &reason_text), ("count", &count.to_string())],
        )
    };
    let _ = msg
        .author
        .direct_message(&ctx.http, CreateMessage::new().content(dm_text))
        .await;

    // Apply timeout for stage 2+.
    if count >= 2 {
        let minutes = if count >= 3 {
            state.config.timeout_stage3_minutes
        } else {
            state.config.timeout_stage2_minutes
        };
        match guild_id.member(&ctx.http, msg.author.id).await {
            Ok(mut member) => {
                let until = Timestamp::from_unix_timestamp(now_ts() + minutes * 60)
                    .unwrap_or_else(|_| Timestamp::now());
                if let Err(e) = member
                    .disable_communication_until_datetime(&ctx.http, until)
                    .await
                {
                    warn!("security: timeout failed for {}: {e}", msg.author.id.get());
                }
            }
            Err(e) => warn!("security: member fetch for timeout failed: {e}"),
        }
    } else {
        // Stage 1: brief public notice.
        let notice = state.i18n.tf(
            &lang,
            "security.notice",
            &[
                ("user", &user_mention),
                ("reason", &reason_text),
                ("count", &count.to_string()),
            ],
        );
        let _ = msg
            .channel_id
            .send_message(&ctx.http, CreateMessage::new().content(notice))
            .await;
    }

    let stage = match count {
        1 => "warn",
        2 => "timeout_stage2",
        _ => "timeout_stage3",
    };
    state.db.audit(
        "guardian",
        &format!("security_{stage}"),
        &msg.author.id.get().to_string(),
        &kinds.join(","),
        &detail,
    );

    let log_embed = base_embed(
        COLOR_ALERT,
        format!("Security Guardian — {stage}"),
        format!(
            "User: {user_mention}\nKinds: {}\nReason: {}\nDetail: {}",
            kinds.join(", "),
            reason_text,
            detail
        ),
    )
    .color(if count >= 3 { COLOR_ALERT } else { COLOR_SILVER });
    util::post_to_channel(ctx, state, guild_id, "moderation-logs", log_embed).await;
    if count >= 2 {
        util::post_to_channel(
            ctx,
            state,
            guild_id,
            "security-alerts",
            base_embed(
                COLOR_ALERT,
                "Security Guardian — escalation",
                format!(
                    "User: {user_mention}\nAction: {stage}\nReason: {}",
                    reason_text
                ),
            ),
        )
        .await;
    }

    // Keep the per-user stamp map from growing without bound.
    let mut map = state.spam.lock().expect("spam lock poisoned");
    if map.len() > 10_000 {
        map.clear();
    }
    let _ = HashMap::<u64, Vec<(i64, u64)>>::new();
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dangerous_filenames_detected() {
        assert!(is_dangerous_filename("free-fyx.exe"));
        assert!(is_dangerous_filename("wallet.MSI"));
        assert!(is_dangerous_filename("screenshot.jpg.scr"));
        assert!(is_dangerous_filename("claim.ps1"));
        assert!(is_dangerous_filename("airdrop.apk"));
        assert!(is_dangerous_filename("setup.iso"));
        assert!(is_dangerous_filename("tool.exe ")); // trailing space trick
    }

    #[test]
    fn safe_filenames_pass() {
        assert!(!is_dangerous_filename("photo.jpg"));
        assert!(!is_dangerous_filename("clip.mp4"));
        assert!(!is_dangerous_filename("artwork.png"));
        assert!(!is_dangerous_filename("notes.txt"));
        assert!(!is_dangerous_filename("build-log.zip"));
        assert!(!is_dangerous_filename("main.rs"));
        assert!(!is_dangerous_filename("noextension"));
    }
}
