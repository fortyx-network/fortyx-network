//! JS-free `/about` information page (PUBLICATION_AI_SEO_PLAN §2).
//!
//! One shared generator for both UI backends. The page is plain semantic
//! HTML with no scripts, no external resources and no inline styles, so
//! readers that do not execute JavaScript (AI fetchers, search crawlers,
//! text browsers) can read the project overview and the current chain
//! state as ordinary text.
//!
//! Freshness discipline (plan §2.4):
//! - dynamic figures are always shown with the time the data was obtained
//!   (as-of), never as timeless "current" values;
//! - when the snapshot data is older than `STALE_AFTER_SECS`, a warning
//!   band is rendered at the top of the page;
//! - when no verified snapshot is available, the dynamic table is omitted
//!   entirely and the page says so — previous values are never reused.

use std::time::{SystemTime, UNIX_EPOCH};

pub const DASHBOARD_PUBLIC_URL: &str = "https://fortyx-dashboard.zerolayer-tools-01.workers.dev";
pub const EXPLORER_PUBLIC_URL: &str = "https://fortyx-explorer.zerolayer-tools-01.workers.dev";

/// Age after which snapshot data is flagged as possibly stale (plan §2.4.2).
pub const STALE_AFTER_SECS: i64 = 600;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AboutSite {
    Dashboard,
    Explorer,
}

impl AboutSite {
    pub fn public_url(&self) -> &'static str {
        match self {
            AboutSite::Dashboard => DASHBOARD_PUBLIC_URL,
            AboutSite::Explorer => EXPLORER_PUBLIC_URL,
        }
    }
    fn title_suffix(&self) -> &'static str {
        match self {
            AboutSite::Dashboard => "FORTYX Dashboard",
            AboutSite::Explorer => "FORTYX Explorer",
        }
    }
}

/// Dynamic + snapshot-derived figures for the about page. Every value
/// comes from the backend's verified snapshot (the same source the public
/// APIs already expose); nothing is taken from the incoming request.
pub struct AboutData {
    pub chain_id: Option<String>,
    pub evm_chain_id: i64,
    pub genesis_hash: Option<String>,
    pub native_symbol: String,
    pub total_supply: Option<String>,
    pub signature_algorithm: Option<String>,
    pub height: i128,
    pub total_transactions: i128,
    pub latest_hash: Option<String>,
    pub state_root: Option<String>,
    pub validators_total: i128,
    pub validators_online: Option<i128>,
    pub fee_pool: Option<String>,
    /// Unix seconds (UTC) at which the data was obtained/confirmed.
    pub data_unix: i64,
    pub stale: bool,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn is_stale(data_unix: i64) -> bool {
    now_unix() - data_unix > STALE_AFTER_SECS
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Format an integer with thousands separators (e.g. 500,000,000).
pub fn fmt_i128(v: i128) -> String {
    let neg = v < 0;
    let digits = v.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if neg {
        format!("-{out}")
    } else {
        out
    }
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn split_unix(unix: i64) -> (i64, u32, u32, i64, i64, i64) {
    let days = unix.div_euclid(86_400);
    let rem = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    (y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

/// `2026-11-29T03:34:05Z` — for JSON-LD `dateModified`.
pub fn iso_utc(unix: i64) -> String {
    let (y, m, d, hh, mm, ss) = split_unix(unix);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// `2026-11-29 12:34 JST` (minute precision, as in the plan's example).
pub fn human_jst(unix: i64) -> String {
    let (y, m, d, hh, mm, _) = split_unix(unix + 9 * 3600);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} JST")
}

/// `2026-11-29 03:34 UTC`.
pub fn human_utc(unix: i64) -> String {
    let (y, m, d, hh, mm, _) = split_unix(unix);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC")
}

fn row(label: &str, value: &str) -> String {
    format!("<tr><th scope=\"row\">{}</th><td>{}</td></tr>\n", esc(label), esc(value))
}

fn row_html(label: &str, value_html: &str) -> String {
    format!("<tr><th scope=\"row\">{}</th><td>{}</td></tr>\n", esc(label), value_html)
}

/// Render the /about page. `data: None` renders the honest "unavailable"
/// variant: descriptive static text only, no chain figures at all.
pub fn render_about(site: AboutSite, data: Option<&AboutData>) -> Vec<u8> {
    let own = site.public_url();
    let about_url = format!("{own}/about");
    let description = "FORTYX NETWORK（耐量子セキュリティを持つ研究用 Layer 1 ブロックチェーン devnet）の概要と現在のチェーン状態を、JavaScript なしで読めるテキストで提供するページです。";
    let mut head_ld = String::new();
    head_ld.push_str("{\"@context\":\"https://schema.org\",\"@type\":\"WebPage\",");
    head_ld.push_str(&format!("\"name\":\"FORTYX NETWORK について\","));
    head_ld.push_str(&format!("\"url\":\"{about_url}\","));
    if let Some(d) = data {
        head_ld.push_str(&format!("\"dateModified\":\"{}\",", iso_utc(d.data_unix)));
    }
    head_ld.push_str(&format!(
        "\"isPartOf\":{{\"@type\":\"WebSite\",\"name\":\"{}\",\"url\":\"{own}/\"}},",
        site.title_suffix()
    ));
    head_ld.push_str("\"about\":{\"@type\":\"Organization\",\"name\":\"FORTYX NETWORK\",");
    head_ld.push_str(&format!("\"url\":\"{DASHBOARD_PUBLIC_URL}/\""));
    head_ld.push_str("}}");

    let mut h = String::new();
    h.push_str("<!DOCTYPE html>\n<html lang=\"ja\">\n<head>\n<meta charset=\"utf-8\">\n");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    h.push_str("<title>FORTYX NETWORK について — About | FORTYX NETWORK</title>\n");
    h.push_str(&format!("<meta name=\"description\" content=\"{description}\">\n"));
    h.push_str(&format!("<link rel=\"canonical\" href=\"{about_url}\">\n"));
    h.push_str("<meta property=\"og:type\" content=\"website\">\n");
    h.push_str("<meta property=\"og:site_name\" content=\"FORTYX NETWORK\">\n");
    h.push_str("<meta property=\"og:title\" content=\"FORTYX NETWORK について — About\">\n");
    h.push_str(&format!("<meta property=\"og:description\" content=\"{description}\">\n"));
    h.push_str(&format!("<meta property=\"og:url\" content=\"{about_url}\">\n"));
    h.push_str("<meta name=\"twitter:card\" content=\"summary\">\n");
    h.push_str("<meta name=\"twitter:title\" content=\"FORTYX NETWORK について — About\">\n");
    h.push_str(&format!("<meta name=\"twitter:description\" content=\"{description}\">\n"));
    h.push_str(&format!("<script type=\"application/ld+json\">{head_ld}</script>\n"));
    h.push_str("</head>\n<body>\n");
    h.push_str("<header>\n<h1>FORTYX NETWORK について</h1>\n");
    h.push_str("<p>About FORTYX NETWORK — a text-only overview of the network and its current chain state, readable without JavaScript.</p>\n</header>\n<main>\n");
    h.push_str("<p><strong>注意:</strong> FORTYX NETWORK は研究用の開発ネットワーク（devnet）です。本番ネット（メインネット）ではなく、FYX に実資産としての価値はありません。This is a research devnet, not a mainnet; FYX has no real-asset value.</p>\n");

    if let Some(d) = data {
        if d.stale {
            h.push_str(&format!(
                "<p><strong>このページの数値は古い可能性があります</strong>（最終確認: {}）。The figures below may be stale (last confirmed: {}).</p>\n",
                human_jst(d.data_unix),
                human_utc(d.data_unix)
            ));
        }
    }

    // --- static facts -------------------------------------------------------
    h.push_str("<section>\n<h2>ネットワークの基本情報（固定）</h2>\n<table>\n");
    h.push_str(&row("ネットワーク名 / Network", "FORTYX NETWORK"));
    h.push_str(&row(
        "位置づけ / Profile",
        "耐量子セキュリティを持つ研究用 Layer 1 ブロックチェーンの devnet",
    ));
    let unavailable = "取得できません";
    match data {
        Some(d) => {
            h.push_str(&row("Chain ID", d.chain_id.as_deref().unwrap_or(unavailable)));
            h.push_str(&row("EVM 互換 Chain ID / EVM chain ID", &d.evm_chain_id.to_string()));
            let supply = match &d.total_supply {
                Some(s) => format!("{} {}（ジェネシス発行）", d.native_symbol, s),
                None => format!("{}（総供給量はジェネシスで発行）", d.native_symbol),
            };
            h.push_str(&row("ネイティブ資産 / Native asset", &supply));
            h.push_str(&row("ジェネシスハッシュ / Genesis hash", d.genesis_hash.as_deref().unwrap_or(unavailable)));
            let sig = match &d.signature_algorithm {
                Some(a) => format!("{a} を既定とする耐量子署名"),
                None => "ML-DSA-65 を既定とする耐量子署名".to_string(),
            };
            h.push_str(&row("署名方式 / Signatures", &sig));
        }
        None => {
            h.push_str(&row("Chain ID", unavailable));
            h.push_str(&row("ネイティブ資産 / Native asset", "FYX（総供給量 500,000,000 FYX、ジェネシス発行）"));
            h.push_str(&row("ジェネシスハッシュ / Genesis hash", unavailable));
            h.push_str(&row("署名方式 / Signatures", "ML-DSA-65 を既定とする耐量子署名"));
        }
    }
    h.push_str(&row("コンセンサス / Consensus", "BFT（バリデータ 4 台構成、クォーラム 3/4）"));
    h.push_str(&row("スマートコントラクト / Smart contracts", "独自言語 FORTE"));
    h.push_str("</table>\n</section>\n");

    // --- dynamic state ------------------------------------------------------
    match data {
        Some(d) => {
            let asof_jst = human_jst(d.data_unix);
            let asof_utc = human_utc(d.data_unix);
            h.push_str("<section>\n");
            h.push_str(&format!("<h2>現在のチェーン状態（{asof_jst} 時点）</h2>\n"));
            h.push_str(&format!(
                "<p>この数値は <strong>{asof_jst}（{asof_utc}）時点</strong> のチェーン状態です。ブロックは取引があるときにのみ生成されるため、数値が長期間変わらないこと自体は異常ではありません。</p>\n"
            ));
            h.push_str("<table>\n");
            h.push_str(&row("現在のブロック高 / Block height", &fmt_i128(d.height)));
            h.push_str(&row("確定済み取引数 / Total transactions", &fmt_i128(d.total_transactions)));
            h.push_str(&row("最新ブロックのハッシュ / Latest block hash", d.latest_hash.as_deref().unwrap_or(unavailable)));
            h.push_str(&row("状態 root / State root", d.state_root.as_deref().unwrap_or(unavailable)));
            let validators = match d.validators_online {
                Some(online) => format!("稼働 {} / {} 台", fmt_i128(online), fmt_i128(d.validators_total)),
                None => format!("{} 台", fmt_i128(d.validators_total)),
            };
            h.push_str(&row("バリデータ / Validators", &validators));
            if let Some(fee) = &d.fee_pool {
                h.push_str(&row("手数料プール残高 / Fee pool", fee));
            }
            h.push_str("</table>\n</section>\n");
        }
        None => {
            h.push_str("<section>\n<h2>現在のチェーン状態</h2>\n");
            h.push_str("<p>現在、チェーン状態を取得できません。表示できる数値はありません。Chain state is currently unavailable; no figures can be shown.</p>\n</section>\n");
        }
    }

    // --- public sites -------------------------------------------------------
    h.push_str("<section>\n<h2>公開サイト / Public sites</h2>\n<ul>\n");
    h.push_str(&format!(
        "<li><a href=\"{DASHBOARD_PUBLIC_URL}/\">FORTYX Dashboard</a> — ネットワーク概要、ウォレット、テスト FYX の faucet、ブラウザ署名による送金（devnet）</li>\n"
    ));
    h.push_str(&format!(
        "<li><a href=\"{EXPLORER_PUBLIC_URL}/\">FORTYX Explorer</a> — ブロック・取引・アドレス・バリデータの閲覧</li>\n"
    ));
    h.push_str(&format!(
        "<li><a href=\"{DASHBOARD_PUBLIC_URL}/about\">Dashboard 側のこのページ</a> / <a href=\"{EXPLORER_PUBLIC_URL}/about\">Explorer 側のこのページ</a></li>\n"
    ));
    h.push_str("</ul>\n</section>\n</main>\n");
    h.push_str("<footer>\n<p>このページは検証済みスナップショットから自動生成されています。数値は表示時点のものです。This page is generated automatically from the verified chain snapshot; figures are as of the time shown above.</p>\n");
    h.push_str("<p><a href=\"/\">トップページへ戻る / Back to top page</a></p>\n</footer>\n</body>\n</html>\n");
    h.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(stale: bool) -> AboutData {
        AboutData {
            chain_id: Some("fortress-local-devnet-10".into()),
            evm_chain_id: 913702,
            genesis_hash: Some("f3ff0538a119ad09b85ade47c9c96de85bc28e81da6fdc88a36c06c41cac4aa9".into()),
            native_symbol: "FYX".into(),
            total_supply: Some("500,000,000".into()),
            signature_algorithm: Some("ML-DSA-65".into()),
            height: 16,
            total_transactions: 42,
            latest_hash: Some("abcd".into()),
            state_root: Some("ef01".into()),
            validators_total: 4,
            validators_online: Some(4),
            fee_pool: Some("128 FYX".into()),
            data_unix: 1_764_389_645, // 2025-11-29T04:14:05Z
            stale,
        }
    }

    #[test]
    fn formats_numbers_and_times() {
        assert_eq!(fmt_i128(500_000_000), "500,000,000");
        assert_eq!(fmt_i128(0), "0");
        assert_eq!(fmt_i128(-1_234_567), "-1,234,567");
        assert_eq!(iso_utc(1_764_389_645), "2025-11-29T04:14:05Z");
        assert_eq!(human_jst(1_764_389_645), "2025-11-29 13:14 JST");
        assert_eq!(human_utc(1_764_389_645), "2025-11-29 04:14 UTC");
    }

    #[test]
    fn available_page_has_asof_and_figures() {
        let page = String::from_utf8(render_about(AboutSite::Dashboard, Some(&sample(false)))).unwrap();
        assert!(page.contains("2025-11-29 13:14 JST"));
        assert!(page.contains("dateModified"));
        assert!(page.contains(">16</td>"));
        assert!(page.contains("稼働 4 / 4 台"));
        assert!(!page.contains("古い可能性があります"));
    }

    #[test]
    fn stale_page_warns() {
        let page = String::from_utf8(render_about(AboutSite::Explorer, Some(&sample(true)))).unwrap();
        assert!(page.contains("古い可能性があります"));
        assert!(page.contains("最終確認"));
    }

    #[test]
    fn unavailable_page_has_no_figures() {
        let page = String::from_utf8(render_about(AboutSite::Dashboard, None)).unwrap();
        assert!(page.contains("取得できません。表示できる数値はありません"));
        assert!(!page.contains("現在のブロック高"));
        assert!(!page.contains("dateModified"));
    }

    #[test]
    fn values_are_escaped() {
        let mut d = sample(false);
        d.chain_id = Some("<script>alert(1)</script>".into());
        let page = String::from_utf8(render_about(AboutSite::Dashboard, Some(&d))).unwrap();
        assert!(!page.contains("<script>alert(1)</script>"));
        assert!(page.contains("&lt;script&gt;"));
    }
}
