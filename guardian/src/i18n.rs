//! Four-language localisation (en / ja / zh-CN / ko).
//! Strings live in `locales/<lang>.json` as flat key/value maps so new
//! languages can be added by dropping in another file. English is the
//! fallback for every missing key.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use tracing::warn;

pub const LANGS: [&str; 4] = ["en", "ja", "zh", "ko"];

#[derive(Debug, Clone)]
pub struct I18n {
    maps: HashMap<String, HashMap<String, String>>,
}

impl I18n {
    pub fn load(dir: &str) -> Result<Self> {
        let mut maps = HashMap::new();
        for lang in LANGS {
            let path = Path::new(dir).join(format!("{lang}.json"));
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("failed to read locale file {}", path.display()))?;
            let map: HashMap<String, String> = serde_json::from_str(&raw)
                .with_context(|| format!("failed to parse locale file {}", path.display()))?;
            maps.insert(lang.to_string(), map);
        }
        Ok(Self { maps })
    }

    /// Raw lookup with English fallback; returns the key itself if unknown.
    pub fn t(&self, lang: &str, key: &str) -> String {
        if let Some(m) = self.maps.get(lang) {
            if let Some(v) = m.get(key) {
                return v.clone();
            }
        }
        if lang != "en" {
            warn!("missing locale key {key} for lang {lang}, falling back to en");
        }
        self.maps
            .get("en")
            .and_then(|m| m.get(key))
            .cloned()
            .unwrap_or_else(|| key.to_string())
    }

    /// Lookup with `{name}` placeholder substitution.
    pub fn tf(&self, lang: &str, key: &str, args: &[(&str, &str)]) -> String {
        let mut out = self.t(lang, key);
        for (name, value) in args {
            out = out.replace(&format!("{{{name}}}"), value);
        }
        out
    }
}

/// Map a Discord locale string (e.g. "ja", "en-US", "zh-CN", "ko") to one of
/// the supported language codes.
pub fn normalize_locale(locale: &str) -> &'static str {
    let l = locale.to_ascii_lowercase();
    if l.starts_with("ja") {
        "ja"
    } else if l.starts_with("zh") {
        "zh"
    } else if l.starts_with("ko") {
        "ko"
    } else {
        "en"
    }
}

/// Native display name of a language (used in select menus).
pub fn lang_native_name(lang: &str) -> &'static str {
    match lang {
        "ja" => "日本語",
        "zh" => "简体中文",
        "ko" => "한국어",
        _ => "English",
    }
}

/// Flag emoji for a language (used in select menus and panels).
pub fn lang_flag(lang: &str) -> &'static str {
    match lang {
        "ja" => "🇯🇵",
        "zh" => "🇨🇳",
        "ko" => "🇰🇷",
        _ => "🇺🇸",
    }
}
