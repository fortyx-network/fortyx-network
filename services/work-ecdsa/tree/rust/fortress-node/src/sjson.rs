//! Strict JSON parsing mirroring the Python decoders the wire protocol
//! relies on (`fortress.network._loads_strict` for HTTP bodies and
//! `fortress.storage.load` for persisted files):
//!
//! - duplicate object keys are rejected;
//! - non-integer numbers (anything with `.`/`e`/`E`, plus the
//!   NaN/Infinity constants Python's parse_constant hook rejects) are
//!   rejected — protocol numbers are integers;
//! - node count, nesting depth and string length are bounded
//!   (network profile: 100_000 nodes / depth 48 / 2_000_000 chars,
//!   exactly `_loads_strict`; file profile: generous caps, with the
//!   depth cap standing in for Python's RecursionError -> ValueError).
//!
//! Integers are held as i128 (protocol values are capped far below
//! this).  Lone UTF-16 surrogates in `\uXXXX` escapes are rejected:
//! Rust strings cannot represent them and no protocol value contains
//! any (identifiers and hex are ASCII).

use fortress_core::json::Json;
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_nodes: usize,
    pub max_depth: usize,
    pub max_string: usize,
}

impl Limits {
    /// `fortress.network._loads_strict`.
    pub fn network() -> Limits {
        Limits { max_nodes: 100_000, max_depth: 48, max_string: 2_000_000 }
    }
    /// `fortress.storage.load` (persisted local files).
    pub fn file() -> Limits {
        Limits { max_nodes: 64_000_000, max_depth: 400, max_string: 268_435_456 }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    limits: Limits,
}

pub fn parse_strict(bytes: &[u8], limits: Limits) -> Result<Json, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8".to_string())?;
    let mut parser = Parser { bytes: text.as_bytes(), pos: 0, nodes: 0, limits };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing data after JSON value".to_string());
    }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn count_node(&mut self, depth: usize) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > self.limits.max_nodes {
            return Err("JSON complexity limit exceeded".to_string());
        }
        if depth > self.limits.max_depth {
            return Err("JSON complexity limit exceeded".to_string());
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<Json, String> {
        self.count_node(depth)?;
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => self.parse_literal("true", Json::Bool(true)),
            Some(b'f') => self.parse_literal("false", Json::Bool(false)),
            Some(b'n') => self.parse_literal("null", Json::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err("unexpected JSON token".to_string()),
        }
    }

    fn parse_literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        // Integer part: "0" or [1-9][0-9]* (leading zeros are invalid JSON;
        // Python's decoder rejects them too).
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        if matches!(self.peek(), Some(b'.') | Some(b'e') | Some(b'E')) {
            return Err("floating-point and non-finite JSON numbers are forbidden".to_string());
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number".to_string())?;
        text.parse::<i128>()
            .map(Json::Int)
            .map_err(|_| "JSON integer out of range".to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        // Assumes the opening quote is at self.pos.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or_else(|| "unterminated string".to_string())?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: a low surrogate must follow.
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let lo = self.parse_hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err("invalid surrogate pair".to_string());
                                    }
                                    let combined =
                                        0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                    out.push(
                                        char::from_u32(combined)
                                            .ok_or_else(|| "invalid code point".to_string())?,
                                    );
                                } else {
                                    return Err("lone surrogate in string".to_string());
                                }
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return Err("lone surrogate in string".to_string());
                            } else {
                                out.push(
                                    char::from_u32(cp)
                                        .ok_or_else(|| "invalid code point".to_string())?,
                                );
                            }
                        }
                        _ => return Err("invalid string escape".to_string()),
                    }
                }
                0x00..=0x1F => {
                    return Err("unescaped control character in string".to_string());
                }
                _ => {
                    // Consume one full UTF-8 code point.  The whole input
                    // was validated as UTF-8 once in parse_strict, so the
                    // code point width follows from the lead byte; do NOT
                    // re-validate the remaining input here (that made
                    // parsing quadratic in the body size).
                    let width = if byte < 0x80 {
                        1
                    } else if byte >= 0xF0 {
                        4
                    } else if byte >= 0xE0 {
                        3
                    } else {
                        2
                    };
                    let end = self.pos + width;
                    let s = std::str::from_utf8(&self.bytes[self.pos..end])
                        .map_err(|_| "invalid UTF-8".to_string())?;
                    let ch = s.chars().next().ok_or_else(|| "unexpected end".to_string())?;
                    out.push(ch);
                    self.pos += width;
                }
            }
            if out.len() > self.limits.max_string {
                return Err("JSON string limit exceeded".to_string());
            }
        }
        if out.len() > self.limits.max_string {
            return Err("JSON string limit exceeded".to_string());
        }
        Ok(out)
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".to_string());
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid \\u escape".to_string())?;
        let value = u32::from_str_radix(text, 16)
            .map_err(|_| "invalid \\u escape".to_string())?;
        self.pos += 4;
        Ok(value)
    }

    fn parse_object(&mut self, depth: usize) -> Result<Json, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected object key".to_string());
            }
            let key = self.parse_string()?;
            self.count_node(depth + 1)?;
            if map.contains_key(&key) {
                return Err("duplicate JSON key".to_string());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' in object".to_string());
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.parse_value(depth + 1)?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or '}' in object".to_string()),
            }
        }
        Ok(Json::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Json, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::List(items));
        }
        loop {
            self.skip_ws();
            let value = self.parse_value(depth + 1)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or ']' in array".to_string()),
            }
        }
        Ok(Json::List(items))
    }
}

/// Load a persisted JSON file with `fortress.storage.load` semantics.
pub fn load_file(path: &std::path::Path) -> Result<Json, fortress_core::Reject> {
    let bytes = std::fs::read(path).map_err(|e| {
        fortress_core::Reject::new(format!("cannot read {}: {e}", path.display()))
    })?;
    parse_strict(&bytes, Limits::file()).map_err(fortress_core::Reject::new)
}

/// Save a JSON value with `fortress.storage.save` semantics (canonical
/// bytes, atomic rename, fsync; `secret` selects 0600 permissions).
pub fn save_file(
    path: &std::path::Path,
    value: &Json,
    secret: bool,
) -> Result<(), fortress_core::Reject> {
    fortress_core::store::save_json_atomic(path, value, secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strictness_matches_python_decoder() {
        // Duplicate keys are rejected (Python object_pairs_hook).
        assert!(parse_strict(br#"{"a":1,"a":2}"#, Limits::network()).is_err());
        // Floats are forbidden anywhere.
        assert!(parse_strict(br#"{"a":1.5}"#, Limits::network()).is_err());
        assert!(parse_strict(br#"{"a":1e3}"#, Limits::network()).is_err());
        // Trailing data, trailing commas, single quotes, control chars.
        assert!(parse_strict(br#"{"a":1} x"#, Limits::network()).is_err());
        assert!(parse_strict(br#"{"a":1,}"#, Limits::network()).is_err());
        assert!(parse_strict(b"{'a':1}", Limits::network()).is_err());
        assert!(parse_strict("{\"a\":\"x\u{0001}y\"}".as_bytes(), Limits::network()).is_err());
        // Top-level must be checked by callers; arrays parse fine here.
        assert!(parse_strict(br#"[1,2,3]"#, Limits::network()).is_ok());
    }

    #[test]
    fn integers_and_strings_round_trip() {
        let value = parse_strict(
            br#"{"big":170141183460469231731687303715884105727,"neg":-42,"s":"a\ud83d\ude00b"}"#,
            Limits::network(),
        )
        .unwrap();
        assert_eq!(
            value.get("big").and_then(|v| v.as_int()),
            Some(170141183460469231731687303715884105727i128)
        );
        let text = String::from_utf8(value.canonical()).unwrap();
        // Canonical JSON escapes non-ASCII (Python ensure_ascii semantics).
        assert!(text.contains("a\\ud83d\\ude00b"), "{text}");
        let reparsed = parse_strict(text.as_bytes(), Limits::network()).unwrap();
        assert_eq!(reparsed, value);
        // Lone surrogates are rejected.
        assert!(parse_strict(br#""\ud83d x""#, Limits::network()).is_err());
    }

    #[test]
    fn large_flat_body_parses_linearly() {
        // Regression: parse_string once re-validated the whole remaining
        // input per character (quadratic).  A 500 KB flat body must parse
        // in well under a second.
        let mut body = String::from("{\"blob\":\"");
        body.push_str(&"ab".repeat(250_000));
        body.push_str("\"}");
        let start = std::time::Instant::now();
        let value = parse_strict(body.as_bytes(), Limits::network()).unwrap();
        assert_eq!(
            value.get("blob").and_then(|v| v.as_str()).map(|s| s.len()),
            Some(500_000)
        );
        assert!(start.elapsed().as_millis() < 1000, "{:?}", start.elapsed());
    }
}
