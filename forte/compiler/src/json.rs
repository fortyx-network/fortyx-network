//! Minimal JSON value model with a canonical serializer that byte-matches
//! Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"),
//! ensure_ascii=True, allow_nan=False)` — the canonical form used by
//! `fortress.crypto.canonical` for code_hash computation — plus a small
//! parser for reading program/case JSON back.

use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// All FORTE JSON integers are non-negative and fit u64, but i128 keeps
    /// the parser total for any JSON integer in range.
    Int(i128),
    Str(String),
    Array(Vec<Value>),
    /// Insertion-ordered map; canonical output sorts keys.
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn obj(pairs: Vec<(String, Value)>) -> Value {
        Value::Object(pairs)
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&Vec<(String, Value)>> {
        match self {
            Value::Object(pairs) => Some(pairs),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// Canonical bytes, identical to Python `canonical()` in fortress.crypto.
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out.into_bytes()
    }

    pub fn canonical_string(&self) -> String {
        String::from_utf8(self.canonical()).expect("canonical output is ASCII")
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Value::Str(s) => write_py_string(out, s),
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Value::Object(pairs) => {
                // Python sorts str keys by code point; Rust String Ord is
                // byte-wise, which coincides for UTF-8.
                let sorted: BTreeMap<&str, &Value> =
                    pairs.iter().map(|(k, v)| (k.as_str(), v)).collect();
                out.push('{');
                for (i, (k, v)) in sorted.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_py_string(out, k);
                    out.push(':');
                    v.write_canonical(out);
                }
                out.push('}');
            }
        }
    }
}

/// Python `json.dumps(..., ensure_ascii=True)` string escaping:
/// `"` and `\` are backslash-escaped; \n \r \t \b \f use short forms;
/// every other char outside 0x20..=0x7E becomes \uXXXX (with surrogate
/// pairs for astral chars).
fn write_py_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (0x20..=0x7e).contains(&(c as u32)) => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xffff {
                    let _ = write!(out, "\\u{cp:04x}");
                } else {
                    let v = cp - 0x10000;
                    let hi = 0xd800 + (v >> 10);
                    let lo = 0xdc00 + (v & 0x3ff);
                    let _ = write!(out, "\\u{hi:04x}\\u{lo:04x}");
                }
            }
        }
    }
    out.push('"');
}

/// code_hash of a program object: SHA3-256 hex of the canonical form of the
/// program without its `code_hash` key (fortress.crypto.digest).
pub fn program_digest(program: &Value) -> String {
    let stripped = match program {
        Value::Object(pairs) => Value::Object(
            pairs
                .iter()
                .filter(|(k, _)| k != "code_hash")
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    };
    crate::sha3::hex_digest(&stripped.canonical())
}

// ---------------------------------------------------------------------------
// Parser (for fixtures / harness IO; not part of the trusted compile path)
// ---------------------------------------------------------------------------

pub struct Parser<'a> {
    chars: Vec<char>,
    pos: usize,
    _marker: std::marker::PhantomData<&'a ()>,
}

pub fn parse(text: &str) -> Result<Value, String> {
    let mut p = Parser {
        chars: text.chars().collect(),
        pos: 0,
        _marker: std::marker::PhantomData,
    };
    p.skip_ws();
    let value = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.chars.len() {
        return Err(format!("trailing characters at {}", p.pos));
    }
    Ok(value)
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.chars.len()
            && matches!(self.chars[self.pos], ' ' | '\t' | '\n' | '\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        match self.peek() {
            Some('{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok(Value::Object(pairs));
                }
                loop {
                    self.skip_ws();
                    let key = match self.parse_value()? {
                        Value::Str(s) => s,
                        _ => return Err("object key must be a string".into()),
                    };
                    self.skip_ws();
                    if self.peek() != Some(':') {
                        return Err("expected ':' in object".into());
                    }
                    self.pos += 1;
                    self.skip_ws();
                    let value = self.parse_value()?;
                    pairs.push((key, value));
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => {
                            self.pos += 1;
                        }
                        Some('}') => {
                            self.pos += 1;
                            return Ok(Value::Object(pairs));
                        }
                        other => return Err(format!("expected ',' or '}}', got {other:?}")),
                    }
                }
            }
            Some('[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                loop {
                    self.skip_ws();
                    items.push(self.parse_value()?);
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => {
                            self.pos += 1;
                        }
                        Some(']') => {
                            self.pos += 1;
                            return Ok(Value::Array(items));
                        }
                        other => return Err(format!("expected ',' or ']', got {other:?}")),
                    }
                }
            }
            Some('"') => Ok(Value::Str(self.parse_string()?)),
            Some('t') => {
                self.expect_word("true")?;
                Ok(Value::Bool(true))
            }
            Some('f') => {
                self.expect_word("false")?;
                Ok(Value::Bool(false))
            }
            Some('n') => {
                self.expect_word("null")?;
                Ok(Value::Null)
            }
            Some(c) if c == '-' || c.is_ascii_digit() => self.parse_number(),
            other => Err(format!("unexpected character {other:?}")),
        }
    }

    fn expect_word(&mut self, word: &str) -> Result<(), String> {
        for expected in word.chars() {
            if self.peek() != Some(expected) {
                return Err(format!("invalid literal, expected {word}"));
            }
            self.pos += 1;
        }
        Ok(())
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        while self.peek().map(|c| c.is_ascii_digit()) == Some(true) {
            self.pos += 1;
        }
        if matches!(self.peek(), Some('.') | Some('e') | Some('E')) {
            return Err("non-integer numbers are not supported".into());
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        text.parse::<i128>()
            .map(Value::Int)
            .map_err(|_| format!("integer out of range: {text}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        // Assumes current char is the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or("unterminated string")?;
            self.pos += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self.peek().ok_or("unterminated escape")?;
                    self.pos += 1;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{08}'),
                        'f' => out.push('\u{0c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hi = self.parse_hex4()?;
                            if (0xd800..0xdc00).contains(&hi) {
                                if self.peek() == Some('\\') {
                                    self.pos += 1;
                                    if self.peek() == Some('u') {
                                        self.pos += 1;
                                        let lo = self.parse_hex4()?;
                                        let cp = 0x10000
                                            + (((hi - 0xd800) as u32) << 10)
                                            + ((lo - 0xdc00) as u32);
                                        out.push(
                                            char::from_u32(cp)
                                                .ok_or("invalid surrogate pair")?,
                                        );
                                        continue;
                                    }
                                    return Err("lone surrogate".into());
                                }
                                return Err("lone surrogate".into());
                            }
                            out.push(char::from_u32(hi as u32).ok_or("invalid \\u escape")?);
                        }
                        other => return Err(format!("invalid escape {other}")),
                    }
                }
                c => out.push(c),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let c = self.peek().ok_or("truncated \\u escape")?;
            self.pos += 1;
            let digit = c.to_digit(16).ok_or("invalid hex digit")?;
            value = value * 16 + digit as u16;
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_matches_python() {
        // Key sorting, separators, escaping, integer rendering.
        let value = parse(
            r#"{"b":1,"a":[true,null,"x\ny","fort1abc",18446744073709551615],"z":{"k":"v"}}"#,
        )
        .unwrap();
        assert_eq!(
            value.canonical_string(),
            r#"{"a":[true,null,"x\ny","fort1abc",18446744073709551615],"b":1,"z":{"k":"v"}}"#
        );
    }

    #[test]
    fn canonical_escapes_non_ascii() {
        let value = Value::Str("あ\u{7f}".to_string());
        assert_eq!(value.canonical_string(), "\"\\u3042\\u007f\"");
    }
}
