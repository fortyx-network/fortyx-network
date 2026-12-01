//! A JSON parser/serializer that mirrors CPython's `json` module closely
//! enough for wire parity with the Python proxy:
//!
//! - lenient mode = `json.loads` defaults (duplicate keys last-wins with
//!   first-insertion order kept, NaN/Infinity accepted, floats are f64,
//!   integers arbitrary precision);
//! - strict mode = the submit route's hooks (duplicate keys anywhere,
//!   any float literal, and NaN/Infinity are all errors);
//! - `dumps` = `json.dumps` defaults (", " / ": " separators,
//!   ensure_ascii escaping, Python float repr).
//!
//! Lone-surrogate `\uXXXX` escapes decode to U+FFFD (Python would keep the
//! surrogate and re-escape it); this only affects pathological strings.
//! UTF-16/32 BOM input is rejected (Python's encoding sniffing would
//! accept it); browsers never send it.

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Canonical decimal text of an arbitrary-precision integer.
    Int(String),
    Float(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum JsonError {
    Invalid,
    TooDeep,
}

const MAX_DEPTH: usize = 500;

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(pairs) => pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Int(s) => s != "0",
            Value::Float(f) => *f != 0.0,
            Value::Str(s) => !s.is_empty(),
            Value::Arr(a) => !a.is_empty(),
            Value::Obj(o) => !o.is_empty(),
        }
    }
}

/// Python `str()` of a JSON value (used for the faucet error field).
pub fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Int(s) => s.clone(),
        Value::Float(f) => py_float_repr(*f),
        Value::Str(s) => s.clone(),
        Value::Arr(items) => {
            let parts: Vec<String> = items.iter().map(py_repr_value).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Obj(pairs) => {
            let parts: Vec<String> = pairs
                .iter()
                .map(|(k, val)| format!("{}: {}", py_repr_str(k), py_repr_value(val)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

fn py_repr_value(v: &Value) -> String {
    match v {
        Value::Str(s) => py_repr_str(s),
        other => py_str(other),
    }
}

fn py_repr_str(s: &str) -> String {
    crate::pyutil::py_repr(s)
}

pub struct ParseOpts {
    pub strict: bool,
}

pub fn parse(input: &[u8], opts: &ParseOpts) -> Result<Value, JsonError> {
    let bytes = if input.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &input[3..]
    } else {
        input
    };
    let text = std::str::from_utf8(bytes).map_err(|_| JsonError::Invalid)?;
    let chars: Vec<char> = text.chars().collect();
    let mut p = Parser {
        chars: &chars,
        pos: 0,
        strict: opts.strict,
    };
    p.skip_ws();
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.chars.len() {
        return Err(JsonError::Invalid);
    }
    Ok(v)
}

struct Parser<'a> {
    chars: &'a [char],
    pos: usize,
    strict: bool,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }
    fn expect_word(&mut self, word: &str) -> Result<(), JsonError> {
        for wc in word.chars() {
            if self.peek() != Some(wc) {
                return Err(JsonError::Invalid);
            }
            self.pos += 1;
        }
        Ok(())
    }
    fn parse_value(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError::TooDeep);
        }
        match self.peek().ok_or(JsonError::Invalid)? {
            '{' => self.parse_object(depth),
            '[' => self.parse_array(depth),
            '"' => Ok(Value::Str(self.parse_string()?)),
            't' => {
                self.expect_word("true")?;
                Ok(Value::Bool(true))
            }
            'f' => {
                self.expect_word("false")?;
                Ok(Value::Bool(false))
            }
            'n' => {
                self.expect_word("null")?;
                Ok(Value::Null)
            }
            'N' => {
                if self.strict {
                    return Err(JsonError::Invalid);
                }
                self.expect_word("NaN")?;
                Ok(Value::Float(f64::NAN))
            }
            'I' => {
                if self.strict {
                    return Err(JsonError::Invalid);
                }
                self.expect_word("Infinity")?;
                Ok(Value::Float(f64::INFINITY))
            }
            '-' => {
                if self.chars.get(self.pos + 1) == Some(&'I') {
                    if self.strict {
                        return Err(JsonError::Invalid);
                    }
                    self.pos += 1;
                    self.expect_word("Infinity")?;
                    Ok(Value::Float(f64::NEG_INFINITY))
                } else {
                    self.parse_number()
                }
            }
            '0'..='9' => self.parse_number(),
            _ => Err(JsonError::Invalid),
        }
    }
    fn parse_number(&mut self) -> Result<Value, JsonError> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        // Integer part: 0 | [1-9][0-9]*
        match self.peek() {
            Some('0') => {
                self.pos += 1;
            }
            Some('1'..='9') => {
                while matches!(self.peek(), Some('0'..='9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::Invalid),
        }
        let mut is_float = false;
        if self.peek() == Some('.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some('0'..='9')) {
                return Err(JsonError::Invalid);
            }
            while matches!(self.peek(), Some('0'..='9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some('e') | Some('E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some('+') | Some('-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some('0'..='9')) {
                return Err(JsonError::Invalid);
            }
            while matches!(self.peek(), Some('0'..='9')) {
                self.pos += 1;
            }
        }
        let lit: String = self.chars[start..self.pos].iter().collect();
        if is_float {
            if self.strict {
                return Err(JsonError::Invalid);
            }
            let f: f64 = lit.parse().map_err(|_| JsonError::Invalid)?;
            Ok(Value::Float(f))
        } else {
            // Canonicalise "-0" -> "0" (Python int behaviour).
            if lit == "-0" {
                Ok(Value::Int("0".to_string()))
            } else {
                Ok(Value::Int(lit))
            }
        }
    }
    fn parse_string(&mut self) -> Result<String, JsonError> {
        // Assumes peek() == '"'.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or(JsonError::Invalid)?;
            self.pos += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let e = self.peek().ok_or(JsonError::Invalid)?;
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let cp = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // Possible surrogate pair.
                                if self.peek() == Some('\\')
                                    && self.chars.get(self.pos + 1) == Some(&'u')
                                {
                                    self.pos += 2;
                                    let lo = self.parse_hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let c = 0x10000
                                            + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                                        out.push(
                                            char::from_u32(c).unwrap_or('\u{FFFD}'),
                                        );
                                    } else {
                                        out.push('\u{FFFD}');
                                        out.push(
                                            char::from_u32(lo).unwrap_or('\u{FFFD}'),
                                        );
                                    }
                                } else {
                                    out.push('\u{FFFD}');
                                }
                            } else if (0xDC00..0xE000).contains(&cp) {
                                out.push('\u{FFFD}');
                            } else {
                                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            }
                        }
                        _ => return Err(JsonError::Invalid),
                    }
                }
                c if (c as u32) < 0x20 => return Err(JsonError::Invalid),
                c => out.push(c),
            }
        }
    }
    fn parse_hex4(&mut self) -> Result<u32, JsonError> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let c = self.peek().ok_or(JsonError::Invalid)?;
            let d = c.to_digit(16).ok_or(JsonError::Invalid)?;
            v = v * 16 + d;
            self.pos += 1;
        }
        Ok(v)
    }
    fn parse_object(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.pos += 1; // '{'
        let mut pairs: Vec<(String, Value)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.pos += 1;
            return Ok(Value::Obj(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some('"') {
                return Err(JsonError::Invalid);
            }
            let key = self.parse_string()?;
            if self.strict && pairs.iter().any(|(k, _)| *k == key) {
                return Err(JsonError::Invalid);
            }
            self.skip_ws();
            if self.peek() != Some(':') {
                return Err(JsonError::Invalid);
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value(depth + 1)?;
            if let Some(slot) = pairs.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = val; // last wins, first position kept (Python dict)
            } else {
                pairs.push((key, val));
            }
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                }
                Some('}') => {
                    self.pos += 1;
                    return Ok(Value::Obj(pairs));
                }
                _ => return Err(JsonError::Invalid),
            }
        }
    }
    fn parse_array(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.pos += 1;
            return Ok(Value::Arr(items));
        }
        loop {
            self.skip_ws();
            let val = self.parse_value(depth + 1)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                }
                Some(']') => {
                    self.pos += 1;
                    return Ok(Value::Arr(items));
                }
                _ => return Err(JsonError::Invalid),
            }
        }
    }
}

/// `json.dumps` with default settings (ensure_ascii, ", " and ": ").
pub fn dumps(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(&mut out, v);
    out
}

fn write_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Int(s) => out.extend_from_slice(s.as_bytes()),
        Value::Float(f) => out.extend_from_slice(py_float_repr(*f).as_bytes()),
        Value::Str(s) => write_json_string(out, s),
        Value::Arr(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                write_value(out, item);
            }
            out.push(b']');
        }
        Value::Obj(pairs) => {
            out.push(b'{');
            for (i, (k, val)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                write_json_string(out, k);
                out.extend_from_slice(b": ");
                write_value(out, val);
            }
            out.push(b'}');
        }
    }
}

fn write_json_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        let cp = c as u32;
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            _ if (0x20..0x7f).contains(&cp) => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
            _ if cp < 0x10000 => {
                out.extend_from_slice(format!("\\u{:04x}", cp).as_bytes());
            }
            _ => {
                let v = cp - 0x10000;
                let hi = 0xD800 + (v >> 10);
                let lo = 0xDC00 + (v & 0x3FF);
                out.extend_from_slice(format!("\\u{:04x}\\u{:04x}", hi, lo).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// CPython `repr(float)` (what `json.dumps` uses for floats).
pub fn py_float_repr(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 {
            "Infinity".to_string()
        } else {
            "-Infinity".to_string()
        };
    }
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        };
    }
    // Shortest round-trip digits via Rust's LowerExp formatting: "d.dddde±X".
    let sci = format!("{:e}", f.abs());
    let (mant, exp_s) = sci.split_once('e').unwrap();
    let exp: i32 = exp_s.parse().unwrap();
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let sign = if f < 0.0 { "-" } else { "" };
    if (-4..16).contains(&exp) {
        // Fixed notation.
        let mut out = String::new();
        out.push_str(sign);
        if exp >= 0 {
            let int_len = (exp + 1) as usize;
            if digits.len() <= int_len {
                out.push_str(digits);
                for _ in 0..(int_len - digits.len()) {
                    out.push('0');
                }
                out.push_str(".0");
            } else {
                out.push_str(&digits[..int_len]);
                out.push('.');
                out.push_str(&digits[int_len..]);
            }
        } else {
            out.push_str("0.");
            for _ in 0..(-exp - 1) {
                out.push('0');
            }
            out.push_str(digits);
        }
        out
    } else {
        // Scientific notation: d[.ddd]e±XX (exponent at least two digits).
        let mut out = String::new();
        out.push_str(sign);
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        let ae = exp.abs();
        if ae < 10 {
            out.push('0');
        }
        out.push_str(&ae.to_string());
        out
    }
}
