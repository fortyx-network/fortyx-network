//! S-1: FORTE lexer. Byte-for-byte port of `tokenize()` in the reference
//! compilers (identical in L1-1043/L1-1076/SDK-1059/SDK-2057):
//!
//!   \s+ | //[^\n]* | /\*[\s\S]*?\*/ | "[^"\n]*" | \d+ |
//!   [A-Za-z_][A-Za-z_0-9]* | && | \|\| | <= | >= | == | != | -> |
//!   [{}();,:.=+*/%<>!-]
//!
//! Token spans are Unicode code-point offsets (Python `str` indices),
//! which is what every `... at offset N` diagnostic in SDK-2057 reports.
//! Known micro-divergence: Python's `\d` also matches non-ASCII decimal
//! digits (Unicode Nd); this lexer treats only ASCII digits as number
//! tokens, so a source containing e.g. Arabic-Indic digits errors with
//! `FORTE invalid token` instead of producing a number token. No corpus
//! case or FORTE source in the tree uses such digits.

use crate::error::CompileError;

pub const MAX_SOURCE_BYTES: usize = 32_768;
pub const MAX_TOKENS: usize = 4096;

#[derive(Clone, Debug)]
pub struct Token {
    pub text: String,
    /// Code-point offset of the first character (Python str index).
    pub start: usize,
}

fn is_space(c: char) -> bool {
    // Python \s on str: Unicode whitespace. Rust char::is_whitespace uses
    // the Unicode White_Space property, which covers the same set for the
    // inputs FORTE sources can contain.
    c.is_whitespace()
}

fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

const SINGLE_PUNCT: &[char] = &[
    '{', '}', '(', ')', ';', ',', ':', '.', '=', '+', '*', '/', '%', '<', '>', '!', '-',
];

/// Tokenize `source`. On success returns the tokens (whitespace and
/// comments dropped). Mirrors the reference error messages exactly.
pub fn tokenize(source: &str) -> Result<Vec<Token>, CompileError> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(CompileError::new("FORTE source too large"));
    }
    let chars: Vec<char> = source.chars().collect();
    let n = chars.len();
    let mut tokens: Vec<Token> = Vec::new();
    let mut pos = 0usize;
    while pos < n {
        // Fail closed on an unterminated block comment (reference behaviour,
        // checked at every token boundary before matching).
        if chars[pos] == '/' && pos + 1 < n && chars[pos + 1] == '*'
            && !source_has_close(&chars, pos + 2)
        {
            return Err(CompileError::new(format!(
                "unterminated block comment at offset {pos}"
            )));
        }
        let start = pos;
        let c = chars[pos];
        let (text, len, keep) = match c {
            _ if is_space(c) => {
                let mut len = 0;
                while pos + len < n && is_space(chars[pos + len]) {
                    len += 1;
                }
                (String::new(), len, false)
            }
            '/' if pos + 1 < n && chars[pos + 1] == '/' => {
                let mut len = 2;
                while pos + len < n && chars[pos + len] != '\n' {
                    len += 1;
                }
                (String::new(), len, false)
            }
            '/' if pos + 1 < n && chars[pos + 1] == '*' => {
                // Termination was pre-checked above; find the first */.
                let mut i = pos + 2;
                let mut len = 0usize;
                loop {
                    if i + 1 >= n {
                        // Unreachable given the pre-check, but fail closed.
                        return Err(CompileError::new(format!(
                            "unterminated block comment at offset {pos}"
                        )));
                    }
                    if chars[i] == '*' && chars[i + 1] == '/' {
                        len = i + 2 - pos;
                        break;
                    }
                    i += 1;
                }
                (String::new(), len, false)
            }
            '"' => {
                let mut len = 1;
                let mut ok = false;
                while pos + len < n {
                    let ch = chars[pos + len];
                    if ch == '"' {
                        len += 1;
                        ok = true;
                        break;
                    }
                    if ch == '\n' {
                        break;
                    }
                    len += 1;
                }
                if !ok {
                    return Err(CompileError::new(format!(
                        "FORTE invalid token at offset {pos}"
                    )));
                }
                (chars[pos..pos + len].iter().collect(), len, true)
            }
            _ if c.is_ascii_digit() => {
                let mut len = 0;
                while pos + len < n && chars[pos + len].is_ascii_digit() {
                    len += 1;
                }
                (chars[pos..pos + len].iter().collect(), len, true)
            }
            _ if is_name_start(c) => {
                let mut len = 0;
                while pos + len < n && is_name_char(chars[pos + len]) {
                    len += 1;
                }
                (chars[pos..pos + len].iter().collect(), len, true)
            }
            '&' if pos + 1 < n && chars[pos + 1] == '&' => ("&&".to_string(), 2, true),
            '|' if pos + 1 < n && chars[pos + 1] == '|' => ("||".to_string(), 2, true),
            '<' if pos + 1 < n && chars[pos + 1] == '=' => ("<=".to_string(), 2, true),
            '>' if pos + 1 < n && chars[pos + 1] == '=' => (">=".to_string(), 2, true),
            '=' if pos + 1 < n && chars[pos + 1] == '=' => ("==".to_string(), 2, true),
            '!' if pos + 1 < n && chars[pos + 1] == '=' => ("!=".to_string(), 2, true),
            '-' if pos + 1 < n && chars[pos + 1] == '>' => ("->".to_string(), 2, true),
            _ if SINGLE_PUNCT.contains(&c) => (c.to_string(), 1, true),
            _ => {
                return Err(CompileError::new(format!(
                    "FORTE invalid token at offset {pos}"
                )));
            }
        };
        debug_assert!(len > 0, "lexer must always advance");
        if keep {
            tokens.push(Token { text, start });
            if tokens.len() > MAX_TOKENS {
                return Err(CompileError::new("FORTE token budget exceeded"));
            }
        }
        pos += len;
    }
    Ok(tokens)
}

fn source_has_close(chars: &[char], from: usize) -> bool {
    let mut i = from;
    while i + 1 < chars.len() {
        if chars[i] == '*' && chars[i + 1] == '/' {
            return true;
        }
        i += 1;
    }
    false
}

/// Python `len(source)`: number of Unicode code points.
pub fn source_length(source: &str) -> usize {
    source.chars().count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(source: &str) -> Vec<String> {
        tokenize(source).unwrap().iter().map(|t| t.text.clone()).collect()
    }

    #[test]
    fn basic_tokens_and_spans() {
        let toks = tokenize("contract C { state x: u64 = 0; }").unwrap();
        assert_eq!(toks[0].text, "contract");
        assert_eq!(toks[3].text, "state");
        assert_eq!(toks[3].start, 13);
    }

    #[test]
    fn comments_and_strings() {
        assert_eq!(
            texts("a /* x /* y */ b // tail\nc \"s t\" d"),
            vec!["a", "b", "c", "\"s t\"", "d"]
        );
    }

    #[test]
    fn unterminated_block_comment() {
        let err = tokenize("a /* never closed").unwrap_err();
        assert_eq!(err.message, "unterminated block comment at offset 2");
    }

    #[test]
    fn invalid_token() {
        let err = tokenize("a & b").unwrap_err();
        assert_eq!(err.message, "FORTE invalid token at offset 2");
    }

    #[test]
    fn operators() {
        assert_eq!(
            texts("a->b<=c>=d==e!=f&&g||h"),
            vec!["a", "->", "b", "<=", "c", ">=", "d", "==", "e", "!=", "f", "&&", "g", "||", "h"]
        );
    }
}
