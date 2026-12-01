//! fai-tokenizer: a byte-level BPE tokenizer implemented from scratch for
//! FORTYX AI Core (no external tokenizer crate).
//!
//! * Base vocabulary: the 256 byte values, so any UTF-8 text can be encoded.
//! * Training: classic BPE — repeatedly merge the most frequent adjacent
//!   pair (ties broken deterministically by pair order).
//! * One special token, `<|endoftext|>`, appended after training.
//! * Save/load: a small line-based text format ("FAIBPE1") storing the
//!   merges in rank order; token byte strings are rebuilt from the merges.

use std::collections::HashMap;
use std::io;
use std::path::Path;

pub const SPECIAL_TOKEN: &str = "<|endoftext|>";
const BASE_VOCAB: u32 = 256;

#[derive(Clone, Debug)]
pub struct Tokenizer {
    /// merges[rank] = (a, b) -> token id BASE_VOCAB + rank
    merges: Vec<(u32, u32)>,
    ranks: HashMap<(u32, u32), u32>,
    token_bytes: Vec<Vec<u8>>,
    special_id: u32,
}

impl Tokenizer {
    /// Train BPE on `data` until the vocabulary (base + merges + special)
    /// reaches `target_vocab` or no pair occurs at least twice.
    pub fn train(data: &[u8], target_vocab: usize) -> Tokenizer {
        assert!(target_vocab > BASE_VOCAB as usize, "target_vocab too small");
        let max_merges = target_vocab - BASE_VOCAB as usize - 1; // -1: special
        let mut ids: Vec<u32> = data.iter().map(|&b| b as u32).collect();
        let mut merges: Vec<(u32, u32)> = Vec::new();

        while merges.len() < max_merges {
            // Count adjacent pairs.
            let mut counts: HashMap<(u32, u32), u64> = HashMap::new();
            for w in ids.windows(2) {
                *counts.entry((w[0], w[1])).or_insert(0) += 1;
            }
            // Most frequent pair; deterministic tie-break on the pair itself.
            let mut best: Option<((u32, u32), u64)> = None;
            for (pair, count) in counts.iter() {
                let better = match &best {
                    None => true,
                    Some((bp, bc)) => count > bc || (count == bc && pair < bp),
                };
                if better {
                    best = Some((*pair, *count));
                }
            }
            let (pair, count) = match best {
                Some(v) => v,
                None => break,
            };
            if count < 2 {
                break;
            }
            let new_id = BASE_VOCAB + merges.len() as u32;
            merges.push(pair);
            // Apply the merge to the whole sequence.
            let mut out: Vec<u32> = Vec::with_capacity(ids.len());
            let mut i = 0;
            while i < ids.len() {
                if i + 1 < ids.len() && ids[i] == pair.0 && ids[i + 1] == pair.1 {
                    out.push(new_id);
                    i += 2;
                } else {
                    out.push(ids[i]);
                    i += 1;
                }
            }
            ids = out;
        }

        Tokenizer::from_merges(merges)
    }

    fn from_merges(merges: Vec<(u32, u32)>) -> Tokenizer {
        let mut ranks = HashMap::new();
        let mut token_bytes: Vec<Vec<u8>> = (0..BASE_VOCAB).map(|b| vec![b as u8]).collect();
        for (rank, &(a, b)) in merges.iter().enumerate() {
            ranks.insert((a, b), rank as u32);
            let mut bytes = token_bytes[a as usize].clone();
            bytes.extend_from_slice(&token_bytes[b as usize]);
            token_bytes.push(bytes);
        }
        let special_id = token_bytes.len() as u32;
        token_bytes.push(SPECIAL_TOKEN.as_bytes().to_vec());
        Tokenizer {
            merges,
            ranks,
            token_bytes,
            special_id,
        }
    }

    pub fn vocab_size(&self) -> usize {
        self.token_bytes.len()
    }

    pub fn special_id(&self) -> u32 {
        self.special_id
    }

    pub fn num_merges(&self) -> usize {
        self.merges.len()
    }

    pub fn encode(&self, text: &str) -> Vec<u32> {
        self.encode_bytes(text.as_bytes())
    }

    pub fn encode_bytes(&self, data: &[u8]) -> Vec<u32> {
        // Apply merges in rank order (equivalent to repeatedly merging the
        // lowest-rank pair present), one linear pass per merge.
        let mut ids: Vec<u32> = data.iter().map(|&b| b as u32).collect();
        for (rank, &(a, b)) in self.merges.iter().enumerate() {
            let new_id = BASE_VOCAB + rank as u32;
            let mut out: Vec<u32> = Vec::with_capacity(ids.len());
            let mut i = 0;
            while i < ids.len() {
                if i + 1 < ids.len() && ids[i] == a && ids[i + 1] == b {
                    out.push(new_id);
                    i += 2;
                } else {
                    out.push(ids[i]);
                    i += 1;
                }
            }
            ids = out;
            if ids.len() < 2 {
                break;
            }
        }
        ids
    }

    pub fn decode_bytes(&self, ids: &[u32]) -> Vec<u8> {
        let mut out = Vec::new();
        for &id in ids {
            out.extend_from_slice(&self.token_bytes[id as usize]);
        }
        out
    }

    pub fn decode(&self, ids: &[u32]) -> String {
        String::from_utf8_lossy(&self.decode_bytes(ids)).into_owned()
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut text = String::new();
        text.push_str("FAIBPE1\n");
        text.push_str(&format!("merges {}\n", self.merges.len()));
        for &(a, b) in &self.merges {
            text.push_str(&format!("{a} {b}\n"));
        }
        std::fs::write(path, text)
    }

    pub fn load(path: &Path) -> io::Result<Tokenizer> {
        let text = std::fs::read_to_string(path)?;
        let mut lines = text.lines();
        match lines.next() {
            Some("FAIBPE1") => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not a FAIBPE1 tokenizer file",
                ))
            }
        }
        let header = lines.next().unwrap_or("");
        let n: usize = header
            .strip_prefix("merges ")
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad merges header"))?;
        let mut merges = Vec::with_capacity(n);
        for _ in 0..n {
            let line = lines
                .next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated file"))?;
            let mut it = line.split_whitespace();
            let a: u32 = it
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad merge line"))?;
            let b: u32 = it
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad merge line"))?;
            merges.push((a, b));
        }
        Ok(Tokenizer::from_merges(merges))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Deterministic fixture text (unit-test use only, never training data):
    // a fixed arithmetic pattern generated programmatically.
    fn fixture_text() -> String {
        let mut s = String::new();
        for i in 0..200 {
            s.push_str(&format!("the quick brown fox {} jumps over the lazy dog. ", i % 7));
        }
        s
    }

    #[test]
    fn roundtrip_on_fixture_and_unicode() {
        let corpus = fixture_text();
        let tok = Tokenizer::train(corpus.as_bytes(), 400);
        assert!(tok.vocab_size() > 256, "merges must have been learned");
        for text in [
            corpus.as_str(),
            "hello world, hello tokenizer!",
            "日本語のテキストと絵文字🎉も扱える",
            "",
            "a",
        ] {
            let ids = tok.encode(text);
            assert_eq!(tok.decode(&ids), text, "roundtrip failed for {text:?}");
        }
    }

    #[test]
    fn compression_improves_with_merges() {
        let corpus = fixture_text();
        let tok = Tokenizer::train(corpus.as_bytes(), 512);
        let ids = tok.encode(&corpus);
        assert!(
            (ids.len() as f64) < corpus.len() as f64 * 0.6,
            "BPE should compress repetitive text: {} tokens vs {} bytes",
            ids.len(),
            corpus.len()
        );
    }

    #[test]
    fn save_load_roundtrip() {
        let corpus = fixture_text();
        let tok = Tokenizer::train(corpus.as_bytes(), 384);
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fai_tok_test_{}.txt", std::process::id()));
        tok.save(&path).unwrap();
        let loaded = Tokenizer::load(&path).unwrap();
        assert_eq!(loaded.vocab_size(), tok.vocab_size());
        assert_eq!(loaded.num_merges(), tok.num_merges());
        let ids_a = tok.encode("the quick brown fox jumps");
        let ids_b = loaded.encode("the quick brown fox jumps");
        assert_eq!(ids_a, ids_b);
        assert_eq!(loaded.decode(&ids_b), "the quick brown fox jumps");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn roundtrip_forte_and_rust_source() {
        // Test fixtures only (never training data): short FORTE-style and
        // Rust source samples must round-trip byte-for-byte, including
        // multibyte characters in comments/strings.
        let tok = Tokenizer::train(fixture_text().as_bytes(), 400);
        let forte = "contract Vault {\n  state balance: Map<Address, U64>\n  pub fn deposit(amount: U64) {\n    require(amount > 0); // 預金\n    balance[msg.sender] += amount;\n  }\n}";
        let rust = "pub fn read_rss_bytes() -> u64 {\n    // プロセスの RSS を読む\n    if let Ok(text) = std::fs::read_to_string(\"/proc/self/status\") {\n        return parse_vmrss(&text);\n    }\n    0\n}";
        for text in [forte, rust] {
            let ids = tok.encode(text);
            assert_eq!(tok.decode(&ids), text, "roundtrip failed for {text:?}");
        }
    }

    #[test]
    fn special_token_is_reserved() {
        let tok = Tokenizer::train(fixture_text().as_bytes(), 300);
        assert_eq!(tok.special_id() as usize, tok.vocab_size() - 1);
        // Encoding plain text never emits the special token.
        let ids = tok.encode("the quick brown fox");
        assert!(!ids.contains(&tok.special_id()));
    }
}
