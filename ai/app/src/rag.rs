//! Minimal lexical retrieval (RAG) over owner FORTYX documents.
//!
//! Deterministic, dependency-free: character-bigram TF-IDF style scoring.
//! No embeddings, no external services — the corpus is small (a few dozen
//! specification documents), so exact lexical overlap with the source
//! documents is both sufficient and fully reproducible. Chunk indexes are
//! built by `scripts/build_rag_index*.py` from the same documents the QA
//! datasets were extracted from (plus the held-out eval documents:
//! retrieval is an inference-time, open-book mechanism, and the report
//! states the corpus explicitly).
//!
//! Two scoring methods live here:
//! - `Legacy` — the exact M2 behaviour (bigram terms only, Japanese-only
//!   query extraction). Kept so M3 can measure the M2 configuration's
//!   retrieval quality with the same code that produced it.
//! - `A` — M3 method A (design APP_M3_DESIGN §1.3): scores are returned
//!   to the caller, English query extraction is symmetric with Japanese,
//!   whitespace word unigrams are added alongside bigrams, IDF is over
//!   the (unified) loaded corpus, and each hit carries the query-bigram
//!   coverage of the chunk as a feature for later abstention work.

use anyhow::Result;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize, Clone)]
pub struct RagChunk {
    pub id: String,
    pub source: String,
    pub text: String,
    /// Content-based language tag ("ja" / "en"); absent in M2 index files.
    #[serde(default)]
    pub lang: String,
    /// Section heading the chunk starts with, if any (M3 indexes only).
    #[serde(default)]
    pub heading: String,
}

/// One retrieval result with its score exposed (design §1.3: scores must
/// leave the retriever so thresholds/evaluation can use them).
pub struct RagHit<'a> {
    pub chunk: &'a RagChunk,
    pub score: f64,
    /// Fraction of distinct query bigrams present in this chunk.
    pub coverage: f64,
}

#[derive(Clone, Copy, PartialEq)]
pub enum RagMethod {
    Legacy,
    A,
    /// Method A scores, ranked separately inside each language-tag
    /// partition and merged by reciprocal-rank fusion. This is the
    /// "rank fusion absorbs cross-language score distribution" option
    /// the design (§1.3) leaves to evaluation; measured in M3-1 as a
    /// variant, not the D1 baseline.
    ARrf,
}

pub struct RagIndex {
    pub chunks: Vec<RagChunk>,
    df: HashMap<String, usize>,
    chunk_tf: Vec<HashMap<String, u32>>,
    chunk_len: Vec<f64>,
    word_df: HashMap<String, usize>,
    chunk_word_tf: Vec<HashMap<String, u32>>,
}

/// Normalize for retrieval: lowercase ASCII, keep alphanumerics and CJK,
/// collapse everything else to single spaces.
fn normalize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_space = true;
    for c in s.chars() {
        if c.is_alphanumeric() {
            for lc in c.to_lowercase() {
                out.push(lc);
            }
            last_space = false;
        } else if !last_space {
            out.push(' ');
            last_space = true;
        }
    }
    out.trim().to_string()
}

fn bigrams(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut v = Vec::with_capacity(chars.len());
    for w in chars.windows(2) {
        // Skip bigrams spanning the separator space: cross-word bigrams
        // add noise for this mixed Japanese/English corpus.
        if w[0] != ' ' && w[1] != ' ' {
            v.push(w.iter().collect());
        }
    }
    v
}

/// Whitespace-delimited word unigrams of a normalized string. Words of
/// fewer than 2 chars are dropped (single letters/digits are noise as
/// standalone terms; their bigrams still contribute).
fn words(normalized: &str) -> Vec<String> {
    normalized
        .split(' ')
        .filter(|w| w.chars().count() >= 2)
        .map(|w| w.to_string())
        .collect()
}

impl RagIndex {
    pub fn load(path: &str) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        // M2 index files are a bare array of chunks; the M3 unified index
        // is an object with corpus metadata and a "chunks" array. Accept
        // both so old and new indexes stay loadable.
        let v: serde_json::Value = serde_json::from_str(&raw)?;
        let chunks: Vec<RagChunk> = if v.is_array() {
            serde_json::from_value(v)?
        } else {
            serde_json::from_value(v["chunks"].clone())?
        };
        let mut df: HashMap<String, usize> = HashMap::new();
        let mut chunk_tf = Vec::with_capacity(chunks.len());
        let mut chunk_len = Vec::with_capacity(chunks.len());
        let mut word_df: HashMap<String, usize> = HashMap::new();
        let mut chunk_word_tf = Vec::with_capacity(chunks.len());
        for c in &chunks {
            let norm = normalize(&c.text);
            let bgs = bigrams(&norm);
            let mut tf: HashMap<String, u32> = HashMap::new();
            for b in &bgs {
                *tf.entry(b.clone()).or_insert(0) += 1;
            }
            for k in tf.keys() {
                *df.entry(k.clone()).or_insert(0) += 1;
            }
            chunk_len.push((bgs.len() as f64).sqrt().max(1.0));
            chunk_tf.push(tf);
            let mut wtf: HashMap<String, u32> = HashMap::new();
            for w in words(&norm) {
                *wtf.entry(w).or_insert(0) += 1;
            }
            for k in wtf.keys() {
                *word_df.entry(k.clone()).or_insert(0) += 1;
            }
            chunk_word_tf.push(wtf);
        }
        Ok(Self {
            chunks,
            df,
            chunk_tf,
            chunk_len,
            word_df,
            chunk_word_tf,
        })
    }

    fn idf(&self, b: &str) -> f64 {
        let n = self.chunks.len() as f64;
        let d = *self.df.get(b).unwrap_or(&0) as f64;
        ((n + 1.0) / (d + 1.0)).ln() + 1.0
    }

    fn word_idf(&self, w: &str) -> f64 {
        let n = self.chunks.len() as f64;
        let d = *self.word_df.get(w).unwrap_or(&0) as f64;
        ((n + 1.0) / (d + 1.0)).ln() + 1.0
    }

    /// Full scored ranking (score > 0 only, best first) under `method`.
    /// Score: sum over distinct query terms of idf * min(tf,3),
    /// length-normalized — the M2 formula; method A adds word unigrams
    /// as extra terms with their own IDF table. Method ARrf computes
    /// method-A scores but ranks within each language partition first
    /// and merges the partitions by reciprocal-rank fusion (k=60), so
    /// a query in one language is not drowned out by chunks in the
    /// other language whose score distribution differs.
    pub fn retrieve_scored(&self, query: &str, method: RagMethod) -> Vec<RagHit<'_>> {
        let norm = normalize(query);
        let qb = bigrams(&norm);
        let mut qset: Vec<&String> = qb.iter().collect();
        qset.sort();
        qset.dedup();
        let qw: Vec<String> = if method == RagMethod::Legacy {
            Vec::new()
        } else {
            let mut w = words(&norm);
            w.sort();
            w.dedup();
            w
        };
        let mut scored: Vec<(f64, usize)> = self
            .chunks
            .iter()
            .enumerate()
            .map(|(i, _)| {
                let mut s = 0.0;
                for b in &qset {
                    if let Some(&tf) = self.chunk_tf[i].get(*b) {
                        s += self.idf(b) * (tf.min(3) as f64);
                    }
                }
                for w in &qw {
                    if let Some(&tf) = self.chunk_word_tf[i].get(w) {
                        s += self.word_idf(w) * (tf.min(3) as f64);
                    }
                }
                (s / self.chunk_len[i], i)
            })
            .collect();
        if method == RagMethod::ARrf {
            // Rank inside each language partition (positive scores only),
            // then fuse: rrf(chunk) = 1 / (60 + rank_in_its_partition).
            let mut parts: HashMap<&str, Vec<usize>> = HashMap::new();
            for (pos, (_, i)) in scored.iter().enumerate() {
                if scored[pos].0 > 0.0 {
                    parts.entry(self.chunks[*i].lang.as_str()).or_default().push(*i);
                }
            }
            let mut fused: Vec<(f64, usize)> = Vec::new();
            for (_, idxs) in parts.iter() {
                let mut part: Vec<(f64, usize)> =
                    idxs.iter().map(|&i| (scored[i].0, i)).collect();
                part.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
                for (rank, (_, i)) in part.iter().enumerate() {
                    fused.push((1.0 / (60.0 + (rank + 1) as f64), *i));
                }
            }
            fused.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
            // Keep the method-A score in the hit (interpretable), order by RRF.
            let raw: HashMap<usize, f64> = scored.iter().map(|(s, i)| (*i, *s)).collect();
            return fused
                .into_iter()
                .map(|(_, i)| RagHit {
                    chunk: &self.chunks[i],
                    score: raw[&i],
                    coverage: self.coverage_of(i, &qset),
                })
                .collect();
        }
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        scored
            .into_iter()
            .filter(|(s, _)| *s > 0.0)
            .map(|(s, i)| RagHit {
                chunk: &self.chunks[i],
                score: s,
                coverage: self.coverage_of(i, &qset),
            })
            .collect()
    }

    fn coverage_of(&self, i: usize, qset: &[&String]) -> f64 {
        if qset.is_empty() {
            return 0.0;
        }
        let covered = qset
            .iter()
            .filter(|b| self.chunk_tf[i].contains_key(**b))
            .count();
        covered as f64 / qset.len() as f64
    }

    /// Top-k chunks for a query, best first (legacy M2 behaviour).
    pub fn retrieve(&self, query: &str, k: usize) -> Vec<&RagChunk> {
        self.retrieve_scored(query, RagMethod::Legacy)
            .into_iter()
            .take(k)
            .map(|h| h.chunk)
            .collect()
    }

    /// Top-k hits with scores, method A (M3).
    pub fn retrieve_a(&self, query: &str, k: usize) -> Vec<RagHit<'_>> {
        self.retrieve_scored(query, RagMethod::A)
            .into_iter()
            .take(k)
            .collect()
    }
}

/// Extract the question text from an eval prompt for use as the query.
/// Legacy (M2): only the Japanese 「質問: …\n回答:」 format is extracted;
/// anything else is used whole.
pub fn query_from_prompt(prompt: &str) -> String {
    if let Some(rest) = prompt.strip_prefix("質問: ") {
        if let Some(q) = rest.split("\n回答:").next() {
            return q.to_string();
        }
    }
    prompt.to_string()
}

/// Method A query extraction (design §1.3): symmetric for English —
/// "Question: …\nAnswer:" is extracted the same way as the Japanese
/// format, so the retrieval query is the question itself in both
/// languages instead of the whole prompt template.
pub fn query_from_prompt_a(prompt: &str) -> String {
    if let Some(rest) = prompt.strip_prefix("質問: ") {
        if let Some(q) = rest.split("\n回答:").next() {
            return q.to_string();
        }
    }
    if let Some(rest) = prompt.strip_prefix("Question: ") {
        if let Some(q) = rest.split("\nAnswer:").next() {
            return q.to_string();
        }
    }
    prompt.to_string()
}

/// Prepend retrieved context to a prompt (Japanese QA format preserved).
pub fn with_context(prompt: &str, chunks: &[&RagChunk]) -> String {
    if chunks.is_empty() {
        return prompt.to_string();
    }
    let ctx: Vec<String> = chunks.iter().map(|c| c.text.clone()).collect();
    format!("参考情報:\n{}\n\n{}", ctx.join("\n"), prompt)
}

/// Prepend retrieved context with per-chunk provenance labels
/// (design §1.5): each chunk is presented with a stable ordinal, its
/// source document and its section heading, so the evidence behind an
/// answer stays traceable. The harness (not the model) records which
/// chunks were passed; see cmd_eval's `rag_hits` output.
pub fn with_context_labeled(prompt: &str, hits: &[RagHit]) -> String {
    if hits.is_empty() {
        return prompt.to_string();
    }
    let mut parts: Vec<String> = Vec::with_capacity(hits.len());
    for (i, h) in hits.iter().enumerate() {
        let label = if h.chunk.heading.is_empty() {
            format!("[根拠{}: {}]", i + 1, h.chunk.source)
        } else {
            format!("[根拠{}: {} / {}]", i + 1, h.chunk.source, h.chunk.heading)
        };
        parts.push(format!("{} {}", label, h.chunk.text));
    }
    format!("参考情報:\n{}\n\n{}", parts.join("\n"), prompt)
}
