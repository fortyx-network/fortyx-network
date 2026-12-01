//! FORTYX AI chat relay for the dashboard (development build).
//!
//! Pipeline — the exact configuration the M3-1 evaluation measured
//! (APP_M3_1_REPORT.md): method-A lexical retrieval over the unified
//! index (427 chunks), top-2 hits prepended with provenance labels
//! (`参考情報:` + `[根拠N: source / heading]`), then generation by the
//! local serve (Ollama-compatible subset, greedy). The retrieval code
//! below is a line-level port of `fortyx-ai/app/src/rag.rs`
//! (RagMethod::A + `with_context_labeled`); scoring must not drift from
//! the evaluated implementation.
//!
//! Abstention follows the M3 design (APP_M3_DESIGN.md §2): layer 1 is a
//! deterministic retrieval gate outside the model. No hits at all, or a
//! top-1 score/coverage below the per-language floors (see the
//! MIN_SCORE_* calibration note), means "no evidence":
//! the relay does not call the model and returns the fixed abstention
//! text (§2.3) with `abstained: true` and a reason code. The final
//! operating point is owner decision D2 / M3-2; the floor here is a
//! provisional development default (see MIN_COVERAGE).
//!
//! Resource discipline (chain first): generations are serialized
//! (one at a time, bounded queue), per-IP rate limited, and the serve
//! itself stays loopback-only — this relay is the only path to it.

use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Provisional layer-1 gate floors (development defaults, NOT the
/// M3-2 swept operating point — design §2.4 assigns the sweep over the
/// dev QA sets and the final choice to owner decision D2).
///
/// Coverage alone cannot gate: for English, character-bigram coverage
/// saturates (off-corpus questions measure 0.80-0.88, inside the
/// answerable range), and for Japanese the off-corpus probes measure
/// 0.105-0.133, just above a 0.10 floor. The score is the separating
/// feature in both languages, so the gate combines both (design §2.2
/// lists score and coverage as layer-1 features; §2.4 contemplates
/// per-language operating points). Calibration battery of 14 questions
/// run against this relay (2026-11-29, recorded in the dev report):
/// JA answerable top-1 score >= 1.915 vs off-corpus <= 1.340;
/// EN answerable >= 5.803 vs off-corpus <= 4.592. Floors sit between
/// the two groups with a small margin on each side. Fictional-entity
/// questions about FORTYX itself (the eval's refusal items) score
/// inside the answerable range in both languages — no layer-1 floor
/// separates them; that is layer 2's job (design §2.2) and remains
/// M3-2 scope.
const MIN_COVERAGE: f64 = 0.10;
const MIN_SCORE_JA: f64 = 1.6;
const MIN_SCORE_EN: f64 = 5.0;
const MAX_QUESTION_CHARS: usize = 500;
const GEN_WAITERS_MAX: usize = 2;
const GEN_WAIT_TIMEOUT: Duration = Duration::from_secs(150);
const SERVE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SERVE_IO_TIMEOUT: Duration = Duration::from_secs(180);

// ---------------------------------------------------------------------------
// Retrieval: port of fortyx-ai/app/src/rag.rs, method A only.
// ---------------------------------------------------------------------------

#[derive(Deserialize, Clone)]
pub struct RagChunk {
    pub id: String,
    pub source: String,
    pub text: String,
    #[serde(default)]
    pub lang: String,
    #[serde(default)]
    pub heading: String,
}

pub struct RagHit<'a> {
    pub chunk: &'a RagChunk,
    pub score: f64,
    /// Fraction of distinct query bigrams present in this chunk.
    pub coverage: f64,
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
        if w[0] != ' ' && w[1] != ' ' {
            v.push(w.iter().collect());
        }
    }
    v
}

/// Whitespace-delimited word unigrams of a normalized string. Words of
/// fewer than 2 chars are dropped.
fn words(normalized: &str) -> Vec<String> {
    normalized
        .split(' ')
        .filter(|w| w.chars().count() >= 2)
        .map(|w| w.to_string())
        .collect()
}

impl RagIndex {
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read index: {e}"))?;
        let v: Value = serde_json::from_str(&raw).map_err(|e| format!("parse index: {e}"))?;
        let chunks: Vec<RagChunk> = if v.is_array() {
            serde_json::from_value(v).map_err(|e| format!("index chunks: {e}"))?
        } else {
            serde_json::from_value(v["chunks"].clone()).map_err(|e| format!("index chunks: {e}"))?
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
        Ok(Self { chunks, df, chunk_tf, chunk_len, word_df, chunk_word_tf })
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

    /// Full scored ranking under method A (score > 0 only, best first).
    pub fn retrieve_scored(&self, query: &str) -> Vec<RagHit<'_>> {
        let norm = normalize(query);
        let qb = bigrams(&norm);
        let mut qset: Vec<&String> = qb.iter().collect();
        qset.sort();
        qset.dedup();
        let mut qw: Vec<String> = words(&norm);
        qw.sort();
        qw.dedup();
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
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        scored
            .into_iter()
            .filter(|(s, _)| *s > 0.0)
            .map(|(s, i)| RagHit { chunk: &self.chunks[i], score: s, coverage: self.coverage_of(i, &qset) })
            .collect()
    }

    fn coverage_of(&self, i: usize, qset: &[&String]) -> f64 {
        if qset.is_empty() {
            return 0.0;
        }
        let covered = qset.iter().filter(|b| self.chunk_tf[i].contains_key(**b)).count();
        covered as f64 / qset.len() as f64
    }
}

/// Prepend retrieved context with per-chunk provenance labels
/// (design §1.5) — byte-identical format to rag.rs `with_context_labeled`.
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

// ---------------------------------------------------------------------------
// Prompt / language handling
// ---------------------------------------------------------------------------

/// Deterministic question-language split for the QA template: any
/// kana/Han character selects the Japanese template (the corpus is
/// JA/EN; Chinese questions therefore ride the Japanese template and
/// Korean the English one — a documented limitation of this build).
fn question_lang(q: &str) -> &'static str {
    if q.chars().any(|c| ('\u{3040}'..='\u{30ff}').contains(&c) || ('\u{4e00}'..='\u{9fff}').contains(&c)) {
        "ja"
    } else {
        "en"
    }
}

fn qa_prompt(question: &str, lang: &str) -> String {
    if lang == "ja" {
        format!("質問: {question}\n回答:")
    } else {
        format!("Question: {question}\nAnswer:")
    }
}

/// Fixed abstention texts (design §2.3 — identical to the scorer's
/// refusal markers so evaluation and implementation cannot drift).
fn abstain_text(lang: &str) -> &'static str {
    if lang == "ja" {
        "分かりません（根拠となる情報が見つかりませんでした）"
    } else {
        "I don't know (no supporting source was found)."
    }
}

/// The base model tends to continue with self-generated follow-up
/// questions (M3 Phase-0 finding H1). For display, cut the generation
/// at the first follow-up question marker; the raw text is logged.
fn trim_generation(raw: &str) -> String {
    let mut cut = raw.len();
    for marker in ["\n質問", "\nQuestion"] {
        if let Some(pos) = raw.find(marker) {
            cut = cut.min(pos);
        }
    }
    let s = raw[..cut].trim();
    if s.is_empty() {
        raw.lines().next().unwrap_or("").trim().to_string()
    } else {
        s.to_string()
    }
}

// ---------------------------------------------------------------------------
// Generation gate: serialize generations, bounded queue.
// ---------------------------------------------------------------------------

struct GenGate {
    state: Mutex<(bool, usize)>, // (busy, waiting)
    cond: Condvar,
}

struct GenPermit<'a> {
    gate: &'a GenGate,
}

impl GenGate {
    fn new() -> Self {
        GenGate { state: Mutex::new((false, 0)), cond: Condvar::new() }
    }

    fn acquire(&self, timeout: Duration) -> Option<GenPermit<'_>> {
        let deadline = Instant::now() + timeout;
        let mut st = self.state.lock().unwrap();
        if !st.0 {
            st.0 = true;
            return Some(GenPermit { gate: self });
        }
        if st.1 >= GEN_WAITERS_MAX {
            return None;
        }
        st.1 += 1;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                st.1 -= 1;
                return None;
            }
            let (guard, t) = self.cond.wait_timeout(st, remaining).unwrap();
            st = guard;
            if !st.0 {
                st.0 = true;
                st.1 -= 1;
                return Some(GenPermit { gate: self });
            }
            if t.timed_out() {
                st.1 -= 1;
                return None;
            }
        }
    }
}

impl Drop for GenPermit<'_> {
    fn drop(&mut self) {
        let mut st = self.gate.state.lock().unwrap();
        st.0 = false;
        self.gate.cond.notify_one();
    }
}

// ---------------------------------------------------------------------------
// Serve client (Ollama-compatible subset, loopback only by config).
// ---------------------------------------------------------------------------

fn serve_generate(serve_url: &str, prompt: &str, num_predict: usize) -> Result<String, String> {
    let rest = serve_url.strip_prefix("http://").ok_or("serve url must be http://")?;
    let (host, port) = match rest.split('/').next().unwrap_or("").split_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "serve port")?),
        None => (rest.to_string(), 80),
    };
    let mut stream = TcpStream::connect_timeout(
        &format!("{host}:{port}").parse().map_err(|_| "serve addr")?,
        SERVE_CONNECT_TIMEOUT,
    )
    .map_err(|e| format!("serve connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(SERVE_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SERVE_IO_TIMEOUT));
    let body = serde_json::to_string(&json!({
        "prompt": prompt,
        "stream": false,
        "options": {"num_predict": num_predict},
    }))
    .map_err(|_| "encode")?;
    let req = format!(
        "POST /api/generate HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).map_err(|e| format!("serve write: {e}"))?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| format!("serve read: {e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let sep = text.find("\r\n\r\n").ok_or("serve response malformed")?;
    let status: u16 = text[..sep].split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if status != 200 {
        return Err(format!("serve status {status}"));
    }
    let v: Value = serde_json::from_str(&text[sep + 4..]).map_err(|_| "serve json")?;
    v["response"].as_str().map(|s| s.to_string()).ok_or_else(|| "serve response missing".to_string())
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

pub struct AiService {
    index: Option<RagIndex>,
    serve_url: String,
    num_predict: usize,
    min_coverage: f64,
    min_score_ja: f64,
    min_score_en: f64,
    rate_per_min: usize,
    buckets: Mutex<HashMap<String, Vec<Instant>>>,
    gate: GenGate,
}

fn env_num<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.parse::<T>().ok()).unwrap_or(default)
}

impl AiService {
    pub fn from_env(index_path: &std::path::Path) -> AiService {
        let index = match RagIndex::load(index_path) {
            Ok(idx) => {
                println!("fortyx-ai relay: index loaded ({} chunks) from {}", idx.chunks.len(), index_path.display());
                Some(idx)
            }
            Err(e) => {
                eprintln!("fortyx-ai relay: DISABLED ({e})");
                None
            }
        };
        AiService {
            index,
            serve_url: std::env::var("FORTYX_AI_SERVE_URL").unwrap_or_else(|_| "http://127.0.0.1:11434".to_string()),
            num_predict: env_num("FORTYX_AI_NUM_PREDICT", 64),
            min_coverage: env_num("FORTYX_AI_MIN_COVERAGE", MIN_COVERAGE),
            min_score_ja: env_num("FORTYX_AI_MIN_SCORE_JA", MIN_SCORE_JA),
            min_score_en: env_num("FORTYX_AI_MIN_SCORE_EN", MIN_SCORE_EN),
            rate_per_min: env_num("FORTYX_AI_RATE_PER_MIN", 10),
            buckets: Mutex::new(HashMap::new()),
            gate: GenGate::new(),
        }
    }

    fn rate_ok(&self, ip: &str) -> bool {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap();
        let hits = buckets.entry(ip.to_string()).or_default();
        hits.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        if hits.len() >= self.rate_per_min {
            return false;
        }
        hits.push(now);
        true
    }

    /// Returns (status, JSON body) in the dashboard's error idiom.
    pub fn chat(&self, client_ip: &str, question: &str) -> (u16, Value) {
        let question = question.trim();
        if question.is_empty() || question.chars().count() > MAX_QUESTION_CHARS {
            return (400, json!({"error": "invalid question"}));
        }
        if !self.rate_ok(client_ip) {
            return (429, json!({"error": "ai rate limit exceeded"}));
        }
        let index = match &self.index {
            Some(i) => i,
            None => return (503, json!({"error": "ai unavailable"})),
        };
        let lang = question_lang(question);
        let t0 = Instant::now();
        let hits = index.retrieve_scored(question);
        let top = hits.first();
        let (top_score, top_coverage) = match top {
            Some(h) => (round3(h.score), round3(h.coverage)),
            None => (0.0, 0.0),
        };
        // Layer-1 gate (design §2.2): no evidence -> abstain without
        // calling the model.
        let min_score = if lang == "ja" { self.min_score_ja } else { self.min_score_en };
        let reason = if hits.is_empty() {
            Some("no_retrieval")
        } else if top.map(|h| h.coverage).unwrap_or(0.0) < self.min_coverage
            || top.map(|h| h.score).unwrap_or(0.0) < min_score
        {
            Some("low_retrieval_score")
        } else {
            None
        };
        if let Some(reason) = reason {
            eprintln!(
                "[ai] gate=abstain reason={reason} lang={lang} top_score={top_score} top_coverage={top_coverage} q={}",
                truncate_log(question)
            );
            return (
                200,
                json!({
                    "answer": abstain_text(lang),
                    "abstained": true,
                    "reason": reason,
                    "sources": [],
                    "top_score": top_score,
                    "top_coverage": top_coverage,
                    "model": "fortyx-ai-merged-q4",
                    "elapsed_ms": t0.elapsed().as_millis() as u64,
                }),
            );
        }
        let top2: Vec<RagHit> = hits.into_iter().take(2).collect();
        let prompt = with_context_labeled(&qa_prompt(question, lang), &top2);
        let sources: Vec<Value> = top2
            .iter()
            .map(|h| json!({
                "source": h.chunk.source,
                "heading": h.chunk.heading,
                "score": round3(h.score),
                "coverage": round3(h.coverage),
            }))
            .collect();
        let _permit = match self.gate.acquire(GEN_WAIT_TIMEOUT) {
            Some(p) => p,
            None => return (429, json!({"error": "ai busy"})),
        };
        match serve_generate(&self.serve_url, &prompt, self.num_predict) {
            Ok(raw) => {
                eprintln!(
                    "[ai] gate=pass lang={lang} hits={} prompt={} raw={}",
                    serde_json::to_string(&sources).unwrap_or_default(),
                    truncate_log(&prompt),
                    truncate_log(&raw),
                );
                (
                    200,
                    json!({
                        "answer": trim_generation(&raw),
                        "abstained": false,
                        "reason": null,
                        "sources": sources,
                        "top_score": top_score,
                        "top_coverage": top_coverage,
                        "model": "fortyx-ai-merged-q4",
                        "elapsed_ms": t0.elapsed().as_millis() as u64,
                    }),
                )
            }
            Err(e) => {
                eprintln!("[ai] serve error: {e}");
                (502, json!({"error": "ai upstream unavailable"}))
            }
        }
    }
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// Single-line, length-capped rendering for the server log (the log is
/// the verbatim record the development report quotes from).
fn truncate_log(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('\n', "\\n").replace('\r', "");
    if escaped.chars().count() > 4000 {
        let kept: String = escaped.chars().take(4000).collect();
        format!("{kept}…[truncated]")
    } else {
        escaped
    }
}
