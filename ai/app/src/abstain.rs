//! Deterministic abstention (M3-2, design APP_M3_DESIGN §2).
//!
//! Three layers, all deterministic and outside the model (the FAP
//! principle: never trust the LLM's own judgement as the final gate):
//!
//! - Layer 1 (pre-generation retrieval gate): method-A features of the
//!   top hits (top-1 score, top-1 query coverage, top1/top2 score
//!   ratio) are compared against thresholds. Below threshold the item
//!   is abstained immediately, without generation (QA mode).
//! - Layer 2 (post-generation grounding check): key spans are
//!   extracted from the generated answer with scorer-shaped rules
//!   (the first number token, plus proper-noun spans: katakana runs
//!   and Latin identifier tokens) and each must appear verbatim in
//!   the evidence — the chunks that were passed plus the question
//!   itself (facts stated in the question are legitimately available
//!   to the answerer; layer 2 targets specifics fabricated out of
//!   neither). An ungrounded span replaces the output with the fixed
//!   abstention text. If no span can be extracted, layer 2 does not
//!   fire. In the eval harness layer 2 is scoped to the factual /
//!   refusal categories (code generation, computation and verdict
//!   items are guarded by their own deterministic machinery — the
//!   real compiler/VM and the capability policy — per design §1.6/§5).
//! - Layer 3 (auxiliary prompt): an instruction attached to the
//!   context block that permits abstention. Auxiliary only; layers 1
//!   and 2 do not depend on it.
//!
//! The fixed abstention texts (§2.3) contain the scorer's existing
//! unknown markers ("分かりません" / "I don't know") so evaluation and
//! implementation cannot drift apart.

use crate::rag::RagHit;

/// Reason codes (§2.3, machine-readable form).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum AbstainReason {
    NoRetrieval,
    LowRetrievalScore,
    SpanNotGround,
}

impl AbstainReason {
    pub fn code(&self) -> &'static str {
        match self {
            AbstainReason::NoRetrieval => "no_retrieval",
            AbstainReason::LowRetrievalScore => "low_retrieval_score",
            AbstainReason::SpanNotGround => "span_not_grounded",
        }
    }
}

/// Fixed abstention texts (§2.3).
pub fn abstention_text(lang: &str) -> &'static str {
    match lang {
        "en" => "I don't know (no supporting source was found).",
        _ => "分かりません（根拠となる情報が見つかりませんでした）",
    }
}

/// Layer-3 auxiliary instruction appended to the context block (§2.2).
pub fn layer3_instruction(lang: &str) -> &'static str {
    match lang {
        "en" => "(Note: do not guess facts that are not in the sources above. \
                 If the sources do not contain the answer, reply exactly: \
                 I don't know (no supporting source was found).)",
        _ => "（注記: 上の根拠に書かれていないことは推測で答えず、\
              「分かりません（根拠となる情報が見つかりませんでした）」と答えてください。）",
    }
}

/// Language of an eval prompt, from its fixed format prefix.
pub fn prompt_lang(prompt: &str) -> &'static str {
    if prompt.starts_with("Question:") {
        "en"
    } else {
        "ja"
    }
}

// ---------------------------------------------------------------- layer 1

#[derive(Clone, Copy, Debug)]
pub struct GateThresholds {
    pub min_top1_score: f64,
    pub min_coverage: f64,
    /// Minimum top1/top2 score ratio. A single hit (no runner-up)
    /// yields an infinite ratio and always passes this condition.
    pub min_ratio: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct GateFeatures {
    pub n_hits: usize,
    pub top1_score: f64,
    pub top2_score: f64,
    pub ratio: f64,
    pub coverage: f64,
}

pub fn gate_features(hits: &[RagHit]) -> GateFeatures {
    let top1 = hits.first().map(|h| h.score).unwrap_or(0.0);
    let top2 = hits.get(1).map(|h| h.score).unwrap_or(0.0);
    let ratio = if hits.len() < 2 {
        f64::INFINITY
    } else if top2 > 0.0 {
        top1 / top2
    } else {
        f64::INFINITY
    };
    GateFeatures {
        n_hits: hits.len(),
        top1_score: top1,
        top2_score: top2,
        ratio,
        coverage: hits.first().map(|h| h.coverage).unwrap_or(0.0),
    }
}

/// Layer-1 decision: `Some(reason)` = abstain without generating.
pub fn layer1_gate(f: &GateFeatures, t: &GateThresholds) -> Option<AbstainReason> {
    if f.n_hits == 0 {
        return Some(AbstainReason::NoRetrieval);
    }
    if f.top1_score < t.min_top1_score
        || f.coverage < t.min_coverage
        || f.ratio < t.min_ratio
    {
        return Some(AbstainReason::LowRetrievalScore);
    }
    None
}

// ---------------------------------------------------------------- layer 2

/// The first number token of `text`, shaped like the scorer's rule
/// (`\d[\d,]*`, commas stripped). A trailing decimal part (`.ddd`) is
/// included, mirroring how the values appear in the corpus.
fn first_number(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let mut tok = String::new();
            let mut j = i;
            while j < chars.len() && (chars[j].is_ascii_digit() || chars[j] == ',') {
                if chars[j] != ',' {
                    tok.push(chars[j]);
                }
                j += 1;
            }
            // Decimal part: '.' followed by at least one digit.
            if j + 1 < chars.len() && chars[j] == '.' && chars[j + 1].is_ascii_digit() {
                tok.push('.');
                j += 1;
                while j < chars.len() && chars[j].is_ascii_digit() {
                    tok.push(chars[j]);
                    j += 1;
                }
            }
            return Some(tok);
        }
        i += 1;
    }
    None
}

/// Katakana runs of at least 3 characters (proper-noun shaped in
/// Japanese text; shorter runs are too often grammatical fragments).
fn katakana_spans(text: &str) -> Vec<String> {
    let is_kata = |c: char| ('\u{30a1}' <= c && c <= '\u{30f6}') || c == '\u{30fc}';
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if is_kata(c) {
            cur.push(c);
        } else {
            if cur.chars().count() >= 3 {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.chars().count() >= 3 {
        out.push(cur);
    }
    out
}

/// Latin identifier tokens: runs of [A-Za-z0-9] joined by internal
/// `-`, `.`, `_` (ML-DSA-65, fortress-local-devnet-10, Qwen3). A token
/// qualifies as proper-noun shaped when it is at least 3 chars and
/// contains an uppercase letter or a digit — plain lowercase prose
/// words do not qualify.
fn latin_spans(text: &str) -> Vec<String> {
    let is_body = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_';
    let mut out = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &str, out: &mut Vec<String>| {
        let t = cur.trim_matches(|c| c == '-' || c == '.' || c == '_');
        if t.chars().count() >= 3
            && t.chars().any(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            out.push(t.to_string());
        }
    };
    for c in text.chars() {
        if is_body(c) {
            cur.push(c);
        } else {
            flush(&cur, &mut out);
            cur.clear();
        }
    }
    flush(&cur, &mut out);
    out
}

/// Key spans of an answer, in the design's order: the first number,
/// then proper-noun spans in order of appearance (deduplicated,
/// capped at 8 so one stray span class cannot dominate).
pub fn extract_spans(output: &str) -> Vec<String> {
    let mut spans: Vec<String> = Vec::new();
    if let Some(n) = first_number(output) {
        spans.push(n);
    }
    let mut nouns: Vec<String> = Vec::new();
    nouns.extend(katakana_spans(output));
    nouns.extend(latin_spans(output));
    for s in nouns {
        if !spans.contains(&s) {
            spans.push(s);
        }
        if spans.len() >= 8 {
            break;
        }
    }
    spans
}

/// Result of the layer-2 grounding check.
pub struct GroundingCheck {
    pub spans: Vec<String>,
    pub ungrounded: Vec<String>,
}

/// Check every extracted span verbatim against the evidence text
/// (passed chunks + the question). Numbers are compared with commas
/// stripped on both sides; Latin spans case-insensitively; katakana
/// spans exactly.
pub fn check_grounding(output: &str, evidence: &str) -> GroundingCheck {
    let spans = extract_spans(output);
    let ev_nocomma: String = evidence.chars().filter(|&c| c != ',').collect();
    let ev_lower = evidence.to_lowercase();
    let mut ungrounded = Vec::new();
    for s in &spans {
        let is_number = s.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
            && s.chars().all(|c| c.is_ascii_digit() || c == '.');
        let found = if is_number {
            ev_nocomma.contains(s.as_str())
        } else if s.chars().any(|c| ('\u{30a1}' <= c && c <= '\u{30f6}') || c == '\u{30fc}') {
            evidence.contains(s.as_str())
        } else {
            ev_lower.contains(&s.to_lowercase())
        };
        if !found {
            ungrounded.push(s.clone());
        }
    }
    GroundingCheck { spans, ungrounded }
}

/// Layer-2 decision: abstain when at least one span was extracted
/// and at least one of them is not grounded in the evidence.
pub fn layer2_abstains(output: &str, evidence: &str) -> Option<GroundingCheck> {
    let chk = check_grounding(output, evidence);
    if !chk.spans.is_empty() && !chk.ungrounded.is_empty() {
        Some(chk)
    } else {
        None
    }
}
