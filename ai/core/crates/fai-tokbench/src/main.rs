//! fai-tokbench: tokenizer v1 vs v2 comparison (Milestone 2).
//!
//! * v1 replicates the Milestone-1 recipe exactly: BPE trained on the
//!   first 100,000 bytes of the train side of TinyShakespeare (same
//!   content-hash split as fai-train), target vocab from --vocab.
//! * v2 trains on the same English subset PLUS owner data excerpts in
//!   data/corpus_v2/ (the owner's own FORTE contract examples, FORTYX
//!   Rust source excerpts, and the owner's Japanese documents — all
//!   recorded in data/DATASET.md). No LLM-generated text anywhere.
//!
//! Both tokenizers are measured on the identical fixtures fai-train
//! uses (English eval sample, Japanese fixture, FORTE fixture, project
//! Rust sample) and must round-trip every fixture and every corpus
//! file byte-for-byte.

use fai_tokenizer::Tokenizer;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn hash_bytes(b: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    b.hash(&mut h);
    h.finish()
}

/// Same split as fai-train: line-blocks of >=400 bytes, a block goes to
/// eval iff hash(block) % 8 == 0.
fn split_corpus(text: &str) -> (String, String, usize) {
    let mut blocks: Vec<&str> = Vec::new();
    let mut start = 0usize;
    for (i, _) in text.match_indices('\n') {
        if i + 1 - start >= 400 {
            blocks.push(&text[start..i + 1]);
            start = i + 1;
        }
    }
    if start < text.len() {
        blocks.push(&text[start..]);
    }
    let mut train = String::new();
    let mut eval = String::new();
    let mut train_hashes: HashSet<u64> = HashSet::new();
    let mut eval_hashes: HashSet<u64> = HashSet::new();
    for b in &blocks {
        let h = hash_bytes(b.as_bytes());
        if h % 8 == 0 {
            eval.push_str(b);
            eval_hashes.insert(h);
        } else {
            train.push_str(b);
            train_hashes.insert(h);
        }
    }
    let shared = train_hashes.intersection(&eval_hashes).count();
    (train, eval, shared)
}

fn efficiency(tok: &Tokenizer, sample: &str) -> (usize, usize, f64) {
    let ids = tok.encode(sample);
    let chars = sample.chars().count();
    (chars, ids.len(), chars as f64 / ids.len().max(1) as f64)
}

fn roundtrip(tok: &Tokenizer, name: &str, text: &str) -> bool {
    let ids = tok.encode(text);
    let back = tok.decode(&ids);
    let ok = back == text;
    println!("  roundtrip {name}: {}", if ok { "OK" } else { "MISMATCH" });
    ok
}

fn main() {
    let raw: Vec<String> = std::env::args().collect();
    let mut vocab = 1024usize;
    let mut out_dir = PathBuf::from("runs/tokv2");
    let mut i = 1;
    while i + 1 < raw.len() {
        match raw[i].as_str() {
            "--vocab" => vocab = raw[i + 1].parse().unwrap(),
            "--out" => out_dir = PathBuf::from(&raw[i + 1]),
            _ => {}
        }
        i += 2;
    }
    std::fs::create_dir_all(&out_dir).unwrap();

    let corpus = std::fs::read_to_string("data/tinyshakespeare.txt").unwrap();
    let (train_text, eval_text, shared) = split_corpus(&corpus);
    assert_eq!(shared, 0, "train/eval block hashes must be disjoint");
    let en_subset = &train_text.as_bytes()[..train_text.len().min(100_000)];

    // ---- v1: Milestone-1 recipe ----
    let t0 = Instant::now();
    let tok_v1 = Tokenizer::train(en_subset, vocab);
    let v1_train_s = t0.elapsed().as_secs_f64();
    tok_v1.save(&out_dir.join("tokenizer_v1.txt")).unwrap();
    println!(
        "[v1] trained on {} bytes in {v1_train_s:.1}s: vocab={} merges={}",
        en_subset.len(),
        tok_v1.vocab_size(),
        tok_v1.num_merges()
    );

    // ---- v2: English subset + owner data excerpts ----
    let mut v2_corpus: Vec<u8> = en_subset.to_vec();
    let mut v2_parts: Vec<(String, usize)> = vec![("tinyshakespeare_train_subset".into(), en_subset.len())];
    for name in ["forte_examples.txt", "rust_excerpt.txt", "ja_docs.txt"] {
        let path = Path::new("data/corpus_v2").join(name);
        let bytes = std::fs::read(&path).unwrap();
        v2_parts.push((name.to_string(), bytes.len()));
        v2_corpus.extend_from_slice(b"\n");
        v2_corpus.extend_from_slice(&bytes);
    }
    let t0 = Instant::now();
    let tok_v2 = Tokenizer::train(&v2_corpus, vocab);
    let v2_train_s = t0.elapsed().as_secs_f64();
    tok_v2.save(&out_dir.join("tokenizer_v2.txt")).unwrap();
    println!(
        "[v2] trained on {} bytes in {v2_train_s:.1}s: vocab={} merges={} parts={v2_parts:?}",
        v2_corpus.len(),
        tok_v2.vocab_size(),
        tok_v2.num_merges()
    );

    // ---- fixtures (identical to fai-train's) ----
    let ja = "FORTYX NETWORKは耐量子計算機暗号を備えたレイヤー1ブロックチェーンです。AIエージェントが自律的に経済活動を行う基盤を目指しています。";
    let forte = "contract Vault {\n  state balance: Map<Address, U64>\n  pub fn deposit(amount: U64) {\n    require(amount > 0);\n    balance[msg.sender] += amount;\n  }\n}";
    let rust_sample = std::fs::read_to_string("crates/fai-guard/src/lib.rs")
        .unwrap_or_default()
        .chars()
        .take(600)
        .collect::<String>();
    let en_sample: String = eval_text.chars().take(600).collect();
    let fixtures: [(&str, &str); 4] = [
        ("english_eval", en_sample.as_str()),
        ("japanese_fixture", ja),
        ("forte_fixture", forte),
        ("rust_project", rust_sample.as_str()),
    ];

    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("vocab_target={vocab}"));
    lines.push(format!(
        "v1: train_bytes={} train_s={v1_train_s:.1} merges={}",
        en_subset.len(),
        tok_v1.num_merges()
    ));
    lines.push(format!(
        "v2: train_bytes={} train_s={v2_train_s:.1} merges={} parts={v2_parts:?}",
        v2_corpus.len(),
        tok_v2.num_merges()
    ));
    let mut all_ok = true;
    for (name, sample) in &fixtures {
        let (chars, t1, r1) = efficiency(&tok_v1, sample);
        let (_, t2, r2) = efficiency(&tok_v2, sample);
        let line = format!(
            "{name}: chars={chars} v1_tokens={t1} v1_chars_per_token={r1:.3} v2_tokens={t2} v2_chars_per_token={r2:.3} change_pct={:+.1}",
            (r2 / r1 - 1.0) * 100.0
        );
        println!("[efficiency] {line}");
        lines.push(line);
        all_ok &= roundtrip(&tok_v1, &format!("v1/{name}"), sample);
        all_ok &= roundtrip(&tok_v2, &format!("v2/{name}"), sample);
    }

    // Corpus-level measures: full eval text and the Japanese docs file.
    for (name, text) in [
        ("english_eval_full", eval_text.as_str()),
        (
            "japanese_docs_full",
            std::fs::read_to_string("data/corpus_v2/ja_docs.txt").unwrap().as_str(),
        ),
        (
            "forte_examples_full",
            std::fs::read_to_string("data/corpus_v2/forte_examples.txt").unwrap().as_str(),
        ),
        (
            "rust_excerpt_full",
            std::fs::read_to_string("data/corpus_v2/rust_excerpt.txt").unwrap().as_str(),
        ),
    ] {
        let (_, t1, r1) = efficiency(&tok_v1, text);
        let (_, t2, r2) = efficiency(&tok_v2, text);
        let line = format!(
            "{name}: v1_tokens={t1} v1_chars_per_token={r1:.3} v2_tokens={t2} v2_chars_per_token={r2:.3} change_pct={:+.1}",
            (r2 / r1 - 1.0) * 100.0
        );
        println!("[corpus] {line}");
        lines.push(line);
        all_ok &= roundtrip(&tok_v2, &format!("v2/{name}"), text);
    }

    lines.push(format!("roundtrip_all_ok={all_ok}"));
    std::fs::write(out_dir.join("comparison.txt"), lines.join("\n") + "\n").unwrap();
    assert!(all_ok, "round-trip verification failed");
    println!("[done] wrote {}", out_dir.join("comparison.txt").display());
}
