//! fai-train: FORTYX AI Core milestone-1 pretraining smoke run.
//!
//! Pipeline (all local, no network, no external APIs):
//!   1. Load corpus; split into train/eval by content-hash block assignment
//!      and mechanically verify the two sides share no block hash.
//!   2. Train the BPE tokenizer on the TRAIN side only; save + reload it.
//!   3. Report per-language token efficiency (measurement fixtures only).
//!   4. Build the model from the FORTE AI spec file; measure eval/train
//!      loss + perplexity BEFORE training; generate a sample.
//!   5. Train with the resource guard active; mid-run, checkpoint, restore
//!      into a fresh model, verify loss continuity on a fixed probe batch,
//!      then keep training from the restored state.
//!   6. Measure eval/train loss + perplexity AFTER training; generate again;
//!      check the generation for verbatim overlap with the training text
//!      (memorization check).
//!   7. Write a machine-readable summary into the output directory.

use fai_core::checkpoint;
use fai_core::graph::Graph;
use fai_core::model::Transformer;
use fai_core::optim::{clip_grad_norm, AdamW};
use fai_core::rng::Rng;
use fai_core::spec::{ModelConfig, Spec};
use fai_guard::{GuardConfig, ResourceGuard};
use fai_tokenizer::Tokenizer;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn hash_bytes(b: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    b.hash(&mut h);
    h.finish()
}

/// Split the corpus into line-blocks (~400+ bytes each), assign each block
/// to eval iff hash(block) % 8 == 0 (identical blocks always land on the
/// same side), and verify the hash sets are disjoint.
fn split_corpus(text: &str) -> (String, String, usize, usize, usize) {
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
    (train, eval, blocks.len(), train_hashes.len() + eval_hashes.len(), shared)
}

fn mean_loss(model: &Transformer, ids: &[usize], starts: &[usize], seq: usize) -> f32 {
    let mut total = 0.0f32;
    for &s in starts {
        let mut g = Graph::new();
        let loss = model.loss_on(&mut g, &ids[s..s + seq + 1]);
        total += g.value(loss)[0];
    }
    total / starts.len() as f32
}

fn fixed_starts(len: usize, seq: usize, k: usize) -> Vec<usize> {
    let span = len - seq - 1;
    (0..k).map(|i| (span * i / k.max(1))).collect()
}

fn generate(
    model: &Transformer,
    tok: &Tokenizer,
    prompt: &str,
    n_tokens: usize,
    temperature: f32,
    seed: u64,
) -> String {
    let mut rng = Rng::new(seed);
    let mut ids: Vec<usize> = tok.encode(prompt).iter().map(|&x| x as usize).collect();
    let max_ctx = model.cfg.max_seq_len;
    for _ in 0..n_tokens {
        let ctx_start = ids.len().saturating_sub(max_ctx);
        let logits = model.next_logits(&ids[ctx_start..]);
        // Temperature sampling over the full vocabulary.
        let max = logits.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
        let mut weights: Vec<f32> = logits
            .iter()
            .map(|x| ((x - max) / temperature).exp())
            .collect();
        let sum: f32 = weights.iter().sum();
        for w in weights.iter_mut() {
            *w /= sum;
        }
        let mut r = rng.next_f32();
        let mut next = weights.len() - 1;
        for (i, w) in weights.iter().enumerate() {
            if r < *w {
                next = i;
                break;
            }
            r -= *w;
        }
        ids.push(next);
    }
    tok.decode(&ids.iter().map(|&x| x as u32).collect::<Vec<_>>())
}

/// Longest verbatim overlap between `gen` and `train`, measured with
/// 13-byte windows (GPT-3-style decontamination n-gram). Returns
/// (longest_span_bytes, fraction_of_gen_windows_found_in_train).
fn verbatim_overlap(gen: &[u8], train: &[u8]) -> (usize, f64) {
    const N: usize = 13;
    if gen.len() < N || train.len() < N {
        return (0, 0.0);
    }
    let mut train_windows: HashSet<u64> = HashSet::new();
    for w in train.windows(N) {
        train_windows.insert(hash_bytes(w));
    }
    let mut longest_run = 0usize;
    let mut run = 0usize;
    let mut hits = 0usize;
    let total = gen.len() - N + 1;
    for w in gen.windows(N) {
        if train_windows.contains(&hash_bytes(w)) {
            hits += 1;
            run += 1;
            longest_run = longest_run.max(run);
        } else {
            run = 0;
        }
    }
    let longest_span = if longest_run > 0 { longest_run + N - 1 } else { 0 };
    (longest_span, hits as f64 / total as f64)
}

fn arg(args: &HashMap<String, String>, key: &str, default: &str) -> String {
    args.get(key).cloned().unwrap_or_else(|| default.to_string())
}

fn main() {
    let raw: Vec<String> = std::env::args().collect();
    let mut args: HashMap<String, String> = HashMap::new();
    let mut i = 1;
    while i + 1 < raw.len() {
        if raw[i].starts_with("--") {
            args.insert(raw[i][2..].to_string(), raw[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    let spec_path = arg(&args, "spec", "specs/fortyx_core_10m.fai");
    let data_path = arg(&args, "data", "data/tinyshakespeare.txt");
    let out_dir = PathBuf::from(arg(&args, "out", "runs/smoke1"));
    let total_steps: u64 = arg(&args, "steps", "20").parse().unwrap();
    let max_rss_mb: u64 = arg(&args, "max-rss-mb", "4096").parse().unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();

    let spec = Spec::load(Path::new(&spec_path)).unwrap();
    let mut cfg = ModelConfig::from_spec(&spec);
    let lr: f32 = spec.get_f32("lr", 0.003);
    let batch: usize = spec.get_usize("batch", 4);
    let grad_clip: f32 = spec.get_f32("grad_clip", 1.0);
    let seq = cfg.max_seq_len;
    println!("[setup] spec '{}' from {spec_path}", spec.name);

    // ---- 1. corpus split + mechanical separation check ----
    let corpus = std::fs::read_to_string(&data_path).unwrap();
    let (train_text, eval_text, n_blocks, n_unique, shared) = split_corpus(&corpus);
    println!(
        "[split] blocks={n_blocks} unique_block_hashes={n_unique} shared_hashes={shared} train_bytes={} eval_bytes={}",
        train_text.len(),
        eval_text.len()
    );
    assert_eq!(shared, 0, "train/eval block hashes must be disjoint");

    // ---- 2. tokenizer (train side only) ----
    let tok_path = out_dir.join("tokenizer.txt");
    let t0 = Instant::now();
    let tok_subset = &train_text.as_bytes()[..train_text.len().min(100_000)];
    let tok = Tokenizer::train(tok_subset, cfg.vocab_size);
    println!(
        "[tokenizer] trained on {} bytes in {:.1}s: vocab={} merges={}",
        tok_subset.len(),
        t0.elapsed().as_secs_f64(),
        tok.vocab_size(),
        tok.num_merges()
    );
    tok.save(&tok_path).unwrap();
    let tok = Tokenizer::load(&tok_path).unwrap();
    cfg.vocab_size = tok.vocab_size();

    // ---- 3. token efficiency (measurement fixtures; NOT training data) ----
    let ja = "FORTYX NETWORKは耐量子計算機暗号を備えたレイヤー1ブロックチェーンです。AIエージェントが自律的に経済活動を行う基盤を目指しています。";
    let forte = "contract Vault {\n  state balance: Map<Address, U64>\n  pub fn deposit(amount: U64) {\n    require(amount > 0);\n    balance[msg.sender] += amount;\n  }\n}";
    let rust_sample = std::fs::read_to_string("crates/fai-guard/src/lib.rs")
        .unwrap_or_default()
        .chars()
        .take(600)
        .collect::<String>();
    let en_sample: String = eval_text.chars().take(600).collect();
    let mut efficiency_lines = Vec::new();
    for (name, sample) in [
        ("english_eval", en_sample.as_str()),
        ("japanese_fixture", ja),
        ("forte_fixture", forte),
        ("rust_project", rust_sample.as_str()),
    ] {
        let ids = tok.encode(sample);
        let chars = sample.chars().count();
        let ratio = chars as f64 / ids.len().max(1) as f64;
        let line = format!("{name}: chars={chars} tokens={} chars_per_token={ratio:.3}", ids.len());
        println!("[tok-efficiency] {line}");
        efficiency_lines.push(line);
    }

    // ---- encode corpora ----
    let t0 = Instant::now();
    let train_ids: Vec<usize> = tok
        .encode(&train_text[..train_text.len().min(400_000)])
        .iter()
        .map(|&x| x as usize)
        .collect();
    let eval_ids: Vec<usize> = tok.encode(&eval_text).iter().map(|&x| x as usize).collect();
    println!(
        "[encode] train_tokens={} eval_tokens={} in {:.1}s",
        train_ids.len(),
        eval_ids.len(),
        t0.elapsed().as_secs_f64()
    );

    // ---- 4. model + BEFORE measurements ----
    let mut rng = Rng::new(1234);
    let mut model = Transformer::new(cfg.clone(), &mut rng);
    let n_params = model.param_count();
    println!("[model] params={n_params} (spec formula {})", cfg.param_count());
    assert_eq!(n_params, cfg.param_count());

    let eval_starts = fixed_starts(eval_ids.len(), seq, 12);
    let train_probe_starts = fixed_starts(train_ids.len(), seq, 12);
    let eval_before = mean_loss(&model, &eval_ids, &eval_starts, seq);
    let train_before = mean_loss(&model, &train_ids, &train_probe_starts, seq);
    println!(
        "[before] train_loss={train_before:.4} eval_loss={eval_before:.4} eval_ppl={:.2}",
        eval_before.exp()
    );
    let prompt = "First Citizen:\n";
    let gen_before = generate(&model, &tok, prompt, 60, 0.8, 42);
    println!("[before] generation:\n{gen_before}\n---");

    // ---- 5. training with guard + checkpoint continuity ----
    let guard = ResourceGuard::start(GuardConfig {
        max_rss_bytes: max_rss_mb * 1024 * 1024,
        max_threads: 2,
        check_interval: std::time::Duration::from_millis(250),
        log_path: Some(out_dir.join("guard.log")),
    });
    let mut opt = AdamW::new(&model.params, lr);
    let mut sample_rng = Rng::new(777);
    let probe_starts: Vec<usize> = (0..4).map(|i| 1000 + i * 977).collect();
    let save_at = total_steps / 2;
    let mut step_times: Vec<f64> = Vec::new();
    let mut first_losses: Vec<f32> = Vec::new();
    let mut last_losses: Vec<f32> = Vec::new();
    let mut ckpt_info = String::new();
    let mut current_step: u64 = 0;
    let mut tripped: Option<String> = None;

    // Gradient accumulator and graph buffer pool are allocated once and
    // reused across steps (Milestone 2 memory-reuse pass).
    let mut grads: Vec<Vec<f32>> = model
        .params
        .iter()
        .map(|p| vec![0.0; p.data.len()])
        .collect();
    let mut graph_pool: Vec<Vec<f32>> = Vec::new();

    'outer: while current_step < total_steps {
        let step_start = Instant::now();
        // One training step: average grads over `batch` windows.
        for g_acc in grads.iter_mut() {
            g_acc.iter_mut().for_each(|x| *x = 0.0);
        }
        let mut loss_sum = 0.0f32;
        for _ in 0..batch {
            let start = sample_rng.below(train_ids.len() - seq - 1);
            let mut g = Graph::with_pool(std::mem::take(&mut graph_pool));
            let loss = model.loss_on(&mut g, &train_ids[start..start + seq + 1]);
            loss_sum += g.value(loss)[0];
            g.backward(loss);
            for (pi, p) in model.params.iter().enumerate() {
                let pg = g.grad(pi); // params are graph nodes 0..n_params-1
                debug_assert_eq!(pg.len(), p.data.len());
                for (acc, v) in grads[pi].iter_mut().zip(pg.iter()) {
                    *acc += v / batch as f32;
                }
            }
            graph_pool = g.into_pool();
        }
        let loss = loss_sum / batch as f32;
        clip_grad_norm(&mut grads, grad_clip);
        opt.step(&mut model.params, &grads);
        current_step += 1;
        let dt = step_start.elapsed().as_secs_f64();
        step_times.push(dt);
        if current_step <= 3 {
            first_losses.push(loss);
        }
        if current_step > total_steps.saturating_sub(3) {
            last_losses.push(loss);
        }
        println!(
            "[train] step {current_step}/{total_steps} loss={loss:.4} step_time={dt:.2}s rss_mb={:.0}",
            fai_guard::read_rss_bytes() as f64 / 1_048_576.0
        );
        if let Err(e) = guard.check() {
            tripped = Some(e.to_string());
            println!("[guard] {e} — stopping safely at step {current_step}");
            break 'outer;
        }
        // Mid-run: checkpoint + restore continuity verification.
        if current_step == save_at {
            let probe_before = mean_loss(&model, &train_ids, &probe_starts, seq);
            let ckpt_path = out_dir.join("ckpt_mid.bin");
            checkpoint::save(&ckpt_path, &model, &opt, current_step, loss).unwrap();
            let checksum_before: f64 = model
                .params
                .iter()
                .flat_map(|p| p.data.iter())
                .map(|&x| x as f64)
                .sum();
            // Fresh model + optimizer, restore, and compare.
            let mut rng_fresh = Rng::new(31337);
            let mut restored = Transformer::new(cfg.clone(), &mut rng_fresh);
            let mut opt_restored = AdamW::new(&restored.params, lr);
            let meta = checkpoint::load(&ckpt_path, &mut restored, &mut opt_restored).unwrap();
            let checksum_after: f64 = restored
                .params
                .iter()
                .flat_map(|p| p.data.iter())
                .map(|&x| x as f64)
                .sum();
            let probe_after = mean_loss(&restored, &train_ids, &probe_starts, seq);
            ckpt_info = format!(
                "saved_step={} probe_loss_at_save={probe_before:.6} probe_loss_after_restore={probe_after:.6} probe_diff={:.2e} param_checksum_diff={:.2e} adam_t={}",
                meta.step,
                (probe_after - probe_before).abs(),
                (checksum_after - checksum_before).abs(),
                meta.adam_t
            );
            println!("[checkpoint] {ckpt_info}");
            // Continue training from the restored state.
            model = restored;
            opt = opt_restored;
        }
    }

    let final_ckpt = out_dir.join("ckpt_final.bin");
    let last_loss = *last_losses.last().unwrap_or(&0.0);
    checkpoint::save(&final_ckpt, &model, &opt, current_step, last_loss).unwrap();
    let peak_rss = guard.peak_rss_bytes();
    let thread_overruns = guard.thread_overruns();
    drop(guard);

    // ---- 6. AFTER measurements ----
    let eval_after = mean_loss(&model, &eval_ids, &eval_starts, seq);
    let train_after = mean_loss(&model, &train_ids, &train_probe_starts, seq);
    println!(
        "[after] train_loss={train_after:.4} eval_loss={eval_after:.4} eval_ppl={:.2}",
        eval_after.exp()
    );
    let gen_after = generate(&model, &tok, prompt, 60, 0.8, 42);
    println!("[after] generation:\n{gen_after}\n---");
    let (overlap_span, overlap_frac) = verbatim_overlap(gen_after.as_bytes(), train_text.as_bytes());
    println!(
        "[memorization] longest_verbatim_span_bytes={overlap_span} gen_window_overlap_frac={overlap_frac:.3}"
    );

    let avg_step = step_times.iter().sum::<f64>() / step_times.len().max(1) as f64;
    let avg_first = first_losses.iter().sum::<f32>() / first_losses.len().max(1) as f32;
    let avg_last = last_losses.iter().sum::<f32>() / last_losses.len().max(1) as f32;
    let summary = format!(
        "params={n_params}\nsteps_completed={current_step}\ntrain_loss_first3={avg_first:.4}\ntrain_loss_last3={avg_last:.4}\nprobe_train_loss_before={train_before:.4}\nprobe_train_loss_after={train_after:.4}\neval_loss_before={eval_before:.4}\neval_loss_after={eval_after:.4}\neval_ppl_before={:.2}\neval_ppl_after={:.2}\navg_step_time_s={avg_step:.3}\npeak_rss_mb={:.1}\nthread_overruns={thread_overruns}\nguard_tripped={}\ncheckpoint={ckpt_info}\nmemorization_longest_span_bytes={overlap_span}\nmemorization_overlap_frac={overlap_frac:.3}\nsplit_shared_hashes={shared}\n",
        eval_before.exp(),
        eval_after.exp(),
        peak_rss as f64 / 1_048_576.0,
        tripped.as_deref().unwrap_or("none"),
    );
    std::fs::write(out_dir.join("train_summary.txt"), &summary).unwrap();
    std::fs::write(out_dir.join("generation_before.txt"), &gen_before).unwrap();
    std::fs::write(out_dir.join("generation_after.txt"), &gen_after).unwrap();
    std::fs::write(out_dir.join("token_efficiency.txt"), efficiency_lines.join("\n")).unwrap();
    println!("[summary]\n{summary}");
    println!("[done] outputs in {}", out_dir.display());
}
