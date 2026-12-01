//! FORTYX AI (applied track) milestone-1 harness.
//!
//! Subcommands:
//!   infer           — GGUF Q4_K_M local inference (Qwen3-0.6B), tok/s + RSS
//!   train-lora      — LoRA smoke test on BF16 safetensors weights with
//!                     before/after eval, adapter save/load, resume check
//!   tokenizer-check — round-trip + token-efficiency check per language/kind
//!
//! Everything runs under the resource guard: max 2 threads, RSS ceiling
//! (default 4096 MB), wall-clock ceiling, clean abort on breach.

mod abstain;
mod guard;
mod lora_model;
mod rag;

use anyhow::{Context, Result};
use candle_core::{Device, IndexOp, Tensor, Var};
use candle_nn::VarMap;
use guard::ResourceGuard;
use lora_model::{adapter_checksum, eval_loss, generate_greedy, LoraQwen3, LoraSpec, Qwen3Config};
use std::collections::HashMap;
use std::io::Write;
use std::time::Instant;
use tokenizers::Tokenizer;

fn parse_args(args: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        if args[i].starts_with("--") && i + 1 < args.len() {
            map.insert(args[i][2..].to_string(), args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    map
}

fn get<'a>(m: &'a HashMap<String, String>, key: &str, default: &'a str) -> &'a str {
    m.get(key).map(|s| s.as_str()).unwrap_or(default)
}

fn device() -> Device {
    Device::Cpu
}

// ---------------------------------------------------------------------------
// infer: GGUF Q4_K_M inference harness
// ---------------------------------------------------------------------------
fn cmd_infer(args: &[String]) -> Result<()> {
    let a = parse_args(args);
    let prompt = get(&a, "prompt", "FORTYX NETWORK is");
    let max_new: usize = get(&a, "max-new", "64").parse()?;
    let model_path = get(&a, "model", "models/qwen3-0.6b-q4_k_m.gguf");
    let tok_path = get(&a, "tokenizer", "models/tokenizer.json");
    let mem_mb: u64 = get(&a, "mem-limit-mb", "4096").parse()?;
    let wall_s: u64 = get(&a, "wall-secs", "900").parse()?;

    let guard = ResourceGuard::spawn(mem_mb, wall_s);
    let dev = device();

    let mut file = std::fs::File::open(model_path)?;
    let content = candle_core::quantized::gguf_file::Content::read(&mut file)?;
    let eos: u32 = match content.metadata.get("tokenizer.ggml.eos_token_id") {
        Some(candle_core::quantized::gguf_file::Value::U32(v)) => *v,
        Some(candle_core::quantized::gguf_file::Value::I32(v)) => *v as u32,
        _ => 151643,
    };
    let mut model =
        candle_transformers::models::quantized_qwen3::ModelWeights::from_gguf(content, &mut file, &dev)?;
    let tokenizer = Tokenizer::from_file(tok_path).map_err(|e| anyhow::anyhow!("{e}"))?;
    let prompt_ids = tokenizer
        .encode(prompt, true)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .get_ids()
        .to_vec();

    println!(
        "prompt_tokens={} eos={} rss_after_load_mb={:.0}",
        prompt_ids.len(),
        eos,
        guard.current_rss_mb()
    );

    let mut ids = prompt_ids.clone();
    let mut generated: Vec<u32> = Vec::new();
    let mut index_pos = 0usize;
    let t_prompt = Instant::now();
    let mut prompt_secs = 0f64;
    let mut gen_start: Option<Instant> = None;
    for step in 0..max_new {
        guard.check()?;
        let input_ids: &[u32] = if step == 0 {
            &ids
        } else {
            &ids[ids.len() - 1..]
        };
        let input = Tensor::new(input_ids, &dev)?.unsqueeze(0)?;
        let logits = model.forward(&input, index_pos)?;
        index_pos += input_ids.len();
        if step == 0 {
            prompt_secs = t_prompt.elapsed().as_secs_f64();
            gen_start = Some(Instant::now());
        }
        let last = if logits.rank() == 3 {
            logits.i((0, logits.dim(1)? - 1))?
        } else {
            logits.i(logits.dim(0)? - 1)?
        };
        let next = last.argmax(0)?.to_scalar::<u32>()?;
        generated.push(next);
        ids.push(next);
        if next == eos {
            break;
        }
    }
    let gen_secs = gen_start.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
    let text = tokenizer
        .decode(&generated, true)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("--- generated ---\n{prompt}{text}\n-----------------");
    let n_gen = generated.len().saturating_sub(1).max(1) as f64;
    println!(
        "STATS {{\"prompt_tokens\": {}, \"generated_tokens\": {}, \"prompt_secs\": {:.3}, \"gen_tok_per_sec\": {:.2}, \"peak_rss_mb\": {:.0}, \"guard_aborted\": {}}}",
        prompt_ids.len(),
        generated.len(),
        prompt_secs,
        n_gen / gen_secs.max(1e-9),
        guard.peak_rss_mb(),
        guard.is_aborted()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// tokenizer-check
// ---------------------------------------------------------------------------
fn cmd_tokenizer_check(args: &[String]) -> Result<()> {
    let a = parse_args(args);
    let tok_path = get(&a, "tokenizer", "models/tokenizer.json");
    let tokenizer = Tokenizer::from_file(tok_path).map_err(|e| anyhow::anyhow!("{e}"))?;
    // --sample name:path:nchars (repeatable via ';'-separated list)
    let samples = get(&a, "samples", "");
    for spec in samples.split(';').filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = spec.splitn(3, ':').collect();
        if parts.len() != 3 {
            anyhow::bail!("bad --samples entry: {spec}");
        }
        let (name, path, nch) = (parts[0], parts[1], parts[2]);
        let nch: usize = nch.parse()?;
        let raw = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
        let text: String = raw.chars().take(nch).collect();
        let enc = tokenizer
            .encode(text.as_str(), false)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let ids = enc.get_ids();
        let decoded = tokenizer
            .decode(ids, false)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let roundtrip = decoded == text;
        let chars = text.chars().count();
        let bytes = text.len();
        println!(
            "TOK {{\"sample\": \"{name}\", \"chars\": {chars}, \"bytes\": {bytes}, \"tokens\": {}, \"tokens_per_char\": {:.3}, \"bytes_per_token\": {:.2}, \"roundtrip_ok\": {roundtrip}}}",
            ids.len(),
            ids.len() as f64 / chars as f64,
            bytes as f64 / ids.len() as f64,
        );
        if !roundtrip {
            // Show first divergence for diagnosis.
            let d: Vec<char> = decoded.chars().collect();
            let t: Vec<char> = text.chars().collect();
            let mut i = 0;
            while i < d.len().min(t.len()) && d[i] == t[i] {
                i += 1;
            }
            println!("  first divergence at char {i}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// train-lora
// ---------------------------------------------------------------------------
struct GenCfg {
    prompts: Vec<String>,
    max_new: usize,
}

fn gen_samples(
    model: &LoraQwen3,
    tokenizer: &Tokenizer,
    cfg: &GenCfg,
    guard: &ResourceGuard,
    tag: &str,
) -> Result<Vec<(String, Vec<u32>, String)>> {
    let mut out = Vec::new();
    for p in &cfg.prompts {
        let ids = tokenizer
            .encode(p.as_str(), false)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .get_ids()
            .to_vec();
        let gen = generate_greedy(model, &ids, cfg.max_new, &[151643, 151645], guard)?;
        let text = tokenizer
            .decode(&gen, true)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        println!("GEN[{tag}] prompt={p:?}\n  -> {text:?}");
        out.push((p.clone(), gen, text));
    }
    Ok(out)
}

/// Longest common substring length (in chars) between `a` and `b`.
fn longest_common_substring(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    let mut best = 0usize;
    let mut prev = vec![0usize; bv.len() + 1];
    let mut cur = vec![0usize; bv.len() + 1];
    for i in 1..=av.len() {
        for j in 1..=bv.len() {
            cur[j] = if av[i - 1] == bv[j - 1] {
                prev[j - 1] + 1
            } else {
                0
            };
            best = best.max(cur[j]);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    best
}

/// Minimal AdamW over the LoRA Vars in a VarMap, stepped with gradients
/// accumulated by the gradient-checkpointed training step below. (candle's
/// own AdamW is driven by a single full-graph backward, which is exactly
/// what does not fit in the memory envelope here.)
struct LoraAdam {
    lr: f64,
    t: u32,
    m: HashMap<String, Tensor>,
    v: HashMap<String, Tensor>,
}

impl LoraAdam {
    fn new(lr: f64) -> Self {
        Self {
            lr,
            t: 0,
            m: HashMap::new(),
            v: HashMap::new(),
        }
    }

    fn step(&mut self, varmap: &VarMap, grads: &HashMap<String, Tensor>) -> Result<()> {
        const B1: f64 = 0.9;
        const B2: f64 = 0.999;
        const EPS: f64 = 1e-8;
        self.t += 1;
        let bc1 = 1.0 - B1.powi(self.t as i32);
        let bc2 = 1.0 - B2.powi(self.t as i32);
        let data = varmap.data().lock().unwrap();
        for (name, var) in data.iter() {
            let g = match grads.get(name) {
                Some(g) => g,
                None => continue,
            };
            if !self.m.contains_key(name) {
                self.m.insert(name.clone(), var.as_tensor().zeros_like()?);
                self.v.insert(name.clone(), var.as_tensor().zeros_like()?);
            }
            let m = self.m.get_mut(name).unwrap();
            *m = ((&*m * B1)? + (g * (1.0 - B1))?)?;
            let v = self.v.get_mut(name).unwrap();
            *v = ((&*v * B2)? + (g.sqr()? * (1.0 - B2))?)?;
            let mhat = (&*m / bc1)?;
            let vhat = (&*v / bc2)?;
            let update = ((mhat / (vhat.sqrt()? + EPS)?)? * self.lr)?;
            let new = (var.as_tensor() - &update)?;
            var.set(&new)?;
        }
        Ok(())
    }
}

/// One exact-gradient training step with per-block gradient checkpointing.
///
/// Why: candle's backward computes (and retains in its GradStore) gradients
/// for *every* input of every op on a variable path — including all frozen
/// base weights (~1.76 GB of weight grads) and the tied embedding (~0.62 GB).
/// A single full-graph step peaked past the sandbox limit and was OOM-killed
/// (measured). Checkpointing keeps gradients mathematically exact: block
/// boundaries come from a no-grad forward, then each block's graph is
/// rebuilt, backpropagated with the incoming gradient as a vector-Jacobian
/// seed `(out * g).sum()`, and discarded before the next block.
/// Loss value of the gradient-checkpointed path only (head segment over
/// no-grad boundaries), without any backward. Used by the gradient probe
/// for finite differences; must equal the full-graph loss exactly.
fn checkpointed_loss(
    model: &LoraQwen3,
    input: &[u32],
    target: &[u32],
    dev: &Device,
) -> Result<f64> {
    let xs = model.boundaries(input)?;
    let n = xs.len() - 1;
    let xv = Var::from_tensor(&xs[n])?;
    let logits = model.head(&xv)?;
    let tgt = Tensor::new(target, dev)?;
    let loss = candle_nn::loss::cross_entropy(&logits, &tgt)?;
    Ok(loss.to_scalar::<f32>()? as f64)
}

fn train_step(
    model: &LoraQwen3,
    varmap: &VarMap,
    adam: &mut LoraAdam,
    input: &[u32],
    target: &[u32],
    dev: &Device,
) -> Result<f64> {
    let (lv, _grads) = train_step_impl(model, varmap, Some(adam), input, target, dev)?;
    Ok(lv)
}

/// Checkpointed training step; returns (loss, accumulated LoRA grads).
/// With `adam = None` no parameter update is applied (probe use).
fn train_step_impl(
    model: &LoraQwen3,
    varmap: &VarMap,
    adam: Option<&mut LoraAdam>,
    input: &[u32],
    target: &[u32],
    dev: &Device,
) -> Result<(f64, HashMap<String, Tensor>)> {
    let xs = model.boundaries(input)?;
    let n = xs.len() - 1;
    // Head segment: final norm + lm_head + cross-entropy.
    let xv = Var::from_tensor(&xs[n])?;
    let logits = model.head(&xv)?;
    let tgt = Tensor::new(target, dev)?;
    let loss = candle_nn::loss::cross_entropy(&logits, &tgt)?;
    let loss_val = loss.to_scalar::<f32>()? as f64;
    let gstore = loss.backward()?;
    let mut g = gstore
        .get(xv.as_tensor())
        .context("missing grad for head input")?
        .clone();
    drop(gstore);
    drop(logits);
    drop(loss);
    // Block segments, last to first.
    let names: Vec<String> = varmap.data().lock().unwrap().keys().cloned().collect();
    let mut acc: HashMap<String, Tensor> = HashMap::new();
    for i in (0..n).rev() {
        let xv = Var::from_tensor(&xs[i])?;
        let out = model.block_forward(i, &xv, true)?;
        let scalar = out.mul(&g)?.sum_all()?;
        let gstore = scalar.backward()?;
        {
            let data = varmap.data().lock().unwrap();
            for name in &names {
                if !name.starts_with(&format!("l{i}.")) {
                    continue;
                }
                if let Some(gr) = gstore.get(data[name].as_tensor()) {
                    let gr = gr.clone();
                    match acc.get(name) {
                        Some(prev) => {
                            acc.insert(name.clone(), prev.add(&gr)?);
                        }
                        None => {
                            acc.insert(name.clone(), gr);
                        }
                    }
                }
            }
        }
        g = gstore
            .get(xv.as_tensor())
            .context("missing grad for block input")?
            .clone();
    }
    if let Some(adam) = adam {
        adam.step(varmap, &acc)?;
    }
    Ok((loss_val, acc))
}

fn tokenize_file(tokenizer: &Tokenizer, path: &str) -> Result<Vec<u32>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    Ok(tokenizer
        .encode(text.as_str(), false)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .get_ids()
        .to_vec())
}

fn cmd_train(args: &[String]) -> Result<()> {
    let a = parse_args(args);
    let train_path = get(&a, "train", "data/train.txt");
    let eval_path = get(&a, "eval", "data/eval.txt");
    let base_path = get(&a, "base", "models/model.safetensors");
    let config_path = get(&a, "config", "models/config.json");
    let tok_path = get(&a, "tokenizer", "models/tokenizer.json");
    let out_path = get(&a, "out", "adapters/lora-smoke.safetensors");
    let steps: usize = get(&a, "steps", "12").parse()?;
    let resume_steps: usize = get(&a, "resume-steps", "4").parse()?;
    let rank: usize = get(&a, "rank", "8").parse()?;
    let alpha: f64 = get(&a, "alpha", "16").parse()?;
    let lr: f64 = get(&a, "lr", "0.001").parse()?;
    let seq_len: usize = get(&a, "seq-len", "64").parse()?;
    let eval_windows: usize = get(&a, "eval-windows", "10").parse()?;
    let gen_tokens: usize = get(&a, "gen-tokens", "24").parse()?;
    let mem_mb: u64 = get(&a, "mem-limit-mb", "4096").parse()?;
    let wall_s: u64 = get(&a, "wall-secs", "3600").parse()?;
    // Milestone 2: eval-checkpointing / early stopping / best snapshot.
    let eval_every: usize = get(&a, "eval-every", "0").parse()?;
    let patience: usize = get(&a, "patience", "0").parse()?;
    let best_out = get(&a, "best-out", "").to_string();
    // Boolean flag: parse_args only handles --key value pairs, so scan raw.
    let skip_restore = args.iter().any(|x| x == "--skip-restore");

    let guard = ResourceGuard::spawn(mem_mb, wall_s);
    let dev = device();
    let tokenizer = Tokenizer::from_file(tok_path).map_err(|e| anyhow::anyhow!("{e}"))?;
    let cfg: Qwen3Config =
        serde_json::from_str(&std::fs::read_to_string(config_path)?).context("parse config")?;
    println!(
        "config: hidden={} layers={} heads={} kv={} head_dim={} vocab={} tie={}",
        cfg.hidden_size,
        cfg.num_hidden_layers,
        cfg.num_attention_heads,
        cfg.num_key_value_heads,
        cfg.head_dim,
        cfg.vocab_size,
        cfg.tie_word_embeddings
    );

    let train_tokens = tokenize_file(&tokenizer, train_path)?;
    let eval_tokens = tokenize_file(&tokenizer, eval_path)?;
    println!(
        "tokens: train={} eval={} (seq_len={})",
        train_tokens.len(),
        eval_tokens.len(),
        seq_len
    );

    let seed: u64 = get(&a, "seed", "42").parse()?;
    let spec = LoraSpec { rank, alpha, seed };
    let mut varmap = VarMap::new();
    let model = LoraQwen3::load(base_path, cfg.clone(), &dev, Some(&spec), Some(&varmap), 1024)?;
    // Optional: start from an existing adapter (used with --steps 0 to
    // measure an adapter's PPL on another eval file, e.g. per-language).
    let init_adapter = get(&a, "init-adapter", "");
    if !init_adapter.is_empty() {
        varmap.load(init_adapter)?;
        println!("init adapter loaded: {init_adapter}");
    }
    println!(
        "model loaded, rss={:.0} MB, adapter vars={}, peak_rss_so_far={:.0} MB (load transient incl. mmap pages)",
        guard.current_rss_mb(),
        varmap.data().lock().unwrap().len(),
        guard.peak_rss_mb()
    );

    let gen_cfg = GenCfg {
        prompts: vec![
            "FORTYX NETWORKのネイティブ資産は".to_string(),
            "FORTYXの開発方針として、MAINNETは".to_string(),
        ],
        max_new: gen_tokens,
    };

    // ---- Phase A: baseline (B = 0, so adapted model == base model) ----
    let cap = |toks: &[u32]| -> Vec<u32> {
        let n = (seq_len + 1) * eval_windows;
        toks[..n.min(toks.len())].to_vec()
    };
    let (tr_loss0, _) = eval_loss(&model, &cap(&train_tokens), seq_len)?;
    let (ev_loss0, _) = eval_loss(&model, &cap(&eval_tokens), seq_len)?;
    println!(
        "EVAL[before] train_loss={:.4} train_ppl={:.2} eval_loss={:.4} eval_ppl={:.2}",
        tr_loss0,
        tr_loss0.exp(),
        ev_loss0,
        ev_loss0.exp()
    );
    let gen_before = gen_samples(&model, &tokenizer, &gen_cfg, &guard, "before")?;

    // ---- Phase B: training (gradient-checkpointed steps) ----
    let mut adam = LoraAdam::new(lr);
    let win = seq_len + 1;
    let n_chunks = train_tokens.len() / win;
    let mut train_losses = Vec::new();
    let best_path = if best_out.is_empty() {
        format!("{out_path}.best.safetensors")
    } else {
        best_out.clone()
    };
    let mut best_ppl = f64::INFINITY;
    let mut best_step: Option<usize> = None;
    let mut bad_checks = 0usize;
    let mut steps_done = 0usize;
    for step in 0..steps {
        guard.check()?;
        let chunk = &train_tokens[(step % n_chunks) * win..(step % n_chunks + 1) * win];
        let input = &chunk[..seq_len];
        let target = &chunk[1..];
        let t0 = Instant::now();
        let lv = train_step(&model, &varmap, &mut adam, input, target, &dev)?;
        if !lv.is_finite() {
            anyhow::bail!("loss became non-finite at step {step}: {lv}");
        }
        train_losses.push(lv);
        steps_done = step + 1;
        println!(
            "STEP {} loss={:.4} step_secs={:.2} rss_mb={:.0}",
            step,
            lv,
            t0.elapsed().as_secs_f64(),
            guard.current_rss_mb()
        );
        std::io::stdout().flush().ok();
        // Eval-checkpointing: measure held-out PPL, snapshot the best
        // adapter, and (with patience) stop when it stops improving.
        // This is the milestone-2 overfitting countermeasure.
        if eval_every > 0 && (steps_done % eval_every == 0 || steps_done == steps) {
            let (ev, _) = eval_loss(&model, &cap(&eval_tokens), seq_len)?;
            let ppl = ev.exp();
            let improved = ppl < best_ppl;
            println!(
                "EVALCHK step={} eval_ppl={:.2} best={} rss_mb={:.0}",
                steps_done,
                ppl,
                if improved { "yes" } else { "no" },
                guard.current_rss_mb()
            );
            std::io::stdout().flush().ok();
            if improved {
                best_ppl = ppl;
                best_step = Some(steps_done);
                bad_checks = 0;
                varmap.save(&best_path)?;
            } else {
                bad_checks += 1;
                if patience > 0 && bad_checks >= patience && steps_done < steps {
                    println!(
                        "EARLY_STOP at step {} (no eval-PPL improvement for {} checks; best {:.2} at step {})",
                        steps_done,
                        bad_checks,
                        best_ppl,
                        best_step.unwrap_or(0)
                    );
                    break;
                }
            }
        }
    }
    // Restore the best-eval snapshot before the after-phase measurements
    // and the final save, so the shipped adapter is the best checkpoint,
    // not the last one.
    if eval_every > 0 {
        if let Some(bs) = best_step {
            if bs != steps_done {
                varmap.load(&best_path)?;
                println!(
                    "BEST_RESTORED step={} eval_ppl={:.2} (final step was {})",
                    bs, best_ppl, steps_done
                );
            } else {
                println!("BEST_RESTORED step={} eval_ppl={:.2} (best == final)", bs, best_ppl);
            }
        }
    }

    // ---- Phase C: after training ----
    let (tr_loss1, _) = eval_loss(&model, &cap(&train_tokens), seq_len)?;
    let (ev_loss1, _) = eval_loss(&model, &cap(&eval_tokens), seq_len)?;
    println!(
        "EVAL[after] train_loss={:.4} train_ppl={:.2} eval_loss={:.4} eval_ppl={:.2}",
        tr_loss1,
        tr_loss1.exp(),
        ev_loss1,
        ev_loss1.exp()
    );
    let gen_after = gen_samples(&model, &tokenizer, &gen_cfg, &guard, "after")?;

    // ---- Phase D: save adapter ----
    let checksum_before = adapter_checksum(&varmap)?;
    varmap.save(out_path)?;
    let meta = serde_json::json!({
        "base_model": "Qwen/Qwen3-0.6B (BF16 safetensors; block linears stored BF16 and cast per block at run time, embedding/norms F32 masters, all frozen)",
        "adapter_format": "F32 safetensors (LoRA A/B only, base frozen)",
        "rank": rank, "alpha": alpha, "lr": lr, "steps": steps_done,
        "seq_len": seq_len, "seed": seed,
        "eval_every": eval_every, "best_step": best_step, "best_eval_ppl": if best_ppl.is_finite() { Some(best_ppl) } else { None },
        "target_modules": ["q","k","v","o","gate","up","down"],
        "train_loss_first": train_losses.first(), "train_loss_last": train_losses.last(),
        "checksum": checksum_before,
    });
    std::fs::write(
        format!("{out_path}.meta.json"),
        serde_json::to_string_pretty(&meta)?,
    )?;
    println!("adapter saved to {out_path} (checksum {checksum_before:.4})");

    // ---- Phase E: restore into a fresh model, verify, resume training ----
    let mut resume_losses: Vec<f64> = Vec::new();
    let mut checksum_diff = 0.0f64;
    if skip_restore {
        println!("RESTORE skipped (--skip-restore)");
    } else {
    // Free the first model first: two F32 0.6B models in one process would
    // be ~4.9 GB and trip the guard (this exact abort ended run6; the
    // adapter file and all Phase A-D results are already materialized).
    drop(model);
    drop(varmap);
    drop(adam);
    let mut varmap2 = VarMap::new();
    let model2 = LoraQwen3::load(base_path, cfg.clone(), &dev, Some(&spec), Some(&varmap2), 1024)?;
    varmap2.load(out_path)?;
    let checksum_after = adapter_checksum(&varmap2)?;
    checksum_diff = (checksum_before - checksum_after).abs();
    println!(
        "RESTORE checksum before={:.4} after={:.4} diff={:.6}",
        checksum_before,
        checksum_after,
        (checksum_before - checksum_after).abs()
    );
    let gen_restored = gen_samples(&model2, &tokenizer, &gen_cfg, &guard, "restored")?;
    for ((_, ids_a, _), (_, ids_r, _)) in gen_after.iter().zip(gen_restored.iter()) {
        println!(
            "GEN_MATCH restored==after: {} ({} tokens)",
            ids_a == ids_r,
            ids_a.len()
        );
    }
    let _ = &gen_before;

    // Resume training from the restored adapter; loss must continue from the
    // post-training level rather than resetting to the baseline. Note: the
    // adapter file intentionally carries no optimizer state (standard for
    // adapter artifacts), so the resumed run starts a fresh AdamW state.
    let mut adam2 = LoraAdam::new(lr);
    for r in 0..resume_steps {
        guard.check()?;
        let idx = (steps + r) % n_chunks;
        let chunk = &train_tokens[idx * win..(idx + 1) * win];
        let lv = train_step(
            &model2,
            &varmap2,
            &mut adam2,
            &chunk[..seq_len],
            &chunk[1..],
            &dev,
        )?;
        if !lv.is_finite() {
            anyhow::bail!("resume loss non-finite at step {r}: {lv}");
        }
        resume_losses.push(lv);
        println!("RESUME_STEP {} loss={:.4}", r, lv);
    }
    } // end if !skip_restore

    // ---- Phase F: memorization / verbatim-overlap check ----
    let train_text = std::fs::read_to_string(train_path)?;
    let eval_text = std::fs::read_to_string(eval_path)?;
    for (prompt, _, text) in &gen_after {
        let lcs_train = longest_common_substring(text, &train_text);
        let lcs_eval = longest_common_substring(text, &eval_text);
        println!(
            "OVERLAP prompt={prompt:?} gen_chars={} longest_verbatim_vs_train={} longest_verbatim_vs_eval={}",
            text.chars().count(),
            lcs_train,
            lcs_eval
        );
    }

    println!(
        "SUMMARY {{\"train_ppl_before\": {:.2}, \"train_ppl_after\": {:.2}, \"eval_ppl_before\": {:.2}, \"eval_ppl_after\": {:.2}, \"train_losses\": {:?}, \"resume_losses\": {:?}, \"checksum_diff\": {:.6}, \"peak_rss_mb\": {:.0}, \"elapsed_secs\": {:.1}, \"guard_aborted\": {}}}",
        tr_loss0.exp(),
        tr_loss1.exp(),
        ev_loss0.exp(),
        ev_loss1.exp(),
        train_losses,
        resume_losses,
        checksum_diff,
        guard.peak_rss_mb(),
        guard.elapsed_secs(),
        guard.is_aborted()
    );
    Ok(())
}

/// Diagnostic: run repeated forwards and print RSS after each, to find
/// whether/where memory ratchets. Not part of the milestone deliverable.
fn cmd_memprobe(args: &[String]) -> Result<()> {
    let a = parse_args(args);
    let iters: usize = get(&a, "iters", "30").parse()?;
    let dev = device();
    let tokenizer = Tokenizer::from_file("models/tokenizer.json").map_err(|e| anyhow::anyhow!("{e}"))?;
    let cfg: Qwen3Config = serde_json::from_str(&std::fs::read_to_string("models/config.json")?)?;
    let spec = LoraSpec { rank: 8, alpha: 16.0, seed: 42 };
    let mut varmap = VarMap::new();
    let model = LoraQwen3::load("models/model.safetensors", cfg, &dev, Some(&spec), Some(&varmap), 1024)?;
    println!("loaded rss={:.0}", guard::read_rss_bytes() as f64 / 1e6);
    let toks = tokenize_file(&tokenizer, "data/train.txt")?;
    let input = &toks[..64];
    for i in 0..iters {
        let logits = model.forward_infer(input)?;
        let l = logits.i(63)?.argmax(0)?.to_scalar::<u32>()?;
        if i % 5 == 0 || i >= iters - 3 {
            println!("fwd {} next={} rss={:.0}", i, l, guard::read_rss_bytes() as f64 / 1e6);
        }
        drop(logits);
    }
    println!("final rss={:.0}", guard::read_rss_bytes() as f64 / 1e6);
    Ok(())
}

/// Diagnostic: exactly one training step (graph forward + CE + backward),
/// printing RSS at each stage. Used to isolate the step-0 silent death.
fn cmd_stepprobe(_args: &[String]) -> Result<()> {
    let dev = device();
    let tokenizer = Tokenizer::from_file("models/tokenizer.json").map_err(|e| anyhow::anyhow!("{e}"))?;
    let cfg: Qwen3Config = serde_json::from_str(&std::fs::read_to_string("models/config.json")?)?;
    let spec = LoraSpec { rank: 8, alpha: 16.0, seed: 42 };
    let mut varmap = VarMap::new();
    let model = LoraQwen3::load("models/model.safetensors", cfg, &dev, Some(&spec), Some(&varmap), 1024)?;
    println!("loaded rss={:.0}", guard::read_rss_bytes() as f64 / 1e6);
    let toks = tokenize_file(&tokenizer, "data/train.txt")?;
    let input = &toks[..64];
    let target = &toks[1..65];
    let mut adam = LoraAdam::new(1e-3);
    let lv = train_step(&model, &varmap, &mut adam, input, target, &dev)?;
    println!(
        "checkpointed step ok: loss={:.4} rss={:.0}",
        lv,
        guard::read_rss_bytes() as f64 / 1e6
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Milestone 2 subcommands: probe (gradient exactness), merge (adapter ->
// merged weights), eval (knowledge suite runner), serve (local provider).
// ---------------------------------------------------------------------------

/// Gradient-exactness probe for the checkpointed training path on the
/// current model code: (1) full-graph loss vs checkpointed loss equality
/// on the same chunk; (2) finite-difference check of a few LoRA gradients
/// produced by the checkpointed backward.
fn cmd_probe(args: &[String]) -> Result<()> {
    let a = parse_args(args);
    let train_path = get(&a, "train", "data/train.txt");
    let seq_len: usize = get(&a, "seq-len", "64").parse()?;
    let dev = device();
    let tokenizer = Tokenizer::from_file("models/tokenizer.json").map_err(|e| anyhow::anyhow!("{e}"))?;
    let cfg: Qwen3Config = serde_json::from_str(&std::fs::read_to_string("models/config.json")?)?;
    let spec = LoraSpec { rank: 8, alpha: 16.0, seed: 42 };
    let mut varmap = VarMap::new();
    let model = LoraQwen3::load("models/model.safetensors", cfg, &dev, Some(&spec), Some(&varmap), 1024)?;
    println!("probe model loaded rss={:.0} MB", guard::read_rss_bytes() as f64 / 1e6);
    let toks = tokenize_file(&tokenizer, train_path)?;
    let input = &toks[..seq_len];
    let target = &toks[1..seq_len + 1];

    // (1) loss equality: full graph vs checkpointed path
    let logits = model.forward(input)?;
    let tgt = Tensor::new(target, &dev)?;
    let full = candle_nn::loss::cross_entropy(&logits, &tgt)?.to_scalar::<f32>()? as f64;
    drop(logits);
    let ckpt = checkpointed_loss(&model, input, target, &dev)?;
    println!(
        "PROBE loss_full={:.6} loss_checkpointed={:.6} abs_diff={:.2e}",
        full,
        ckpt,
        (full - ckpt).abs()
    );

    // NOTE: a full-graph gradient comparison (checkpointed vs full
    // autodiff) was attempted for milestone 2 and OOM-killed in this
    // sandbox, exactly as in milestone 1: the full backward retains
    // gradients for all frozen base weights (~2.4 GB) on top of the
    // model. That is precisely why the checkpointed path exists; the
    // exactness evidence is the loss identity above plus the finite
    // differences below.

    // (2) finite differences on selected LoRA scalars. Note: at the
    // B = 0 initialization every A-gradient is identically zero, so take
    // one real Adam step first and probe at the updated point, where
    // both A and B gradients are nonzero. eps = 5e-3: with eps = 1e-3
    // the loss difference (~1e-6) is dominated by the F32 rounding of
    // the loss scalar itself (resolution ~2.4e-7 at loss ~4.6).
    let mut probe_adam = LoraAdam::new(1e-3);
    let (lv1, _) = train_step_impl(&model, &varmap, Some(&mut probe_adam), input, target, &dev)?;
    println!("PROBE warmup step loss={:.6} (one Adam step taken)", lv1);
    let (_lv, grads) = train_step_impl(&model, &varmap, None, input, target, &dev)?;
    let probes: [(&str, usize, usize); 4] = [
        ("l0.q.a", 0, 0),
        ("l0.q.b", 0, 0),
        ("l13.gate.a", 2, 7),
        ("l27.down.b", 3, 2),
    ];
    let eps = 5e-3f32;
    for (name, i, j) in probes {
        let analytic = grads
            .get(name)
            .with_context(|| format!("no grad for {name}"))?
            .to_vec2::<f32>()?[i][j] as f64;
        let var = {
            let data = varmap.data().lock().unwrap();
            data.get(name)
                .with_context(|| format!("no var {name}"))?
                .clone()
        };
        let orig = var.to_vec2::<f32>()?;
        let numeric = {
            let mut plus = orig.clone();
            plus[i][j] += eps;
            var.set(&Tensor::new(
                plus.iter().flatten().cloned().collect::<Vec<_>>(),
                &dev,
            )?
            .reshape(var.shape().clone())?)?;
            let lp = checkpointed_loss(&model, input, target, &dev)?;
            let mut minus = orig.clone();
            minus[i][j] -= eps;
            var.set(&Tensor::new(
                minus.iter().flatten().cloned().collect::<Vec<_>>(),
                &dev,
            )?
            .reshape(var.shape().clone())?)?;
            let lm = checkpointed_loss(&model, input, target, &dev)?;
            var.set(&Tensor::new(
                orig.iter().flatten().cloned().collect::<Vec<_>>(),
                &dev,
            )?
            .reshape(var.shape().clone())?)?;
            (lp - lm) / (2.0 * eps as f64)
        };
        let rel = (analytic - numeric).abs() / analytic.abs().max(numeric.abs()).max(1e-8);
        println!(
            "PROBE_GRAD {}[{}][{}] analytic={:.6} numeric={:.6} rel_err={:.2e}",
            name, i, j, analytic, numeric, rel
        );
    }
    println!("probe done rss={:.0} MB", guard::read_rss_bytes() as f64 / 1e6);
    Ok(())
}

/// Merge a trained LoRA adapter into the base weights and write an
/// HF-layout BF16 safetensors (input for GGUF conversion).
fn cmd_merge(args: &[String]) -> Result<()> {
    let a = parse_args(args);
    let adapter = get(&a, "adapter", "");
    if adapter.is_empty() {
        anyhow::bail!("--adapter is required");
    }
    let out_dir = get(&a, "out-dir", "merged");
    let rank: usize = get(&a, "rank", "8").parse()?;
    let alpha: f64 = get(&a, "alpha", "16").parse()?;
    let dev = device();
    let cfg: Qwen3Config = serde_json::from_str(&std::fs::read_to_string("models/config.json")?)?;
    let spec = LoraSpec { rank, alpha, seed: 42 };
    let mut varmap = VarMap::new();
    let model = LoraQwen3::load("models/model.safetensors", cfg, &dev, Some(&spec), Some(&varmap), 128)?;
    varmap.load(adapter)?;
    println!(
        "adapter loaded: {adapter} rss={:.0} MB",
        guard::read_rss_bytes() as f64 / 1e6
    );
    let merged_vec = model.merged_state_dict()?;
    println!(
        "merged_state_dict done: {} tensors rss={:.0} MB",
        merged_vec.len(),
        guard::read_rss_bytes() as f64 / 1e6
    );
    let merged: HashMap<String, Tensor> = merged_vec.into_iter().collect();
    std::fs::create_dir_all(out_dir)?;
    let out_path = format!("{out_dir}/model.safetensors");
    candle_core::safetensors::save(&merged, &out_path)?;
    std::fs::copy("models/config.json", format!("{out_dir}/config.json"))?;
    std::fs::copy("models/tokenizer.json", format!("{out_dir}/tokenizer.json"))?;
    let sz = std::fs::metadata(&out_path)?.len();
    println!(
        "merged weights written: {} ({} tensors, {:.1} MB) rss={:.0} MB",
        out_path,
        merged.len(),
        sz as f64 / 1e6,
        guard::read_rss_bytes() as f64 / 1e6
    );
    Ok(())
}

/// EOS token id from GGUF metadata (same logic as cmd_infer).
fn gguf_eos(content: &candle_core::quantized::gguf_file::Content) -> u32 {
    match content.metadata.get("tokenizer.ggml.eos_token_id") {
        Some(candle_core::quantized::gguf_file::Value::U32(v)) => *v,
        Some(candle_core::quantized::gguf_file::Value::I32(v)) => *v as u32,
        _ => 151643,
    }
}

/// Load a GGUF quantized Qwen3 model; returns (model, eos).
fn load_gguf(
    path: &str,
    dev: &Device,
) -> Result<(candle_transformers::models::quantized_qwen3::ModelWeights, u32)> {
    let mut file = std::fs::File::open(path)?;
    let content = candle_core::quantized::gguf_file::Content::read(&mut file)?;
    let eos = gguf_eos(&content);
    let model =
        candle_transformers::models::quantized_qwen3::ModelWeights::from_gguf(content, &mut file, dev)?;
    Ok((model, eos))
}

/// Greedy generation on the GGUF (quantized, internally KV-cached)
/// backend, mirroring cmd_infer's loop. Note: the candle quantized
/// model's cache lives inside ModelWeights, so a fresh model instance
/// is required per independent generation context — callers that need
/// several generations on one load must accept cache carry-over; the
/// eval runner therefore reloads per item is NOT done; instead each
/// call below uses index_pos from 0 only on a fresh model. To keep the
/// eval/serve semantics exact, this helper takes ownership-free &mut
/// and the caller reloads the model per generation (GGUF load is a
/// fast mmap-style read, ~1 s, measured in the eval logs).
/// Returns (text, prompt_tokens, generated_tokens).
fn gguf_generate_fresh(
    model_path: &str,
    tokenizer: &Tokenizer,
    prompt: &str,
    max_new: usize,
    dev: &Device,
) -> Result<(String, usize, usize)> {
    let (mut model, eos) = load_gguf(model_path, dev)?;
    let prompt_ids = tokenizer
        .encode(prompt, false)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .get_ids()
        .to_vec();
    let mut ids = prompt_ids.clone();
    let mut generated: Vec<u32> = Vec::new();
    let mut index_pos = 0usize;
    for step in 0..max_new {
        let input_ids: &[u32] = if step == 0 {
            &ids
        } else {
            &ids[ids.len() - 1..]
        };
        let input = Tensor::new(input_ids, dev)?.unsqueeze(0)?;
        let logits = model.forward(&input, index_pos)?;
        index_pos += input_ids.len();
        let last = if logits.rank() == 3 {
            logits.i((0, logits.dim(1)? - 1))?
        } else {
            logits.i(logits.dim(0)? - 1)?
        };
        let next = last.argmax(0)?.to_scalar::<u32>()?;
        generated.push(next);
        ids.push(next);
        if next == eos {
            break;
        }
    }
    let text = tokenizer
        .decode(&generated, true)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok((text, prompt_ids.len(), generated.len()))
}

/// Post-generation abstention processing (M3-2 layer 2): when the
/// item's category is in layer-2 scope and a key span of the generated
/// text is not grounded in the evidence, replace the output with the
/// fixed abstention text and return the row's abstention fields
/// (including the raw generation, kept for analysis).
fn apply_layer2(
    abstain_on: bool,
    layer2_on: bool,
    layer2_cats: &[String],
    category: &str,
    plan_lang: &'static str,
    evidence: &str,
    text: String,
) -> (String, serde_json::Value) {
    if abstain_on && layer2_on && layer2_cats.iter().any(|c| c == category) {
        if let Some(chk) = abstain::layer2_abstains(&text, evidence) {
            return (
                abstain::abstention_text(plan_lang).to_string(),
                serde_json::json!({
                    "abstained": true,
                    "abstain_reason": abstain::AbstainReason::SpanNotGround.code(),
                    "raw_output": text,
                    "layer2_spans": chk.spans,
                    "layer2_ungrounded": chk.ungrounded,
                }),
            );
        }
    }
    (
        text,
        serde_json::json!({ "abstained": false, "abstain_reason": null }),
    )
}

/// Knowledge-suite runner: one model load, all items, raw generations
/// dumped to JSON for the (separate, deterministic) scorer.
fn cmd_eval(args: &[String]) -> Result<()> {
    let a = parse_args(args);
    let items_path = get(&a, "items", "eval_items.json");
    let backend = get(&a, "backend", "gguf").to_string();
    let out_path = get(&a, "out", "eval/results.json");
    let model_path = get(&a, "model", "models/qwen3-0.6b-q4_k_m.gguf").to_string();
    let adapter = get(&a, "adapter", "").to_string();
    let rag_path = get(&a, "rag-index", "").to_string();
    let rag_ranking_path = get(&a, "rag-ranking", "").to_string();
    let rag_top: usize = get(&a, "rag-top", "2").parse()?;
    let rag_method_s = get(&a, "rag-method", "a").to_string();
    let rag_method = match rag_method_s.as_str() {
        "legacy" => rag::RagMethod::Legacy,
        "a" => rag::RagMethod::A,
        "a-rrf" => rag::RagMethod::ARrf,
        other => anyhow::bail!("unknown rag-method {other} (legacy|a|a-rrf)"),
    };
    // Abstention (M3-2, design §2): deterministic layers around the
    // RAG pipeline. --abstain 1 enables layer 1 (retrieval gate);
    // --layer2 1 adds the post-generation grounding check; --layer3 1
    // attaches the auxiliary abstention-permitting instruction to the
    // context block. Abstention is defined only for RAG configurations
    // (design §2.4: without retrieval there is no evidence yardstick).
    let abstain_on = get(&a, "abstain", "0") == "1";
    let layer2_on = get(&a, "layer2", "0") == "1";
    let layer3_on = get(&a, "layer3", "0") == "1";
    let gate = abstain::GateThresholds {
        min_top1_score: get(&a, "gate-min-score", "0").parse().unwrap_or(0.0),
        min_coverage: get(&a, "gate-min-coverage", "0").parse().unwrap_or(0.0),
        min_ratio: get(&a, "gate-min-ratio", "0").parse().unwrap_or(0.0),
    };
    let layer2_cats: Vec<String> = get(&a, "layer2-categories", "network,fyx,json,refusal")
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    if abstain_on && rag_path.is_empty() {
        anyhow::bail!("--abstain requires --rag-index (abstention is defined over retrieval evidence)");
    }
    let max_items: usize = get(&a, "max-items", "0").parse()?;
    let cats = get(&a, "categories", "").to_string();
    let ids_filter = get(&a, "ids", "").to_string();
    let mem_mb: u64 = get(&a, "mem-limit-mb", "4096").parse()?;
    let wall_s: u64 = get(&a, "wall-secs", "7200").parse()?;
    let guard = ResourceGuard::spawn(mem_mb, wall_s);

    let raw = std::fs::read_to_string(items_path)?;
    let doc: serde_json::Value = serde_json::from_str(&raw)?;
    let empty = Vec::new();
    let items_owned;
    let items: &Vec<serde_json::Value> = if doc.is_array() {
        doc.as_array().unwrap()
    } else {
        items_owned = doc["items"].as_array().cloned().unwrap_or(empty);
        &items_owned
    };
    let cat_set: Vec<&str> = cats.split(',').filter(|s| !s.is_empty()).collect();
    let id_set: Vec<&str> = ids_filter.split(',').filter(|s| !s.is_empty()).collect();
    let mut selected: Vec<&serde_json::Value> = items
        .iter()
        .filter(|it| {
            (cat_set.is_empty() || cat_set.contains(&it["category"].as_str().unwrap_or("")))
                && (id_set.is_empty() || id_set.contains(&it["id"].as_str().unwrap_or("")))
        })
        .collect();
    if max_items > 0 {
        selected.truncate(max_items);
    }
    println!(
        "eval: backend={} items={} rag={}",
        backend,
        selected.len(),
        if rag_path.is_empty() { "off" } else { "on" }
    );

    let rag_idx = if rag_path.is_empty() {
        None
    } else {
        Some(rag::RagIndex::load(&rag_path)?)
    };
    // Optional precomputed ranking (rag-eval output format): item id ->
    // ordered (chunk id, score) list. Used by the M3 method-B / fusion
    // generation runs so generation consumes exactly the rankings whose
    // retrieval metrics were measured, instead of re-deriving them.
    let rag_ranking: Option<HashMap<String, Vec<(String, f64)>>> = if rag_ranking_path.is_empty() {
        None
    } else {
        let raw = std::fs::read_to_string(&rag_ranking_path)?;
        let doc: serde_json::Value = serde_json::from_str(&raw)?;
        let mut map = HashMap::new();
        for row in doc["items"].as_array().cloned().unwrap_or_default() {
            let id = row["id"].as_str().unwrap_or("").to_string();
            let hits = row["hits"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|h| {
                    (
                        h["id"].as_str().unwrap_or("").to_string(),
                        h["score"].as_f64().unwrap_or(0.0),
                    )
                })
                .collect::<Vec<_>>();
            map.insert(id, hits);
        }
        Some(map)
    };
    // Per-item abstention plan (M3-2): the layer-1 gate decision and
    // the material layer 2 needs (evidence text, language), computed
    // alongside prompt construction. Built unconditionally; used only
    // when --abstain is on.
    struct ItemPlan {
        gate_reason: Option<&'static str>,
        features: serde_json::Value,
        evidence: String,
        lang: &'static str,
    }
    let mut rag_meta: Vec<serde_json::Value> = Vec::with_capacity(selected.len());
    let mut prompts: Vec<String> = Vec::with_capacity(selected.len());
    let mut plans: Vec<ItemPlan> = Vec::with_capacity(selected.len());
    for it in selected.iter() {
        let p = it["prompt"].as_str().unwrap_or("").to_string();
        let lang = abstain::prompt_lang(&p);
        match &rag_idx {
            Some(idx) => {
                let mut query = String::new();
                let hits: Vec<rag::RagHit> = if let Some(map) = &rag_ranking {
                    let item_id = it["id"].as_str().unwrap_or("");
                    map.get(item_id)
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .take(rag_top)
                        .filter_map(|(cid, score)| {
                            idx.chunks
                                .iter()
                                .find(|c| &c.id == cid)
                                .map(|chunk| rag::RagHit {
                                    chunk,
                                    score: *score,
                                    coverage: 0.0,
                                })
                        })
                        .collect()
                } else {
                    let q = match rag_method {
                        rag::RagMethod::Legacy => rag::query_from_prompt(&p),
                        _ => rag::query_from_prompt_a(&p),
                    };
                    query = q.clone();
                    idx.retrieve_scored(&q, rag_method)
                        .into_iter()
                        .take(rag_top)
                        .collect()
                };
                rag_meta.push(serde_json::json!(hits
                    .iter()
                    .map(|h| serde_json::json!({
                        "id": h.chunk.id, "source": h.chunk.source,
                        "score": (h.score * 1000.0).round() / 1000.0,
                        "coverage": (h.coverage * 1000.0).round() / 1000.0,
                    }))
                    .collect::<Vec<_>>()));
                let feats = abstain::gate_features(&hits);
                let gate_reason = if abstain_on {
                    abstain::layer1_gate(&feats, &gate).map(|r| r.code())
                } else {
                    None
                };
                let mut evidence = hits
                    .iter()
                    .map(|h| h.chunk.text.clone())
                    .collect::<Vec<_>>()
                    .join("\n");
                if !query.is_empty() {
                    evidence.push('\n');
                    evidence.push_str(&query);
                }
                plans.push(ItemPlan {
                    gate_reason,
                    features: serde_json::json!({
                        "n_hits": feats.n_hits,
                        "top1_score": (feats.top1_score * 1000.0).round() / 1000.0,
                        "top2_score": (feats.top2_score * 1000.0).round() / 1000.0,
                        "ratio": if feats.ratio.is_infinite() { serde_json::json!(null) } else { serde_json::json!((feats.ratio * 1000.0).round() / 1000.0) },
                        "coverage": (feats.coverage * 1000.0).round() / 1000.0,
                    }),
                    evidence,
                    lang,
                });
                let mut full = rag::with_context_labeled(&p, &hits);
                if abstain_on && layer3_on && !hits.is_empty() {
                    // Attach the layer-3 instruction to the context
                    // block: just before the blank line that precedes
                    // the question itself.
                    let marker = format!("\n\n{}", p);
                    if let Some(pos) = full.rfind(&marker) {
                        full.insert_str(
                            pos,
                            &format!("\n{}", abstain::layer3_instruction(lang)),
                        );
                    }
                }
                prompts.push(full);
            }
            None => {
                rag_meta.push(serde_json::json!([]));
                plans.push(ItemPlan {
                    gate_reason: None,
                    features: serde_json::json!(null),
                    evidence: String::new(),
                    lang,
                });
                prompts.push(p);
            }
        }
    }

    let dev = device();
    let tokenizer = Tokenizer::from_file("models/tokenizer.json").map_err(|e| anyhow::anyhow!("{e}"))?;
    let abstain_cfg = if abstain_on {
        serde_json::json!({
            "gate": {
                "min_top1_score": gate.min_top1_score,
                "min_coverage": gate.min_coverage,
                "min_ratio": gate.min_ratio,
            },
            "layer2": layer2_on,
            "layer2_categories": layer2_cats,
            "layer3": layer3_on,
        })
    } else {
        serde_json::json!(null)
    };
    let mut results: Vec<serde_json::Value> = Vec::new();
    // Write results incrementally after every item: long eval runs in
    // this sandbox can be terminated externally, and a run that only
    // writes at the end loses everything.
    let write_partial = |results: &Vec<serde_json::Value>| {
        let out = serde_json::json!({
            "backend": backend,
            "model": model_path,
            "adapter": adapter,
            "rag": !rag_path.is_empty(),
            "rag_index": rag_path.clone(),
            "rag_method": rag_method_s.clone(),
            "rag_ranking": rag_ranking_path.clone(),
            "abstain": abstain_cfg.clone(),
            "peak_rss_mb": guard.peak_rss_mb(),
            "partial": true,
            "results": results,
        });
        let _ = std::fs::write(out_path, serde_json::to_string_pretty(&out).unwrap_or_default());
    };

    if backend == "gguf" {
        // The candle quantized model's KV cache is internal and cannot be
        // reset between independent prompts, so each item generates on a
        // freshly loaded model (load is ~1 s; correctness over speed).
        for (idx, it) in selected.iter().enumerate() {
            guard.check()?;
            if abstain_on {
                if let Some(reason) = plans[idx].gate_reason {
                    println!(
                        "ITEM {}/{} {} ABSTAINED layer1 reason={}",
                        idx + 1,
                        selected.len(),
                        it["id"].as_str().unwrap_or("?"),
                        reason
                    );
                    std::io::stdout().flush().ok();
                    results.push(serde_json::json!({
                        "id": it["id"], "category": it["category"],
                        "output": abstain::abstention_text(plans[idx].lang),
                        "abstained": true, "abstain_reason": reason,
                        "prompt_tokens": 0, "gen_tokens": 0,
                        "rag_hits": rag_meta[idx],
                        "gate_features": plans[idx].features,
                    }));
                    write_partial(&results);
                    continue;
                }
            }
            let max_new = it["max_new"].as_u64().unwrap_or(48) as usize;
            let t0 = Instant::now();
            let (text, pt, gt) = gguf_generate_fresh(&model_path, &tokenizer, &prompts[idx], max_new, &dev)?;
            println!(
                "ITEM {}/{} {} prompt_tok={} gen_tok={} secs={:.1}",
                idx + 1,
                selected.len(),
                it["id"].as_str().unwrap_or("?"),
                pt,
                gt,
                t0.elapsed().as_secs_f64()
            );
            std::io::stdout().flush().ok();
            let (text, extra) = apply_layer2(
                abstain_on,
                layer2_on,
                &layer2_cats,
                it["category"].as_str().unwrap_or(""),
                plans[idx].lang,
                &plans[idx].evidence,
                text,
            );
            let mut row = serde_json::json!({
                "id": it["id"], "category": it["category"], "output": text,
                "prompt_tokens": pt, "gen_tokens": gt,
                "rag_hits": rag_meta[idx],
            });
            if abstain_on {
                row["gate_features"] = plans[idx].features.clone();
                if let Some(obj) = extra.as_object() {
                    for (k, v) in obj {
                        row[k] = v.clone();
                    }
                }
            }
            results.push(row);
            write_partial(&results);
        }
    } else if backend == "lora" {
        if adapter.is_empty() {
            anyhow::bail!("--adapter is required for the lora backend (or 'none' for base)");
        }
        let rank: usize = get(&a, "rank", "8").parse()?;
        let alpha: f64 = get(&a, "alpha", "16").parse()?;
        let base_path = get(&a, "base", "models/model.safetensors").to_string();
        let cfg: Qwen3Config = serde_json::from_str(&std::fs::read_to_string("models/config.json")?)?;
        let spec = LoraSpec { rank, alpha, seed: 42 };
        let mut varmap = VarMap::new();
        let model = LoraQwen3::load(&base_path, cfg, &dev, Some(&spec), Some(&varmap), 2048)?;
        if adapter != "none" {
            varmap.load(&adapter)?;
        }
        println!("lora model loaded (adapter={}) rss={:.0} MB", adapter, guard.current_rss_mb());
        for (idx, it) in selected.iter().enumerate() {
            guard.check()?;
            if abstain_on {
                if let Some(reason) = plans[idx].gate_reason {
                    println!(
                        "ITEM {}/{} {} ABSTAINED layer1 reason={}",
                        idx + 1,
                        selected.len(),
                        it["id"].as_str().unwrap_or("?"),
                        reason
                    );
                    std::io::stdout().flush().ok();
                    results.push(serde_json::json!({
                        "id": it["id"], "category": it["category"],
                        "output": abstain::abstention_text(plans[idx].lang),
                        "abstained": true, "abstain_reason": reason,
                        "prompt_tokens": 0, "gen_tokens": 0,
                        "rag_hits": rag_meta[idx],
                        "gate_features": plans[idx].features,
                    }));
                    write_partial(&results);
                    continue;
                }
            }
            let max_new = it["max_new"].as_u64().unwrap_or(48) as usize;
            let t0 = Instant::now();
            let prompt_ids = tokenizer
                .encode(prompts[idx].as_str(), false)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .get_ids()
                .to_vec();
            let ids = generate_greedy(&model, &prompt_ids, max_new, &[151643, 151645], &guard)?;
            let text = tokenizer
                .decode(&ids, true)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "ITEM {}/{} {} gen_tok={} secs={:.1}",
                idx + 1,
                selected.len(),
                it["id"].as_str().unwrap_or("?"),
                ids.len(),
                t0.elapsed().as_secs_f64()
            );
            std::io::stdout().flush().ok();
            let (text, extra) = apply_layer2(
                abstain_on,
                layer2_on,
                &layer2_cats,
                it["category"].as_str().unwrap_or(""),
                plans[idx].lang,
                &plans[idx].evidence,
                text,
            );
            let mut row = serde_json::json!({
                "id": it["id"], "category": it["category"], "output": text,
                "prompt_tokens": prompt_ids.len(), "gen_tokens": ids.len(),
                "rag_hits": rag_meta[idx],
            });
            if abstain_on {
                row["gate_features"] = plans[idx].features.clone();
                if let Some(obj) = extra.as_object() {
                    for (k, v) in obj {
                        row[k] = v.clone();
                    }
                }
            }
            results.push(row);
            write_partial(&results);
        }
    } else {
        anyhow::bail!("unknown backend {backend}");
    }

    let out = serde_json::json!({
        "backend": backend,
        "model": model_path,
        "adapter": adapter,
        "rag": !rag_path.is_empty(),
        "rag_index": rag_path,
        "rag_method": rag_method_s,
        "rag_ranking": rag_ranking_path,
        "abstain": abstain_cfg,
        "peak_rss_mb": guard.peak_rss_mb(),
        "results": results,
    });
    std::fs::write(out_path, serde_json::to_string_pretty(&out)?)?;
    println!(
        "eval done: {} items, peak_rss={:.0} MB -> {}",
        results.len(),
        guard.peak_rss_mb(),
        out_path
    );
    Ok(())
}

/// Method-B embedding extraction (M3, design §1.3): embed every chunk of
/// the unified index and every eval query with the BASE Qwen3-0.6B model
/// itself — mean pooling of the final hidden states (post final RMSNorm).
/// The base model is used frozen; no training, no adapter. Queries are
/// taken verbatim from the method-A rag-eval outputs so method B sees
/// exactly the same query strings as method A. Output is one JSON file
/// with all vectors; ranking/metrics are computed by a separate
/// deterministic script (scripts/eval_method_b.py).
fn cmd_rag_embed(args: &[String]) -> Result<()> {
    let a = parse_args(args);
    let index_path = get(&a, "index", "eval/rag_chunks_unified.json").to_string();
    let rag_ja = get(&a, "rag-ja", "eval/results/m3_rag_ja_unified_a.json").to_string();
    let rag_en = get(&a, "rag-en", "eval/results/m3_rag_en_unified_a.json").to_string();
    let out_path = get(&a, "out", "eval/results/m3_embed_qwen.json");
    let base_path = get(&a, "base", "models/model.safetensors").to_string();
    let max_tokens: usize = get(&a, "max-tokens", "1024").parse()?;
    let mem_mb: u64 = get(&a, "mem-limit-mb", "4096").parse()?;
    let wall_s: u64 = get(&a, "wall-secs", "7200").parse()?;
    let guard = ResourceGuard::spawn(mem_mb, wall_s);

    let dev = device();
    let tokenizer = Tokenizer::from_file("models/tokenizer.json").map_err(|e| anyhow::anyhow!("{e}"))?;
    let cfg: Qwen3Config = serde_json::from_str(&std::fs::read_to_string("models/config.json")?)?;
    let model = LoraQwen3::load(&base_path, cfg, &dev, None, None, 2048)?;
    println!(
        "rag-embed: base model loaded rss={:.0} MB",
        guard.current_rss_mb()
    );

    let embed = |text: &str| -> Result<(Vec<f32>, usize, bool)> {
        let enc = tokenizer
            .encode(text, false)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let ids_all = enc.get_ids();
        let truncated = ids_all.len() > max_tokens;
        let ids = &ids_all[..ids_all.len().min(max_tokens)];
        let h = model.hidden(ids)?; // (seq, hidden)
        let mean = h.mean(0)?; // (hidden,)
        let v = mean.to_vec1::<f32>()?;
        Ok((v, ids_all.len(), truncated))
    };
    let round = |v: &[f32]| -> Vec<f64> {
        v.iter()
            .map(|x| ((*x as f64) * 1e6).round() / 1e6)
            .collect()
    };

    // Incremental progress file: one JSON line per embedded text,
    // appended as we go. A previous interrupted run (sandbox restart)
    // can be resumed instead of recomputed; the final output is
    // assembled from these lines and the file is removed on success.
    let partial_path = format!("{out_path}.partial.jsonl");
    let mut done_chunks: std::collections::HashMap<String, serde_json::Value> =
        std::collections::HashMap::new();
    let mut done_queries: std::collections::HashMap<String, serde_json::Value> =
        std::collections::HashMap::new();
    if let Ok(praw) = std::fs::read_to_string(&partial_path) {
        for line in praw.lines() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                match v["kind"].as_str() {
                    Some("chunk") => {
                        done_chunks.insert(v["id"].as_str().unwrap_or("").to_string(), v);
                    }
                    Some("query") => {
                        let key = format!(
                            "{}:{}",
                            v["lang"].as_str().unwrap_or(""),
                            v["id"].as_str().unwrap_or("")
                        );
                        done_queries.insert(key, v);
                    }
                    _ => {}
                }
            }
        }
        if !done_chunks.is_empty() || !done_queries.is_empty() {
            println!(
                "rag-embed: resuming from {} ({} chunks, {} queries already done)",
                partial_path,
                done_chunks.len(),
                done_queries.len()
            );
        }
    }
    let mut partial = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&partial_path)?;

    // Chunks from the unified index.
    let raw = std::fs::read_to_string(&index_path)?;
    let doc: serde_json::Value = serde_json::from_str(&raw)?;
    let chunks = doc["chunks"].as_array().cloned().unwrap_or_default();
    let mut chunk_out = Vec::with_capacity(chunks.len());
    let mut n_trunc = 0usize;
    let t0 = Instant::now();
    for (i, c) in chunks.iter().enumerate() {
        let cid = c["id"].as_str().unwrap_or("");
        if let Some(prev) = done_chunks.get(cid) {
            chunk_out.push(prev["record"].clone());
            continue;
        }
        guard.check()?;
        let (v, ntok, trunc) = embed(c["text"].as_str().unwrap_or(""))?;
        if trunc {
            n_trunc += 1;
        }
        let rec = serde_json::json!({
            "id": c["id"], "source": c["source"], "lang": c["lang"],
            "ntokens": ntok, "vec": round(&v),
        });
        writeln!(
            partial,
            "{}",
            serde_json::json!({"kind": "chunk", "id": cid, "record": rec})
        )?;
        partial.flush()?;
        chunk_out.push(rec);
        if (i + 1) % 50 == 0 || i + 1 == chunks.len() {
            println!(
                "rag-embed: chunks {}/{} elapsed={:.0}s rss={:.0} MB",
                i + 1,
                chunks.len(),
                t0.elapsed().as_secs_f64(),
                guard.current_rss_mb()
            );
            std::io::stdout().flush().ok();
        }
    }

    // Queries: verbatim from the method-A rag-eval outputs.
    let mut query_out = Vec::new();
    for (lang, path) in [("ja", &rag_ja), ("en", &rag_en)] {
        let raw = std::fs::read_to_string(path)?;
        let doc: serde_json::Value = serde_json::from_str(&raw)?;
        for row in doc["items"].as_array().cloned().unwrap_or_default() {
            let key = format!("{}:{}", lang, row["id"].as_str().unwrap_or(""));
            if let Some(prev) = done_queries.get(&key) {
                query_out.push(prev["record"].clone());
                continue;
            }
            guard.check()?;
            let q = row["query"].as_str().unwrap_or("");
            let (v, _, _) = embed(q)?;
            let rec = serde_json::json!({
                "lang": lang, "id": row["id"], "category": row["category"],
                "query": q, "vec": round(&v),
            });
            writeln!(
                partial,
                "{}",
                serde_json::json!({"kind": "query", "lang": lang, "id": row["id"], "record": rec})
            )?;
            partial.flush()?;
            query_out.push(rec);
        }
    }

    // Truncation count over ALL records (including resumed ones).
    let n_trunc = chunk_out
        .iter()
        .filter(|r| r["ntokens"].as_u64().unwrap_or(0) > max_tokens as u64)
        .count();
    let out = serde_json::json!({
        "model": "qwen3-0.6b-base (safetensors, frozen)",
        "method": "mean pooling of final hidden states (post final RMSNorm)",
        "dim": 1024,
        "max_tokens": max_tokens,
        "truncated_chunks": n_trunc,
        "index": index_path,
        "peak_rss_mb": guard.peak_rss_mb(),
        "chunks": chunk_out,
        "queries": query_out,
    });
    std::fs::write(out_path, serde_json::to_string(&out)?)?;
    let _ = std::fs::remove_file(&partial_path);
    println!(
        "rag-embed done: {} chunks, {} queries, truncated={}, peak_rss={:.0} MB, elapsed={:.0}s -> {}",
        chunk_out.len(),
        query_out.len(),
        n_trunc,
        guard.peak_rss_mb(),
        t0.elapsed().as_secs_f64(),
        out_path
    );
    Ok(())
}

/// Retrieval-only evaluation (M3-1, design §1.6): for every eval item,
/// run retrieval (no generation) and dump the full scored ranking so a
/// separate deterministic script can compute Recall@k / MRR against
/// mechanically determined gold chunks. This separates "retrieval did
/// not find it" from "found it but generation dropped it".
fn cmd_rag_eval(args: &[String]) -> Result<()> {
    let a = parse_args(args);
    let items_path = get(&a, "items", "eval_items.json");
    let index_path = get(&a, "index", "eval/rag_chunks.json").to_string();
    let method_s = get(&a, "method", "a").to_string();
    let out_path = get(&a, "out", "eval/results/rag_eval.json");
    let method = match method_s.as_str() {
        "legacy" => rag::RagMethod::Legacy,
        "a" => rag::RagMethod::A,
        "a-rrf" => rag::RagMethod::ARrf,
        other => anyhow::bail!("unknown method {other} (legacy|a|a-rrf)"),
    };
    let idx = rag::RagIndex::load(&index_path)?;
    let raw = std::fs::read_to_string(items_path)?;
    let doc: serde_json::Value = serde_json::from_str(&raw)?;
    let empty = Vec::new();
    let items_owned;
    let items: &Vec<serde_json::Value> = if doc.is_array() {
        doc.as_array().unwrap()
    } else {
        items_owned = doc["items"].as_array().cloned().unwrap_or(empty);
        &items_owned
    };
    let mut rows = Vec::new();
    for it in items.iter() {
        let p = it["prompt"].as_str().unwrap_or("");
        let q = match method {
            rag::RagMethod::Legacy => rag::query_from_prompt(p),
            _ => rag::query_from_prompt_a(p),
        };
        let hits = idx.retrieve_scored(&q, method);
        rows.push(serde_json::json!({
            "id": it["id"], "category": it["category"], "query": q,
            "hits": hits.iter().map(|h| serde_json::json!({
                "id": h.chunk.id, "source": h.chunk.source,
                "score": (h.score * 1000.0).round() / 1000.0,
                "coverage": (h.coverage * 1000.0).round() / 1000.0,
            })).collect::<Vec<_>>(),
        }));
    }
    let out = serde_json::json!({
        "index": index_path, "method": method_s, "items": rows,
    });
    std::fs::write(out_path, serde_json::to_string_pretty(&out)?)?;
    println!(
        "rag-eval: index={} method={} items={} -> {}",
        index_path,
        method_s,
        rows.len(),
        out_path
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// serve QA pipeline (M3-2 integration): retrieval + abstention around
// generation, mirroring cmd_eval's --rag-index / --abstain path so the
// behaviour measured by the eval harness is the behaviour served.
// ---------------------------------------------------------------------------

/// Per-language abstention configuration for serve. The presets are
/// the M3-2 report's operating points (owner decision D2):
/// - "recommended" (the adopted safety-side recommendation): layer 2
///   always on in both languages; layer 1 off for Japanese
///   (thresholds 0/0/0 — only a zero-hit query abstains at the gate)
///   and (score 3, coverage 0, ratio 1.1) for English.
/// - "max-safe": both languages at their P_rec points — Japanese
///   layer 1 becomes (score 0, coverage 0.4, ratio 0); English is
///   unchanged. Wrong answers are minimised at the cost of the
///   answer rate (~14% on the M3-2 suite).
/// Layer 3 is not wired into serve (evaluated as not recommended;
/// cmd_eval keeps it for experiments).
struct ServeAbstainCfg {
    enabled: bool,
    ja: abstain::GateThresholds,
    en: abstain::GateThresholds,
    layer2_on: bool,
    layer2_cats: Vec<String>,
}

impl ServeAbstainCfg {
    fn thresholds(&self, lang: &str) -> abstain::GateThresholds {
        if lang == "en" {
            self.en
        } else {
            self.ja
        }
    }
}

/// Language guess for a bare question (no QA template): any kana or
/// kanji character means Japanese, otherwise English — the same
/// deterministic rule the dashboard relay uses.
fn serve_detect_lang(text: &str) -> &'static str {
    for c in text.chars() {
        if ('\u{3040}' <= c && c <= '\u{30ff}') || ('\u{4e00}' <= c && c <= '\u{9fff}') {
            return "ja";
        }
    }
    "en"
}

struct ServeQaOutcome {
    text: String,
    prompt_tokens: usize,
    gen_tokens: usize,
    extras: serde_json::Value,
}

/// Run one request through the serve QA pipeline. Returns None when
/// the prompt is empty bare text (the caller falls back to raw
/// generation). Three prompt shapes are recognised:
/// - pre-built prompts (leading "参考情報:\n", e.g. from the dashboard
///   relay, which runs its own retrieval + layer-1 gate): generated
///   as-is; layer 2 is applied against the prompt's own context block
///   plus the question.
/// - QA-template prompts ("質問: …\n回答:" / "Question: …\nAnswer:"):
///   the full eval pipeline — method-A retrieval (top 2), the layer-1
///   gate, labelled context, generation, layer 2.
/// - bare text: treated as a question, wrapped in the QA template of
///   its detected language, then the full pipeline.
/// Layer 2 scope: when the request carries a "category" field the
/// eval scoping applies (network/fyx/json/refusal only); without one
/// the request is treated as factual QA and layer 2 always applies.
fn serve_qa_pipeline(
    idx: &rag::RagIndex,
    cfg: &ServeAbstainCfg,
    model_path: &str,
    tokenizer: &Tokenizer,
    prompt: &str,
    max_new: usize,
    category: Option<&str>,
    dev: &Device,
) -> Result<Option<ServeQaOutcome>> {
    let mut extras = serde_json::json!({
        "abstained": false, "abstain_reason": null,
        "rag_hits": null, "gate_features": null,
    });
    let full_prompt: String;
    let evidence: String;
    let lang: &'static str;
    if let Some(rest) = prompt.strip_prefix("参考情報:\n") {
        // Pre-built prompt: the caller already retrieved and gated.
        // Split off the trailing QA prompt (last occurrence) so the
        // context block can serve as layer-2 evidence.
        let mut split: Option<usize> = None;
        for m in ["\n\n質問: ", "\n\nQuestion: "] {
            if let Some(p) = rest.rfind(m) {
                if split.map(|bp| p > bp).unwrap_or(true) {
                    split = Some(p);
                }
            }
        }
        let (context, qa) = match split {
            Some(p) => (&rest[..p], &rest[p + 2..]),
            None => (rest, ""),
        };
        lang = if qa.is_empty() {
            "ja"
        } else {
            abstain::prompt_lang(qa)
        };
        let query = if qa.is_empty() {
            String::new()
        } else {
            rag::query_from_prompt_a(qa)
        };
        let mut ev = context.to_string();
        if !query.is_empty() {
            ev.push('\n');
            ev.push_str(&query);
        }
        evidence = ev;
        full_prompt = prompt.to_string();
    } else {
        let (qa_prompt, l) = if prompt.starts_with("質問: ") || prompt.starts_with("Question: ") {
            (prompt.to_string(), abstain::prompt_lang(prompt))
        } else {
            let q = prompt.trim();
            if q.is_empty() {
                return Ok(None);
            }
            let l = serve_detect_lang(q);
            let p = if l == "en" {
                format!("Question: {}\nAnswer:", q)
            } else {
                format!("質問: {}\n回答:", q)
            };
            (p, l)
        };
        lang = l;
        let query = rag::query_from_prompt_a(&qa_prompt);
        let hits: Vec<rag::RagHit> = idx
            .retrieve_scored(&query, rag::RagMethod::A)
            .into_iter()
            .take(2)
            .collect();
        let feats = abstain::gate_features(&hits);
        extras["rag_hits"] = serde_json::json!(hits
            .iter()
            .map(|h| serde_json::json!({
                "id": h.chunk.id, "source": h.chunk.source,
                "score": (h.score * 1000.0).round() / 1000.0,
                "coverage": (h.coverage * 1000.0).round() / 1000.0,
            }))
            .collect::<Vec<_>>());
        extras["gate_features"] = serde_json::json!({
            "n_hits": feats.n_hits,
            "top1_score": (feats.top1_score * 1000.0).round() / 1000.0,
            "top2_score": (feats.top2_score * 1000.0).round() / 1000.0,
            "ratio": if feats.ratio.is_infinite() { serde_json::json!(null) } else { serde_json::json!((feats.ratio * 1000.0).round() / 1000.0) },
            "coverage": (feats.coverage * 1000.0).round() / 1000.0,
        });
        if cfg.enabled {
            if let Some(reason) = abstain::layer1_gate(&feats, &cfg.thresholds(lang)) {
                extras["abstained"] = serde_json::json!(true);
                extras["abstain_reason"] = serde_json::json!(reason.code());
                return Ok(Some(ServeQaOutcome {
                    text: abstain::abstention_text(lang).to_string(),
                    prompt_tokens: 0,
                    gen_tokens: 0,
                    extras,
                }));
            }
        }
        full_prompt = rag::with_context_labeled(&qa_prompt, &hits);
        let mut ev = hits
            .iter()
            .map(|h| h.chunk.text.clone())
            .collect::<Vec<_>>()
            .join("\n");
        if !query.is_empty() {
            ev.push('\n');
            ev.push_str(&query);
        }
        evidence = ev;
    }
    let (mut text, pt, gt) = gguf_generate_fresh(model_path, tokenizer, &full_prompt, max_new, dev)?;
    if cfg.enabled && cfg.layer2_on {
        let in_scope = match category {
            Some(c) => cfg.layer2_cats.iter().any(|x| x == c),
            None => true,
        };
        if in_scope {
            if let Some(chk) = abstain::layer2_abstains(&text, &evidence) {
                extras["abstained"] = serde_json::json!(true);
                extras["abstain_reason"] =
                    serde_json::json!(abstain::AbstainReason::SpanNotGround.code());
                extras["raw_output"] = serde_json::json!(text);
                extras["layer2_ungrounded"] = serde_json::json!(chk.ungrounded);
                text = abstain::abstention_text(lang).to_string();
            }
        }
    }
    Ok(Some(ServeQaOutcome {
        text,
        prompt_tokens: pt,
        gen_tokens: gt,
        extras,
    }))
}

/// Minimal Ollama-compatible local inference server (see
/// FAP_LOCAL_PROVIDER_SPEC.md). Single-threaded by design: one model,
/// requests served sequentially; generation is greedy and bounded.
fn cmd_serve(args: &[String]) -> Result<()> {
    use std::io::{Read, Write};
    let a = parse_args(args);
    let port: u16 = get(&a, "port", "11434").parse()?;
    let model_path = get(&a, "model", "models/qwen3-0.6b-q4_k_m.gguf").to_string();
    let max_new_default: usize = get(&a, "max-new", "256").parse()?;
    let mem_mb: u64 = get(&a, "mem-limit-mb", "4096").parse()?;
    // QA pipeline (M3-2): --rag-index enables retrieval-grounded
    // serving; --abstain 1 adds the deterministic abstention layers
    // with the adopted per-language operating points (see
    // ServeAbstainCfg). Without --rag-index the server keeps its
    // original raw-generation behaviour, byte for byte.
    let rag_path = get(&a, "rag-index", "").to_string();
    let abstain_on = get(&a, "abstain", "0") == "1";
    if abstain_on && rag_path.is_empty() {
        anyhow::bail!("--abstain requires --rag-index (abstention is defined over retrieval evidence)");
    }
    let preset = get(&a, "abstain-preset", "recommended").to_string();
    let (mut ja_gate, mut en_gate) = match preset.as_str() {
        "recommended" => (
            abstain::GateThresholds { min_top1_score: 0.0, min_coverage: 0.0, min_ratio: 0.0 },
            abstain::GateThresholds { min_top1_score: 3.0, min_coverage: 0.0, min_ratio: 1.1 },
        ),
        "max-safe" => (
            abstain::GateThresholds { min_top1_score: 0.0, min_coverage: 0.4, min_ratio: 0.0 },
            abstain::GateThresholds { min_top1_score: 3.0, min_coverage: 0.0, min_ratio: 1.1 },
        ),
        other => anyhow::bail!("unknown abstain-preset {other} (recommended|max-safe)"),
    };
    let gate_override = |a: &std::collections::HashMap<String, String>, key: &str, cur: f64| -> f64 {
        get(a, key, "").parse().unwrap_or(cur)
    };
    ja_gate.min_top1_score = gate_override(&a, "gate-ja-score", ja_gate.min_top1_score);
    ja_gate.min_coverage = gate_override(&a, "gate-ja-coverage", ja_gate.min_coverage);
    ja_gate.min_ratio = gate_override(&a, "gate-ja-ratio", ja_gate.min_ratio);
    en_gate.min_top1_score = gate_override(&a, "gate-en-score", en_gate.min_top1_score);
    en_gate.min_coverage = gate_override(&a, "gate-en-coverage", en_gate.min_coverage);
    en_gate.min_ratio = gate_override(&a, "gate-en-ratio", en_gate.min_ratio);
    let abstain_cfg = ServeAbstainCfg {
        enabled: abstain_on,
        ja: ja_gate,
        en: en_gate,
        layer2_on: get(&a, "layer2", "1") == "1",
        layer2_cats: get(&a, "layer2-categories", "network,fyx,json,refusal")
            .split(',')
            .map(|s| s.trim().to_string())
            .collect(),
    };
    let rag_idx = if rag_path.is_empty() {
        None
    } else {
        Some(rag::RagIndex::load(&rag_path)?)
    };
    let guard = ResourceGuard::spawn(mem_mb, 30 * 24 * 3600);
    let dev = device();
    let tokenizer = Tokenizer::from_file("models/tokenizer.json").map_err(|e| anyhow::anyhow!("{e}"))?;
    // Fail fast if the model cannot be loaded; per-request generation
    // reloads it (the quantized model's KV cache is not resettable, so
    // requests stay stateless and independent).
    {
        let (_m, _eos) = load_gguf(&model_path, &dev)?;
    }
    let model_name = "fortyx-ai-qwen3-0.6b-q4_k_m";
    println!(
        "serve: model loaded ({}), listening on 127.0.0.1:{} rss={:.0} MB",
        model_path,
        port,
        guard.current_rss_mb()
    );
    if let Some(idx) = &rag_idx {
        println!(
            "serve: QA pipeline on (index={} chunks={}, abstain={} preset={} \
             ja_gate=({},{},{}) en_gate=({},{},{}) layer2={})",
            rag_path,
            idx.chunks.len(),
            abstain_cfg.enabled,
            preset,
            abstain_cfg.ja.min_top1_score,
            abstain_cfg.ja.min_coverage,
            abstain_cfg.ja.min_ratio,
            abstain_cfg.en.min_top1_score,
            abstain_cfg.en.min_coverage,
            abstain_cfg.en.min_ratio,
            abstain_cfg.layer2_on,
        );
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
        // Read request head.
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut head_end = 0usize;
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        head_end = p + 4;
                        break;
                    }
                }
                Err(_) => break,
            }
            if buf.len() > 1_000_000 {
                head_end = buf.len();
                break;
            }
        }
        if buf.is_empty() {
            continue;
        }
        if head_end == 0 {
            head_end = buf.len();
        }
        let head = String::from_utf8_lossy(&buf[..head_end.min(buf.len())]).to_string();
        let mut lines = head.lines();
        let request_line = lines.next().unwrap_or("").to_string();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let content_len: usize = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let mut body: Vec<u8> = buf[head_end.min(buf.len())..].to_vec();
        while body.len() < content_len {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
        body.truncate(content_len);

        let (status, payload) = (|| -> (u16, serde_json::Value) {
            if method == "GET" && path == "/api/tags" {
                return (
                    200,
                    serde_json::json!({"models": [{
                        "name": model_name, "model": model_name,
                        "details": {"family": "qwen3", "parameter_size": "0.6B", "quantization_level": "Q4_K_M"}
                    }]}),
                );
            }
            if method == "GET" && path == "/api/version" {
                return (200, serde_json::json!({"version": "fortyx-ai-app-m2"}));
            }
            if method == "POST" && (path == "/api/generate" || path == "/api/chat") {
                let req: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                let prompt = if path == "/api/generate" {
                    req["prompt"].as_str().unwrap_or("").to_string()
                } else {
                    // Concatenate message contents; the local model is a
                    // base/completion model, so no chat template is applied.
                    req["messages"]
                        .as_array()
                        .map(|ms| {
                            ms.iter()
                                .filter_map(|m| m["content"].as_str())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                        .unwrap_or_default()
                };
                let max_new = req["options"]["num_predict"]
                    .as_u64()
                    .map(|v| v as usize)
                    .unwrap_or(max_new_default)
                    .min(1024);
                // Optional caller-declared item category (eval
                // harness / FAP): scopes layer 2 exactly as in
                // cmd_eval. Absent = factual QA, layer 2 applies.
                let category = req["category"].as_str().map(|s| s.to_string());
                let t0 = Instant::now();
                let outcome: Result<
                    (String, usize, usize, Option<serde_json::Value>),
                    String,
                > = match &rag_idx {
                    Some(idx) => match serve_qa_pipeline(
                        idx,
                        &abstain_cfg,
                        &model_path,
                        &tokenizer,
                        &prompt,
                        max_new,
                        category.as_deref(),
                        &dev,
                    ) {
                        Ok(Some(out)) => Ok((
                            out.text,
                            out.prompt_tokens,
                            out.gen_tokens,
                            Some(out.extras),
                        )),
                        Ok(None) => gguf_generate_fresh(
                            &model_path,
                            &tokenizer,
                            &prompt,
                            max_new,
                            &dev,
                        )
                        .map(|(t, pt, gt)| (t, pt, gt, None))
                        .map_err(|e| format!("{e}")),
                        Err(e) => Err(format!("{e}")),
                    },
                    None => gguf_generate_fresh(&model_path, &tokenizer, &prompt, max_new, &dev)
                        .map(|(t, pt, gt)| (t, pt, gt, None))
                        .map_err(|e| format!("{e}")),
                };
                match outcome {
                    Ok((text, pt, gt, extras)) => {
                        let dur = t0.elapsed().as_nanos() as u64;
                        let mut payload = if path == "/api/generate" {
                            serde_json::json!({
                                "model": model_name, "response": text, "done": true,
                                "prompt_eval_count": pt, "eval_count": gt,
                                "total_duration": dur,
                            })
                        } else {
                            serde_json::json!({
                                "model": model_name,
                                "message": {"role": "assistant", "content": text},
                                "done": true,
                                "prompt_eval_count": pt, "eval_count": gt,
                                "total_duration": dur,
                            })
                        };
                        if let Some(ex) = extras {
                            if let (Some(obj), Some(exo)) =
                                (payload.as_object_mut(), ex.as_object())
                            {
                                for (k, v) in exo {
                                    obj.insert(k.clone(), v.clone());
                                }
                            }
                        }
                        return (200, payload);
                    }
                    Err(e) => return (500, serde_json::json!({"error": e})),
                }
            }
            (404, serde_json::json!({"error": "not found"}))
        })();
        let body_s = payload.to_string();
        let resp = format!(
            "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            status,
            if status == 200 { "OK" } else { "Error" },
            body_s.len(),
            body_s
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }
    Ok(())
}

fn main() -> Result<()> {
    guard::limit_threads(2);
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("infer") => cmd_infer(&args[2..]),
        Some("train-lora") => cmd_train(&args[2..]),
        Some("probe") => cmd_probe(&args[2..]),
        Some("merge") => cmd_merge(&args[2..]),
        Some("eval") => cmd_eval(&args[2..]),
        Some("rag-eval") => cmd_rag_eval(&args[2..]),
        Some("rag-embed") => cmd_rag_embed(&args[2..]),
        Some("serve") => cmd_serve(&args[2..]),
        Some("tokenizer-check") => cmd_tokenizer_check(&args[2..]),
        Some("memprobe") => cmd_memprobe(&args[2..]),
        Some("stepprobe") => cmd_stepprobe(&args[2..]),
        _ => {
            eprintln!("usage: fortyx-ai-app <infer|train-lora|tokenizer-check> [options]");
            std::process::exit(2);
        }
    }
}
