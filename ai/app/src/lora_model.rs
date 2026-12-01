//! Qwen3 (non-quantized) with LoRA adapters, for the applied-track training
//! smoke test.
//!
//! Weight-format boundary (important, stated honestly):
//! - The GGUF Q4_K_M file is an *inference-only* artifact. Quantized weights
//!   have no gradient path, so nothing is trained "in Q4".
//! - Training here loads the *same base model* from its BF16 safetensors
//!   release and upcasts the weights once, at load time, to F32 master
//!   weights (frozen; no optimizer state is kept for them). An earlier
//!   version stored BF16 and cast per layer inside the forward; candle's
//!   autograd graph retains every cast as a matmul input, which peaked
//!   higher (~4.4 GB for one forward) than simply holding F32 masters
//!   (~2.4 GB), so the load-time upcast is both simpler and lighter.
//! - Only the LoRA A/B matrices are trainable; they (and the AdamW state)
//!   are F32. Adapters are saved as F32 safetensors.
//! - Applying a trained adapter to the Q4 GGUF for inference would require
//!   merge + re-quantization; that is future work, not done in milestone 1.

use anyhow::{Context, Result};
use candle_core::{DType, Device, IndexOp, Tensor, Var, D};
use candle_nn::VarMap;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
pub struct Qwen3Config {
    pub hidden_size: usize,
    pub intermediate_size: usize,
    pub num_hidden_layers: usize,
    pub num_attention_heads: usize,
    pub num_key_value_heads: usize,
    pub head_dim: usize,
    pub vocab_size: usize,
    pub rms_norm_eps: f64,
    pub rope_theta: f64,
    #[serde(default)]
    pub tie_word_embeddings: bool,
}

fn rms_norm(x: &Tensor, w: &Tensor, eps: f64) -> candle_core::Result<Tensor> {
    let ms = x.sqr()?.mean_keepdim(D::Minus1)?;
    let denom = (ms + eps)?.sqrt()?;
    let xn = x.broadcast_div(&denom)?;
    xn.broadcast_mul(w)
}

/// A frozen base linear plus an optional LoRA adapter (A: rank×in, B: out×rank).
pub struct LoraLinear {
    /// Frozen base weight, stored BF16 and pre-transposed as (in, out)
    /// (milestone 2 memory work: the M1 design upcast every weight to an
    /// F32 master at load, ~2.46 GB RSS before any training state. BF16
    /// storage is lossless here — the masters were themselves upcast from
    /// the BF16 release — and each forward casts only the weights of the
    /// block currently executing, transiently. The cast result is exact:
    /// BF16 values are representable in F32, so forward/backward math is
    /// bit-identical to the M1 F32-master design.)
    w_t: Tensor,
    a: Option<Var>,
    b: Option<Var>,
    scale: f64,
}

impl LoraLinear {
    /// `w_bf16` is the (out, in) BF16 weight as released.
    pub fn new(w_bf16: Tensor) -> candle_core::Result<Self> {
        let w_t = w_bf16.t()?.contiguous()?;
        Ok(Self {
            w_t,
            a: None,
            b: None,
            scale: 0.0,
        })
    }

    /// With `grad = false` the LoRA matrices are detached first, so no
    /// autograd graph is built: candle otherwise retains every intermediate
    /// until the output is dropped. Inference/eval must use the no-grad
    /// path; only training steps need the graph.
    fn forward(&self, x: &Tensor, grad: bool) -> candle_core::Result<Tensor> {
        let w = self.w_t.to_dtype(DType::F32)?;
        let mut y = x.matmul(&w)?;
        if let (Some(a), Some(b)) = (&self.a, &self.b) {
            let (a, b) = if grad {
                (a.as_tensor().clone(), b.as_tensor().clone())
            } else {
                (a.as_tensor().detach(), b.as_tensor().detach())
            };
            let h = x.matmul(&a.t()?)?;
            let delta = h.matmul(&b.t()?)?;
            y = (y + (delta * self.scale)?)?;
        }
        Ok(y)
    }

    /// Merged weight (out, in) in F32: W + scale * B@A (just W when no
    /// adapter). Used by the merge path (milestone 2 item 8).
    pub fn merged_weight(&self) -> candle_core::Result<Tensor> {
        let w = self.w_t.to_dtype(DType::F32)?.t()?.contiguous()?; // (out, in)
        if let (Some(a), Some(b)) = (&self.a, &self.b) {
            let delta = b
                .as_tensor()
                .matmul(a.as_tensor())?
                .affine(self.scale, 0.0)?;
            return Ok((w + delta)?);
        }
        Ok(w)
    }
}

pub struct Block {
    q: LoraLinear,
    k: LoraLinear,
    v: LoraLinear,
    o: LoraLinear,
    gate: LoraLinear,
    up: LoraLinear,
    down: LoraLinear,
    q_norm_w: Tensor,
    k_norm_w: Tensor,
    in_norm_w: Tensor,
    post_norm_w: Tensor,
}

pub struct LoraQwen3 {
    pub cfg: Qwen3Config,
    embed: Tensor, // (vocab, hidden) F32 master, also used as lm_head (tied)
    blocks: Vec<Block>,
    final_norm_w: Tensor,
    rope_cos: Tensor, // (max_seq, head_dim) F32
    rope_sin: Tensor,
    rope_cache: std::cell::RefCell<HashMap<usize, (Tensor, Tensor)>>,
    mask_cache: std::cell::RefCell<HashMap<usize, Tensor>>,
    device: Device,
}

pub struct LoraSpec {
    pub rank: usize,
    pub alpha: f64,
    /// Seed for the deterministic LoRA A initialization (milestone 2:
    /// M1 used candle's unseeded RNG, which made runs differ run-to-run;
    /// the hyperparameter grid needs reproducible inits).
    pub seed: u64,
}

/// Deterministic pseudo-normal values (LCG + Box-Muller), std `std`.
/// Used only for LoRA A initialization so that training runs are
/// reproducible across processes and comparable across configurations.
fn det_normal(rows: usize, cols: usize, std: f32, seed: u64, device: &Device) -> Result<Tensor> {
    let mut state = seed
        ^ ((rows as u64) << 32)
        ^ (cols as u64)
        ^ 0x9E3779B97F4A7C15;
    let mut next_u = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((state >> 11) as f64) / ((1u64 << 53) as f64)
    };
    let n = rows * cols;
    let mut vals = Vec::with_capacity(n);
    while vals.len() < n {
        let u1 = next_u().max(1e-12);
        let u2 = next_u();
        let r = (-2.0 * u1.ln()).sqrt();
        let t = 2.0 * std::f64::consts::PI * u2;
        vals.push((r * t.cos()) as f32 * std);
        if vals.len() < n {
            vals.push((r * t.sin()) as f32 * std);
        }
    }
    Ok(Tensor::from_vec(vals, (rows, cols), device)?)
}

fn fnv1a(s: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

impl LoraQwen3 {
    /// Load frozen BF16 weights from the HF safetensors release.
    /// If `lora` is Some, LoRA A/B Vars are created (A ~ N(0, 0.01), B = 0, so
    /// the adapted model initially computes exactly the base model) and
    /// registered in `varmap` under stable names for save/load.
    pub fn load(
        safetensors_path: &str,
        cfg: Qwen3Config,
        device: &Device,
        lora: Option<&LoraSpec>,
        varmap: Option<&VarMap>,
        max_seq: usize,
    ) -> Result<Self> {
        let st = unsafe {
            candle_core::safetensors::MmapedSafetensors::multi(&[safetensors_path])?
        };
        let load = |name: &str| -> Result<Tensor> {
            st.load(name, device)
                .with_context(|| format!("missing tensor {name}"))?
                .to_dtype(DType::F32)
                .with_context(|| format!("upcast {name}"))
        };
        // Block linear weights stay in their released BF16 dtype (see
        // LoraLinear::w_t). Norms and the embedding keep F32 masters: the
        // embedding participates in the head matmul every step, and keeping
        // it F32 avoids a 0.62 GB transient cast (plus its gradient) in the
        // head segment of every training step.
        let load_bf16 = |name: &str| -> Result<Tensor> {
            st.load(name, device)
                .with_context(|| format!("missing tensor {name}"))
        };
        let embed = load("model.embed_tokens.weight")?;

        let mut make_linear = |w: Tensor, name: &str| -> Result<LoraLinear> {
            let mut lin = LoraLinear::new(w)?;
            if let (Some(spec), Some(vm)) = (lora, varmap) {
                let (inp, out) = lin.w_t.dims2()?;
                let a = Var::from_tensor(&det_normal(
                    spec.rank,
                    inp,
                    0.01,
                    spec.seed ^ fnv1a(name),
                    device,
                )?)?;
                let b = Var::zeros((out, spec.rank), DType::F32, device)?;
                {
                    let mut data = vm.data().lock().unwrap();
                    data.insert(format!("{name}.a"), a.clone());
                    data.insert(format!("{name}.b"), b.clone());
                }
                lin.a = Some(a);
                lin.b = Some(b);
                lin.scale = spec.alpha / spec.rank as f64;
            }
            Ok(lin)
        };

        let mut blocks = Vec::with_capacity(cfg.num_hidden_layers);
        for i in 0..cfg.num_hidden_layers {
            let p = format!("model.layers.{i}");
            let lp = format!("l{i}");
            blocks.push(Block {
                q: make_linear(load_bf16(&format!("{p}.self_attn.q_proj.weight"))?, &format!("{lp}.q"))?,
                k: make_linear(load_bf16(&format!("{p}.self_attn.k_proj.weight"))?, &format!("{lp}.k"))?,
                v: make_linear(load_bf16(&format!("{p}.self_attn.v_proj.weight"))?, &format!("{lp}.v"))?,
                o: make_linear(load_bf16(&format!("{p}.self_attn.o_proj.weight"))?, &format!("{lp}.o"))?,
                gate: make_linear(load_bf16(&format!("{p}.mlp.gate_proj.weight"))?, &format!("{lp}.gate"))?,
                up: make_linear(load_bf16(&format!("{p}.mlp.up_proj.weight"))?, &format!("{lp}.up"))?,
                down: make_linear(load_bf16(&format!("{p}.mlp.down_proj.weight"))?, &format!("{lp}.down"))?,
                q_norm_w: load(&format!("{p}.self_attn.q_norm.weight"))?,
                k_norm_w: load(&format!("{p}.self_attn.k_norm.weight"))?,
                in_norm_w: load(&format!("{p}.input_layernorm.weight"))?,
                post_norm_w: load(&format!("{p}.post_attention_layernorm.weight"))?,
            });
        }
        let final_norm_w = load("model.norm.weight")?;

        // RoPE tables (HF rotate_half convention).
        let half = cfg.head_dim / 2;
        let mut cos = vec![0f32; max_seq * cfg.head_dim];
        let mut sin = vec![0f32; max_seq * cfg.head_dim];
        for pos in 0..max_seq {
            for j in 0..half {
                let freq = (cfg.rope_theta as f32)
                    .powf(-((2 * j) as f32) / cfg.head_dim as f32);
                let ang = pos as f32 * freq;
                cos[pos * cfg.head_dim + j] = ang.cos();
                cos[pos * cfg.head_dim + j + half] = ang.cos();
                sin[pos * cfg.head_dim + j] = ang.sin();
                sin[pos * cfg.head_dim + j + half] = ang.sin();
            }
        }
        let rope_cos = Tensor::from_vec(cos, (max_seq, cfg.head_dim), device)?;
        let rope_sin = Tensor::from_vec(sin, (max_seq, cfg.head_dim), device)?;

        Ok(Self {
            cfg,
            embed,
            blocks,
            final_norm_w,
            rope_cos,
            rope_sin,
            rope_cache: std::cell::RefCell::new(HashMap::new()),
            mask_cache: std::cell::RefCell::new(HashMap::new()),
            device: device.clone(),
        })
    }

    fn causal_mask(&self, seq: usize) -> candle_core::Result<Tensor> {
        if let Some(m) = self.mask_cache.borrow().get(&seq) {
            return Ok(m.clone());
        }
        let mut v = vec![0f32; seq * seq];
        for i in 0..seq {
            for j in (i + 1)..seq {
                v[i * seq + j] = f32::NEG_INFINITY;
            }
        }
        let m = Tensor::from_vec(v, (seq, seq), &self.device)?;
        self.mask_cache.borrow_mut().insert(seq, m.clone());
        Ok(m)
    }

    fn rope_pair(&self, seq: usize) -> candle_core::Result<(Tensor, Tensor)> {
        if let Some(p) = self.rope_cache.borrow().get(&seq) {
            return Ok(p.clone());
        }
        let cos = self.rope_cos.narrow(0, 0, seq)?.unsqueeze(0)?; // (1, seq, hd)
        let sin = self.rope_sin.narrow(0, 0, seq)?.unsqueeze(0)?;
        self.rope_cache
            .borrow_mut()
            .insert(seq, (cos.clone(), sin.clone()));
        Ok((cos, sin))
    }

    fn apply_rope(&self, x: &Tensor, seq: usize) -> candle_core::Result<Tensor> {
        // x: (heads, seq, head_dim)
        let hd = self.cfg.head_dim;
        let half = hd / 2;
        let (cos, sin) = self.rope_pair(seq)?;
        let x1 = x.narrow(2, 0, half)?;
        let x2 = x.narrow(2, half, half)?;
        let rot = Tensor::cat(&[&x2.neg()?, &x1], 2)?;
        Ok((x.broadcast_mul(&cos)? + rot.broadcast_mul(&sin)?)?)
    }

    /// Full forward over `input_ids` (training path, autograd graph built);
    /// returns logits (seq, vocab) in F32.
    pub fn forward(&self, input_ids: &[u32]) -> candle_core::Result<Tensor> {
        self.forward_impl(input_ids, true)
    }

    /// No-grad forward for evaluation and generation (see LoraLinear::forward
    /// for why this matters for memory).
    pub fn forward_infer(&self, input_ids: &[u32]) -> candle_core::Result<Tensor> {
        self.forward_impl(input_ids, false)
    }

    fn forward_impl(&self, input_ids: &[u32], grad: bool) -> candle_core::Result<Tensor> {
        let ids = Tensor::new(input_ids, &self.device)?;
        let mut x = self.embed.index_select(&ids, 0)?; // (seq, hidden), F32
        for i in 0..self.blocks.len() {
            x = self.block_forward(i, &x, grad)?;
        }
        self.head(&x)
    }

    /// One transformer block (attention + MLP, pre-norm, residual).
    pub fn block_forward(
        &self,
        idx: usize,
        x: &Tensor,
        grad: bool,
    ) -> candle_core::Result<Tensor> {
        let cfg = &self.cfg;
        let block = &self.blocks[idx];
        let seq = x.dim(0)?;
        let mask = self.causal_mask(seq)?;
        let scale = (cfg.head_dim as f64).sqrt().recip();
        let rep = cfg.num_attention_heads / cfg.num_key_value_heads;
        // --- attention ---
        let residual = x.clone();
        let h = rms_norm(x, &block.in_norm_w, cfg.rms_norm_eps)?;
        let attn = self.forward_attn(block, &h, seq, scale, rep, &mask, grad)?;
        let x = (residual + attn)?;
        // --- MLP ---
        let residual = x.clone();
        let h = rms_norm(&x, &block.post_norm_w, cfg.rms_norm_eps)?;
        let gate = block.gate.forward(&h, grad)?;
        let up = block.up.forward(&h, grad)?;
        let act = (candle_nn::ops::silu(&gate)? * up)?;
        let down = block.down.forward(&act, grad)?;
        Ok((residual + down)?)
    }

    /// Final RMSNorm + lm_head (tied embedding, F32 master).
    pub fn head(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let x = rms_norm(x, &self.final_norm_w, self.cfg.rms_norm_eps)?;
        x.matmul(&self.embed.t()?)
    }

    /// No-grad forward that returns every block-boundary activation
    /// [x0 = embedding output, x1, ..., xN]. Used by the gradient-
    /// checkpointed training step: boundaries are cheap (28 x seq x hidden),
    /// while each block's autograd graph is rebuilt and discarded one block
    /// at a time during the backward sweep.
    pub fn boundaries(&self, input_ids: &[u32]) -> candle_core::Result<Vec<Tensor>> {
        let ids = Tensor::new(input_ids, &self.device)?;
        let mut x = self.embed.index_select(&ids, 0)?;
        let mut out = Vec::with_capacity(self.blocks.len() + 1);
        out.push(x.clone());
        for i in 0..self.blocks.len() {
            x = self.block_forward(i, &x, false)?;
            out.push(x.clone());
        }
        Ok(out)
    }

    /// No-grad forward returning the final hidden states (after the final
    /// RMSNorm, before the tied lm_head): (seq, hidden) F32. Used for
    /// method-B retrieval embeddings (design §1.3: mean pooling of the
    /// base model's own final hidden states).
    pub fn hidden(&self, input_ids: &[u32]) -> candle_core::Result<Tensor> {
        let ids = Tensor::new(input_ids, &self.device)?;
        let mut x = self.embed.index_select(&ids, 0)?;
        for i in 0..self.blocks.len() {
            x = self.block_forward(i, &x, false)?;
        }
        rms_norm(&x, &self.final_norm_w, self.cfg.rms_norm_eps)
    }

    /// Full merged model as HF-named F32 tensors (milestone 2 item 8):
    /// every block linear becomes W + scale * B@A computed in F32;
    /// embedding and norms are the frozen masters. Saved as F32
    /// safetensors; the GGUF writer rounds 2D weights to BF16
    /// (round-to-nearest-even), matching the official conversion path.
    pub fn merged_state_dict(&self) -> Result<Vec<(String, Tensor)>> {
        let mut out: Vec<(String, Tensor)> = Vec::new();
        // The merged tensors derive from Var operations, so their op
        // graphs retain every intermediate (F32 weight copies, B@A
        // deltas, sums) for as long as the result is alive — keeping
        // all 196 linears' graphs alive at once OOM-killed this
        // function at ~5.9 GB RSS. Materialize each result into a
        // fresh, graph-free F32 tensor before pushing it. (Despite the
        // closure's name, the tensors stay F32 in the saved file; the
        // BF16 rounding happens in the GGUF writer, IEEE RNE in both
        // places.)
        let bf16 = |t: &Tensor| -> candle_core::Result<Tensor> {
            let flat = t.flatten_all()?.to_vec1::<f32>()?;
            Tensor::from_vec(flat, t.shape().clone(), t.device())
        };
        out.push((
            "model.embed_tokens.weight".to_string(),
            bf16(&self.embed)?,
        ));
        for (i, b) in self.blocks.iter().enumerate() {
            let p = format!("model.layers.{i}");
            for (name, lin) in [
                ("self_attn.q_proj.weight", &b.q),
                ("self_attn.k_proj.weight", &b.k),
                ("self_attn.v_proj.weight", &b.v),
                ("self_attn.o_proj.weight", &b.o),
                ("mlp.gate_proj.weight", &b.gate),
                ("mlp.up_proj.weight", &b.up),
                ("mlp.down_proj.weight", &b.down),
            ] {
                out.push((format!("{p}.{name}"), bf16(&lin.merged_weight()?)?));
            }
            for (name, w) in [
                ("self_attn.q_norm.weight", &b.q_norm_w),
                ("self_attn.k_norm.weight", &b.k_norm_w),
                ("input_layernorm.weight", &b.in_norm_w),
                ("post_attention_layernorm.weight", &b.post_norm_w),
            ] {
                out.push((format!("{p}.{name}"), bf16(w)?));
            }
        }
        out.push(("model.norm.weight".to_string(), bf16(&self.final_norm_w)?));
        Ok(out)
    }

    fn forward_attn(
        &self,
        block: &Block,
        h: &Tensor,
        seq: usize,
        scale: f64,
        rep: usize,
        mask: &Tensor,
        grad: bool,
    ) -> candle_core::Result<Tensor> {
        let cfg = &self.cfg;
        let q = block.q.forward(h, grad)?;
        let k = block.k.forward(h, grad)?;
        let v = block.v.forward(h, grad)?;
        // (seq, heads*hd) -> (seq, heads, hd) -> norm on hd -> (heads, seq, hd)
        let q = q.reshape((seq, cfg.num_attention_heads, cfg.head_dim))?;
        let q = rms_norm(&q, &block.q_norm_w, cfg.rms_norm_eps)?.transpose(0, 1)?;
        let k = k.reshape((seq, cfg.num_key_value_heads, cfg.head_dim))?;
        let k = rms_norm(&k, &block.k_norm_w, cfg.rms_norm_eps)?.transpose(0, 1)?;
        let v = v
            .reshape((seq, cfg.num_key_value_heads, cfg.head_dim))?
            .transpose(0, 1)?; // (kv_heads, seq, hd)
        let q = self.apply_rope(&q, seq)?;
        let k = self.apply_rope(&k, seq)?;
        // Expand KV heads: (kv, seq, hd) -> (kv, 1, seq, hd) -> bcast -> (heads, seq, hd)
        let expand = |t: &Tensor| -> candle_core::Result<Tensor> {
            if rep == 1 {
                return Ok(t.clone());
            }
            t.unsqueeze(1)?
                .broadcast_as((cfg.num_key_value_heads, rep, seq, cfg.head_dim))?
                .reshape((cfg.num_attention_heads, seq, cfg.head_dim))
        };
        let k = expand(&k)?;
        let v = expand(&v)?;
        let scores = (q.matmul(&k.transpose(1, 2)?)? * scale)?;
        let scores = scores.broadcast_add(&mask.unsqueeze(0)?)?;
        let probs = candle_nn::ops::softmax(&scores, 2)?;
        let out = probs.matmul(&v)?; // (heads, seq, hd)
        let out = out
            .transpose(0, 1)?
            .reshape((seq, cfg.num_attention_heads * cfg.head_dim))?;
        block.o.forward(&out, grad)
    }
}

/// Mean next-token cross-entropy over non-overlapping (seq_len+1) windows.
/// Returns (mean loss, number of predicted tokens).
pub fn eval_loss(model: &LoraQwen3, tokens: &[u32], seq_len: usize) -> Result<(f64, usize)> {
    let win = seq_len + 1;
    let n_win = tokens.len() / win;
    if n_win == 0 {
        anyhow::bail!("token stream too short for seq_len {seq_len}");
    }
    let mut total = 0f64;
    let mut count = 0usize;
    for w in 0..n_win {
        let chunk = &tokens[w * win..(w + 1) * win];
        let input = &chunk[..seq_len];
        let target = &chunk[1..];
        let logits = model.forward_infer(input)?;
        let tgt = Tensor::new(target, logits.device())?;
        let loss = candle_nn::loss::cross_entropy(&logits, &tgt)?;
        total += loss.to_scalar::<f32>()? as f64 * seq_len as f64;
        count += seq_len;
    }
    Ok((total / count as f64, count))
}

/// Greedy (argmax) generation with the LoRA model by full recompute.
pub fn generate_greedy(
    model: &LoraQwen3,
    prompt_ids: &[u32],
    max_new: usize,
    eos_ids: &[u32],
    guard: &crate::guard::ResourceGuard,
) -> Result<Vec<u32>> {
    let mut ids = prompt_ids.to_vec();
    let mut out = Vec::new();
    for _ in 0..max_new {
        guard.check()?;
        let logits = model.forward_infer(&ids)?;
        let last = logits.i(ids.len() - 1)?;
        let next = last.argmax(0)?.to_scalar::<u32>()?;
        out.push(next);
        if eos_ids.contains(&next) {
            break;
        }
        ids.push(next);
    }
    Ok(out)
}

/// Sum of all adapter tensors in a VarMap (restore-continuity checksum).
pub fn adapter_checksum(varmap: &VarMap) -> Result<f64> {
    let data = varmap.data().lock().unwrap();
    let mut sum = 0f64;
    for (_name, var) in data.iter() {
        sum += var.as_tensor().sum_all()?.to_scalar::<f32>()? as f64;
    }
    Ok(sum)
}
