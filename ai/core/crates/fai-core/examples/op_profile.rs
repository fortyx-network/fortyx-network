//! Op-level profile of the training step at the Milestone-1 model shapes
//! (vocab 1024, d_model 320, n_head 8, n_layer 8, d_ff 1280, seq 128).
//!
//! Times forward+backward of single-op graphs at the real shapes, plus a
//! full model forward+backward on one window, and derives an estimated
//! per-step share for each op family (batch = 4 windows per step).
//!
//! Run: cargo run --release --example op_profile

use fai_core::graph::Graph;
use fai_core::model::Transformer;
use fai_core::rng::Rng;
use fai_core::spec::ModelConfig;
use std::time::Instant;

fn bench<F: FnMut(&mut Graph) -> usize>(_name: &str, mut build: F, reps: usize) -> f64 {
    // Warmup.
    {
        let mut g = Graph::new();
        let loss = build(&mut g);
        g.backward(loss);
    }
    let t0 = Instant::now();
    for _ in 0..reps {
        let mut g = Graph::new();
        let loss = build(&mut g);
        g.backward(loss);
        std::hint::black_box(g.value(loss)[0]);
    }
    t0.elapsed().as_secs_f64() * 1e6 / reps as f64 // µs per rep
}

fn leaf(g: &mut Graph, rng: &mut Rng, rows: usize, cols: usize, std: f32) -> usize {
    g.leaf(rng.normal_vec(rows * cols, std), (rows, cols))
}

fn main() {
    let (t, d, ff, v) = (128usize, 320usize, 1280usize, 1024usize);
    let dh = d / 8;
    let mut rng = Rng::new(5);
    // Pre-generate leaf data so leaf creation is not timed.
    let x = rng.normal_vec(t * d, 0.5);
    let w_dd = rng.normal_vec(d * d, 0.05);
    let w_df = rng.normal_vec(d * ff, 0.05);
    let w_fd = rng.normal_vec(ff * d, 0.05);
    let emb = rng.normal_vec(v * d, 0.05);
    let h = rng.normal_vec(t * ff, 0.5);
    let q = rng.normal_vec(t * dh, 0.5);
    let attn = rng.normal_vec(t * t, 0.5);
    let gamma = vec![1.0f32; d];
    let beta = vec![0.0f32; d];
    let targets: Vec<usize> = (0..t).map(|i| (i * 37) % v).collect();
    let targets_d: Vec<usize> = (0..t).map(|i| (i * 37) % d).collect();
    let targets_ff: Vec<usize> = (0..t).map(|i| (i * 37) % ff).collect();
    let targets_t: Vec<usize> = (0..t).map(|i| (i * 37) % t).collect();
    let targets_dh: Vec<usize> = (0..t).map(|i| (i * 37) % dh).collect();
    let idx: Vec<usize> = (0..t).map(|i| (i * 13) % v).collect();

    let reps = 30;
    println!("op profile at M1 shapes (fwd+bwd, µs per call, {reps} reps)");
    let mut rows: Vec<(&str, f64, usize)> = Vec::new(); // name, µs, count per step

    let us = bench("matmul (128x320)@(320x320)", |g| {
        let a = g.leaf(x.clone(), (t, d));
        let w = g.leaf(w_dd.clone(), (d, d));
        let y = g.matmul(a, w);
        g.cross_entropy(y, &targets_d)
    }, reps);
    rows.push(("matmul d->d (q/k/v/o proj)", us, 4 * 4 * 8)); // batch4 * 4 proj * 8 layers

    let us = bench("matmul (128x320)@(320x1280)", |g| {
        let a = g.leaf(x.clone(), (t, d));
        let w = g.leaf(w_df.clone(), (d, ff));
        let y = g.matmul(a, w);
        g.cross_entropy(y, &targets_ff)
    }, reps);
    rows.push(("matmul d->ff (mlp w1)", us, 4 * 8));

    let us = bench("matmul (128x1280)@(1280x320)", |g| {
        let a = g.leaf(h.clone(), (t, ff));
        let w = g.leaf(w_fd.clone(), (ff, d));
        let y = g.matmul(a, w);
        g.cross_entropy(y, &targets_d)
    }, reps);
    rows.push(("matmul ff->d (mlp w2)", us, 4 * 8));

    let us = bench("matmul_transb head (128x320)x(1024x320)", |g| {
        let a = g.leaf(x.clone(), (t, d));
        let w = g.leaf(emb.clone(), (v, d));
        let y = g.matmul_transb(a, w);
        g.cross_entropy(y, &targets)
    }, reps);
    rows.push(("matmul_transb LM head", us, 4));

    let us = bench("matmul_transb scores (128x40)x(128x40)", |g| {
        let a = g.leaf(q.clone(), (t, dh));
        let y = g.matmul_transb(a, a);
        let y = g.scale(y, 0.158);
        g.cross_entropy(y, &targets_t)
    }, reps);
    rows.push(("attn scores (per head)", us, 4 * 8 * 8));

    let us = bench("matmul attn@v (128x128)@(128x40)", |g| {
        let a = g.leaf(attn.clone(), (t, t));
        let vv = g.leaf(q.clone(), (t, dh));
        let y = g.matmul(a, vv);
        g.cross_entropy(y, &targets_dh)
    }, reps);
    rows.push(("attn@v (per head)", us, 4 * 8 * 8));

    let us = bench("layernorm (128x320)", |g| {
        let a = g.leaf(x.clone(), (t, d));
        let gm = g.leaf(gamma.clone(), (1, d));
        let bt = g.leaf(beta.clone(), (1, d));
        let y = g.layernorm(a, gm, bt, 1e-5);
        g.cross_entropy(y, &targets_d)
    }, reps);
    rows.push(("layernorm", us, 4 * (8 * 2 + 1)));

    let us = bench("softmax_rows (128x128)", |g| {
        let a = g.leaf(attn.clone(), (t, t));
        let y = g.softmax_rows(a);
        g.cross_entropy(y, &targets_t)
    }, reps);
    rows.push(("softmax (per head)", us, 4 * 8 * 8));

    let us = bench("gelu (128x1280)", |g| {
        let a = g.leaf(h.clone(), (t, ff));
        let y = g.gelu(a);
        g.cross_entropy(y, &targets_ff)
    }, reps);
    rows.push(("gelu", us, 4 * 8));

    let us = bench("embedding (1024x320, 128 idx)", |g| {
        let w = g.leaf(emb.clone(), (v, d));
        let y = g.embedding(w, &idx);
        g.cross_entropy(y, &targets_d)
    }, reps);
    rows.push(("embedding", us, 4 * 2));

    let us = bench("cross_entropy (128x1024)", |g| {
        let a = g.leaf(rng.normal_vec(t * v, 0.5), (t, v));
        g.cross_entropy(a, &targets)
    }, 10);
    rows.push(("cross_entropy (final)", us, 4));

    let mut est_total = 0.0f64;
    for (name, us, count) in &rows {
        let share = us * *count as f64;
        est_total += share;
        println!("  {name:<34} {us:>10.1} µs x {count:<4} = {:>9.1} µs/step", share);
    }
    println!("  estimated op-sum per step: {:.1} ms (excludes add/mul/scale, graph mgmt, optimizer)", est_total / 1000.0);

    // Full model forward+backward on one window.
    let cfg = ModelConfig {
        vocab_size: v,
        d_model: d,
        n_head: 8,
        n_layer: 8,
        d_ff: ff,
        max_seq_len: 128,
        init_std: 0.02,
    };
    let mut mrng = Rng::new(1234);
    let model = Transformer::new(cfg, &mut mrng);
    let window: Vec<usize> = (0..129).map(|i| (i * 31 + 7) % v).collect();
    let us = bench("full window fwd+bwd", |g| model.loss_on(g, &window), 5);
    println!("full model fwd+bwd per window: {:.1} µs -> per step (x4): {:.2} s", us, us * 4.0 / 1e6);
    let _ = leaf;
}
