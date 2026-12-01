//! Transformer language model built on the autodiff graph.
//!
//! Parameters live OUTSIDE the graph (in `Transformer::params`); each
//! forward pass injects them as graph leaves, so the optimizer and the
//! checkpoint code never depend on graph internals. The LM head is
//! weight-tied to the token embedding.

use crate::graph::Graph;
use crate::rng::Rng;
use crate::spec::ModelConfig;

#[derive(Clone, Debug)]
pub struct Param {
    pub name: String,
    pub shape: (usize, usize),
    pub data: Vec<f32>,
    pub weight_decay: bool,
}

pub struct Transformer {
    pub cfg: ModelConfig,
    pub params: Vec<Param>,
}

fn push_param(
    params: &mut Vec<Param>,
    name: String,
    shape: (usize, usize),
    data: Vec<f32>,
    weight_decay: bool,
) {
    debug_assert_eq!(data.len(), shape.0 * shape.1, "param {name} size mismatch");
    params.push(Param { name, shape, data, weight_decay });
}

impl Transformer {
    pub fn new(cfg: ModelConfig, rng: &mut Rng) -> Transformer {
        let (v, d, ff, seq) = (cfg.vocab_size, cfg.d_model, cfg.d_ff, cfg.max_seq_len);
        let std = cfg.init_std;
        let mut params: Vec<Param> = Vec::new();
        push_param(&mut params, "emb".into(), (v, d), rng.normal_vec(v * d, std), false);
        push_param(&mut params, "pos".into(), (seq, d), rng.normal_vec(seq * d, std), false);
        for layer in 0..cfg.n_layer {
            let p = |s: &str| format!("l{layer}.{s}");
            push_param(&mut params, p("ln1_g"), (1, d), vec![1.0; d], false);
            push_param(&mut params, p("ln1_b"), (1, d), vec![0.0; d], false);
            for w in ["wq", "wk", "wv", "wo"] {
                push_param(&mut params, p(w), (d, d), rng.normal_vec(d * d, std), true);
                push_param(&mut params, p(&format!("b{}", &w[1..])), (1, d), vec![0.0; d], false);
            }
            push_param(&mut params, p("ln2_g"), (1, d), vec![1.0; d], false);
            push_param(&mut params, p("ln2_b"), (1, d), vec![0.0; d], false);
            push_param(&mut params, p("w1"), (d, ff), rng.normal_vec(d * ff, std), true);
            push_param(&mut params, p("b1"), (1, ff), vec![0.0; ff], false);
            push_param(&mut params, p("w2"), (ff, d), rng.normal_vec(ff * d, std), true);
            push_param(&mut params, p("b2"), (1, d), vec![0.0; d], false);
        }
        push_param(&mut params, "lnf_g".into(), (1, d), vec![1.0; d], false);
        push_param(&mut params, "lnf_b".into(), (1, d), vec![0.0; d], false);
        Transformer { cfg, params }
    }

    pub fn param_count(&self) -> u64 {
        self.params.iter().map(|p| p.data.len() as u64).sum()
    }

    pub fn param_index(&self, name: &str) -> usize {
        self.params
            .iter()
            .position(|p| p.name == name)
            .unwrap_or_else(|| panic!("no param named {name}"))
    }

    /// Forward pass. `input_ids` has length T; returns the logits node id
    /// (shape (T, vocab)) in the graph.
    pub fn forward(&self, g: &mut Graph, input_ids: &[usize]) -> usize {
        let cfg = &self.cfg;
        let t = input_ids.len();
        // Inject parameters as leaves, remembering node ids by param index.
        // leaf_ref draws storage from the graph's buffer pool, so repeated
        // forward passes stop re-allocating the full parameter set.
        let mut node: Vec<usize> = Vec::with_capacity(self.params.len());
        for p in &self.params {
            node.push(g.leaf_ref(&p.data, p.shape));
        }
        let id = |name: &str| node[self.param_index(name)];

        let emb = id("emb");
        let tok = g.embedding(emb, input_ids);
        let positions: Vec<usize> = (0..t).collect();
        let pos = g.embedding(id("pos"), &positions);
        let mut x = g.add(tok, pos);

        // Causal mask leaf (t, t): 0 on/below diagonal, -1e4 above.
        let mut mask = vec![0.0f32; t * t];
        for i in 0..t {
            for j in 0..t {
                if j > i {
                    mask[i * t + j] = -1.0e4;
                }
            }
        }
        let mask_node = g.leaf(mask, (t, t));

        let dh = cfg.d_model / cfg.n_head;
        let scale = 1.0 / (dh as f32).sqrt();
        for layer in 0..cfg.n_layer {
            let p = |s: &str| format!("l{layer}.{s}");
            // --- attention block ---
            let h = g.layernorm(x, id(&p("ln1_g")), id(&p("ln1_b")), 1e-5);
            let q0 = g.matmul(h, id(&p("wq")));
            let q = g.add(q0, id(&p("bq")));
            let k0 = g.matmul(h, id(&p("wk")));
            let k = g.add(k0, id(&p("bk")));
            let v0 = g.matmul(h, id(&p("wv")));
            let v = g.add(v0, id(&p("bv")));
            let mut heads = Vec::with_capacity(cfg.n_head);
            for head in 0..cfg.n_head {
                let (s, e) = (head * dh, (head + 1) * dh);
                let qh = g.slice_cols(q, s, e);
                let kh = g.slice_cols(k, s, e);
                let vh = g.slice_cols(v, s, e);
                let scores = g.matmul_transb(qh, kh);
                let scores = g.scale(scores, scale);
                let scores = g.add(scores, mask_node);
                let attn = g.softmax_rows(scores);
                heads.push(g.matmul(attn, vh));
            }
            let joined = g.concat_cols(&heads);
            let att0 = g.matmul(joined, id(&p("wo")));
            let att = g.add(att0, id(&p("bo")));
            x = g.add(x, att);
            // --- MLP block ---
            let h = g.layernorm(x, id(&p("ln2_g")), id(&p("ln2_b")), 1e-5);
            let hidden0 = g.matmul(h, id(&p("w1")));
            let hidden = g.add(hidden0, id(&p("b1")));
            let hidden = g.gelu(hidden);
            let mlp0 = g.matmul(hidden, id(&p("w2")));
            let mlp = g.add(mlp0, id(&p("b2")));
            x = g.add(x, mlp);
        }
        let h = g.layernorm(x, id("lnf_g"), id("lnf_b"), 1e-5);
        g.matmul_transb(h, emb) // weight-tied LM head
    }

    /// Loss (mean next-token cross-entropy) for a token window of length
    /// T+1: inputs are ids[..T], targets ids[1..].
    pub fn loss_on(&self, g: &mut Graph, window: &[usize]) -> usize {
        let t = window.len() - 1;
        let logits = self.forward(g, &window[..t]);
        g.cross_entropy(logits, &window[1..])
    }

    /// Greedy/sampled next-token distribution for generation: returns the
    /// logits row for the last position.
    pub fn next_logits(&self, input_ids: &[usize]) -> Vec<f32> {
        let mut g = Graph::new();
        let logits = self.forward(&mut g, input_ids);
        let v = self.cfg.vocab_size;
        let t = input_ids.len();
        g.value(logits)[(t - 1) * v..t * v].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::Spec;

    fn tiny_cfg() -> ModelConfig {
        ModelConfig {
            vocab_size: 64,
            d_model: 32,
            n_head: 4,
            n_layer: 2,
            d_ff: 64,
            max_seq_len: 16,
            init_std: 0.02,
        }
    }

    #[test]
    fn param_count_matches_formula() {
        let cfg = tiny_cfg();
        let mut rng = Rng::new(1);
        let model = Transformer::new(cfg.clone(), &mut rng);
        assert_eq!(model.param_count(), cfg.param_count());
    }

    #[test]
    fn forward_loss_is_finite_and_backward_populates_grads() {
        let cfg = tiny_cfg();
        let mut rng = Rng::new(2);
        let model = Transformer::new(cfg, &mut rng);
        let mut g = Graph::new();
        let window: Vec<usize> = (0..17).map(|i| (i * 7) % 64).collect();
        let loss = model.loss_on(&mut g, &window);
        let value = g.value(loss)[0];
        assert!(value.is_finite() && value > 0.0, "loss {value}");
        g.backward(loss);
        // The embedding leaf is node 0; it must receive gradient.
        assert!(g.grad(0).iter().any(|&x| x != 0.0));
    }

    #[test]
    fn spec_driven_construction() {
        let spec = Spec::parse("model m {\n vocab_size: 64\n d_model: 32\n n_head: 4\n n_layer: 2\n d_ff: 64\n max_seq_len: 16\n}\n");
        let cfg = ModelConfig::from_spec(&spec);
        let mut rng = Rng::new(3);
        let model = Transformer::new(cfg.clone(), &mut rng);
        assert_eq!(model.param_count(), cfg.param_count());
    }
}
