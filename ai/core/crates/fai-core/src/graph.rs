//! Reverse-mode automatic differentiation over dense f32 matrices.
//!
//! A `Graph` is built fresh for every forward pass. Nodes are created in
//! topological order (an op may only reference earlier nodes), values are
//! computed eagerly, and `backward` walks the nodes in reverse, accumulating
//! gradients. Supported ops cover everything the Transformer needs:
//! matmul (plus transposed variants), broadcast add, elementwise mul,
//! scale, row softmax, layer norm, embedding lookup, GELU, column
//! slice/concat (for attention heads) and fused cross-entropy.
//!
//! Milestone 2 changes (numerics unchanged up to FMA rounding):
//! * Matmul-family ops delegate to `crate::kernels` (AVX2+FMA inner
//!   loops with runtime detection and a scalar fallback).
//! * Node value/gradient buffers and backward temporaries are allocated
//!   from an internal buffer pool. A finished graph can hand its
//!   buffers to the next graph (`into_pool` / `with_pool`), so the
//!   per-step rebuild stops churning the allocator.
//! * `backward` takes each node's gradient out of the graph
//!   (`mem::take`) instead of cloning it, and borrows node values
//!   instead of cloning them.

use crate::kernels;

#[derive(Clone, Debug)]
pub enum Op {
    Leaf,
    MatMul(usize, usize),
    /// a (m,k) @ b^T where b is (n,k) -> (m,n)
    MatMulTransB(usize, usize),
    /// Elementwise add; one operand may be a (1, cols) row broadcast.
    Add(usize, usize),
    Mul(usize, usize),
    Scale(usize, f32),
    SoftmaxRows(usize),
    LayerNorm { x: usize, gamma: usize, beta: usize, eps: f32 },
    Embedding { w: usize, indices: Vec<usize> },
    Gelu(usize),
    SliceCols { x: usize, start: usize, end: usize },
    ConcatCols(Vec<usize>),
    CrossEntropy { logits: usize, targets: Vec<usize> },
}

pub struct Graph {
    pub vals: Vec<Vec<f32>>,
    pub shapes: Vec<(usize, usize)>,
    pub grads: Vec<Vec<f32>>,
    pub ops: Vec<Op>,
    /// Recycled buffers available for reuse (all logically free).
    pool: Vec<Vec<f32>>,
    /// Scratch space for the transposed-B packing in mm_nt.
    scratch: Vec<f32>,
}

fn add_into(dst: &mut [f32], src: &[f32]) {
    debug_assert_eq!(dst.len(), src.len());
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d += *s;
    }
}

impl Graph {
    pub fn new() -> Graph {
        Graph {
            vals: Vec::new(),
            shapes: Vec::new(),
            grads: Vec::new(),
            ops: Vec::new(),
            pool: Vec::new(),
            scratch: Vec::new(),
        }
    }

    /// Start a graph that reuses the buffers of a finished one.
    pub fn with_pool(pool: Vec<Vec<f32>>) -> Graph {
        let mut g = Graph::new();
        g.pool = pool;
        g
    }

    /// Drain all value/gradient buffers out of a finished graph so the
    /// next graph can reuse their allocations.
    pub fn into_pool(mut self) -> Vec<Vec<f32>> {
        let mut pool = std::mem::take(&mut self.pool);
        pool.append(&mut self.vals);
        pool.append(&mut self.grads);
        pool.push(std::mem::take(&mut self.scratch));
        pool
    }

    /// Take a zeroed buffer of `len` floats, reusing a pooled allocation
    /// when one is big enough (smallest sufficient capacity wins).
    fn alloc(&mut self, len: usize) -> Vec<f32> {
        let mut best: Option<usize> = None;
        for (i, buf) in self.pool.iter().enumerate() {
            if buf.capacity() >= len {
                match best {
                    None => best = Some(i),
                    Some(b) if buf.capacity() < self.pool[b].capacity() => best = Some(i),
                    _ => {}
                }
            }
        }
        match best {
            Some(i) => {
                let mut buf = self.pool.swap_remove(i);
                buf.clear();
                buf.resize(len, 0.0);
                buf
            }
            None => vec![0.0; len],
        }
    }

    fn push(&mut self, val: Vec<f32>, shape: (usize, usize), op: Op) -> usize {
        debug_assert_eq!(val.len(), shape.0 * shape.1);
        let grad = self.alloc(shape.0 * shape.1);
        self.vals.push(val);
        self.grads.push(grad);
        self.shapes.push(shape);
        self.ops.push(op);
        self.vals.len() - 1
    }

    pub fn leaf(&mut self, data: Vec<f32>, shape: (usize, usize)) -> usize {
        self.push(data, shape, Op::Leaf)
    }

    /// Leaf whose storage comes from the buffer pool (copies `data`).
    /// Used for model parameters, which are re-injected every forward
    /// pass and would otherwise allocate fresh each time.
    pub fn leaf_ref(&mut self, data: &[f32], shape: (usize, usize)) -> usize {
        let mut buf = self.alloc(data.len());
        buf.copy_from_slice(data);
        self.push(buf, shape, Op::Leaf)
    }

    pub fn value(&self, id: usize) -> &[f32] {
        &self.vals[id]
    }

    pub fn grad(&self, id: usize) -> &[f32] {
        &self.grads[id]
    }

    pub fn matmul(&mut self, a: usize, b: usize) -> usize {
        let (sa, sb) = (self.shapes[a], self.shapes[b]);
        let mut out = self.alloc(sa.0 * sb.1);
        kernels::mm_into(&mut out, &self.vals[a], sa, &self.vals[b], sb);
        let shape = (sa.0, sb.1);
        self.push(out, shape, Op::MatMul(a, b))
    }

    pub fn matmul_transb(&mut self, a: usize, b: usize) -> usize {
        let (sa, sb) = (self.shapes[a], self.shapes[b]);
        let mut out = self.alloc(sa.0 * sb.0);
        let mut scratch = std::mem::take(&mut self.scratch);
        kernels::mm_nt_into(&mut out, &self.vals[a], sa, &self.vals[b], sb, &mut scratch);
        self.scratch = scratch;
        let shape = (sa.0, sb.0);
        self.push(out, shape, Op::MatMulTransB(a, b))
    }

    pub fn add(&mut self, a: usize, b: usize) -> usize {
        let (sa, sb) = (self.shapes[a], self.shapes[b]);
        let mut out = self.alloc(sa.0.max(sb.0) * sa.1);
        if sa == sb {
            for i in 0..sa.0 * sa.1 {
                out[i] = self.vals[a][i] + self.vals[b][i];
            }
        } else if sb.0 == 1 && sb.1 == sa.1 {
            out.copy_from_slice(&self.vals[a]);
            for i in 0..sa.0 {
                for j in 0..sa.1 {
                    out[i * sa.1 + j] += self.vals[b][j];
                }
            }
        } else if sa.0 == 1 && sa.1 == sb.1 {
            out.copy_from_slice(&self.vals[b]);
            for i in 0..sb.0 {
                for j in 0..sb.1 {
                    out[i * sb.1 + j] += self.vals[a][j];
                }
            }
        } else {
            panic!("add: incompatible shapes {sa:?} and {sb:?}");
        }
        let shape = (sa.0.max(sb.0), sa.1);
        self.push(out, shape, Op::Add(a, b))
    }

    pub fn mul(&mut self, a: usize, b: usize) -> usize {
        debug_assert_eq!(self.shapes[a], self.shapes[b]);
        let shape = self.shapes[a];
        let mut out = self.alloc(shape.0 * shape.1);
        for i in 0..shape.0 * shape.1 {
            out[i] = self.vals[a][i] * self.vals[b][i];
        }
        self.push(out, shape, Op::Mul(a, b))
    }

    pub fn scale(&mut self, a: usize, s: f32) -> usize {
        let shape = self.shapes[a];
        let mut out = self.alloc(shape.0 * shape.1);
        for i in 0..shape.0 * shape.1 {
            out[i] = self.vals[a][i] * s;
        }
        self.push(out, shape, Op::Scale(a, s))
    }

    pub fn softmax_rows(&mut self, a: usize) -> usize {
        let (m, n) = self.shapes[a];
        let mut out = self.alloc(m * n);
        for i in 0..m {
            let max = self.vals[a][i * n..(i + 1) * n]
                .iter()
                .cloned()
                .fold(f32::NEG_INFINITY, f32::max);
            let mut sum = 0.0f32;
            for j in 0..n {
                let e = (self.vals[a][i * n + j] - max).exp();
                out[i * n + j] = e;
                sum += e;
            }
            for j in 0..n {
                out[i * n + j] /= sum;
            }
        }
        self.push(out, (m, n), Op::SoftmaxRows(a))
    }

    pub fn layernorm(&mut self, x: usize, gamma: usize, beta: usize, eps: f32) -> usize {
        let (m, n) = self.shapes[x];
        let mut out = self.alloc(m * n);
        for i in 0..m {
            let (mean, var) = {
                let row = &self.vals[x][i * n..(i + 1) * n];
                let mean = row.iter().sum::<f32>() / n as f32;
                let var = row.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / n as f32;
                (mean, var)
            };
            let rstd = 1.0 / (var + eps).sqrt();
            for j in 0..n {
                out[i * n + j] =
                    (self.vals[x][i * n + j] - mean) * rstd * self.vals[gamma][j] + self.vals[beta][j];
            }
        }
        self.push(
            out,
            (m, n),
            Op::LayerNorm { x, gamma, beta, eps },
        )
    }

    pub fn embedding(&mut self, w: usize, indices: &[usize]) -> usize {
        let (vocab, d) = self.shapes[w];
        let mut out = self.alloc(indices.len() * d);
        for (i, &idx) in indices.iter().enumerate() {
            assert!(idx < vocab, "embedding index {idx} out of range {vocab}");
            out[i * d..(i + 1) * d].copy_from_slice(&self.vals[w][idx * d..(idx + 1) * d]);
        }
        let shape = (indices.len(), d);
        self.push(
            out,
            shape,
            Op::Embedding { w, indices: indices.to_vec() },
        )
    }

    pub fn gelu(&mut self, a: usize) -> usize {
        let shape = self.shapes[a];
        let mut out = self.alloc(shape.0 * shape.1);
        for i in 0..shape.0 * shape.1 {
            out[i] = gelu_fwd(self.vals[a][i]);
        }
        self.push(out, shape, Op::Gelu(a))
    }

    pub fn slice_cols(&mut self, x: usize, start: usize, end: usize) -> usize {
        let (m, n) = self.shapes[x];
        assert!(start < end && end <= n);
        let w = end - start;
        let mut out = self.alloc(m * w);
        for i in 0..m {
            out[i * w..(i + 1) * w].copy_from_slice(&self.vals[x][i * n + start..i * n + end]);
        }
        self.push(out, (m, w), Op::SliceCols { x, start, end })
    }

    pub fn concat_cols(&mut self, xs: &[usize]) -> usize {
        let m = self.shapes[xs[0]].0;
        let total: usize = xs.iter().map(|&x| self.shapes[x].1).sum();
        let mut out = self.alloc(m * total);
        let mut offset = 0;
        for &x in xs {
            let (xm, xn) = self.shapes[x];
            assert_eq!(xm, m);
            for i in 0..m {
                out[i * total + offset..i * total + offset + xn]
                    .copy_from_slice(&self.vals[x][i * xn..(i + 1) * xn]);
            }
            offset += xn;
        }
        self.push(out, (m, total), Op::ConcatCols(xs.to_vec()))
    }

    pub fn cross_entropy(&mut self, logits: usize, targets: &[usize]) -> usize {
        let (m, v) = self.shapes[logits];
        assert_eq!(targets.len(), m);
        let mut total = 0.0f32;
        for i in 0..m {
            let row = &self.vals[logits][i * v..(i + 1) * v];
            let max = row.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            let sum: f32 = row.iter().map(|x| (x - max).exp()).sum();
            total += (max + sum.ln()) - row[targets[i]];
        }
        let loss = total / m as f32;
        let mut out = self.alloc(1);
        out[0] = loss;
        self.push(
            out,
            (1, 1),
            Op::CrossEntropy { logits, targets: targets.to_vec() },
        )
    }

    pub fn backward(&mut self, loss: usize) {
        for g in self.grads.iter_mut() {
            g.iter_mut().for_each(|x| *x = 0.0);
        }
        self.grads[loss] = vec![1.0];
        for id in (0..=loss).rev() {
            let op = self.ops[id].clone();
            // Take this node's gradient instead of cloning it. Leaf
            // gradients are left in place: the caller reads them after
            // backward returns.
            let gout = if matches!(op, Op::Leaf) {
                Vec::new()
            } else {
                std::mem::take(&mut self.grads[id])
            };
            if gout.iter().all(|&x| x == 0.0) && !matches!(op, Op::Leaf) {
                // Still need to propagate through ops whose grad became zero
                // only if truly zero everywhere; skipping is safe.
                continue;
            }
            match op {
                Op::Leaf => {}
                Op::MatMul(a, b) => {
                    let (sid, sa, sb) = (self.shapes[id], self.shapes[a], self.shapes[b]);
                    let mut da = self.alloc(sa.0 * sa.1);
                    let mut scratch = std::mem::take(&mut self.scratch);
                    kernels::mm_nt_into(&mut da, &gout, sid, &self.vals[b], sb, &mut scratch);
                    self.scratch = scratch;
                    let mut db = self.alloc(sb.0 * sb.1);
                    kernels::mm_tn_into(&mut db, &self.vals[a], sa, &gout, sid);
                    add_into(&mut self.grads[a], &da);
                    add_into(&mut self.grads[b], &db);
                }
                Op::MatMulTransB(a, b) => {
                    // C = A @ B^T; dA = dC @ B; dB = dC^T @ A
                    let (sid, sa, sb) = (self.shapes[id], self.shapes[a], self.shapes[b]);
                    let mut da = self.alloc(sa.0 * sa.1);
                    kernels::mm_into(&mut da, &gout, sid, &self.vals[b], sb);
                    let mut db = self.alloc(sb.0 * sb.1);
                    kernels::mm_tn_into(&mut db, &gout, sid, &self.vals[a], sa);
                    add_into(&mut self.grads[a], &da);
                    add_into(&mut self.grads[b], &db);
                }
                Op::Add(a, b) => {
                    let (sa, sb) = (self.shapes[a], self.shapes[b]);
                    if sa == sb {
                        add_into(&mut self.grads[a], &gout);
                        add_into(&mut self.grads[b], &gout);
                    } else if sb.0 == 1 && sa.0 > 1 {
                        add_into(&mut self.grads[a], &gout);
                        let mut db = self.alloc(sb.1);
                        for i in 0..sa.0 {
                            for j in 0..sa.1 {
                                db[j] += gout[i * sa.1 + j];
                            }
                        }
                        add_into(&mut self.grads[b], &db);
                    } else if sa.0 == 1 && sb.0 > 1 {
                        add_into(&mut self.grads[b], &gout);
                        let mut da = self.alloc(sa.1);
                        for i in 0..sb.0 {
                            for j in 0..sb.1 {
                                da[j] += gout[i * sb.1 + j];
                            }
                        }
                        add_into(&mut self.grads[a], &da);
                    } else {
                        panic!("add backward: incompatible shapes");
                    }
                }
                Op::Mul(a, b) => {
                    let n = gout.len();
                    let mut da = self.alloc(n);
                    let mut db = self.alloc(n);
                    for i in 0..n {
                        da[i] = gout[i] * self.vals[b][i];
                        db[i] = gout[i] * self.vals[a][i];
                    }
                    add_into(&mut self.grads[a], &da);
                    add_into(&mut self.grads[b], &db);
                }
                Op::Scale(a, s) => {
                    let mut da = self.alloc(gout.len());
                    for i in 0..gout.len() {
                        da[i] = gout[i] * s;
                    }
                    add_into(&mut self.grads[a], &da);
                }
                Op::SoftmaxRows(a) => {
                    let (m, n) = self.shapes[a];
                    let mut da = self.alloc(m * n);
                    for i in 0..m {
                        let mut dot = 0.0f32;
                        for j in 0..n {
                            dot += gout[i * n + j] * self.vals[id][i * n + j];
                        }
                        for j in 0..n {
                            da[i * n + j] = self.vals[id][i * n + j] * (gout[i * n + j] - dot);
                        }
                    }
                    add_into(&mut self.grads[a], &da);
                }
                Op::LayerNorm { x, gamma, beta, eps } => {
                    let (m, n) = self.shapes[x];
                    let mut dx = self.alloc(m * n);
                    let mut dgamma = self.alloc(n);
                    let mut dbeta = self.alloc(n);
                    let mut xhat = self.alloc(n);
                    for i in 0..m {
                        let (mean, var) = {
                            let row = &self.vals[x][i * n..(i + 1) * n];
                            let mean = row.iter().sum::<f32>() / n as f32;
                            let var = row.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / n as f32;
                            (mean, var)
                        };
                        let rstd = 1.0 / (var + eps).sqrt();
                        for j in 0..n {
                            xhat[j] = (self.vals[x][i * n + j] - mean) * rstd;
                        }
                        let mut s1 = 0.0f32;
                        let mut s2 = 0.0f32;
                        for j in 0..n {
                            let dy = gout[i * n + j];
                            dbeta[j] += dy;
                            dgamma[j] += dy * xhat[j];
                            // dxhat kept implicitly: recompute below via gv.
                            s1 += dy * self.vals[gamma][j];
                            s2 += dy * self.vals[gamma][j] * xhat[j];
                        }
                        for j in 0..n {
                            let dxhat = gout[i * n + j] * self.vals[gamma][j];
                            dx[i * n + j] = (rstd / n as f32) * (n as f32 * dxhat - s1 - xhat[j] * s2);
                        }
                    }
                    add_into(&mut self.grads[x], &dx);
                    add_into(&mut self.grads[gamma], &dgamma);
                    add_into(&mut self.grads[beta], &dbeta);
                }
                Op::Embedding { w, indices } => {
                    let d = self.shapes[w].1;
                    let mut dw = self.alloc(self.vals[w].len());
                    for (i, &idx) in indices.iter().enumerate() {
                        for j in 0..d {
                            dw[idx * d + j] += gout[i * d + j];
                        }
                    }
                    add_into(&mut self.grads[w], &dw);
                }
                Op::Gelu(a) => {
                    let mut da = self.alloc(gout.len());
                    for i in 0..gout.len() {
                        da[i] = gout[i] * gelu_grad(self.vals[a][i]);
                    }
                    add_into(&mut self.grads[a], &da);
                }
                Op::SliceCols { x, start, .. } => {
                    let (m, xn) = self.shapes[x];
                    let w = self.shapes[id].1;
                    let mut dx = self.alloc(m * xn);
                    for i in 0..m {
                        for j in 0..w {
                            dx[i * xn + start + j] += gout[i * w + j];
                        }
                    }
                    add_into(&mut self.grads[x], &dx);
                }
                Op::ConcatCols(xs) => {
                    let m = self.shapes[id].0;
                    let total = self.shapes[id].1;
                    let mut offset = 0;
                    for &x in &xs {
                        let xn = self.shapes[x].1;
                        let mut dx = self.alloc(m * xn);
                        for i in 0..m {
                            dx[i * xn..(i + 1) * xn]
                                .copy_from_slice(&gout[i * total + offset..i * total + offset + xn]);
                        }
                        add_into(&mut self.grads[x], &dx);
                        offset += xn;
                    }
                }
                Op::CrossEntropy { logits, targets } => {
                    let (m, v) = self.shapes[logits];
                    let mut dl = self.alloc(m * v);
                    for i in 0..m {
                        let max = self.vals[logits][i * v..(i + 1) * v]
                            .iter()
                            .cloned()
                            .fold(f32::NEG_INFINITY, f32::max);
                        let sum: f32 = self.vals[logits][i * v..(i + 1) * v]
                            .iter()
                            .map(|x| (x - max).exp())
                            .sum();
                        for j in 0..v {
                            let p = (self.vals[logits][i * v + j] - max).exp() / sum;
                            let indicator = if j == targets[i] { 1.0 } else { 0.0 };
                            dl[i * v + j] = (p - indicator) / m as f32;
                        }
                    }
                    add_into(&mut self.grads[logits], &dl);
                }
            }
        }
    }
}

fn gelu_fwd(x: f32) -> f32 {
    let c = 0.797_884_6f32; // sqrt(2/pi)
    let u = c * (x + 0.044_715 * x * x * x);
    0.5 * x * (1.0 + u.tanh())
}

fn gelu_grad(x: f32) -> f32 {
    let c = 0.797_884_6f32;
    let x2 = x * x;
    let u = c * (x + 0.044_715 * x2 * x);
    let t = u.tanh();
    let sech2 = 1.0 - t * t;
    let du = c * (1.0 + 3.0 * 0.044_715 * x2);
    0.5 * (1.0 + t) + 0.5 * x * sech2 * du
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::Rng;

    /// Relative error between analytic and numeric gradients.
    fn rel_err(a: f32, n: f32) -> f32 {
        (a - n).abs() / (a.abs() + n.abs() + 1e-6)
    }

    /// Gradient-check a scalar-loss graph built by `build`, where the leaf
    /// inputs are given as (data, shape) and the chosen leaf/element is
    /// perturbed. Returns the max relative error over checked elements.
    fn gradcheck(build: &dyn Fn(&mut Graph, &[usize]) -> usize, leaves: &[(Vec<f32>, (usize, usize))], checks: &[(usize, usize)]) -> f32 {
        let eps = 1e-2f32;
        // Analytic.
        let mut g = Graph::new();
        let ids: Vec<usize> = leaves.iter().map(|(d, s)| g.leaf(d.clone(), *s)).collect();
        let loss = build(&mut g, &ids);
        g.backward(loss);
        let analytic: Vec<f32> = checks.iter().map(|&(leaf, idx)| g.grad(ids[leaf])[idx]).collect();

        let mut max_err = 0.0f32;
        for (k, &(leaf, idx)) in checks.iter().enumerate() {
            let orig = leaves[leaf].0[idx];
            let mut plus = leaves.to_vec();
            plus[leaf].0[idx] = orig + eps;
            let mut gp = Graph::new();
            let pids: Vec<usize> = plus.iter().map(|(d, s)| gp.leaf(d.clone(), *s)).collect();
            let ploss = build(&mut gp, &pids);
            let lp = gp.value(ploss)[0];

            let mut minus = leaves.to_vec();
            minus[leaf].0[idx] = orig - eps;
            let mut gm = Graph::new();
            let mids: Vec<usize> = minus.iter().map(|(d, s)| gm.leaf(d.clone(), *s)).collect();
            let mloss = build(&mut gm, &mids);
            let lm = gm.value(mloss)[0];

            let numeric = (lp - lm) / (2.0 * eps);
            let err = rel_err(analytic[k], numeric);
            println!("gradcheck leaf{leaf}[{idx}]: analytic={:.6} numeric={:.6} rel_err={:.2e}", analytic[k], numeric, err);
            max_err = max_err.max(err);
        }
        max_err
    }

    fn rand_leaf(rng: &mut Rng, rows: usize, cols: usize, std: f32) -> (Vec<f32>, (usize, usize)) {
        (rng.normal_vec(rows * cols, std), (rows, cols))
    }

    #[test]
    fn gradcheck_matmul_gelu_ce() {
        let mut rng = Rng::new(42);
        let x = rand_leaf(&mut rng, 3, 4, 0.7);
        let w1 = rand_leaf(&mut rng, 4, 5, 0.7);
        let b1 = rand_leaf(&mut rng, 1, 5, 0.3);
        let w2 = rand_leaf(&mut rng, 5, 6, 0.7);
        let targets = vec![0usize, 3, 5];
        let build = |g: &mut Graph, ids: &[usize]| {
            let h = g.matmul(ids[0], ids[1]);
            let h = g.add(h, ids[2]);
            let h = g.gelu(h);
            let logits = g.matmul(h, ids[3]);
            g.cross_entropy(logits, &targets)
        };
        let leaves = vec![x, w1, b1, w2];
        let checks = vec![(0, 0), (0, 5), (1, 3), (1, 17), (2, 2), (3, 7), (3, 29)];
        let err = gradcheck(&build, &leaves, &checks);
        println!("gradcheck_matmul_gelu_ce max rel err = {err:.2e}");
        assert!(err < 0.02, "relative error too large: {err}");
    }

    #[test]
    fn gradcheck_layernorm_ce() {
        let mut rng = Rng::new(7);
        let x = rand_leaf(&mut rng, 3, 5, 1.0);
        let gamma = (vec![1.1, 0.9, 1.0, 1.2, 0.8], (1, 5));
        let beta = (vec![0.1, -0.2, 0.0, 0.05, -0.1], (1, 5));
        let targets = vec![1usize, 4, 2];
        let build = |g: &mut Graph, ids: &[usize]| {
            let y = g.layernorm(ids[0], ids[1], ids[2], 1e-5);
            g.cross_entropy(y, &targets)
        };
        let leaves = vec![x, gamma, beta];
        let checks = vec![(0, 0), (0, 6), (0, 14), (1, 1), (1, 4), (2, 0), (2, 3)];
        let err = gradcheck(&build, &leaves, &checks);
        println!("gradcheck_layernorm_ce max rel err = {err:.2e}");
        assert!(err < 0.02, "relative error too large: {err}");
    }

    #[test]
    fn gradcheck_attention_block() {
        // Exercises matmul_transb, scale, slice_cols, concat_cols, softmax
        // (via cross-entropy over attended output) and mul.
        let mut rng = Rng::new(99);
        let x = rand_leaf(&mut rng, 4, 4, 0.8); // (seq=4, d=4), 2 heads of 2
        let wq = rand_leaf(&mut rng, 4, 4, 0.6);
        let wk = rand_leaf(&mut rng, 4, 4, 0.6);
        let wv = rand_leaf(&mut rng, 4, 4, 0.6);
        let scale_leaf = rand_leaf(&mut rng, 4, 4, 0.4);
        let targets = vec![0usize, 2, 1, 3];
        let build = |g: &mut Graph, ids: &[usize]| {
            let q = g.matmul(ids[0], ids[1]);
            let k = g.matmul(ids[0], ids[2]);
            let v = g.matmul(ids[0], ids[3]);
            let mut heads = Vec::new();
            for h in 0..2 {
                let qh = g.slice_cols(q, h * 2, (h + 1) * 2);
                let kh = g.slice_cols(k, h * 2, (h + 1) * 2);
                let vh = g.slice_cols(v, h * 2, (h + 1) * 2);
                let scores = g.matmul_transb(qh, kh);
                let scores = g.scale(scores, 0.7071);
                let attn = g.softmax_rows(scores);
                heads.push(g.matmul(attn, vh));
            }
            let joined = g.concat_cols(&heads);
            let scaled = g.mul(joined, ids[4]);
            g.cross_entropy(scaled, &targets)
        };
        let leaves = vec![x, wq, wk, wv, scale_leaf];
        let checks = vec![(0, 1), (0, 10), (1, 5), (2, 8), (3, 3), (4, 6)];
        let err = gradcheck(&build, &leaves, &checks);
        println!("gradcheck_attention_block max rel err = {err:.2e}");
        assert!(err < 0.02, "relative error too large: {err}");
    }

    #[test]
    fn gradcheck_embedding_ce() {
        let mut rng = Rng::new(1234);
        let w = rand_leaf(&mut rng, 7, 4, 0.8);
        let idx = vec![0usize, 3, 3, 6, 1];
        let targets = vec![2usize, 0, 1, 3, 2];
        let build = |g: &mut Graph, ids: &[usize]| {
            let e = g.embedding(ids[0], &idx);
            g.cross_entropy(e, &targets)
        };
        let leaves = vec![w];
        // Include a row hit twice (row 3) and a row never used (row 5 -> grad 0).
        let checks = vec![(0, 0), (0, 13), (0, 25), (0, 20)];
        let err = gradcheck(&build, &leaves, &checks);
        println!("gradcheck_embedding_ce max rel err = {err:.2e}");
        assert!(err < 0.02, "relative error too large: {err}");
    }

    #[test]
    fn forward_shapes_are_consistent() {
        let mut g = Graph::new();
        let a = g.leaf(vec![1.0; 6], (2, 3));
        let b = g.leaf(vec![0.5; 12], (3, 4));
        let c = g.matmul(a, b);
        assert_eq!(g.shapes[c], (2, 4));
        let loss = g.cross_entropy(c, &[1, 3]);
        assert!(g.value(loss)[0].is_finite());
    }
}
