//! Dense f32 matrix kernels (row-major) for the autodiff engine.
//!
//! Three variants, matching the Transformer's needs:
//!   mm:    C = A @ B     A (m,k), B (k,n) -> C (m,n)
//!   mm_nt: C = A @ B^T   A (m,k), B (n,k) -> C (m,n)
//!   mm_tn: C = A^T @ B   A (k,m), B (k,n) -> C (m,n)
//!
//! Implementation notes (Milestone 2 speed pass):
//! * The accumulation order over k for every output element is the same
//!   sequential order the original naive kernels used, so results differ
//!   only by fused multiply-add rounding (one rounding instead of two).
//! * The inner loops are an "axpy" over the contiguous output row:
//!   `dst[j] += alpha * src[j]`. With AVX2+FMA (detected at runtime,
//!   cached) 8 elements are processed per instruction; otherwise a
//!   scalar fallback runs. AVX-512 intrinsics are deliberately NOT
//!   used: they are not stable in stdarch on this toolchain, even
//!   though the sandbox CPU exposes AVX-512F.
//! * mm_nt is computed by packing B^T into a scratch buffer once
//!   (O(nk) work) and then reusing the mm path, instead of the original
//!   cache-hostile dot-product loop.

use std::sync::OnceLock;

/// Runtime CPU feature check (AVX2 + FMA), evaluated once.
pub fn avx2_fma() -> bool {
    static DETECT: OnceLock<bool> = OnceLock::new();
    *DETECT.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            is_x86_feature_detected!("avx2") && is_x86_feature_detected!("fma")
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    })
}

/// dst[j] += alpha * src[j] for all j (dst and src same length).
#[inline]
fn axpy(dst: &mut [f32], alpha: f32, src: &[f32]) {
    debug_assert_eq!(dst.len(), src.len());
    #[cfg(target_arch = "x86_64")]
    {
        if avx2_fma() && dst.len() >= 8 {
            // SAFETY: feature availability checked above; slices are
            // valid for dst.len() elements; unaligned loads/stores used.
            unsafe { axpy_avx2(dst, alpha, src) };
            return;
        }
    }
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d += alpha * *s;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2", enable = "fma")]
unsafe fn axpy_avx2(dst: &mut [f32], alpha: f32, src: &[f32]) {
    use std::arch::x86_64::*;
    let n = dst.len();
    let va = _mm256_set1_ps(alpha);
    let mut j = 0usize;
    while j + 8 <= n {
        // SAFETY: j+8 <= n, so both slices have 8 elements at offset j.
        unsafe {
            let d = _mm256_loadu_ps(dst.as_ptr().add(j));
            let s = _mm256_loadu_ps(src.as_ptr().add(j));
            let r = _mm256_fmadd_ps(va, s, d);
            _mm256_storeu_ps(dst.as_mut_ptr().add(j), r);
        }
        j += 8;
    }
    while j < n {
        // SAFETY: j < n.
        unsafe {
            *dst.get_unchecked_mut(j) += alpha * *src.get_unchecked(j);
        }
        j += 1;
    }
}

/// C = A @ B, writing into `out` (length m*n, overwritten).
pub fn mm_into(out: &mut [f32], a: &[f32], sa: (usize, usize), b: &[f32], sb: (usize, usize)) {
    let (m, k) = sa;
    let n = sb.1;
    debug_assert_eq!(k, sb.0);
    debug_assert_eq!(out.len(), m * n);
    out.fill(0.0);
    for i in 0..m {
        let orow = i * n;
        for kk in 0..k {
            let aik = a[i * k + kk];
            if aik == 0.0 {
                continue;
            }
            axpy(&mut out[orow..orow + n], aik, &b[kk * n..(kk + 1) * n]);
        }
    }
}

/// C = A^T @ B, writing into `out` (length m*n, overwritten).
/// A is (k, m), B is (k, n).
pub fn mm_tn_into(out: &mut [f32], a: &[f32], sa: (usize, usize), b: &[f32], sb: (usize, usize)) {
    let (k, m) = sa;
    let n = sb.1;
    debug_assert_eq!(k, sb.0);
    debug_assert_eq!(out.len(), m * n);
    out.fill(0.0);
    for kk in 0..k {
        let brow = &b[kk * n..(kk + 1) * n];
        for i in 0..m {
            let aik = a[kk * m + i];
            if aik == 0.0 {
                continue;
            }
            axpy(&mut out[i * n..(i + 1) * n], aik, brow);
        }
    }
}

/// C = A @ B^T, writing into `out` (length m*n, overwritten).
/// A is (m, k), B is (n, k). `scratch` (reused across calls) holds the
/// packed transpose of B, shape (k, n).
pub fn mm_nt_into(
    out: &mut [f32],
    a: &[f32],
    sa: (usize, usize),
    b: &[f32],
    sb: (usize, usize),
    scratch: &mut Vec<f32>,
) {
    let (m, k) = sa;
    let n = sb.0;
    debug_assert_eq!(k, sb.1);
    debug_assert_eq!(out.len(), m * n);
    scratch.clear();
    scratch.resize(k * n, 0.0);
    for j in 0..n {
        for kk in 0..k {
            scratch[kk * n + j] = b[j * k + kk];
        }
    }
    mm_into(out, a, (m, k), scratch, (k, n));
}

/// Allocating convenience wrappers (used by tests and the profiler).
pub fn mm(a: &[f32], sa: (usize, usize), b: &[f32], sb: (usize, usize)) -> Vec<f32> {
    let mut out = vec![0.0f32; sa.0 * sb.1];
    mm_into(&mut out, a, sa, b, sb);
    out
}

pub fn mm_tn(a: &[f32], sa: (usize, usize), b: &[f32], sb: (usize, usize)) -> Vec<f32> {
    let mut out = vec![0.0f32; sa.1 * sb.1];
    mm_tn_into(&mut out, a, sa, b, sb);
    out
}

pub fn mm_nt(a: &[f32], sa: (usize, usize), b: &[f32], sb: (usize, usize)) -> Vec<f32> {
    let mut scratch = Vec::new();
    let mut out = vec![0.0f32; sa.0 * sb.0];
    mm_nt_into(&mut out, a, sa, b, sb, &mut scratch);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::Rng;

    // Naive reference implementations (the Milestone-1 algorithms),
    // used only to prove the optimized kernels agree numerically.
    fn mm_ref(a: &[f32], sa: (usize, usize), b: &[f32], sb: (usize, usize)) -> Vec<f32> {
        let (m, k) = sa;
        let n = sb.1;
        let mut out = vec![0.0f32; m * n];
        for i in 0..m {
            for kk in 0..k {
                let aik = a[i * k + kk];
                if aik == 0.0 {
                    continue;
                }
                for j in 0..n {
                    out[i * n + j] += aik * b[kk * n + j];
                }
            }
        }
        out
    }

    fn mm_nt_ref(a: &[f32], sa: (usize, usize), b: &[f32], sb: (usize, usize)) -> Vec<f32> {
        let (m, k) = sa;
        let n = sb.0;
        let mut out = vec![0.0f32; m * n];
        for i in 0..m {
            for j in 0..n {
                let mut acc = 0.0f32;
                for kk in 0..k {
                    acc += a[i * k + kk] * b[j * k + kk];
                }
                out[i * n + j] = acc;
            }
        }
        out
    }

    fn mm_tn_ref(a: &[f32], sa: (usize, usize), b: &[f32], sb: (usize, usize)) -> Vec<f32> {
        let (k, m) = sa;
        let n = sb.1;
        let mut out = vec![0.0f32; m * n];
        for kk in 0..k {
            for i in 0..m {
                let aik = a[kk * m + i];
                if aik == 0.0 {
                    continue;
                }
                for j in 0..n {
                    out[i * n + j] += aik * b[kk * n + j];
                }
            }
        }
        out
    }

    fn max_abs_diff(a: &[f32], b: &[f32]) -> f32 {
        a.iter()
            .zip(b.iter())
            .map(|(x, y)| (x - y).abs())
            .fold(0.0f32, f32::max)
    }

    #[test]
    fn kernels_match_naive_reference() {
        let mut rng = Rng::new(2024);
        // Shapes include non-multiples of 8 (SIMD tail), zeros (skip
        // path) and the real model aspect ratios in miniature.
        for &(m, k, n) in &[
            (3usize, 5usize, 7usize),
            (16, 24, 13),
            (33, 40, 65),
            (8, 320, 48),
            (128, 40, 128),
        ] {
            let mut a = rng.normal_vec(m * k, 0.6);
            let b = rng.normal_vec(k * n, 0.6);
            // Sprinkle exact zeros to exercise the skip path.
            for i in (0..a.len()).step_by(7) {
                a[i] = 0.0;
            }
            let got = mm(&a, (m, k), &b, (k, n));
            let want = mm_ref(&a, (m, k), &b, (k, n));
            let d = max_abs_diff(&got, &want);
            assert!(d < 1e-4, "mm {m}x{k}x{n}: max diff {d}");

            // mm_nt: B is (n, k)
            let bnt = rng.normal_vec(n * k, 0.6);
            let got = mm_nt(&a, (m, k), &bnt, (n, k));
            let want = mm_nt_ref(&a, (m, k), &bnt, (n, k));
            let d = max_abs_diff(&got, &want);
            assert!(d < 1e-4, "mm_nt {m}x{k}x{n}: max diff {d}");

            // mm_tn: A is (k, m), B is (k, n)
            let at = rng.normal_vec(k * m, 0.6);
            let got = mm_tn(&at, (k, m), &b, (k, n));
            let want = mm_tn_ref(&at, (k, m), &b, (k, n));
            let d = max_abs_diff(&got, &want);
            assert!(d < 1e-4, "mm_tn {k}x{m}x{n}: max diff {d}");
        }
    }
}
