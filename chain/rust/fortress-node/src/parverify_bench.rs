//! Micro-bench for parallel signature pre-verification
//! (`fortress_core::core::preverify_block_signatures`), measuring the
//! verification pass over synthetic blocks of already-signed transfer
//! transactions: sequential (FORTYX_VERIFY_THREADS=1 semantics) versus
//! parallel on this machine's cores.  Ignored by default; run with:
//!
//!   cargo test -p fortress-node parverify_bench -- --ignored --nocapture
//!
//! The verification cache is cleared before every timed repetition, so
//! each run performs real cryptographic verification of every
//! signature.  Timings include job extraction (canonicalisation of
//! each transaction), which both arms pay identically.  See
//! docs/PARALLEL_VERIFY_20261118.md.

#[cfg(test)]
mod bench {
    use crate::wallet;
    use fortress_core::core;
    use fortress_core::crypto;
    use fortress_core::json::Json;
    use std::time::Instant;

    fn signed_transfers(algorithm: &str, n: usize) -> Vec<Json> {
        let from = wallet::new_wallet(algorithm).unwrap();
        let to = wallet::new_wallet(algorithm).unwrap();
        let to_addr = to
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        (1..=n as i128)
            .map(|nonce| {
                core::create_signed_tx(
                    &from,
                    &to_addr,
                    10,
                    nonce,
                    "transfer",
                    Json::obj(),
                    None,
                    None,
                )
                .unwrap()
            })
            .collect()
    }

    /// Best of 3 repetitions, in milliseconds.
    fn timeit(txs: &[Json], threads: usize) -> f64 {
        let mut best = f64::INFINITY;
        for _ in 0..3 {
            crypto::clear_verification_cache();
            let start = Instant::now();
            let results = core::preverify_block_signatures_with(txs, threads);
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            assert!(results.iter().all(|ok| *ok), "all signatures must verify");
            best = best.min(ms);
        }
        best
    }

    #[test]
    #[ignore]
    fn parverify_bench() {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        println!("available_parallelism = {cores}");
        for (algorithm, label) in [(crypto::PQC, "ML-DSA-65"), (crypto::DEMO, "Ed25519")] {
            for n in [400usize, 40usize] {
                let txs = signed_transfers(algorithm, n);
                let seq = timeit(&txs, 1);
                let par = timeit(&txs, 4);
                println!(
                    "{label} x{n}: sequential {seq:.1} ms | parallel(4) {par:.1} ms | speedup {:.2}x",
                    seq / par
                );
            }
        }
    }
}
