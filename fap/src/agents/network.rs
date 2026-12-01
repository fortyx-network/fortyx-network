//! Network Agent support: chain health snapshots and anomaly assessment.
//!
//! Read-only by construction — everything here is derived from committed
//! chain state via [`ChainClient`]. The local testnet finalises one tx
//! per block, so the TPS figure is reported as *observed committed
//! throughput over the sampling window*, never as a capacity claim.

use crate::chain::{ChainClient, ChainStats};
use crate::error::FapResult;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct NetworkSnapshot {
    /// Unix seconds when the snapshot was taken (caller-supplied so
    /// assessments are deterministic in tests).
    pub taken_at: u64,
    pub height: i64,
    pub state_root: String,
    pub stats: ChainStats,
    /// Mean committed transactions per block over the chain's history.
    pub avg_txs_per_block: f64,
}

pub fn take_snapshot(chain: &dyn ChainClient, taken_at: u64) -> FapResult<NetworkSnapshot> {
    let stats = chain.chain_stats()?;
    let state = chain.state_snapshot()?;
    let avg = if stats.total_blocks > 0 {
        stats.total_txs as f64 / stats.total_blocks as f64
    } else {
        0.0
    };
    Ok(NetworkSnapshot {
        taken_at,
        height: stats.height,
        state_root: fortress_core::core::state_root(&state),
        stats,
        avg_txs_per_block: avg,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Anomaly {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthAssessment {
    pub healthy: bool,
    /// Observed committed throughput between the first and last sample
    /// (tx/second), when the window supports computing it.
    pub observed_tps: Option<f64>,
    pub anomalies: Vec<Anomaly>,
}

/// Assess a time-ordered series of snapshots (oldest first).
///
/// Anomalies detected:
/// - `height_stall`: the height did not advance across a window of at
///   least `stall_window_secs` (needs ≥ 2 samples).
/// - `height_regression`: height went backwards between samples.
/// - `root_mismatch`: the state root changed while the height did not
///   (impossible on a correct chain; indicates view corruption).
/// - `validator_set_missing`: the validator count is unknown or zero.
pub fn assess_health(samples: &[NetworkSnapshot], stall_window_secs: u64) -> HealthAssessment {
    let mut anomalies = vec![];
    let mut observed_tps = None;
    if let (Some(first), Some(last)) = (samples.first(), samples.last()) {
        if samples.len() >= 2 {
            let dt = last.taken_at.saturating_sub(first.taken_at);
            if dt > 0 {
                let dtx = last.stats.total_txs - first.stats.total_txs;
                if dtx >= 0 {
                    observed_tps = Some(dtx as f64 / dt as f64);
                }
            }
            if dt >= stall_window_secs && last.height <= first.height {
                anomalies.push(Anomaly {
                    code: "height_stall".into(),
                    message: format!("height did not advance over {dt}s (stuck at {})", last.height),
                });
            }
        }
        if last.stats.validators.map(|v| v <= 0).unwrap_or(true) {
            anomalies.push(Anomaly {
                code: "validator_set_missing".into(),
                message: "validator set is empty or unknown".into(),
            });
        }
    }
    for w in samples.windows(2) {
        let (a, b) = (&w[0], &w[1]);
        if b.height < a.height {
            anomalies.push(Anomaly {
                code: "height_regression".into(),
                message: format!("height regressed {} -> {}", a.height, b.height),
            });
        }
        if b.height == a.height && b.state_root != a.state_root {
            anomalies.push(Anomaly {
                code: "root_mismatch".into(),
                message: format!("state root changed at constant height {}", a.height),
            });
        }
    }
    HealthAssessment { healthy: anomalies.is_empty(), observed_tps, anomalies }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::testutil::test_chain;

    fn snap(at: u64, height: i64, txs: i64, root: &str) -> NetworkSnapshot {
        NetworkSnapshot {
            taken_at: at,
            height,
            state_root: root.into(),
            stats: ChainStats { height, total_blocks: height, total_txs: txs, validators: Some(4), contracts: 0, grants: 0 },
            avg_txs_per_block: 1.0,
        }
    }

    #[test]
    fn snapshot_of_fresh_chain() {
        let (chain, _, _) = test_chain(1000);
        let s = take_snapshot(&chain, 100).unwrap();
        assert_eq!(s.height, 0);
        assert_eq!(s.stats.validators, Some(4));
        assert_eq!(s.stats.total_txs, 0);
    }

    #[test]
    fn stall_and_regression_detected() {
        let stalled = vec![snap(0, 5, 5, "r1"), snap(120, 5, 5, "r1")];
        let a = assess_health(&stalled, 60);
        assert!(!a.healthy);
        assert!(a.anomalies.iter().any(|x| x.code == "height_stall"));

        let regressed = vec![snap(0, 5, 5, "r1"), snap(10, 4, 5, "r2")];
        let a = assess_health(&regressed, 60);
        assert!(a.anomalies.iter().any(|x| x.code == "height_regression"));

        let growing = vec![snap(0, 5, 5, "r1"), snap(10, 8, 8, "r2")];
        let a = assess_health(&growing, 60);
        assert!(a.healthy, "{:?}", a.anomalies);
        assert_eq!(a.observed_tps, Some(0.3));
    }

    #[test]
    fn root_change_at_same_height_is_anomaly() {
        let s = vec![snap(0, 5, 5, "r1"), snap(10, 5, 5, "rX")];
        let a = assess_health(&s, 60);
        assert!(a.anomalies.iter().any(|x| x.code == "root_mismatch"));
    }
}
