//! Resource guard for FORTYX AI (applied track).
//!
//! Design constraints (owner rules, milestone 1):
//! - At most 2 compute threads (a parallel FAP build shares this sandbox).
//! - Memory budget guideline: 4 GB RSS for the ML process. A monitor thread
//!   polls /proc/self/status and raises an abort flag when the limit (or a
//!   wall-clock limit) is exceeded; inference / training loops poll the flag
//!   and stop cleanly instead of being OOM-killed.
//! - Peak RSS is tracked so runs can report their real footprint.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Read this process's resident set size from /proc/self/status (VmRSS).
pub fn read_rss_bytes() -> u64 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                // Format: "VmRSS:   123456 kB"
                let kb: u64 = rest
                    .trim()
                    .trim_end_matches("kB")
                    .trim()
                    .parse()
                    .unwrap_or(0);
                return kb * 1024;
            }
        }
    }
    0
}

// glibc allocator trim: repeated large transient tensor allocations (candle
// CPU backend) otherwise ratchet RSS upward because freed blocks stay in
// per-thread arenas instead of returning to the OS. The guard's monitor
// thread calls this periodically so the RSS it enforces reflects pages the
// process actually needs.
extern "C" {
    fn malloc_trim(pad: usize) -> std::ffi::c_int;
}

/// Limit the global rayon pool (used by candle's CPU kernels and the
/// tokenizer) to `n` threads. Must be called once at program start.
pub fn limit_threads(n: usize) {
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .build_global();
    // The HF tokenizer spawns its own parallelism otherwise.
    std::env::set_var("TOKENIZERS_PARALLELISM", "false");
}

pub struct ResourceGuard {
    limit_bytes: u64,
    peak_rss_bytes: AtomicU64,
    abort: AtomicBool,
    abort_reason: Mutex<Option<String>>,
    started: Instant,
    max_wall: Duration,
}

impl ResourceGuard {
    /// Spawn the monitor thread. `limit_mb` is the RSS ceiling, `max_wall_secs`
    /// a hard wall-clock ceiling for the whole run.
    pub fn spawn(limit_mb: u64, max_wall_secs: u64) -> Arc<Self> {
        let guard = Arc::new(Self {
            limit_bytes: limit_mb * 1024 * 1024,
            peak_rss_bytes: AtomicU64::new(read_rss_bytes()),
            abort: AtomicBool::new(false),
            abort_reason: Mutex::new(None),
            started: Instant::now(),
            max_wall: Duration::from_secs(max_wall_secs),
        });
        let g = guard.clone();
        std::thread::spawn(move || {
            let mut tick = 0u64;
            loop {
                tick += 1;
                if tick % 10 == 0 {
                    // Once a second, hand freed arena pages back to the OS.
                    unsafe {
                        malloc_trim(0);
                    }
                }
                let rss = read_rss_bytes();
            g.peak_rss_bytes.fetch_max(rss, Ordering::Relaxed);
            if rss > g.limit_bytes {
                g.trigger_abort(format!(
                    "RSS {:.0} MB exceeded limit {} MB",
                    rss as f64 / 1e6,
                    g.limit_bytes / 1_000_000
                ));
            }
            if g.started.elapsed() > g.max_wall {
                g.trigger_abort(format!(
                    "wall-clock limit {} s exceeded",
                    g.max_wall.as_secs()
                ));
            }
            if g.abort.load(Ordering::Relaxed) {
                break;
            }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        guard
    }

    fn trigger_abort(&self, reason: String) {
        let mut slot = self.abort_reason.lock().unwrap();
        if slot.is_none() {
            *slot = Some(reason);
        }
        self.abort.store(true, Ordering::Relaxed);
    }

    /// Loops call this regularly; returns Err once the guard has aborted.
    pub fn check(&self) -> anyhow::Result<()> {
        if self.abort.load(Ordering::Relaxed) {
            let reason = self
                .abort_reason
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            anyhow::bail!("resource guard abort: {reason}");
        }
        Ok(())
    }

    pub fn is_aborted(&self) -> bool {
        self.abort.load(Ordering::Relaxed)
    }

    pub fn peak_rss_mb(&self) -> f64 {
        self.peak_rss_bytes.load(Ordering::Relaxed) as f64 / 1e6
    }

    pub fn current_rss_mb(&self) -> f64 {
        read_rss_bytes() as f64 / 1e6
    }

    pub fn elapsed_secs(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }
}
