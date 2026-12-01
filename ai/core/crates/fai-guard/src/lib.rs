//! fai-guard: resource guard for FORTYX AI Core training jobs.
//!
//! Enforces a hard envelope around a training process that shares a host
//! with production services:
//!   * memory (RSS) ceiling — the primary hard limit, checked periodically
//!     by a monitor thread; on breach the guard "trips" and the training
//!     loop is expected to stop safely at its next `check()` call.
//!   * thread-count ceiling — monitored and recorded (the training runtime
//!     is single-threaded by design; the monitor itself is the only extra
//!     thread, so a healthy process reports exactly 2 threads).
//!   * CPU usage — sampled and logged (informational on a shared host).
//!
//! All samples are kept in memory and optionally appended to a log file so
//! a run's peak RSS / CPU profile can be reported afterwards.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct GuardConfig {
    /// Hard RSS ceiling in bytes. Breach => automatic stop.
    pub max_rss_bytes: u64,
    /// Expected maximum number of OS threads in the process (monitored).
    pub max_threads: u64,
    /// Sampling interval for the monitor thread.
    pub check_interval: Duration,
    /// Optional path of a text log receiving one line per sample.
    pub log_path: Option<PathBuf>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig {
            // ~4 GiB envelope sized for co-existence with resident services.
            max_rss_bytes: 4 * 1024 * 1024 * 1024,
            max_threads: 2,
            check_interval: Duration::from_millis(250),
            log_path: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Sample {
    pub elapsed_ms: u64,
    pub rss_bytes: u64,
    pub cpu_percent: f64,
    pub threads: u64,
}

#[derive(Debug)]
pub enum GuardError {
    Tripped(String),
}

impl std::fmt::Display for GuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GuardError::Tripped(reason) => write!(f, "resource guard tripped: {reason}"),
        }
    }
}
impl std::error::Error for GuardError {}

struct Shared {
    samples: Mutex<Vec<Sample>>,
    tripped: Mutex<Option<String>>,
    peak_rss: Mutex<u64>,
    thread_overruns: Mutex<u64>,
}

pub struct ResourceGuard {
    shared: Arc<Shared>,
    shutdown: Arc<AtomicBool>,
    monitor: Option<JoinHandle<()>>,
    config: GuardConfig,
}

/// Read current RSS in bytes from /proc/self/status (VmRSS, KiB).
pub fn read_rss_bytes() -> u64 {
    if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kib: u64 = rest
                    .trim()
                    .trim_end_matches("kB")
                    .trim()
                    .parse()
                    .unwrap_or(0);
                return kib * 1024;
            }
        }
    }
    0
}

/// Read current OS thread count from /proc/self/status.
pub fn read_thread_count() -> u64 {
    if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Threads:") {
                return rest.trim().parse().unwrap_or(0);
            }
        }
    }
    0
}

/// Read (utime + stime) in clock ticks from /proc/self/stat.
fn read_cpu_ticks() -> u64 {
    if let Ok(text) = std::fs::read_to_string("/proc/self/stat") {
        // comm may contain spaces/parens; fields after the last ')' are
        // 0-indexed from field 3, so utime (field 14) is index 11 and
        // stime (field 15) is index 12 of the remainder.
        if let Some(pos) = text.rfind(')') {
            let rest: Vec<&str> = text[pos + 1..].split_whitespace().collect();
            if rest.len() > 12 {
                let utime: u64 = rest[11].parse().unwrap_or(0);
                let stime: u64 = rest[12].parse().unwrap_or(0);
                return utime + stime;
            }
        }
    }
    0
}

const CLK_TCK: f64 = 100.0; // standard Linux USER_HZ on x86_64

impl ResourceGuard {
    pub fn start(config: GuardConfig) -> ResourceGuard {
        let shared = Arc::new(Shared {
            samples: Mutex::new(Vec::new()),
            tripped: Mutex::new(None),
            peak_rss: Mutex::new(0),
            thread_overruns: Mutex::new(0),
        });
        let shutdown = Arc::new(AtomicBool::new(false));
        let log_file = config.log_path.as_ref().and_then(|p| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .ok()
                .map(|f| Arc::new(Mutex::new(f)))
        });

        let mon_shared = Arc::clone(&shared);
        let mon_shutdown = Arc::clone(&shutdown);
        let mon_config = config.clone();
        let monitor = std::thread::Builder::new()
            .name("fai-guard-monitor".to_string())
            .spawn(move || {
                let started = Instant::now();
                let mut last_ticks = read_cpu_ticks();
                let mut last_at = Instant::now();
                loop {
                    if mon_shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(mon_config.check_interval);
                    let rss = read_rss_bytes();
                    let threads = read_thread_count();
                    let now = Instant::now();
                    let ticks = read_cpu_ticks();
                    let wall = now.duration_since(last_at).as_secs_f64();
                    let cpu_percent = if wall > 0.0 {
                        ((ticks - last_ticks) as f64 / CLK_TCK) / wall * 100.0
                    } else {
                        0.0
                    };
                    last_ticks = ticks;
                    last_at = now;

                    let sample = Sample {
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        rss_bytes: rss,
                        cpu_percent,
                        threads,
                    };
                    {
                        let mut peak = mon_shared.peak_rss.lock().unwrap();
                        if rss > *peak {
                            *peak = rss;
                        }
                    }
                    if threads > mon_config.max_threads {
                        *mon_shared.thread_overruns.lock().unwrap() += 1;
                    }
                    if let Some(f) = &log_file {
                        let mut f = f.lock().unwrap();
                        let _ = writeln!(
                            f,
                            "t_ms={} rss_mb={:.1} cpu_pct={:.1} threads={}",
                            sample.elapsed_ms,
                            rss as f64 / 1_048_576.0,
                            cpu_percent,
                            threads
                        );
                        let _ = f.flush();
                    }
                    {
                        let mut samples = mon_shared.samples.lock().unwrap();
                        if samples.len() < 1_000_000 {
                            samples.push(sample);
                        }
                    }
                    if rss > mon_config.max_rss_bytes {
                        let mut tripped = mon_shared.tripped.lock().unwrap();
                        if tripped.is_none() {
                            *tripped = Some(format!(
                                "RSS {} bytes exceeded limit {} bytes",
                                rss, mon_config.max_rss_bytes
                            ));
                        }
                    }
                }
            })
            .expect("failed to spawn guard monitor thread");

        ResourceGuard {
            shared,
            shutdown,
            monitor: Some(monitor),
            config,
        }
    }

    /// Call from the training loop every step. Returns Err once the guard
    /// has tripped; the caller must stop safely (e.g. checkpoint & exit).
    pub fn check(&self) -> Result<(), GuardError> {
        if let Some(reason) = self.shared.tripped.lock().unwrap().clone() {
            return Err(GuardError::Tripped(reason));
        }
        Ok(())
    }

    pub fn tripped_reason(&self) -> Option<String> {
        self.shared.tripped.lock().unwrap().clone()
    }

    pub fn peak_rss_bytes(&self) -> u64 {
        *self.shared.peak_rss.lock().unwrap()
    }

    pub fn thread_overruns(&self) -> u64 {
        *self.shared.thread_overruns.lock().unwrap()
    }

    pub fn samples(&self) -> Vec<Sample> {
        self.shared.samples.lock().unwrap().clone()
    }

    pub fn config(&self) -> &GuardConfig {
        &self.config
    }
}

impl Drop for ResourceGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.monitor.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_trips_on_tiny_rss_limit() {
        // Any live process has RSS far above 1 KiB, so this must trip.
        let guard = ResourceGuard::start(GuardConfig {
            max_rss_bytes: 1024,
            max_threads: 64,
            check_interval: Duration::from_millis(10),
            log_path: None,
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if guard.check().is_err() {
                break;
            }
            assert!(Instant::now() < deadline, "guard never tripped");
            std::thread::sleep(Duration::from_millis(10));
        }
        let reason = guard.tripped_reason().expect("reason recorded");
        assert!(reason.contains("exceeded limit"), "reason: {reason}");
        assert!(guard.peak_rss_bytes() > 1024);
    }

    #[test]
    fn guard_stays_quiet_under_generous_limit() {
        let guard = ResourceGuard::start(GuardConfig {
            max_rss_bytes: 64 * 1024 * 1024 * 1024,
            max_threads: 10_000,
            check_interval: Duration::from_millis(10),
            log_path: None,
        });
        std::thread::sleep(Duration::from_millis(120));
        guard.check().expect("must not trip under a generous limit");
        assert!(guard.peak_rss_bytes() > 0, "monitor must have sampled");
        assert!(!guard.samples().is_empty());
    }

    #[test]
    fn rss_and_thread_readings_are_sane() {
        assert!(read_rss_bytes() > 1_000_000, "process RSS should exceed 1 MB");
        assert!(read_thread_count() >= 1);
    }
}
