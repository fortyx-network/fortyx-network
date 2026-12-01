//! FORTYX resident-net stability sampler — Rust port of
//! stability-24h/sample.py.
//!
//! Live mode (default) mirrors the Python main() exactly:
//!   ssh -F ~/.ssh/config zeronyth-vps-ts  "~/fortyx/venv/bin/python" -
//! with probe.py (byte-identical to the Python PROBE string) on stdin,
//! then anomaly evaluation, appends to samples.jsonl / anomalies.jsonl in
//! the directory of this executable (Python uses the script's directory),
//! and the one-line summary on stdout.
//!
//! Offline verification mode:
//!   fortyx-stability-sampler --replay FIXTURE_samples.jsonl [--anomalies FIXTURE_anomalies.jsonl]
//! Replays recorded samples without any SSH/VPS access and without writing
//! anything: per-line JSON round-trip (parse -> CPython-style dumps) check,
//! evaluate() check against the recorded anomalies, reconstruction of the
//! summary lines (stdout), and optionally the anomalies.jsonl line check.

mod evaluate;
mod pydump;
mod pyrepr;

use serde_json::{Map, Value};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PROBE: &str = include_str!("../probe.py");

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|m| m.get(key))
}

/// The one-line summary, byte-identical to the Python f-string in main().
fn summary_line(label: &str, sample: &Value, anomalies: &[Value]) -> String {
    let ag = get(sample, "agreement").cloned().unwrap_or(Value::Null);
    let tip_max = get(&ag, "tip_max").cloned().unwrap_or(Value::Null);
    let finalized = get(&ag, "finalized_height").cloned().unwrap_or(Value::Null);
    let mismatch = get(&ag, "mismatch_heights").cloned().unwrap_or(Value::Null);
    let peers = get(sample, "p2p").and_then(|p| get(p, "peers_connected"));
    let ms_med = get(sample, "evm_rpc")
        .and_then(|e| get(e, "eth_blockNumber"))
        .and_then(|b| get(b, "ms_median"));
    let cert_days = get(sample, "certs")
        .and_then(|c| get(c, "node0.pem"))
        .and_then(|leaf| get(leaf, "days_remaining"));
    let kinds: Vec<Value> = anomalies
        .iter()
        .filter_map(|a| get(a, "kind").cloned())
        .collect();
    format!(
        "[{label}] {} tip={} finalized={} mismatch={} peers={} evm_block_ms_med={} cert_days={} anomalies={}",
        pyrepr::py_str(get(sample, "ts_utc").unwrap_or(&Value::Null)),
        pyrepr::py_str(&tip_max),
        pyrepr::py_str(&finalized),
        pyrepr::py_repr(&mismatch),
        pyrepr::py_scalar(peers),
        pyrepr::py_scalar(ms_med),
        pyrepr::py_scalar(cert_days),
        pyrepr::py_repr(&Value::Array(kinds)),
    )
}

/// datetime.now(timezone.utc).isoformat() equivalent.
fn utc_now_iso() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = now.as_secs() as i64;
    let micros = now.subsec_micros();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let frac = if micros > 0 {
        format!(".{micros:06}")
    } else {
        String::new()
    };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}{frac}+00:00")
}

fn home_dir() -> String {
    std::env::var("HOME").unwrap_or_default()
}

/// Run the SSH probe exactly like the Python main(); on probe failure print
/// "PROBE FAILED: ..." to stderr and return None (caller exits 1).
fn run_probe() -> Option<Value> {
    let config = format!("{}/.ssh/config", home_dir());
    let mut child = Command::new("ssh")
        .args([
            "-F",
            &config,
            "zeronyth-vps-ts",
            "~/fortyx/venv/bin/python",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let mut stdin = child.stdin.take()?;
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(PROBE.as_bytes());
        let _ = stdin.flush();
    });
    let mut stdout_h = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout_h.read_to_string(&mut buf);
        buf
    });
    let mut stderr_h = child.stderr.take()?;
    let err_reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stderr_h.read_to_string(&mut buf);
        buf
    });

    // subprocess.run(..., timeout=120) equivalent.
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    eprintln!("PROBE FAILED: ssh probe timed out after 120s");
                    return None;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => break None,
        }
    };
    let _ = writer.join();
    let stdout = reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    let status = status?;
    if !status.success() {
        let tail: String = {
            let chars: Vec<char> = stderr.chars().collect();
            let start = chars.len().saturating_sub(500);
            chars[start..].iter().collect()
        };
        eprintln!("PROBE FAILED: {tail}");
        return None;
    }
    let last = stdout.trim().lines().last()?;
    serde_json::from_str(last).ok()
}

fn live_main(label: &str, dir: &std::path::Path) -> i32 {
    let Some(mut sample) = run_probe() else {
        return 1;
    };
    let samples_path = dir.join("samples.jsonl");
    let anomalies_path = dir.join("anomalies.jsonl");

    let obj = sample.as_object_mut().expect("probe output must be a JSON object");
    obj.insert("label".to_string(), Value::String(label.to_string()));
    obj.insert("sampled_at_local".to_string(), Value::String(utc_now_iso()));

    // prev = last line of samples.jsonl, if any
    let prev: Option<Value> = std::fs::read_to_string(&samples_path).ok().and_then(|text| {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            trimmed
                .lines()
                .last()
                .and_then(|l| serde_json::from_str(l).ok())
        }
    });

    let anomalies = evaluate::evaluate(&sample, prev.as_ref());
    sample
        .as_object_mut()
        .unwrap()
        .insert("anomalies".to_string(), Value::Array(anomalies.clone()));

    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&samples_path)
    {
        let _ = writeln!(f, "{}", pydump::dumps(&sample));
    }
    let ts = get(&sample, "ts_utc").cloned().unwrap_or(Value::Null);
    for a in &anomalies {
        let mut m = Map::new();
        m.insert("ts_utc".to_string(), ts.clone());
        if let Some(am) = a.as_object() {
            for (k, v) in am {
                m.insert(k.clone(), v.clone());
            }
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&anomalies_path)
        {
            let _ = writeln!(f, "{}", pydump::dumps(&Value::Object(m)));
        }
    }

    println!("{}", summary_line(label, &sample, &anomalies));
    0
}

/// Strip the keys main() adds after parsing the probe output, restoring the
/// dict evaluate() originally saw.
fn probe_view(sample: &Value) -> Value {
    let mut v = sample.clone();
    if let Some(m) = v.as_object_mut() {
        m.remove("label");
        m.remove("sampled_at_local");
        m.remove("anomalies");
    }
    v
}

fn replay_main(samples_path: &str, anomalies_path: Option<&str>) -> i32 {
    let text = match std::fs::read_to_string(samples_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("REPLAY cannot read {samples_path}: {e}");
            return 1;
        }
    };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut roundtrip_ok = 0usize;
    let mut eval_ok = 0usize;
    let mut expected_anomaly_lines: Vec<String> = Vec::new();
    let mut prev: Option<Value> = None;
    let mut failures = 0usize;

    for (i, line) in lines.iter().enumerate() {
        let sample: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("REPLAY line {}: JSON parse failed: {e}", i + 1);
                failures += 1;
                continue;
            }
        };
        // 1) round-trip: parse -> CPython-style dumps must equal the raw line
        if pydump::dumps(&sample) == *line {
            roundtrip_ok += 1;
        } else {
            eprintln!("REPLAY line {}: round-trip mismatch", i + 1);
            failures += 1;
        }
        // 2) evaluate() must reproduce the recorded anomalies
        let view = probe_view(&sample);
        let computed = evaluate::evaluate(&view, prev.as_ref());
        let recorded = get(&sample, "anomalies").cloned().unwrap_or(Value::Null);
        if pydump::dumps(&Value::Array(computed.clone())) == pydump::dumps(&recorded) {
            eval_ok += 1;
        } else {
            eprintln!(
                "REPLAY line {}: evaluate mismatch\n  recorded: {}\n  computed: {}",
                i + 1,
                pydump::dumps(&recorded),
                pydump::dumps(&Value::Array(computed.clone()))
            );
            failures += 1;
        }
        // 3) summary line (stdout, for external diffing against the Python port)
        let label = get(&sample, "label")
            .and_then(|l| l.as_str())
            .unwrap_or("hourly");
        println!("{}", summary_line(label, &view, &computed));
        // expected anomalies.jsonl lines, in append order
        if let Some(recs) = recorded.as_array() {
            let ts = get(&sample, "ts_utc").cloned().unwrap_or(Value::Null);
            for a in recs {
                let mut m = Map::new();
                m.insert("ts_utc".to_string(), ts.clone());
                if let Some(am) = a.as_object() {
                    for (k, v) in am {
                        m.insert(k.clone(), v.clone());
                    }
                }
                expected_anomaly_lines.push(pydump::dumps(&Value::Object(m)));
            }
        }
        prev = Some(sample);
    }

    let mut anomaly_file_note = String::new();
    if let Some(path) = anomalies_path {
        match std::fs::read_to_string(path) {
            Ok(atext) => {
                let actual: Vec<&str> =
                    atext.lines().filter(|l| !l.trim().is_empty()).collect();
                let exp: Vec<&str> = expected_anomaly_lines.iter().map(|s| s.as_str()).collect();
                if actual == exp {
                    anomaly_file_note = format!(
                        ", anomalies.jsonl lines {}/{} match",
                        actual.len(),
                        exp.len()
                    );
                } else {
                    eprintln!(
                        "REPLAY anomalies file mismatch: actual {} lines vs expected {}",
                        actual.len(),
                        exp.len()
                    );
                    for (j, (a, e)) in actual.iter().zip(exp.iter()).enumerate() {
                        if a != e {
                            eprintln!("  first difference at line {}:\n    actual:   {a}\n    expected: {e}", j + 1);
                            break;
                        }
                    }
                    failures += 1;
                }
            }
            Err(e) => {
                eprintln!("REPLAY cannot read {path}: {e}");
                failures += 1;
            }
        }
    }

    eprintln!(
        "REPLAY roundtrip {}/{} lines, evaluate {}/{} samples{}",
        roundtrip_ok,
        lines.len(),
        eval_ok,
        lines.len(),
        anomaly_file_note
    );
    if failures == 0 {
        0
    } else {
        1
    }
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg_value = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1).cloned())
    };

    if let Some(fixture) = arg_value("--replay") {
        let anomalies = arg_value("--anomalies");
        return std::process::ExitCode::from(replay_main(&fixture, anomalies.as_deref()) as u8);
    }

    let label = arg_value("--label").unwrap_or_else(|| "hourly".to_string());
    let dir = match arg_value("--dir") {
        Some(d) => std::path::PathBuf::from(d),
        None => std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::path::PathBuf::from(".")),
    };
    std::process::ExitCode::from(live_main(&label, &dir) as u8)
}
