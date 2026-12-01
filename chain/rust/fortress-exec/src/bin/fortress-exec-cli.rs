//! fortress-exec-cli — driver for the Rust unified-schedule differential
//! harness and benchmarks. All modes speak JSON on stdout; failures are
//! reported as {"ok": false, "error": "..."} with exit code 1.
//!
//! Modes:
//!   exec-txs --input FILE  {state, genesis_hash, blocks:[{height, txs}],
//!                           shards?, workers?}
//!       Runs every block through fortress_exec::engine::execute_block,
//!       threading the state. Per block: {height, ok, state_digest,
//!       state_root, info} or {height, ok:false, error}; a rejected block
//!       stops the chain (later blocks are not executed).
//!   bench    --input FILE  {state, genesis_hash, blocks:[{height, txs}],
//!                           mode: "seq"|"sched", repeats?, shards?,
//!                           workers?}
//!       Times `repeats` full passes over the block list, each starting
//!       from a fresh clone of the initial state. "seq" is the canonical
//!       sequential reference (per-block clone, like Python's
//!       execute_block_serial); "sched" is the unified schedule.

use fortress_core::core;
use fortress_core::json::{digest, Json};
use fortress_exec::engine;
use fortress_exec::waves::execute_block_sequential;
use std::time::Instant;

fn fail(message: &str) -> ! {
    println!(
        "{}",
        serde_json::json!({"ok": false, "error": message}).to_string()
    );
    std::process::exit(1);
}

fn print_json(value: &Json) {
    match value.to_serde() {
        Ok(v) => println!("{}", serde_json::to_string(&v).unwrap()),
        Err(e) => fail(&e),
    }
}

fn read_input(args: &[String]) -> Json {
    let pos = args
        .iter()
        .position(|a| a == "--input")
        .unwrap_or_else(|| fail("--input required"));
    let path = args.get(pos + 1).unwrap_or_else(|| fail("--input needs a path"));
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("read input: {e}")));
    Json::parse(&text).unwrap_or_else(|e| fail(&e))
}

fn obj(entries: Vec<(&str, Json)>) -> Json {
    Json::Object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn genesis_hash_of(input: &Json) -> Option<String> {
    input
        .get("genesis_hash")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn blocks_of(input: &Json) -> Vec<(i128, Vec<Json>)> {
    input
        .get("blocks")
        .and_then(|b| b.as_list())
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|block| {
            let height = block.get("height").and_then(|v| v.as_int()).unwrap_or(0);
            let txs = block
                .get("txs")
                .and_then(|t| t.as_list())
                .cloned()
                .unwrap_or_default();
            (height, txs)
        })
        .collect()
}

fn exec_txs(input: &Json) {
    let genesis_hash = genesis_hash_of(input);
    let gh = genesis_hash.as_deref();
    let shards = input.get("shards").and_then(|v| v.as_int()).unwrap_or(4) as usize;
    let workers = input.get("workers").and_then(|v| v.as_int()).unwrap_or(4) as usize;
    let blocks = blocks_of(input);
    let mut state = input.get("state").cloned().unwrap_or(Json::Null);
    let mut results: Vec<Json> = Vec::new();
    let mut stopped = false;
    for (height, txs) in &blocks {
        match engine::execute_block(&state, txs, *height, gh, shards, workers) {
            Ok((next, info)) => {
                results.push(obj(vec![
                    ("height", Json::Int(*height)),
                    ("ok", Json::Bool(true)),
                    ("state_digest", Json::Str(digest(&next))),
                    ("state_root", Json::Str(core::state_root(&next))),
                    ("info", info.to_json()),
                ]));
                state = next;
            }
            Err(e) => {
                results.push(obj(vec![
                    ("height", Json::Int(*height)),
                    ("ok", Json::Bool(false)),
                    ("error", Json::Str(e.0.clone())),
                ]));
                stopped = true;
                break;
            }
        }
    }
    print_json(&obj(vec![
        ("ok", Json::Bool(true)),
        ("stopped_on_reject", Json::Bool(stopped)),
        ("results", Json::List(results)),
        ("final_state_digest", Json::Str(digest(&state))),
    ]));
}

fn bench(input: &Json) {
    let genesis_hash = genesis_hash_of(input);
    let gh = genesis_hash.as_deref();
    let mode = input
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if mode != "seq" && mode != "sched" {
        fail("bench mode must be \"seq\" or \"sched\"");
    }
    let repeats = input.get("repeats").and_then(|v| v.as_int()).unwrap_or(3) as usize;
    let shards = input.get("shards").and_then(|v| v.as_int()).unwrap_or(4) as usize;
    let workers = input.get("workers").and_then(|v| v.as_int()).unwrap_or(4) as usize;
    let blocks = blocks_of(input);
    let initial = input.get("state").cloned().unwrap_or(Json::Null);
    let total_txs: usize = blocks.iter().map(|(_, txs)| txs.len()).sum();
    let mut times: Vec<f64> = Vec::new();
    let mut final_digest = String::new();
    for _ in 0..repeats.max(1) {
        let mut state = initial.clone();
        let started = Instant::now();
        for (height, txs) in &blocks {
            let result = if mode == "seq" {
                execute_block_sequential(&state, txs, *height, gh).map(|s| (s, ()))
            } else {
                engine::execute_block(&state, txs, *height, gh, shards, workers)
                    .map(|(s, _)| (s, ()))
            };
            match result {
                Ok((next, _)) => state = next,
                Err(e) => fail(&format!("bench block at height {height} rejected: {}", e.0)),
            }
        }
        times.push(started.elapsed().as_secs_f64());
        final_digest = digest(&state);
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = times[times.len() / 2];
    let total_all = (total_txs * repeats.max(1)) as f64;
    let total_secs: f64 = times.iter().sum();
    print_json(&obj(vec![
        ("ok", Json::Bool(true)),
        ("mode", Json::Str(mode)),
        ("repeats", Json::Int(repeats.max(1) as i128)),
        ("txs_per_pass", Json::Int(total_txs as i128)),
        (
            "median_seconds_per_pass",
            Json::Str(format!("{median:.4}")),
        ),
        (
            "median_tps",
            Json::Str(format!("{:.1}", total_txs as f64 / median)),
        ),
        (
            "aggregate_tps",
            Json::Str(format!("{:.1}", total_all / total_secs)),
        ),
        ("final_state_digest", Json::Str(final_digest)),
    ]));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("");
    match mode {
        "exec-txs" => {
            let input = read_input(&args);
            exec_txs(&input);
        }
        "bench" => {
            let input = read_input(&args);
            bench(&input);
        }
        _ => fail("mode must be exec-txs or bench"),
    }
}
