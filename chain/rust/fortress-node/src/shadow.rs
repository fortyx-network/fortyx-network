//! Stage-3 shadow mode: a read-only Rust follower of a live devnet.
//! It never sends votes or commits; it only pulls /chain/summary +
//! /chain/blocks pages through the verified-history cache (which
//! re-executes every block through exec::commit (the node's routed
//! execution layer), checking the BFT
//! certificate, the state root and supply conservation), mirrors each
//! verified block into its own sqlite KV home, and asserts the locally
//! recomputed state root equals the announced one at every height.
//! A divergence or verification failure is a hard stop (exit code 2);
//! transient peer errors are retried until the timeout (exit code 3).

use crate::coordinator::{Coordinator, HistoryCache};
use fortress_core::core;
use fortress_core::json::Json;
use fortress_core::store::NodeStore;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn get_str<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    value.get(key).and_then(|v| v.as_str())
}

fn height_of(chain: &Json) -> usize {
    chain
        .get("blocks")
        .and_then(|b| b.as_list())
        .map(|b| b.len())
        .unwrap_or(0)
}

fn is_fatal(message: &str) -> bool {
    [
        "differs",
        "divergence",
        "diverged",
        "rollback",
        "inconsistent",
        "mutation",
        "mismatch",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}

pub struct ShadowOutcome {
    pub height: i128,
    pub blocks_verified: u64,
    pub tip: String,
    pub state_root: String,
}

pub fn run_shadow(
    network_home: &Path,
    shadow_home: &Path,
    max_blocks: i128,
    timeout_secs: u64,
) -> Result<ShadowOutcome, (i32, String)> {
    let coord = Coordinator::open(network_home)
        .map_err(|e| (2, format!("cannot open network home: {}", e.0)))?;
    std::fs::create_dir_all(shadow_home)
        .map_err(|e| (2, format!("cannot create shadow home: {e}")))?;
    let db_path: PathBuf = shadow_home.join("chain.kv.sqlite3");
    let mut store: Option<NodeStore> = None;
    let mut shadow_chain: Option<Json> = None;
    if db_path.exists() && shadow_home.join("chain.json").exists() {
        match fortress_core::store::open_node_chain(shadow_home) {
            Ok((chain, node_store)) => {
                println!(
                    "SHADOW resume height={} tip={}",
                    height_of(&chain),
                    chain
                        .get("blocks")
                        .and_then(|b| b.as_list())
                        .and_then(|b| b.last())
                        .and_then(|b| get_str(b, "hash"))
                        .unwrap_or("")
                );
                store = Some(node_store);
                shadow_chain = Some(chain);
            }
            Err(exc) => return Err((2, format!("shadow home unreadable: {}", exc.0))),
        }
    }
    let mut cache = HistoryCache::default();
    let mut verified: u64 = 0;
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        let mut progressed = false;
        let mut last_error = String::new();
        for port in coord.ports.clone() {
            match cache.synchronize(&coord.client, port) {
                Ok(snapshot) => {
                    // Mirror every newly verified block into the shadow KV.
                    let target = height_of(&snapshot);
                    if shadow_chain.is_none() {
                        let node_store = NodeStore::open(&db_path)
                            .map_err(|e| (2, format!("shadow store: {}", e.0)))?;
                        node_store
                            .import_chain(&snapshot)
                            .map_err(|e| (2, format!("shadow import: {}", e.0)))?;
                        let fingerprint =
                            fortress_core::store::export_chain_json(shadow_home, &snapshot)
                                .map_err(|e| (2, format!("shadow export: {}", e.0)))?;
                        node_store
                            .meta_set("chain_json_sha3", &Json::Str(fingerprint))
                            .map_err(|e| (2, format!("shadow meta: {}", e.0)))?;
                        let genesis = snapshot
                            .get("genesis")
                            .and_then(|g| get_str(g, "hash"))
                            .unwrap_or("")
                            .to_string();
                        println!("SHADOW genesis={genesis} imported height={target}");
                        store = Some(node_store);
                        shadow_chain = Some((*snapshot).clone());
                        verified += target as u64;
                    }
                    let mut current = shadow_chain.clone().unwrap();
                    let blocks = snapshot
                        .get("blocks")
                        .and_then(|b| b.as_list())
                        .cloned()
                        .unwrap_or_default();
                    while height_of(&current) < target {
                        let block = blocks[height_of(&current)].clone();
                        let prev_state =
                            current.get("state").cloned().unwrap_or(Json::Null);
                        let mut next = current.clone();
                        crate::exec::commit(&mut next, &block).map_err(|e| {
                            (2, format!("shadow re-execution failed: {}", e.0))
                        })?;
                        let next_state = next.get("state").cloned().unwrap_or(Json::Null);
                        // The cache already verified this block; the local
                        // re-execution + state-root assertion is the
                        // shadow's own independent check.
                        let announced = get_str(&block, "state_root").unwrap_or("");
                        let computed = core::state_root(&next_state);
                        if announced != computed {
                            return Err((2, format!(
                                "STATE ROOT MISMATCH at height {}: announced {announced} != computed {computed}",
                                height_of(&next)
                            )));
                        }
                        store
                            .as_ref()
                            .unwrap()
                            .append_block(&block, &prev_state, &next_state)
                            .map_err(|e| (2, format!("shadow append: {}", e.0)))?;
                        println!(
                            "SHADOW OK height={} state_root={} tip={}",
                            height_of(&next),
                            announced,
                            get_str(&block, "hash").unwrap_or("")
                        );
                        verified += 1;
                        current = next;
                    }
                    shadow_chain = Some(current);
                    progressed = true;
                    break;
                }
                Err(exc) => {
                    if is_fatal(&exc.0) {
                        return Err((2, format!("verification failed: {}", exc.0)));
                    }
                    last_error = exc.0.clone();
                }
            }
        }
        let height = shadow_chain.as_ref().map(height_of).unwrap_or(0) as i128;
        if max_blocks > 0 && height >= max_blocks {
            let chain = shadow_chain.unwrap();
            let state = chain.get("state").cloned().unwrap_or(Json::Null);
            return Ok(ShadowOutcome {
                height,
                blocks_verified: verified,
                tip: chain
                    .get("blocks")
                    .and_then(|b| b.as_list())
                    .and_then(|b| b.last())
                    .and_then(|b| get_str(b, "hash"))
                    .unwrap_or("")
                    .to_string(),
                state_root: core::state_root(&state),
            });
        }
        if Instant::now() > deadline {
            return Err((3, format!(
                "shadow timed out at height {height} (last error: {last_error})"
            )));
        }
        if !progressed {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}
