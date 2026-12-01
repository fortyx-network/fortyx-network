//! FORTYX dedicated block explorer service — Rust port of
//! `fortress/explorer_service.py` (standalone, read-only).
//!
//! Same home layouts, same "most replicated head wins" source selection,
//! same SQLite index schema, same JSON API and response shapes.

use fortress_core::json::Json;
use fortress_ui::guard::RequestGuard;
use fortress_ui::httpx;
use fortress_ui::jsutil as J;
use fortress_ui::kv::KVReader;
use rusqlite::Connection;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const CSP: &str = "default-src 'none'; connect-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const MAX_RESPONSE: usize = 4_000_000;

// ---------------------------------------------------------------------------
// Errors: Api mirrors ExplorerError (status + message); Unavailable mirrors
// the Python handler's catch-all 503 {"error":"explorer snapshot unavailable"}.
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum Fail {
    Api(u16, String),
    Unavailable(&'static str),
}

type R<T> = Result<T, Fail>;

fn api_err(status: u16, msg: impl Into<String>) -> Fail {
    Fail::Api(status, msg.into())
}

// ---------------------------------------------------------------------------
// Chain source
// ---------------------------------------------------------------------------

enum BlockSeq {
    Kv { reader: Arc<KVReader>, n: i128, tip: String, genesis_hash: String },
    Full(Vec<Json>),
}

impl BlockSeq {
    fn len(&self) -> i128 {
        match self {
            BlockSeq::Kv { n, .. } => *n,
            BlockSeq::Full(v) => v.len() as i128,
        }
    }

    fn get(&self, index0: i128) -> R<Json> {
        match self {
            BlockSeq::Full(v) => {
                if index0 < 0 || index0 >= v.len() as i128 {
                    return Err(Fail::Unavailable("IndexError"));
                }
                Ok(v[index0 as usize].clone())
            }
            BlockSeq::Kv { reader, n, tip, .. } => {
                if index0 < 0 || index0 >= *n {
                    return Err(Fail::Unavailable("IndexError"));
                }
                kv_get(reader, index0 + 1, *n, tip)
            }
        }
    }

    fn last(&self) -> Option<Json> {
        let n = self.len();
        if n == 0 {
            None
        } else {
            self.get(n - 1).ok()
        }
    }

    /// Stream blocks with 0-based indices in [start, stop), with the same
    /// linkage checks `_KVBlocks._stream` applies.
    fn stream(&self, start: i128, stop: i128) -> Vec<R<Json>> {
        match self {
            BlockSeq::Full(v) => {
                let mut out = Vec::new();
                let mut i = start;
                while i < stop && i < v.len() as i128 {
                    out.push(Ok(v[i as usize].clone()));
                    i += 1;
                }
                out
            }
            BlockSeq::Kv { reader, genesis_hash, .. } => {
                let mut out = Vec::new();
                let mut parent = if start == 0 {
                    genesis_hash.clone()
                } else {
                    match kv_get(reader, start, i128::MAX, "") {
                        Ok(b) => b.get("hash").and_then(|h| h.as_str()).unwrap_or_default().to_string(),
                        Err(e) => {
                            out.push(Err(e));
                            return out;
                        }
                    }
                };
                let mut height = start + 1;
                while height <= stop {
                    match kv_get(reader, height, i128::MAX, "") {
                        Ok(block) => {
                            if block.get("parent_hash").and_then(|h| h.as_str()) != Some(parent.as_str()) {
                                out.push(Err(Fail::Unavailable("ValueError")));
                                return out;
                            }
                            parent = block.get("hash").and_then(|h| h.as_str()).unwrap_or_default().to_string();
                            out.push(Ok(block));
                        }
                        Err(e) => {
                            out.push(Err(e));
                            return out;
                        }
                    }
                    height += 1;
                }
                out
            }
        }
    }
}

fn kv_get(reader: &KVReader, height: i128, n: i128, tip: &str) -> R<Json> {
    let block = reader.block(height).ok_or(Fail::Unavailable("ValueError"))?;
    if block.get("height").and_then(|h| h.as_int()) != Some(height) {
        return Err(Fail::Unavailable("ValueError"));
    }
    if height == n && block.get("hash").and_then(|h| h.as_str()) != Some(tip) {
        return Err(Fail::Unavailable("ValueError"));
    }
    Ok(block)
}

struct Chain {
    genesis: Json,
    total_supply: Json,
    state: Json,
    blocks: BlockSeq,
}

struct ChainSource {
    home: PathBuf,
    mode: String,
    node_dirs: Vec<PathBuf>,
    markers: Mutex<Option<Vec<(String, i64, u64, u128)>>>,
    cached: Mutex<Option<Arc<Chain>>>,
    readers: Mutex<HashMap<String, Arc<KVReader>>>,
    source_node: Mutex<Option<i128>>,
}

impl ChainSource {
    fn new(home: &Path) -> ChainSource {
        let mut mode = "single".to_string();
        let mut node_dirs: Vec<PathBuf> = Vec::new();
        if home.is_dir() {
            let mut nodes: Vec<PathBuf> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(home) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with("node") && p.is_dir()
                        && (p.join("chain.json").exists() || p.join("chain.kv.sqlite3").exists())
                    {
                        nodes.push(p);
                    }
                }
            }
            nodes.sort();
            if !nodes.is_empty() {
                mode = "network".to_string();
                node_dirs = nodes;
            }
        }
        ChainSource {
            home: home.to_path_buf(),
            mode,
            node_dirs,
            markers: Mutex::new(None),
            cached: Mutex::new(None),
            readers: Mutex::new(HashMap::new()),
            source_node: Mutex::new(None),
        }
    }

    fn reader_for(&self, dir: &Path) -> Arc<KVReader> {
        let key = dir.to_string_lossy().to_string();
        let mut map = self.readers.lock().unwrap();
        map.entry(key).or_insert_with(|| Arc::new(KVReader::new(dir))).clone()
    }

    fn candidate_files(&self) -> Vec<PathBuf> {
        let dirs: Vec<PathBuf> = if self.mode == "network" { self.node_dirs.clone() } else { vec![self.home.clone()] };
        let mut files = Vec::new();
        for d in dirs {
            for name in ["chain.json", "chain.kv.sqlite3", "chain.kv.sqlite3-wal"] {
                files.push(d.join(name));
            }
        }
        files
    }

    fn stat_markers(&self) -> Vec<(String, i64, u64, u128)> {
        use std::os::unix::fs::MetadataExt;
        self.candidate_files()
            .iter()
            .map(|p| {
                match std::fs::metadata(p) {
                    Ok(m) => (
                        p.to_string_lossy().to_string(),
                        m.ino() as i64,
                        m.len(),
                        m.mtime_nsec() as u128,
                    ),
                    Err(_) => (p.to_string_lossy().to_string(), 0, 0, 0),
                }
            })
            .collect()
    }

    fn read(&self) -> R<Arc<Chain>> {
        let markers = self.stat_markers();
        {
            let cached = self.cached.lock().unwrap();
            let saved = self.markers.lock().unwrap();
            if let (Some(c), Some(m)) = (cached.as_ref(), saved.as_ref()) {
                if *m == markers {
                    return Ok(c.clone());
                }
            }
        }
        let dirs: Vec<PathBuf> = if self.mode == "network" { self.node_dirs.clone() } else { vec![self.home.clone()] };
        let light = dirs.iter().all(|d| kv_authoritative(d));
        let chain = if light {
            // Retry up to 3 times on _SourceAdvanced, like the Python code.
            let mut result = None;
            for _ in 0..3 {
                match self.read_light(&dirs) {
                    Ok(c) => {
                        result = Some(c);
                        break;
                    }
                    Err(Fail::Api(0, _)) => continue, // advanced marker
                    Err(e) => return Err(e),
                }
            }
            match result {
                Some(c) => c,
                None => return Err(Fail::Unavailable("ValueError")),
            }
        } else {
            self.read_full(&dirs)?
        };
        let chain = Arc::new(chain);
        *self.cached.lock().unwrap() = Some(chain.clone());
        *self.markers.lock().unwrap() = Some(markers);
        Ok(chain)
    }

    fn read_full(&self, dirs: &[PathBuf]) -> R<Chain> {
        if self.mode == "single" {
            let chain = fortress_core::store::load_chain_dir(&self.home)
                .map_err(|_| Fail::Unavailable("ValueError"))?;
            *self.source_node.lock().unwrap() = Some(0);
            return chain_from_full(chain);
        }
        let mut candidates: Vec<(Chain, i128)> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for (index, dir) in dirs.iter().enumerate() {
            match fortress_core::store::load_chain_dir(dir) {
                Ok(chain) => match chain_from_full(chain) {
                    Ok(c) => candidates.push((c, index as i128)),
                    Err(e) => errors.push(format!("{}: {:?}", dir.file_name().unwrap_or_default().to_string_lossy(), e)),
                },
                Err(_) => errors.push(format!("{}: ValueError", dir.file_name().unwrap_or_default().to_string_lossy())),
            }
        }
        if candidates.is_empty() {
            return Err(api_err(503, format!("no readable node snapshot in network home ({})", errors.join(", "))));
        }
        // Most replicated head wins; ties broken by height (Python Counter/max).
        let mut counts: Vec<((i128, String), usize)> = Vec::new();
        for (c, _) in &candidates {
            let head = head_of(c);
            if let Some(e) = counts.iter_mut().find(|(h, _)| *h == head) {
                e.1 += 1;
            } else {
                counts.push((head, 1));
            }
        }
        let winner = counts
            .iter()
            .max_by(|a, b| (a.1, a.0 .0).cmp(&(b.1, b.0 .0)))
            .unwrap()
            .0
            .clone();
        let (chain, index) = candidates.into_iter().find(|(c, _)| head_of(c) == winner).unwrap();
        *self.source_node.lock().unwrap() = Some(index);
        Ok(chain)
    }

    fn read_light(&self, dirs: &[PathBuf]) -> R<Chain> {
        let mut candidates: Vec<((i128, String), i128)> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for (index, dir) in dirs.iter().enumerate() {
            let reader = self.reader_for(dir);
            match reader.tip() {
                Ok(head) => candidates.push((head, index as i128)),
                Err(_) => errors.push(format!("{}: ValueError", dir.file_name().unwrap_or_default().to_string_lossy())),
            }
        }
        if candidates.is_empty() {
            if self.mode == "single" {
                return Err(Fail::Unavailable("ValueError"));
            }
            return Err(api_err(503, format!("no readable node snapshot in network home ({})", errors.join(", "))));
        }
        let mut counts: Vec<((i128, String), usize)> = Vec::new();
        for (head, _) in &candidates {
            if let Some(e) = counts.iter_mut().find(|(h, _)| h == head) {
                e.1 += 1;
            } else {
                counts.push((head.clone(), 1));
            }
        }
        let winner = counts
            .iter()
            .max_by(|a, b| (a.1, a.0 .0).cmp(&(b.1, b.0 .0)))
            .unwrap()
            .0
            .clone();
        let index = candidates.iter().find(|(h, _)| *h == winner).unwrap().1;
        let reader = self.reader_for(&dirs[index as usize]);
        let (state, height) = reader.tip_state().map_err(|_| Fail::Unavailable("ValueError"))?;
        if height != winner.0 {
            return Err(Fail::Api(0, "advanced".into()));
        }
        let genesis = reader.meta("genesis").unwrap_or(Json::Null);
        let total_supply = reader.meta("total_supply").unwrap_or(Json::Null);
        *self.source_node.lock().unwrap() = Some(index);
        Ok(Chain {
            genesis: genesis.clone(),
            total_supply,
            state,
            blocks: BlockSeq::Kv {
                reader,
                n: height,
                tip: winner.1.clone(),
                genesis_hash: genesis.get("hash").and_then(|h| h.as_str()).unwrap_or_default().to_string(),
            },
        })
    }
}

fn head_of(chain: &Chain) -> (i128, String) {
    let n = chain.blocks.len();
    if n == 0 {
        (0, chain.genesis.get("hash").and_then(|h| h.as_str()).unwrap_or_default().to_string())
    } else {
        match chain.blocks.last() {
            Some(b) => (n, b.get("hash").and_then(|h| h.as_str()).unwrap_or_default().to_string()),
            None => (0, String::new()),
        }
    }
}

fn chain_from_full(chain: Json) -> R<Chain> {
    let blocks = chain
        .get("blocks")
        .and_then(|b| b.as_list().cloned())
        .unwrap_or_default();
    Ok(Chain {
        genesis: chain.get("genesis").cloned().unwrap_or(Json::Null),
        total_supply: chain.get("total_supply").cloned().unwrap_or(Json::Null),
        state: chain.get("state").cloned().unwrap_or(Json::Null),
        blocks: BlockSeq::Full(blocks),
    })
}

fn kv_authoritative(dir: &Path) -> bool {
    let reader = KVReader::new(dir);
    if !reader.exists() {
        return false;
    }
    !reader.surgery_pending()
}

// ---------------------------------------------------------------------------
// Index + service
// ---------------------------------------------------------------------------

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (
    height INTEGER PRIMARY KEY, hash TEXT NOT NULL, parent_hash TEXT NOT NULL,
    tx_root TEXT NOT NULL, state_root TEXT NOT NULL, tx_count INTEGER NOT NULL,
    cert_signatures INTEGER NOT NULL, cert_mode TEXT NOT NULL, shard_roots TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS txs (
    hash TEXT PRIMARY KEY, height INTEGER NOT NULL, idx INTEGER NOT NULL,
    kind TEXT, sender TEXT, recipient TEXT, amount INTEGER, fee INTEGER,
    nonce INTEGER, raw TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_txs_height ON txs(height DESC, idx ASC);
CREATE INDEX IF NOT EXISTS idx_txs_kind ON txs(kind, height DESC);
CREATE TABLE IF NOT EXISTS addr_tx (
    address TEXT NOT NULL, hash TEXT NOT NULL, height INTEGER NOT NULL,
    idx INTEGER NOT NULL, PRIMARY KEY(address, hash));
CREATE INDEX IF NOT EXISTS idx_addr_tx ON addr_tx(address, height DESC, idx DESC);
";

fn cert_info(block: &Json) -> (i128, String) {
    match block.get("certificate") {
        Some(Json::Object(cert)) => {
            let n = cert.get("precommits").and_then(|p| p.as_list()).map(|l| l.len() as i128).unwrap_or(0);
            let mode = cert.get("mode").and_then(|m| m.as_str()).unwrap_or("unknown").to_string();
            (n, mode)
        }
        Some(Json::List(cert)) => (cert.len() as i128, "signed-quorum".to_string()),
        _ => (0, "unknown".to_string()),
    }
}

fn tx_id(tx: &Json) -> String {
    fortress_core::json::digest(tx)
}

struct Snapshot {
    genesis: Json,
    state: Json,
    total_supply: Json,
}

struct Service {
    home: PathBuf,
    source: ChainSource,
    db: Mutex<Connection>,
    height: Mutex<i128>,
    snapshot: Mutex<Option<Snapshot>>,
    last_error: Mutex<Option<String>>,
    /// Unix time of the last successful refresh(). Drives the /about
    /// page's as-of line and stale band (PUBLICATION_AI_SEO_PLAN §2.4).
    refreshed_unix: Mutex<i64>,
}

impl Service {
    fn new(home: &Path, index_path: Option<&Path>) -> Service {
        let index_path = index_path.map(|p| p.to_path_buf()).unwrap_or_else(|| home.join("explorer-index.sqlite3"));
        let db = Connection::open(&index_path).expect("open explorer index");
        db.execute_batch(SCHEMA).expect("create explorer schema");
        let height: i128 = db
            .query_row("SELECT value FROM meta WHERE key='height'", [], |row| row.get::<_, String>(0))
            .map(|s| s.parse().unwrap_or(0))
            .unwrap_or(0);
        Service {
            home: home.to_path_buf(),
            source: ChainSource::new(home),
            db: Mutex::new(db),
            height: Mutex::new(height),
            snapshot: Mutex::new(None),
            last_error: Mutex::new(None),
            refreshed_unix: Mutex::new(0),
        }
    }

    fn meta_get(&self, key: &str) -> Option<String> {
        self.db
            .lock()
            .unwrap()
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |row| row.get(0))
            .ok()
    }

    fn meta_set(&self, db: &Connection, key: &str, value: &str) {
        let _ = db.execute(
            "INSERT INTO meta(key, value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [key, value],
        );
    }

    fn refresh(&self) -> R<()> {
        let chain = match self.source.read() {
            Ok(c) => c,
            Err(Fail::Api(status, msg)) => return Err(Fail::Api(status, msg)),
            Err(e) => {
                let msg = match &e {
                    Fail::Unavailable(t) => format!("{t}: chain store unavailable"),
                    Fail::Api(_, m) => m.clone(),
                };
                *self.last_error.lock().unwrap() = Some(msg.clone());
                return Err(api_err(503, format!("chain source unavailable: {msg}")));
            }
        };
        let genesis_hash = chain.genesis.get("hash").and_then(|h| h.as_str()).unwrap_or_default().to_string();
        // Read meta BEFORE taking the db lock: meta_get locks db itself.
        let stored_genesis = self.meta_get("genesis_hash");
        let stored_tip = self.meta_get("tip_hash");
        let mut height = self.height.lock().unwrap();
        let db = self.db.lock().unwrap();
        let mut rebuild = stored_genesis.as_deref() != Some(genesis_hash.as_str());
        if !rebuild && *height > 0 {
            if chain.blocks.len() < *height {
                rebuild = true;
            } else if let Some(tip) = &stored_tip {
                match chain.blocks.get(*height - 1) {
                    Ok(b) => {
                        if b.get("hash").and_then(|h| h.as_str()) != Some(tip.as_str()) {
                            rebuild = true;
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let start = if rebuild { 0 } else { *height };
        db.execute_batch("BEGIN IMMEDIATE").map_err(|_| Fail::Unavailable("ValueError"))?;
        let result = (|| -> R<()> {
            if rebuild {
                db.execute_batch("DELETE FROM blocks; DELETE FROM txs; DELETE FROM addr_tx;")
                    .map_err(|_| Fail::Unavailable("ValueError"))?;
                self.meta_set(&db, "genesis_hash", &genesis_hash);
            }
            for item in chain.blocks.stream(start, chain.blocks.len()) {
                let block = item?;
                self.index_block(&db, &block)?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                *height = chain.blocks.len();
                let tip_hash = chain
                    .blocks
                    .last()
                    .and_then(|b| b.get("hash").and_then(|h| h.as_str()).map(|s| s.to_string()))
                    .unwrap_or(genesis_hash.clone());
                self.meta_set(&db, "height", &height.to_string());
                self.meta_set(&db, "tip_hash", &tip_hash);
                db.execute_batch("COMMIT").map_err(|_| Fail::Unavailable("ValueError"))?;
            }
            Err(e) => {
                let _ = db.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
        *self.snapshot.lock().unwrap() = Some(Snapshot {
            genesis: chain.genesis.clone(),
            state: chain.state.clone(),
            total_supply: chain.total_supply.clone(),
        });
        *self.last_error.lock().unwrap() = None;
        *self.refreshed_unix.lock().unwrap() = fortress_ui::about::now_unix();
        Ok(())
    }

    fn index_block(&self, db: &Connection, block: &Json) -> R<()> {
        let (sigs, mode) = cert_info(block);
        let txs = block.get("transactions").and_then(|t| t.as_list()).cloned().unwrap_or_default();
        let shard_roots = block.get("shard_roots").cloned().unwrap_or(Json::List(vec![]));
        db.execute(
            "INSERT OR REPLACE INTO blocks(height, hash, parent_hash, tx_root, state_root, tx_count, cert_signatures, cert_mode, shard_roots) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            rusqlite::params![
                block.get("height").and_then(|h| h.as_int()).unwrap_or(0) as i64,
                block.get("hash").and_then(|h| h.as_str()).unwrap_or(""),
                block.get("parent_hash").and_then(|h| h.as_str()).unwrap_or(""),
                block.get("tx_root").and_then(|h| h.as_str()).unwrap_or(""),
                block.get("state_root").and_then(|h| h.as_str()).unwrap_or(""),
                txs.len() as i64,
                sigs as i64,
                mode,
                String::from_utf8_lossy(&shard_roots.canonical()).to_string(),
            ],
        )
        .map_err(|_| Fail::Unavailable("ValueError"))?;
        for (idx, tx) in txs.iter().enumerate() {
            let h = tx_id(tx);
            let int_or_null = |k: &str| tx.get(k).and_then(|x| x.as_int());
            db.execute(
                "INSERT OR REPLACE INTO txs(hash, height, idx, kind, sender, recipient, amount, fee, nonce, raw) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                rusqlite::params![
                    h,
                    block.get("height").and_then(|x| x.as_int()).unwrap_or(0) as i64,
                    idx as i64,
                    tx.get("kind").and_then(|x| x.as_str()),
                    tx.get("sender").and_then(|x| x.as_str()),
                    tx.get("recipient").and_then(|x| x.as_str()),
                    int_or_null("amount").map(|x| x as i64),
                    int_or_null("fee").map(|x| x as i64),
                    int_or_null("nonce").map(|x| x as i64),
                    String::from_utf8_lossy(&tx.canonical()).to_string(),
                ],
            )
            .map_err(|_| Fail::Unavailable("ValueError"))?;
            let mut parties: Vec<&str> = Vec::new();
            for key in ["sender", "recipient"] {
                if let Some(p) = tx.get(key).and_then(|x| x.as_str()) {
                    if !p.is_empty() && !parties.contains(&p) {
                        parties.push(p);
                    }
                }
            }
            for party in parties {
                db.execute(
                    "INSERT OR IGNORE INTO addr_tx(address, hash, height, idx) VALUES (?1,?2,?3,?4)",
                    rusqlite::params![
                        party,
                        h,
                        block.get("height").and_then(|x| x.as_int()).unwrap_or(0) as i64,
                        idx as i64
                    ],
                )
                .map_err(|_| Fail::Unavailable("ValueError"))?;
            }
        }
        Ok(())
    }

    fn snapshot(&self) -> R<(Json, Json, Json)> {
        let snap = self.snapshot.lock().unwrap();
        match snap.as_ref() {
            Some(s) => Ok((s.genesis.clone(), s.state.clone(), s.total_supply.clone())),
            None => Err(api_err(503, "chain snapshot not loaded yet")),
        }
    }
}

// ---------------------------------------------------------------------------
// Query helpers
// ---------------------------------------------------------------------------

type Query = HashMap<String, Vec<String>>;

fn bounded(query: &Query, key: &str, default: i128, cap: i128, minimum: i128) -> R<i128> {
    let value = query.get(key).cloned().unwrap_or_else(|| vec![default.to_string()]);
    if value.len() != 1 || value[0].is_empty() || !value[0].chars().all(|c| c.is_ascii_digit()) {
        return Err(api_err(400, format!("invalid {key}")));
    }
    let number: i128 = value[0].parse().map_err(|_| api_err(400, format!("invalid {key}")))?;
    if number < minimum || number > cap {
        return Err(api_err(400, format!("{key} must be {minimum}..{cap}")));
    }
    Ok(number)
}

fn single(query: &Query, key: &str) -> R<Option<String>> {
    match query.get(key) {
        None => Ok(None),
        Some(v) if v.len() == 1 => Ok(Some(v[0].clone())),
        Some(_) => Err(api_err(400, format!("invalid {key}"))),
    }
}

fn is_addr(s: &str) -> bool {
    // fort1[0-9a-f]{40}
    let b = s.as_bytes();
    s.len() == 45 && s.starts_with("fort1") && b[5..].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

fn is_evm_addr(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].chars().all(|c| c.is_ascii_hexdigit())
}

fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

fn is_kind(s: &str) -> bool {
    !s.is_empty() && s.len() <= 40 && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

struct BlockRow {
    height: i64,
    hash: String,
    parent_hash: String,
    tx_root: String,
    state_root: String,
    tx_count: i64,
    cert_signatures: i64,
    cert_mode: String,
    shard_roots: String,
}

struct TxRow {
    hash: String,
    height: i64,
    idx: i64,
    kind: Option<String>,
    sender: Option<String>,
    recipient: Option<String>,
    amount: Option<i64>,
    fee: Option<i64>,
    nonce: Option<i64>,
    raw: String,
}

fn brief_block(row: &BlockRow) -> Value {
    let mut m = J::obj();
    J::put(&mut m, "height", J::i(row.height as i128));
    J::put(&mut m, "hash", J::s(&row.hash));
    J::put(&mut m, "parent_hash", J::s(&row.parent_hash));
    J::put(&mut m, "tx_root", J::s(&row.tx_root));
    J::put(&mut m, "state_root", J::s(&row.state_root));
    J::put(&mut m, "transactions", J::i(row.tx_count as i128));
    J::put(&mut m, "signatures", J::i(row.cert_signatures as i128));
    J::put(&mut m, "certificate_mode", J::s(&row.cert_mode));
    J::put(&mut m, "timestamp", Value::Null);
    J::put(&mut m, "proposer", Value::Null);
    Value::Object(m)
}

fn brief_tx(row: &TxRow) -> Value {
    let mut m = J::obj();
    J::put(&mut m, "hash", J::s(&row.hash));
    J::put(&mut m, "height", J::i(row.height as i128));
    J::put(&mut m, "index", J::i(row.idx as i128));
    J::put(&mut m, "kind", row.kind.as_deref().map(J::s).unwrap_or(Value::Null));
    J::put(&mut m, "sender", row.sender.as_deref().map(J::s).unwrap_or(Value::Null));
    J::put(&mut m, "recipient", row.recipient.as_deref().map(J::s).unwrap_or(Value::Null));
    J::put(&mut m, "amount", row.amount.map(|x| J::i(x as i128)).unwrap_or(Value::Null));
    J::put(&mut m, "fee", row.fee.map(|x| J::i(x as i128)).unwrap_or(Value::Null));
    J::put(&mut m, "nonce", row.nonce.map(|x| J::i(x as i128)).unwrap_or(Value::Null));
    J::put(&mut m, "status", J::s("confirmed"));
    Value::Object(m)
}

fn read_block_row(db: &Connection, sql: &str, params: &[&dyn rusqlite::ToSql]) -> Option<BlockRow> {
    db.query_row(sql, params, |row| {
        Ok(BlockRow {
            height: row.get("height")?,
            hash: row.get("hash")?,
            parent_hash: row.get("parent_hash")?,
            tx_root: row.get("tx_root")?,
            state_root: row.get("state_root")?,
            tx_count: row.get("tx_count")?,
            cert_signatures: row.get("cert_signatures")?,
            cert_mode: row.get("cert_mode")?,
            shard_roots: row.get("shard_roots")?,
        })
    })
    .ok()
}

fn read_tx_rows(db: &Connection, sql: &str, params: &[&dyn rusqlite::ToSql]) -> Vec<TxRow> {
    let mut stmt = match db.prepare(sql) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let rows = stmt.query_map(params, |row| {
        Ok(TxRow {
            hash: row.get("hash")?,
            height: row.get("height")?,
            idx: row.get("idx")?,
            kind: row.get("kind")?,
            sender: row.get("sender")?,
            recipient: row.get("recipient")?,
            amount: row.get("amount")?,
            fee: row.get("fee")?,
            nonce: row.get("nonce")?,
            raw: row.get("raw")?,
        })
    });
    match rows {
        Ok(iter) => iter.filter_map(|r| r.ok()).collect(),
        Err(_) => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// API endpoints (ports of ExplorerService methods)
// ---------------------------------------------------------------------------

impl Service {
    fn stats(&self) -> R<Value> {
        let (genesis, state, total_supply) = self.snapshot()?;
        let height = *self.height.lock().unwrap();
        let db = self.db.lock().unwrap();
        let total_txs: i64 = db.query_row("SELECT COUNT(*) FROM txs", [], |r| r.get(0)).unwrap_or(0);
        let tip = read_block_row(&db, "SELECT * FROM blocks ORDER BY height DESC LIMIT 1", &[]);
        let mut m = J::obj();
        J::put(&mut m, "project", J::s("FORTYX NETWORK"));
        J::put(&mut m, "version", J::s(fortress_ui::VERSION));
        J::put(&mut m, "network", J::s("FORTYX LOCAL RESEARCH DEVNET"));
        J::put(&mut m, "mainnet_ready", J::b(false));
        J::put(&mut m, "chain_id", J::v(genesis.get("chain_id").unwrap_or(&Json::Null)));
        J::put(&mut m, "native_symbol", J::v(genesis.get("native_symbol").unwrap_or(&Json::Null)));
        J::put(&mut m, "genesis_hash", J::v(genesis.get("hash").unwrap_or(&Json::Null)));
        J::put(&mut m, "height", J::i(height));
        J::put(&mut m, "latest_block", tip.as_ref().map(brief_block).unwrap_or(Value::Null));
        J::put(
            &mut m,
            "state_root",
            J::s(tip.as_ref().map(|t| t.state_root.as_str()).unwrap_or_else(|| {
                genesis.get("state_root").and_then(|x| x.as_str()).unwrap_or("")
            })),
        );
        J::put(&mut m, "total_transactions", J::i(total_txs as i128));
        J::put(&mut m, "total_supply", J::v(&total_supply));
        J::put(&mut m, "accounts", J::i(J::map_len(&state, "balances")));
        J::put(&mut m, "contracts", J::i(J::map_len(&state, "contracts")));
        J::put(&mut m, "fee_pool", J::v(state.get("fee_pool").unwrap_or(&Json::Null)));
        let validators = genesis.get("validator_set").and_then(|x| x.as_list()).cloned().unwrap_or_default();
        J::put(&mut m, "validators", J::i(validators.len() as i128));
        J::put(
            &mut m,
            "signature_algorithm",
            J::v(validators.first().and_then(|x| x.get("algorithm")).unwrap_or(&Json::Null)),
        );
        J::put(&mut m, "voting_mode", J::s(fortress_core::core::voting_mode(&genesis)));
        J::put(&mut m, "evm_chain_id", J::i(fortress_core::core::EVM_CONSENSUS_CHAIN_ID));
        J::put(&mut m, "source_mode", J::s(&self.source.mode));
        J::put(
            &mut m,
            "source_node",
            self.source.source_node.lock().unwrap().map(J::i).unwrap_or(Value::Null),
        );
        J::put(&mut m, "indexed_height", J::i(height));
        J::put(&mut m, "note", J::s("Dedicated explorer over local snapshots; research devnet, MAINNET NO-GO."));
        Ok(Value::Object(m))
    }

    fn blocks_page(&self, query: &Query) -> R<Value> {
        let limit = bounded(query, "limit", 20, 100, 1)?;
        let page = bounded(query, "page", 1, 1_000_000, 1)?;
        let offset = (page - 1) * limit;
        let db = self.db.lock().unwrap();
        let total: i64 = db.query_row("SELECT COUNT(*) FROM blocks", [], |r| r.get(0)).unwrap_or(0);
        let mut stmt = db
            .prepare("SELECT * FROM blocks ORDER BY height DESC LIMIT ?1 OFFSET ?2")
            .map_err(|_| Fail::Unavailable("ValueError"))?;
        let rows = stmt
            .query_map(rusqlite::params![limit as i64, offset as i64], |row| {
                Ok(BlockRow {
                    height: row.get("height")?,
                    hash: row.get("hash")?,
                    parent_hash: row.get("parent_hash")?,
                    tx_root: row.get("tx_root")?,
                    state_root: row.get("state_root")?,
                    tx_count: row.get("tx_count")?,
                    cert_signatures: row.get("cert_signatures")?,
                    cert_mode: row.get("cert_mode")?,
                    shard_roots: row.get("shard_roots")?,
                })
            })
            .map_err(|_| Fail::Unavailable("ValueError"))?;
        let mut items = Vec::new();
        for row in rows {
            items.push(brief_block(&row.map_err(|_| Fail::Unavailable("ValueError"))?));
        }
        let mut m = J::obj();
        J::put(&mut m, "total", J::i(total as i128));
        J::put(&mut m, "page", J::i(page));
        J::put(&mut m, "limit", J::i(limit));
        J::put(&mut m, "items", Value::Array(items));
        Ok(Value::Object(m))
    }

    fn block_detail(&self, needle: &str) -> R<Value> {
        let db = self.db.lock().unwrap();
        let row = if !needle.is_empty() && needle.chars().all(|c| c.is_ascii_digit()) {
            let h: i64 = needle.parse().map_err(|_| api_err(400, "invalid block identifier"))?;
            read_block_row(&db, "SELECT * FROM blocks WHERE height=?1", &[&h as &dyn rusqlite::ToSql])
        } else if is_hash(needle) {
            read_block_row(&db, "SELECT * FROM blocks WHERE hash=?1", &[&needle as &dyn rusqlite::ToSql])
        } else {
            return Err(api_err(400, "invalid block identifier"));
        };
        let row = row.ok_or_else(|| api_err(404, "block not found"))?;
        let txs = read_tx_rows(&db, "SELECT * FROM txs WHERE height=?1 ORDER BY idx ASC", &[&row.height as &dyn rusqlite::ToSql]);
        let mut m = match brief_block(&row) {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        let shard_roots = Json::parse(&row.shard_roots).unwrap_or(Json::List(vec![]));
        J::put(&mut m, "shard_roots", J::v(&shard_roots));
        J::put(&mut m, "txs", Value::Array(txs.iter().map(brief_tx).collect()));
        Ok(Value::Object(m))
    }

    fn txs_page(&self, query: &Query) -> R<Value> {
        let limit = bounded(query, "limit", 25, 100, 1)?;
        let page = bounded(query, "page", 1, 1_000_000, 1)?;
        let kind = single(query, "kind")?;
        let address = single(query, "address")?;
        let mut clauses: Vec<&str> = Vec::new();
        let mut params: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(kind) = &kind {
            if !is_kind(kind) {
                return Err(api_err(400, "invalid kind filter"));
            }
            clauses.push("t.kind = ?");
            params.push(rusqlite::types::Value::Text(kind.clone()));
        }
        if let Some(address) = &address {
            if !(is_addr(address) || is_evm_addr(address)) {
                return Err(api_err(400, "invalid address filter"));
            }
            clauses.push("t.hash IN (SELECT hash FROM addr_tx WHERE address = ?)");
            params.push(rusqlite::types::Value::Text(address.clone()));
        }
        let where_sql = if clauses.is_empty() { String::new() } else { format!(" WHERE {}", clauses.join(" AND ")) };
        let offset = (page - 1) * limit;
        let db = self.db.lock().unwrap();
        let total: i64 = {
            let sql = format!("SELECT COUNT(*) FROM txs t{where_sql}");
            let refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
            db.query_row(&sql, refs.as_slice(), |r| r.get(0)).unwrap_or(0)
        };
        let sql = format!(
            "SELECT t.* FROM txs t{where_sql} ORDER BY t.height DESC, t.idx DESC LIMIT ? OFFSET ?"
        );
        let mut all_params: Vec<rusqlite::types::Value> = params.clone();
        all_params.push(rusqlite::types::Value::Integer(limit as i64));
        all_params.push(rusqlite::types::Value::Integer(offset as i64));
        // Replace the ? placeholders style: the filter clauses use bare '?',
        // rusqlite accepts positional params in order.
        let refs: Vec<&dyn rusqlite::ToSql> = all_params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
        let rows = read_tx_rows(&db, &sql, refs.as_slice());
        let mut m = J::obj();
        J::put(&mut m, "total", J::i(total as i128));
        J::put(&mut m, "page", J::i(page));
        J::put(&mut m, "limit", J::i(limit));
        J::put(&mut m, "items", Value::Array(rows.iter().map(brief_tx).collect()));
        Ok(Value::Object(m))
    }

    fn tx_detail(&self, needle: &str) -> R<Value> {
        if !is_hash(needle) {
            return Err(api_err(400, "invalid transaction hash"));
        }
        let db = self.db.lock().unwrap();
        let rows = read_tx_rows(&db, "SELECT * FROM txs WHERE hash=?1", &[&needle as &dyn rusqlite::ToSql]);
        let row = rows.into_iter().next().ok_or_else(|| api_err(404, "transaction not found"))?;
        let block_hash: Option<String> = db
            .query_row("SELECT hash FROM blocks WHERE height=?1", [row.height], |r| r.get(0))
            .ok();
        let mut m = match brief_tx(&row) {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        J::put(&mut m, "block_hash", block_hash.as_deref().map(J::s).unwrap_or(Value::Null));
        let raw = Json::parse(&row.raw).unwrap_or(Json::Null);
        J::put(&mut m, "raw", J::v(&raw));
        Ok(Value::Object(m))
    }

    fn address_detail(&self, addr: &str, query: &Query) -> R<Value> {
        if is_evm_addr(addr) {
            let (_, state, _) = self.snapshot()?;
            let lower = addr.to_lowercase();
            let mut m = J::obj();
            J::put(&mut m, "address", J::s(addr));
            J::put(&mut m, "type", J::s("evm_account"));
            J::put(&mut m, "evm_chain_id", J::i(fortress_core::core::EVM_CONSENSUS_CHAIN_ID));
            J::put(&mut m, "balance", J::i(J::int_of(state.get("evm_balances").unwrap_or(&Json::Null), &lower, 0)));
            J::put(&mut m, "nonce", J::i(J::int_of(state.get("evm_nonces").unwrap_or(&Json::Null), &lower, 0)));
            J::put(&mut m, "note", J::s("EVM sub-ledger account (chain 913702), not a native FYX account."));
            return Ok(Value::Object(m));
        }
        if !is_addr(addr) {
            return Err(api_err(400, "invalid address"));
        }
        let (genesis, state, _) = self.snapshot()?;
        let limit = bounded(query, "limit", 25, 100, 1)?;
        let page = bounded(query, "page", 1, 1_000_000, 1)?;
        let offset = (page - 1) * limit;
        let (total, rows) = {
            let db = self.db.lock().unwrap();
            let total: i64 = db
                .query_row("SELECT COUNT(*) FROM addr_tx WHERE address=?1", [addr], |r| r.get(0))
                .unwrap_or(0);
            let rows = read_tx_rows(
                &db,
                "SELECT t.* FROM txs t JOIN addr_tx a ON a.hash = t.hash WHERE a.address = ?1 ORDER BY t.height DESC, t.idx DESC LIMIT ?2 OFFSET ?3",
                &[&addr as &dyn rusqlite::ToSql, &(limit as i64) as &dyn rusqlite::ToSql, &(offset as i64) as &dyn rusqlite::ToSql],
            );
            (total, rows)
        };
        let validators = genesis.get("validator_set").and_then(|x| x.as_list()).cloned().unwrap_or_default();
        let mut validator_rec: Option<&Json> = None;
        for rec in &validators {
            if let (Some(alg), Some(pk)) = (rec.get("algorithm").and_then(|x| x.as_str()), rec.get("public_key").and_then(|x| x.as_str())) {
                if fortress_core::crypto::address(alg, pk).map(|a| a == addr).unwrap_or(false) {
                    validator_rec = Some(rec);
                    break;
                }
            }
        }
        let contract = state.get("contracts").and_then(|c| c.get(addr));
        let mut m = J::obj();
        J::put(&mut m, "address", J::s(addr));
        J::put(&mut m, "type", J::s(if contract.is_some() { "contract" } else { "account" }));
        J::put(&mut m, "balance", J::i(J::int_of(state.get("balances").unwrap_or(&Json::Null), addr, 0)));
        J::put(&mut m, "nonce", J::i(J::int_of(state.get("nonces").unwrap_or(&Json::Null), addr, 0)));
        J::put(&mut m, "policy", J::v(state.get("policies").and_then(|p| p.get(addr)).unwrap_or(&Json::Null)));
        J::put(&mut m, "agent", J::v(state.get("agents").and_then(|p| p.get(addr)).unwrap_or(&Json::Null)));
        J::put(&mut m, "agent_spent", J::i(J::int_of(state.get("agent_spent").unwrap_or(&Json::Null), addr, 0)));
        J::put(&mut m, "locked_stake", J::i(J::int_of(state.get("stakes").unwrap_or(&Json::Null), addr, 0)));
        J::put(&mut m, "unbonding", J::v(state.get("unbonding").and_then(|p| p.get(addr)).unwrap_or(&Json::List(vec![]))));
        J::put(&mut m, "delegations", J::v(state.get("delegations").and_then(|p| p.get(addr)).unwrap_or(&Json::obj())));
        J::put(&mut m, "delegation_unbonding", J::v(state.get("delegation_unbonding").and_then(|p| p.get(addr)).unwrap_or(&Json::List(vec![]))));
        J::put(&mut m, "claimable_rewards", J::i(J::int_of(state.get("staking_rewards").unwrap_or(&Json::Null), addr, 0)));
        J::put(&mut m, "is_validator", J::b(validator_rec.is_some()));
        J::put(
            &mut m,
            "validator_id",
            validator_rec
                .and_then(|rec| fortress_core::staking::validator_id(rec).ok())
                .map(|x| J::s(&x))
                .unwrap_or(Value::Null),
        );
        J::put(
            &mut m,
            "contract",
            contract
                .map(|c| {
                    let program = c.get("program").cloned().unwrap_or(Json::Null);
                    let mut cm = J::obj();
                    J::put(&mut cm, "name", J::v(program.get("name").unwrap_or(&Json::Null)));
                    J::put(&mut cm, "owner", J::v(c.get("owner").unwrap_or(&Json::Null)));
                    J::put(&mut cm, "code_hash", J::v(program.get("code_hash").unwrap_or(&Json::Null)));
                    J::put(&mut cm, "functions", J::i(J::map_len(&program, "functions")));
                    Value::Object(cm)
                })
                .unwrap_or(Value::Null),
        );
        let key_rec = state.get("keys").and_then(|k| k.get(addr));
        J::put(&mut m, "key_registered", J::b(key_rec.is_some()));
        J::put(
            &mut m,
            "algorithm",
            key_rec.and_then(|r| r.get("algorithm")).map(|j| J::v(j)).unwrap_or(Value::Null),
        );
        J::put(
            &mut m,
            "public_key",
            key_rec.and_then(|r| r.get("public_key")).map(|j| J::v(j)).unwrap_or(Value::Null),
        );
        let mut txs = J::obj();
        J::put(&mut txs, "total", J::i(total as i128));
        J::put(&mut txs, "page", J::i(page));
        J::put(&mut txs, "limit", J::i(limit));
        J::put(&mut txs, "items", Value::Array(rows.iter().map(brief_tx).collect()));
        J::put(&mut m, "transactions", Value::Object(txs));
        Ok(Value::Object(m))
    }

    fn validators(&self) -> R<Value> {
        let (genesis, state, _) = self.snapshot()?;
        let height = *self.height.lock().unwrap();
        let mut chain = Json::obj();
        chain.as_map_mut().unwrap().insert("genesis".into(), genesis.clone());
        chain.as_map_mut().unwrap().insert("state".into(), state.clone());
        let weights = fortress_core::core::consensus_weights(&chain);
        let records = genesis.get("validator_set").and_then(|x| x.as_list()).cloned().unwrap_or_default();
        let total_weight: Option<i128> = weights.as_ref().map(|w| w.values().sum());
        let delegations = state.get("delegations").cloned().unwrap_or(Json::obj());
        let mut items = Vec::new();
        for (idx, record) in records.iter().enumerate() {
            let vid = fortress_core::staking::validator_id(record).map_err(|_| Fail::Unavailable("ValueError"))?;
            let alg = record.get("algorithm").and_then(|x| x.as_str()).unwrap_or("");
            let pk = record.get("public_key").and_then(|x| x.as_str()).unwrap_or("");
            let addr = fortress_core::crypto::address(alg, pk).map_err(|_| Fail::Unavailable("ValueError"))?;
            let self_stake = J::int_of(delegations.get(&addr).unwrap_or(&Json::Null), &vid, 0);
            let mut others: i128 = 0;
            if let Some(map) = delegations.as_map() {
                for (owner, positions) in map {
                    if owner != &addr {
                        others += J::int_of(positions, &vid, 0);
                    }
                }
            }
            let weight = weights.as_ref().and_then(|w| w.get(&(alg.to_string(), pk.to_string())).copied());
            let mut m = J::obj();
            J::put(&mut m, "index", J::i(idx as i128));
            J::put(&mut m, "validator_id", J::s(&vid));
            J::put(&mut m, "address", J::s(&addr));
            J::put(&mut m, "algorithm", J::s(alg));
            J::put(&mut m, "self_stake", J::i(self_stake));
            J::put(&mut m, "delegated_by_others", J::i(others));
            J::put(&mut m, "total_delegation_received", J::i(self_stake + others));
            J::put(&mut m, "weight", weight.map(J::i).unwrap_or(Value::Null));
            J::put(
                &mut m,
                "weight_share",
                match (weight, total_weight) {
                    (Some(w), Some(t)) if t != 0 => J::f(w as f64 / t as f64),
                    _ => Value::Null,
                },
            );
            J::put(&mut m, "claimable_rewards", J::i(J::int_of(state.get("staking_rewards").unwrap_or(&Json::Null), &addr, 0)));
            J::put(
                &mut m,
                "registered",
                J::b(state.get("registry").and_then(|r| r.get(&vid)).is_some()),
            );
            items.push(Value::Object(m));
        }
        let mut m = J::obj();
        J::put(&mut m, "voting_mode", J::s(fortress_core::core::voting_mode(&genesis)));
        J::put(&mut m, "weighting_active", J::b(weights.is_some()));
        J::put(&mut m, "validator_count", J::i(records.len() as i128));
        J::put(&mut m, "total_weight", total_weight.map(J::i).unwrap_or(Value::Null));
        J::put(
            &mut m,
            "quorum_weight",
            total_weight
                .and_then(|t| fortress_core::staking::weighted_quorum(t).ok())
                .map(J::i)
                .unwrap_or(Value::Null),
        );
        J::put(&mut m, "quorum_count", J::i(fortress_core::core::min_quorum(records.len()) as i128));
        J::put(&mut m, "total_staked_escrow", J::i(J::sum_values(state.get("stakes").unwrap_or(&Json::Null))));
        J::put(&mut m, "total_delegated", J::i(delegated_total(&state)));
        J::put(&mut m, "delegation_unbonding", J::i(delegation_unbonding_total(&state)));
        J::put(&mut m, "claimable_rewards_total", J::i(J::sum_values(state.get("staking_rewards").unwrap_or(&Json::Null))));
        let distributions = state.get("staking_distributions").and_then(|x| x.as_list()).cloned().unwrap_or_default();
        // Python takes [-12:] preserving order.
        let recent: Vec<Value> = distributions
            .iter()
            .skip(distributions.len().saturating_sub(12))
            .map(|x| J::v(x))
            .collect();
        J::put(&mut m, "recent_distributions", Value::Array(recent));
        J::put(&mut m, "validators", Value::Array(items));
        J::put(&mut m, "height", J::i(height));
        Ok(Value::Object(m))
    }

    fn bridge(&self, query: &Query) -> R<Value> {
        let (_, state, _) = self.snapshot()?;
        let height = *self.height.lock().unwrap();
        let limit = bounded(query, "limit", 20, 100, 1)?;
        let mut locks: Vec<Json> = state
            .get("bridge_locks")
            .and_then(|x| x.as_map())
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        locks.sort_by(|a, b| {
            let ha = a.get("height").and_then(|x| x.as_int()).unwrap_or(0);
            let hb = b.get("height").and_then(|x| x.as_int()).unwrap_or(0);
            hb.cmp(&ha)
        });
        let mut by_status: Vec<(String, i128)> = Vec::new();
        for lock in &locks {
            let status = lock.get("status").and_then(|x| x.as_str()).unwrap_or("unknown").to_string();
            if let Some(e) = by_status.iter_mut().find(|(k, _)| *k == status) {
                e.1 += 1;
            } else {
                by_status.push((status, 1));
            }
        }
        let escrow = J::int_of(&state, "bridge_escrow", 0);
        let wrapped = J::int_of(&state, "bridge_wrapped", 0);
        let mut m = J::obj();
        J::put(&mut m, "scope", J::s("research devnet internal bridge (native FYX <-> EVM sub-ledger 913702); no real assets, no external chain"));
        J::put(&mut m, "escrow", J::i(escrow));
        J::put(&mut m, "wrapped", J::i(wrapped));
        J::put(&mut m, "net_backing", J::i(escrow - wrapped));
        J::put(&mut m, "locks_total", J::i(locks.len() as i128));
        let mut status_map = J::obj();
        for (k, count) in by_status {
            J::put(&mut status_map, &k, J::i(count));
        }
        J::put(&mut m, "by_status", Value::Object(status_map));
        let recent: Vec<Value> = locks
            .iter()
            .take(limit as usize)
            .map(|lock| {
                let mut lm = J::obj();
                J::put(&mut lm, "id", J::v(lock.get("id").unwrap_or(&Json::Null)));
                J::put(&mut lm, "owner", J::v(lock.get("owner").unwrap_or(&Json::Null)));
                J::put(&mut lm, "dest_evm", J::v(lock.get("dest_evm").unwrap_or(&Json::Null)));
                J::put(&mut lm, "amount", J::v(lock.get("amount").unwrap_or(&Json::Null)));
                J::put(&mut lm, "status", J::v(lock.get("status").unwrap_or(&Json::Null)));
                J::put(&mut lm, "height", J::v(lock.get("height").unwrap_or(&Json::Null)));
                Value::Object(lm)
            })
            .collect();
        J::put(&mut m, "recent_locks", Value::Array(recent));
        J::put(&mut m, "height", J::i(height));
        Ok(Value::Object(m))
    }

    fn stark_pool(&self) -> R<Value> {
        let (_, state, _) = self.snapshot()?;
        let height = *self.height.lock().unwrap();
        let pool_v2_addr = pool_v2_address();
        let pool_addr = fortress_core::stark::pool_address();
        let v2 = state.get("stark_pool_v2");
        let v2_section = match v2 {
            Some(p) if p.as_map().is_some() => {
                let mut m = J::obj();
                J::put(&mut m, "present", J::b(true));
                J::put(&mut m, "pool_address", J::s(&pool_v2_addr));
                J::put(&mut m, "depth", J::v(p.get("depth").unwrap_or(&Json::Null)));
                J::put(&mut m, "leaf_count", J::v(p.get("leaf_count").unwrap_or(&Json::Null)));
                J::put(&mut m, "current_root", J::v(p.get("root").unwrap_or(&Json::Null)));
                J::put(&mut m, "known_roots", J::i(p.get("roots").and_then(|x| x.as_list()).map(|l| l.len() as i128).unwrap_or(0)));
                J::put(&mut m, "total_in", J::v(p.get("total_in").unwrap_or(&Json::Null)));
                J::put(&mut m, "total_out", J::v(p.get("total_out").unwrap_or(&Json::Null)));
                J::put(&mut m, "pool_balance", J::i(J::int_of(state.get("balances").unwrap_or(&Json::Null), &pool_v2_addr, 0)));
                J::put(&mut m, "spent_nullifiers", J::i(p.get("nullifiers").and_then(|x| x.as_list()).map(|l| l.len() as i128).unwrap_or(0)));
                Value::Object(m)
            }
            _ => Value::Null,
        };
        let pool = state.get("stark_pool");
        let pool = match pool {
            Some(p) if p.as_map().is_some() => p,
            _ => {
                let mut m = J::obj();
                J::put(&mut m, "present", J::b(false));
                J::put(&mut m, "height", J::i(height));
                J::put(&mut m, "v2", v2_section);
                J::put(&mut m, "note", J::s("STARK pool is not initialized on this chain."));
                return Ok(Value::Object(m));
            }
        };
        let mut m = J::obj();
        J::put(&mut m, "present", J::b(true));
        J::put(&mut m, "pool_address", J::s(&pool_addr));
        J::put(&mut m, "depth", J::v(pool.get("depth").unwrap_or(&Json::Null)));
        J::put(&mut m, "leaf_count", J::v(pool.get("leaf_count").unwrap_or(&Json::Null)));
        J::put(&mut m, "current_root", J::v(pool.get("root").unwrap_or(&Json::Null)));
        J::put(&mut m, "known_roots", J::i(pool.get("roots").and_then(|x| x.as_list()).map(|l| l.len() as i128).unwrap_or(0)));
        J::put(&mut m, "total_in", J::v(pool.get("total_in").unwrap_or(&Json::Null)));
        J::put(&mut m, "total_out", J::v(pool.get("total_out").unwrap_or(&Json::Null)));
        J::put(&mut m, "fees", J::v(pool.get("fees").unwrap_or(&Json::Null)));
        J::put(&mut m, "pool_balance", J::i(J::int_of(state.get("balances").unwrap_or(&Json::Null), &pool_addr, 0)));
        J::put(&mut m, "spent_nullifiers", J::i(pool.get("nullifiers").and_then(|x| x.as_list()).map(|l| l.len() as i128).unwrap_or(0)));
        J::put(&mut m, "v2", v2_section);
        J::put(&mut m, "height", J::i(height));
        J::put(&mut m, "note", J::s("Public aggregates only; note contents and nullifier values are never exposed."));
        Ok(Value::Object(m))
    }

    fn evm(&self) -> R<Value> {
        let (_, state, _) = self.snapshot()?;
        let height = *self.height.lock().unwrap();
        let balances = state.get("evm_balances").cloned().unwrap_or(Json::obj());
        let total: i128 = balances.as_map().map(|m| m.values().filter_map(|x| x.as_int()).sum()).unwrap_or(0);
        let mut m = J::obj();
        J::put(&mut m, "chain_id", J::i(fortress_core::core::EVM_CONSENSUS_CHAIN_ID));
        J::put(&mut m, "accounts", J::i(J::map_len(&state, "evm_balances")));
        J::put(&mut m, "total_balance", J::i(total));
        J::put(&mut m, "nonces_tracked", J::i(J::map_len(&state, "evm_nonces")));
        J::put(&mut m, "bridge_wrapped", J::i(J::int_of(&state, "bridge_wrapped", 0)));
        J::put(&mut m, "height", J::i(height));
        J::put(&mut m, "note", J::s("EVM sub-ledger summary from the native chain state (EIP-1559 value-transfer model)."));
        Ok(Value::Object(m))
    }

    fn search(&self, query: &Query) -> R<Value> {
        let term = single(query, "q")?;
        let term = match term {
            Some(t) if !t.trim().is_empty() && t.trim().len() <= 128 => t.trim().to_string(),
            _ => return Err(api_err(400, "query must contain one search term")),
        };
        let (_, state, _) = self.snapshot()?;
        let height = *self.height.lock().unwrap();
        let mut m = J::obj();
        if !term.is_empty() && term.chars().all(|c| c.is_ascii_digit()) {
            let h: i128 = term.parse().map_err(|_| api_err(400, "invalid search term"))?;
            if 1 <= h && h <= height {
                J::put(&mut m, "type", J::s("block"));
                J::put(&mut m, "value", J::i(h));
                return Ok(Value::Object(m));
            }
            return Err(api_err(404, "not found"));
        }
        if is_addr(&term) {
            let is_contract = state.get("contracts").and_then(|c| c.get(&term)).is_some();
            J::put(&mut m, "type", J::s(if is_contract { "contract" } else { "account" }));
            J::put(&mut m, "value", J::s(&term));
            return Ok(Value::Object(m));
        }
        if is_evm_addr(&term) {
            J::put(&mut m, "type", J::s("evm_account"));
            J::put(&mut m, "value", J::s(&term.to_lowercase()));
            return Ok(Value::Object(m));
        }
        if is_hash(&term) {
            let db = self.db.lock().unwrap();
            if let Ok(h) = db.query_row("SELECT height FROM blocks WHERE hash=?1", [&term], |r| r.get::<_, i64>(0)) {
                J::put(&mut m, "type", J::s("block"));
                J::put(&mut m, "value", J::i(h as i128));
                return Ok(Value::Object(m));
            }
            if db.query_row("SELECT hash FROM txs WHERE hash=?1", [&term], |r| r.get::<_, String>(0)).is_ok() {
                J::put(&mut m, "type", J::s("transaction"));
                J::put(&mut m, "value", J::s(&term));
                return Ok(Value::Object(m));
            }
            return Err(api_err(404, "not found"));
        }
        Err(api_err(400, "invalid search term"))
    }

    /// JS-free /about page (PUBLICATION_AI_SEO_PLAN §2, candidate A):
    /// generated per request from the same verified snapshot stats()
    /// serves. The as-of time is the last successful refresh; the page
    /// flags itself stale when that refresh is old or the latest refresh
    /// failed, and shows no figures at all when no snapshot is loaded.
    fn about_page(&self) -> Vec<u8> {
        use fortress_ui::about::{fmt_i128, is_stale, render_about, AboutData, AboutSite};
        let v = match self.stats() {
            Ok(v) => v,
            Err(_) => return render_about(AboutSite::Explorer, None),
        };
        let str_of = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string());
        let int_of = |k: &str| v.get(k).and_then(|x| x.as_i64()).map(|n| n as i128);
        let fee_pool = match v.get("fee_pool") {
            Some(Value::Number(n)) => n.as_i64().map(|i| format!("{} FYX", fmt_i128(i as i128))),
            _ => None,
        };
        let data_unix = *self.refreshed_unix.lock().unwrap();
        let stale = self.last_error.lock().unwrap().is_some() || is_stale(data_unix);
        let data = AboutData {
            chain_id: str_of("chain_id"),
            evm_chain_id: int_of("evm_chain_id").unwrap_or(0) as i64,
            genesis_hash: str_of("genesis_hash"),
            native_symbol: str_of("native_symbol").unwrap_or_else(|| "FYX".to_string()),
            total_supply: int_of("total_supply").map(fmt_i128),
            signature_algorithm: str_of("signature_algorithm"),
            height: int_of("height").unwrap_or(0),
            total_transactions: int_of("total_transactions").unwrap_or(0),
            latest_hash: v
                .get("latest_block")
                .and_then(|b| b.get("hash"))
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
            state_root: str_of("state_root"),
            validators_total: int_of("validators").unwrap_or(0),
            validators_online: None,
            fee_pool,
            data_unix,
            stale,
        };
        render_about(AboutSite::Explorer, Some(&data))
    }

    fn api(&self, path: &str, query: &Query) -> R<Value> {
        if path == "/api/stats" {
            return self.stats();
        }
        if path == "/api/blocks" {
            return self.blocks_page(query);
        }
        if let Some(rest) = path.strip_prefix("/api/block/") {
            return self.block_detail(&httpx::unquote(rest));
        }
        if path == "/api/txs" {
            return self.txs_page(query);
        }
        if let Some(rest) = path.strip_prefix("/api/tx/") {
            return self.tx_detail(&httpx::unquote(rest));
        }
        if let Some(rest) = path.strip_prefix("/api/address/") {
            return self.address_detail(&httpx::unquote(rest), query);
        }
        if path == "/api/validators" {
            return self.validators();
        }
        if path == "/api/bridge" {
            return self.bridge(query);
        }
        if path == "/api/stark-pool" || path == "/api/pool" {
            return self.stark_pool();
        }
        if path == "/api/evm" {
            return self.evm();
        }
        if path == "/api/search" {
            return self.search(query);
        }
        Err(api_err(404, "API endpoint not found"))
    }
}

fn delegated_total(state: &Json) -> i128 {
    let mut total = 0;
    if let Some(map) = state.get("delegations").and_then(|d| d.as_map()) {
        for positions in map.values() {
            total += J::sum_values(positions);
        }
    }
    total
}

fn delegation_unbonding_total(state: &Json) -> i128 {
    let mut total = 0;
    if let Some(map) = state.get("delegation_unbonding").and_then(|d| d.as_map()) {
        for queue in map.values() {
            if let Some(list) = queue.as_list() {
                for entry in list {
                    total += entry.get("amount").and_then(|x| x.as_int()).unwrap_or(0);
                }
            }
        }
    }
    total
}

fn pool_v2_address() -> String {
    let mut key = Json::obj();
    key.as_map_mut().unwrap().insert("fortyx".into(), Json::Str("stark-pool/v2".into()));
    format!("fort1{}", &fortress_core::json::digest(&key)[..40])
}

// ---------------------------------------------------------------------------
// HTTP layer
// ---------------------------------------------------------------------------

fn resources() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        ("/", "explorer/index.html", "text/html; charset=utf-8"),
        ("/index.html", "explorer/index.html", "text/html; charset=utf-8"),
        ("/assets/explorer.css", "explorer/explorer.css", "text/css; charset=utf-8"),
        ("/assets/explorer.js", "explorer/explorer.js", "text/javascript; charset=utf-8"),
        ("/assets/i18n.js", "i18n.js", "text/javascript; charset=utf-8"),
        ("/assets/fortyx.css", "fortyx.css", "text/css; charset=utf-8"),
        ("/assets/fortyx-coin.webp", "fortyx-coin.webp", "image/webp"),
        ("/assets/fortyx-wordmark.svg", "fortyx-wordmark.svg", "image/svg+xml"),
        ("/favicon.svg", "favicon.svg", "image/svg+xml"),
    ]
}

fn respond_json(status: u16, payload: &Value) -> httpx::Response {
    let mut body = J::dumps(payload);
    let mut status = status;
    if body.len() > MAX_RESPONSE {
        status = 500;
        body = J::error_body("response too large");
    }
    httpx::Response::new(status, "application/json; charset=utf-8", body)
}

fn fail_response(fail: Fail) -> httpx::Response {
    match fail {
        Fail::Api(status, msg) => {
            let mut m = J::obj();
            J::put(&mut m, "error", J::s(&msg));
            respond_json(status, &Value::Object(m))
        }
        Fail::Unavailable(type_name) => {
            let mut m = J::obj();
            J::put(&mut m, "error", J::s("explorer snapshot unavailable"));
            J::put(&mut m, "type", J::s(type_name));
            respond_json(503, &Value::Object(m))
        }
    }
}

struct Args {
    home: PathBuf,
    port: u16,
    host: String,
    index: Option<PathBuf>,
    refresh_interval: f64,
    ui_dir: PathBuf,
}

fn parse_args() -> Args {
    let mut args = Args {
        home: PathBuf::from(".fortress-devnet"),
        port: 8770,
        host: "127.0.0.1".to_string(),
        index: None,
        refresh_interval: 2.0,
        ui_dir: PathBuf::from("fortress/ui"),
    };
    let argv: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "--home" => {
                i += 1;
                args.home = PathBuf::from(&argv[i]);
            }
            "--port" => {
                i += 1;
                args.port = argv[i].parse().unwrap_or(8770);
            }
            "--host" => {
                i += 1;
                args.host = argv[i].clone();
            }
            "--index" => {
                i += 1;
                args.index = Some(PathBuf::from(&argv[i]));
            }
            "--refresh-interval" => {
                i += 1;
                args.refresh_interval = argv[i].parse().unwrap_or(2.0);
            }
            "--ui-dir" => {
                i += 1;
                args.ui_dir = PathBuf::from(&argv[i]);
            }
            _ => {}
        }
        i += 1;
    }
    args
}

fn main() {
    let args = parse_args();
    let service = Arc::new(Service::new(&args.home, args.index.as_deref()));
    let _ = service.refresh();
    let guard = Arc::new(RequestGuard::from_env());
    {
        let service = service.clone();
        let interval = args.refresh_interval.max(0.2);
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs_f64(interval));
            let _ = service.refresh();
        });
    }
    let ui_dir = args.ui_dir.clone();
    let res = resources();
    let handler_service = service.clone();
    let handler: httpx::Handler = Arc::new(move |req: &httpx::Request| -> httpx::Response {
        let service = handler_service.clone();
        if req.method != "GET" {
            let mut m = J::obj();
            J::put(&mut m, "error", J::s("explorer is read-only"));
            return respond_json(405, &Value::Object(m));
        }
        if let Err(reject) = guard.check_request(&req.client_ip) {
            let mut m = J::obj();
            J::put(&mut m, "error", J::s(&reject.0));
            return respond_json(429, &Value::Object(m));
        }
        if req.path == "/about" {
            return httpx::Response::new(200, "text/html; charset=utf-8", service.about_page());
        }
        for (route, name, media) in &res {
            if req.path == *route {
                let target = ui_dir.join(name);
                return match std::fs::read(&target) {
                    Ok(bytes) => {
                        if bytes.len() > MAX_RESPONSE {
                            let mut m = J::obj();
                            J::put(&mut m, "error", J::s("response too large"));
                            return respond_json(500, &Value::Object(m));
                        }
                        httpx::Response::new(200, media, bytes)
                    }
                    Err(_) => fail_response(api_err(404, "resource not found")),
                };
            }
        }
        if req.path == "/api/health" {
            let mut m = J::obj();
            J::put(&mut m, "explorer", J::s("up"));
            J::put(&mut m, "version", J::s(fortress_ui::VERSION));
            J::put(&mut m, "indexed_height", J::i(*service.height.lock().unwrap()));
            J::put(&mut m, "snapshot_loaded", J::b(service.snapshot.lock().unwrap().is_some()));
            J::put(
                &mut m,
                "last_error",
                service.last_error.lock().unwrap().as_deref().map(J::s).unwrap_or(Value::Null),
            );
            J::put(&mut m, "source_mode", J::s(&service.source.mode));
            return respond_json(200, &Value::Object(m));
        }
        if !req.path.starts_with("/api/") {
            return fail_response(api_err(404, "not found"));
        }
        let query = match httpx::parse_qs(&req.query_string, 8) {
            Ok(q) => q,
            Err(_) => return fail_response(Fail::Unavailable("ValueError")),
        };
        match service.api(&req.path, &query) {
            Ok(value) => respond_json(200, &value),
            Err(fail) => fail_response(fail),
        }
    });
    println!("\nFORTYX NETWORK Dedicated Explorer: http://{}:{}", args.host, args.port);
    println!("Read-only / research devnet, MAINNET NO-GO");
    let _ = httpx::serve(&args.host, args.port, CSP, handler);
}
