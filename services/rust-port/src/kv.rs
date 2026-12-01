//! Read-only bounded access to one node's `chain.kv.sqlite3` — a port of
//! `fortress/light_chain.py`'s `KVReader` (same queries, same checks).

use fortress_core::json::Json;
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct KVReader {
    pub node_dir: PathBuf,
    pub path: PathBuf,
    conn: Mutex<Option<Connection>>,
}

impl KVReader {
    pub fn new(node_dir: &Path) -> KVReader {
        KVReader {
            node_dir: node_dir.to_path_buf(),
            path: node_dir.join("chain.kv.sqlite3"),
            conn: Mutex::new(None),
        }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T, String>) -> Result<T, String> {
        let mut slot = self.conn.lock().unwrap();
        if slot.is_none() {
            let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| format!("cannot open KV store: {e}"))?;
            *slot = Some(conn);
        }
        f(slot.as_ref().unwrap())
    }

    pub fn meta(&self, key: &str) -> Option<Json> {
        self.with_conn(|db| {
            let blob: Option<Vec<u8>> = db
                .query_row("SELECT value FROM meta WHERE key=?1", [key], |row| row.get(0))
                .map_err(|e| e.to_string())?;
            match blob {
                Some(bytes) => {
                    let text = std::str::from_utf8(&bytes).map_err(|_| "KV meta not UTF-8".to_string())?;
                    Json::parse(text).map_err(|e| e.to_string()).map(Some)
                }
                None => Ok(None),
            }
        })
        .ok()
        .flatten()
    }

    /// chain.json edited after the store recorded it (KV not authoritative).
    pub fn surgery_pending(&self) -> bool {
        let recorded = self.meta("chain_json_sha3");
        let current = fortress_core::store::chain_json_fingerprint(&self.node_dir);
        match (current, recorded) {
            (Some(cur), Some(rec)) => rec.as_str() != Some(cur.as_str()),
            _ => false,
        }
    }

    /// (height, tip hash) from the blocks table.
    pub fn tip(&self) -> Result<(i128, String), String> {
        self.with_conn(|db| {
            let (max_h, count): (Option<i64>, i64) = db
                .query_row("SELECT MAX(height), COUNT(*) FROM blocks", [], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .map_err(|e| e.to_string())?;
            let height = max_h.unwrap_or(0) as i128;
            if height != count as i128 {
                return Err("non-sequential block heights in store".to_string());
            }
            if height == 0 {
                return match self.meta("genesis") {
                    Some(g) => Ok((0, g.get("hash").and_then(|h| h.as_str()).unwrap_or_default().to_string())),
                    None => Err("chain store is empty".to_string()),
                };
            }
            let blob: Vec<u8> = db
                .query_row("SELECT block FROM blocks WHERE height=?1", [height as i64], |row| row.get(0))
                .map_err(|e| e.to_string())?;
            let block = parse_blob(&blob)?;
            Ok((height, block.get("hash").and_then(|h| h.as_str()).unwrap_or_default().to_string()))
        })
    }

    pub fn block_blob(&self, height: i128) -> Option<Vec<u8>> {
        self.with_conn(|db| {
            let blob: Option<Vec<u8>> = db
                .query_row("SELECT block FROM blocks WHERE height=?1", [height as i64], |row| row.get(0))
                .map_err(|e| e.to_string())?;
            Ok(blob)
        })
        .ok()
        .flatten()
    }

    pub fn block(&self, height: i128) -> Option<Json> {
        self.block_blob(height).and_then(|b| parse_blob(&b).ok())
    }

    /// Reconstruct the tip state exactly like `KVReader.tip_state`
    /// (including the state-root cross-checks).
    pub fn tip_state(&self) -> Result<(Json, i128), String> {
        self.with_conn(|db| {
            let mut kinds: std::collections::BTreeMap<String, String> = Default::default();
            {
                let mut stmt = db.prepare("SELECT field, kind FROM state_fields").map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    let (f, k) = row.map_err(|e| e.to_string())?;
                    kinds.insert(f, k);
                }
            }
            let mut state = Json::obj();
            {
                let mut stmt = db.prepare("SELECT field, value FROM state_scalar").map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)))
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    let (field, blob) = row.map_err(|e| e.to_string())?;
                    if kinds.get(&field).map(|s| s.as_str()) != Some("scalar") {
                        return Err("scalar state row without scalar field kind".to_string());
                    }
                    state.as_map_mut().unwrap().insert(field, parse_blob(&blob)?);
                }
            }
            let mut kv_fields: std::collections::BTreeMap<String, Vec<(String, Json)>> = Default::default();
            {
                let mut stmt = db.prepare("SELECT field, key, value FROM state_kv").map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Vec<u8>>(2)?))
                    })
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    let (field, key, blob) = row.map_err(|e| e.to_string())?;
                    kv_fields.entry(field).or_default().push((key, parse_blob(&blob)?));
                }
            }
            let height: i128 = db
                .query_row("SELECT MAX(height) FROM blocks", [], |row| row.get::<_, Option<i64>>(0))
                .map_err(|e| e.to_string())?
                .unwrap_or(0) as i128;
            let tip_blob: Option<Vec<u8>> = if height > 0 {
                Some(
                    db.query_row("SELECT block FROM blocks WHERE height=?1", [height as i64], |row| row.get(0))
                        .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            let root_row: Option<String> = if height > 0 {
                db.query_row("SELECT state_root FROM heights WHERE height=?1", [height as i64], |row| {
                    row.get::<_, Option<String>>(0)
                })
                .map_err(|e| e.to_string())?
            } else {
                None
            };
            for (field, entries) in &kv_fields {
                if kinds.get(field).map(|s| s.as_str()) != Some("map") {
                    return Err("map state rows without map field kind".to_string());
                }
                let mut map = Json::obj();
                for (k, v) in entries {
                    map.as_map_mut().unwrap().insert(k.clone(), v.clone());
                }
                state.as_map_mut().unwrap().insert(field.clone(), map);
            }
            for (field, kind) in &kinds {
                if kind == "map" && state.get(field).is_none() {
                    state.as_map_mut().unwrap().insert(field.clone(), Json::obj());
                }
                if kind == "scalar" && state.get(field).is_none() {
                    return Err("scalar field kind without a stored value".to_string());
                }
            }
            if height > 0 {
                let tip = parse_blob(tip_blob.as_ref().unwrap())?;
                let tip_root = tip.get("state_root").and_then(|v| v.as_str()).unwrap_or("");
                if root_row.as_deref() != Some(tip_root) {
                    return Err("stored tip state root mismatch (block table)".to_string());
                }
                if fortress_core::core::state_root(&state) != tip_root {
                    return Err("reconstructed state does not match tip state root".to_string());
                }
            }
            Ok((state, height))
        })
    }
}

pub fn parse_blob(blob: &[u8]) -> Result<Json, String> {
    let text = std::str::from_utf8(blob).map_err(|_| "KV value not UTF-8".to_string())?;
    Json::parse(text)
}

/// SHA3-256 of a stored block blob (dashboard's verified-index check).
pub fn blob_sha(blob: &[u8]) -> String {
    fortress_core::json::sha3_256_hex(blob)
}
