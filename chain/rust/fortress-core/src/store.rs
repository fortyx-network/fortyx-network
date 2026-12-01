//! Chain loading — read side of `fortress/chain_store.py` and the plain
//! `chain.json` export format. Mirrors `chain_store.load_chain_dir`'s
//! resolution: an existing KV store is authoritative unless the
//! chain.json fingerprint recorded in the store no longer matches the
//! file on disk (external edit), in which case chain.json wins.

use crate::json::{sha3_256_hex, Json};
use crate::Reject;
use std::path::{Path, PathBuf};

fn read_json_file(path: &Path) -> Result<Json, Reject> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Reject::new(format!("cannot read {}: {e}", path.display())))?;
    Json::parse(&text).map_err(Reject::new)
}

fn load_kv(path: &Path) -> Result<Json, Reject> {
    let db = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|e| Reject::new(format!("cannot open KV store: {e}")))?;
    load_kv_conn(&db)
}

fn load_kv_conn(db: &rusqlite::Connection) -> Result<Json, Reject> {
    let meta = |key: &str| -> Result<Option<Json>, Reject> {
        let blob: Option<Vec<u8>> = db
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |row| {
                row.get(0)
            })
            .map_err(|e| Reject::new(format!("KV meta read failed: {e}")))?;
        match blob {
            Some(bytes) => Ok(Some(
                Json::parse(std::str::from_utf8(&bytes).map_err(|_| Reject::new("KV meta not UTF-8"))?)
                    .map_err(|e| Reject::new(format!("KV meta parse failed: {e}")))?,
            )),
            None => Ok(None),
        }
    };
    let genesis = meta("genesis")?
        .ok_or_else(|| Reject::new("chain store is empty"))?;
    let total_supply = meta("total_supply")?.unwrap_or(Json::Null);
    let origin = meta("origin")?;
    let mut blocks = Vec::new();
    {
        let mut stmt = db
            .prepare("SELECT block FROM blocks ORDER BY height")
            .map_err(|e| Reject::new(format!("KV blocks read failed: {e}")))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|e| Reject::new(format!("KV blocks read failed: {e}")))?;
        for row in rows {
            let blob = row.map_err(|e| Reject::new(format!("KV blocks read failed: {e}")))?;
            let text = std::str::from_utf8(&blob)
                .map_err(|_| Reject::new("KV block not UTF-8"))?;
            blocks.push(Json::parse(text).map_err(|e| Reject::new(format!("KV block parse failed: {e}")))?);
        }
    }
    // State reconstruction mirrors ChainStore._load_chain.
    let mut kinds: std::collections::BTreeMap<String, String> = Default::default();
    {
        let mut stmt = db
            .prepare("SELECT field, kind FROM state_fields")
            .map_err(|e| Reject::new(format!("KV state read failed: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| Reject::new(format!("KV state read failed: {e}")))?;
        for row in rows {
            let (field, kind) = row.map_err(|e| Reject::new(format!("KV state read failed: {e}")))?;
            kinds.insert(field, kind);
        }
    }
    let mut state = std::collections::BTreeMap::new();
    {
        let mut stmt = db
            .prepare("SELECT field, value FROM state_scalar")
            .map_err(|e| Reject::new(format!("KV state read failed: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| Reject::new(format!("KV state read failed: {e}")))?;
        for row in rows {
            let (field, blob) = row.map_err(|e| Reject::new(format!("KV state read failed: {e}")))?;
            if kinds.get(&field).map(|k| k.as_str()) != Some("scalar") {
                return Err(Reject::new("scalar state row without scalar field kind"));
            }
            let text = std::str::from_utf8(&blob).map_err(|_| Reject::new("KV state not UTF-8"))?;
            state.insert(field, Json::parse(text).map_err(|e| Reject::new(e))?);
        }
    }
    {
        let mut stmt = db
            .prepare("SELECT field, key, value FROM state_kv")
            .map_err(|e| Reject::new(format!("KV state read failed: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(|e| Reject::new(format!("KV state read failed: {e}")))?;
        let mut kv_fields: std::collections::BTreeMap<String, std::collections::BTreeMap<String, Json>> =
            Default::default();
        for row in rows {
            let (field, key, blob) = row.map_err(|e| Reject::new(format!("KV state read failed: {e}")))?;
            let text = std::str::from_utf8(&blob).map_err(|_| Reject::new("KV state not UTF-8"))?;
            kv_fields
                .entry(field)
                .or_default()
                .insert(key, Json::parse(text).map_err(|e| Reject::new(e))?);
        }
        for (field, entries) in kv_fields {
            if kinds.get(&field).map(|k| k.as_str()) != Some("map") {
                return Err(Reject::new("map state rows without map field kind"));
            }
            state.insert(field, Json::Object(entries));
        }
    }
    for (field, kind) in &kinds {
        if kind == "map" && !state.contains_key(field) {
            state.insert(field.clone(), Json::obj());
        }
        if kind == "scalar" && !state.contains_key(field) {
            return Err(Reject::new("scalar field kind without a stored value"));
        }
    }
    // Linkage + tip checks, mirroring ChainStore._load_chain (stage 2).
    for (i, block) in blocks.iter().enumerate() {
        if block.get("height").and_then(|v| v.as_int()) != Some((i + 1) as i128) {
            return Err(Reject::new("non-sequential block heights in store"));
        }
        let expected = if i == 0 {
            genesis.get("hash").and_then(|v| v.as_str()).unwrap_or("")
        } else {
            blocks[i - 1].get("hash").and_then(|v| v.as_str()).unwrap_or("")
        };
        if block.get("parent_hash").and_then(|v| v.as_str()) != Some(expected) {
            return Err(Reject::new("block parent linkage broken in store"));
        }
    }
    if let Some(tip) = blocks.last() {
        let tip_height = tip.get("height").and_then(|v| v.as_int()).unwrap_or(0);
        let row: Option<String> = db
            .query_row("SELECT state_root FROM heights WHERE height=?1", [tip_height as i64], |r| {
                r.get(0)
            })
            .ok();
        let tip_root = tip.get("state_root").and_then(|v| v.as_str()).unwrap_or("");
        if row.as_deref() != Some(tip_root) {
            return Err(Reject::new("stored tip state root mismatch (block table)"));
        }
        if crate::core::state_root(&Json::Object(state.clone())) != tip_root {
            return Err(Reject::new("reconstructed state does not match tip state root"));
        }
    }
    let mut chain = std::collections::BTreeMap::new();
    chain.insert("genesis".into(), genesis);
    chain.insert("blocks".into(), Json::List(blocks));
    chain.insert("state".into(), Json::Object(state));
    chain.insert("total_supply".into(), total_supply);
    if let Some(origin) = origin {
        if origin != Json::Null {
            chain.insert("origin".into(), origin);
        }
    }
    Ok(Json::Object(chain))
}

/// `chain_store.load_chain_dir` (read-only).
pub fn load_chain_dir(dir: &Path) -> Result<Json, Reject> {
    let kv_path: PathBuf = dir.join("chain.kv.sqlite3");
    let json_path: PathBuf = dir.join("chain.json");
    if kv_path.exists() {
        // Fingerprint rule: if the recorded chain.json hash differs from
        // the file on disk, the file was edited externally and wins.
        let recorded: Option<String> = (|| {
            let db = rusqlite::Connection::open_with_flags(
                &kv_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .ok()?;
            let blob: Vec<u8> = db
                .query_row(
                    "SELECT value FROM meta WHERE key='chain_json_sha3'",
                    [],
                    |row| row.get(0),
                )
                .ok()?;
            let value = Json::parse(std::str::from_utf8(&blob).ok()?).ok()?;
            value.as_str().map(|s| s.to_string())
        })();
        let current = std::fs::read(&json_path)
            .ok()
            .map(|bytes| sha3_256_hex(&bytes));
        if let (Some(recorded), Some(current)) = (&recorded, &current) {
            if recorded != current {
                return read_json_file(&json_path);
            }
        }
        return load_kv(&kv_path);
    }
    read_json_file(&json_path)
}

/// Load a chain from an explicit chain.json file.
pub fn load_chain_file(path: &Path) -> Result<Json, Reject> {
    read_json_file(path)
}

// ---------------------------------------------------------------------------
// Write side (stage 2): a faithful port of `fortress/chain_store.py`'s
// ChainStore mutations + `open_node_chain`, so a Rust validator persists to
// the exact same `chain-store-v1` SQLite format and the same chain.json
// export as a Python validator.  Homes are interchangeable between the two
// implementations at any height.
// ---------------------------------------------------------------------------

pub const KV_FILENAME: &str = "chain.kv.sqlite3";
pub const STORE_FORMAT: &str = "chain-store-v1";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, block BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS state_kv (field TEXT NOT NULL, key TEXT NOT NULL,
                                     value BLOB NOT NULL, PRIMARY KEY(field, key));
CREATE TABLE IF NOT EXISTS state_scalar (field TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS state_fields (field TEXT PRIMARY KEY, kind TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS heights (height INTEGER PRIMARY KEY, state_root TEXT NOT NULL);
";

/// `fortress.storage.save_bytes`: write to a fresh temp file in the same
/// directory, fsync, rename over the target, fsync the directory.
pub fn save_bytes_atomic(path: &Path, data: &[u8], secret: bool) -> Result<(), Reject> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| Reject::new(format!("cannot create {}: {e}", parent.display())))?;
    let mut attempt = 0u32;
    let (mut file, tmp) = loop {
        let name = format!(
            ".fortress-write-{}-{}",
            std::process::id(),
            attempt
        );
        let candidate = parent.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                attempt += 1;
                if attempt > 100 {
                    return Err(Reject::new("cannot allocate temp file"));
                }
            }
            Err(e) => return Err(Reject::new(format!("cannot create temp file: {e}"))),
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if secret { 0o600 } else { 0o644 };
        let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
    }
    let result = (|| -> Result<(), Reject> {
        file.write_all(data)
            .map_err(|e| Reject::new(format!("write failed: {e}")))?;
        file.sync_all()
            .map_err(|e| Reject::new(format!("fsync failed: {e}")))?;
        drop(file);
        std::fs::rename(&tmp, path)
            .map_err(|e| Reject::new(format!("rename failed: {e}")))?;
        #[cfg(unix)]
        {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// `fortress.storage.save`: canonical bytes, atomically persisted.
pub fn save_json_atomic(path: &Path, value: &Json, secret: bool) -> Result<(), Reject> {
    save_bytes_atomic(path, &value.canonical(), secret)
}

pub fn chain_json_fingerprint(dir: &Path) -> Option<String> {
    std::fs::read(dir.join("chain.json"))
        .ok()
        .map(|bytes| sha3_256_hex(&bytes))
}

/// `chain_store.export_chain_json`: write the export, return fingerprint.
pub fn export_chain_json(dir: &Path, chain: &Json) -> Result<String, Reject> {
    save_json_atomic(&dir.join("chain.json"), chain, false)?;
    chain_json_fingerprint(dir)
        .ok_or_else(|| Reject::new("chain.json fingerprint unavailable after export"))
}

pub struct NodeStore {
    db: rusqlite::Connection,
}

type SqlResult<T> = Result<T, rusqlite::Error>;

impl NodeStore {
    pub fn open(path: &Path) -> Result<NodeStore, Reject> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Reject::new(format!("cannot create {}: {e}", parent.display())))?;
        }
        let db = rusqlite::Connection::open(path)
            .map_err(|e| Reject::new(format!("cannot open KV store: {e}")))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;",
        )
        .map_err(|e| Reject::new(format!("KV pragma failed: {e}")))?;
        db.execute_batch(SCHEMA)
            .map_err(|e| Reject::new(format!("KV schema failed: {e}")))?;
        Ok(NodeStore { db })
    }

    fn meta_get(&self, key: &str) -> Result<Option<Json>, Reject> {
        let blob: Option<Vec<u8>> = self
            .db
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |row| row.get(0))
            .map_err(|e| Reject::new(format!("KV meta read failed: {e}")))?;
        match blob {
            Some(bytes) => {
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| Reject::new("KV meta not UTF-8"))?;
                Ok(Some(Json::parse(text).map_err(Reject::new)?))
            }
            None => Ok(None),
        }
    }

    pub fn meta_set(&self, key: &str, value: &Json) -> Result<(), Reject> {
        self.db
            .execute(
                "INSERT INTO meta(key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                rusqlite::params![key, value.canonical()],
            )
            .map_err(|e| Reject::new(format!("KV meta write failed: {e}")))?;
        Ok(())
    }

    pub fn tip(&self) -> Result<(i128, Option<String>), Reject> {
        let height = self
            .meta_get("tip_height")?
            .and_then(|v| v.as_int())
            .unwrap_or(0);
        let hash = self
            .meta_get("tip_hash")?
            .and_then(|v| v.as_str().map(|s| s.to_string()));
        Ok((height, hash))
    }

    fn set_field_kind(&self, field: &str, kind: Option<&str>) -> SqlResult<()> {
        match kind {
            None => {
                self.db.execute("DELETE FROM state_fields WHERE field=?1", [field])?;
            }
            Some(kind) => {
                self.db.execute(
                    "INSERT INTO state_fields(field, kind) VALUES (?1, ?2) \
                     ON CONFLICT(field) DO UPDATE SET kind=excluded.kind",
                    rusqlite::params![field, kind],
                )?;
            }
        }
        Ok(())
    }

    fn write_state_full(&self, state: &Json) -> SqlResult<()> {
        self.db.execute_batch(
            "DELETE FROM state_kv; DELETE FROM state_scalar; DELETE FROM state_fields;",
        )?;
        let map = state.as_map().cloned().unwrap_or_default();
        for (field, value) in &map {
            match value {
                Json::Object(entries) => {
                    self.set_field_kind(field, Some("map"))?;
                    for (key, item) in entries {
                        self.db.execute(
                            "INSERT INTO state_kv(field, key, value) VALUES (?1, ?2, ?3)",
                            rusqlite::params![field, key, item.canonical()],
                        )?;
                    }
                }
                _ => {
                    self.set_field_kind(field, Some("scalar"))?;
                    self.db.execute(
                        "INSERT INTO state_scalar(field, value) VALUES (?1, ?2)",
                        rusqlite::params![field, value.canonical()],
                    )?;
                }
            }
        }
        Ok(())
    }

    fn write_state_diff(&self, prev_state: &Json, next_state: &Json) -> SqlResult<()> {
        let prev = prev_state.as_map().cloned().unwrap_or_default();
        let next = next_state.as_map().cloned().unwrap_or_default();
        let mut fields: Vec<&String> = prev.keys().chain(next.keys()).collect();
        fields.sort();
        fields.dedup();
        for field in fields {
            let before = prev.get(field);
            let after = next.get(field);
            match (before, after) {
                (Some(Json::Object(b)), Some(Json::Object(a))) => {
                    self.set_field_kind(field, Some("map"))?;
                    let mut keys: Vec<&String> = b.keys().chain(a.keys()).collect();
                    keys.sort();
                    keys.dedup();
                    for key in keys {
                        match (b.get(key), a.get(key)) {
                            (Some(_), None) => {
                                self.db.execute(
                                    "DELETE FROM state_kv WHERE field=?1 AND key=?2",
                                    rusqlite::params![field, key],
                                )?;
                            }
                            (None, Some(item)) => {
                                self.db.execute(
                                    "INSERT INTO state_kv(field, key, value) VALUES (?1, ?2, ?3) \
                                     ON CONFLICT(field, key) DO UPDATE SET value=excluded.value",
                                    rusqlite::params![field, key, item.canonical()],
                                )?;
                            }
                            (Some(old), Some(item)) => {
                                if old.canonical() != item.canonical() {
                                    self.db.execute(
                                        "INSERT INTO state_kv(field, key, value) VALUES (?1, ?2, ?3) \
                                         ON CONFLICT(field, key) DO UPDATE SET value=excluded.value",
                                        rusqlite::params![field, key, item.canonical()],
                                    )?;
                                }
                            }
                            (None, None) => {}
                        }
                    }
                }
                (_, Some(Json::Object(a))) => {
                    self.db.execute("DELETE FROM state_scalar WHERE field=?1", [field])?;
                    self.db.execute("DELETE FROM state_kv WHERE field=?1", [field])?;
                    self.set_field_kind(field, Some("map"))?;
                    for (key, item) in a {
                        self.db.execute(
                            "INSERT INTO state_kv(field, key, value) VALUES (?1, ?2, ?3)",
                            rusqlite::params![field, key, item.canonical()],
                        )?;
                    }
                }
                (Some(_), None) => {
                    self.db.execute("DELETE FROM state_kv WHERE field=?1", [field])?;
                    self.db.execute("DELETE FROM state_scalar WHERE field=?1", [field])?;
                    self.set_field_kind(field, None)?;
                }
                (_, Some(after)) => {
                    let changed = match before {
                        Some(b) => b.canonical() != after.canonical(),
                        None => true,
                    };
                    if changed {
                        self.db.execute("DELETE FROM state_kv WHERE field=?1", [field])?;
                        self.set_field_kind(field, Some("scalar"))?;
                        self.db.execute(
                            "INSERT INTO state_scalar(field, value) VALUES (?1, ?2) \
                             ON CONFLICT(field) DO UPDATE SET value=excluded.value",
                            rusqlite::params![field, after.canonical()],
                        )?;
                    }
                }
                (None, None) => {}
            }
        }
        Ok(())
    }

    fn in_transaction<T>(
        &self,
        body: impl FnOnce(&NodeStore) -> Result<T, Reject>,
    ) -> Result<T, Reject> {
        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| Reject::new(format!("KV begin failed: {e}")))?;
        match body(self) {
            Ok(value) => {
                self.db
                    .execute_batch("COMMIT")
                    .map_err(|e| Reject::new(format!("KV commit failed: {e}")))?;
                Ok(value)
            }
            Err(err) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    /// `ChainStore.import_chain`.
    pub fn import_chain(&self, chain: &Json) -> Result<(), Reject> {
        self.in_transaction(|store| store.import_chain_inner(chain))
    }

    fn import_chain_inner(&self, chain: &Json) -> Result<(), Reject> {
        let sql = |e: rusqlite::Error| Reject::new(format!("KV import failed: {e}"));
        self.db
            .execute_batch(
                "DELETE FROM blocks; DELETE FROM state_kv; \
                 DELETE FROM state_scalar; DELETE FROM heights;",
            )
            .map_err(sql)?;
        self.meta_set("format", &Json::Str(STORE_FORMAT.to_string()))?;
        let genesis = chain.get("genesis").cloned().unwrap_or(Json::Null);
        self.meta_set("genesis", &genesis)?;
        let origin = chain.get("origin").cloned().unwrap_or(Json::Null);
        self.meta_set("origin", &origin)?;
        let supply = chain.get("total_supply").cloned().unwrap_or(Json::Null);
        self.meta_set("total_supply", &supply)?;
        let blocks = chain.get("blocks").and_then(|v| v.as_list()).cloned().unwrap_or_default();
        for block in &blocks {
            let height = block.get("height").and_then(|v| v.as_int()).unwrap_or(0);
            self.db
                .execute(
                    "INSERT INTO blocks(height, block) VALUES (?1, ?2)",
                    rusqlite::params![height as i64, block.canonical()],
                )
                .map_err(sql)?;
            let root = block.get("state_root").and_then(|v| v.as_str()).unwrap_or("");
            self.db
                .execute(
                    "INSERT INTO heights(height, state_root) VALUES (?1, ?2)",
                    rusqlite::params![height as i64, root],
                )
                .map_err(sql)?;
        }
        let state = chain.get("state").cloned().unwrap_or_else(Json::obj);
        self.write_state_full(&state).map_err(sql)?;
        let tip_height = blocks.len() as i128;
        let tip_hash = blocks
            .last()
            .and_then(|b| b.get("hash"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                genesis
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            });
        self.meta_set("tip_height", &Json::Int(tip_height))?;
        self.meta_set("tip_hash", &Json::Str(tip_hash))?;
        Ok(())
    }

    /// `ChainStore.append_block`.
    pub fn append_block(
        &self,
        block: &Json,
        prev_state: &Json,
        next_state: &Json,
    ) -> Result<(), Reject> {
        let (tip_height, tip_hash) = self.tip()?;
        let height = block.get("height").and_then(|v| v.as_int()).unwrap_or(0);
        if height != tip_height + 1 {
            return Err(Reject::new("append height does not extend the stored tip"));
        }
        let expected_parent = if tip_height == 0 {
            self.meta_get("genesis")?
                .and_then(|g| g.get("hash").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .unwrap_or_default()
        } else {
            tip_hash.unwrap_or_default()
        };
        if block.get("parent_hash").and_then(|v| v.as_str()) != Some(expected_parent.as_str()) {
            return Err(Reject::new("append parent does not match the stored tip"));
        }
        self.in_transaction(|store| {
            let sql = |e: rusqlite::Error| Reject::new(format!("KV append failed: {e}"));
            store
                .db
                .execute(
                    "INSERT INTO blocks(height, block) VALUES (?1, ?2)",
                    rusqlite::params![height as i64, block.canonical()],
                )
                .map_err(sql)?;
            let root = block.get("state_root").and_then(|v| v.as_str()).unwrap_or("");
            store
                .db
                .execute(
                    "INSERT INTO heights(height, state_root) VALUES (?1, ?2)",
                    rusqlite::params![height as i64, root],
                )
                .map_err(sql)?;
            store.write_state_diff(prev_state, next_state).map_err(sql)?;
            store.meta_set("tip_height", &Json::Int(height))?;
            let hash = block.get("hash").and_then(|v| v.as_str()).unwrap_or("");
            store.meta_set("tip_hash", &Json::Str(hash.to_string()))?;
            Ok(())
        })
    }

    /// `ChainStore.load_chain` over this store's connection.
    pub fn load_chain(&self) -> Result<Json, Reject> {
        load_kv_conn(&self.db)
    }
}

/// `chain_store.open_node_chain` (with the startup export refresh).
pub fn open_node_chain(dir: &Path) -> Result<(Json, NodeStore), Reject> {
    let kv_path = dir.join(KV_FILENAME);
    let json_path = dir.join("chain.json");
    let (chain, store) = if kv_path.exists() {
        let store = NodeStore::open(&kv_path)?;
        let recorded = store
            .meta_get("chain_json_sha3")?
            .and_then(|v| v.as_str().map(|s| s.to_string()));
        let current = chain_json_fingerprint(dir);
        let chain = match (&recorded, &current) {
            (Some(recorded), Some(current)) if recorded != current => {
                let external = read_json_file(&json_path)?;
                let stored_genesis = store
                    .meta_get("genesis")?
                    .and_then(|g| g.get("hash").and_then(|v| v.as_str()).map(|s| s.to_string()));
                let external_genesis = external
                    .get("genesis")
                    .and_then(|g| g.get("hash"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if external_genesis != stored_genesis {
                    return Err(Reject::new(
                        "chain.json belongs to a different genesis; refusing to re-import over the KV store",
                    ));
                }
                store.import_chain(&external)?;
                store.meta_set("chain_json_sha3", &Json::Str(current.clone()))?;
                external
            }
            _ => store.load_chain()?,
        };
        (chain, store)
    } else {
        let chain = read_json_file(&json_path)?;
        let store = NodeStore::open(&kv_path)?;
        store.import_chain(&chain)?;
        if let Some(fp) = chain_json_fingerprint(dir) {
            store.meta_set("chain_json_sha3", &Json::Str(fp))?;
        }
        (chain, store)
    };
    let fingerprint = export_chain_json(dir, &chain)?;
    store.meta_set("chain_json_sha3", &Json::Str(fingerprint))?;
    Ok((chain, store))
}
