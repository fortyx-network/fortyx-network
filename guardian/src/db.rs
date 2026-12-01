//! SQLite persistence (rusqlite with the bundled SQLite).
//! Stores only the bot's own data: user language/verification state,
//! verification challenges, moderation strikes, audit log, AI usage
//! accounting, announcement drafts, and the resolved name->ID cache.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use rusqlite::{params, Connection};

pub fn now_ts() -> i64 {
    chrono::Utc::now().timestamp()
}

pub struct Db {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone)]
pub struct Challenge {
    pub id: i64,
    pub user_id: i64,
    pub kind: String,
    pub answer_hash: String,
    pub attempts: i64,
    pub max_attempts: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct Draft {
    pub id: i64,
    pub author_id: i64,
    pub target_channel_id: i64,
    pub source_lang: String,
    pub texts_json: String,
    pub status: String,
}

impl Db {
    pub fn open(path: &str) -> Result<Self> {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create db directory {}", parent.display()))?;
            }
        }
        let conn = Connection::open(path).with_context(|| format!("failed to open sqlite at {path}"))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS users (
                user_id     INTEGER PRIMARY KEY,
                guild_id    INTEGER NOT NULL DEFAULT 0,
                lang        TEXT,
                verified    INTEGER NOT NULL DEFAULT 0,
                created_at  INTEGER NOT NULL,
                updated_at  INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS verify_challenges (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id      INTEGER NOT NULL,
                kind         TEXT NOT NULL,
                answer_hash  TEXT NOT NULL,
                attempts     INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                expires_at   INTEGER NOT NULL,
                created_at   INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS verify_attempts (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id    INTEGER NOT NULL,
                ts         INTEGER NOT NULL,
                result     TEXT NOT NULL,
                risk_score INTEGER NOT NULL DEFAULT 0,
                detail     TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id     INTEGER PRIMARY KEY AUTOINCREMENT,
                ts     INTEGER NOT NULL,
                actor  TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS strikes (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                ts      INTEGER NOT NULL,
                kind    TEXT NOT NULL,
                reason  TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_strikes_user_ts ON strikes(user_id, ts);
            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ai_usage (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id          INTEGER NOT NULL,
                ts               INTEGER NOT NULL,
                month            TEXT NOT NULL,
                model            TEXT NOT NULL,
                prompt_tokens    INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                cost_usd         REAL NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_ai_usage_month ON ai_usage(month);
            CREATE INDEX IF NOT EXISTS idx_ai_usage_user_ts ON ai_usage(user_id, ts);
            CREATE TABLE IF NOT EXISTS faq_cache (
                question_norm TEXT NOT NULL,
                lang          TEXT NOT NULL,
                answer        TEXT NOT NULL,
                created_at    INTEGER NOT NULL,
                PRIMARY KEY (question_norm, lang)
            );
            CREATE TABLE IF NOT EXISTS announce_drafts (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                author_id         INTEGER NOT NULL,
                target_channel_id INTEGER NOT NULL,
                source_lang       TEXT NOT NULL,
                texts_json        TEXT NOT NULL,
                status            TEXT NOT NULL DEFAULT 'pending',
                created_at        INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS name_cache (
                guild_id INTEGER NOT NULL,
                kind     TEXT NOT NULL,
                name     TEXT NOT NULL,
                id       INTEGER NOT NULL,
                PRIMARY KEY (guild_id, kind, name)
            );
            CREATE TABLE IF NOT EXISTS gm_participants (
                day      TEXT NOT NULL,
                user_id  INTEGER NOT NULL,
                kind     TEXT NOT NULL DEFAULT 'gm',
                first_ts INTEGER NOT NULL,
                PRIMARY KEY (day, user_id, kind)
            );
            "#,
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().expect("db mutex poisoned")
    }

    // ---------- users ----------

    pub fn upsert_user(&self, user_id: u64, guild_id: u64) {
        let now = now_ts();
        let _ = self.lock().execute(
            "INSERT INTO users (user_id, guild_id, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(user_id) DO UPDATE SET guild_id = ?2, updated_at = ?3",
            params![user_id as i64, guild_id as i64, now],
        );
    }

    pub fn user_lang(&self, user_id: u64) -> Option<String> {
        self.lock()
            .query_row(
                "SELECT lang FROM users WHERE user_id = ?1",
                params![user_id as i64],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten()
    }

    pub fn set_user_lang(&self, user_id: u64, lang: &str) {
        let now = now_ts();
        let _ = self.lock().execute(
            "INSERT INTO users (user_id, guild_id, lang, created_at, updated_at) VALUES (?1, 0, ?2, ?3, ?3)
             ON CONFLICT(user_id) DO UPDATE SET lang = ?2, updated_at = ?3",
            params![user_id as i64, lang, now],
        );
    }

    pub fn is_verified(&self, user_id: u64) -> bool {
        self.lock()
            .query_row(
                "SELECT verified FROM users WHERE user_id = ?1",
                params![user_id as i64],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false)
    }

    pub fn set_verified(&self, user_id: u64, verified: bool) {
        let now = now_ts();
        let _ = self.lock().execute(
            "INSERT INTO users (user_id, guild_id, verified, created_at, updated_at) VALUES (?1, 0, ?2, ?3, ?3)
             ON CONFLICT(user_id) DO UPDATE SET verified = ?2, updated_at = ?3",
            params![user_id as i64, verified as i64, now],
        );
    }

    pub fn verified_count(&self) -> i64 {
        self.lock()
            .query_row("SELECT COUNT(*) FROM users WHERE verified != 0", [], |r| r.get(0))
            .unwrap_or(0)
    }

    // ---------- challenges & attempts ----------

    pub fn create_challenge(
        &self,
        user_id: u64,
        kind: &str,
        answer_hash: &str,
        max_attempts: i64,
        ttl_secs: i64,
    ) -> Result<i64> {
        let now = now_ts();
        let conn = self.lock();
        conn.execute(
            "DELETE FROM verify_challenges WHERE user_id = ?1",
            params![user_id as i64],
        )?;
        conn.execute(
            "INSERT INTO verify_challenges (user_id, kind, answer_hash, attempts, max_attempts, expires_at, created_at)
             VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6)",
            params![user_id as i64, kind, answer_hash, max_attempts, now + ttl_secs, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_challenge(&self, id: i64) -> Option<Challenge> {
        self.lock()
            .query_row(
                "SELECT id, user_id, kind, answer_hash, attempts, max_attempts, expires_at
                 FROM verify_challenges WHERE id = ?1",
                params![id],
                |r| {
                    Ok(Challenge {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        kind: r.get(2)?,
                        answer_hash: r.get(3)?,
                        attempts: r.get(4)?,
                        max_attempts: r.get(5)?,
                        expires_at: r.get(6)?,
                    })
                },
            )
            .ok()
    }

    pub fn bump_challenge_attempts(&self, id: i64) -> i64 {
        let conn = self.lock();
        let _ = conn.execute(
            "UPDATE verify_challenges SET attempts = attempts + 1 WHERE id = ?1",
            params![id],
        );
        conn.query_row(
            "SELECT attempts FROM verify_challenges WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap_or(0)
    }

    pub fn delete_challenge(&self, id: i64) {
        let _ = self
            .lock()
            .execute("DELETE FROM verify_challenges WHERE id = ?1", params![id]);
    }

    pub fn record_verify_attempt(&self, user_id: u64, result: &str, risk_score: i64, detail: &str) {
        let _ = self.lock().execute(
            "INSERT INTO verify_attempts (user_id, ts, result, risk_score, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![user_id as i64, now_ts(), result, risk_score, detail],
        );
    }

    pub fn failed_attempts_since(&self, user_id: u64, since_ts: i64) -> i64 {
        self.lock()
            .query_row(
                "SELECT COUNT(*) FROM verify_attempts WHERE user_id = ?1 AND ts >= ?2 AND result = 'fail'",
                params![user_id as i64, since_ts],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    // ---------- audit ----------

    pub fn audit(&self, actor: &str, action: &str, target: &str, reason: &str, detail: &str) {
        let _ = self.lock().execute(
            "INSERT INTO audit_log (ts, actor, action, target, reason, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![now_ts(), actor, action, target, reason, detail],
        );
    }

    // ---------- strikes ----------

    /// Adds a strike and returns the number of active strikes in the last 24h.
    pub fn add_strike(&self, user_id: u64, kind: &str, reason: &str) -> i64 {
        let conn = self.lock();
        let _ = conn.execute(
            "INSERT INTO strikes (user_id, ts, kind, reason) VALUES (?1, ?2, ?3, ?4)",
            params![user_id as i64, now_ts(), kind, reason],
        );
        conn.query_row(
            "SELECT COUNT(*) FROM strikes WHERE user_id = ?1 AND ts >= ?2",
            params![user_id as i64, now_ts() - 86_400],
            |r| r.get(0),
        )
        .unwrap_or(0)
    }

    pub fn strikes_24h(&self, user_id: u64) -> i64 {
        self.lock()
            .query_row(
                "SELECT COUNT(*) FROM strikes WHERE user_id = ?1 AND ts >= ?2",
                params![user_id as i64, now_ts() - 86_400],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    pub fn total_strikes_24h(&self) -> i64 {
        self.lock()
            .query_row(
                "SELECT COUNT(*) FROM strikes WHERE ts >= ?1",
                params![now_ts() - 86_400],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    // ---------- settings ----------

    pub fn get_setting(&self, key: &str) -> Option<String> {
        self.lock()
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .ok()
    }

    pub fn set_setting(&self, key: &str, value: &str) {
        let _ = self.lock().execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = ?2",
            params![key, value],
        );
    }

    pub fn maintenance_on(&self) -> bool {
        self.get_setting("maintenance").as_deref() == Some("1")
    }

    // ---------- AI usage ----------

    pub fn ai_month_spend(&self, month: &str) -> f64 {
        self.lock()
            .query_row(
                "SELECT COALESCE(SUM(cost_usd), 0) FROM ai_usage WHERE month = ?1",
                params![month],
                |r| r.get::<_, f64>(0),
            )
            .unwrap_or(0.0)
    }

    pub fn ai_user_calls_since(&self, user_id: u64, since_ts: i64) -> i64 {
        self.lock()
            .query_row(
                "SELECT COUNT(*) FROM ai_usage WHERE user_id = ?1 AND ts >= ?2",
                params![user_id as i64, since_ts],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    pub fn record_ai_usage(
        &self,
        user_id: u64,
        month: &str,
        model: &str,
        prompt_tokens: i64,
        completion_tokens: i64,
        cost_usd: f64,
    ) {
        let _ = self.lock().execute(
            "INSERT INTO ai_usage (user_id, ts, month, model, prompt_tokens, completion_tokens, cost_usd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                user_id as i64,
                now_ts(),
                month,
                model,
                prompt_tokens,
                completion_tokens,
                cost_usd
            ],
        );
    }

    pub fn faq_get(&self, question_norm: &str, lang: &str) -> Option<String> {
        self.lock()
            .query_row(
                "SELECT answer FROM faq_cache WHERE question_norm = ?1 AND lang = ?2",
                params![question_norm, lang],
                |r| r.get::<_, String>(0),
            )
            .ok()
    }

    pub fn faq_put(&self, question_norm: &str, lang: &str, answer: &str) {
        let _ = self.lock().execute(
            "INSERT INTO faq_cache (question_norm, lang, answer, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(question_norm, lang) DO UPDATE SET answer = ?3, created_at = ?4",
            params![question_norm, lang, answer, now_ts()],
        );
    }

    // ---------- announcement drafts ----------

    pub fn create_draft(
        &self,
        author_id: u64,
        target_channel_id: u64,
        source_lang: &str,
        texts_json: &str,
    ) -> Result<i64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO announce_drafts (author_id, target_channel_id, source_lang, texts_json, status, created_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5)",
            params![
                author_id as i64,
                target_channel_id as i64,
                source_lang,
                texts_json,
                now_ts()
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_draft(&self, id: i64) -> Option<Draft> {
        self.lock()
            .query_row(
                "SELECT id, author_id, target_channel_id, source_lang, texts_json, status
                 FROM announce_drafts WHERE id = ?1",
                params![id],
                |r| {
                    Ok(Draft {
                        id: r.get(0)?,
                        author_id: r.get(1)?,
                        target_channel_id: r.get(2)?,
                        source_lang: r.get(3)?,
                        texts_json: r.get(4)?,
                        status: r.get(5)?,
                    })
                },
            )
            .ok()
    }

    /// Atomically flips a pending draft to a new status; returns false if it
    /// was no longer pending (double-approval guard).
    pub fn claim_draft(&self, id: i64, new_status: &str) -> bool {
        self.lock()
            .execute(
                "UPDATE announce_drafts SET status = ?2 WHERE id = ?1 AND status = 'pending'",
                params![id, new_status],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    // ---------- name cache ----------

    pub fn cache_name(&self, guild_id: u64, kind: &str, name: &str, id: u64) {
        let _ = self.lock().execute(
            "INSERT INTO name_cache (guild_id, kind, name, id) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(guild_id, kind, name) DO UPDATE SET id = ?4",
            params![guild_id as i64, kind, name, id as i64],
        );
    }

    pub fn cached_name(&self, guild_id: u64, kind: &str, name: &str) -> Option<u64> {
        self.lock()
            .query_row(
                "SELECT id FROM name_cache WHERE guild_id = ?1 AND kind = ?2 AND name = ?3",
                params![guild_id as i64, kind, name],
                |r| r.get::<_, i64>(0),
            )
            .ok()
            .map(|v| v as u64)
    }

    // ---------- GM/GN participation (community) ----------

    /// Records a user's first GM (or GN) greeting of a UTC day. The primary
    /// key makes repeat greetings on the same day a no-op, so the daily
    /// count is a unique-user count by construction.
    pub fn record_gm_participant(&self, day: &str, user_id: u64, kind: &str) {
        let _ = self.lock().execute(
            "INSERT OR IGNORE INTO gm_participants (day, user_id, kind, first_ts) VALUES (?1, ?2, ?3, ?4)",
            params![day, user_id as i64, kind, now_ts()],
        );
    }

    /// Unique users who posted a GM greeting on the given UTC day
    /// (format "YYYY-MM-DD").
    pub fn gm_count_for_day(&self, day: &str) -> i64 {
        self.lock()
            .query_row(
                "SELECT COUNT(*) FROM gm_participants WHERE day = ?1 AND kind = 'gm'",
                params![day],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    /// All-time GM ranking: (user_id, number of distinct UTC days with a
    /// GM greeting), most active first. Only surfaced in the UI when the
    /// owner enables GM_RANKING_ENABLED.
    pub fn gm_ranking(&self, limit: i64) -> Vec<(u64, i64)> {
        let conn = self.lock();
        let Ok(mut stmt) = conn.prepare(
            "SELECT user_id, COUNT(DISTINCT day) AS days FROM gm_participants
             WHERE kind = 'gm' GROUP BY user_id ORDER BY days DESC, user_id ASC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![limit], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?))
        }) else {
            return Vec::new();
        };
        rows.filter_map(|r| r.ok()).collect()
    }
}
