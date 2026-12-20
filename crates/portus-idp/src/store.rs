//! portus-idp's state: logins in flight at the upstream, browser sessions,
//! authorization codes, refresh-token families and issued access tokens (for
//! userinfo and revocation). One replica keeps it in SQLite ([`Sqlite`]);
//! several replicas share it in Postgres ([`postgres::Postgres`]). Secrets we
//! issue (session ids, codes, refresh tokens) are stored as SHA-256 hashes,
//! so a copy of the database cannot be replayed; the upstream's refresh
//! tokens, which must be sent back to it, are stored encrypted
//! ([`crate::config::ProviderRt::seal`]).

pub mod postgres;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::oidc::sha256_hex;

/// A login handed to the upstream, waiting for its callback.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pending {
    pub provider: String,
    /// The client's authorization request, to resume after the login.
    pub request: crate::oidc::AuthRequest,
    pub nonce: String,
    pub verifier: String,
    /// SHA-256 of the browser-binding cookie set when the login started.
    pub binding_hash: String,
    pub expires: u64,
}

/// A browser session at the issuer: who logged in, and when.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub provider: String,
    pub sub: String,
    pub claims: serde_json::Value,
    pub auth_time: u64,
    pub expires: u64,
    /// The upstream's refresh token from this login, sealed.
    #[serde(default)]
    pub upstream_refresh: Option<String>,
    /// What ending the upstream session at logout needs (its ID token or
    /// session id), sealed.
    #[serde(default)]
    pub upstream_logout: Option<String>,
}

/// An authorization code's grant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Code {
    pub provider: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub challenge: Option<String>,
    pub resource: Option<String>,
    pub sub: String,
    pub claims: serde_json::Value,
    pub auth_time: u64,
    pub expires: u64,
    /// The session's upstream refresh token, sealed.
    #[serde(default)]
    pub upstream_refresh: Option<String>,
    /// The session's public id (`sid`), for its ID tokens and back-channel logout.
    #[serde(default)]
    pub sid: Option<String>,
    /// SHA-256 of the session id: which session the code must still be live in.
    #[serde(default)]
    pub session_hash: Option<String>,
}

/// What became of a code presented at the token endpoint.
#[derive(Debug, PartialEq)]
pub enum CodeUse {
    /// First use: the grant.
    Fresh(Box<Code>),
    /// Used before: the access tokens and refresh family it produced, to revoke.
    Reused { jtis: Vec<String>, family: Option<String> },
    Unknown,
}

/// An authorization request waiting for the user's consent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsentPending {
    pub provider: String,
    pub request: crate::oidc::AuthRequest,
    /// SHA-256 of the session id the consent page was shown to.
    pub sid_hash: String,
    pub expires: u64,
}

/// What a refresh token stands for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RefreshGrant {
    pub provider: String,
    pub client_id: String,
    pub sub: String,
    pub scope: String,
    pub claims: serde_json::Value,
    pub auth_time: u64,
    pub resource: Option<String>,
    /// The public id of the session the family started in.
    #[serde(default)]
    pub sid: Option<String>,
}

/// A live refresh token, as found.
#[derive(Debug, Clone, PartialEq)]
pub struct RefreshRecord {
    pub grant: RefreshGrant,
    pub family: String,
    /// When the family ends.
    pub expires: u64,
    pub upstream_refresh: Option<String>,
}

/// What a refresh token presented at the token endpoint is.
#[derive(Debug, PartialEq)]
pub enum RefreshState {
    Live(Box<RefreshRecord>),
    /// Rotated away already: whoever holds it may have stolen it.
    Reused { family: String },
    /// Unknown, expired, or its family was revoked.
    Unknown,
}

/// An issued access token, for userinfo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    pub provider: String,
    pub scope: String,
    pub claims: serde_json::Value,
    pub expires: u64,
}

/// Held while a refresh of one family runs; dropping it lets the next one in.
pub type FamilyLock = Box<dyn Send>;

pub type R<T> = Result<T, StoreError>;

/// Why a store call failed. `Unavailable` (no connection within its bound,
/// the database unreachable, a lock or statement timed out) is worth a retry;
/// `Failed` is anything else.
#[derive(Debug, Clone, PartialEq)]
pub enum StoreError {
    Unavailable(String),
    Failed(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) | Self::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<String> for StoreError {
    fn from(m: String) -> Self {
        Self::Failed(m)
    }
}

impl From<&str> for StoreError {
    fn from(m: &str) -> Self {
        Self::Failed(m.into())
    }
}

/// Where portus-idp keeps its state. Every method behaves the same on every
/// backend; single-use things (codes, refresh tokens, pending logins,
/// assertions) stay single-use however many replicas share the store.
#[async_trait]
pub trait Store: Send + Sync {
    async fn put_pending(&self, state: &str, p: &Pending) -> R<()>;
    /// The pending login for `state`, once: it is deleted as it is read.
    async fn take_pending(&self, state: &str, now: u64) -> R<Option<Pending>>;
    async fn put_session(&self, id: &str, s: &Session) -> R<()>;
    async fn session(&self, id: &str, provider: &str, now: u64) -> R<Option<Session>>;
    async fn delete_session(&self, id: &str) -> R<()>;
    /// Remember that `client_id` got tokens in the session whose public id
    /// is `sid` (and whose id hashes to `session_hash`), until `expires`.
    /// False, and nothing recorded, when that session has ended: a logout
    /// racing this either finds the record or makes this false.
    async fn add_session_client(&self, session_hash: &str, sid: &str, client_id: &str, expires: u64, now: u64) -> R<bool>;
    /// The clients that got tokens in session `sid`, once: they are
    /// forgotten as they are read, so a logout notifies each client once
    /// whichever replica handles it.
    async fn take_session_clients(&self, sid: &str) -> R<Vec<String>>;
    async fn put_code(&self, code: &str, c: &Code) -> R<()>;
    /// Use a code. Only the first use returns the grant; a second returns
    /// the tokens the first produced, so they can be revoked (RFC 6749 §4.1.2).
    async fn use_code(&self, code: &str, now: u64) -> R<CodeUse>;
    /// Remember which tokens a code produced. True when the code was
    /// presented again before this was recorded: the replay could not name
    /// these tokens, so the caller must revoke them itself.
    async fn code_issued(&self, code: &str, jtis: &[String], family: Option<&str>) -> R<bool>;
    /// Record an issued access token. One for a family that is revoked (or
    /// is being revoked) is stored revoked.
    async fn put_grant(&self, jti: &str, g: &Grant, family: Option<&str>) -> R<()>;
    async fn grant(&self, jti: &str, now: u64) -> R<Option<Grant>>;
    async fn revoke(&self, jtis: &[String]) -> R<()>;
    /// Start a refresh-token family with its first token.
    async fn put_family(&self, family: &str, expires: u64, upstream_refresh: Option<&str>, token: &str, grant: &RefreshGrant) -> R<()>;
    /// What `token` is, without using it up.
    async fn peek_refresh(&self, token: &str, now: u64) -> R<RefreshState>;
    /// Replace `old` with `new` in its family, at most once: false when `old`
    /// was used meanwhile (two refreshes racing, one of them a thief's) or
    /// its family was revoked.
    /// A new upstream refresh token replaces the family's.
    async fn rotate_refresh(&self, old: &str, new: &str, family: &str, grant: &RefreshGrant, upstream_refresh: Option<&str>) -> R<bool>;
    /// The family and client of a refresh token, used or not (for revocation).
    async fn refresh_owner(&self, token: &str) -> R<Option<(String, String)>>;
    /// End a family: its refresh tokens stop working, and so does userinfo
    /// for the access tokens it produced. Returns the upstream refresh token
    /// it held (sealed), now forgotten here, so the caller can revoke it there.
    async fn revoke_family(&self, family: &str) -> R<Option<String>>;
    /// One refresh at a time per family, across every replica sharing the
    /// store, so the upstream never sees its refresh token twice (which it
    /// may treat as theft). Held until the returned guard drops.
    async fn lock_family(&self, family: &str) -> R<FamilyLock>;
    /// Record a one-time assertion (an ID-JAG's issuer and jti) until it
    /// expires. False when it was already used.
    async fn use_assertion(&self, key: &str, expires: u64) -> R<bool>;
    async fn put_consent_pending(&self, id: &str, c: &ConsentPending) -> R<()>;
    /// The request waiting under `id`, once.
    async fn take_consent_pending(&self, id: &str, now: u64) -> R<Option<ConsentPending>>;
    /// Remember that `sub` let `client_id` have `scopes` (added to what it
    /// had before).
    async fn put_consent(&self, provider: &str, sub: &str, client_id: &str, scopes: &str, expires: u64) -> R<()>;
    /// The scopes `sub` has let `client_id` have, while the consent lasts.
    async fn consented(&self, provider: &str, sub: &str, client_id: &str, now: u64) -> R<Vec<String>>;
    /// Drop what has expired. Used codes are kept as long as the tokens they
    /// produced could live, so a late replay still revokes them.
    async fn purge(&self, now: u64, keep_used_codes_secs: u64) -> R<usize>;
    /// Whether the store answers (readiness).
    async fn ping(&self) -> R<()>;
}

/// One replica's store: a SQLite file.
pub struct Sqlite {
    /// rusqlite blocks, so every statement runs on tokio's blocking pool,
    /// never on an async worker thread. The lock is async and taken before a
    /// blocking thread is, so a backlog waits as futures, holding no thread.
    db: Arc<tokio::sync::Mutex<Connection>>,
    refreshing: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

fn e(err: impl std::fmt::Display) -> StoreError {
    StoreError::Failed(format!("store: {err}"))
}

/// What `purge` deletes, in order; each one is served by an index on its
/// `expires` (or `family`) column.
const SQLITE_PURGE: [&str; 10] = [
    "DELETE FROM pending WHERE expires <= ?1",
    "DELETE FROM sessions WHERE expires <= ?1",
    "DELETE FROM codes WHERE expires <= ?1 - ?2",
    "DELETE FROM grants WHERE expires <= ?1",
    "DELETE FROM refresh WHERE family IN (SELECT family FROM families WHERE expires <= ?1)",
    "DELETE FROM families WHERE expires <= ?1",
    "DELETE FROM consent_pending WHERE expires <= ?1",
    "DELETE FROM consents WHERE expires <= ?1",
    "DELETE FROM assertions WHERE expires <= ?1",
    "DELETE FROM session_clients WHERE expires <= ?1",
];
const SQLITE_REVOKE_FAMILY_GRANTS: &str = "UPDATE grants SET revoked = 1 WHERE family = ?1";

impl Sqlite {
    pub fn open(path: &Path) -> R<Self> {
        Self::init(Connection::open(path).map_err(e)?)
    }

    #[cfg(test)]
    pub fn memory() -> R<Self> {
        Self::init(Connection::open_in_memory().map_err(e)?)
    }

    fn init(db: Connection) -> R<Self> {
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS pending (state_hash TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS sessions (id_hash TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS codes (code_hash TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, jtis TEXT NOT NULL DEFAULT '[]');
             CREATE TABLE IF NOT EXISTS grants (jti TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS families (family TEXT PRIMARY KEY, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, upstream_refresh TEXT);
             CREATE TABLE IF NOT EXISTS refresh (token_hash TEXT PRIMARY KEY, family TEXT NOT NULL, body TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
             CREATE INDEX IF NOT EXISTS refresh_family ON refresh (family);
             CREATE TABLE IF NOT EXISTS consent_pending (id_hash TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS consents (provider TEXT NOT NULL, sub TEXT NOT NULL, client_id TEXT NOT NULL, scopes TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (provider, sub, client_id));
             CREATE TABLE IF NOT EXISTS assertions (key TEXT PRIMARY KEY, expires INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS session_clients (sid TEXT NOT NULL, client_id TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (sid, client_id));",
        )
        .map_err(e)?;
        // Columns added after the first release of these tables.
        for alter in ["ALTER TABLE codes ADD COLUMN family TEXT", "ALTER TABLE grants ADD COLUMN family TEXT", "ALTER TABLE codes ADD COLUMN replayed INTEGER NOT NULL DEFAULT 0"] {
            if let Err(err) = db.execute(alter, [])
                && !err.to_string().contains("duplicate column")
            {
                return Err(e(err));
            }
        }
        // After the columns they cover exist.
        db.execute_batch(
            "CREATE INDEX IF NOT EXISTS grants_family ON grants (family);
             CREATE INDEX IF NOT EXISTS pending_expires ON pending (expires);
             CREATE INDEX IF NOT EXISTS sessions_expires ON sessions (expires);
             CREATE INDEX IF NOT EXISTS codes_expires ON codes (expires);
             CREATE INDEX IF NOT EXISTS grants_expires ON grants (expires);
             CREATE INDEX IF NOT EXISTS families_expires ON families (expires);
             CREATE INDEX IF NOT EXISTS consent_pending_expires ON consent_pending (expires);
             CREATE INDEX IF NOT EXISTS consents_expires ON consents (expires);
             CREATE INDEX IF NOT EXISTS assertions_expires ON assertions (expires);
             CREATE INDEX IF NOT EXISTS session_clients_expires ON session_clients (expires);",
        )
        .map_err(e)?;
        Ok(Self { db: Arc::new(tokio::sync::Mutex::new(db)), refreshing: Mutex::new(HashMap::new()) })
    }

    async fn with<T: Send + 'static>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static) -> R<T> {
        let db = Arc::clone(&self.db).lock_owned().await;
        tokio::task::spawn_blocking(move || f(&db).map_err(e))
        .await
        .map_err(|err| e(format!("statement task failed: {err}")))?
    }
}

#[async_trait]
impl Store for Sqlite {
    async fn put_pending(&self, state: &str, p: &Pending) -> R<()> {
        let (hash, body, expires) = (sha256_hex(state), serde_json::to_string(p).map_err(e)?, p.expires as i64);
        self.with(move |db| db.execute("INSERT INTO pending VALUES (?1, ?2, ?3)", params![hash, body, expires]).map(drop)).await
    }

    async fn take_pending(&self, state: &str, now: u64) -> R<Option<Pending>> {
        let hash = sha256_hex(state);
        let body: Option<String> = self
            .with(move |db| db.query_row("DELETE FROM pending WHERE state_hash = ?1 AND expires > ?2 RETURNING body", params![hash, now as i64], |r| r.get(0)).optional())
            .await?;
        body.map(|b| serde_json::from_str(&b).map_err(e)).transpose()
    }

    async fn put_session(&self, id: &str, s: &Session) -> R<()> {
        let (hash, body, expires) = (sha256_hex(id), serde_json::to_string(s).map_err(e)?, s.expires as i64);
        self.with(move |db| db.execute("INSERT OR REPLACE INTO sessions (id_hash, body, expires) VALUES (?1, ?2, ?3)", params![hash, body, expires]).map(drop)).await
    }

    async fn session(&self, id: &str, provider: &str, now: u64) -> R<Option<Session>> {
        let hash = sha256_hex(id);
        let body: Option<String> = self
            .with(move |db| db.query_row("SELECT body FROM sessions WHERE id_hash = ?1 AND expires > ?2", params![hash, now as i64], |r| r.get(0)).optional())
            .await?;
        Ok(body.and_then(|b| serde_json::from_str::<Session>(&b).ok()).filter(|s| s.provider == provider))
    }

    async fn put_code(&self, code: &str, c: &Code) -> R<()> {
        let (hash, body, expires) = (sha256_hex(code), serde_json::to_string(c).map_err(e)?, c.expires as i64);
        self.with(move |db| db.execute("INSERT INTO codes (code_hash, body, expires) VALUES (?1, ?2, ?3)", params![hash, body, expires]).map(drop)).await
    }

    async fn use_code(&self, code: &str, now: u64) -> R<CodeUse> {
        let hash = sha256_hex(code);
        self.with(move |db| {
            let fresh: Option<String> = db
                .query_row("UPDATE codes SET used = 1 WHERE code_hash = ?1 AND used = 0 AND expires > ?2 RETURNING body", params![hash, now as i64], |r| r.get(0))
                .optional()?;
            if let Some(body) = fresh {
                return Ok(serde_json::from_str(&body).map(|c| CodeUse::Fresh(Box::new(c))).unwrap_or(CodeUse::Unknown));
            }
            let used: Option<(String, Option<String>)> = db
                .query_row("UPDATE codes SET replayed = 1 WHERE code_hash = ?1 AND used = 1 RETURNING jtis, family", params![hash], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            Ok(match used {
                Some((jtis, family)) => CodeUse::Reused { jtis: serde_json::from_str(&jtis).unwrap_or_default(), family },
                None => CodeUse::Unknown,
            })
        })
        .await
    }

    async fn code_issued(&self, code: &str, jtis: &[String], family: Option<&str>) -> R<bool> {
        let (hash, list, family) = (sha256_hex(code), serde_json::to_string(jtis).map_err(e)?, family.map(str::to_string));
        let replayed: Option<bool> = self
            .with(move |db| db.query_row("UPDATE codes SET jtis = ?2, family = ?3 WHERE code_hash = ?1 RETURNING replayed", params![hash, list, family], |r| r.get(0)).optional())
            .await?;
        Ok(replayed.unwrap_or(false))
    }

    async fn put_grant(&self, jti: &str, g: &Grant, family: Option<&str>) -> R<()> {
        let (jti, body, expires, family) = (jti.to_string(), serde_json::to_string(g).map_err(e)?, g.expires as i64, family.map(str::to_string));
        self.with(move |db| {
            db.execute(
                "INSERT INTO grants (jti, body, expires, family, revoked) VALUES (?1, ?2, ?3, ?4, COALESCE((SELECT revoked FROM families WHERE family = ?4), 0))",
                params![jti, body, expires, family],
            )
            .map(drop)
        })
        .await
    }

    async fn delete_session(&self, id: &str) -> R<()> {
        let hash = sha256_hex(id);
        self.with(move |db| db.execute("DELETE FROM sessions WHERE id_hash = ?1", params![hash]).map(drop)).await
    }

    async fn add_session_client(&self, session_hash: &str, sid: &str, client_id: &str, expires: u64, now: u64) -> R<bool> {
        let (session_hash, sid, client_id) = (session_hash.to_string(), sid.to_string(), client_id.to_string());
        self.with(move |db| {
            db.execute(
                "INSERT INTO session_clients SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM sessions WHERE id_hash = ?5 AND expires > ?4)
                 ON CONFLICT (sid, client_id) DO UPDATE SET expires = MAX(expires, excluded.expires)",
                params![sid, client_id, expires as i64, now as i64, session_hash],
            )
            .map(|n| n == 1)
        })
        .await
    }

    async fn take_session_clients(&self, sid: &str) -> R<Vec<String>> {
        let sid = sid.to_string();
        self.with(move |db| {
            let mut stmt = db.prepare("DELETE FROM session_clients WHERE sid = ?1 RETURNING client_id")?;
            stmt.query_map(params![sid], |r| r.get(0))?.collect()
        })
        .await
    }

    async fn put_family(&self, family: &str, expires: u64, upstream_refresh: Option<&str>, token: &str, grant: &RefreshGrant) -> R<()> {
        let body = serde_json::to_string(grant).map_err(e)?;
        let (family, upstream_refresh, hash) = (family.to_string(), upstream_refresh.map(str::to_string), sha256_hex(token));
        self.with(move |db| {
            db.execute("INSERT INTO families (family, expires, upstream_refresh) VALUES (?1, ?2, ?3)", params![family, expires as i64, upstream_refresh])?;
            db.execute("INSERT INTO refresh (token_hash, family, body) VALUES (?1, ?2, ?3)", params![hash, family, body])?;
            Ok(())
        })
        .await
    }

    async fn peek_refresh(&self, token: &str, now: u64) -> R<RefreshState> {
        let hash = sha256_hex(token);
        let row: Option<(String, String, bool, i64, bool, Option<String>)> = self
            .with(move |db| {
                db.query_row(
                    "SELECT r.family, r.body, r.used, f.expires, f.revoked, f.upstream_refresh FROM refresh r JOIN families f ON f.family = r.family WHERE r.token_hash = ?1",
                    params![hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()
            })
            .await?;
        Ok(match row {
            None => RefreshState::Unknown,
            Some((_, _, _, expires, revoked, _)) if revoked || expires as u64 <= now => RefreshState::Unknown,
            Some((family, _, true, ..)) => RefreshState::Reused { family },
            Some((family, body, false, expires, _, upstream_refresh)) => match serde_json::from_str(&body) {
                Ok(grant) => RefreshState::Live(Box::new(RefreshRecord { grant, family, expires: expires as u64, upstream_refresh })),
                Err(_) => RefreshState::Unknown,
            },
        })
    }

    async fn rotate_refresh(&self, old: &str, new: &str, family: &str, grant: &RefreshGrant, upstream_refresh: Option<&str>) -> R<bool> {
        let body = serde_json::to_string(grant).map_err(e)?;
        let (old, new, family, upstream_refresh) = (sha256_hex(old), sha256_hex(new), family.to_string(), upstream_refresh.map(str::to_string));
        self.with(move |db| {
            let used = db.execute(
                "UPDATE refresh SET used = 1 WHERE token_hash = ?1 AND used = 0 AND NOT EXISTS (SELECT 1 FROM families f WHERE f.family = refresh.family AND f.revoked = 1)",
                params![old],
            )?;
            if used == 0 {
                return Ok(false);
            }
            db.execute("INSERT INTO refresh (token_hash, family, body) VALUES (?1, ?2, ?3)", params![new, family, body])?;
            if let Some(u) = upstream_refresh {
                db.execute("UPDATE families SET upstream_refresh = ?2 WHERE family = ?1", params![family, u])?;
            }
            Ok(true)
        })
        .await
    }

    async fn refresh_owner(&self, token: &str) -> R<Option<(String, String)>> {
        let hash = sha256_hex(token);
        let row: Option<(String, String)> = self
            .with(move |db| db.query_row("SELECT family, body FROM refresh WHERE token_hash = ?1", params![hash], |r| Ok((r.get(0)?, r.get(1)?))).optional())
            .await?;
        Ok(row.and_then(|(family, body)| Some((family, serde_json::from_str::<RefreshGrant>(&body).ok()?.client_id))))
    }

    async fn revoke_family(&self, family: &str) -> R<Option<String>> {
        let family = family.to_string();
        self.with(move |db| {
            let upstream: Option<String> =
                db.query_row("SELECT upstream_refresh FROM families WHERE family = ?1", params![family], |r| r.get(0)).optional()?.flatten();
            db.execute("UPDATE families SET revoked = 1, upstream_refresh = NULL WHERE family = ?1", params![family])?;
            db.execute(SQLITE_REVOKE_FAMILY_GRANTS, params![family])?;
            Ok(upstream)
        })
        .await
    }

    async fn use_assertion(&self, key: &str, expires: u64) -> R<bool> {
        let hash = sha256_hex(key);
        self.with(move |db| db.execute("INSERT OR IGNORE INTO assertions (key, expires) VALUES (?1, ?2)", params![hash, expires as i64]).map(|n| n == 1)).await
    }

    async fn grant(&self, jti: &str, now: u64) -> R<Option<Grant>> {
        let jti = jti.to_string();
        let body: Option<String> = self
            .with(move |db| db.query_row("SELECT body FROM grants WHERE jti = ?1 AND revoked = 0 AND expires > ?2", params![jti, now as i64], |r| r.get(0)).optional())
            .await?;
        Ok(body.and_then(|b| serde_json::from_str(&b).ok()))
    }

    async fn revoke(&self, jtis: &[String]) -> R<()> {
        let jtis = jtis.to_vec();
        self.with(move |db| {
            for jti in &jtis {
                db.execute("UPDATE grants SET revoked = 1 WHERE jti = ?1", params![jti])?;
            }
            Ok(())
        })
        .await
    }

    async fn put_consent_pending(&self, id: &str, c: &ConsentPending) -> R<()> {
        let (hash, body, expires) = (sha256_hex(id), serde_json::to_string(c).map_err(e)?, c.expires as i64);
        self.with(move |db| db.execute("INSERT INTO consent_pending VALUES (?1, ?2, ?3)", params![hash, body, expires]).map(drop)).await
    }

    async fn take_consent_pending(&self, id: &str, now: u64) -> R<Option<ConsentPending>> {
        let hash = sha256_hex(id);
        let body: Option<String> = self
            .with(move |db| db.query_row("DELETE FROM consent_pending WHERE id_hash = ?1 AND expires > ?2 RETURNING body", params![hash, now as i64], |r| r.get(0)).optional())
            .await?;
        body.map(|b| serde_json::from_str(&b).map_err(e)).transpose()
    }

    async fn put_consent(&self, provider: &str, sub: &str, client_id: &str, scopes: &str, expires: u64) -> R<()> {
        let mut all: Vec<String> = self.consented(provider, sub, client_id, 0).await?;
        for s in scopes.split(' ').filter(|s| !s.is_empty()) {
            if !all.iter().any(|a| a == s) {
                all.push(s.to_string());
            }
        }
        let (provider, sub, client_id, all) = (provider.to_string(), sub.to_string(), client_id.to_string(), all.join(" "));
        self.with(move |db| db.execute("INSERT OR REPLACE INTO consents VALUES (?1, ?2, ?3, ?4, ?5)", params![provider, sub, client_id, all, expires as i64]).map(drop))
            .await
    }

    async fn consented(&self, provider: &str, sub: &str, client_id: &str, now: u64) -> R<Vec<String>> {
        let (provider, sub, client_id) = (provider.to_string(), sub.to_string(), client_id.to_string());
        let scopes: Option<String> = self
            .with(move |db| {
                db.query_row(
                    "SELECT scopes FROM consents WHERE provider = ?1 AND sub = ?2 AND client_id = ?3 AND expires > ?4",
                    params![provider, sub, client_id, now as i64],
                    |r| r.get(0),
                )
                .optional()
            })
            .await?;
        Ok(scopes.map(|s| s.split(' ').filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default())
    }

    async fn purge(&self, now: u64, keep_used_codes_secs: u64) -> R<usize> {
        self.with(move |db| {
            let (now, keep) = (now as i64, keep_used_codes_secs as i64);
            SQLITE_PURGE.iter().try_fold(0, |n, sql| {
                let deleted = if sql.contains("?2") { db.execute(sql, params![now, keep]) } else { db.execute(sql, params![now]) }?;
                Ok(n + deleted)
            })
        })
        .await
    }

    async fn lock_family(&self, family: &str) -> R<FamilyLock> {
        let lock = {
            let mut map = self.refreshing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            // Drop locks nobody holds or waits on, so the map stays small.
            map.retain(|_, l| Arc::strong_count(l) > 1);
            map.entry(family.to_string()).or_default().clone()
        };
        Ok(Box::new(lock.lock_owned().await))
    }

    async fn ping(&self) -> R<()> {
        self.with(|db| db.query_row("SELECT 1", [], |_| Ok(()))).await
    }
}

#[cfg(test)]
mod tests {
    //! One suite, run against every backend (R-3): `sqlite::*` always,
    //! `postgres::*` with `--ignored` and `IDP_TEST_POSTGRES_URL` set.
    use super::*;
    use std::time::Duration;

    macro_rules! suite {
        ($($case:ident),* $(,)?) => {
            mod sqlite {
                $(#[tokio::test]
                async fn $case() {
                    super::$case(&super::super::Sqlite::memory().unwrap()).await
                })*
            }
            mod postgres {
                $(#[tokio::test]
                #[ignore = "needs Postgres: set IDP_TEST_POSTGRES_URL"]
                async fn $case() {
                    let db = super::super::postgres::tests::shared(1).await;
                    super::$case(&db.stores[0]).await
                })*
            }
        };
    }

    /// Races two replicas (two stores on one Postgres database) on the same
    /// single-use things: exactly one may win each.
    mod races {
        use super::*;
        use crate::store::postgres::tests::shared;

        const ROUNDS: usize = 50;

        #[tokio::test]
        #[ignore = "needs Postgres: set IDP_TEST_POSTGRES_URL"]
        async fn a_code_is_used_once_across_replicas() {
            let db = shared(2).await;
            let (a, b) = (&db.stores[0], &db.stores[1]);
            for i in 0..ROUNDS {
                let c = format!("code{i}");
                a.put_code(&c, &code()).await.unwrap();
                let (x, y) = tokio::join!(a.use_code(&c, 50), b.use_code(&c, 50));
                let fresh = [x.unwrap(), y.unwrap()].into_iter().filter(|u| matches!(u, CodeUse::Fresh(_))).count();
                assert_eq!(fresh, 1, "round {i}");
            }
        }

        #[tokio::test]
        #[ignore = "needs Postgres: set IDP_TEST_POSTGRES_URL"]
        async fn a_refresh_token_rotates_once_across_replicas() {
            let db = shared(2).await;
            let (a, b) = (&db.stores[0], &db.stores[1]);
            for i in 0..ROUNDS {
                let (fam, old) = (format!("fam{i}"), format!("rt{i}"));
                a.put_family(&fam, 100, None, &old, &rgrant()).await.unwrap();
                let (new_a, new_b, g) = (format!("{old}a"), format!("{old}b"), rgrant());
                let (x, y) = tokio::join!(a.rotate_refresh(&old, &new_a, &fam, &g, None), b.rotate_refresh(&old, &new_b, &fam, &g, None));
                assert_eq!([x.unwrap(), y.unwrap()].iter().filter(|w| **w).count(), 1, "round {i}");
            }
        }

        #[tokio::test]
        #[ignore = "needs Postgres: set IDP_TEST_POSTGRES_URL"]
        async fn an_assertion_is_used_once_across_replicas() {
            let db = shared(2).await;
            let (a, b) = (&db.stores[0], &db.stores[1]);
            for i in 0..ROUNDS {
                let key = format!("https://okta/|j{i}");
                let (x, y) = tokio::join!(a.use_assertion(&key, 100), b.use_assertion(&key, 100));
                assert_eq!([x.unwrap(), y.unwrap()].iter().filter(|w| **w).count(), 1, "round {i}");
            }
        }

        /// A refresh racing a revocation either loses, or wins before it and
        /// has what it made revoked with the family.
        #[tokio::test]
        #[ignore = "needs Postgres: set IDP_TEST_POSTGRES_URL"]
        async fn a_refresh_racing_a_revocation_leaves_nothing_live() {
            let db = shared(2).await;
            let (a, b) = (&db.stores[0], &db.stores[1]);
            let g = Grant { provider: "p".into(), scope: "openid".into(), claims: serde_json::json!({}), expires: 100 };
            for i in 0..ROUNDS {
                let (fam, old, new, jti) = (format!("fam{i}"), format!("rt{i}"), format!("rt{i}n"), format!("j{i}"));
                a.put_family(&fam, 100, None, &old, &rgrant()).await.unwrap();
                let rg = rgrant();
                let refresh = async {
                    if a.rotate_refresh(&old, &new, &fam, &rg, None).await.unwrap() {
                        a.put_grant(&jti, &g, Some(&fam)).await.unwrap();
                    }
                };
                let (_, revoked) = tokio::join!(refresh, b.revoke_family(&fam));
                revoked.unwrap();
                assert_eq!(a.peek_refresh(&new, 10).await.unwrap(), RefreshState::Unknown, "round {i}");
                assert_eq!(a.grant(&jti, 10).await.unwrap(), None, "round {i}");
            }
        }
    }

    suite!(
        a_code_works_once_and_its_replay_names_the_tokens_to_revoke,
        an_assertion_is_used_once_until_it_expires,
        revoked_or_expired_grants_are_gone,
        sessions_belong_to_one_provider_and_pending_logins_are_read_once,
        a_refresh_token_rotates_once_and_its_reuse_names_the_family,
        consents_accumulate_scopes_and_lapse,
        revoking_a_family_stops_its_refresh_tokens_and_access_tokens,
        refreshes_of_one_family_take_turns,
        purge_drops_what_expired_and_keeps_used_codes_for_late_replays,
        the_store_answers_a_ping,
        a_replay_before_the_first_use_records_its_tokens_is_reported_to_it,
        a_revoked_family_neither_rotates_nor_gets_live_access_tokens,
        a_session_s_clients_are_taken_once_and_lapse,
    );

    async fn a_session_s_clients_are_taken_once_and_lapse(s: &dyn Store) {
        for id in ["id1", "id2"] {
            s.put_session(id, &s_clone()).await.unwrap();
        }
        let ((h1, sid1), (h2, sid2)) = ((sha256_hex("id1"), "sid1"), (sha256_hex("id2"), "sid2"));
        assert!(s.add_session_client(&h1, sid1, "a", 100, 10).await.unwrap());
        assert!(s.add_session_client(&h1, sid1, "b", 100, 10).await.unwrap());
        assert!(s.add_session_client(&h1, sid1, "a", 50, 10).await.unwrap());
        assert!(s.add_session_client(&h2, sid2, "a", 100, 10).await.unwrap());
        assert!(!s.add_session_client(&h2, sid2, "a", 100, 100).await.unwrap(), "the session has expired");
        s.delete_session("id1").await.unwrap();
        assert!(!s.add_session_client(&h1, sid1, "c", 100, 10).await.unwrap(), "the session has ended");
        assert!(!s.add_session_client(&sha256_hex("unknown"), "x", "a", 100, 10).await.unwrap());
        let mut got = s.take_session_clients(sid1).await.unwrap();
        got.sort();
        assert_eq!(got, ["a", "b"], "each client once");
        assert!(s.take_session_clients(sid1).await.unwrap().is_empty(), "taken");
        assert_eq!(s.purge(99, 0).await.unwrap(), 0, "a later login's shorter expiry does not shorten it");
        assert_eq!(s.purge(100, 0).await.unwrap(), 2, "lapsed with the session (and the session id2)");
        assert!(s.take_session_clients(sid2).await.unwrap().is_empty());
    }

    async fn the_store_answers_a_ping(s: &dyn Store) {
        s.ping().await.unwrap();
    }

    async fn a_replay_before_the_first_use_records_its_tokens_is_reported_to_it(s: &dyn Store) {
        s.put_code("once", &code()).await.unwrap();
        s.use_code("once", 50).await.unwrap();
        assert!(!s.code_issued("once", &["j1".into()], None).await.unwrap(), "no replay yet");
        s.put_code("raced", &code()).await.unwrap();
        s.use_code("raced", 50).await.unwrap();
        assert_eq!(s.use_code("raced", 50).await.unwrap(), CodeUse::Reused { jtis: vec![], family: None }, "too early to name the tokens");
        assert!(s.code_issued("raced", &["j2".into()], Some("fam")).await.unwrap(), "so the first use is told");
    }

    async fn a_revoked_family_neither_rotates_nor_gets_live_access_tokens(s: &dyn Store) {
        s.put_family("fam", 100, None, "rt1", &rgrant()).await.unwrap();
        s.revoke_family("fam").await.unwrap();
        assert!(!s.rotate_refresh("rt1", "rt2", "fam", &rgrant(), None).await.unwrap());
        assert_eq!(s.peek_refresh("rt2", 10).await.unwrap(), RefreshState::Unknown);
        let g = Grant { provider: "p".into(), scope: "openid".into(), claims: serde_json::json!({}), expires: 100 };
        s.put_grant("j1", &g, Some("fam")).await.unwrap();
        assert_eq!(s.grant("j1", 10).await.unwrap(), None, "stored revoked");
        s.put_grant("j2", &g, None).await.unwrap();
        assert!(s.grant("j2", 10).await.unwrap().is_some(), "a grant without a family is live");
    }

    fn code() -> Code {
        Code {
            provider: "p".into(),
            client_id: "c".into(),
            redirect_uri: "https://app/cb".into(),
            scope: "openid".into(),
            nonce: None,
            challenge: None,
            resource: None,
            sub: "u".into(),
            claims: serde_json::json!({}),
            auth_time: 1,
            expires: 100,
            upstream_refresh: None,
            sid: None,
            session_hash: None,
        }
    }

    async fn a_code_works_once_and_its_replay_names_the_tokens_to_revoke(s: &dyn Store) {
        s.put_code("abc", &code()).await.unwrap();
        assert_eq!(s.use_code("abc", 50).await.unwrap(), CodeUse::Fresh(Box::new(code())));
        s.code_issued("abc", &["j1".into()], Some("fam")).await.unwrap();
        assert_eq!(s.use_code("abc", 51).await.unwrap(), CodeUse::Reused { jtis: vec!["j1".into()], family: Some("fam".into()) });
        assert_eq!(s.use_code("nope", 50).await.unwrap(), CodeUse::Unknown);
        s.put_code("late", &code()).await.unwrap();
        assert_eq!(s.use_code("late", 100).await.unwrap(), CodeUse::Unknown, "expired");
    }

    async fn an_assertion_is_used_once_until_it_expires(s: &dyn Store) {
        assert!(s.use_assertion("https://okta/|j1", 100).await.unwrap());
        assert!(!s.use_assertion("https://okta/|j1", 100).await.unwrap(), "replayed");
        assert!(s.use_assertion("https://okta/|j2", 100).await.unwrap());
        s.purge(101, 0).await.unwrap();
        assert!(s.use_assertion("https://okta/|j1", 200).await.unwrap(), "forgotten once it could no longer be accepted anyway");
    }

    async fn revoked_or_expired_grants_are_gone(s: &dyn Store) {
        let g = Grant { provider: "p".into(), scope: "openid".into(), claims: serde_json::json!({"sub": "u"}), expires: 100 };
        s.put_grant("j1", &g, None).await.unwrap();
        assert_eq!(s.grant("j1", 10).await.unwrap(), Some(g));
        assert_eq!(s.grant("j1", 100).await.unwrap(), None);
        s.revoke(&["j1".into()]).await.unwrap();
        assert_eq!(s.grant("j1", 10).await.unwrap(), None);
    }

    async fn sessions_belong_to_one_provider_and_pending_logins_are_read_once(s: &dyn Store) {
        let sess = Session { provider: "p".into(), sub: "u".into(), claims: serde_json::json!({}), auth_time: 1, expires: 100, upstream_refresh: None, upstream_logout: None };
        s.put_session("sid", &sess).await.unwrap();
        assert_eq!(s.session("sid", "p", 10).await.unwrap(), Some(sess));
        assert_eq!(s.session("sid", "other", 10).await.unwrap(), None);
        assert_eq!(s.session("sid", "p", 100).await.unwrap(), None);
        let p = Pending {
            provider: "p".into(),
            request: crate::oidc::AuthRequest::default(),
            nonce: "n".into(),
            verifier: "v".into(),
            binding_hash: "b".into(),
            expires: 100,
        };
        s.put_pending("st", &p).await.unwrap();
        assert_eq!(s.take_pending("st", 10).await.unwrap(), Some(p));
        assert_eq!(s.take_pending("st", 10).await.unwrap(), None);
        s.delete_session("sid").await.unwrap();
        s.put_session("sid", &Session { expires: 100, ..s_clone() }).await.unwrap();
        s.delete_session("sid").await.unwrap();
        assert_eq!(s.session("sid", "p", 10).await.unwrap(), None, "logged out");
        assert!(s.purge(1_000, 0).await.is_ok());
    }

    fn s_clone() -> Session {
        Session { provider: "p".into(), sub: "u".into(), claims: serde_json::json!({}), auth_time: 1, expires: 100, upstream_refresh: None, upstream_logout: None }
    }

    fn rgrant() -> RefreshGrant {
        RefreshGrant { provider: "p".into(), client_id: "c".into(), sub: "u".into(), scope: "openid offline_access".into(), claims: serde_json::json!({}), auth_time: 1, resource: None, sid: None }
    }

    async fn a_refresh_token_rotates_once_and_its_reuse_names_the_family(s: &dyn Store) {
        s.put_family("fam", 100, Some("up1"), "rt1", &rgrant()).await.unwrap();
        let RefreshState::Live(rec) = s.peek_refresh("rt1", 10).await.unwrap() else { panic!("live") };
        assert_eq!((rec.family.as_str(), rec.expires, rec.upstream_refresh.as_deref()), ("fam", 100, Some("up1")));
        assert!(s.rotate_refresh("rt1", "rt2", "fam", &rgrant(), Some("up2")).await.unwrap());
        assert!(!s.rotate_refresh("rt1", "rt3", "fam", &rgrant(), None).await.unwrap(), "a token rotates once");
        assert_eq!(s.peek_refresh("rt1", 10).await.unwrap(), RefreshState::Reused { family: "fam".into() });
        let RefreshState::Live(rec) = s.peek_refresh("rt2", 10).await.unwrap() else { panic!("live") };
        assert_eq!(rec.upstream_refresh.as_deref(), Some("up2"), "the upstream's rotated token replaces the old one");
        assert_eq!(s.refresh_owner("rt1").await.unwrap(), Some(("fam".into(), "c".into())));
        assert_eq!(s.peek_refresh("rt2", 100).await.unwrap(), RefreshState::Unknown, "the family has ended");
    }

    async fn consents_accumulate_scopes_and_lapse(s: &dyn Store) {
        assert!(s.consented("p", "u", "c", 10).await.unwrap().is_empty());
        s.put_consent("p", "u", "c", "openid mcp:read", 100).await.unwrap();
        s.put_consent("p", "u", "c", "mcp:write openid", 100).await.unwrap();
        assert_eq!(s.consented("p", "u", "c", 10).await.unwrap(), ["openid", "mcp:read", "mcp:write"]);
        assert!(s.consented("p", "u", "c", 100).await.unwrap().is_empty(), "lapsed");
        assert!(s.consented("p", "v", "c", 10).await.unwrap().is_empty(), "per user");
        let pending = ConsentPending { provider: "p".into(), request: Default::default(), sid_hash: "h".into(), expires: 100 };
        s.put_consent_pending("id", &pending).await.unwrap();
        assert_eq!(s.take_consent_pending("id", 10).await.unwrap(), Some(pending));
        assert_eq!(s.take_consent_pending("id", 10).await.unwrap(), None, "once");
    }

    async fn revoking_a_family_stops_its_refresh_tokens_and_access_tokens(s: &dyn Store) {
        s.put_family("fam", 100, Some("sealed-up"), "rt1", &rgrant()).await.unwrap();
        let g = Grant { provider: "p".into(), scope: "openid".into(), claims: serde_json::json!({"sub": "u"}), expires: 100 };
        s.put_grant("j1", &g, Some("fam")).await.unwrap();
        s.put_grant("j2", &g, None).await.unwrap();
        assert_eq!(s.revoke_family("fam").await.unwrap().as_deref(), Some("sealed-up"), "the upstream token is handed back once");
        assert_eq!(s.revoke_family("fam").await.unwrap(), None);
        assert_eq!(s.peek_refresh("rt1", 10).await.unwrap(), RefreshState::Unknown);
        assert_eq!(s.grant("j1", 10).await.unwrap(), None);
        assert!(s.grant("j2", 10).await.unwrap().is_some(), "another family's token is untouched");
    }

    async fn refreshes_of_one_family_take_turns(s: &dyn Store) {
        let held = s.lock_family("fam").await.unwrap();
        let other = tokio::time::timeout(Duration::from_secs(5), s.lock_family("other")).await.expect("another family is not held up");
        assert!(other.is_ok());
        assert!(tokio::time::timeout(Duration::from_millis(300), s.lock_family("fam")).await.is_err(), "the family is held");
        drop(held);
        let again = tokio::time::timeout(Duration::from_secs(5), s.lock_family("fam")).await.expect("released when the guard drops");
        assert!(again.is_ok());
    }

    async fn purge_drops_what_expired_and_keeps_used_codes_for_late_replays(s: &dyn Store) {
        s.put_code("used", &code()).await.unwrap();
        s.use_code("used", 50).await.unwrap();
        s.code_issued("used", &["j1".into()], None).await.unwrap();
        s.put_session("sid", &s_clone()).await.unwrap();
        s.put_family("fam", 100, None, "rt1", &rgrant()).await.unwrap();
        s.put_grant("j1", &Grant { provider: "p".into(), scope: "openid".into(), claims: serde_json::json!({}), expires: 100 }, None).await.unwrap();
        assert_eq!(s.purge(99, 50).await.unwrap(), 0, "nothing has expired yet");
        assert_eq!(s.purge(100, 50).await.unwrap(), 4, "the session, the family and its token, the grant");
        assert_eq!(s.use_code("used", 120).await.unwrap(), CodeUse::Reused { jtis: vec!["j1".into()], family: None }, "a used code outlives its expiry");
        assert_eq!(s.purge(150, 50).await.unwrap(), 1, "until the tokens it produced could no longer live");
        assert_eq!(s.use_code("used", 160).await.unwrap(), CodeUse::Unknown);
        assert_eq!(s.session("sid", "p", 10).await.unwrap(), None);
    }

    /// A statement waiting on the database does not hold the async thread:
    /// on a one-thread runtime, a timer still fires on time meanwhile.
    #[tokio::test]
    async fn sqlite_statements_leave_the_async_thread_free() {
        let s = Arc::new(Sqlite::memory().unwrap());
        let db = Arc::clone(&s.db);
        let (held_tx, held) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _busy = db.blocking_lock();
            held_tx.send(()).unwrap();
            // Bounded, so a regression fails the assertion below instead of hanging.
            let _ = released.recv_timeout(Duration::from_secs(5));
        });
        held.recv().unwrap();
        let ping = tokio::spawn({
            let s = Arc::clone(&s);
            async move { s.ping().await }
        });
        let started = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(started.elapsed() < Duration::from_millis(400), "the timer waited {:?} on the busy database", started.elapsed());
        release.send(()).unwrap();
        ping.await.unwrap().unwrap();
        holder.join().unwrap();
    }

    /// Statements queued behind a busy database wait in async, so the
    /// blocking pool stays free for everything else.
    #[test]
    fn a_backlog_on_the_database_does_not_occupy_the_blocking_pool() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            let s = Arc::new(Sqlite::memory().unwrap());
            let (release, released) = std::sync::mpsc::channel::<()>();
            let slow = tokio::spawn({
                let s = Arc::clone(&s);
                async move {
                    s.with(move |_| {
                        let _ = released.recv_timeout(Duration::from_secs(5));
                        Ok(())
                    })
                    .await
                }
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            let backlog: Vec<_> = (0..8).map(|_| tokio::spawn({
                let s = Arc::clone(&s);
                async move { s.ping().await }
            })).collect();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let started = std::time::Instant::now();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(started.elapsed() < Duration::from_millis(250), "other blocking work waited {:?}", started.elapsed());
            release.send(()).unwrap();
            slow.await.unwrap().unwrap();
            for ping in backlog {
                ping.await.unwrap().unwrap();
            }
        });
    }

    #[test]
    fn sqlite_purge_and_family_revocation_use_indexes() {
        let s = Sqlite::memory().unwrap();
        let db = s.db.try_lock().unwrap();
        for sql in SQLITE_PURGE.iter().chain([&SQLITE_REVOKE_FAMILY_GRANTS]) {
            let explain = format!("EXPLAIN QUERY PLAN {}", sql.replace("?1", "0").replace("?2", "0"));
            let plan: Vec<String> = db.prepare(&explain).unwrap().query_map([], |r| r.get(3)).unwrap().map(Result::unwrap).collect();
            eprintln!("{sql}\n  {}", plan.join("\n  "));
            assert!(plan.iter().all(|l| !l.starts_with("SCAN")), "{sql}: {plan:?}");
        }
    }
}
