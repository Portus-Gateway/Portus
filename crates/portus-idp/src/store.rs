//! portus-idp's state, in SQLite: logins in flight at the upstream,
//! browser sessions, authorization codes and issued tokens (for userinfo and
//! revocation). Secrets (session ids, codes) are stored as SHA-256 hashes, so
//! a copy of the database cannot be replayed.

use std::path::Path;
use std::sync::Mutex;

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
}

/// What became of a code presented at the token endpoint.
#[derive(Debug, PartialEq)]
pub enum CodeUse {
    /// First use: the grant.
    Fresh(Box<Code>),
    /// Used before: the tokens it produced, to revoke.
    Reused(Vec<String>),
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

pub struct Store {
    db: Mutex<Connection>,
}

type R<T> = Result<T, String>;

fn e(err: impl std::fmt::Display) -> String {
    format!("store: {err}")
}

impl Store {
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
             CREATE TABLE IF NOT EXISTS grants (jti TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);",
        )
        .map_err(e)?;
        Ok(Self { db: Mutex::new(db) })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> R<T> {
        let db = self.db.lock().map_err(|_| "store: poisoned".to_string())?;
        f(&db).map_err(e)
    }

    pub fn put_pending(&self, state: &str, p: &Pending) -> R<()> {
        let body = serde_json::to_string(p).map_err(e)?;
        self.with(|db| db.execute("INSERT INTO pending VALUES (?1, ?2, ?3)", params![sha256_hex(state), body, p.expires as i64]).map(drop))
    }

    /// The pending login for `state`, once: it is deleted as it is read.
    pub fn take_pending(&self, state: &str, now: u64) -> R<Option<Pending>> {
        let body: Option<String> = self.with(|db| {
            db.query_row("DELETE FROM pending WHERE state_hash = ?1 AND expires > ?2 RETURNING body", params![sha256_hex(state), now as i64], |r| r.get(0)).optional()
        })?;
        body.map(|b| serde_json::from_str(&b).map_err(e)).transpose()
    }

    pub fn put_session(&self, id: &str, s: &Session) -> R<()> {
        let body = serde_json::to_string(s).map_err(e)?;
        self.with(|db| db.execute("INSERT OR REPLACE INTO sessions VALUES (?1, ?2, ?3)", params![sha256_hex(id), body, s.expires as i64]).map(drop))
    }

    pub fn session(&self, id: &str, provider: &str, now: u64) -> R<Option<Session>> {
        let body: Option<String> =
            self.with(|db| db.query_row("SELECT body FROM sessions WHERE id_hash = ?1 AND expires > ?2", params![sha256_hex(id), now as i64], |r| r.get(0)).optional())?;
        Ok(body.and_then(|b| serde_json::from_str::<Session>(&b).ok()).filter(|s| s.provider == provider))
    }

    pub fn put_code(&self, code: &str, c: &Code) -> R<()> {
        let body = serde_json::to_string(c).map_err(e)?;
        self.with(|db| db.execute("INSERT INTO codes (code_hash, body, expires) VALUES (?1, ?2, ?3)", params![sha256_hex(code), body, c.expires as i64]).map(drop))
    }

    /// Use a code. Only the first use returns the grant; a second returns
    /// the tokens the first produced, so they can be revoked (RFC 6749 §4.1.2).
    pub fn use_code(&self, code: &str, now: u64) -> R<CodeUse> {
        let hash = sha256_hex(code);
        self.with(|db| {
            let fresh: Option<String> = db
                .query_row("UPDATE codes SET used = 1 WHERE code_hash = ?1 AND used = 0 AND expires > ?2 RETURNING body", params![hash, now as i64], |r| r.get(0))
                .optional()?;
            if let Some(body) = fresh {
                return Ok(serde_json::from_str(&body).map(|c| CodeUse::Fresh(Box::new(c))).unwrap_or(CodeUse::Unknown));
            }
            let used: Option<String> = db.query_row("SELECT jtis FROM codes WHERE code_hash = ?1 AND used = 1", params![hash], |r| r.get(0)).optional()?;
            Ok(match used {
                Some(jtis) => CodeUse::Reused(serde_json::from_str(&jtis).unwrap_or_default()),
                None => CodeUse::Unknown,
            })
        })
    }

    /// Remember which tokens a code produced.
    pub fn code_issued(&self, code: &str, jtis: &[String]) -> R<()> {
        let list = serde_json::to_string(jtis).map_err(e)?;
        self.with(|db| db.execute("UPDATE codes SET jtis = ?2 WHERE code_hash = ?1", params![sha256_hex(code), list]).map(drop))
    }

    pub fn put_grant(&self, jti: &str, g: &Grant) -> R<()> {
        let body = serde_json::to_string(g).map_err(e)?;
        self.with(|db| db.execute("INSERT INTO grants (jti, body, expires) VALUES (?1, ?2, ?3)", params![jti, body, g.expires as i64]).map(drop))
    }

    pub fn grant(&self, jti: &str, now: u64) -> R<Option<Grant>> {
        let body: Option<String> =
            self.with(|db| db.query_row("SELECT body FROM grants WHERE jti = ?1 AND revoked = 0 AND expires > ?2", params![jti, now as i64], |r| r.get(0)).optional())?;
        Ok(body.and_then(|b| serde_json::from_str(&b).ok()))
    }

    pub fn revoke(&self, jtis: &[String]) -> R<()> {
        self.with(|db| {
            for jti in jtis {
                db.execute("UPDATE grants SET revoked = 1 WHERE jti = ?1", params![jti])?;
            }
            Ok(())
        })
    }

    /// Drop what has expired. Used codes are kept as long as the tokens they
    /// produced could live, so a late replay still revokes them.
    pub fn purge(&self, now: u64, keep_used_codes_secs: u64) -> R<usize> {
        self.with(|db| {
            let now = now as i64;
            let mut n = db.execute("DELETE FROM pending WHERE expires <= ?1", params![now])?;
            n += db.execute("DELETE FROM sessions WHERE expires <= ?1", params![now])?;
            n += db.execute("DELETE FROM codes WHERE expires <= ?1 - ?2", params![now, keep_used_codes_secs as i64])?;
            n += db.execute("DELETE FROM grants WHERE expires <= ?1", params![now])?;
            Ok(n)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        }
    }

    #[test]
    fn a_code_works_once_and_its_replay_names_the_tokens_to_revoke() {
        let s = Store::memory().unwrap();
        s.put_code("abc", &code()).unwrap();
        assert_eq!(s.use_code("abc", 50).unwrap(), CodeUse::Fresh(Box::new(code())));
        s.code_issued("abc", &["j1".into()]).unwrap();
        assert_eq!(s.use_code("abc", 51).unwrap(), CodeUse::Reused(vec!["j1".into()]));
        assert_eq!(s.use_code("nope", 50).unwrap(), CodeUse::Unknown);
        s.put_code("late", &code()).unwrap();
        assert_eq!(s.use_code("late", 100).unwrap(), CodeUse::Unknown, "expired");
    }

    #[test]
    fn revoked_or_expired_grants_are_gone() {
        let s = Store::memory().unwrap();
        let g = Grant { provider: "p".into(), scope: "openid".into(), claims: serde_json::json!({"sub": "u"}), expires: 100 };
        s.put_grant("j1", &g).unwrap();
        assert_eq!(s.grant("j1", 10).unwrap(), Some(g));
        assert_eq!(s.grant("j1", 100).unwrap(), None);
        s.revoke(&["j1".into()]).unwrap();
        assert_eq!(s.grant("j1", 10).unwrap(), None);
    }

    #[test]
    fn sessions_belong_to_one_provider_and_pending_logins_are_read_once() {
        let s = Store::memory().unwrap();
        let sess = Session { provider: "p".into(), sub: "u".into(), claims: serde_json::json!({}), auth_time: 1, expires: 100 };
        s.put_session("sid", &sess).unwrap();
        assert_eq!(s.session("sid", "p", 10).unwrap(), Some(sess));
        assert_eq!(s.session("sid", "other", 10).unwrap(), None);
        assert_eq!(s.session("sid", "p", 100).unwrap(), None);
        let p = Pending {
            provider: "p".into(),
            request: crate::oidc::AuthRequest::default(),
            nonce: "n".into(),
            verifier: "v".into(),
            binding_hash: "b".into(),
            expires: 100,
        };
        s.put_pending("st", &p).unwrap();
        assert_eq!(s.take_pending("st", 10).unwrap(), Some(p));
        assert_eq!(s.take_pending("st", 10).unwrap(), None);
        assert!(s.purge(1_000, 0).is_ok());
    }
}
