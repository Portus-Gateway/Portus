//! portus-idp's state, in SQLite: logins in flight at the upstream,
//! browser sessions, authorization codes, refresh-token families and issued
//! access tokens (for userinfo and revocation). Secrets we issue (session
//! ids, codes, refresh tokens) are stored as SHA-256 hashes, so a copy of the
//! database cannot be replayed; the upstream's refresh tokens, which must be
//! sent back to it, are stored encrypted ([`crate::config::ProviderRt::seal`]).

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
             CREATE TABLE IF NOT EXISTS grants (jti TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS families (family TEXT PRIMARY KEY, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, upstream_refresh TEXT);
             CREATE TABLE IF NOT EXISTS refresh (token_hash TEXT PRIMARY KEY, family TEXT NOT NULL, body TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
             CREATE INDEX IF NOT EXISTS refresh_family ON refresh (family);
             CREATE TABLE IF NOT EXISTS consent_pending (id_hash TEXT PRIMARY KEY, body TEXT NOT NULL, expires INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS consents (provider TEXT NOT NULL, sub TEXT NOT NULL, client_id TEXT NOT NULL, scopes TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (provider, sub, client_id));
             CREATE TABLE IF NOT EXISTS assertions (key TEXT PRIMARY KEY, expires INTEGER NOT NULL);",
        )
        .map_err(e)?;
        // Columns added after the first release of these tables.
        for alter in ["ALTER TABLE codes ADD COLUMN family TEXT", "ALTER TABLE grants ADD COLUMN family TEXT"] {
            if let Err(err) = db.execute(alter, [])
                && !err.to_string().contains("duplicate column")
            {
                return Err(e(err));
            }
        }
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
            let used: Option<(String, Option<String>)> =
                db.query_row("SELECT jtis, family FROM codes WHERE code_hash = ?1 AND used = 1", params![hash], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            Ok(match used {
                Some((jtis, family)) => CodeUse::Reused { jtis: serde_json::from_str(&jtis).unwrap_or_default(), family },
                None => CodeUse::Unknown,
            })
        })
    }

    /// Remember which tokens a code produced.
    pub fn code_issued(&self, code: &str, jtis: &[String], family: Option<&str>) -> R<()> {
        let list = serde_json::to_string(jtis).map_err(e)?;
        self.with(|db| db.execute("UPDATE codes SET jtis = ?2, family = ?3 WHERE code_hash = ?1", params![sha256_hex(code), list, family]).map(drop))
    }

    pub fn put_grant(&self, jti: &str, g: &Grant, family: Option<&str>) -> R<()> {
        let body = serde_json::to_string(g).map_err(e)?;
        self.with(|db| db.execute("INSERT INTO grants (jti, body, expires, family) VALUES (?1, ?2, ?3, ?4)", params![jti, body, g.expires as i64, family]).map(drop))
    }

    pub fn delete_session(&self, id: &str) -> R<()> {
        self.with(|db| db.execute("DELETE FROM sessions WHERE id_hash = ?1", params![sha256_hex(id)]).map(drop))
    }

    /// Start a refresh-token family with its first token.
    pub fn put_family(&self, family: &str, expires: u64, upstream_refresh: Option<&str>, token: &str, grant: &RefreshGrant) -> R<()> {
        let body = serde_json::to_string(grant).map_err(e)?;
        self.with(|db| {
            db.execute("INSERT INTO families (family, expires, upstream_refresh) VALUES (?1, ?2, ?3)", params![family, expires as i64, upstream_refresh])?;
            db.execute("INSERT INTO refresh (token_hash, family, body) VALUES (?1, ?2, ?3)", params![sha256_hex(token), family, body])?;
            Ok(())
        })
    }

    /// What `token` is, without using it up.
    pub fn peek_refresh(&self, token: &str, now: u64) -> R<RefreshState> {
        let row: Option<(String, String, bool, i64, bool, Option<String>)> = self.with(|db| {
            db.query_row(
                "SELECT r.family, r.body, r.used, f.expires, f.revoked, f.upstream_refresh FROM refresh r JOIN families f ON f.family = r.family WHERE r.token_hash = ?1",
                params![sha256_hex(token)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
        })?;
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

    /// Replace `old` with `new` in its family, at most once: false when `old`
    /// was used meanwhile (two refreshes racing, one of them a thief's).
    /// A new upstream refresh token replaces the family's.
    pub fn rotate_refresh(&self, old: &str, new: &str, family: &str, grant: &RefreshGrant, upstream_refresh: Option<&str>) -> R<bool> {
        let body = serde_json::to_string(grant).map_err(e)?;
        self.with(|db| {
            let used = db.execute("UPDATE refresh SET used = 1 WHERE token_hash = ?1 AND used = 0", params![sha256_hex(old)])?;
            if used == 0 {
                return Ok(false);
            }
            db.execute("INSERT INTO refresh (token_hash, family, body) VALUES (?1, ?2, ?3)", params![sha256_hex(new), family, body])?;
            if let Some(u) = upstream_refresh {
                db.execute("UPDATE families SET upstream_refresh = ?2 WHERE family = ?1", params![family, u])?;
            }
            Ok(true)
        })
    }

    /// The family and client of a refresh token, used or not (for revocation).
    pub fn refresh_owner(&self, token: &str) -> R<Option<(String, String)>> {
        let row: Option<(String, String)> =
            self.with(|db| db.query_row("SELECT family, body FROM refresh WHERE token_hash = ?1", params![sha256_hex(token)], |r| Ok((r.get(0)?, r.get(1)?))).optional())?;
        Ok(row.and_then(|(family, body)| Some((family, serde_json::from_str::<RefreshGrant>(&body).ok()?.client_id))))
    }

    /// End a family: its refresh tokens stop working, and so does userinfo
    /// for the access tokens it produced. Returns the upstream refresh token
    /// it held (sealed), now forgotten here, so the caller can revoke it there.
    pub fn revoke_family(&self, family: &str) -> R<Option<String>> {
        self.with(|db| {
            let upstream: Option<String> =
                db.query_row("SELECT upstream_refresh FROM families WHERE family = ?1", params![family], |r| r.get(0)).optional()?.flatten();
            db.execute("UPDATE families SET revoked = 1, upstream_refresh = NULL WHERE family = ?1", params![family])?;
            db.execute("UPDATE grants SET revoked = 1 WHERE family = ?1", params![family])?;
            Ok(upstream)
        })
    }

    /// Record a one-time assertion (an ID-JAG's issuer and jti) until it
    /// expires. False when it was already used.
    pub fn use_assertion(&self, key: &str, expires: u64) -> R<bool> {
        self.with(|db| db.execute("INSERT OR IGNORE INTO assertions (key, expires) VALUES (?1, ?2)", params![sha256_hex(key), expires as i64]).map(|n| n == 1))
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

    pub fn put_consent_pending(&self, id: &str, c: &ConsentPending) -> R<()> {
        let body = serde_json::to_string(c).map_err(e)?;
        self.with(|db| db.execute("INSERT INTO consent_pending VALUES (?1, ?2, ?3)", params![sha256_hex(id), body, c.expires as i64]).map(drop))
    }

    /// The request waiting under `id`, once.
    pub fn take_consent_pending(&self, id: &str, now: u64) -> R<Option<ConsentPending>> {
        let body: Option<String> = self.with(|db| {
            db.query_row("DELETE FROM consent_pending WHERE id_hash = ?1 AND expires > ?2 RETURNING body", params![sha256_hex(id), now as i64], |r| r.get(0)).optional()
        })?;
        body.map(|b| serde_json::from_str(&b).map_err(e)).transpose()
    }

    /// Remember that `sub` let `client_id` have `scopes` (added to what it
    /// had before).
    pub fn put_consent(&self, provider: &str, sub: &str, client_id: &str, scopes: &str, expires: u64) -> R<()> {
        let mut all: Vec<String> = self.consented(provider, sub, client_id, 0)?;
        for s in scopes.split(' ').filter(|s| !s.is_empty()) {
            if !all.iter().any(|a| a == s) {
                all.push(s.to_string());
            }
        }
        self.with(|db| {
            db.execute("INSERT OR REPLACE INTO consents VALUES (?1, ?2, ?3, ?4, ?5)", params![provider, sub, client_id, all.join(" "), expires as i64]).map(drop)
        })
    }

    /// The scopes `sub` has let `client_id` have, while the consent lasts.
    pub fn consented(&self, provider: &str, sub: &str, client_id: &str, now: u64) -> R<Vec<String>> {
        let scopes: Option<String> = self.with(|db| {
            db.query_row("SELECT scopes FROM consents WHERE provider = ?1 AND sub = ?2 AND client_id = ?3 AND expires > ?4", params![provider, sub, client_id, now as i64], |r| r.get(0)).optional()
        })?;
        Ok(scopes.map(|s| s.split(' ').filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default())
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
            n += db.execute("DELETE FROM refresh WHERE family IN (SELECT family FROM families WHERE expires <= ?1)", params![now])?;
            n += db.execute("DELETE FROM families WHERE expires <= ?1", params![now])?;
            n += db.execute("DELETE FROM consent_pending WHERE expires <= ?1", params![now])?;
            n += db.execute("DELETE FROM consents WHERE expires <= ?1", params![now])?;
            n += db.execute("DELETE FROM assertions WHERE expires <= ?1", params![now])?;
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
            upstream_refresh: None,
        }
    }

    #[test]
    fn a_code_works_once_and_its_replay_names_the_tokens_to_revoke() {
        let s = Store::memory().unwrap();
        s.put_code("abc", &code()).unwrap();
        assert_eq!(s.use_code("abc", 50).unwrap(), CodeUse::Fresh(Box::new(code())));
        s.code_issued("abc", &["j1".into()], Some("fam")).unwrap();
        assert_eq!(s.use_code("abc", 51).unwrap(), CodeUse::Reused { jtis: vec!["j1".into()], family: Some("fam".into()) });
        assert_eq!(s.use_code("nope", 50).unwrap(), CodeUse::Unknown);
        s.put_code("late", &code()).unwrap();
        assert_eq!(s.use_code("late", 100).unwrap(), CodeUse::Unknown, "expired");
    }

    #[test]
    fn an_assertion_is_used_once_until_it_expires() {
        let s = Store::memory().unwrap();
        assert!(s.use_assertion("https://okta/|j1", 100).unwrap());
        assert!(!s.use_assertion("https://okta/|j1", 100).unwrap(), "replayed");
        assert!(s.use_assertion("https://okta/|j2", 100).unwrap());
        s.purge(101, 0).unwrap();
        assert!(s.use_assertion("https://okta/|j1", 200).unwrap(), "forgotten once it could no longer be accepted anyway");
    }

    #[test]
    fn revoked_or_expired_grants_are_gone() {
        let s = Store::memory().unwrap();
        let g = Grant { provider: "p".into(), scope: "openid".into(), claims: serde_json::json!({"sub": "u"}), expires: 100 };
        s.put_grant("j1", &g, None).unwrap();
        assert_eq!(s.grant("j1", 10).unwrap(), Some(g));
        assert_eq!(s.grant("j1", 100).unwrap(), None);
        s.revoke(&["j1".into()]).unwrap();
        assert_eq!(s.grant("j1", 10).unwrap(), None);
    }

    #[test]
    fn sessions_belong_to_one_provider_and_pending_logins_are_read_once() {
        let s = Store::memory().unwrap();
        let sess = Session { provider: "p".into(), sub: "u".into(), claims: serde_json::json!({}), auth_time: 1, expires: 100, upstream_refresh: None, upstream_logout: None };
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
        s.delete_session("sid").unwrap();
        s.put_session("sid", &Session { expires: 100, ..s_clone() }).unwrap();
        s.delete_session("sid").unwrap();
        assert_eq!(s.session("sid", "p", 10).unwrap(), None, "logged out");
        assert!(s.purge(1_000, 0).is_ok());
    }

    fn s_clone() -> Session {
        Session { provider: "p".into(), sub: "u".into(), claims: serde_json::json!({}), auth_time: 1, expires: 100, upstream_refresh: None, upstream_logout: None }
    }

    fn rgrant() -> RefreshGrant {
        RefreshGrant { provider: "p".into(), client_id: "c".into(), sub: "u".into(), scope: "openid offline_access".into(), claims: serde_json::json!({}), auth_time: 1, resource: None }
    }

    #[test]
    fn a_refresh_token_rotates_once_and_its_reuse_names_the_family() {
        let s = Store::memory().unwrap();
        s.put_family("fam", 100, Some("up1"), "rt1", &rgrant()).unwrap();
        let RefreshState::Live(rec) = s.peek_refresh("rt1", 10).unwrap() else { panic!("live") };
        assert_eq!((rec.family.as_str(), rec.expires, rec.upstream_refresh.as_deref()), ("fam", 100, Some("up1")));
        assert!(s.rotate_refresh("rt1", "rt2", "fam", &rgrant(), Some("up2")).unwrap());
        assert!(!s.rotate_refresh("rt1", "rt3", "fam", &rgrant(), None).unwrap(), "a token rotates once");
        assert_eq!(s.peek_refresh("rt1", 10).unwrap(), RefreshState::Reused { family: "fam".into() });
        let RefreshState::Live(rec) = s.peek_refresh("rt2", 10).unwrap() else { panic!("live") };
        assert_eq!(rec.upstream_refresh.as_deref(), Some("up2"), "the upstream's rotated token replaces the old one");
        assert_eq!(s.refresh_owner("rt1").unwrap(), Some(("fam".into(), "c".into())));
        assert_eq!(s.peek_refresh("rt2", 100).unwrap(), RefreshState::Unknown, "the family has ended");
    }

    #[test]
    fn consents_accumulate_scopes_and_lapse() {
        let s = Store::memory().unwrap();
        assert!(s.consented("p", "u", "c", 10).unwrap().is_empty());
        s.put_consent("p", "u", "c", "openid mcp:read", 100).unwrap();
        s.put_consent("p", "u", "c", "mcp:write openid", 100).unwrap();
        assert_eq!(s.consented("p", "u", "c", 10).unwrap(), ["openid", "mcp:read", "mcp:write"]);
        assert!(s.consented("p", "u", "c", 100).unwrap().is_empty(), "lapsed");
        assert!(s.consented("p", "v", "c", 10).unwrap().is_empty(), "per user");
        let pending = ConsentPending { provider: "p".into(), request: Default::default(), sid_hash: "h".into(), expires: 100 };
        s.put_consent_pending("id", &pending).unwrap();
        assert_eq!(s.take_consent_pending("id", 10).unwrap(), Some(pending));
        assert_eq!(s.take_consent_pending("id", 10).unwrap(), None, "once");
    }

    #[test]
    fn revoking_a_family_stops_its_refresh_tokens_and_access_tokens() {
        let s = Store::memory().unwrap();
        s.put_family("fam", 100, Some("sealed-up"), "rt1", &rgrant()).unwrap();
        let g = Grant { provider: "p".into(), scope: "openid".into(), claims: serde_json::json!({"sub": "u"}), expires: 100 };
        s.put_grant("j1", &g, Some("fam")).unwrap();
        s.put_grant("j2", &g, None).unwrap();
        assert_eq!(s.revoke_family("fam").unwrap().as_deref(), Some("sealed-up"), "the upstream token is handed back once");
        assert_eq!(s.revoke_family("fam").unwrap(), None);
        assert_eq!(s.peek_refresh("rt1", 10).unwrap(), RefreshState::Unknown);
        assert_eq!(s.grant("j1", 10).unwrap(), None);
        assert!(s.grant("j2", 10).unwrap().is_some(), "another family's token is untouched");
    }
}
