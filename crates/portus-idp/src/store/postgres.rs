//! The store for two or more replicas: Postgres. Every single-use thing is
//! taken by one atomic statement (or one transaction), so it stays single-use
//! across replicas; a family's refresh lock is a transaction-scoped advisory
//! lock, so a replica that dies while holding it releases it with its
//! connection.

use std::time::Duration;

use async_trait::async_trait;
use deadpool_postgres::tokio_postgres::config::SslMode;
use deadpool_postgres::tokio_postgres::{self, NoTls};
use deadpool_postgres::{Manager, ManagerConfig, Object, Pool, RecyclingMethod, Runtime};
use sha2::{Digest, Sha256};

use super::{e, Code, CodeUse, ConsentPending, FamilyLock, Grant, Pending, RefreshGrant, RefreshRecord, RefreshState, Session, Store, R};
use crate::oidc::sha256_hex;

/// Connections per replica. A refresh holds one across its upstream call.
const POOL_SIZE: usize = 16;
/// How long a request waits for a connection, or to open one.
const POOL_WAIT: Duration = Duration::from_secs(5);
/// Server-side bound on any one statement.
const STATEMENT_TIMEOUT: &str = "10s";
/// How long a refresh waits for another replica's refresh of the same family
/// (which includes that replica's upstream call, itself bounded at 10 s).
const FAMILY_LOCK_WAIT: &str = "30s";

/// Replicas starting together would race on CREATE TABLE IF NOT EXISTS
/// (which can fail on a duplicate type name), so the schema is created under
/// a lock; the notices for tables that already exist are not logged.
const SCHEMA: &str = "
SET client_min_messages = warning;
BEGIN;
SELECT pg_advisory_xact_lock(hashtext('portus-idp/schema'));
CREATE TABLE IF NOT EXISTS pending (state_hash TEXT PRIMARY KEY, body TEXT NOT NULL, expires BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (id_hash TEXT PRIMARY KEY, body TEXT NOT NULL, expires BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS codes (code_hash TEXT PRIMARY KEY, body TEXT NOT NULL, expires BIGINT NOT NULL, used BOOLEAN NOT NULL DEFAULT FALSE, jtis TEXT NOT NULL DEFAULT '[]', family TEXT);
CREATE TABLE IF NOT EXISTS grants (jti TEXT PRIMARY KEY, body TEXT NOT NULL, expires BIGINT NOT NULL, revoked BOOLEAN NOT NULL DEFAULT FALSE, family TEXT);
CREATE INDEX IF NOT EXISTS grants_family ON grants (family);
CREATE TABLE IF NOT EXISTS families (family TEXT PRIMARY KEY, expires BIGINT NOT NULL, revoked BOOLEAN NOT NULL DEFAULT FALSE, upstream_refresh TEXT);
CREATE TABLE IF NOT EXISTS refresh (token_hash TEXT PRIMARY KEY, family TEXT NOT NULL, body TEXT NOT NULL, used BOOLEAN NOT NULL DEFAULT FALSE);
CREATE INDEX IF NOT EXISTS refresh_family ON refresh (family);
CREATE TABLE IF NOT EXISTS consent_pending (id_hash TEXT PRIMARY KEY, body TEXT NOT NULL, expires BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS consents (provider TEXT NOT NULL, sub TEXT NOT NULL, client_id TEXT NOT NULL, scopes TEXT NOT NULL, expires BIGINT NOT NULL, PRIMARY KEY (provider, sub, client_id));
CREATE TABLE IF NOT EXISTS assertions (key TEXT PRIMARY KEY, expires BIGINT NOT NULL);
COMMIT;
";

pub struct Postgres {
    pool: Pool,
}

/// How the connection to Postgres is protected.
pub enum Transport {
    /// TLS, required, with the server's certificate verified (chain and host
    /// name) against these PEM CA certificates only.
    Tls { ca_pem: Vec<u8> },
    /// Plain TCP: only when the operator asks for it (in-cluster test databases).
    Plaintext,
}

impl Postgres {
    /// Connect to `url` (`postgres://user@host:5432/db`) with `password`,
    /// and create the tables. The password never comes in the URL, which
    /// sits in the Deployment for anyone who can read it.
    pub async fn connect(url: &str, password: &str, transport: Transport) -> R<Self> {
        let mut cfg: tokio_postgres::Config =
            url.parse().map_err(|err| format!("store: IDP_POSTGRES_URL is not a Postgres URL ({err}); expected postgres://user@host:5432/database"))?;
        if cfg.get_password().is_some() {
            return Err("store: IDP_POSTGRES_URL carries a password; put it in the Secret named by idp.storage.postgres.passwordSecret instead".into());
        }
        cfg.password(password)
            .connect_timeout(POOL_WAIT)
            .keepalives_idle(Duration::from_secs(30))
            .options(format!("-c statement_timeout={STATEMENT_TIMEOUT}"));
        let recycling = ManagerConfig { recycling_method: RecyclingMethod::Fast };
        let manager = match transport {
            Transport::Tls { ca_pem } => {
                // Require, whatever sslmode the URL names: a server that
                // declines TLS is refused rather than spoken to in plain text.
                cfg.ssl_mode(SslMode::Require);
                Manager::from_config(cfg, tls_connector(&ca_pem)?, recycling)
            }
            Transport::Plaintext => {
                cfg.ssl_mode(SslMode::Disable);
                Manager::from_config(cfg, NoTls, recycling)
            }
        };
        Self::with_manager(manager).await
    }

    async fn with_manager(manager: Manager) -> R<Self> {
        let pool = Pool::builder(manager)
            .max_size(POOL_SIZE)
            .wait_timeout(Some(POOL_WAIT))
            .create_timeout(Some(POOL_WAIT))
            .recycle_timeout(Some(POOL_WAIT))
            .runtime(Runtime::Tokio1)
            .build()
            .map_err(pe)?;
        let store = Self { pool };
        store.conn().await?.batch_execute(SCHEMA).await.map_err(pe)?;
        Ok(store)
    }

    async fn conn(&self) -> R<Object> {
        self.pool.get().await.map_err(pe)
    }
}

/// A TLS connector that trusts only the CA certificates in `ca_pem`.
fn tls_connector(ca_pem: &[u8]) -> R<tokio_postgres_rustls::MakeRustlsConnect> {
    use rustls::pki_types::{pem::PemObject as _, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert.map_err(|err| format!("store: the Postgres CA file is not PEM ({err})"))?;
        roots.add(cert).map_err(|err| format!("store: the Postgres CA file holds a certificate rustls cannot use ({err})"))?;
    }
    if roots.is_empty() {
        return Err("store: the Postgres CA file holds no certificate; check idp.storage.postgres.tls.caSecret".into());
    }
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(e)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(config))
}

/// A Postgres error with every cause under it: its Display alone is "db
/// error" or "error performing TLS handshake", which says nothing of why.
fn pe(err: impl std::error::Error) -> String {
    let mut out = format!("store: {err}");
    let mut cause = err.source();
    while let Some(c) = cause {
        let msg = c.to_string();
        if !out.ends_with(&msg) {
            out = format!("{out}: {msg}");
        }
        cause = c.source();
    }
    out
}

fn json<T: serde::Serialize>(v: &T) -> R<String> {
    serde_json::to_string(v).map_err(e)
}

/// The advisory-lock key of a family: lock keys are one bigint per database,
/// so families share the space with nothing else of ours. Two families whose
/// keys collide only take turns.
fn family_key(family: &str) -> i64 {
    let digest = Sha256::digest(format!("portus-idp/refresh-family/{family}").as_bytes());
    i64::from_be_bytes(digest[..8].try_into().unwrap_or_default())
}

/// A connection in a transaction holding a family's advisory lock. Dropping
/// it rolls the (empty) transaction back, which releases the lock, and only
/// then returns the connection to the pool. A connection whose state is not
/// known (the lock was never confirmed, or the rollback failed) is closed
/// instead, which releases anything it held.
struct Held {
    conn: Option<Object>,
    locked: bool,
}

impl Drop for Held {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else { return };
        let handle = tokio::runtime::Handle::try_current();
        match (self.locked, handle) {
            (true, Ok(handle)) => {
                handle.spawn(async move {
                    if let Err(err) = conn.batch_execute("ROLLBACK").await {
                        log::warn!("store: releasing a refresh lock: {err}; closing the connection");
                        drop(Object::take(conn));
                    }
                });
            }
            _ => drop(Object::take(conn)),
        }
    }
}

#[async_trait]
impl Store for Postgres {
    async fn put_pending(&self, state: &str, p: &Pending) -> R<()> {
        let c = self.conn().await?;
        c.execute("INSERT INTO pending VALUES ($1, $2, $3)", &[&sha256_hex(state), &json(p)?, &(p.expires as i64)]).await.map(drop).map_err(pe)
    }

    async fn take_pending(&self, state: &str, now: u64) -> R<Option<Pending>> {
        let c = self.conn().await?;
        let row = c.query_opt("DELETE FROM pending WHERE state_hash = $1 AND expires > $2 RETURNING body", &[&sha256_hex(state), &(now as i64)]).await.map_err(pe)?;
        row.map(|r| serde_json::from_str(r.get(0)).map_err(e)).transpose()
    }

    async fn put_session(&self, id: &str, s: &Session) -> R<()> {
        let c = self.conn().await?;
        c.execute(
            "INSERT INTO sessions VALUES ($1, $2, $3) ON CONFLICT (id_hash) DO UPDATE SET body = EXCLUDED.body, expires = EXCLUDED.expires",
            &[&sha256_hex(id), &json(s)?, &(s.expires as i64)],
        )
        .await
        .map(drop)
        .map_err(pe)
    }

    async fn session(&self, id: &str, provider: &str, now: u64) -> R<Option<Session>> {
        let c = self.conn().await?;
        let row = c.query_opt("SELECT body FROM sessions WHERE id_hash = $1 AND expires > $2", &[&sha256_hex(id), &(now as i64)]).await.map_err(pe)?;
        Ok(row.and_then(|r| serde_json::from_str::<Session>(r.get(0)).ok()).filter(|s| s.provider == provider))
    }

    async fn delete_session(&self, id: &str) -> R<()> {
        let c = self.conn().await?;
        c.execute("DELETE FROM sessions WHERE id_hash = $1", &[&sha256_hex(id)]).await.map(drop).map_err(pe)
    }

    async fn put_code(&self, code: &str, cd: &Code) -> R<()> {
        let c = self.conn().await?;
        c.execute("INSERT INTO codes (code_hash, body, expires) VALUES ($1, $2, $3)", &[&sha256_hex(code), &json(cd)?, &(cd.expires as i64)]).await.map(drop).map_err(pe)
    }

    async fn use_code(&self, code: &str, now: u64) -> R<CodeUse> {
        let hash = sha256_hex(code);
        let c = self.conn().await?;
        let fresh = c
            .query_opt("UPDATE codes SET used = TRUE WHERE code_hash = $1 AND NOT used AND expires > $2 RETURNING body", &[&hash, &(now as i64)])
            .await
            .map_err(pe)?;
        if let Some(r) = fresh {
            return Ok(serde_json::from_str(r.get(0)).map(|cd| CodeUse::Fresh(Box::new(cd))).unwrap_or(CodeUse::Unknown));
        }
        let used = c.query_opt("SELECT jtis, family FROM codes WHERE code_hash = $1 AND used", &[&hash]).await.map_err(pe)?;
        Ok(match used {
            Some(r) => CodeUse::Reused { jtis: serde_json::from_str(r.get(0)).unwrap_or_default(), family: r.get(1) },
            None => CodeUse::Unknown,
        })
    }

    async fn code_issued(&self, code: &str, jtis: &[String], family: Option<&str>) -> R<()> {
        let c = self.conn().await?;
        c.execute("UPDATE codes SET jtis = $2, family = $3 WHERE code_hash = $1", &[&sha256_hex(code), &json(&jtis)?, &family]).await.map(drop).map_err(pe)
    }

    async fn put_grant(&self, jti: &str, g: &Grant, family: Option<&str>) -> R<()> {
        let c = self.conn().await?;
        c.execute("INSERT INTO grants (jti, body, expires, family) VALUES ($1, $2, $3, $4)", &[&jti, &json(g)?, &(g.expires as i64), &family]).await.map(drop).map_err(pe)
    }

    async fn grant(&self, jti: &str, now: u64) -> R<Option<Grant>> {
        let c = self.conn().await?;
        let row = c.query_opt("SELECT body FROM grants WHERE jti = $1 AND NOT revoked AND expires > $2", &[&jti, &(now as i64)]).await.map_err(pe)?;
        Ok(row.and_then(|r| serde_json::from_str(r.get(0)).ok()))
    }

    async fn revoke(&self, jtis: &[String]) -> R<()> {
        let c = self.conn().await?;
        c.execute("UPDATE grants SET revoked = TRUE WHERE jti = ANY($1)", &[&jtis]).await.map(drop).map_err(pe)
    }

    async fn put_family(&self, family: &str, expires: u64, upstream_refresh: Option<&str>, token: &str, grant: &RefreshGrant) -> R<()> {
        let c = self.conn().await?;
        c.execute(
            "WITH f AS (INSERT INTO families (family, expires, upstream_refresh) VALUES ($1, $2, $3))
             INSERT INTO refresh (token_hash, family, body) VALUES ($4, $1, $5)",
            &[&family, &(expires as i64), &upstream_refresh, &sha256_hex(token), &json(grant)?],
        )
        .await
        .map(drop)
        .map_err(pe)
    }

    async fn peek_refresh(&self, token: &str, now: u64) -> R<RefreshState> {
        let c = self.conn().await?;
        let row = c
            .query_opt(
                "SELECT r.family, r.body, r.used, f.expires, f.revoked, f.upstream_refresh FROM refresh r JOIN families f ON f.family = r.family WHERE r.token_hash = $1",
                &[&sha256_hex(token)],
            )
            .await
            .map_err(pe)?;
        let Some(r) = row else { return Ok(RefreshState::Unknown) };
        let (family, body, used, expires, revoked, upstream_refresh): (String, String, bool, i64, bool, Option<String>) =
            (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5));
        Ok(if revoked || expires as u64 <= now {
            RefreshState::Unknown
        } else if used {
            RefreshState::Reused { family }
        } else {
            match serde_json::from_str(&body) {
                Ok(grant) => RefreshState::Live(Box::new(RefreshRecord { grant, family, expires: expires as u64, upstream_refresh })),
                Err(_) => RefreshState::Unknown,
            }
        })
    }

    async fn rotate_refresh(&self, old: &str, new: &str, family: &str, grant: &RefreshGrant, upstream_refresh: Option<&str>) -> R<bool> {
        let c = self.conn().await?;
        // One statement: the old token is spent, the new one stored and the
        // upstream token replaced only if this statement spent it.
        let row = c
            .query_one(
                "WITH spent AS (UPDATE refresh SET used = TRUE WHERE token_hash = $1 AND NOT used RETURNING family),
                      added AS (INSERT INTO refresh (token_hash, family, body) SELECT $2, $3, $4 FROM spent),
                      upstream AS (UPDATE families SET upstream_refresh = $5 WHERE family = $3 AND $5::TEXT IS NOT NULL AND EXISTS (SELECT 1 FROM spent))
                 SELECT count(*) FROM spent",
                &[&sha256_hex(old), &sha256_hex(new), &family, &json(grant)?, &upstream_refresh],
            )
            .await
            .map_err(pe)?;
        Ok(row.get::<_, i64>(0) == 1)
    }

    async fn refresh_owner(&self, token: &str) -> R<Option<(String, String)>> {
        let c = self.conn().await?;
        let row = c.query_opt("SELECT family, body FROM refresh WHERE token_hash = $1", &[&sha256_hex(token)]).await.map_err(pe)?;
        Ok(row.and_then(|r| Some((r.get(0), serde_json::from_str::<RefreshGrant>(r.get(1)).ok()?.client_id))))
    }

    async fn revoke_family(&self, family: &str) -> R<Option<String>> {
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        let upstream: Option<String> =
            tx.query_opt("SELECT upstream_refresh FROM families WHERE family = $1 FOR UPDATE", &[&family]).await.map_err(pe)?.and_then(|r| r.get(0));
        tx.execute("UPDATE families SET revoked = TRUE, upstream_refresh = NULL WHERE family = $1", &[&family]).await.map_err(pe)?;
        tx.execute("UPDATE grants SET revoked = TRUE WHERE family = $1", &[&family]).await.map_err(pe)?;
        tx.commit().await.map_err(pe)?;
        Ok(upstream)
    }

    async fn lock_family(&self, family: &str) -> R<FamilyLock> {
        let mut held = Held { conn: Some(self.conn().await?), locked: false };
        let conn = held.conn.as_ref().ok_or("store: no connection")?;
        conn.batch_execute(&format!("BEGIN; SET LOCAL statement_timeout = '{FAMILY_LOCK_WAIT}'")).await.map_err(pe)?;
        conn.execute("SELECT pg_advisory_xact_lock($1)", &[&family_key(family)]).await.map_err(pe)?;
        held.locked = true;
        Ok(Box::new(held))
    }

    async fn use_assertion(&self, key: &str, expires: u64) -> R<bool> {
        let c = self.conn().await?;
        c.execute("INSERT INTO assertions (key, expires) VALUES ($1, $2) ON CONFLICT DO NOTHING", &[&sha256_hex(key), &(expires as i64)]).await.map(|n| n == 1).map_err(pe)
    }

    async fn put_consent_pending(&self, id: &str, cp: &ConsentPending) -> R<()> {
        let c = self.conn().await?;
        c.execute("INSERT INTO consent_pending VALUES ($1, $2, $3)", &[&sha256_hex(id), &json(cp)?, &(cp.expires as i64)]).await.map(drop).map_err(pe)
    }

    async fn take_consent_pending(&self, id: &str, now: u64) -> R<Option<ConsentPending>> {
        let c = self.conn().await?;
        let row = c.query_opt("DELETE FROM consent_pending WHERE id_hash = $1 AND expires > $2 RETURNING body", &[&sha256_hex(id), &(now as i64)]).await.map_err(pe)?;
        row.map(|r| serde_json::from_str(r.get(0)).map_err(e)).transpose()
    }

    async fn put_consent(&self, provider: &str, sub: &str, client_id: &str, scopes: &str, expires: u64) -> R<()> {
        let mut new: Vec<&str> = Vec::new();
        for s in scopes.split(' ').filter(|s| !s.is_empty()) {
            if !new.contains(&s) {
                new.push(s);
            }
        }
        let c = self.conn().await?;
        // Merged in the statement, so two consents at once both count:
        // the scopes held before keep their order, new ones follow.
        c.execute(
            "INSERT INTO consents VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (provider, sub, client_id) DO UPDATE SET expires = EXCLUDED.expires, scopes = (
               SELECT string_agg(s, ' ' ORDER BY first) FROM (
                 SELECT s, min(n) AS first FROM unnest(string_to_array(consents.scopes || ' ' || EXCLUDED.scopes, ' ')) WITH ORDINALITY AS t(s, n)
                 WHERE s <> '' GROUP BY s) merged)",
            &[&provider, &sub, &client_id, &new.join(" "), &(expires as i64)],
        )
        .await
        .map(drop)
        .map_err(pe)
    }

    async fn consented(&self, provider: &str, sub: &str, client_id: &str, now: u64) -> R<Vec<String>> {
        let c = self.conn().await?;
        let row = c
            .query_opt("SELECT scopes FROM consents WHERE provider = $1 AND sub = $2 AND client_id = $3 AND expires > $4", &[&provider, &sub, &client_id, &(now as i64)])
            .await
            .map_err(pe)?;
        Ok(row.map(|r| r.get::<_, String>(0).split(' ').filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default())
    }

    async fn purge(&self, now: u64, keep_used_codes_secs: u64) -> R<usize> {
        let c = self.conn().await?;
        let (now, keep) = (now as i64, keep_used_codes_secs as i64);
        let mut n = 0;
        for (sql, args) in [
            ("DELETE FROM pending WHERE expires <= $1", vec![now]),
            ("DELETE FROM sessions WHERE expires <= $1", vec![now]),
            ("DELETE FROM codes WHERE expires <= $1::BIGINT - $2::BIGINT", vec![now, keep]),
            ("DELETE FROM grants WHERE expires <= $1", vec![now]),
            ("DELETE FROM refresh WHERE family IN (SELECT family FROM families WHERE expires <= $1)", vec![now]),
            ("DELETE FROM families WHERE expires <= $1", vec![now]),
            ("DELETE FROM consent_pending WHERE expires <= $1", vec![now]),
            ("DELETE FROM consents WHERE expires <= $1", vec![now]),
            ("DELETE FROM assertions WHERE expires <= $1", vec![now]),
        ] {
            let params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = args.iter().map(|a| a as _).collect();
            n += c.execute(sql, &params).await.map_err(pe)? as usize;
        }
        Ok(n)
    }

    async fn ping(&self) -> R<()> {
        self.conn().await?.batch_execute("SELECT 1").await.map_err(pe)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A store in a schema of its own on the Postgres named by
    /// `IDP_TEST_POSTGRES_URL` (e.g. `postgres://postgres:pw@localhost:5432/postgres`),
    /// so tests never see each other's rows.
    pub async fn fresh() -> Postgres {
        shared(1).await.remove(0)
    }

    /// `n` stores on one new schema: `n` replicas sharing a database.
    pub async fn shared(n: usize) -> Vec<Postgres> {
        let url = std::env::var("IDP_TEST_POSTGRES_URL").expect("IDP_TEST_POSTGRES_URL names the Postgres these tests use");
        let schema = format!("t{}", crate::oidc::random_token().to_lowercase().replace(['-', '_'], ""));
        let mut cfg: tokio_postgres::Config = url.parse().unwrap();
        let (client, conn) = cfg.connect(NoTls).await.unwrap();
        tokio::spawn(conn);
        client.batch_execute(&format!("CREATE SCHEMA {schema}")).await.unwrap();
        cfg.options(format!("-c search_path={schema}"));
        let mut stores = Vec::new();
        for _ in 0..n {
            let manager = Manager::from_config(cfg.clone(), NoTls, ManagerConfig { recycling_method: RecyclingMethod::Fast });
            stores.push(Postgres::with_manager(manager).await.unwrap());
        }
        stores
    }
}
