//! The store for two or more replicas: Postgres. Budget counters are one
//! row per (policy, subject, window), added to by one atomic upsert, so every
//! replica adds to the same total and a threshold is reported once. The key
//! snapshot version is one row too, advanced atomically, so a version names
//! one snapshot whichever replica built it.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use deadpool_postgres::tokio_postgres::config::SslMode;
use deadpool_postgres::tokio_postgres::error::SqlState;
use deadpool_postgres::tokio_postgres::{self, NoTls};
use deadpool_postgres::{GenericClient, Manager, ManagerConfig, Object, Pool, RecyclingMethod, Runtime};

use portus_types::proto::portus::ledger::v1::{KeyEntry, KeySnapshot, UsageRecord};

use super::{aggregate_sql, export_sql, failed, label_summaries, summary_from, threshold_events, GroupBy, Row, Store, StoreError, Summary, PRUNE_CHUNK, R};
use crate::budget::{self, Declared, PolicyLimits, Shape, SpendSync, SubjectSpend, Synced};
use crate::events::{self, EventConfig, Pending};
use crate::keys::{self, KeyPatch, KeyRow, Labels, NewKey};

/// Connections per replica. Each is held for one statement or one short
/// transaction; reads and writes draw from the same pool, so a summary
/// holds one connection and the syncs use the others.
const POOL_SIZE: usize = 16;
/// How long a call waits for a connection, or to open one.
const POOL_WAIT: Duration = Duration::from_secs(5);
/// Server-side bound on any one statement; a summary over the whole
/// retention is the longest.
const STATEMENT_TIMEOUT: &str = "30s";
/// Advisory lock key held by every usage insert until it commits, so row
/// ids become visible in id order and the export's `after_id` cursor never
/// skips a row that commits late.
const USAGE_INSERT_LOCK: &str = "SELECT pg_advisory_xact_lock(hashtext('portus-ledger/usage-insert'))";

/// Replicas starting together would race on CREATE TABLE IF NOT EXISTS, so
/// the schema is created under a lock. `window` is a reserved word here.
const SCHEMA: &str = "
SET client_min_messages = warning;
BEGIN;
SELECT pg_advisory_xact_lock(hashtext('portus-ledger/schema'));
CREATE TABLE IF NOT EXISTS usage (
    id BIGSERIAL PRIMARY KEY,
    node TEXT NOT NULL,
    ts_unix_micros BIGINT NOT NULL,
    duration_micros BIGINT NOT NULL,
    status BIGINT NOT NULL,
    dialect TEXT NOT NULL,
    stream BOOLEAN NOT NULL,
    provider TEXT NOT NULL,
    route_host TEXT NOT NULL,
    requested_model TEXT NOT NULL,
    served_model TEXT NOT NULL,
    has_usage BOOLEAN NOT NULL,
    input_tokens BIGINT NOT NULL,
    output_tokens BIGINT NOT NULL,
    cache_read_tokens BIGINT NOT NULL,
    cache_creation_tokens BIGINT NOT NULL,
    request_bytes BIGINT NOT NULL,
    response_bytes BIGINT NOT NULL,
    key_id BIGINT NOT NULL,
    request_id BIGINT NOT NULL,
    refusal TEXT NOT NULL,
    tenant TEXT NOT NULL,
    subject TEXT NOT NULL,
    rule TEXT NOT NULL,
    client_request_id TEXT NOT NULL,
    first_byte_micros BIGINT NOT NULL,
    on_behalf_of TEXT NOT NULL,
    upstream_client TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS usage_ts ON usage (ts_unix_micros);
CREATE INDEX IF NOT EXISTS usage_key_ts ON usage (key_id, ts_unix_micros);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys (
    id BIGINT PRIMARY KEY,
    hash BYTEA NOT NULL UNIQUE,
    tenant TEXT NOT NULL,
    name TEXT NOT NULL,
    allowed_models TEXT NOT NULL,
    allowed_tools TEXT NOT NULL,
    external BOOLEAN NOT NULL,
    created_unix_micros BIGINT NOT NULL,
    revoked_unix_micros BIGINT,
    expires_unix_secs BIGINT,
    token_limit BIGINT,
    call_limit BIGINT,
    labels TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS spend (
    policy TEXT NOT NULL,
    subject TEXT NOT NULL,
    window_end_unix_micros BIGINT NOT NULL,
    spent BIGINT NOT NULL,
    subject_limit BIGINT NOT NULL DEFAULT 0,
    alerted BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (policy, subject, window_end_unix_micros)
);
CREATE TABLE IF NOT EXISTS policies (
    policy TEXT PRIMARY KEY,
    limit_units BIGINT NOT NULL,
    unit TEXT NOT NULL,
    \"window\" TEXT NOT NULL,
    per TEXT NOT NULL,
    fail_open BOOLEAN NOT NULL,
    updated_unix_micros BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
    id BIGSERIAL PRIMARY KEY,
    created_unix_micros BIGINT NOT NULL,
    body TEXT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
    next_attempt_unix_micros BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS outbox_due ON outbox (next_attempt_unix_micros);
COMMIT;
";

pub struct Postgres {
    pool: Pool,
    /// Set when a webhook is configured: which crossings and refusals
    /// become outbox events.
    events: Option<EventConfig>,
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
    pub async fn connect(url: &str, password: &str, transport: Transport, events: Option<EventConfig>) -> R<Self> {
        let mut cfg: tokio_postgres::Config =
            url.parse().map_err(|err| failed(format!("LEDGER_POSTGRES_URL is not a Postgres URL ({err}); expected postgres://user@host:5432/database")))?;
        if cfg.get_password().is_some() {
            return Err(failed("LEDGER_POSTGRES_URL carries a password; put it in the Secret named by aiGateway.ledger.storage.postgres.passwordSecret instead"));
        }
        cfg.password(password)
            .connect_timeout(POOL_WAIT)
            .keepalives_idle(Duration::from_secs(30))
            .options(format!("-c statement_timeout={STATEMENT_TIMEOUT}"));
        let manager = match transport {
            Transport::Tls { ca_pem } => {
                // Require, whatever sslmode the URL names: a server that
                // declines TLS is refused rather than spoken to in plain text.
                cfg.ssl_mode(SslMode::Require);
                manager(&cfg, tls_connector(&ca_pem)?)
            }
            Transport::Plaintext => {
                cfg.ssl_mode(SslMode::Disable);
                manager(&cfg, NoTls)
            }
        };
        Self::with_manager(manager, events).await
    }

    async fn with_manager(manager: Manager, events: Option<EventConfig>) -> R<Self> {
        let pool = Pool::builder(manager)
            .max_size(POOL_SIZE)
            .wait_timeout(Some(POOL_WAIT))
            .create_timeout(Some(POOL_WAIT))
            .recycle_timeout(Some(POOL_WAIT))
            .runtime(Runtime::Tokio1)
            .build()
            .map_err(pe)?;
        let store = Self { pool, events };
        store.conn().await?.batch_execute(SCHEMA).await.map_err(pe)?;
        Ok(store)
    }

    async fn conn(&self) -> R<Object> {
        self.pool.get().await.map_err(pe)
    }
}

fn manager<T>(cfg: &tokio_postgres::Config, tls: T) -> Manager
where
    T: tokio_postgres::tls::MakeTlsConnect<tokio_postgres::Socket> + Clone + Sync + Send + 'static,
    T::Stream: Sync + Send,
    T::TlsConnect: Sync + Send,
    <T::TlsConnect as tokio_postgres::tls::TlsConnect<tokio_postgres::Socket>>::Future: Send,
{
    Manager::from_config(cfg.clone(), tls, ManagerConfig { recycling_method: RecyclingMethod::Fast })
}

/// A TLS connector that trusts only the CA certificates in `ca_pem`.
fn tls_connector(ca_pem: &[u8]) -> R<tokio_postgres_rustls::MakeRustlsConnect> {
    use rustls::pki_types::{pem::PemObject as _, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert.map_err(|err| failed(format!("the Postgres CA file is not PEM ({err})")))?;
        roots.add(cert).map_err(|err| failed(format!("the Postgres CA file holds a certificate rustls cannot use ({err})")))?;
    }
    if roots.is_empty() {
        return Err(failed("the Postgres CA file holds no certificate; check aiGateway.ledger.storage.postgres.tls.caSecret"));
    }
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(failed)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(config))
}

/// A Postgres error with every cause under it: its Display alone is "db
/// error" or "error performing TLS handshake", which says nothing of why.
fn pe(err: impl std::error::Error + 'static) -> StoreError {
    let mut out = format!("store: {err}");
    let mut cause = err.source();
    while let Some(c) = cause {
        let msg = c.to_string();
        if !out.ends_with(&msg) {
            out = format!("{out}: {msg}");
        }
        cause = c.source();
    }
    if unavailable(&err) { StoreError::Unavailable(out) } else { StoreError::Failed(out) }
}

/// No connection within its bound, the server unreachable or going away, or
/// a statement cancelled by its timeout: retrying later may work.
fn unavailable(err: &(dyn std::error::Error + 'static)) -> bool {
    use deadpool_postgres::PoolError;
    if let Some(p) = err.downcast_ref::<PoolError>() {
        return matches!(p, PoolError::Timeout(_) | PoolError::Backend(_) | PoolError::Closed);
    }
    let Some(pg) = err.downcast_ref::<tokio_postgres::Error>() else { return false };
    match pg.code() {
        // Classes 08 connection exception, 53 insufficient resources, 57
        // operator intervention (57014: statement timeout).
        Some(state) => ["08", "53", "57"].iter().any(|class| state.code().starts_with(class)),
        None => pg.is_closed() || std::error::Error::source(pg).is_some_and(|s| s.is::<std::io::Error>()),
    }
}

type Param<'a> = &'a (dyn tokio_postgres::types::ToSql + Sync);

fn n(v: u64) -> i64 {
    v as i64
}

fn u(v: i64) -> u64 {
    v.max(0) as u64
}

const KEY_COLUMNS: &str = "id, tenant, name, allowed_models, external, created_unix_micros, revoked_unix_micros, allowed_tools, expires_unix_secs, token_limit, call_limit, labels";

fn key_row(r: &tokio_postgres::Row) -> KeyRow {
    KeyRow {
        id: u(r.get(0)),
        tenant: r.get(1),
        name: r.get(2),
        allowed_models: keys::split_models(r.get(3)),
        allowed_tools: keys::split_models(r.get(7)),
        external: r.get(4),
        created_unix_micros: u(r.get(5)),
        revoked_unix_micros: r.get::<_, Option<i64>>(6).map(u),
        expires_unix_secs: r.get::<_, Option<i64>>(8).map(u),
        token_limit: r.get::<_, Option<i64>>(9).map(u),
        call_limit: r.get::<_, Option<i64>>(10).map(u),
        labels: keys::labels_from(r.get(11)),
    }
}

async fn labels_by_id(c: &impl GenericClient) -> R<std::collections::HashMap<u64, Labels>> {
    let rows = c.query("SELECT id, labels FROM api_keys WHERE labels <> '{}'", &[]).await.map_err(pe)?;
    Ok(rows.iter().map(|r| (u(r.get(0)), keys::labels_from(r.get(1)))).collect())
}

async fn enqueue(c: &impl GenericClient, event: &serde_json::Value, now_micros: u64) -> R<()> {
    c.execute("INSERT INTO outbox (created_unix_micros, body, attempts, next_attempt_unix_micros) VALUES ($1, $2, 0, $1)", &[&n(now_micros), &event.to_string()])
        .await
        .map(drop)
        .map_err(pe)
}

async fn snapshot(c: &impl GenericClient, version: u64) -> R<KeySnapshot> {
    let rows = c
        .query(
            "SELECT id, hash, tenant, name, allowed_models, allowed_tools, expires_unix_secs, token_limit, call_limit, labels FROM api_keys
             WHERE revoked_unix_micros IS NULL AND (expires_unix_secs IS NULL OR expires_unix_secs > $1) ORDER BY id",
            &[&n(keys::now_secs())],
        )
        .await
        .map_err(pe)?;
    let keys = rows
        .iter()
        .map(|r| KeyEntry {
            id: u(r.get(0)),
            hash_sha256: r.get(1),
            tenant: r.get(2),
            name: r.get(3),
            allowed_models: keys::split_models(r.get(4)),
            allowed_tools: keys::split_models(r.get(5)),
            expires_unix_secs: r.get::<_, Option<i64>>(6).map(u).unwrap_or(0),
            token_limit: r.get::<_, Option<i64>>(7).map(u).unwrap_or(0),
            call_limit: r.get::<_, Option<i64>>(8).map(u).unwrap_or(0),
            labels: keys::labels_from(r.get(9)).into_iter().collect(),
        })
        .collect();
    Ok(KeySnapshot { version, keys, issuers: Vec::new() })
}

async fn upsert_policy(c: &impl GenericClient, policy: &str, window: &str, s: &Shape, now_micros: u64) -> R<()> {
    c.execute(
        "INSERT INTO policies (policy, limit_units, unit, \"window\", per, fail_open, updated_unix_micros) VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (policy) DO UPDATE SET limit_units = $2, unit = $3, \"window\" = $4, per = $5, fail_open = $6, updated_unix_micros = $7",
        &[&policy, &n(s.limit), &s.unit, &window.to_ascii_uppercase(), &s.per, &s.fail_open, &n(now_micros)],
    )
    .await
    .map(drop)
    .map_err(pe)
}

#[async_trait]
impl Store for Postgres {
    async fn insert_batch(&self, node: String, records: Vec<UsageRecord>) -> R<usize> {
        if records.is_empty() {
            return Ok(0);
        }
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        tx.batch_execute(USAGE_INSERT_LOCK).await.map_err(pe)?;
        let stmt = tx
            .prepare_cached(
                "INSERT INTO usage (node, ts_unix_micros, duration_micros, status, dialect, stream, provider, route_host,
                 requested_model, served_model, has_usage, input_tokens, output_tokens, cache_read_tokens,
                 cache_creation_tokens, request_bytes, response_bytes, key_id, request_id, refusal, tenant, subject,
                 rule, client_request_id, first_byte_micros, on_behalf_of, upstream_client)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27)",
            )
            .await
            .map_err(pe)?;
        // Sent together: the statements queue on the one connection instead
        // of waiting a round trip each.
        let inserts = records.iter().map(|r| {
            let (status, input, output, cache_read, cache_creation) =
                (i64::from(r.status), i64::from(r.input_tokens), i64::from(r.output_tokens), i64::from(r.cache_read_tokens), i64::from(r.cache_creation_tokens));
            let (ts, duration, req_b, resp_b, key, rid, first) =
                (n(r.ts_unix_micros), n(r.duration_micros), n(r.request_bytes), n(r.response_bytes), n(r.key_id), n(r.request_id), n(r.first_byte_micros));
            let tx = &tx;
            let stmt = &stmt;
            let node = &node;
            async move {
                let p: [Param; 27] = [
                    node, &ts, &duration, &status, &r.dialect, &r.stream, &r.provider, &r.route_host, &r.requested_model, &r.served_model, &r.has_usage, &input, &output, &cache_read,
                    &cache_creation, &req_b, &resp_b, &key, &rid, &r.refusal, &r.tenant, &r.subject, &r.rule, &r.client_request_id, &first, &r.on_behalf_of, &r.upstream_client,
                ];
                tx.execute(stmt, &p).await
            }
        });
        futures::future::try_join_all(inserts).await.map_err(pe)?;
        if let Some(cfg) = self.events.as_ref().filter(|c| !c.refusals.is_empty()) {
            let refused: Vec<&UsageRecord> = records.iter().filter(|r| !r.refusal.is_empty() && cfg.refusals.contains(&r.refusal)).collect();
            if !refused.is_empty() {
                let labels = labels_by_id(&tx).await?;
                let now = refused.iter().map(|r| r.ts_unix_micros).max().unwrap_or(0);
                for r in refused {
                    enqueue(&tx, &events::refusal_event(r, labels.get(&r.key_id)), now).await?;
                }
            }
        }
        tx.commit().await.map_err(pe)?;
        Ok(records.len())
    }

    async fn export(&self, since: u64, after_id: Option<i64>, limit: usize) -> R<Vec<Row>> {
        let c = self.conn().await?;
        let sql = export_sql(after_id.is_some(), &|i| format!("${i}"));
        let from = after_id.unwrap_or(n(since));
        let labels = labels_by_id(&c).await?;
        let rows = c.query(&sql, &[&from, &(limit as i64)]).await.map_err(pe)?;
        Ok(rows
            .iter()
            .map(|r| {
                let key_id = u(r.get(18));
                Row {
                    id: r.get(0),
                    node: r.get(1),
                    ts_unix_micros: u(r.get(2)),
                    duration_micros: u(r.get(3)),
                    status: u(r.get(4)) as u32,
                    dialect: r.get(5),
                    stream: r.get(6),
                    provider: r.get(7),
                    route_host: r.get(8),
                    requested_model: r.get(9),
                    served_model: r.get(10),
                    has_usage: r.get(11),
                    input_tokens: u(r.get(12)) as u32,
                    output_tokens: u(r.get(13)) as u32,
                    cache_read_tokens: u(r.get(14)) as u32,
                    cache_creation_tokens: u(r.get(15)) as u32,
                    request_bytes: u(r.get(16)),
                    response_bytes: u(r.get(17)),
                    key_id,
                    request_id: u(r.get(19)),
                    refusal: r.get(20),
                    tenant: r.get(21),
                    subject: r.get(22),
                    rule: r.get(23),
                    client_request_id: r.get(24),
                    first_byte_micros: u(r.get(25)),
                    on_behalf_of: r.get(26),
                    upstream_client: r.get(27),
                    key_labels: labels.get(&key_id).cloned().unwrap_or_default(),
                }
            })
            .collect())
    }

    async fn summary(&self, since: u64, by: GroupBy) -> R<Vec<Summary>> {
        self.aggregate(since, 0, by).await
    }

    async fn series(&self, since: u64, bucket_micros: u64, by: GroupBy) -> R<Vec<Summary>> {
        self.aggregate(since, bucket_micros.max(1), by).await
    }

    async fn count(&self) -> R<u64> {
        let c = self.conn().await?;
        let r = c.query_one("SELECT COUNT(*) FROM usage", &[]).await.map_err(pe)?;
        Ok(u(r.get(0)))
    }

    async fn prune_usage(&self, before_micros: u64) -> R<usize> {
        let mut total = 0;
        loop {
            let c = self.conn().await?;
            let deleted = c
                .execute("DELETE FROM usage WHERE id IN (SELECT id FROM usage WHERE ts_unix_micros < $1 LIMIT $2)", &[&n(before_micros), &(PRUNE_CHUNK as i64)])
                .await
                .map_err(pe)? as usize;
            total += deleted;
            if deleted < PRUNE_CHUNK {
                return Ok(total);
            }
        }
    }

    async fn issue_key(&self, new: NewKey) -> R<(KeyRow, String)> {
        let external = new.plaintext.is_some();
        let key = new.plaintext.clone().unwrap_or_else(keys::generate_key);
        let row = KeyRow {
            id: rand::random::<u64>() >> 1,
            tenant: new.tenant,
            name: new.name,
            allowed_models: new.allowed_models,
            allowed_tools: new.allowed_tools,
            external,
            created_unix_micros: keys::now_micros(),
            revoked_unix_micros: None,
            expires_unix_secs: keys::expiry(new.expires_in_secs),
            token_limit: keys::limit(new.token_limit),
            call_limit: keys::limit(new.call_limit),
            labels: new.labels,
        };
        let c = self.conn().await?;
        let inserted = c
            .execute(
                "INSERT INTO api_keys (id, hash, tenant, name, allowed_models, allowed_tools, external, created_unix_micros, revoked_unix_micros,
                                       expires_unix_secs, token_limit, call_limit, labels)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, $10, $11, $12)",
                &[
                    &n(row.id),
                    &keys::hash_key(&key).to_vec(),
                    &row.tenant,
                    &row.name,
                    &row.allowed_models.join(","),
                    &row.allowed_tools.join(","),
                    &external,
                    &n(row.created_unix_micros),
                    &row.expires_unix_secs.map(n),
                    &row.token_limit.map(n),
                    &row.call_limit.map(n),
                    &keys::labels_json(&row.labels),
                ],
            )
            .await;
        match inserted {
            Ok(_) => Ok((row, key)),
            Err(err) if err.code() == Some(&SqlState::UNIQUE_VIOLATION) => Err(StoreError::Conflict(format!("store: {err}"))),
            Err(err) => Err(pe(err)),
        }
    }

    async fn update_key(&self, id: u64, patch: KeyPatch) -> R<Option<KeyRow>> {
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        let current = tx
            .query_opt(&format!("SELECT {KEY_COLUMNS} FROM api_keys WHERE id = $1 AND revoked_unix_micros IS NULL FOR UPDATE"), &[&n(id)])
            .await
            .map_err(pe)?;
        let Some(current) = current else { return Ok(None) };
        let next = keys::patched(key_row(&current), &patch);
        tx.execute(
            "UPDATE api_keys SET tenant = $2, name = $3, allowed_models = $4, allowed_tools = $5, expires_unix_secs = $6, token_limit = $7, call_limit = $8, labels = $9 WHERE id = $1",
            &[
                &n(id),
                &next.tenant,
                &next.name,
                &next.allowed_models.join(","),
                &next.allowed_tools.join(","),
                &next.expires_unix_secs.map(n),
                &next.token_limit.map(n),
                &next.call_limit.map(n),
                &keys::labels_json(&next.labels),
            ],
        )
        .await
        .map_err(pe)?;
        tx.commit().await.map_err(pe)?;
        Ok(Some(next))
    }

    async fn revoke_key(&self, id: u64) -> R<bool> {
        let c = self.conn().await?;
        let changed = c
            .execute("UPDATE api_keys SET revoked_unix_micros = $1 WHERE id = $2 AND revoked_unix_micros IS NULL", &[&n(keys::now_micros()), &n(id)])
            .await
            .map_err(pe)?;
        Ok(changed > 0)
    }

    async fn expire_keys(&self, now_unix_secs: u64) -> R<usize> {
        let c = self.conn().await?;
        c.execute(
            "UPDATE api_keys SET revoked_unix_micros = $1 WHERE revoked_unix_micros IS NULL AND expires_unix_secs IS NOT NULL AND expires_unix_secs <= $2",
            &[&n(now_unix_secs * 1_000_000), &n(now_unix_secs)],
        )
        .await
        .map(|changed| changed as usize)
        .map_err(pe)
    }

    async fn list_keys(&self) -> R<Vec<KeyRow>> {
        let c = self.conn().await?;
        let rows = c.query(&format!("SELECT {KEY_COLUMNS} FROM api_keys ORDER BY created_unix_micros DESC, id"), &[]).await.map_err(pe)?;
        Ok(rows.iter().map(key_row).collect())
    }

    async fn key_version(&self) -> R<u64> {
        let c = self.conn().await?;
        let row = c.query_opt("SELECT value FROM meta WHERE key = 'key_version'", &[]).await.map_err(pe)?;
        Ok(row.map_or(1, |r| u(r.get(0))))
    }

    async fn key_snapshot(&self, version: u64) -> R<KeySnapshot> {
        snapshot(&self.conn().await?, version).await
    }

    async fn next_key_snapshot(&self) -> R<KeySnapshot> {
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        let row = tx
            .query_one("INSERT INTO meta (key, value) VALUES ('key_version', 2) ON CONFLICT (key) DO UPDATE SET value = meta.value + 1 RETURNING value", &[])
            .await
            .map_err(pe)?;
        let snap = snapshot(&tx, u(row.get(0))).await?;
        tx.commit().await.map_err(pe)?;
        Ok(snap)
    }

    async fn sync_spend(&self, syncs: Vec<SpendSync>, now_micros: u64) -> R<Vec<Option<Synced>>> {
        let thresholds = self.events.as_ref().map(|e| e.thresholds.as_slice()).unwrap_or(&[]);
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        // Rows are locked in one global order, policies before counters and
        // each sorted, so two replicas' batches wait for each other instead
        // of deadlocking.
        let policies: BTreeMap<&str, (&str, &Shape)> = syncs
            .iter()
            .filter(|s| budget::window_end(&s.window, now_micros).is_some())
            .filter_map(|s| s.shape.as_ref().filter(|sh| sh.limit > 0 && !sh.unit.is_empty()).map(|sh| (s.policy.as_str(), (s.window.as_str(), sh))))
            .collect();
        for (policy, (window, shape)) in &policies {
            upsert_policy(&tx, policy, window, shape, now_micros).await?;
        }
        let mut order: Vec<usize> = (0..syncs.len()).collect();
        order.sort_by(|a, b| (&syncs[*a].policy, &syncs[*a].subject).cmp(&(&syncs[*b].policy, &syncs[*b].subject)));
        let mut out: Vec<Option<Synced>> = vec![None; syncs.len()];
        for i in order {
            let s = &syncs[i];
            let Some(end) = budget::window_end(&s.window, now_micros) else { continue };
            let subject_limit = s.shape.as_ref().map_or(0, |sh| if sh.subject_limit > 0 { sh.subject_limit } else { sh.limit });
            let row = tx
                .query_one(
                    "INSERT INTO spend (policy, subject, window_end_unix_micros, spent, subject_limit) VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (policy, subject, window_end_unix_micros) DO UPDATE SET spent = spend.spent + $4,
                         subject_limit = CASE WHEN $5 > 0 THEN $5 ELSE spend.subject_limit END
                     RETURNING spent, subject_limit, alerted",
                    &[&s.policy, &s.subject, &n(end), &n(s.delta), &n(subject_limit)],
                )
                .await
                .map_err(pe)?;
            let (total, limit, alerted) = (u(row.get(0)), u(row.get(1)), u(row.get(2)) as u32);
            let crossed = budget::crossings(total, limit, alerted, thresholds);
            let synced = Synced { spent_total: total, window_end_unix_micros: end, crossed };
            if let Some(top) = synced.crossed.last() {
                tx.execute(
                    "UPDATE spend SET alerted = $4 WHERE policy = $1 AND subject = $2 AND window_end_unix_micros = $3",
                    &[&s.policy, &s.subject, &n(end), &i64::from(top.threshold_pct)],
                )
                .await
                .map_err(pe)?;
                let key = match events::subject_key(&s.subject) {
                    Some(w) => tx.query_opt(&format!("SELECT {KEY_COLUMNS} FROM api_keys WHERE id = $1"), &[&n(w.key_id)]).await.map_err(pe)?.as_ref().map(key_row),
                    None => None,
                };
                for event in threshold_events(s, &synced, key.as_ref(), now_micros) {
                    enqueue(&tx, &event, now_micros).await?;
                }
            }
            out[i] = Some(synced);
        }
        tx.commit().await.map_err(pe)?;
        Ok(out)
    }

    async fn declare(&self, policies: Vec<Declared>, now_micros: u64) -> R<usize> {
        let c = self.conn().await?;
        let mut valid: Vec<&Declared> = policies.iter().filter(|d| d.shape.limit > 0 && !d.shape.unit.is_empty() && budget::window_end(&d.window, now_micros).is_some()).collect();
        valid.sort_by(|a, b| a.policy.cmp(&b.policy));
        for d in &valid {
            upsert_policy(&c, &d.policy, &d.window, &d.shape, now_micros).await?;
        }
        Ok(valid.len())
    }

    async fn limits(&self, now_micros: u64) -> R<Vec<PolicyLimits>> {
        let c = self.conn().await?;
        let rows = c
            .query(
                "SELECT policy, limit_units, unit, \"window\", per, fail_open, updated_unix_micros FROM policies WHERE updated_unix_micros >= $1 ORDER BY policy",
                &[&n(now_micros.saturating_sub(budget::POLICY_FRESH_MICROS))],
            )
            .await
            .map_err(pe)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let window: String = r.get(3);
            let Some(end) = budget::window_end(&window, now_micros) else { continue };
            let (policy, limit): (String, u64) = (r.get(0), u(r.get(1)));
            let subjects = c
                .query("SELECT subject, spent, subject_limit FROM spend WHERE policy = $1 AND window_end_unix_micros = $2 ORDER BY spent DESC, subject", &[&policy, &n(end)])
                .await
                .map_err(pe)?
                .iter()
                .map(|s| {
                    let (spent, stored) = (u(s.get(1)), u(s.get(2)));
                    let limit = if stored > 0 { stored } else { limit };
                    SubjectSpend { subject: s.get(0), limit, spent, remaining: limit as i64 - spent as i64 }
                })
                .collect();
            out.push(PolicyLimits { policy, limit, unit: r.get(2), window, per: r.get(4), fail_open: r.get(5), window_end_unix_micros: end, updated_unix_micros: u(r.get(6)), subjects });
        }
        Ok(out)
    }

    async fn prune_spend(&self, now_micros: u64) -> R<usize> {
        let c = self.conn().await?;
        c.execute("DELETE FROM spend WHERE window_end_unix_micros < $1", &[&n(now_micros)]).await.map(|d| d as usize).map_err(pe)
    }

    async fn due_events(&self, now_micros: u64, limit: usize) -> R<Vec<Pending>> {
        let c = self.conn().await?;
        let rows = c
            .query(
                "UPDATE outbox SET next_attempt_unix_micros = $3
                 WHERE id IN (SELECT id FROM outbox WHERE next_attempt_unix_micros <= $1 ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED)
                 RETURNING id, body, attempts",
                &[&n(now_micros), &(limit as i64), &n(now_micros + events::CLAIM_LEASE_MICROS)],
            )
            .await
            .map_err(pe)?;
        let mut out: Vec<Pending> = rows
            .iter()
            .map(|r| {
                let id: i64 = r.get(0);
                Pending { id, body: events::with_id(r.get(1), id), attempts: u(r.get(2)) as u32 }
            })
            .collect();
        out.sort_by_key(|p| p.id);
        Ok(out)
    }

    async fn event_delivered(&self, id: i64) -> R<()> {
        let c = self.conn().await?;
        c.execute("DELETE FROM outbox WHERE id = $1", &[&id]).await.map(drop).map_err(pe)
    }

    async fn event_failed(&self, id: i64, attempts: u32, now_micros: u64) -> R<bool> {
        let c = self.conn().await?;
        let attempts = attempts + 1;
        if attempts >= events::MAX_ATTEMPTS {
            c.execute("DELETE FROM outbox WHERE id = $1", &[&id]).await.map_err(pe)?;
            return Ok(true);
        }
        let next = now_micros + events::backoff_secs(attempts) * 1_000_000;
        c.execute("UPDATE outbox SET attempts = $2, next_attempt_unix_micros = $3 WHERE id = $1", &[&id, &i64::from(attempts), &n(next)]).await.map_err(pe)?;
        Ok(false)
    }

    async fn events_pending(&self) -> R<u64> {
        let c = self.conn().await?;
        let r = c.query_one("SELECT COUNT(*) FROM outbox", &[]).await.map_err(pe)?;
        Ok(u(r.get(0)))
    }

    async fn ping(&self) -> R<()> {
        self.conn().await?.batch_execute("SELECT 1").await.map_err(pe)
    }
}

impl Postgres {
    async fn aggregate(&self, since: u64, bucket_micros: u64, by: GroupBy) -> R<Vec<Summary>> {
        let c = self.conn().await?;
        let rows = c.query(&aggregate_sql("$1", bucket_micros, by), &[&n(since)]).await.map_err(pe)?;
        let mut out: Vec<Summary> = rows.iter().map(|r| summary_from(|i| u(r.get::<_, Option<i64>>(i).unwrap_or(0)), |i| r.get(i))).collect();
        if by.columns().1 {
            label_summaries(&mut out, &labels_by_id(&c).await?);
        }
        Ok(out)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// `n` stores on one new schema of the Postgres named by
    /// `LEDGER_TEST_POSTGRES_URL` (e.g. `postgres://postgres:pw@localhost:5432/postgres`):
    /// `n` replicas sharing a database, apart from every other test. The
    /// schema is dropped with this.
    pub struct TestDb {
        pub stores: Vec<Postgres>,
        url: String,
        schema: String,
    }

    pub async fn shared(count: usize, events: Option<EventConfig>) -> TestDb {
        let url = std::env::var("LEDGER_TEST_POSTGRES_URL").expect("LEDGER_TEST_POSTGRES_URL names the Postgres these tests use");
        let schema = format!("t{:016x}", rand::random::<u64>());
        let mut cfg: tokio_postgres::Config = url.parse().unwrap();
        let (client, conn) = cfg.connect(NoTls).await.unwrap();
        tokio::spawn(conn);
        client.batch_execute(&format!("CREATE SCHEMA {schema}")).await.unwrap();
        cfg.options(format!("-c search_path={schema}"));
        let mut stores = Vec::new();
        for _ in 0..count {
            stores.push(Postgres::with_manager(manager(&cfg, NoTls), events.clone()).await.unwrap());
        }
        TestDb { stores, url, schema }
    }

    impl Drop for TestDb {
        /// On a thread of its own: the test's runtime may be shutting down.
        fn drop(&mut self) {
            self.stores.clear();
            let (url, schema) = (self.url.clone(), self.schema.clone());
            let dropped = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                rt.block_on(async {
                    let (client, conn) = url.parse::<tokio_postgres::Config>()?.connect(NoTls).await?;
                    tokio::spawn(conn);
                    client.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).await
                })
                .map_err(std::io::Error::other)
            })
            .join();
            if !matches!(dropped, Ok(Ok(()))) {
                eprintln!("test schema {} was not dropped: {dropped:?}", self.schema);
            }
        }
    }
}
