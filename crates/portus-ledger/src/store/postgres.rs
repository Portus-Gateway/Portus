//! The store for two or more replicas: Postgres. Budget counters are one
//! row per (policy, subject, window), added to by one atomic upsert, so every
//! replica adds to the same total and a threshold is reported once. The key
//! snapshot version is one row too, advanced atomically, so a version names
//! one snapshot whichever replica built it.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use deadpool_postgres::tokio_postgres::error::SqlState;
use deadpool_postgres::tokio_postgres;
use deadpool_postgres::{GenericClient, Manager, Object, Pool};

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
/// Under the data plane's 2 s call deadline, so a call the data plane has
/// given up on fails here instead of committing later.
const POOL_WAIT: Duration = Duration::from_secs(1);
const _: () = assert!(POOL_WAIT.as_millis() < 2_000, "the data plane gives up on a ledger call after 2 s (RPC_DEADLINE)");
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
ALTER TABLE usage ADD COLUMN IF NOT EXISTS actors TEXT NOT NULL DEFAULT '';
ALTER TABLE usage ADD COLUMN IF NOT EXISTS issuer TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS usage_ts ON usage (ts_unix_micros);
CREATE INDEX IF NOT EXISTS usage_key_ts ON usage (key_id, ts_unix_micros);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS usage_batches (node TEXT NOT NULL, batch_id TEXT NOT NULL, stored_unix_micros BIGINT NOT NULL, PRIMARY KEY (node, batch_id));
CREATE INDEX IF NOT EXISTS usage_batches_stored ON usage_batches (stored_unix_micros);
CREATE TABLE IF NOT EXISTS spend_syncs (node TEXT NOT NULL, sync_id TEXT NOT NULL, stored_unix_micros BIGINT NOT NULL, PRIMARY KEY (node, sync_id));
CREATE INDEX IF NOT EXISTS spend_syncs_stored ON spend_syncs (stored_unix_micros);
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

/// Usage reads (export, summary, series) holding a connection at once. They
/// can scan for seconds; capping them leaves the rest of the pool to syncs,
/// ingest, keys and readiness however many reads arrive.
const USAGE_READS: usize = 4;

/// Usage writes holding a connection at once. They take turns on one lock
/// (ordered ids), so more would only hold connections while waiting; the
/// pool's other connections stay for syncs, keys and readiness.
const USAGE_WRITES: usize = 4;

pub struct Postgres {
    pool: Pool,
    usage_reads: tokio::sync::Semaphore,
    usage_writes: tokio::sync::Semaphore,
    /// Set when a webhook is configured: which crossings and refusals
    /// become outbox events.
    events: Option<EventConfig>,
}

pub use portus_pg::Transport;

impl Postgres {
    /// Connect to `url` (`postgres://user@host:5432/db`) with `password`,
    /// and create the tables.
    pub async fn connect(url: &str, password: &str, transport: Transport, events: Option<EventConfig>) -> R<Self> {
        let names = portus_pg::Names {
            url_env: "LEDGER_POSTGRES_URL",
            password_value: "aiGateway.ledger.storage.postgres.passwordSecret",
            ca_value: "aiGateway.ledger.storage.postgres.tls.caSecret",
        };
        let manager = portus_pg::managers(url, password, transport, STATEMENT_TIMEOUT, POOL_WAIT, &names, 1).map_err(failed)?.pop().ok_or_else(|| failed("no connection manager"))?;
        Self::with_manager(manager, events).await
    }

    async fn with_manager(manager: Manager, events: Option<EventConfig>) -> R<Self> {
        let pool = portus_pg::pool(manager, POOL_SIZE, POOL_WAIT).map_err(failed)?;
        let store = Self { pool, usage_reads: tokio::sync::Semaphore::new(USAGE_READS), usage_writes: tokio::sync::Semaphore::new(USAGE_WRITES), events };
        store.conn().await?.batch_execute(SCHEMA).await.map_err(pe)?;
        keys::log_list_rewrites(&store.migrate_empty_lists().await?);
        Ok(store)
    }

    /// The one-time list rewrites ([`keys::LIST_MIGRATIONS`]). Claims,
    /// rewrites and the version bump share one transaction, so of replicas
    /// starting together exactly one claims (the others wait on the marker
    /// rows, then find them) and rewrites. How many keys each rewrote.
    async fn migrate_empty_lists(&self) -> R<Vec<(&'static keys::ListMigration, u64)>> {
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        let mut rewritten = Vec::new();
        for m in &keys::LIST_MIGRATIONS {
            if tx.execute(m.claim, &[]).await.map_err(pe)? == 1 {
                rewritten.push((m, tx.execute(m.rewrite, &[]).await.map_err(pe)?));
            }
        }
        if rewritten.iter().any(|(_, n)| *n > 0) {
            bump_key_version(&tx).await?;
        }
        tx.commit().await.map_err(pe)?;
        Ok(rewritten)
    }

    async fn conn(&self) -> R<Object> {
        self.pool.get().await.map_err(pe)
    }

    /// A connection for a usage read, one of at most [`USAGE_READS`].
    async fn usage_conn(&self) -> R<(tokio::sync::SemaphorePermit<'_>, Object)> {
        self.capped(&self.usage_reads, "usage reads", USAGE_READS).await
    }

    /// A connection from the pool's share for `what` (at most `cap` at once);
    /// waits up to [`POOL_WAIT`] for a turn, then reports the store busy.
    async fn capped<'s>(&'s self, share: &'s tokio::sync::Semaphore, what: &str, cap: usize) -> R<(tokio::sync::SemaphorePermit<'s>, Object)> {
        let permit = tokio::time::timeout(POOL_WAIT, share.acquire())
            .await
            .map_err(|_| StoreError::Unavailable(format!("store: {cap} {what} are running and none finished within {} s; retry shortly", POOL_WAIT.as_secs())))?
            .map_err(failed)?;
        Ok((permit, self.conn().await?))
    }
}

/// Tables `migrate` copies from SQLite, with their columns; the booleans
/// SQLite keeps as integers are named apart. Everything a running ledger
/// needs: keys (by hash, so issued keys keep working), budget policies and
/// spend, usage, and undelivered events.
const MIGRATED: [(&str, &str, &[&str]); 5] = [
    ("api_keys", "id, hash, tenant, name, allowed_models, allowed_tools, external, created_unix_micros, revoked_unix_micros, expires_unix_secs, token_limit, call_limit, labels", &["external"]),
    ("policies", "policy, limit_units, unit, \"window\", per, fail_open, updated_unix_micros", &["fail_open"]),
    ("spend", "policy, subject, window_end_unix_micros, spent, subject_limit, alerted", &[]),
    (
        "usage",
        "id, node, ts_unix_micros, duration_micros, status, dialect, stream, provider, route_host, requested_model, served_model, has_usage, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, request_bytes, response_bytes, key_id, request_id, refusal, tenant, subject, rule, client_request_id, first_byte_micros, on_behalf_of, upstream_client, actors, issuer",
        &["stream", "has_usage"],
    ),
    ("outbox", "id, created_unix_micros, body, attempts, next_attempt_unix_micros", &[]),
];
/// Rows read from SQLite and sent to Postgres at a time.
const MIGRATE_CHUNK: usize = 500;

impl Postgres {
    /// Copy a SQLite ledger into this (empty) database, in one transaction:
    /// a failure leaves Postgres as it was. Returns the rows copied per table.
    /// The key version moves past both stores' so data planes take the new
    /// snapshot.
    pub async fn migrate_from_sqlite(&self, path: &std::path::Path) -> R<Vec<(&'static str, u64)>> {
        use rusqlite::OptionalExtension as _;
        // Read-only: the source stays as it was whatever happens here.
        let src = rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(failed)?;
        for (table, columns, _) in MIGRATED {
            let has: Vec<String> = src
                .prepare("SELECT name FROM pragma_table_info(?1)")
                .and_then(|mut q| q.query_map([table], |r| r.get(0))?.collect())
                .map_err(failed)?;
            if let Some(missing) = columns.split(", ").map(|c| c.trim_matches('"')).find(|c| !has.iter().any(|h| h == c)) {
                return Err(failed(format!(
                    "migrate: {} predates this ledger ({table}.{missing} is missing); start the ledger once on it with this version (that brings the file up to date), stop it, then migrate",
                    path.display()
                )));
            }
        }
        // An empty allow list meant "any" before its migration's release; a
        // file no such ledger has opened still holds those lists, which would
        // grant nothing here.
        for m in &keys::LIST_MIGRATIONS {
            let claimed = src.query_row("SELECT 1 FROM meta WHERE key = ?1", [m.marker], |_| Ok(())).optional().map_err(failed)?.is_some();
            if !claimed {
                return Err(failed(format!(
                    "migrate: {} has not had the {} rewrite of empty {} (its keys with none would lose every entry); start the ledger once on it with this version (that brings the file up to date), stop it, then migrate",
                    path.display(),
                    m.since,
                    m.list
                )));
            }
        }
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        for (table, _, _) in MIGRATED {
            if tx.query_opt(&format!("SELECT 1 FROM {table} LIMIT 1"), &[]).await.map_err(pe)?.is_some() {
                return Err(failed(format!("the Postgres database already holds ledger data ({table} is not empty); migrate into an empty database")));
            }
        }
        let mut copied = Vec::new();
        for (table, columns, booleans) in MIGRATED {
            let names: Vec<&str> = columns.split(", ").collect();
            let mut after = i64::MIN;
            let mut total = 0u64;
            loop {
                let (rowids, rows) = read_chunk(&src, table, columns, after).map_err(failed)?;
                let Some(&last) = rowids.last() else { break };
                after = last;
                let params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = rows
                    .into_iter()
                    .flat_map(|row| row.into_iter().zip(&names).map(|(v, name)| pg_value(v, booleans.contains(name))).collect::<Vec<_>>())
                    .collect::<Result<_, _>>()?;
                let placeholders: Vec<String> = (0..rowids.len()).map(|r| format!("({})", (1..=names.len()).map(|i| format!("${}", r * names.len() + i)).collect::<Vec<_>>().join(", "))).collect();
                let sql = format!("INSERT INTO {table} ({columns}) VALUES {}", placeholders.join(", "));
                let refs: Vec<Param> = params.iter().map(|p| p.as_ref() as Param).collect();
                tx.execute(&sql, &refs).await.map_err(pe)?;
                total += rowids.len() as u64;
            }
            copied.push((table, total));
        }
        for table in ["usage", "outbox"] {
            tx.execute(&format!("SELECT setval(pg_get_serial_sequence('{table}', 'id'), COALESCE(MAX(id), 0) + 1, false) FROM {table}"), &[]).await.map_err(pe)?;
        }
        let version: Option<i64> = src.query_row("SELECT value FROM meta WHERE key = 'key_version'", [], |r| r.get(0)).optional().map_err(failed)?;
        tx.execute("INSERT INTO meta (key, value) VALUES ('key_version', $1) ON CONFLICT (key) DO UPDATE SET value = GREATEST(meta.value, EXCLUDED.value)", &[&version.unwrap_or(0)]).await.map_err(pe)?;
        bump_key_version(&tx).await?;
        tx.commit().await.map_err(pe)?;
        Ok(copied)
    }
}

/// Up to [`MIGRATE_CHUNK`] rows of `table` after rowid `after`, in rowid order.
fn read_chunk(src: &rusqlite::Connection, table: &str, columns: &str, after: i64) -> rusqlite::Result<(Vec<i64>, Vec<Vec<rusqlite::types::Value>>)> {
    let width = columns.split(", ").count();
    let mut stmt = src.prepare(&format!("SELECT rowid, {} FROM {table} WHERE rowid > ?1 ORDER BY rowid LIMIT {MIGRATE_CHUNK}", columns.replace('"', "")))?;
    let mut rowids = Vec::new();
    let mut rows = Vec::new();
    let mut q = stmt.query([after])?;
    while let Some(r) = q.next()? {
        rowids.push(r.get(0)?);
        rows.push((1..=width).map(|i| r.get::<_, rusqlite::types::Value>(i)).collect::<Result<_, _>>()?);
    }
    Ok((rowids, rows))
}

/// A SQLite value as the Postgres column wants it.
fn pg_value(v: rusqlite::types::Value, boolean: bool) -> R<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> {
    use rusqlite::types::Value;
    Ok(match v {
        Value::Integer(i) if boolean => Box::new(i != 0),
        Value::Integer(i) => Box::new(i),
        Value::Null => Box::new(None::<i64>),
        Value::Text(t) => Box::new(t),
        Value::Blob(b) => Box::new(b),
        Value::Real(r) => return Err(failed(format!("migrate: a REAL value ({r}) where the ledger stores none"))),
    })
}

/// A Postgres or pool error with its causes; `Unavailable` when a retry may help.
fn pe(err: impl std::error::Error + 'static) -> StoreError {
    let out = format!("store: {}", portus_pg::describe(&err));
    if portus_pg::is_unavailable(&err) { StoreError::Unavailable(out) } else { StoreError::Failed(out) }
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

/// See [`Store::key_version`]: max(last + 1, now in µs), in the caller's transaction.
async fn bump_key_version(c: &impl GenericClient) -> R<u64> {
    let row = c
        .query_one(
            "INSERT INTO meta (key, value) VALUES ('key_version', $1) ON CONFLICT (key) DO UPDATE SET value = GREATEST(meta.value + 1, EXCLUDED.value) RETURNING value",
            &[&n(keys::now_micros())],
        )
        .await
        .map_err(pe)?;
    Ok(u(row.get(0)))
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
    Ok(KeySnapshot { version, keys })
}

/// How often a policy row is rewritten while its shape stays the same, so
/// `/v1/limits` still sees it as held (it drops policies after ten minutes).
const POLICY_TOUCH: u64 = 60_000_000;

/// The policies whose stored row differs from what the batch says, or has
/// not been touched for [`POLICY_TOUCH`]. A plain read, no lock: every
/// replica's syncs for one policy would otherwise queue on its row.
async fn policies_to_write<'a>(c: &impl GenericClient, policies: &BTreeMap<&'a str, (&'a str, &'a Shape)>, now_micros: u64) -> R<BTreeMap<&'a str, (&'a str, &'a Shape)>> {
    if policies.is_empty() {
        return Ok(BTreeMap::new());
    }
    let names: Vec<&str> = policies.keys().copied().collect();
    let rows = c
        .query("SELECT policy, limit_units, unit, \"window\", per, fail_open, updated_unix_micros FROM policies WHERE policy = ANY($1)", &[&names])
        .await
        .map_err(pe)?;
    let stored: std::collections::HashMap<String, (u64, String, String, String, bool, u64)> =
        rows.iter().map(|r| (r.get(0), (u(r.get(1)), r.get(2), r.get(3), r.get(4), r.get(5), u(r.get(6))))).collect();
    Ok(policies
        .iter()
        .filter(|(policy, (window, s))| match stored.get(**policy) {
            Some((limit, unit, w, per, fail_open, updated)) => {
                (*limit, unit.as_str(), w.as_str(), per.as_str(), *fail_open) != (s.limit, s.unit.as_str(), window.to_ascii_uppercase().as_str(), s.per.as_str(), s.fail_open)
                    || now_micros.saturating_sub(*updated) >= POLICY_TOUCH
            }
            None => true,
        })
        .map(|(p, v)| (*p, *v))
        .collect())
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
    async fn forget_batches(&self, before_micros: u64) -> R<usize> {
        let c = self.conn().await?;
        let before = before_micros.min(i64::MAX as u64) as i64;
        let usage = c.execute("DELETE FROM usage_batches WHERE stored_unix_micros < $1", &[&before]).await.map_err(pe)?;
        let syncs = c.execute("DELETE FROM spend_syncs WHERE stored_unix_micros < $1", &[&before]).await.map_err(pe)?;
        Ok((usage + syncs) as usize)
    }

    async fn insert_report(&self, node: String, batch_id: String, records: Vec<UsageRecord>) -> R<usize> {
        if records.is_empty() {
            return Ok(0);
        }
        let (_turn, mut c) = self.capped(&self.usage_writes, "usage writes", USAGE_WRITES).await?;
        let tx = c.transaction().await.map_err(pe)?;
        if !batch_id.is_empty()
            && tx
                .execute("INSERT INTO usage_batches (node, batch_id, stored_unix_micros) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", &[&node, &batch_id, &n(keys::now_micros())])
                .await
                .map_err(pe)?
                == 0
        {
            return Ok(0);
        }
        tx.batch_execute(USAGE_INSERT_LOCK).await.map_err(pe)?;
        let stmt = tx
            .prepare_cached(
                "INSERT INTO usage (node, ts_unix_micros, duration_micros, status, dialect, stream, provider, route_host,
                 requested_model, served_model, has_usage, input_tokens, output_tokens, cache_read_tokens,
                 cache_creation_tokens, request_bytes, response_bytes, key_id, request_id, refusal, tenant, subject,
                 rule, client_request_id, first_byte_micros, on_behalf_of, upstream_client, actors, issuer)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29)",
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
            let actors = super::actors_column(&r.actors);
            let tx = &tx;
            let stmt = &stmt;
            let node = &node;
            async move {
                let p: [Param; 29] = [
                    node, &ts, &duration, &status, &r.dialect, &r.stream, &r.provider, &r.route_host, &r.requested_model, &r.served_model, &r.has_usage, &input, &output, &cache_read,
                    &cache_creation, &req_b, &resp_b, &key, &rid, &r.refusal, &r.tenant, &r.subject, &r.rule, &r.client_request_id, &first, &r.on_behalf_of, &r.upstream_client, &actors, &r.issuer,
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
        let (_turn, c) = self.usage_conn().await?;
        let sql = export_sql(after_id.is_some(), &|i| format!("${i}"));
        let from = after_id.unwrap_or(n(since));
        let labels = labels_by_id(&c).await?;
        let rows = c.query(&sql, &[&from, &(limit as i64)]).await.map_err(pe)?;
        rows.iter()
            .map(|r| {
                let key_id = u(r.get(18));
                let actors = super::actors_from_column(r.get(28)).map_err(|e| failed(format!("usage row {}: actors column is not a JSON list: {e}", r.get::<_, i64>(0))))?;
                Ok(Row {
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
                    actors,
                    issuer: r.get(29),
                    key_labels: labels.get(&key_id).cloned().unwrap_or_default(),
                })
            })
            .collect()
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
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        let inserted = tx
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
            Ok(_) => {}
            Err(err) if err.code() == Some(&SqlState::UNIQUE_VIOLATION) => return Err(StoreError::Conflict(format!("store: {err}"))),
            Err(err) => return Err(pe(err)),
        }
        bump_key_version(&tx).await?;
        tx.commit().await.map_err(pe)?;
        Ok((row, key))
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
        bump_key_version(&tx).await?;
        tx.commit().await.map_err(pe)?;
        Ok(Some(next))
    }

    async fn revoke_key(&self, id: u64) -> R<bool> {
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        let changed = tx
            .execute("UPDATE api_keys SET revoked_unix_micros = $1 WHERE id = $2 AND revoked_unix_micros IS NULL", &[&n(keys::now_micros()), &n(id)])
            .await
            .map_err(pe)?;
        if changed > 0 {
            bump_key_version(&tx).await?;
        }
        tx.commit().await.map_err(pe)?;
        Ok(changed > 0)
    }

    async fn expire_keys(&self, now_unix_secs: u64) -> R<usize> {
        let mut c = self.conn().await?;
        let tx = c.transaction().await.map_err(pe)?;
        let changed = tx
            .execute(
                "UPDATE api_keys SET revoked_unix_micros = $1 WHERE revoked_unix_micros IS NULL AND expires_unix_secs IS NOT NULL AND expires_unix_secs <= $2",
                &[&n(now_unix_secs * 1_000_000), &n(now_unix_secs)],
            )
            .await
            .map_err(pe)?;
        if changed > 0 {
            bump_key_version(&tx).await?;
        }
        tx.commit().await.map_err(pe)?;
        Ok(changed as usize)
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

    async fn sync_spend(&self, once: Option<(String, String)>, syncs: Vec<SpendSync>, now_micros: u64) -> R<Vec<Option<Synced>>> {
        let thresholds = self.events.as_ref().map(|e| e.thresholds.as_slice()).unwrap_or(&[]);
        let mut c = self.conn().await?;
        let policies: BTreeMap<&str, (&str, &Shape)> = syncs
            .iter()
            .filter(|s| budget::window_end(&s.window, now_micros).is_some())
            .filter_map(|s| s.shape.as_ref().filter(|sh| sh.limit > 0 && !sh.unit.is_empty()).map(|sh| (s.policy.as_str(), (s.window.as_str(), sh))))
            .collect();
        let stale = policies_to_write(&c, &policies, now_micros).await?;
        // One counter per (policy, subject, window): a batch naming one twice
        // adds both deltas, and every entry gets the total.
        let mut counters: BTreeMap<(&str, &str, u64), (u64, u64)> = BTreeMap::new();
        for s in &syncs {
            let Some(end) = budget::window_end(&s.window, now_micros) else { continue };
            let subject_limit = s.shape.as_ref().map_or(0, |sh| if sh.subject_limit > 0 { sh.subject_limit } else { sh.limit });
            let e = counters.entry((s.policy.as_str(), s.subject.as_str(), end)).or_default();
            e.0 += s.delta;
            e.1 = e.1.max(subject_limit);
        }
        let tx = c.transaction().await.map_err(pe)?;
        let applied = match &once {
            Some((node, id)) => {
                tx.execute("INSERT INTO spend_syncs (node, sync_id, stored_unix_micros) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", &[node, id, &n(keys::now_micros())])
                    .await
                    .map_err(pe)?
                    == 0
            }
            None => false,
        };
        // Policies, then counters, each in sorted order (the BTreeMaps and
        // ORDER BY): two replicas' batches wait for each other, never deadlock.
        for (policy, (window, shape)) in &stale {
            upsert_policy(&tx, policy, window, shape, now_micros).await?;
        }
        let (mut policy, mut subject, mut end, mut delta, mut limit) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for ((p, s, e), (d, l)) in &counters {
            policy.push(*p);
            subject.push(*s);
            end.push(n(*e));
            delta.push(if applied { 0 } else { n(*d) });
            limit.push(n(*l));
        }
        let rows = tx
            .query(
                "INSERT INTO spend (policy, subject, window_end_unix_micros, spent, subject_limit)
                 SELECT * FROM UNNEST($1::text[], $2::text[], $3::bigint[], $4::bigint[], $5::bigint[]) ORDER BY 1, 2, 3
                 ON CONFLICT (policy, subject, window_end_unix_micros) DO UPDATE SET spent = spend.spent + EXCLUDED.spent,
                     subject_limit = CASE WHEN EXCLUDED.subject_limit > 0 THEN EXCLUDED.subject_limit ELSE spend.subject_limit END
                 RETURNING policy, subject, window_end_unix_micros, spent, subject_limit, alerted",
                &[&policy, &subject, &end, &delta, &limit],
            )
            .await
            .map_err(pe)?;
        let mut totals: std::collections::HashMap<(String, String, u64), Synced> = std::collections::HashMap::with_capacity(rows.len());
        for row in &rows {
            let (p, s, e): (String, String, u64) = (row.get(0), row.get(1), u(row.get(2)));
            let (total, limit, alerted) = (u(row.get(3)), u(row.get(4)), u(row.get(5)) as u32);
            let crossed = budget::crossings(total, limit, alerted, thresholds);
            if let Some(top) = crossed.last() {
                tx.execute("UPDATE spend SET alerted = $4 WHERE policy = $1 AND subject = $2 AND window_end_unix_micros = $3", &[&p, &s, &n(e), &i64::from(top.threshold_pct)])
                    .await
                    .map_err(pe)?;
            }
            totals.insert((p, s, e), Synced { spent_total: total, window_end_unix_micros: e, crossed });
        }
        let mut out: Vec<Option<Synced>> = vec![None; syncs.len()];
        let mut reported = std::collections::HashSet::new();
        for (i, s) in syncs.iter().enumerate() {
            let Some(e) = budget::window_end(&s.window, now_micros) else { continue };
            let Some(synced) = totals.get(&(s.policy.clone(), s.subject.clone(), e)) else { continue };
            // A subject named twice in the batch crossed its thresholds once.
            if !synced.crossed.is_empty() && reported.insert((s.policy.as_str(), s.subject.as_str())) {
                let key = match events::subject_key(&s.subject) {
                    Some(w) => tx.query_opt(&format!("SELECT {KEY_COLUMNS} FROM api_keys WHERE id = $1"), &[&n(w.key_id)]).await.map_err(pe)?.as_ref().map(key_row),
                    None => None,
                };
                for event in threshold_events(s, synced, key.as_ref(), now_micros) {
                    enqueue(&tx, &event, now_micros).await?;
                }
            }
            out[i] = Some(synced.clone());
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
    async fn close(&self) -> R<()> {
        self.pool.close();
        Ok(())
    }

}

impl Postgres {
    async fn aggregate(&self, since: u64, bucket_micros: u64, by: GroupBy) -> R<Vec<Summary>> {
        let (_turn, c) = self.usage_conn().await?;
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
    use deadpool_postgres::tokio_postgres::NoTls;

    /// `n` stores on one new schema of the Postgres named by
    /// `LEDGER_TEST_POSTGRES_URL` (e.g. `postgres://postgres:pw@localhost:5432/postgres`):
    /// `n` replicas sharing a database, apart from every other test. The
    /// schema is dropped with this.
    pub struct TestDb {
        pub stores: Vec<Postgres>,
        url: String,
        schema: String,
    }

    impl TestDb {
        fn config(&self) -> tokio_postgres::Config {
            let mut cfg: tokio_postgres::Config = self.url.parse().unwrap();
            cfg.options(format!("-c search_path={}", self.schema));
            cfg
        }

        /// `count` more stores on this schema, opened at once: replicas starting together.
        pub async fn open_together(&self, count: usize) -> Vec<Postgres> {
            let cfg = self.config();
            futures::future::join_all((0..count).map(|_| Postgres::with_manager(portus_pg::plaintext_manager(&cfg), None))).await.into_iter().map(Result::unwrap).collect()
        }

        /// Run `sql` on this schema, as an operator or an older ledger would.
        pub async fn execute(&self, sql: &str) {
            let (client, conn) = self.config().connect(NoTls).await.unwrap();
            tokio::spawn(conn);
            client.batch_execute(sql).await.unwrap();
        }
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
            stores.push(Postgres::with_manager(portus_pg::plaintext_manager(&cfg), events.clone()).await.unwrap());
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
