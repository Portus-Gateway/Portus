//! The ledger's state: usage rows, API keys, budget counters, declared
//! policies and the event outbox. One replica keeps it in SQLite
//! ([`Sqlite`]); two or more share it in Postgres ([`postgres::Postgres`]).
//!
//! Every batch a data plane reports lands in one transaction. Reads (export,
//! summary, series, limits) run on connections of their own, so a long scan
//! never holds up budget syncs or usage writes.

pub mod postgres;

use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use portus_types::proto::portus::ledger::v1::{KeySnapshot, UsageRecord};

use crate::budget::{self, Declared, PolicyLimits, SpendSync, Synced};
use crate::events::{self, EventConfig, Pending};
use crate::keys::{self, KeyPatch, KeyRow, Labels, NewKey};

pub type R<T> = Result<T, StoreError>;

/// Why a store call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// A row with the same unique value exists (an imported key's plaintext).
    Conflict(String),
    /// No connection within its bound, the database unreachable, or a
    /// statement timed out: a retry may work.
    Unavailable(String),
    Failed(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(m) | Self::Unavailable(m) | Self::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for StoreError {}

fn failed(err: impl std::fmt::Display) -> StoreError {
    StoreError::Failed(format!("store: {err}"))
}

/// Usage rows deleted per statement by [`Store::prune_usage`], so a large
/// cleanup never holds the writer for long.
pub const PRUNE_CHUNK: usize = 10_000;

/// Where the ledger keeps its state. Every method behaves the same on every
/// backend, however many replicas share it.
#[async_trait]
pub trait Store: Send + Sync {
    /// Append a batch atomically; how many rows were written.
    async fn insert_batch(&self, node: String, records: Vec<UsageRecord>) -> R<usize>;
    /// Rows oldest first, at most `limit`: with `after_id`, the rows stored
    /// after that row id (a cursor that never repeats or skips a row);
    /// otherwise rows with `ts_unix_micros >= since`.
    async fn export(&self, since: u64, after_id: Option<i64>, limit: usize) -> R<Vec<Row>>;
    /// Totals since `since` (unix µs), grouped by `by`.
    async fn summary(&self, since: u64, by: GroupBy) -> R<Vec<Summary>>;
    /// Totals per `bucket_micros`-wide time bucket since `since`, grouped by
    /// `by` within each bucket. Buckets are aligned to the epoch.
    async fn series(&self, since: u64, bucket_micros: u64, by: GroupBy) -> R<Vec<Summary>>;
    /// Rows stored, for `/metrics`.
    async fn count(&self) -> R<u64>;
    /// Delete usage rows older than `before_micros`, [`PRUNE_CHUNK`] at a
    /// time; how many.
    async fn prune_usage(&self, before_micros: u64) -> R<usize>;

    /// Store a key (generated when `plaintext` is None). Returns the row and
    /// the plaintext, the only time it is available.
    async fn issue_key(&self, new: NewKey) -> R<(KeyRow, String)>;
    /// `None` when there is no live key with that id.
    async fn update_key(&self, id: u64, patch: KeyPatch) -> R<Option<KeyRow>>;
    /// Whether a live key was found.
    async fn revoke_key(&self, id: u64) -> R<bool>;
    /// Revoke every live key whose expiry has passed; how many.
    async fn expire_keys(&self, now_unix_secs: u64) -> R<usize>;
    /// Every key, revoked ones included, newest first.
    async fn list_keys(&self) -> R<Vec<KeyRow>>;
    /// The key snapshot version last published. It is stored, so it never
    /// goes backwards across restarts or replicas.
    async fn key_version(&self) -> R<u64>;
    /// The live keys at `version`.
    async fn key_snapshot(&self, version: u64) -> R<KeySnapshot>;
    /// Advance the stored version and build the snapshot at it.
    async fn next_key_snapshot(&self) -> R<KeySnapshot>;

    /// Add each subject's delta to its window's counter and return the new
    /// totals, in order; `None` for an unknown window. With events on, a
    /// threshold a total crossed is queued in the same transaction.
    async fn sync_spend(&self, syncs: Vec<SpendSync>, now_micros: u64) -> R<Vec<Option<Synced>>>;
    /// Policies a data plane holds, before any spend; how many were valid.
    async fn declare(&self, policies: Vec<Declared>, now_micros: u64) -> R<usize>;
    /// Every recently declared or synced policy with the current window's
    /// spend per subject.
    async fn limits(&self, now_micros: u64) -> R<Vec<PolicyLimits>>;
    /// Drop budget windows that ended before `now_micros`.
    async fn prune_spend(&self, now_micros: u64) -> R<usize>;

    /// Claim events due now (see [`events::due`]).
    async fn due_events(&self, now_micros: u64, limit: usize) -> R<Vec<Pending>>;
    async fn event_delivered(&self, id: i64) -> R<()>;
    /// Try again later, or drop the event at the cap; whether it was dropped.
    async fn event_failed(&self, id: i64, attempts: u32, now_micros: u64) -> R<bool>;
    async fn events_pending(&self) -> R<u64>;

    /// Whether the store answers (readiness).
    async fn ping(&self) -> R<()>;
}

/// The outbox events a sync's crossings become.
fn threshold_events(s: &SpendSync, synced: &Synced, key: Option<&KeyRow>, now_micros: u64) -> Vec<serde_json::Value> {
    let user = events::subject_key(&s.subject).and_then(|w| w.user);
    let unit = s.shape.as_ref().map(|x| x.unit.as_str()).unwrap_or("");
    synced
        .crossed
        .iter()
        .map(|c| events::threshold_event(&s.policy, &s.subject, &s.window, synced.window_end_unix_micros, unit, c, key.map(|k| (k, user.as_deref())), now_micros))
        .collect()
}

/// How `/v1/summary` and `/v1/series` group rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    /// Per API key (or OAuth subject id); key 0 is unauthenticated traffic.
    Key,
    /// Per key and the user behind it (`subject`: the on-behalf-of user, the
    /// key's name, or the OAuth subject).
    Subject,
    /// Per key and requested model (MCP: the JSON-RPC method).
    Model,
    /// Per key, method and tool (MCP).
    Tool,
    /// Per tenant.
    Tenant,
    /// Per route host and provider.
    Route,
}

impl GroupBy {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "" | "key" => Some(Self::Key),
            "subject" | "user" => Some(Self::Subject),
            "model" => Some(Self::Model),
            "tool" => Some(Self::Tool),
            "tenant" => Some(Self::Tenant),
            "route" | "provider" => Some(Self::Route),
            _ => None,
        }
    }

    /// (extra grouped columns, whether key_id is a grouping column).
    fn columns(self) -> (&'static [&'static str], bool) {
        match self {
            Self::Key => (&[], true),
            Self::Subject => (&["subject"], true),
            Self::Model => (&["requested_model"], true),
            Self::Tool => (&["requested_model", "served_model"], true),
            Self::Tenant => (&["tenant"], false),
            Self::Route => (&["route_host", "provider"], false),
        }
    }
}

/// Totals for one group over a period. `key_id`, `tenant` and `name` name
/// the key; `subject`, `model`, `tool`, `route_host` and `provider` are set
/// when grouped by them; `bucket_start_unix_micros` only in a series.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Summary {
    pub bucket_start_unix_micros: u64,
    pub key_id: u64,
    pub tenant: String,
    pub name: String,
    pub subject: String,
    pub model: String,
    pub tool: String,
    pub route_host: String,
    pub provider: String,
    /// Requests forwarded to a provider.
    pub requests: u64,
    /// Requests the gateway refused (401, 403, 429), by reason below.
    pub refusals: u64,
    pub refused_unauthenticated: u64,
    pub refused_model_not_allowed: u64,
    pub refused_tool_not_allowed: u64,
    pub refused_budget_exhausted: u64,
    /// The provider's minted credential was not held; nothing was sent.
    pub refused_upstream_credential_unavailable: u64,
    /// Forwarded requests the provider answered with a 5xx.
    pub upstream_errors: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_creation_tokens: u64,
    /// Wall time of forwarded requests, summed; divide by `requests`.
    pub duration_micros_total: u64,
    /// Time to first response byte, summed over `first_byte_samples` rows.
    pub first_byte_micros_total: u64,
    pub first_byte_samples: u64,
    pub last_seen_unix_micros: u64,
    /// The key's labels, when grouped by key and the key has any.
    #[serde(skip_serializing_if = "Labels::is_empty")]
    pub key_labels: Labels,
}

/// One stored record, as exported.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Row {
    pub id: i64,
    pub node: String,
    pub ts_unix_micros: u64,
    pub duration_micros: u64,
    pub status: u32,
    pub dialect: String,
    pub stream: bool,
    pub provider: String,
    pub route_host: String,
    pub requested_model: String,
    pub served_model: String,
    pub has_usage: bool,
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub cache_read_tokens: u32,
    pub cache_creation_tokens: u32,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub key_id: u64,
    pub request_id: u64,
    /// Empty when the request was forwarded.
    pub refusal: String,
    /// The subject as the data plane knew it; names OAuth subjects, which
    /// have no key row.
    pub tenant: String,
    pub subject: String,
    /// What refused the request (policy id, `key`, `jwt`); empty when forwarded.
    pub rule: String,
    /// The client's own x-portus-request-id, when it sent one.
    pub client_request_id: String,
    /// Time to the first response body byte; 0 when there was none.
    pub first_byte_micros: u64,
    /// The user a trusted caller acted for; empty otherwise.
    pub on_behalf_of: String,
    /// The OAuth client of the credential Portus minted for the provider
    /// (AIProvider `credential.oauth2`); empty for a static key.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_client: String,
    /// The key's labels, when it has any.
    #[serde(skip_serializing_if = "Labels::is_empty")]
    pub key_labels: Labels,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS usage (
    id INTEGER PRIMARY KEY,
    node TEXT NOT NULL,
    ts_unix_micros INTEGER NOT NULL,
    duration_micros INTEGER NOT NULL,
    status INTEGER NOT NULL,
    dialect TEXT NOT NULL,
    stream INTEGER NOT NULL,
    provider TEXT NOT NULL,
    route_host TEXT NOT NULL,
    requested_model TEXT NOT NULL,
    served_model TEXT NOT NULL,
    has_usage INTEGER NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cache_read_tokens INTEGER NOT NULL,
    cache_creation_tokens INTEGER NOT NULL,
    request_bytes INTEGER NOT NULL,
    response_bytes INTEGER NOT NULL,
    key_id INTEGER NOT NULL,
    request_id INTEGER NOT NULL,
    refusal TEXT NOT NULL DEFAULT '',
    tenant TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    rule TEXT NOT NULL DEFAULT '',
    client_request_id TEXT NOT NULL DEFAULT '',
    first_byte_micros INTEGER NOT NULL DEFAULT 0,
    on_behalf_of TEXT NOT NULL DEFAULT '',
    upstream_client TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS usage_ts ON usage (ts_unix_micros);
CREATE INDEX IF NOT EXISTS usage_key_ts ON usage (key_id, ts_unix_micros);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
";


const EXPORT_COLUMNS: &str = "SELECT id, node, ts_unix_micros, duration_micros, status, dialect, stream, provider, route_host,
     requested_model, served_model, has_usage, input_tokens, output_tokens, cache_read_tokens,
     cache_creation_tokens, request_bytes, response_bytes, key_id, request_id, refusal, tenant, subject,
     rule, client_request_id, first_byte_micros, on_behalf_of, upstream_client FROM usage";

/// The export query: `$1` the cursor or the time, `$2` the limit.
fn export_sql(after_id: bool, p: &dyn Fn(u8) -> String) -> String {
    if after_id {
        format!("{EXPORT_COLUMNS} WHERE id > {} ORDER BY id LIMIT {}", p(1), p(2))
    } else {
        format!("{EXPORT_COLUMNS} WHERE ts_unix_micros >= {} ORDER BY ts_unix_micros, id LIMIT {}", p(1), p(2))
    }
}

/// The summary and series query for both backends: 25 columns in the order
/// [`Summary`] is read in, `since` as parameter 1 (`param`). Numbers are
/// cast to BIGINT, since Postgres sums BIGINT into NUMERIC.
fn aggregate_sql(since_param: &str, bucket_micros: u64, by: GroupBy) -> String {
    let (extra, by_key) = by.columns();
    // Grouping columns are chosen from a fixed list; nothing from the
    // request reaches the SQL text.
    let bucket_expr = if bucket_micros > 0 { format!("(u.ts_unix_micros / {bucket_micros}) * {bucket_micros}") } else { "0".to_string() };
    let key_expr = if by_key { "u.key_id" } else { "0" };
    let tenant_expr = if by_key { "COALESCE(NULLIF(MAX(k.tenant), ''), MAX(u.tenant), '')" } else if extra.contains(&"tenant") { "u.tenant" } else { "''" };
    let name_expr = if by_key { "COALESCE(NULLIF(MAX(k.name), ''), MAX(u.subject), '')" } else { "''" };
    let col = |c: &str| if extra.contains(&c) { format!("u.{c}") } else { "''".to_string() };
    let mut group: Vec<String> = Vec::new();
    if bucket_micros > 0 {
        group.push(bucket_expr.clone());
    }
    if by_key {
        group.push("u.key_id".to_string());
    }
    group.extend(extra.iter().map(|c| format!("u.{c}")));
    let group_by = if group.is_empty() { String::new() } else { format!("GROUP BY {}", group.join(", ")) };
    let n = |e: &str| format!("CAST({e} AS BIGINT)");
    let sum_if = |cond: &str| n(&format!("SUM(CASE WHEN {cond} THEN 1 ELSE 0 END)"));
    format!(
        "SELECT {bucket}, {key}, {tenant_expr}, {name_expr}, {subject}, {model}, {tool}, {route_host}, {provider},
                {forwarded}, {refused}, {unauth}, {model_na}, {tool_na}, {budget}, {upstream},
                {input}, {output}, {cache_read}, {cache_creation}, {duration}, {first_byte}, {first_byte_n}, {last_seen}, {credential}
         FROM usage u LEFT JOIN api_keys k ON k.id = u.key_id
         WHERE u.ts_unix_micros >= {since_param}
         {group_by}
         ORDER BY 1, SUM(u.input_tokens) + SUM(u.output_tokens) DESC, SUM(CASE WHEN u.refusal = '' THEN 1 ELSE 0 END) DESC, 2, 5, 6, 7, 8, 9",
        bucket = n(&bucket_expr),
        key = n(key_expr),
        subject = col("subject"),
        model = col("requested_model"),
        tool = col("served_model"),
        route_host = col("route_host"),
        provider = col("provider"),
        forwarded = sum_if("u.refusal = ''"),
        refused = sum_if("u.refusal <> ''"),
        unauth = sum_if("u.refusal = 'unauthenticated'"),
        model_na = sum_if("u.refusal = 'model_not_allowed'"),
        tool_na = sum_if("u.refusal = 'tool_not_allowed'"),
        budget = sum_if("u.refusal = 'budget_exhausted'"),
        upstream = sum_if("u.refusal = '' AND u.status >= 500"),
        input = n("SUM(u.input_tokens)"),
        output = n("SUM(u.output_tokens)"),
        cache_read = n("SUM(u.cache_read_tokens)"),
        cache_creation = n("SUM(u.cache_creation_tokens)"),
        duration = n("SUM(CASE WHEN u.refusal = '' THEN u.duration_micros ELSE 0 END)"),
        first_byte = n("SUM(u.first_byte_micros)"),
        first_byte_n = sum_if("u.first_byte_micros > 0"),
        last_seen = n("MAX(u.ts_unix_micros)"),
        credential = sum_if("u.refusal = 'upstream_credential_unavailable'"),
    )
}

/// A summary row from the 25 numbers and 7 strings of [`aggregate_sql`],
/// read by index; `num` maps NULL and negatives to 0.
fn summary_from(num: impl Fn(usize) -> u64, text: impl Fn(usize) -> String) -> Summary {
    Summary {
        bucket_start_unix_micros: num(0),
        key_id: num(1),
        tenant: text(2),
        name: text(3),
        subject: text(4),
        model: text(5),
        tool: text(6),
        route_host: text(7),
        provider: text(8),
        requests: num(9),
        refusals: num(10),
        refused_unauthenticated: num(11),
        refused_model_not_allowed: num(12),
        refused_tool_not_allowed: num(13),
        refused_budget_exhausted: num(14),
        upstream_errors: num(15),
        input_tokens: num(16),
        output_tokens: num(17),
        cache_read_tokens: num(18),
        cache_creation_tokens: num(19),
        duration_micros_total: num(20),
        first_byte_micros_total: num(21),
        first_byte_samples: num(22),
        last_seen_unix_micros: num(23),
        refused_upstream_credential_unavailable: num(24),
        key_labels: Labels::new(),
    }
}

/// Labels onto the rows grouped by key.
fn label_summaries(out: &mut [Summary], labels: &std::collections::HashMap<u64, Labels>) {
    for s in out {
        if let Some(l) = labels.get(&s.key_id) {
            s.key_labels = l.clone();
        }
    }
}

// ---- SQLite ----

/// One replica's store: a SQLite file with one writer connection and one
/// reader connection (WAL lets the reader scan while the writer commits).
/// Calls run on the blocking pool, never on an async worker.
pub struct Sqlite {
    inner: Arc<SqliteInner>,
}

struct SqliteInner {
    writer: Mutex<Connection>,
    reader: Mutex<Connection>,
    /// Set when a webhook is configured: which crossings and refusals
    /// become outbox events.
    events: Option<EventConfig>,
    /// A test database, deleted with the store.
    #[cfg(test)]
    temp: Option<std::path::PathBuf>,
}

#[cfg(test)]
impl Drop for SqliteInner {
    fn drop(&mut self) {
        if let Some(path) = &self.temp {
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }
    }
}

fn sqlite_err(err: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(f, _) = &err
        && f.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return StoreError::Conflict(format!("store: {err}"));
    }
    failed(err)
}

impl Sqlite {
    pub fn open(path: &Path, events: Option<EventConfig>) -> R<Self> {
        let writer = Connection::open(path).map_err(sqlite_err)?;
        migrate(&writer).map_err(sqlite_err)?;
        let reader = Connection::open(path).map_err(sqlite_err)?;
        reader.pragma_update(None, "query_only", true).map_err(sqlite_err)?;
        Ok(Self {
            inner: Arc::new(SqliteInner {
                writer: Mutex::new(writer),
                reader: Mutex::new(reader),
                events,
                #[cfg(test)]
                temp: None,
            }),
        })
    }

    /// A store on a new file in the temp directory, removed when dropped.
    #[cfg(test)]
    pub fn temp(events: Option<EventConfig>) -> R<Self> {
        let path = std::env::temp_dir().join(format!("portus-ledger-{}-{:016x}.db", std::process::id(), rand::random::<u64>()));
        let mut store = Self::open(&path, events)?;
        if let Some(inner) = Arc::get_mut(&mut store.inner) {
            inner.temp = Some(path);
        }
        Ok(store)
    }

    async fn write<T: Send + 'static>(&self, f: impl FnOnce(&mut Connection, Option<&EventConfig>) -> rusqlite::Result<T> + Send + 'static) -> R<T> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let mut conn = inner.writer.lock().map_err(|_| failed("the writer connection lock is poisoned"))?;
            f(&mut conn, inner.events.as_ref()).map_err(sqlite_err)
        })
        .await
        .map_err(failed)?
    }

    async fn read<T: Send + 'static>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static) -> R<T> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let conn = inner.reader.lock().map_err(|_| failed("the reader connection lock is poisoned"))?;
            f(&conn).map_err(sqlite_err)
        })
        .await
        .map_err(failed)?
    }

    #[cfg(test)]
    fn writer(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.inner.writer.lock().unwrap()
    }
}

/// Create the tables, and add the columns older ledger files lack.
fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    // WAL: the reader never blocks the writer, and a crash mid-batch loses
    // at most that batch, which the data plane resends.
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.execute_batch(SCHEMA)?;
    let has_column = |table: &str, column: &str| -> rusqlite::Result<bool> {
        conn.prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"))?.exists(params![column])
    };
    // Ledgers created before refusals were recorded lack the column.
    if !has_column("usage", "refusal")? {
        conn.execute_batch("ALTER TABLE usage ADD COLUMN refusal TEXT NOT NULL DEFAULT ''")?;
    }
    // Ledgers created before OAuth subjects lack the subject columns.
    if !has_column("usage", "subject")? {
        conn.execute_batch("ALTER TABLE usage ADD COLUMN tenant TEXT NOT NULL DEFAULT ''; ALTER TABLE usage ADD COLUMN subject TEXT NOT NULL DEFAULT ''")?;
    }
    // Ledgers created before 0.2.8 lack the rule, correlation and latency columns.
    if !has_column("usage", "rule")? {
        conn.execute_batch(
            "ALTER TABLE usage ADD COLUMN rule TEXT NOT NULL DEFAULT '';
             ALTER TABLE usage ADD COLUMN client_request_id TEXT NOT NULL DEFAULT '';
             ALTER TABLE usage ADD COLUMN first_byte_micros INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE usage ADD COLUMN on_behalf_of TEXT NOT NULL DEFAULT ''",
        )?;
    }
    // Ledgers created before 0.7.3 lack the minted-credential client.
    if !has_column("usage", "upstream_client")? {
        conn.execute_batch("ALTER TABLE usage ADD COLUMN upstream_client TEXT NOT NULL DEFAULT ''")?;
    }
    conn.execute_batch(keys::SCHEMA)?;
    // Ledgers created before MCP lack the tool list on keys.
    if !has_column("api_keys", "allowed_tools")? {
        conn.execute_batch("ALTER TABLE api_keys ADD COLUMN allowed_tools TEXT NOT NULL DEFAULT ''")?;
    }
    // Ledgers created before 0.2.8 lack key expiry.
    if !has_column("api_keys", "expires_unix_secs")? {
        conn.execute_batch("ALTER TABLE api_keys ADD COLUMN expires_unix_secs INTEGER")?;
    }
    // Ledgers created before 0.2.11 lack the per-unit key budgets and labels.
    if !has_column("api_keys", "token_limit")? {
        conn.execute_batch("ALTER TABLE api_keys ADD COLUMN token_limit INTEGER; ALTER TABLE api_keys ADD COLUMN call_limit INTEGER")?;
    }
    if !has_column("api_keys", "labels")? {
        conn.execute_batch("ALTER TABLE api_keys ADD COLUMN labels TEXT NOT NULL DEFAULT '{}'")?;
    }
    // 0.2.9's budget_limit applied one number to token and call policies
    // alike; its unit cannot be recovered, so it is cleared and named.
    if has_column("api_keys", "budget_limit")? {
        let mut stmt = conn.prepare("SELECT id, tenant, name, budget_limit FROM api_keys WHERE budget_limit IS NOT NULL AND revoked_unix_micros IS NULL")?;
        let old: Vec<(i64, String, String, i64)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        for (id, tenant, name, limit) in &old {
            log::warn!("key {tenant}/{name} ({id}) had budget_limit {limit}; it is no longer applied: set token_limit or call_limit instead");
        }
        conn.execute_batch("UPDATE api_keys SET budget_limit = NULL")?;
    }
    conn.execute_batch(budget::SCHEMA)?;
    if !has_column("spend", "subject_limit")? {
        conn.execute_batch("ALTER TABLE spend ADD COLUMN subject_limit INTEGER NOT NULL DEFAULT 0")?;
    }
    if !has_column("spend", "alerted")? {
        conn.execute_batch("ALTER TABLE spend ADD COLUMN alerted INTEGER NOT NULL DEFAULT 0")?;
    }
    conn.execute_batch(events::SCHEMA)?;
    Ok(())
}

fn sqlite_key_version(conn: &Connection) -> rusqlite::Result<u64> {
    let v: Option<i64> = conn.query_row("SELECT value FROM meta WHERE key = 'key_version'", [], |r| r.get(0)).optional()?;
    Ok(v.unwrap_or(1) as u64)
}

fn sqlite_insert(conn: &mut Connection, events: Option<&EventConfig>, node: &str, records: &[UsageRecord]) -> rusqlite::Result<usize> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO usage (node, ts_unix_micros, duration_micros, status, dialect, stream, provider, route_host,
             requested_model, served_model, has_usage, input_tokens, output_tokens, cache_read_tokens,
             cache_creation_tokens, request_bytes, response_bytes, key_id, request_id, refusal, tenant, subject,
             rule, client_request_id, first_byte_micros, on_behalf_of, upstream_client)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
        )?;
        for r in records {
            stmt.execute(params![
                node,
                r.ts_unix_micros as i64,
                r.duration_micros as i64,
                r.status,
                r.dialect,
                r.stream,
                r.provider,
                r.route_host,
                r.requested_model,
                r.served_model,
                r.has_usage,
                r.input_tokens,
                r.output_tokens,
                r.cache_read_tokens,
                r.cache_creation_tokens,
                r.request_bytes as i64,
                r.response_bytes as i64,
                r.key_id as i64,
                r.request_id as i64,
                r.refusal,
                r.tenant,
                r.subject,
                r.rule,
                r.client_request_id,
                r.first_byte_micros as i64,
                r.on_behalf_of,
                r.upstream_client,
            ])?;
        }
        // Refusals of the configured kinds become events in the same
        // transaction as their rows.
        if let Some(cfg) = events.filter(|c| !c.refusals.is_empty()) {
            let refused: Vec<&UsageRecord> = records.iter().filter(|r| !r.refusal.is_empty() && cfg.refusals.contains(&r.refusal)).collect();
            if !refused.is_empty() {
                let labels = keys::labels_by_id(&tx)?;
                let now = refused.iter().map(|r| r.ts_unix_micros).max().unwrap_or(0);
                for r in refused {
                    events::enqueue(&tx, &events::refusal_event(r, labels.get(&r.key_id)), now)?;
                }
            }
        }
    }
    tx.commit()?;
    Ok(records.len())
}

fn sqlite_export(conn: &Connection, since: u64, after_id: Option<i64>, limit: usize) -> rusqlite::Result<Vec<Row>> {
    let sql = export_sql(after_id.is_some(), &|i| format!("?{i}"));
    let from = after_id.unwrap_or(since as i64);
    let labels = keys::labels_by_id(conn)?;
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt.query_map(params![from, limit as i64], |r| {
        Ok(Row {
            id: r.get(0)?,
            node: r.get(1)?,
            ts_unix_micros: r.get::<_, i64>(2)? as u64,
            duration_micros: r.get::<_, i64>(3)? as u64,
            status: r.get(4)?,
            dialect: r.get(5)?,
            stream: r.get(6)?,
            provider: r.get(7)?,
            route_host: r.get(8)?,
            requested_model: r.get(9)?,
            served_model: r.get(10)?,
            has_usage: r.get(11)?,
            input_tokens: r.get(12)?,
            output_tokens: r.get(13)?,
            cache_read_tokens: r.get(14)?,
            cache_creation_tokens: r.get(15)?,
            request_bytes: r.get::<_, i64>(16)? as u64,
            response_bytes: r.get::<_, i64>(17)? as u64,
            key_id: r.get::<_, i64>(18)? as u64,
            request_id: r.get::<_, i64>(19)? as u64,
            refusal: r.get(20)?,
            tenant: r.get(21)?,
            subject: r.get(22)?,
            rule: r.get(23)?,
            client_request_id: r.get(24)?,
            first_byte_micros: r.get::<_, i64>(25)? as u64,
            on_behalf_of: r.get(26)?,
            upstream_client: r.get(27)?,
            key_labels: labels.get(&(r.get::<_, i64>(18)? as u64)).cloned().unwrap_or_default(),
        })
    })?;
    rows.collect()
}

fn sqlite_aggregate(conn: &Connection, since: u64, bucket_micros: u64, by: GroupBy) -> rusqlite::Result<Vec<Summary>> {
    let mut stmt = conn.prepare_cached(&aggregate_sql("?1", bucket_micros, by))?;
    let rows = stmt.query_map(params![since as i64], |r| {
        let mut nums = [0u64; 25];
        for (i, n) in nums.iter_mut().enumerate() {
            if !(2..=8).contains(&i) {
                *n = r.get::<_, Option<i64>>(i)?.unwrap_or(0).max(0) as u64;
            }
        }
        let mut texts: [String; 9] = Default::default();
        for (i, t) in texts.iter_mut().enumerate().skip(2) {
            *t = r.get(i)?;
        }
        Ok(summary_from(|i| nums[i], |i| texts[i].clone()))
    })?;
    let mut out = rows.collect::<rusqlite::Result<Vec<Summary>>>()?;
    if by.columns().1 {
        label_summaries(&mut out, &keys::labels_by_id(conn)?);
    }
    Ok(out)
}

#[async_trait]
impl Store for Sqlite {
    async fn insert_batch(&self, node: String, records: Vec<UsageRecord>) -> R<usize> {
        self.write(move |c, events| sqlite_insert(c, events, &node, &records)).await
    }

    async fn export(&self, since: u64, after_id: Option<i64>, limit: usize) -> R<Vec<Row>> {
        self.read(move |c| sqlite_export(c, since, after_id, limit)).await
    }

    async fn summary(&self, since: u64, by: GroupBy) -> R<Vec<Summary>> {
        self.read(move |c| sqlite_aggregate(c, since, 0, by)).await
    }

    async fn series(&self, since: u64, bucket_micros: u64, by: GroupBy) -> R<Vec<Summary>> {
        self.read(move |c| sqlite_aggregate(c, since, bucket_micros.max(1), by)).await
    }

    async fn count(&self) -> R<u64> {
        self.read(|c| c.query_row("SELECT COUNT(*) FROM usage", [], |r| r.get::<_, i64>(0)).map(|n| n.max(0) as u64)).await
    }

    async fn prune_usage(&self, before_micros: u64) -> R<usize> {
        let mut total = 0;
        loop {
            let n = self
                .write(move |c, _| {
                    c.execute(
                        "DELETE FROM usage WHERE id IN (SELECT id FROM usage WHERE ts_unix_micros < ?1 LIMIT ?2)",
                        params![before_micros as i64, PRUNE_CHUNK as i64],
                    )
                })
                .await?;
            total += n;
            if n < PRUNE_CHUNK {
                return Ok(total);
            }
        }
    }

    async fn issue_key(&self, new: NewKey) -> R<(KeyRow, String)> {
        self.write(move |c, _| keys::issue(c, &new)).await
    }

    async fn update_key(&self, id: u64, patch: KeyPatch) -> R<Option<KeyRow>> {
        self.write(move |c, _| keys::update(c, id, &patch)).await
    }

    async fn revoke_key(&self, id: u64) -> R<bool> {
        self.write(move |c, _| keys::revoke(c, id)).await
    }

    async fn expire_keys(&self, now_unix_secs: u64) -> R<usize> {
        self.write(move |c, _| keys::expire(c, now_unix_secs)).await
    }

    async fn list_keys(&self) -> R<Vec<KeyRow>> {
        self.read(keys::list).await
    }

    async fn key_version(&self) -> R<u64> {
        self.read(sqlite_key_version).await
    }

    async fn key_snapshot(&self, version: u64) -> R<KeySnapshot> {
        self.read(move |c| keys::snapshot(c, version)).await
    }

    async fn next_key_snapshot(&self) -> R<KeySnapshot> {
        self.write(|c, _| {
            let tx = c.transaction()?;
            let next = sqlite_key_version(&tx)? + 1;
            tx.execute("INSERT INTO meta (key, value) VALUES ('key_version', ?1) ON CONFLICT(key) DO UPDATE SET value = ?1", params![next as i64])?;
            let snapshot = keys::snapshot(&tx, next)?;
            tx.commit()?;
            Ok(snapshot)
        })
        .await
    }

    async fn sync_spend(&self, syncs: Vec<SpendSync>, now_micros: u64) -> R<Vec<Option<Synced>>> {
        self.write(move |c, events| {
            let thresholds = events.map(|e| e.thresholds.as_slice()).unwrap_or(&[]);
            let tx = c.transaction()?;
            let mut out = Vec::with_capacity(syncs.len());
            for s in &syncs {
                let synced = budget::sync_alerting(&tx, &s.policy, &s.subject, &s.window, s.delta, now_micros, s.shape.as_ref(), thresholds)?;
                if let Some(done) = synced.as_ref().filter(|d| !d.crossed.is_empty()) {
                    let key = match events::subject_key(&s.subject) {
                        Some(w) => keys::list(&tx)?.into_iter().find(|k| k.id == w.key_id),
                        None => None,
                    };
                    for event in threshold_events(s, done, key.as_ref(), now_micros) {
                        events::enqueue(&tx, &event, now_micros)?;
                    }
                }
                out.push(synced);
            }
            tx.commit()?;
            Ok(out)
        })
        .await
    }

    async fn declare(&self, policies: Vec<Declared>, now_micros: u64) -> R<usize> {
        self.write(move |c, _| budget::declare(c, &policies, now_micros)).await
    }

    async fn limits(&self, now_micros: u64) -> R<Vec<PolicyLimits>> {
        self.read(move |c| budget::limits(c, now_micros)).await
    }

    async fn prune_spend(&self, now_micros: u64) -> R<usize> {
        self.write(move |c, _| budget::prune(c, now_micros)).await
    }

    async fn due_events(&self, now_micros: u64, limit: usize) -> R<Vec<Pending>> {
        self.write(move |c, _| events::due(c, now_micros, limit)).await
    }

    async fn event_delivered(&self, id: i64) -> R<()> {
        self.write(move |c, _| events::delivered(c, id)).await
    }

    async fn event_failed(&self, id: i64, attempts: u32, now_micros: u64) -> R<bool> {
        self.write(move |c, _| events::failed(c, id, attempts, now_micros)).await
    }

    async fn events_pending(&self) -> R<u64> {
        self.read(events::pending).await
    }

    async fn ping(&self) -> R<()> {
        self.read(|c| c.query_row("SELECT 1", [], |_| Ok(()))).await
    }
}

#[cfg(test)]
mod tests {
    //! One suite, run against every backend: `sqlite::*` always,
    //! `postgres::*` with `--ignored` and `LEDGER_TEST_POSTGRES_URL` set.
    use super::*;
    use crate::budget::{window_end, Shape};

    #[derive(Clone, Copy)]
    enum Backend {
        Sqlite,
        Postgres,
    }

    /// A store and, for Postgres, the schema it lives in (dropped after it).
    struct Opened {
        store: Box<dyn Store>,
        _db: Option<crate::store::postgres::tests::TestDb>,
    }

    impl std::ops::Deref for Opened {
        type Target = dyn Store;
        fn deref(&self) -> &Self::Target {
            self.store.as_ref()
        }
    }

    impl Backend {
        async fn open(self, events: Option<EventConfig>) -> Opened {
            match self {
                Self::Sqlite => Opened { store: Box::new(Sqlite::temp(events).unwrap()), _db: None },
                Self::Postgres => {
                    let mut db = crate::store::postgres::tests::shared(1, events).await;
                    let store = Box::new(db.stores.pop().unwrap());
                    Opened { store, _db: Some(db) }
                }
            }
        }
    }

    macro_rules! suite {
        ($($case:ident),* $(,)?) => {
            mod sqlite {
                $(#[tokio::test(flavor = "multi_thread")]
                async fn $case() {
                    super::$case(super::Backend::Sqlite).await
                })*
            }
            mod postgres {
                $(#[tokio::test(flavor = "multi_thread")]
                #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
                async fn $case() {
                    super::$case(super::Backend::Postgres).await
                })*
            }
        };
    }

    suite!(
        requests_refused_for_want_of_a_minted_credential_are_counted_per_provider,
        the_summary_groups_by_subject_model_tool_tenant_or_route_and_breaks_refusals_down,
        the_series_buckets_by_time_and_keeps_the_grouping_inside_each_bucket,
        the_new_row_fields_round_trip_through_export,
        oauth_subjects_are_named_in_the_summary_from_their_rows,
        refusals_are_stored_and_exported_with_their_reason,
        the_summary_totals_per_key_and_counts_refusals_separately,
        batches_round_trip_through_export_in_time_order,
        the_after_id_cursor_pages_without_repeats_even_when_timestamps_tie,
        events_are_written_with_the_crossing_and_the_refusal_rows_that_caused_them,
        labels_ride_on_export_and_by_key_summary_rows,
        an_empty_batch_is_a_no_op,
        keys_are_issued_patched_revoked_expired_and_snapshotted,
        spend_adds_up_per_subject_and_window_and_shows_in_limits,
        an_event_is_claimed_by_one_delivery_at_a_time,
        usage_older_than_the_retention_is_deleted_in_chunks,
        a_long_summary_does_not_hold_up_budget_syncs,
    );

    const NOW: u64 = 1_789_673_548_000_000; // 2026-09-17T19:32:28Z

    fn spend(policy: &str, subject: &str, window: &str, delta: u64, shape: Option<&Shape>) -> SpendSync {
        SpendSync { policy: policy.into(), subject: subject.into(), window: window.into(), delta, shape: shape.cloned() }
    }

    fn total(s: &Option<Synced>) -> u64 {
        s.as_ref().map(|s| s.spent_total).expect("a known window")
    }

    async fn keys_are_issued_patched_revoked_expired_and_snapshotted(b: Backend) {
        let store = b.open(None).await;
        let v0 = store.key_version().await.unwrap();
        let (ci, plaintext) = store.issue_key(NewKey { allowed_models: vec!["claude-haiku-4-5".into()], labels: [("owner".to_string(), "alice".to_string())].into_iter().collect(), ..keys::new_key("team-a", "ci") }).await.unwrap();
        let (ext, _) = store.issue_key(NewKey { plaintext: Some("sk-external-0123456789".into()), token_limit: Some(500), ..keys::new_key("team-b", "ext") }).await.unwrap();
        assert!(matches!(store.issue_key(NewKey { plaintext: Some("sk-external-0123456789".into()), ..keys::new_key("x", "again") }).await, Err(StoreError::Conflict(_))), "the same plaintext twice");

        let snap = store.next_key_snapshot().await.unwrap();
        assert_eq!(snap.version, v0 + 1);
        assert_eq!(store.key_version().await.unwrap(), v0 + 1, "the version is stored");
        let mine = snap.keys.iter().find(|k| k.id == ci.id).unwrap();
        assert_eq!((mine.hash_sha256.clone(), mine.allowed_models.clone()), (keys::hash_key(&plaintext).to_vec(), vec!["claude-haiku-4-5".to_string()]));
        assert_eq!(mine.labels.get("owner").map(String::as_str), Some("alice"));
        assert_eq!(snap.keys.iter().find(|k| k.id == ext.id).unwrap().token_limit, 500);

        let patched = store.update_key(ci.id, KeyPatch { name: Some(" ci-2 ".into()), call_limit: Some(9), expires_in_secs: Some(3600), ..Default::default() }).await.unwrap().unwrap();
        assert_eq!((patched.name.as_str(), patched.call_limit, patched.allowed_models.len()), ("ci-2", Some(9), 1), "untouched fields stay");
        assert_eq!(store.update_key(12345, KeyPatch::default()).await.unwrap(), None);
        assert!(store.revoke_key(ext.id).await.unwrap());
        assert!(!store.revoke_key(ext.id).await.unwrap(), "already revoked");
        assert_eq!(store.update_key(ext.id, KeyPatch::default()).await.unwrap(), None, "a revoked key cannot be edited");
        let snap = store.next_key_snapshot().await.unwrap();
        assert_eq!((snap.version, snap.keys.iter().map(|k| k.id).collect::<Vec<_>>()), (v0 + 2, vec![ci.id]));
        assert_eq!(store.key_snapshot(snap.version).await.unwrap(), snap, "rebuilt at a version: the same");

        let exp = patched.expires_unix_secs.unwrap();
        assert_eq!(store.expire_keys(exp - 10).await.unwrap(), 0);
        assert_eq!(store.expire_keys(exp).await.unwrap(), 1);
        let listed = store.list_keys().await.unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().all(|k| k.revoked_unix_micros.is_some()));
        assert!(store.key_snapshot(9).await.unwrap().keys.is_empty());
    }

    async fn spend_adds_up_per_subject_and_window_and_shows_in_limits(b: Backend) {
        let store = b.open(None).await;
        let shape = |limit: u64, subject_limit: u64| Shape { limit, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit };
        let out = store
            .sync_spend(vec![spend("llm/daily", "101", "DAILY", 400, Some(&shape(1_000, 0))), spend("llm/daily", "202", "DAILY", 4_500, Some(&shape(1_000, 5_000))), spend("x", "y", "WEEKLY", 1, None)], NOW)
            .await
            .unwrap();
        assert_eq!((total(&out[0]), total(&out[1]), out[2].is_none()), (400, 4_500, true), "in order; an unknown window is None");
        assert_eq!(out[0].as_ref().unwrap().window_end_unix_micros, window_end("DAILY", NOW).unwrap());
        let out = store.sync_spend(vec![spend("llm/daily", "101", "DAILY", 100, None), spend("llm/hourly", "101", "HOURLY", 7, None)], NOW).await.unwrap();
        assert_eq!((total(&out[0]), total(&out[1])), (500, 7), "another pod's delta adds; policies are separate");
        store.declare(vec![Declared { policy: "mcp/calls".into(), window: "Hourly".into(), shape: Shape { limit: 50, unit: "CALLS".into(), per: "SUBJECT".into(), fail_open: false, subject_limit: 0 } }], NOW).await.unwrap();
        let l = store.limits(NOW).await.unwrap();
        assert_eq!(l.iter().map(|p| p.policy.as_str()).collect::<Vec<_>>(), vec!["llm/daily", "mcp/calls"]);
        assert_eq!(
            l[0].subjects.iter().map(|s| (s.subject.as_str(), s.limit, s.spent, s.remaining)).collect::<Vec<_>>(),
            vec![("202", 5_000, 4_500, 500), ("101", 1_000, 500, 500)]
        );
        assert_eq!((l[1].window.as_str(), l[1].limit, l[1].subjects.len()), ("HOURLY", 50, 0));
        let next_hour = window_end("HOURLY", NOW).unwrap() + 1;
        assert_eq!(store.prune_spend(next_hour).await.unwrap(), 1, "the closed hourly window goes; the daily ones stay");
        assert_eq!(total(&store.sync_spend(vec![spend("llm/daily", "101", "DAILY", 0, None)], next_hour).await.unwrap()[0]), 500);
    }

    async fn an_event_is_claimed_by_one_delivery_at_a_time(b: Backend) {
        let store = b.open(Some(EventConfig::parse("50", "budget_exhausted").unwrap())).await;
        let shape = Shape { limit: 10, unit: "CALLS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
        store.sync_spend(vec![spend("p", "1", "DAILY", 6, Some(&shape)), spend("p", "2", "DAILY", 6, Some(&shape))], NOW).await.unwrap();
        let first = store.due_events(NOW, 1).await.unwrap();
        let second = store.due_events(NOW, 10).await.unwrap();
        assert_eq!((first.len(), second.len()), (1, 1), "a claimed event is not handed out again");
        assert!(first[0].id < second[0].id, "oldest first");
        assert!(store.due_events(NOW, 10).await.unwrap().is_empty());
        assert_eq!(store.due_events(NOW + events::CLAIM_LEASE_MICROS, 10).await.unwrap().len(), 2, "an unfinished claim runs out");
        store.event_delivered(first[0].id).await.unwrap();
        assert!(!store.event_failed(second[0].id, 0, NOW).await.unwrap());
        assert_eq!(store.events_pending().await.unwrap(), 1);
        assert!(store.event_failed(second[0].id, events::MAX_ATTEMPTS, NOW).await.unwrap(), "dropped at the cap");
        assert_eq!(store.events_pending().await.unwrap(), 0);
    }

    async fn usage_older_than_the_retention_is_deleted_in_chunks(b: Backend) {
        let store = b.open(None).await;
        let old = PRUNE_CHUNK * 2 + 5;
        let rows: Vec<UsageRecord> = (0..old as u64).map(|i| record(1_000 + i % 1_000, "m", None)).collect();
        for chunk in rows.chunks(5_000) {
            store.insert_batch("pod".into(), chunk.to_vec()).await.unwrap();
        }
        store.insert_batch("pod".into(), vec![record(5_000, "m", None), record(9_000, "m", None)]).await.unwrap();
        assert_eq!(store.prune_usage(5_000).await.unwrap(), old, "every old row, over several chunks");
        assert_eq!(store.export(0, None, 10).await.unwrap().iter().map(|r| r.ts_unix_micros).collect::<Vec<_>>(), vec![5_000, 9_000], "rows at or after the cutoff stay");
        assert_eq!(store.prune_usage(5_000).await.unwrap(), 0);
    }

    /// Budget syncs keep their latency while a summary scans a large table.
    async fn a_long_summary_does_not_hold_up_budget_syncs(b: Backend) {
        let store = Arc::new(b.open(None).await);
        let rows: Vec<UsageRecord> = (0..300_000u64)
            .map(|i| {
                let mut r = record(i, &format!("model-{}", i % 997), Some((i as u32 % 100, 1)));
                r.key_id = i % 1_009;
                r.served_model = format!("tool-{}", i % 13);
                r
            })
            .collect();
        for chunk in rows.chunks(10_000) {
            store.insert_batch("pod".into(), chunk.to_vec()).await.unwrap();
        }
        // Twenty syncs and usage writes, timed: the slowest of each, and when the last ended.
        let timed = |round: u64| {
            let store = Arc::clone(&store);
            async move {
                let (mut sync, mut write, mut last) = (Duration::ZERO, Duration::ZERO, std::time::Instant::now());
                for i in round * 100..round * 100 + 20 {
                    let t = std::time::Instant::now();
                    store.sync_spend(vec![spend("llm/daily", &i.to_string(), "DAILY", 10, None)], NOW).await.unwrap();
                    let synced = std::time::Instant::now();
                    store.insert_batch("pod".into(), vec![record(400_000 + i, "m", None)]).await.unwrap();
                    last = std::time::Instant::now();
                    (sync, write) = (sync.max(synced - t), write.max(last - synced));
                }
                (sync, write, last)
            }
        };
        // Once without a summary: it absorbs the bulk load's checkpoint and is the baseline.
        let (base_sync, base_write, _) = timed(0).await;
        let reader = Arc::clone(&store);
        let summary = tokio::spawn(async move {
            let rows = reader.series(0, 1, GroupBy::Tool).await.unwrap();
            (rows.len(), std::time::Instant::now())
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let (slowest_sync, slowest_write, last) = timed(1).await;
        let (groups, summary_done) = summary.await.unwrap();
        println!(
            "{groups} summary groups; slowest sync {slowest_sync:?} and usage write {slowest_write:?} during it (without it: {base_sync:?} and {base_write:?}); the summary ended {:?} after the last of them",
            summary_done.saturating_duration_since(last)
        );
        assert!(summary_done > last, "the summary must still run when the syncs finish, or this test proves nothing");
        assert!(slowest_sync < Duration::from_millis(50), "a sync took {slowest_sync:?} during a summary");
        assert!(slowest_write < Duration::from_millis(50), "a usage write took {slowest_write:?} during a summary");
    }

    use std::time::Duration;


    fn record(ts: u64, model: &str, tokens: Option<(u32, u32)>) -> UsageRecord {
        UsageRecord {
            ts_unix_micros: ts,
            duration_micros: 1500,
            status: 200,
            dialect: "anthropic".into(),
            stream: false,
            provider: "anthropic".into(),
            route_host: "llm.example.com".into(),
            requested_model: model.into(),
            served_model: model.into(),
            has_usage: tokens.is_some(),
            input_tokens: tokens.map_or(0, |t| t.0),
            output_tokens: tokens.map_or(0, |t| t.1),
            cache_read_tokens: 0,
            cache_creation_tokens: 0,
            request_bytes: 10,
            response_bytes: 20,
            key_id: 0,
            request_id: ts,
            refusal: String::new(),
            tenant: String::new(),
            subject: String::new(),
            rule: String::new(),
            client_request_id: String::new(),
            first_byte_micros: 0,
            on_behalf_of: String::new(),
            upstream_client: String::new(),
        }
    }

    async fn requests_refused_for_want_of_a_minted_credential_are_counted_per_provider(b: Backend) {
        let store = b.open(None).await;
        let mut ok = record(10, "tools/call", None);
        ok.provider = "tools".into();
        ok.upstream_client = "svc-tools".into();
        let mut refused = record(20, "tools/call", None);
        refused.provider = "tools".into();
        refused.status = 503;
        refused.refusal = "upstream_credential_unavailable".into();
        store.insert_batch("pod".into(), vec![ok, refused]).await.unwrap();
        let route = store.summary(0, GroupBy::Route).await.unwrap();
        assert_eq!(route.len(), 1);
        assert_eq!((route[0].requests, route[0].refusals, route[0].refused_upstream_credential_unavailable, route[0].upstream_errors), (1, 1, 1, 0));
    }

    async fn the_summary_groups_by_subject_model_tool_tenant_or_route_and_breaks_refusals_down(b: Backend) {
        let store = b.open(None).await;
        let (hub, _) = store.issue_key(keys::new_key("team-a", "hub")).await.unwrap();
        let mut rows = Vec::new();
        for (ts, user, model, tokens, refusal, rule, status) in [
            (10, "alice", "claude-opus-5", Some((100, 10)), "", "", 200),
            (20, "alice", "claude-haiku-4-5", Some((50, 5)), "", "", 200),
            (30, "bob", "claude-opus-5", Some((10, 1)), "", "", 200),
            (40, "bob", "claude-opus-5", None, "budget_exhausted", "team-a/daily", 429),
            (50, "bob", "gpt-5", None, "model_not_allowed", "key", 403),
            (60, "carol", "claude-opus-5", None, "", "", 502),
        ] {
            let mut r = record(ts, model, tokens);
            r.key_id = hub.id;
            r.tenant = "team-a".into();
            r.subject = user.into();
            r.on_behalf_of = user.into();
            r.refusal = refusal.into();
            r.rule = rule.into();
            r.status = status;
            r.first_byte_micros = if refusal.is_empty() { 700 } else { 0 };
            rows.push(r);
        }
        store.insert_batch("pod".into(), rows.clone()).await.unwrap();

        let by_key = store.summary(0, GroupBy::Key).await.unwrap();
        assert_eq!(by_key.len(), 1);
        let k = &by_key[0];
        assert_eq!((k.key_id, k.tenant.as_str(), k.name.as_str(), k.subject.as_str()), (hub.id, "team-a", "hub", ""));
        assert_eq!((k.requests, k.refusals, k.upstream_errors), (4, 2, 1));
        assert_eq!((k.refused_unauthenticated, k.refused_model_not_allowed, k.refused_tool_not_allowed, k.refused_budget_exhausted, k.refused_upstream_credential_unavailable), (0, 1, 0, 1, 0));
        assert_eq!((k.input_tokens, k.output_tokens), (160, 16));
        assert_eq!((k.duration_micros_total, k.first_byte_micros_total, k.first_byte_samples), (4 * 1500, 4 * 700, 4), "latency sums cover forwarded rows only");
        assert_eq!(k.bucket_start_unix_micros, 0);

        let by_user = store.summary(0, GroupBy::Subject).await.unwrap();
        assert_eq!(by_user.iter().map(|s| (s.subject.as_str(), s.requests, s.refusals)).collect::<Vec<_>>(), vec![("alice", 2, 0), ("bob", 1, 2), ("carol", 1, 0)]);
        assert!(by_user.iter().all(|s| s.key_id == hub.id && s.name == "hub"), "the vouching key stays on every row");

        let by_model = store.summary(0, GroupBy::Model).await.unwrap();
        assert_eq!(by_model.iter().map(|s| (s.model.as_str(), s.requests, s.input_tokens)).collect::<Vec<_>>(), vec![("claude-opus-5", 3, 110), ("claude-haiku-4-5", 1, 50), ("gpt-5", 0, 0)]);

        let by_tenant = store.summary(0, GroupBy::Tenant).await.unwrap();
        assert_eq!(by_tenant.iter().map(|s| (s.tenant.as_str(), s.key_id, s.requests)).collect::<Vec<_>>(), vec![("team-a", 0, 4)]);

        let by_route = store.summary(0, GroupBy::Route).await.unwrap();
        assert_eq!(by_route.iter().map(|s| (s.route_host.as_str(), s.provider.as_str(), s.requests)).collect::<Vec<_>>(), vec![("llm.example.com", "anthropic", 4)]);

        let by_tool = store.summary(0, GroupBy::Tool).await.unwrap();
        assert_eq!(by_tool.len(), 3, "method + tool pairs: {by_tool:?}");
        assert_eq!(GroupBy::parse("user"), Some(GroupBy::Subject));
        assert_eq!(GroupBy::parse("nope"), None);
    }

    async fn the_series_buckets_by_time_and_keeps_the_grouping_inside_each_bucket(b: Backend) {
        let store = b.open(None).await;
        let mut rows = Vec::new();
        for (ts, model, tokens) in [(1_000, "a", Some((1, 1))), (1_500, "b", Some((2, 2))), (2_100, "a", Some((4, 4))), (3_999, "a", None)] {
            let mut r = record(ts, model, tokens);
            r.key_id = 9;
            rows.push(r);
        }
        store.insert_batch("pod".into(), rows.clone()).await.unwrap();
        let s = store.series(0, 1_000, GroupBy::Key).await.unwrap();
        assert_eq!(s.iter().map(|b| (b.bucket_start_unix_micros, b.requests, b.input_tokens)).collect::<Vec<_>>(), vec![(1_000, 2, 3), (2_000, 1, 4), (3_000, 1, 0)]);
        let s = store.series(0, 1_000, GroupBy::Model).await.unwrap();
        assert_eq!(s.iter().map(|b| (b.bucket_start_unix_micros, b.model.as_str(), b.requests)).collect::<Vec<_>>(), vec![(1_000, "b", 1), (1_000, "a", 1), (2_000, "a", 1), (3_000, "a", 1)]);
        assert_eq!(store.series(2_000, 1_000, GroupBy::Key).await.unwrap().len(), 2, "since applies");
    }

    async fn the_new_row_fields_round_trip_through_export(b: Backend) {
        let store = b.open(None).await;
        let mut r = record(5, "claude-opus-5", None);
        r.rule = "llm/daily".into();
        r.client_request_id = "turn-12".into();
        r.first_byte_micros = 321;
        r.on_behalf_of = "alice@example.com".into();
        r.upstream_client = "tools-client".into();
        store.insert_batch("pod".into(), vec![r]).await.unwrap();
        let rows = store.export(0, None, 10).await.unwrap();
        assert_eq!((rows[0].rule.as_str(), rows[0].client_request_id.as_str(), rows[0].first_byte_micros, rows[0].on_behalf_of.as_str()), ("llm/daily", "turn-12", 321, "alice@example.com"));
        let line = serde_json::to_string(&rows[0]).unwrap();
        assert!(line.contains("\"on_behalf_of\":\"alice@example.com\"") && line.contains("\"first_byte_micros\":321"), "{line}");
        assert_eq!(rows[0].upstream_client, "tools-client");
        assert!(line.contains("\"upstream_client\":\"tools-client\""), "{line}");
    }

    async fn oauth_subjects_are_named_in_the_summary_from_their_rows(b: Backend) {
        let store = b.open(None).await;
        let mut a = record(10, "tools/list", None);
        a.key_id = 4242;
        a.tenant = "team-oauth".into();
        a.subject = "alice@example.com".into();
        let mut b = record(20, "tools/call", None);
        b.key_id = 4242;
        b.tenant = "team-oauth".into();
        b.subject = "alice@example.com".into();
        store.insert_batch("pod".into(), vec![a, b]).await.unwrap();
        let rows = store.export(0, None, 10).await.unwrap();
        assert_eq!((rows[0].tenant.as_str(), rows[0].subject.as_str()), ("team-oauth", "alice@example.com"));
        let s = store.summary(0, GroupBy::Key).await.unwrap();
        let alice = s.iter().find(|k| k.key_id == 4242).unwrap();
        assert_eq!((alice.tenant.as_str(), alice.name.as_str(), alice.requests), ("team-oauth", "alice@example.com", 2));
    }

    async fn refusals_are_stored_and_exported_with_their_reason(b: Backend) {
        let store = b.open(None).await;
        let mut r = record(5, "claude-opus-5", None);
        r.status = 429;
        r.key_id = 77;
        r.refusal = "budget_exhausted".into();
        store.insert_batch("pod".into(), vec![r]).await.unwrap();
        let rows = store.export(0, None, 10).await.unwrap();
        assert_eq!((rows[0].status, rows[0].key_id, rows[0].refusal.as_str(), rows[0].has_usage), (429, 77, "budget_exhausted", false));
    }

    async fn the_summary_totals_per_key_and_counts_refusals_separately(b: Backend) {
        let store = b.open(None).await;
        let (row, _) = store.issue_key(keys::new_key("team-a", "ci")).await.unwrap();
        let mut ok1 = record(10, "claude-opus-5", Some((100, 20)));
        ok1.key_id = row.id;
        let mut ok2 = record(20, "claude-opus-5", Some((50, 5)));
        ok2.key_id = row.id;
        ok2.cache_read_tokens = 300;
        let mut refused = record(30, "claude-opus-5", None);
        refused.key_id = row.id;
        refused.status = 429;
        refused.refusal = "budget_exhausted".into();
        let anon = record(40, "gpt-5", None);
        store.insert_batch("pod".into(), vec![ok1, ok2, refused, anon]).await.unwrap();

        let s = store.summary(0, GroupBy::Key).await.unwrap();
        assert_eq!(s.len(), 2);
        let mine = s.iter().find(|k| k.key_id == row.id).unwrap();
        assert_eq!((mine.tenant.as_str(), mine.name.as_str()), ("team-a", "ci"));
        assert_eq!((mine.requests, mine.refusals), (2, 1));
        assert_eq!((mine.input_tokens, mine.output_tokens, mine.cache_read_tokens), (150, 25, 300));
        assert_eq!(mine.last_seen_unix_micros, 30);
        let anon = s.iter().find(|k| k.key_id == 0).unwrap();
        assert_eq!((anon.name.as_str(), anon.requests), ("", 1));
        assert_eq!(store.summary(25, GroupBy::Key).await.unwrap().iter().find(|k| k.key_id == row.id).unwrap().requests, 0, "since filters");
    }

    #[tokio::test]
    async fn an_old_ledger_file_gains_the_refusal_column() {
        let dir = std::env::temp_dir().join(format!("portus-ledger-migrate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.db");
        {
            let c = Connection::open(&path).unwrap();
            let old = SCHEMA
                .replace(",
    refusal TEXT NOT NULL DEFAULT ''", "")
                .replace(",
    rule TEXT NOT NULL DEFAULT '',
    client_request_id TEXT NOT NULL DEFAULT '',
    first_byte_micros INTEGER NOT NULL DEFAULT 0,
    on_behalf_of TEXT NOT NULL DEFAULT '',
    upstream_client TEXT NOT NULL DEFAULT ''", "");
            assert!(!old.contains("on_behalf_of") && !old.contains("refusal") && !old.contains("upstream_client"), "{old}");
            c.execute_batch(&old).unwrap();
            c.execute_batch(&keys::SCHEMA.replace(",
    expires_unix_secs INTEGER", "")).unwrap();
            c.execute("INSERT INTO usage (node, ts_unix_micros, duration_micros, status, dialect, stream, provider, route_host, requested_model, served_model, has_usage, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, request_bytes, response_bytes, key_id, request_id) VALUES ('p',1,1,200,'anthropic',0,'a','h','m','m',1,1,1,0,0,0,0,0,1)", []).unwrap();
        }
        let store = Sqlite::open(&path, None).unwrap();
        let rows = store.export(0, None, 10).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].refusal, "", "pre-existing rows read as forwarded");
        assert_eq!((rows[0].rule.as_str(), rows[0].first_byte_micros, rows[0].on_behalf_of.as_str(), rows[0].upstream_client.as_str()), ("", 0, "", ""));
        let (row, _) = store.issue_key(keys::NewKey { expires_in_secs: Some(60), ..keys::new_key("t", "k") }).await.unwrap();
        assert!(row.expires_unix_secs.is_some(), "the key table gained its expiry column");
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn batches_round_trip_through_export_in_time_order(b: Backend) {
        let store = b.open(None).await;
        assert_eq!(store.insert_batch("pod-a".into(), vec![record(30, "claude-opus-5", Some((10, 4))), record(10, "claude-haiku-4-5", None)]).await.unwrap(), 2);
        assert_eq!(store.insert_batch("pod-b".into(), vec![record(20, "claude-opus-5", Some((7, 1)))]).await.unwrap(), 1);
        assert_eq!(store.count().await.unwrap(), 3);

        let all = store.export(0, None, 100).await.unwrap();
        assert_eq!(all.iter().map(|r| r.ts_unix_micros).collect::<Vec<_>>(), vec![10, 20, 30]);
        assert_eq!(all[0].node, "pod-a");
        assert!(!all[0].has_usage);
        assert_eq!((all[2].input_tokens, all[2].output_tokens, all[2].served_model.as_str()), (10, 4, "claude-opus-5"));

        let since = store.export(20, None, 100).await.unwrap();
        assert_eq!(since.len(), 2);
        assert_eq!(store.export(0, None, 1).await.unwrap().len(), 1);
        let line = serde_json::to_string(&all[2]).unwrap();
        assert!(line.contains("\"requested_model\":\"claude-opus-5\""), "{line}");
    }

    #[tokio::test]
    async fn the_key_version_survives_reopening_the_store() {
        let dir = std::env::temp_dir().join(format!("portus-ledger-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ledger.db");
        {
            let store = Sqlite::open(&path, None).unwrap();
            assert_eq!(store.key_version().await.unwrap(), 1);
            assert_eq!(store.next_key_snapshot().await.unwrap().version, 2);
            assert_eq!(store.next_key_snapshot().await.unwrap().version, 3);
        }
        let store = Sqlite::open(&path, None).unwrap();
        assert_eq!(store.key_version().await.unwrap(), 3, "a restart continues the count");
        assert_eq!(store.next_key_snapshot().await.unwrap().version, 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn the_after_id_cursor_pages_without_repeats_even_when_timestamps_tie(b: Backend) {
        let store = b.open(None).await;
        // Five rows, three sharing one timestamp: a since_us page boundary repeats them.
        let rows: Vec<UsageRecord> = [10, 20, 20, 20, 30].iter().map(|ts| record(*ts, "m", None)).collect();
        store.insert_batch("pod".into(), rows.clone()).await.unwrap();
        let mut seen = Vec::new();
        let mut cursor = Some(0);
        loop {
            let page = store.export(0, cursor, 2).await.unwrap();
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(|r| r.id);
            seen.extend(page.iter().map(|r| r.id));
        }
        let mut unique = seen.clone();
        unique.dedup();
        assert_eq!((seen.len(), unique.len()), (5, 5), "every row once: {seen:?}");
        assert!(seen.windows(2).all(|w| w[0] < w[1]), "in id order");
    }

    async fn events_are_written_with_the_crossing_and_the_refusal_rows_that_caused_them(b: Backend) {
        let store = b.open(Some(EventConfig::parse("80,100", "budget_exhausted,tool_not_allowed").unwrap())).await;
        let (key, _) = store.issue_key(NewKey { labels: [("expert".to_string(), "ns".to_string())].into_iter().collect(), ..keys::new_key("team-a", "ns") }).await.unwrap();
        let shape = Shape { limit: 100, unit: "CALLS".into(), per: "SUBJECT".into(), fail_open: false, subject_limit: 0 };
        let subject = format!("{}:alice@example.com", key.id);
        store.sync_spend(vec![spend("mcp/calls", &subject, "DAILY", 79, Some(&shape))], 1_000).await.unwrap();
        assert_eq!(store.events_pending().await.unwrap(), 0);
        store.sync_spend(vec![spend("mcp/calls", &subject, "DAILY", 30, Some(&shape))], 1_000).await.unwrap();
        let due = store.due_events(1_000, 10).await.unwrap();
        let kinds: Vec<serde_json::Value> = due.iter().map(|p| serde_json::from_str(&p.body).unwrap()).collect();
        assert_eq!(kinds.iter().map(|e| e["threshold_pct"].as_u64().unwrap()).collect::<Vec<_>>(), vec![80, 100], "109 of 100 crosses both");
        assert_eq!((kinds[0]["key_name"].as_str(), kinds[0]["user"].as_str(), kinds[0]["key_labels"]["expert"].as_str()), (Some("ns"), Some("alice@example.com"), Some("ns")));
        for p in &due {
            store.event_delivered(p.id).await.unwrap();
        }
        store.sync_spend(vec![spend("mcp/calls", &subject, "DAILY", 5, Some(&shape))], 1_000).await.unwrap();
        assert_eq!(store.events_pending().await.unwrap(), 0, "each threshold once");
        let mut refused = record(2_000, "tools/call", None);
        refused.dialect = "mcp".into();
        refused.served_model = "qompass.fleet_report".into();
        refused.refusal = "tool_not_allowed".into();
        refused.key_id = key.id;
        let mut unauth = record(2_001, "tools/call", None);
        unauth.refusal = "unauthenticated".into();
        store.insert_batch("pod".into(), vec![refused, unauth, record(2_002, "m", Some((1, 1)))]).await.unwrap();
        let due = store.due_events(3_000, 10).await.unwrap();
        assert_eq!(due.len(), 1, "only configured refusal kinds");
        let e: serde_json::Value = serde_json::from_str(&due[0].body).unwrap();
        assert_eq!((e["type"].as_str(), e["tool"].as_str(), e["key_labels"]["expert"].as_str()), (Some("refusal"), Some("qompass.fleet_report"), Some("ns")));
        // No webhook configured: no outbox writes.
        let quiet = b.open(None).await;
        quiet.sync_spend(vec![spend("mcp/calls", "7", "DAILY", 500, Some(&shape))], 1_000).await.unwrap();
        let mut r = record(1, "m", None);
        r.refusal = "budget_exhausted".into();
        quiet.insert_batch("pod".into(), vec![r]).await.unwrap();
        assert_eq!(quiet.events_pending().await.unwrap(), 0);
    }

    async fn labels_ride_on_export_and_by_key_summary_rows(b: Backend) {
        let store = b.open(None).await;
        let (key, _) = store.issue_key(NewKey { labels: [("owner".to_string(), "alice".to_string())].into_iter().collect(), ..keys::new_key("t", "k") }).await.unwrap();
        let mut r = record(5, "m", Some((1, 1)));
        r.key_id = key.id;
        store.insert_batch("pod".into(), vec![r, record(6, "m", None)]).await.unwrap();
        let rows = store.export(0, None, 10).await.unwrap();
        assert_eq!(rows[0].key_labels.get("owner").map(String::as_str), Some("alice"));
        assert!(rows[1].key_labels.is_empty());
        assert!(!serde_json::to_string(&rows[1]).unwrap().contains("key_labels"), "omitted when empty");
        let s = store.summary(0, GroupBy::Key).await.unwrap();
        assert_eq!(s.iter().find(|x| x.key_id == key.id).unwrap().key_labels.len(), 1);
        assert!(store.summary(0, GroupBy::Tenant).await.unwrap()[0].key_labels.is_empty(), "no key, no labels");
    }

    #[tokio::test]
    async fn a_0_2_9_budget_limit_is_cleared_on_open() {
        let dir = std::env::temp_dir().join(format!("portus-ledger-budget-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.db");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE api_keys (id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, tenant TEXT NOT NULL, name TEXT NOT NULL,
                 allowed_models TEXT NOT NULL, allowed_tools TEXT NOT NULL DEFAULT '', external INTEGER NOT NULL, created_unix_micros INTEGER NOT NULL,
                 revoked_unix_micros INTEGER, expires_unix_secs INTEGER, budget_limit INTEGER);
                 INSERT INTO api_keys VALUES (7, x'00', 't', 'expert', '', '', 0, 1, NULL, NULL, 5000000);",
            )
            .unwrap();
        }
        let store = Sqlite::open(&path, None).unwrap();
        let k = store.list_keys().await.unwrap().into_iter().find(|k| k.id == 7).unwrap();
        assert_eq!((k.token_limit, k.call_limit), (None, None), "an ambiguous unit is not guessed");
        assert!(k.labels.is_empty());
        let still: Option<i64> = store.writer().query_row("SELECT budget_limit FROM api_keys WHERE id = 7", [], |r| r.get(0)).unwrap();
        assert_eq!(still, None, "cleared, so the warning is logged once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn an_empty_batch_is_a_no_op(b: Backend) {
        let store = b.open(None).await;
        assert_eq!(store.insert_batch("pod".into(), vec![]).await.unwrap(), 0);
        assert_eq!(store.count().await.unwrap(), 0);
    }

    /// Two stores on one Postgres database: two ledger replicas.
    mod replicas {
        use super::*;
        use crate::store::postgres::tests::shared;

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn two_replicas_add_to_one_counter_and_report_each_threshold_once() {
            let db = shared(2, Some(EventConfig::parse("50,100", "none").unwrap())).await;
            let (a, b) = (&db.stores[0], &db.stores[1]);
            let shape = Shape { limit: 1_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
            for _ in 0..50 {
                // Opposite orders in the two batches: rows are locked in one order, so no deadlock.
                let (x, y) = tokio::join!(
                    a.sync_spend(vec![spend("p", "7", "DAILY", 10, Some(&shape)), spend("p", "8", "DAILY", 10, Some(&shape))], NOW),
                    b.sync_spend(vec![spend("p", "8", "DAILY", 10, Some(&shape)), spend("p", "7", "DAILY", 10, Some(&shape))], NOW),
                );
                x.unwrap();
                y.unwrap();
            }
            let totals = b.sync_spend(vec![spend("p", "7", "DAILY", 0, None), spend("p", "8", "DAILY", 0, None)], NOW).await.unwrap();
            assert_eq!((total(&totals[0]), total(&totals[1])), (1_000, 1_000), "no delta lost between replicas");
            assert_eq!(a.events_pending().await.unwrap(), 4, "50 % and 100 % once per subject");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn a_key_change_on_one_replica_is_the_other_replicas_snapshot() {
            let db = shared(2, None).await;
            let (a, b) = (&db.stores[0], &db.stores[1]);
            let (row, _) = a.issue_key(keys::new_key("t", "k")).await.unwrap();
            let published = a.next_key_snapshot().await.unwrap();
            assert_eq!(b.key_version().await.unwrap(), published.version);
            assert_eq!(b.key_snapshot(published.version).await.unwrap(), published, "the same version names the same keys");
            assert!(b.revoke_key(row.id).await.unwrap());
            let after = b.next_key_snapshot().await.unwrap();
            assert_eq!((after.version, after.keys.len()), (published.version + 1, 0));
            assert_eq!(a.key_version().await.unwrap(), after.version);
        }
    }
}
