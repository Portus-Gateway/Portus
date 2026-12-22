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
    /// Store a data plane's usage batch once: a batch whose (node, batch
    /// id) was already stored (a resend after a lost acknowledgement) adds
    /// nothing and returns 0. An empty id is not de-duplicated.
    async fn insert_report(&self, node: String, batch_id: String, records: Vec<UsageRecord>) -> R<usize>;
    /// Forget the usage batch and spend sync ids stored before `before_micros`.
    async fn forget_batches(&self, before_micros: u64) -> R<usize>;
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
    /// the plaintext, the only time it is available. This and every other
    /// key change below move the key version in the same transaction, so a
    /// change is never stored without a version every replica publishes.
    async fn issue_key(&self, new: NewKey) -> R<(KeyRow, String)>;
    /// `None` when there is no live key with that id.
    async fn update_key(&self, id: u64, patch: KeyPatch) -> R<Option<KeyRow>>;
    /// Whether a live key was found.
    async fn revoke_key(&self, id: u64) -> R<bool>;
    /// Revoke every live key whose expiry has passed; how many.
    async fn expire_keys(&self, now_unix_secs: u64) -> R<usize>;
    /// Every key, revoked ones included, newest first.
    async fn list_keys(&self) -> R<Vec<KeyRow>>;
    /// The key snapshot version. It moves to max(last + 1, now in µs) on
    /// every change, so it never goes backwards: not across restarts or
    /// replicas, nor after a restore from an older backup.
    async fn key_version(&self) -> R<u64>;
    /// The live keys at `version`.
    async fn key_snapshot(&self, version: u64) -> R<KeySnapshot>;

    /// Add each subject's delta to its window's counter and return the new
    /// totals, in order; `None` for an unknown window. With events on, a
    /// threshold a total crossed is queued in the same transaction.
    /// With `once` (node, sync id), a sync whose id was already applied (a
    /// resend after a lost acknowledgement) adds nothing and returns the
    /// current totals.
    async fn sync_spend(&self, once: Option<(String, String)>, syncs: Vec<SpendSync>, now_micros: u64) -> R<Vec<Option<Synced>>>;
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
    /// At shutdown, after the last call: leave the stored state complete on
    /// its own (SQLite: the write-ahead log folded into the file).
    async fn close(&self) -> R<()>;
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
    /// A delegated token's agents, outermost first; empty for keys.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actors: Vec<String>,
    /// The issuer of the caller's JWT; empty for keys.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub issuer: String,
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
    upstream_client TEXT NOT NULL DEFAULT '',
    actors TEXT NOT NULL DEFAULT '',
    issuer TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS usage_ts ON usage (ts_unix_micros);
CREATE INDEX IF NOT EXISTS usage_key_ts ON usage (key_id, ts_unix_micros);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_batches (
    node TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    stored_unix_micros INTEGER NOT NULL,
    PRIMARY KEY (node, batch_id)
);
CREATE INDEX IF NOT EXISTS usage_batches_stored ON usage_batches (stored_unix_micros);
CREATE TABLE IF NOT EXISTS spend_syncs (
    node TEXT NOT NULL,
    sync_id TEXT NOT NULL,
    stored_unix_micros INTEGER NOT NULL,
    PRIMARY KEY (node, sync_id)
);
CREATE INDEX IF NOT EXISTS spend_syncs_stored ON spend_syncs (stored_unix_micros);
";


const EXPORT_COLUMNS: &str = "SELECT id, node, ts_unix_micros, duration_micros, status, dialect, stream, provider, route_host,
     requested_model, served_model, has_usage, input_tokens, output_tokens, cache_read_tokens,
     cache_creation_tokens, request_bytes, response_bytes, key_id, request_id, refusal, tenant, subject,
     rule, client_request_id, first_byte_micros, on_behalf_of, upstream_client, actors, issuer FROM usage";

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

/// Calls that may wait for the writer, and usage reads that may wait for the
/// usage reader, before more are refused as busy: the queue bound the ledger
/// had when one thread owned the file (1024 writes).
const WRITE_QUEUE: usize = 1024;
const USAGE_READ_QUEUE: usize = 64;
/// Short reads (keys, limits, readiness) waiting for their connection.
const LIGHT_QUEUE: usize = 256;

struct SqliteInner {
    writer: Mutex<Connection>,
    /// Usage reads (export, summary, series), which can scan for seconds.
    reader: Mutex<Connection>,
    /// Short reads (keys, limits, readiness), so a long scan never holds them up.
    light: Mutex<Connection>,
    writes: Arc<tokio::sync::Semaphore>,
    usage_reads: Arc<tokio::sync::Semaphore>,
    light_reads: Arc<tokio::sync::Semaphore>,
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

/// A queue slot, or Unavailable (503 at the API) when `bound` calls already wait.
fn busy(queue: &Arc<tokio::sync::Semaphore>, what: &str, bound: usize) -> R<tokio::sync::OwnedSemaphorePermit> {
    Arc::clone(queue)
        .try_acquire_owned()
        .map_err(|_| StoreError::Unavailable(format!("store: {bound} {what} are already queued; retry shortly")))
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
        let read_only = || -> R<Connection> {
            let c = Connection::open(path).map_err(sqlite_err)?;
            c.pragma_update(None, "query_only", true).map_err(sqlite_err)?;
            Ok(c)
        };
        Ok(Self {
            inner: Arc::new(SqliteInner {
                writer: Mutex::new(writer),
                reader: Mutex::new(read_only()?),
                light: Mutex::new(read_only()?),
                writes: Arc::new(tokio::sync::Semaphore::new(WRITE_QUEUE)),
                usage_reads: Arc::new(tokio::sync::Semaphore::new(USAGE_READ_QUEUE)),
                light_reads: Arc::new(tokio::sync::Semaphore::new(LIGHT_QUEUE)),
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
        let permit = busy(&self.inner.writes, "writes", WRITE_QUEUE)?;
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut conn = inner.writer.lock().map_err(|_| failed("the writer connection lock is poisoned"))?;
            f(&mut conn, inner.events.as_ref()).map_err(sqlite_err)
        })
        .await
        .map_err(failed)?
    }

    /// A usage read: export, summary, series.
    async fn read<T: Send + 'static>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static) -> R<T> {
        let permit = busy(&self.inner.usage_reads, "usage reads", USAGE_READ_QUEUE)?;
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let conn = inner.reader.lock().map_err(|_| failed("the reader connection lock is poisoned"))?;
            f(&conn).map_err(sqlite_err)
        })
        .await
        .map_err(failed)?
    }

    /// A short read on its own connection.
    async fn light<T: Send + 'static>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static) -> R<T> {
        let permit = busy(&self.inner.light_reads, "short reads", LIGHT_QUEUE)?;
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let conn = inner.light.lock().map_err(|_| failed("the light reader connection lock is poisoned"))?;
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
    // Ledgers created before 0.11.0 lack who acted.
    if !has_column("usage", "actors")? {
        conn.execute_batch("ALTER TABLE usage ADD COLUMN actors TEXT NOT NULL DEFAULT ''; ALTER TABLE usage ADD COLUMN issuer TEXT NOT NULL DEFAULT ''")?;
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
    keys::log_list_rewrites(&keys::migrate_empty_lists(conn)?);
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

/// Run a key write and, when `changed` says it changed something, move the
/// key version in the same transaction.
fn key_change<T>(conn: &mut Connection, write: impl FnOnce(&Connection) -> rusqlite::Result<T>, changed: impl FnOnce(&T) -> bool) -> rusqlite::Result<T> {
    let tx = conn.transaction()?;
    let out = write(&tx)?;
    if changed(&out) {
        bump_key_version(&tx)?;
    }
    tx.commit()?;
    Ok(out)
}

/// See [`Store::key_version`].
fn bump_key_version(conn: &Connection) -> rusqlite::Result<u64> {
    conn.query_row(
        "INSERT INTO meta (key, value) VALUES ('key_version', ?1) ON CONFLICT(key) DO UPDATE SET value = MAX(value + 1, excluded.value) RETURNING value",
        params![keys::now_micros() as i64],
        |r| r.get::<_, i64>(0),
    )
    .map(|v| v as u64)
}

fn sqlite_key_version(conn: &Connection) -> rusqlite::Result<u64> {
    let v: Option<i64> = conn.query_row("SELECT value FROM meta WHERE key = 'key_version'", [], |r| r.get(0)).optional()?;
    Ok(v.unwrap_or(1) as u64)
}

fn sqlite_insert(conn: &mut Connection, events: Option<&EventConfig>, node: &str, batch_id: &str, records: &[UsageRecord]) -> rusqlite::Result<usize> {
    let tx = conn.transaction()?;
    if !batch_id.is_empty()
        && tx.execute("INSERT INTO usage_batches (node, batch_id, stored_unix_micros) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING", params![node, batch_id, keys::now_micros() as i64])? == 0
    {
        return Ok(0);
    }
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO usage (node, ts_unix_micros, duration_micros, status, dialect, stream, provider, route_host,
             requested_model, served_model, has_usage, input_tokens, output_tokens, cache_read_tokens,
             cache_creation_tokens, request_bytes, response_bytes, key_id, request_id, refusal, tenant, subject,
             rule, client_request_id, first_byte_micros, on_behalf_of, upstream_client, actors, issuer)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29)",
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
                actors_column(&r.actors),
                r.issuer,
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

/// `actors` as the usage table stores it: a JSON array, '' for none.
pub(crate) fn actors_column(actors: &[String]) -> String {
    if actors.is_empty() { String::new() } else { serde_json::to_string(actors).unwrap_or_default() }
}

/// The usage table's `actors` column read back.
pub(crate) fn actors_from_column(column: &str) -> Result<Vec<String>, serde_json::Error> {
    if column.is_empty() { Ok(Vec::new()) } else { serde_json::from_str(column) }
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
            actors: actors_from_column(&r.get::<_, String>(28)?).map_err(|e| rusqlite::Error::FromSqlConversionFailure(28, rusqlite::types::Type::Text, e.into()))?,
            issuer: r.get(29)?,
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
    async fn insert_report(&self, node: String, batch_id: String, records: Vec<UsageRecord>) -> R<usize> {
        self.write(move |c, events| sqlite_insert(c, events, &node, &batch_id, &records)).await
    }

    async fn forget_batches(&self, before_micros: u64) -> R<usize> {
        let before = before_micros.min(i64::MAX as u64) as i64;
        self.write(move |c, _| Ok(c.execute("DELETE FROM usage_batches WHERE stored_unix_micros < ?1", params![before])? + c.execute("DELETE FROM spend_syncs WHERE stored_unix_micros < ?1", params![before])?))
            .await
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
        self.write(move |c, _| key_change(c, |tx| keys::issue(tx, &new), |_| true)).await
    }

    async fn update_key(&self, id: u64, patch: KeyPatch) -> R<Option<KeyRow>> {
        self.write(move |c, _| key_change(c, |tx| keys::update(tx, id, &patch), Option::is_some)).await
    }

    async fn revoke_key(&self, id: u64) -> R<bool> {
        self.write(move |c, _| key_change(c, |tx| keys::revoke(tx, id), |found| *found)).await
    }

    async fn expire_keys(&self, now_unix_secs: u64) -> R<usize> {
        self.write(move |c, _| key_change(c, |tx| keys::expire(tx, now_unix_secs), |n| *n > 0)).await
    }

    async fn list_keys(&self) -> R<Vec<KeyRow>> {
        self.light(keys::list).await
    }

    async fn key_version(&self) -> R<u64> {
        self.light(sqlite_key_version).await
    }

    async fn key_snapshot(&self, version: u64) -> R<KeySnapshot> {
        self.light(move |c| keys::snapshot(c, version)).await
    }

    async fn sync_spend(&self, once: Option<(String, String)>, syncs: Vec<SpendSync>, now_micros: u64) -> R<Vec<Option<Synced>>> {
        self.write(move |c, events| {
            let thresholds = events.map(|e| e.thresholds.as_slice()).unwrap_or(&[]);
            let tx = c.transaction()?;
            let applied = match &once {
                Some((node, id)) => {
                    tx.execute("INSERT INTO spend_syncs (node, sync_id, stored_unix_micros) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING", params![node, id, keys::now_micros() as i64])? == 0
                }
                None => false,
            };
            let mut out = Vec::with_capacity(syncs.len());
            for s in &syncs {
                let delta = if applied { 0 } else { s.delta };
                let synced = budget::sync_alerting(&tx, &s.policy, &s.subject, &s.window, delta, now_micros, s.shape.as_ref(), thresholds)?;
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
            // A subject named twice in one batch: every entry gets the final total.
            let mut last: std::collections::HashMap<(&str, &str), usize> = std::collections::HashMap::new();
            for (i, s) in syncs.iter().enumerate() {
                if out[i].is_some() {
                    last.insert((s.policy.as_str(), s.subject.as_str()), i);
                }
            }
            for (i, s) in syncs.iter().enumerate() {
                if let (Some(&j), Some(mine)) = (last.get(&(s.policy.as_str(), s.subject.as_str())), out[i].as_ref())
                    && j != i
                {
                    let total = out[j].as_ref().map_or(mine.spent_total, |t| t.spent_total);
                    out[i] = Some(Synced { spent_total: total, ..mine.clone() });
                }
            }
            Ok(out)
        })
        .await
    }

    async fn declare(&self, policies: Vec<Declared>, now_micros: u64) -> R<usize> {
        self.write(move |c, _| budget::declare(c, &policies, now_micros)).await
    }

    async fn limits(&self, now_micros: u64) -> R<Vec<PolicyLimits>> {
        self.light(move |c| budget::limits(c, now_micros)).await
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
        self.light(events::pending).await
    }

    async fn ping(&self) -> R<()> {
        self.light(|c| c.query_row("SELECT 1", [], |_| Ok(()))).await
    }

    async fn close(&self) -> R<()> {
        self.write(|c, _| c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))).await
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
        a_delegated_row_names_every_agent_and_the_issuer,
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
        a_batch_naming_a_subject_twice_adds_both_deltas,
        a_resent_usage_batch_is_stored_once,
        a_resent_spend_sync_is_counted_once,
    );

    const NOW: u64 = 1_789_673_548_000_000; // 2026-09-17T19:32:28Z

    fn spend(policy: &str, subject: &str, window: &str, delta: u64, shape: Option<&Shape>) -> SpendSync {
        SpendSync { policy: policy.into(), subject: subject.into(), window: window.into(), delta, shape: shape.cloned() }
    }

    fn total(s: &Option<Synced>) -> u64 {
        s.as_ref().map(|s| s.spent_total).expect("a known window")
    }

    async fn a_resent_usage_batch_is_stored_once(b: Backend) {
        let store = b.open(None).await;
        let rows = |n: u64| (0..n).map(|i| record(NOW + i, "m", None)).collect::<Vec<_>>();
        // (node, batch id, rows sent, rows stored)
        let cases = [("pod-a", "b1", 2, 2), ("pod-a", "b1", 2, 0), ("pod-b", "b1", 1, 1), ("pod-a", "", 1, 1), ("pod-a", "", 1, 1)];
        for (node, id, sent, stored) in cases {
            assert_eq!(store.insert_report(node.into(), id.into(), rows(sent)).await.unwrap(), stored, "{node} {id:?}");
        }
        assert_eq!(store.count().await.unwrap(), 5);
        // Ids are remembered for a bounded time, then forgotten.
        store.forget_batches(u64::MAX).await.unwrap();
        assert_eq!(store.insert_report("pod-a".into(), "b1".into(), rows(1)).await.unwrap(), 1);
    }

    async fn a_resent_spend_sync_is_counted_once(b: Backend) {
        let store = b.open(None).await;
        let shape = Shape { limit: 1_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
        let once = |node: &str, id: &str| Some((node.to_string(), id.to_string()));
        // (node and sync id, delta sent, total after): the ledger committed
        // s1 and its acknowledgement was lost, so the pod sends s1 again.
        let cases = [(once("pod-a", "s1"), 10, 10), (once("pod-a", "s1"), 10, 10), (once("pod-b", "s1"), 5, 15), (once("pod-a", "s2"), 1, 16), (None, 1, 17), (None, 1, 18)];
        for (id, delta, want) in cases {
            let got = store.sync_spend(id.clone(), vec![spend("p", "7", "DAILY", delta, Some(&shape))], NOW).await.unwrap();
            assert_eq!(total(&got[0]), want, "{id:?}");
        }
        // Ids are remembered for a bounded time, then forgotten.
        store.forget_batches(u64::MAX).await.unwrap();
        assert_eq!(total(&store.sync_spend(once("pod-a", "s1"), vec![spend("p", "7", "DAILY", 1, Some(&shape))], NOW).await.unwrap()[0]), 19);
    }

    async fn a_batch_naming_a_subject_twice_adds_both_deltas(b: Backend) {
        let store = b.open(None).await;
        let shape = Shape { limit: 1_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
        let got = store.sync_spend(None, vec![spend("p", "a", "DAILY", 10, Some(&shape)), spend("p", "b", "DAILY", 1, Some(&shape)), spend("p", "a", "DAILY", 5, Some(&shape))], NOW).await.unwrap();
        assert_eq!(got.iter().map(total).collect::<Vec<_>>(), vec![15, 1, 15]);
    }

    async fn keys_are_issued_patched_revoked_expired_and_snapshotted(b: Backend) {
        let store = b.open(None).await;
        let v0 = store.key_version().await.unwrap();
        let before = keys::now_micros();
        let (ci, plaintext) = store.issue_key(NewKey { allowed_models: vec!["claude-haiku-4-5".into()], labels: [("owner".to_string(), "alice".to_string())].into_iter().collect(), ..keys::new_key("team-a", "ci") }).await.unwrap();
        let (ext, _) = store.issue_key(NewKey { plaintext: Some("sk-external-0123456789".into()), token_limit: Some(500), ..keys::new_key("team-b", "ext") }).await.unwrap();
        assert!(matches!(store.issue_key(NewKey { plaintext: Some("sk-external-0123456789".into()), ..keys::new_key("x", "again") }).await, Err(StoreError::Conflict(_))), "the same plaintext twice");

        // Every change moves the version in its own write, past both the last
        // version and the clock: a restored older backup cannot pull it back.
        let v1 = store.key_version().await.unwrap();
        assert!(v1 > v0 && v1 >= before, "issuing moved the version to {v1} (was {v0}, clock {before})");
        let snap = store.key_snapshot(v1).await.unwrap();
        let mine = snap.keys.iter().find(|k| k.id == ci.id).unwrap();
        assert_eq!((mine.hash_sha256.clone(), mine.allowed_models.clone()), (keys::hash_key(&plaintext).to_vec(), vec!["claude-haiku-4-5".to_string()]));
        assert_eq!(mine.labels.get("owner").map(String::as_str), Some("alice"));
        assert_eq!(snap.keys.iter().find(|k| k.id == ext.id).unwrap().token_limit, 500);

        let patched = store.update_key(ci.id, KeyPatch { name: Some(" ci-2 ".into()), call_limit: Some(9), expires_in_secs: Some(3600), ..Default::default() }).await.unwrap().unwrap();
        assert_eq!((patched.name.as_str(), patched.call_limit, patched.allowed_models.len()), ("ci-2", Some(9), 1), "untouched fields stay");
        let v2 = store.key_version().await.unwrap();
        assert!(v2 > v1, "a patch moves the version");
        assert_eq!(store.update_key(12345, KeyPatch::default()).await.unwrap(), None);
        tokio::time::sleep(Duration::from_millis(2)).await;
        let clock = keys::now_micros();
        assert!(store.revoke_key(ext.id).await.unwrap());
        let v3 = store.key_version().await.unwrap();
        assert!(v3 > v2 && v3 >= clock, "a revoke moves the version past the clock: {v3} (was {v2}, clock {clock})");
        assert!(!store.revoke_key(ext.id).await.unwrap(), "already revoked");
        assert_eq!(store.update_key(ext.id, KeyPatch::default()).await.unwrap(), None, "a revoked key cannot be edited");
        assert_eq!(store.key_version().await.unwrap(), v3, "no change, no new version");
        let snap = store.key_snapshot(v3).await.unwrap();
        assert_eq!((snap.version, snap.keys.iter().map(|k| k.id).collect::<Vec<_>>()), (v3, vec![ci.id]));

        let exp = patched.expires_unix_secs.unwrap();
        assert_eq!(store.expire_keys(exp - 10).await.unwrap(), 0);
        assert_eq!(store.key_version().await.unwrap(), v3);
        assert_eq!(store.expire_keys(exp).await.unwrap(), 1);
        assert!(store.key_version().await.unwrap() > v3, "an expiry moves the version");
        let listed = store.list_keys().await.unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().all(|k| k.revoked_unix_micros.is_some()));
        assert!(store.key_snapshot(9).await.unwrap().keys.is_empty());
    }

    async fn spend_adds_up_per_subject_and_window_and_shows_in_limits(b: Backend) {
        let store = b.open(None).await;
        let shape = |limit: u64, subject_limit: u64| Shape { limit, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit };
        let out = store
            .sync_spend(None, vec![spend("llm/daily", "101", "DAILY", 400, Some(&shape(1_000, 0))), spend("llm/daily", "202", "DAILY", 4_500, Some(&shape(1_000, 5_000))), spend("x", "y", "WEEKLY", 1, None)], NOW)
            .await
            .unwrap();
        assert_eq!((total(&out[0]), total(&out[1]), out[2].is_none()), (400, 4_500, true), "in order; an unknown window is None");
        assert_eq!(out[0].as_ref().unwrap().window_end_unix_micros, window_end("DAILY", NOW).unwrap());
        let out = store.sync_spend(None, vec![spend("llm/daily", "101", "DAILY", 100, None), spend("llm/hourly", "101", "HOURLY", 7, None)], NOW).await.unwrap();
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
        assert_eq!(total(&store.sync_spend(None, vec![spend("llm/daily", "101", "DAILY", 0, None)], next_hour).await.unwrap()[0]), 500);
    }

    async fn an_event_is_claimed_by_one_delivery_at_a_time(b: Backend) {
        let store = b.open(Some(EventConfig::parse("50", "budget_exhausted").unwrap())).await;
        let shape = Shape { limit: 10, unit: "CALLS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
        store.sync_spend(None, vec![spend("p", "1", "DAILY", 6, Some(&shape)), spend("p", "2", "DAILY", 6, Some(&shape))], NOW).await.unwrap();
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
            store.insert_report("pod".into(), String::new(), chunk.to_vec()).await.unwrap();
        }
        store.insert_report("pod".into(), String::new(), vec![record(5_000, "m", None), record(9_000, "m", None)]).await.unwrap();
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
            store.insert_report("pod".into(), String::new(), chunk.to_vec()).await.unwrap();
        }
        // More long summaries than Postgres has pooled connections (16), with
        // no head start: the test proves the calls below finish while
        // summaries are unfinished, not that every summary reached the store
        // first.
        let summaries: Vec<_> = (0..20)
            .map(|_| {
                let reader = Arc::clone(&store);
                tokio::spawn(async move { reader.series(0, 1, GroupBy::Tool).await.map(|r| r.len()) })
            })
            .collect();
        // While they run: budget syncs, usage writes, and the short reads
        // readiness and the key stream make.
        let shape = crate::budget::Shape { limit: 1_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
        for i in 0..20u64 {
            store.sync_spend(None, vec![spend("llm/daily", &i.to_string(), "DAILY", 10, Some(&shape))], NOW).await.unwrap();
            store.insert_report("pod".into(), String::new(), vec![record(400_000 + i, "m", None)]).await.unwrap();
        }
        store.ping().await.unwrap();
        let version = store.key_version().await.unwrap();
        store.key_snapshot(version).await.unwrap();
        assert_eq!(store.limits(NOW).await.unwrap()[0].subjects.len(), 20);
        let running = summaries.iter().filter(|s| !s.is_finished()).count();
        println!("syncs, usage writes, ping, key version, key snapshot and limits done with {running} of 20 summaries still running");
        assert!(running > 0, "every summary finished first, so this proves nothing: make them longer");
        for s in summaries {
            s.abort();
        }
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
            actors: Vec::new(),
            issuer: String::new(),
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
        store.insert_report("pod".into(), String::new(), vec![ok, refused]).await.unwrap();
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
        store.insert_report("pod".into(), String::new(), rows.clone()).await.unwrap();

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
        store.insert_report("pod".into(), String::new(), rows.clone()).await.unwrap();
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
        store.insert_report("pod".into(), String::new(), vec![r]).await.unwrap();
        let rows = store.export(0, None, 10).await.unwrap();
        assert_eq!((rows[0].rule.as_str(), rows[0].client_request_id.as_str(), rows[0].first_byte_micros, rows[0].on_behalf_of.as_str()), ("llm/daily", "turn-12", 321, "alice@example.com"));
        let line = serde_json::to_string(&rows[0]).unwrap();
        assert!(line.contains("\"on_behalf_of\":\"alice@example.com\"") && line.contains("\"first_byte_micros\":321"), "{line}");
        assert_eq!(rows[0].upstream_client, "tools-client");
        assert!(line.contains("\"upstream_client\":\"tools-client\""), "{line}");
        assert!(!line.contains("\"actors\"") && !line.contains("\"issuer\""), "a key's row names no agent: {line}");
    }

    async fn a_delegated_row_names_every_agent_and_the_issuer(b: Backend) {
        let store = b.open(None).await;
        let mut r = record(5, "tools/call", None);
        // A name from another cluster's issuer can hold anything JSON can.
        r.actors = vec!["agent:a/two".into(), "agent:a/one \"quoted\", comma".into()];
        r.issuer = "https://login.a.example".into();
        store.insert_report("pod".into(), String::new(), vec![r.clone()]).await.unwrap();
        let rows = store.export(0, None, 10).await.unwrap();
        assert_eq!((&rows[0].actors, rows[0].issuer.as_str()), (&r.actors, "https://login.a.example"));
        let line = serde_json::to_string(&rows[0]).unwrap();
        assert!(line.contains(r#""actors":["agent:a/two","agent:a/one \"quoted\", comma"]"#) && line.contains(r#""issuer":"https://login.a.example""#), "{line}");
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
        store.insert_report("pod".into(), String::new(), vec![a, b]).await.unwrap();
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
        store.insert_report("pod".into(), String::new(), vec![r]).await.unwrap();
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
        store.insert_report("pod".into(), String::new(), vec![ok1, ok2, refused, anon]).await.unwrap();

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
    async fn a_0_10_ledger_file_gains_the_actors_and_issuer_columns_and_keeps_its_rows() {
        let dir = std::env::temp_dir().join(format!("portus-ledger-actors-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.db");
        {
            let c = Connection::open(&path).unwrap();
            let old = SCHEMA.replace(",\n    actors TEXT NOT NULL DEFAULT '',\n    issuer TEXT NOT NULL DEFAULT ''", "");
            assert!(!old.contains("actors") && !old.contains("issuer"), "{old}");
            c.execute_batch(&old).unwrap();
            c.execute_batch(keys::SCHEMA).unwrap();
            c.execute("INSERT INTO usage (node, ts_unix_micros, duration_micros, status, dialect, stream, provider, route_host, requested_model, served_model, has_usage, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, request_bytes, response_bytes, key_id, request_id) VALUES ('p',1,1,200,'mcp',0,'a','h','tools/list','',0,0,0,0,0,0,0,0,1)", []).unwrap();
        }
        let store = Sqlite::open(&path, None).unwrap();
        let mut r = record(2, "tools/call", None);
        r.actors = vec!["agent:a/helper".into()];
        store.insert_report("pod".into(), String::new(), vec![r]).await.unwrap();
        let rows = store.export(0, None, 10).await.unwrap();
        assert_eq!(rows.iter().map(|r| (r.ts_unix_micros, r.actors.clone())).collect::<Vec<_>>(), vec![(1, vec![]), (2, vec!["agent:a/helper".to_string()])]);
        let _ = std::fs::remove_dir_all(&dir);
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
        assert_eq!(store.insert_report("pod-a".into(), String::new(), vec![record(30, "claude-opus-5", Some((10, 4))), record(10, "claude-haiku-4-5", None)]).await.unwrap(), 2);
        assert_eq!(store.insert_report("pod-b".into(), String::new(), vec![record(20, "claude-opus-5", Some((7, 1)))]).await.unwrap(), 1);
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

    #[tokio::test(flavor = "multi_thread")]
    async fn short_reads_answer_while_a_usage_read_holds_its_connection() {
        let store = Arc::new(Sqlite::temp(None).unwrap());
        store.issue_key(keys::new_key("t", "k")).await.unwrap();
        let held = Arc::clone(&store);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        // A usage read in progress, for as long as the test needs.
        let holder = std::thread::spawn(move || {
            let _reader = held.inner.reader.lock().unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();
        let short = async {
            store.ping().await.unwrap();
            let version = store.key_version().await.unwrap();
            assert_eq!(store.key_snapshot(version).await.unwrap().keys.len(), 1);
            store.limits(NOW).await.unwrap();
            store.list_keys().await.unwrap();
            store.events_pending().await.unwrap();
        };
        let answered = tokio::time::timeout(Duration::from_secs(5), short).await;
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        assert!(answered.is_ok(), "readiness, keys and limits waited for the usage read");
    }

    /// Wait (up to 5 s) until no more than `free` slots of `queue` are left:
    /// the spawned calls have all queued.
    async fn until_free(queue: &tokio::sync::Semaphore, free: usize) {
        let taken = async {
            while queue.available_permits() > free {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), taken).await.expect("every call queued within 5 s");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn short_reads_queued_past_the_bound_are_refused_as_busy() {
        let store = Arc::new(Sqlite::temp(None).unwrap());
        let held = Arc::clone(&store);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _light = held.inner.light.lock().unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();
        let queued: Vec<_> = (0..LIGHT_QUEUE)
            .map(|_| {
                let s = Arc::clone(&store);
                tokio::spawn(async move { s.ping().await })
            })
            .collect();
        until_free(&store.inner.light_reads, 0).await;
        let refused = tokio::time::timeout(Duration::from_secs(5), store.ping()).await.expect("refused at once, not queued");
        assert!(matches!(refused, Err(StoreError::Unavailable(_))), "the {}th queued read: {refused:?}", LIGHT_QUEUE + 1);
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        for q in queued {
            q.await.unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn writes_queued_past_the_bound_are_refused_as_busy() {
        let store = Arc::new(Sqlite::temp(None).unwrap());
        let held = Arc::clone(&store);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        // Hold the writer so every write queues behind it.
        let holder = std::thread::spawn(move || {
            let _writer = held.writer();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();
        let queued: Vec<_> = (0..WRITE_QUEUE)
            .map(|i| {
                let s = Arc::clone(&store);
                tokio::spawn(async move { s.insert_report("pod".into(), String::new(), vec![record(i as u64, "m", None)]).await })
            })
            .collect();
        until_free(&store.inner.writes, 0).await;
        let refused = tokio::time::timeout(Duration::from_secs(5), store.insert_report("pod".into(), String::new(), vec![record(1, "m", None)])).await.expect("refused at once, not queued");
        assert!(matches!(refused, Err(StoreError::Unavailable(_))), "the {}th queued write: {refused:?}", WRITE_QUEUE + 1);
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        for q in queued {
            q.await.unwrap().unwrap();
        }
        assert_eq!(store.count().await.unwrap(), WRITE_QUEUE as u64, "the queued ones all landed");
    }

    #[tokio::test]
    async fn after_close_the_sqlite_file_alone_holds_every_row() {
        let dir = std::env::temp_dir().join(format!("portus-ledger-close-{}-{:016x}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Sqlite::open(&dir.join("ledger.db"), None).unwrap();
        store.insert_report("pod".into(), String::new(), (0..500).map(|i| record(i, "m", None)).collect()).await.unwrap();
        store.issue_key(keys::new_key("t", "k")).await.unwrap();
        store.close().await.unwrap();
        // A backup that copies the database file alone, as a careless one would.
        std::fs::copy(dir.join("ledger.db"), dir.join("copy.db")).unwrap();
        let copy = Sqlite::open(&dir.join("copy.db"), None).unwrap();
        assert_eq!((copy.count().await.unwrap(), copy.list_keys().await.unwrap().len()), (500, 1));
        drop((store, copy));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_key_version_survives_reopening_the_store() {
        let dir = std::env::temp_dir().join(format!("portus-ledger-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ledger.db");
        {
            let store = Sqlite::open(&path, None).unwrap();
            assert_eq!(store.key_version().await.unwrap(), 1);
            store.issue_key(keys::new_key("t", "k")).await.unwrap();
        }
        let store = Sqlite::open(&path, None).unwrap();
        let v = store.key_version().await.unwrap();
        assert!(v > 1, "a restart keeps the version");
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn the_after_id_cursor_pages_without_repeats_even_when_timestamps_tie(b: Backend) {
        let store = b.open(None).await;
        // Five rows, three sharing one timestamp: a since_us page boundary repeats them.
        let rows: Vec<UsageRecord> = [10, 20, 20, 20, 30].iter().map(|ts| record(*ts, "m", None)).collect();
        store.insert_report("pod".into(), String::new(), rows.clone()).await.unwrap();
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
        store.sync_spend(None, vec![spend("mcp/calls", &subject, "DAILY", 79, Some(&shape))], 1_000).await.unwrap();
        assert_eq!(store.events_pending().await.unwrap(), 0);
        store.sync_spend(None, vec![spend("mcp/calls", &subject, "DAILY", 30, Some(&shape))], 1_000).await.unwrap();
        let due = store.due_events(1_000, 10).await.unwrap();
        let kinds: Vec<serde_json::Value> = due.iter().map(|p| serde_json::from_str(&p.body).unwrap()).collect();
        assert_eq!(kinds.iter().map(|e| e["threshold_pct"].as_u64().unwrap()).collect::<Vec<_>>(), vec![80, 100], "109 of 100 crosses both");
        assert_eq!((kinds[0]["key_name"].as_str(), kinds[0]["user"].as_str(), kinds[0]["key_labels"]["expert"].as_str()), (Some("ns"), Some("alice@example.com"), Some("ns")));
        for p in &due {
            store.event_delivered(p.id).await.unwrap();
        }
        store.sync_spend(None, vec![spend("mcp/calls", &subject, "DAILY", 5, Some(&shape))], 1_000).await.unwrap();
        assert_eq!(store.events_pending().await.unwrap(), 0, "each threshold once");
        let mut refused = record(2_000, "tools/call", None);
        refused.dialect = "mcp".into();
        refused.served_model = "qompass.fleet_report".into();
        refused.refusal = "tool_not_allowed".into();
        refused.key_id = key.id;
        let mut unauth = record(2_001, "tools/call", None);
        unauth.refusal = "unauthenticated".into();
        store.insert_report("pod".into(), String::new(), vec![refused, unauth, record(2_002, "m", Some((1, 1)))]).await.unwrap();
        let due = store.due_events(3_000, 10).await.unwrap();
        assert_eq!(due.len(), 1, "only configured refusal kinds");
        let e: serde_json::Value = serde_json::from_str(&due[0].body).unwrap();
        assert_eq!((e["type"].as_str(), e["tool"].as_str(), e["key_labels"]["expert"].as_str()), (Some("refusal"), Some("qompass.fleet_report"), Some("ns")));
        // No webhook configured: no outbox writes.
        let quiet = b.open(None).await;
        quiet.sync_spend(None, vec![spend("mcp/calls", "7", "DAILY", 500, Some(&shape))], 1_000).await.unwrap();
        let mut r = record(1, "m", None);
        r.refusal = "budget_exhausted".into();
        quiet.insert_report("pod".into(), String::new(), vec![r]).await.unwrap();
        assert_eq!(quiet.events_pending().await.unwrap(), 0);
    }

    async fn labels_ride_on_export_and_by_key_summary_rows(b: Backend) {
        let store = b.open(None).await;
        let (key, _) = store.issue_key(NewKey { labels: [("owner".to_string(), "alice".to_string())].into_iter().collect(), ..keys::new_key("t", "k") }).await.unwrap();
        let mut r = record(5, "m", Some((1, 1)));
        r.key_id = key.id;
        store.insert_report("pod".into(), String::new(), vec![r, record(6, "m", None)]).await.unwrap();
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
        let dir = std::env::temp_dir().join(format!("portus-ledger-budget-{:016x}", rand::random::<u64>()));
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

    /// A file a 0.10.0 or 0.10.1 ledger wrote: the tools rewrite has run, so
    /// an empty tool list there was chosen and means none; only the models
    /// rewrite is still owed.
    #[tokio::test]
    async fn a_0_10_1_file_rewrites_only_empty_model_lists() {
        let dir = std::env::temp_dir().join(format!("portus-ledger-models-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ledger.db");
        let store = Sqlite::open(&path, None).unwrap();
        let (key, _) = store.issue_key(keys::new_key("t", "expert")).await.unwrap();
        store.close().await.unwrap();
        drop(store);
        Connection::open(&path).unwrap().execute_batch("DELETE FROM meta WHERE key = 'empty_models_to_any'").unwrap();
        let store = Sqlite::open(&path, None).unwrap();
        let row = store.list_keys().await.unwrap().into_iter().find(|k| k.id == key.id).unwrap();
        assert_eq!((row.allowed_models, row.allowed_tools), (vec!["*".to_string()], Vec::<String>::new()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn keys_stored_with_empty_allow_lists_become_any_once() {
        let dir = std::env::temp_dir().join(format!("portus-ledger-tools-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.db");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE api_keys (id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, tenant TEXT NOT NULL, name TEXT NOT NULL,
                 allowed_models TEXT NOT NULL, allowed_tools TEXT NOT NULL DEFAULT '', external INTEGER NOT NULL, created_unix_micros INTEGER NOT NULL,
                 revoked_unix_micros INTEGER, expires_unix_secs INTEGER);
                 INSERT INTO api_keys VALUES (7, x'00', 't', 'expert', '', '', 0, 1, NULL, NULL);
                 INSERT INTO api_keys VALUES (8, x'01', 't', 'reader', 'claude-*', 'github.*', 0, 1, NULL, NULL);",
            )
            .unwrap();
        }
        async fn tools(s: &Sqlite) -> Vec<(u64, Vec<String>, Vec<String>)> {
            let mut t: Vec<_> = s.list_keys().await.unwrap().into_iter().map(|k| (k.id, k.allowed_tools, k.allowed_models)).collect();
            t.sort();
            t
        }
        let v = |l: &str| vec![l.to_string()];
        let old = [(7, v("*"), v("*")), (8, v("github.*"), v("claude-*"))];
        let store = Sqlite::open(&path, None).unwrap();
        assert_eq!(tools(&store).await[..2], old, "each empty list kept its old meaning, any");
        let version = store.key_version().await.unwrap();
        assert!(version > 1, "data planes holding the old snapshot reload it");
        let (fresh, _) = store.issue_key(keys::new_key("t", "new")).await.unwrap();
        let issued = store.key_version().await.unwrap();
        drop(store);
        let store = Sqlite::open(&path, None).unwrap();
        let after = tools(&store).await;
        assert_eq!(after.iter().find(|(id, ..)| *id == fresh.id).map(|(_, t, m)| (t.len(), m.len())), Some((0, 0)), "a key issued empty after the rewrite stays empty");
        assert_eq!(after[..2], old);
        assert_eq!(store.key_version().await.unwrap(), issued, "a second start changes nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn an_empty_batch_is_a_no_op(b: Backend) {
        let store = b.open(None).await;
        assert_eq!(store.insert_report("pod".into(), String::new(), vec![]).await.unwrap(), 0);
        assert_eq!(store.count().await.unwrap(), 0);
    }

    /// Two stores on one Postgres database: two ledger replicas.
    mod replicas {
        use super::*;
        use crate::store::postgres::tests::shared;

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn usage_writes_stuck_in_a_queue_leave_connections_for_syncs_and_readiness() {
            let db = shared(1, None).await;
            let store = &db.stores[0];
            // Hold the usage-insert lock from outside, as a slow write would:
            // every usage write waits for it.
            let url = std::env::var("LEDGER_TEST_POSTGRES_URL").unwrap();
            let (locker, conn) = url.parse::<deadpool_postgres::tokio_postgres::Config>().unwrap().connect(deadpool_postgres::tokio_postgres::NoTls).await.unwrap();
            tokio::spawn(conn);
            locker.batch_execute("SELECT pg_advisory_lock(hashtext('portus-ledger/usage-insert'))").await.unwrap();
            let writes = futures::future::join_all((0..24u64).map(|i| store.insert_report("pod".into(), String::new(), vec![record(NOW + i, "m", None)])));
            let others = async {
                // Once a usage write waits on the lock, the rest queue behind it.
                let waiting = async {
                    while locker.query_one("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted", &[]).await.unwrap().get::<_, i64>(0) == 0 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                tokio::time::timeout(Duration::from_secs(5), waiting).await.expect("a usage write waits on the lock within 5 s");
                let shape = Shape { limit: 1_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
                let answered = tokio::time::timeout(Duration::from_secs(3), async {
                    store.ping().await.unwrap();
                    store.sync_spend(None, vec![spend("llm/daily", "7", "DAILY", 10, Some(&shape))], NOW).await.unwrap();
                    store.key_version().await.unwrap();
                })
                .await;
                locker.batch_execute("SELECT pg_advisory_unlock(hashtext('portus-ledger/usage-insert'))").await.unwrap();
                answered
            };
            let (written, answered) = futures::future::join(writes, others).await;
            assert!(answered.is_ok(), "readiness, a sync and the key version waited behind queued usage writes");
            assert!(written.iter().all(|w| matches!(w, Ok(1) | Err(StoreError::Unavailable(_)))), "{written:?}");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn migrate_only_reads_its_source_and_names_the_step_an_old_file_needs() {
            let dir = std::env::temp_dir().join(format!("portus-ledger-migrate-ro-{:016x}", rand::random::<u64>()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("ledger.db");
            // A ledger from before 0.7.3: no upstream_client column.
            let old = Connection::open(&path).unwrap();
            old.execute_batch(&SCHEMA.replace(",\n    upstream_client TEXT NOT NULL DEFAULT ''", "")).unwrap();
            drop(old);
            let columns = || Connection::open(&path).unwrap().prepare("SELECT name FROM pragma_table_info('usage')").unwrap().query_map([], |r| r.get::<_, String>(0)).unwrap().count();
            let before = columns();
            let db = shared(1, None).await;
            let refused = db.stores[0].migrate_from_sqlite(&path).await;
            assert!(matches!(&refused, Err(StoreError::Failed(m)) if m.contains("start the ledger once")), "{refused:?}");
            assert_eq!(columns(), before, "the source was not changed");
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn migrate_copies_a_sqlite_ledger_into_postgres_whole_and_only_into_an_empty_one() {
            let dir = std::env::temp_dir().join(format!("portus-ledger-migrate-{:016x}", rand::random::<u64>()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("ledger.db");
            let src = Sqlite::open(&path, Some(EventConfig::parse("50", "none").unwrap())).unwrap();
            let (kept, _) = src.issue_key(keys::new_key("team-a", "kept")).await.unwrap();
            let (gone, _) = src.issue_key(keys::new_key("team-a", "gone")).await.unwrap();
            src.revoke_key(gone.id).await.unwrap();
            let shape = Shape { limit: 100, unit: "TOKENS".into(), per: "KEY".into(), fail_open: true, subject_limit: 0 };
            src.sync_spend(None, vec![spend("llm/daily", &kept.id.to_string(), "DAILY", 60, Some(&shape))], NOW).await.unwrap();
            src.insert_report("pod".into(), String::new(), (0..1_234).map(|i| record(NOW + i, "m", Some((1, 2)))).collect()).await.unwrap();
            let version = src.key_version().await.unwrap();
            let want = (src.key_snapshot(version).await.unwrap().keys, src.list_keys().await.unwrap(), src.limits(NOW).await.unwrap(), src.export(0, None, 5_000).await.unwrap(), src.events_pending().await.unwrap());
            src.close().await.unwrap();
            drop(src);

            let db = shared(1, None).await;
            let pg = &db.stores[0];
            let copied = pg.migrate_from_sqlite(&path).await.unwrap();
            assert_eq!(copied, vec![("api_keys", 2), ("policies", 1), ("spend", 1), ("usage", 1_234), ("outbox", 1)]);
            let moved = pg.key_version().await.unwrap();
            assert!(moved > version, "data planes must take the new snapshot: {moved} after {version}");
            let got = (pg.key_snapshot(moved).await.unwrap().keys, pg.list_keys().await.unwrap(), pg.limits(NOW).await.unwrap(), pg.export(0, None, 5_000).await.unwrap(), pg.events_pending().await.unwrap());
            assert_eq!(got, want);
            pg.insert_report("pod".into(), String::new(), vec![record(NOW + 10_000, "m", None)]).await.unwrap();
            let last = pg.export(0, None, 5_000).await.unwrap().last().unwrap().id;
            assert!(last > 1_234, "new rows number after the copied ones: {last}");
            let again = pg.migrate_from_sqlite(&path).await;
            assert!(matches!(&again, Err(StoreError::Failed(m)) if m.contains("not empty")), "{again:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// Keys stored before 0.10.0 with no tool list: of two replicas
        /// starting together exactly one rewrites them to any tool and moves
        /// the key version once; a key issued empty later stays empty.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn replicas_starting_together_rewrite_empty_tool_lists_once() {
            let db = shared(1, None).await;
            // As a 0.9 ledger left it: two keys, one with no tool list, no marker.
            let (empty, _) = db.stores[0].issue_key(keys::new_key("t", "expert")).await.unwrap();
            let (named, _) = db.stores[0].issue_key(NewKey { allowed_tools: vec!["github.*".into()], ..keys::new_key("t", "reader") }).await.unwrap();
            db.execute("DELETE FROM meta WHERE key IN ('empty_tools_to_any', 'empty_models_to_any')").await;
            let before = db.stores[0].key_version().await.unwrap();
            let replicas = db.open_together(2).await;
            let tools = |rows: Vec<KeyRow>, id: u64| rows.into_iter().find(|k| k.id == id).map(|k| k.allowed_tools).unwrap();
            let rows = replicas[1].list_keys().await.unwrap();
            assert_eq!((tools(rows.clone(), empty.id), tools(rows.clone(), named.id)), (vec!["*".to_string()], vec!["github.*".to_string()]));
            assert_eq!(rows.into_iter().find(|k| k.id == empty.id).map(|k| k.allowed_models), Some(vec!["*".to_string()]), "models too");
            let after = replicas[0].key_version().await.unwrap();
            assert!(after > before, "data planes holding the old snapshot reload it");
            assert_eq!(db.stores[0].key_snapshot(after).await.unwrap().keys.len(), 2);
            // One bump: a second replica that also rewrote would have moved it again.
            let (fresh, _) = replicas[0].issue_key(keys::new_key("t", "new")).await.unwrap();
            let issued = replicas[0].key_version().await.unwrap();
            drop(replicas);
            let restarted = db.open_together(1).await;
            let fresh_row = restarted[0].list_keys().await.unwrap().into_iter().find(|k| k.id == fresh.id).unwrap();
            assert_eq!((fresh_row.allowed_tools, fresh_row.allowed_models), (Vec::new(), Vec::new()), "a key issued empty after the rewrite stays empty");
            assert_eq!(restarted[0].key_version().await.unwrap(), issued, "a restart rewrites nothing");
        }

        /// A SQLite file no 0.10 ledger has opened still means "any tool" by
        /// an empty list: migrate refuses it and names the step.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn migrate_refuses_a_sqlite_file_without_the_tool_list_rewrite() {
            let dir = std::env::temp_dir().join(format!("portus-ledger-migrate-tools-{:016x}", rand::random::<u64>()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("ledger.db");
            let src = Sqlite::open(&path, None).unwrap();
            let (key, _) = src.issue_key(keys::new_key("t", "expert")).await.unwrap();
            src.close().await.unwrap();
            drop(src);
            // As 0.9 left it: the list is empty and the rewrite never ran.
            Connection::open(&path).unwrap().execute_batch("DELETE FROM meta WHERE key = 'empty_tools_to_any'").unwrap();
            let db = shared(1, None).await;
            let pg = &db.stores[0];
            let refused = pg.migrate_from_sqlite(&path).await;
            assert!(matches!(&refused, Err(StoreError::Failed(m)) if m.contains("0.10.0 rewrite of empty allowed_tools") && m.contains("start the ledger once")), "{refused:?}");
            assert!(pg.list_keys().await.unwrap().is_empty(), "nothing was copied");
            // Started once with this version, the file migrates with the rewritten list.
            Sqlite::open(&path, None).unwrap().close().await.unwrap();
            pg.migrate_from_sqlite(&path).await.unwrap();
            assert_eq!(pg.list_keys().await.unwrap().into_iter().find(|k| k.id == key.id).map(|k| k.allowed_tools), Some(vec!["*".to_string()]));
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn two_replicas_add_to_one_counter_and_report_each_threshold_once() {
            let db = shared(2, Some(EventConfig::parse("50,100", "none").unwrap())).await;
            let (a, b) = (&db.stores[0], &db.stores[1]);
            let shape = Shape { limit: 1_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
            for _ in 0..50 {
                // Opposite orders in the two batches: rows are locked in one order, so no deadlock.
                let (x, y) = tokio::join!(
                    a.sync_spend(None, vec![spend("p", "7", "DAILY", 10, Some(&shape)), spend("p", "8", "DAILY", 10, Some(&shape))], NOW),
                    b.sync_spend(None, vec![spend("p", "8", "DAILY", 10, Some(&shape)), spend("p", "7", "DAILY", 10, Some(&shape))], NOW),
                );
                x.unwrap();
                y.unwrap();
            }
            let totals = b.sync_spend(None, vec![spend("p", "7", "DAILY", 0, None), spend("p", "8", "DAILY", 0, None)], NOW).await.unwrap();
            assert_eq!((total(&totals[0]), total(&totals[1])), (1_000, 1_000), "no delta lost between replicas");
            assert_eq!(a.events_pending().await.unwrap(), 4, "50 % and 100 % once per subject");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn a_policy_row_is_rewritten_only_when_its_shape_changes_or_once_a_minute() {
            let db = shared(1, None).await;
            let store = &db.stores[0];
            let shape = Shape { limit: 1_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
            let updated = |now| async move { store.limits(now).await.unwrap()[0].updated_unix_micros };
            store.sync_spend(None, vec![spend("p", "a", "DAILY", 1, Some(&shape))], NOW).await.unwrap();
            store.sync_spend(None, vec![spend("p", "a", "DAILY", 1, Some(&shape))], NOW + 30_000_000).await.unwrap();
            assert_eq!(updated(NOW + 30_000_000).await, NOW, "same shape within a minute: not rewritten");
            store.sync_spend(None, vec![spend("p", "a", "DAILY", 1, Some(&Shape { limit: 2_000, ..shape.clone() }))], NOW + 40_000_000).await.unwrap();
            assert_eq!((updated(NOW + 40_000_000).await, store.limits(NOW + 40_000_000).await.unwrap()[0].limit), (NOW + 40_000_000, 2_000), "a new limit is written at once");
            store.sync_spend(None, vec![spend("p", "a", "DAILY", 1, Some(&Shape { limit: 2_000, ..shape.clone() }))], NOW + 101_000_000).await.unwrap();
            assert_eq!(updated(NOW + 101_000_000).await, NOW + 101_000_000, "touched after a minute so /v1/limits keeps it");
        }

        /// Not a pass/fail test: the latency of one tick's sync from each of
        /// four data planes holding 1000 subjects of one policy, all at once,
        /// as `cargo test … -- --ignored --nocapture sync_latency` prints it.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "measurement; needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn sync_latency_with_four_data_planes_of_1000_subjects() {
            let db = shared(4, None).await;
            let shape = Shape { limit: 1_000_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: false, subject_limit: 0 };
            let batch = |pod: usize| (0..1000).map(|i| spend("llm/daily", &format!("{}", i * 7 + pod), "DAILY", 10, Some(&shape))).collect::<Vec<_>>();
            let mut all = Vec::new();
            for _ in 0..20 {
                let ticks = db.stores.iter().enumerate().map(|(pod, store)| {
                    let b = batch(pod);
                    async move {
                        let t = std::time::Instant::now();
                        store.sync_spend(None, b, NOW).await.unwrap();
                        t.elapsed()
                    }
                });
                all.extend(futures::future::join_all(ticks).await);
            }
            all.sort();
            let pct = |p: usize| all[(all.len() * p / 100).min(all.len() - 1)];
            println!("4 data planes x 1000 subjects, 20 ticks: p50 {:?}, p90 {:?}, max {:?}", pct(50), pct(90), all[all.len() - 1]);
        }

        /// Usage inserts take one advisory lock (USAGE_INSERT_LOCK), so ids
        /// commit in order; this is the ceiling that puts on ingest, as
        /// `cargo test … -- --ignored --nocapture insert_throughput` prints it.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "measurement; needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn insert_throughput_under_the_usage_insert_lock() {
            let db = shared(4, None).await;
            for (batch, writers) in [(1, 16), (64, 16), (512, 8)] {
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                let started = std::time::Instant::now();
                let runs = (0..writers).map(|w| {
                    let store = &db.stores[w % db.stores.len()];
                    async move {
                        let mut batches = 0u64;
                        while std::time::Instant::now() < deadline {
                            let rows = (0..batch).map(|i| record(NOW + (w * 1_000_000_000 + batches as usize * batch + i) as u64, "m", Some((1, 1)))).collect();
                            store.insert_report(format!("pod-{w}"), String::new(), rows).await.unwrap();
                            batches += 1;
                        }
                        batches
                    }
                });
                let batches: u64 = futures::future::join_all(runs).await.into_iter().sum();
                let secs = started.elapsed().as_secs_f64();
                println!("{writers} writers on 4 replicas, {batch} rows a batch: {:.0} batches/s, {:.0} rows/s", batches as f64 / secs, (batches * batch as u64) as f64 / secs);
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs Postgres: set LEDGER_TEST_POSTGRES_URL"]
        async fn a_key_change_on_one_replica_is_the_other_replicas_snapshot() {
            let db = shared(2, None).await;
            let (a, b) = (&db.stores[0], &db.stores[1]);
            let (row, _) = a.issue_key(keys::new_key("t", "k")).await.unwrap();
            let issued = a.key_version().await.unwrap();
            assert_eq!(b.key_version().await.unwrap(), issued);
            assert_eq!(b.key_snapshot(issued).await.unwrap(), a.key_snapshot(issued).await.unwrap(), "the same version names the same keys");
            // The revoke alone, nothing published after it: the other
            // replica still sees a newer version without the key.
            assert!(b.revoke_key(row.id).await.unwrap());
            let revoked = a.key_version().await.unwrap();
            assert!(revoked > issued);
            assert!(a.key_snapshot(revoked).await.unwrap().keys.is_empty());
        }
    }
}
