//! Portus AI gateway ledger: the companion service that keeps everything
//! with state so the data plane can stay pure. It receives usage records
//! over gRPC and stores them, issues and revokes API keys, and pushes key
//! snapshots to every data plane.
//!
//! Configuration (environment):
//! - `LEDGER_GRPC_ADDR` (default `0.0.0.0:9444`): ingest + key distribution.
//! - `LEDGER_HTTP_ADDR` (default `0.0.0.0:8083`): `/healthz`, `/readyz` and
//!   `/metrics` open; `/export.jsonl?since_us=<µs>&limit=<n>`,
//!   `/v1/summary?hours=&by=key|subject|model|tool|tenant|route`,
//!   `/v1/series?hours=&bucket_secs=&by=`, `/v1/limits` and the key API `/v1/keys`
//!   (`/export.jsonl?after_id=<row id>` pages by row id; the response names
//!   the next cursor in `x-portus-next-after-id`)
//!   (GET, POST, PATCH `/v1/keys/{id}`, DELETE) behind bearer
//!   `LEDGER_ADMIN_TOKEN` (the admin API is disabled when it is unset).
//! - `LEDGER_OPEN_READS=true`: serve `/export.jsonl` and `/v1/summary`
//!   without the token (usage rows name keys, tenants and subjects; only for
//!   a ledger nothing but operators can reach).
//! - `LEDGER_DB_PATH` (default `/data/ledger.db`).
//! - `GRPC_TLS_CA`, `GRPC_TLS_CERT`, `GRPC_TLS_KEY` (required): serve mutual
//!   TLS and accept only data plane certificates (a URI SAN naming a
//!   Gateway); the files are re-read while the ledger runs. A data plane
//!   touches only its own namespace's budgets and those its controller-signed
//!   grant names.

mod budget;
mod events;
mod jwks;
mod keys;
mod store;

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use portus_types::proto::portus::ledger::v1::budget_server::{Budget, BudgetServer};
use portus_types::proto::portus::ledger::v1::key_distribution_server::{KeyDistribution, KeyDistributionServer};
use portus_types::proto::portus::ledger::v1::ledger_ingest_server::{LedgerIngest, LedgerIngestServer};
use portus_types::proto::portus::ledger::v1::{
    DeclareAck, KeySnapshot, KeyWatchRequest, PolicyDeclaration, ReportAck, SyncRequest, SyncResponse, UsageBatch,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Status};

use keys::{KeyPatch, KeyRow, NewKey};
use store::{GroupBy, Store};

#[derive(Default)]
struct Stats {
    batches: AtomicU64,
    records: AtomicU64,
    write_errors: AtomicU64,
    syncs: AtomicU64,
    synced_tokens: AtomicU64,
    events_delivered: AtomicU64,
    events_failed: AtomicU64,
    events_dropped: AtomicU64,
    /// Usage rows dropped because they lie outside the reporter's scope.
    out_of_scope: AtomicU64,
    /// The data planes' own drop counters, as last reported, per Gateway and
    /// node (the node name is the client's: at most MAX_NODES_PER_GATEWAY).
    dataplane_dropped: std::sync::Mutex<std::collections::HashMap<(String, String), std::collections::HashMap<String, u64>>>,
}

/// Node names tracked per Gateway for `dataplane_dropped`, as the controller
/// bounds the node ids it tracks.
const MAX_NODES_PER_GATEWAY: usize = 256;

type Done<T> = oneshot::Sender<rusqlite::Result<T>>;

/// Every storage operation queues to the one SQLite thread.
enum Op {
    Write { node: String, records: Vec<portus_types::proto::portus::ledger::v1::UsageRecord>, done: Done<usize> },
    Export { since: u64, after_id: Option<i64>, limit: usize, done: Done<Vec<store::Row>> },
    Summary { since: u64, by: GroupBy, done: Done<Vec<store::Summary>> },
    Series { since: u64, bucket_micros: u64, by: GroupBy, done: Done<Vec<store::Summary>> },
    Count(Done<u64>),
    IssueKey { new: NewKey, done: Done<(KeyRow, String)> },
    Declare { policies: Vec<budget::Declared>, now_micros: u64, done: Done<usize> },
    DueEvents { now_micros: u64, limit: usize, done: Done<Vec<events::Pending>> },
    EventDelivered { id: i64, done: Done<()> },
    EventFailed { id: i64, attempts: u32, now_micros: u64, done: Done<bool> },
    EventsPending(Done<u64>),
    Limits { now_micros: u64, done: Done<Vec<budget::PolicyLimits>> },
    UpdateKey { id: u64, patch: KeyPatch, done: Done<Option<KeyRow>> },
    RevokeKey { id: u64, done: Done<bool> },
    /// Revoke keys whose expiry has passed; how many.
    ExpireKeys { now_secs: u64, done: Done<usize> },
    ListKeys(Done<Vec<KeyRow>>),
    /// Advance the persisted version and build the snapshot at it.
    NextKeySnapshot(Done<KeySnapshot>),
    SyncSpend { req: SyncRequest, now_micros: u64, done: Done<Option<budget::Synced>> },
    PruneSpend { now_micros: u64, done: Done<usize> },
}

fn storage_thread(mut store: Store, mut ops: mpsc::Receiver<Op>) {
    while let Some(op) = ops.blocking_recv() {
        match op {
            Op::Write { node, records, done } => {
                let _ = done.send(store.insert_batch(&node, &records));
            }
            Op::Export { since, after_id, limit, done } => {
                let _ = done.send(store.export(since, after_id, limit));
            }
            Op::Summary { since, by, done } => {
                let _ = done.send(store.summary(since, by));
            }
            Op::Series { since, bucket_micros, by, done } => {
                let _ = done.send(store.series(since, bucket_micros, by));
            }
            Op::Count(done) => {
                let _ = done.send(store.count());
            }
            Op::IssueKey { new, done } => {
                let _ = done.send(store.issue_key(&new));
            }
            Op::Declare { policies, now_micros, done } => {
                let _ = done.send(store.declare(&policies, now_micros));
            }
            Op::DueEvents { now_micros, limit, done } => {
                let _ = done.send(store.due_events(now_micros, limit));
            }
            Op::EventDelivered { id, done } => {
                let _ = done.send(store.event_delivered(id));
            }
            Op::EventFailed { id, attempts, now_micros, done } => {
                let _ = done.send(store.event_failed(id, attempts, now_micros));
            }
            Op::EventsPending(done) => {
                let _ = done.send(store.events_pending());
            }
            Op::Limits { now_micros, done } => {
                let _ = done.send(store.limits(now_micros));
            }
            Op::UpdateKey { id, patch, done } => {
                let _ = done.send(store.update_key(id, &patch));
            }
            Op::RevokeKey { id, done } => {
                let _ = done.send(store.revoke_key(id));
            }
            Op::ExpireKeys { now_secs, done } => {
                let _ = done.send(store.expire_keys(now_secs));
            }
            Op::ListKeys(done) => {
                let _ = done.send(store.list_keys());
            }
            Op::NextKeySnapshot(done) => {
                let _ = done.send(store.bump_key_version().and_then(|v| store.key_snapshot(v)));
            }
            Op::SyncSpend { req, now_micros, done } => {
                // Data planes before 0.2.9 send no shape; the spend still counts.
                let shape = (req.limit > 0).then(|| budget::Shape { limit: req.limit, unit: req.unit.clone(), per: req.per.clone(), fail_open: req.fail_open, subject_limit: req.subject_limit });
                let _ = done.send(store.sync_spend(&req.policy, &req.subject, &req.window, req.spent_delta, now_micros, shape.as_ref()));
            }
            Op::PruneSpend { now_micros, done } => {
                let _ = done.send(store.prune_spend(now_micros));
            }
        }
    }
}

/// Shared by the gRPC services and the HTTP API.
struct Shared {
    ops: mpsc::Sender<Op>,
    stats: Stats,
    /// Latest key snapshot; every data plane holds the receiver.
    keys: watch::Sender<Arc<KeySnapshot>>,
    key_version: AtomicU64,
    admin_token: Option<String>,
    /// Serve the usage reads without the admin token.
    open_reads: bool,
    /// OAuth issuers' JWKS as last fetched, attached to every key snapshot.
    jwks: std::sync::Mutex<Vec<portus_types::proto::portus::ledger::v1::JwksEntry>>,
}

impl Shared {
    async fn run<T: Send + 'static>(&self, make: impl FnOnce(Done<T>) -> Op) -> Result<T, String> {
        let (tx, rx) = oneshot::channel();
        self.ops.send(make(tx)).await.map_err(|_| "storage thread is gone".to_string())?;
        match rx.await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("storage thread dropped the request".to_string()),
        }
    }

    /// Rebuild and publish the key snapshot after a change. The version is
    /// persisted by the store, so a restarted ledger never republishes a
    /// number a data plane has already seen.
    async fn publish_keys(&self) -> Result<(), String> {
        let mut snapshot = self.run(Op::NextKeySnapshot).await?;
        snapshot.issuers = self.jwks.lock().map(|j| j.clone()).unwrap_or_default();
        self.key_version.store(snapshot.version, Ordering::Relaxed);
        log::info!("key snapshot v{}: {} live keys, {} OAuth issuers", snapshot.version, snapshot.keys.len(), snapshot.issuers.len());
        // send_replace, not send: `send` leaves the value untouched when no
        // data plane is connected, and the next one to connect would get a
        // stale snapshot.
        self.keys.send_replace(Arc::new(snapshot));
        Ok(())
    }
}

// ---- gRPC ----

/// Which namespaces' policies and usage a data plane's call may touch: its
/// Gateway's own, plus those a controller-signed grant (metadata
/// [`portus_types::mtls::GRANT_METADATA`]) gives that Gateway. No grant, or
/// one that does not verify, leaves the own namespace only.
struct Scope {
    gateway: (String, String),
    namespaces: std::collections::BTreeSet<String>,
    /// Host patterns of the Gateway's AI routes, from its grant ("*" any,
    /// "*.example.com" a wildcard); none without a valid grant.
    hosts: Vec<String>,
}

/// `host` (a request Host, port removed) matches route host `pattern`:
/// "*" any, "*.example.com" any name under example.com, else exactly.
fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some("") => true,
        Some(suffix) => suffix.starts_with('.') && host.len() > suffix.len() && host.to_ascii_lowercase().ends_with(&suffix.to_ascii_lowercase()),
        None => pattern.eq_ignore_ascii_case(host),
    }
}

static GRANT_LOG: portus_types::mtls::LogLimit = portus_types::mtls::LogLimit::new(std::time::Duration::from_secs(10));
static REFUSED_LOG: portus_types::mtls::LogLimit = portus_types::mtls::LogLimit::new(std::time::Duration::from_secs(10));

impl Scope {
    fn of<T>(request: &Request<T>, grants: &Grants) -> Result<Self, Status> {
        let gateway = portus_types::mtls::peer_gateway(request)?;
        let mut namespaces = std::collections::BTreeSet::from([gateway.0.clone()]);
        let mut hosts = Vec::new();
        if let Some(grant) = request.metadata().get_bin(portus_types::mtls::GRANT_METADATA) {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
            let granted = grant.to_bytes().map_err(|e| e.to_string()).and_then(|g| grants.tls.verify_grant(&g, &gateway, &grants.signer, now));
            match granted {
                Ok(granted) => {
                    namespaces.extend(granted.namespaces);
                    hosts = granted.hosts;
                }
                Err(e) => {
                    if let Some(held) = GRANT_LOG.allow() {
                        log::warn!("ignoring the ledger grant of Gateway {}/{}: {e}; its own namespace only ({held} similar lines held back)", gateway.0, gateway.1);
                    }
                }
            }
        }
        Ok(Self { gateway, namespaces, hosts })
    }

    /// A usage row this Gateway may report: on one of its AI routes' hosts,
    /// for a key that exists with the row's tenant (key_id 0: an OAuth
    /// subject, which the ledger has no record of), and, for a refusal whose
    /// `rule` names an AIUsagePolicy (else "key"/"jwt"), in its scope.
    /// It can still put usage of a real key on its own routes.
    fn keeps(&self, row: &portus_types::proto::portus::ledger::v1::UsageRecord, tenants: &std::collections::HashMap<u64, &str>) -> bool {
        let host = row.route_host.rsplit_once(':').map_or(row.route_host.as_str(), |(h, _)| h);
        let on_my_routes = !host.is_empty() && self.hosts.iter().any(|p| host_matches(p, host));
        let key_ok = row.key_id == 0 || tenants.get(&row.key_id).is_some_and(|t| *t == row.tenant);
        on_my_routes && key_ok && (!row.rule.contains('/') || self.allows(&row.rule))
    }

    fn allows(&self, what: &str) -> bool {
        self.namespaces.contains(what.split_once('/').map_or("", |(ns, _)| ns))
    }

    /// `what` (an AIUsagePolicy's namespace/name) is in a namespace this
    /// call may touch.
    fn allow(&self, what: &str) -> Result<(), Status> {
        if self.allows(what) {
            return Ok(());
        }
        let (ns, name) = &self.gateway;
        if let Some(held) = REFUSED_LOG.allow() {
            log::warn!("refused Gateway {ns}/{name} touching {what}, outside the namespaces it may use ({held} similar refusals held back)");
        }
        Err(Status::permission_denied(format!(
            "Gateway {ns}/{name} may use the budgets of namespaces {:?}, not {what}: an AIRoute in that namespace must attach to this Gateway",
            self.namespaces
        )))
    }
}

/// Shortest key `POST /v1/keys` imports: 128 bits as hex.
const MIN_IMPORTED_KEY_LEN: usize = 32;

/// What a grant is checked against: the CA bundle (the ledger's TLS
/// material) and the DNS name the signing certificate must carry, the
/// controller's (`PORTUS_GRANT_SIGNER`).
struct Grants {
    tls: Arc<portus_types::mtls::TlsMaterial>,
    signer: String,
}

struct Ingest(Arc<Shared>, Arc<Grants>);

#[tonic::async_trait]
impl LedgerIngest for Ingest {
    async fn report(&self, request: Request<UsageBatch>) -> Result<tonic::Response<ReportAck>, Status> {
        let scope = Scope::of(&request, &self.1)?;
        let mut batch = request.into_inner();
        // Out-of-scope rows are dropped one by one, never the batch: the data
        // plane retries a refused batch, so one bad row would stall the rest.
        let before = batch.records.len();
        let keys = self.0.keys.borrow().clone();
        let tenants: std::collections::HashMap<u64, &str> = keys.keys.iter().map(|k| (k.id, k.tenant.as_str())).collect();
        batch.records.retain(|r| scope.keeps(r, &tenants));
        let dropped = before - batch.records.len();
        if dropped > 0 {
            self.0.stats.out_of_scope.fetch_add(dropped as u64, Ordering::Relaxed);
            let (ns, name) = &scope.gateway;
            if let Some(held) = REFUSED_LOG.allow() {
                log::warn!("dropped {dropped} usage rows from Gateway {ns}/{name}: a host not on its AI routes, an unknown key or one of another tenant, or a budget outside the namespaces it may use ({held} similar refusals held back)");
            }
        }
        if let Ok(mut m) = self.0.stats.dataplane_dropped.lock() {
            let nodes = m.entry(scope.gateway.clone()).or_default();
            if nodes.len() < MAX_NODES_PER_GATEWAY || nodes.contains_key(&batch.node) {
                nodes.insert(batch.node.clone(), batch.dropped_total);
            } else if let Some(held) = REFUSED_LOG.allow() {
                let (ns, name) = &scope.gateway;
                log::warn!("not tracking the drop counter of node {:?} of Gateway {ns}/{name}: max {MAX_NODES_PER_GATEWAY} nodes per Gateway ({held} similar lines held back)", batch.node);
            }
        }
        // Rows say which Gateway reported them; the node name alone is the client's.
        batch.node = format!("{}/{}/{}", scope.gateway.0, scope.gateway.1, batch.node);
        let n = batch.records.len();
        match self.0.run(|done| Op::Write { node: batch.node, records: batch.records, done }).await {
            Ok(written) => {
                self.0.stats.batches.fetch_add(1, Ordering::Relaxed);
                self.0.stats.records.fetch_add(written as u64, Ordering::Relaxed);
                Ok(tonic::Response::new(ReportAck { accepted: written as u64 }))
            }
            Err(e) => {
                self.0.stats.write_errors.fetch_add(1, Ordering::Relaxed);
                log::error!("storing a batch of {n} records failed: {e}");
                Err(Status::internal("write failed"))
            }
        }
    }
}

struct Spend(Arc<Shared>, Arc<Grants>);

#[tonic::async_trait]
impl Budget for Spend {
    async fn sync(&self, request: Request<SyncRequest>) -> Result<tonic::Response<SyncResponse>, Status> {
        let scope = Scope::of(&request, &self.1)?;
        let req = request.into_inner();
        if req.policy.is_empty() || req.subject.is_empty() {
            return Err(Status::invalid_argument("policy and subject are required"));
        }
        scope.allow(&req.policy)?;
        let now = now_micros();
        let delta = req.spent_delta;
        match self.0.run(|done| Op::SyncSpend { req, now_micros: now, done }).await {
            Ok(Some(s)) => {
                self.0.stats.syncs.fetch_add(1, Ordering::Relaxed);
                self.0.stats.synced_tokens.fetch_add(delta, Ordering::Relaxed);
                Ok(tonic::Response::new(SyncResponse { spent_total: s.spent_total, window_end_unix_micros: s.window_end_unix_micros }))
            }
            Ok(None) => Err(Status::invalid_argument("unknown budget window")),
            Err(e) => {
                log::error!("budget sync failed: {e}");
                Err(Status::internal("sync failed"))
            }
        }
    }

    async fn declare(&self, request: Request<PolicyDeclaration>) -> Result<tonic::Response<DeclareAck>, Status> {
        let scope = Scope::of(&request, &self.1)?;
        let req = request.into_inner();
        for p in req.policies.iter().filter(|p| !p.policy.is_empty()) {
            scope.allow(&p.policy)?;
        }
        let policies: Vec<budget::Declared> = req
            .policies
            .into_iter()
            .filter(|p| !p.policy.is_empty())
            .map(|p| budget::Declared {
                policy: p.policy,
                window: p.window,
                shape: budget::Shape { limit: p.limit, unit: p.unit, per: p.per, fail_open: p.fail_open, subject_limit: 0 },
            })
            .collect();
        match self.0.run(|done| Op::Declare { policies, now_micros: now_micros(), done }).await {
            Ok(n) => Ok(tonic::Response::new(DeclareAck { accepted: n as u64 })),
            Err(e) => {
                log::error!("policy declaration from {} failed: {e}", req.node);
                Err(Status::internal("declare failed"))
            }
        }
    }
}

fn now_micros() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(0)
}

struct Keys(Arc<Shared>);

#[tonic::async_trait]
impl KeyDistribution for Keys {
    type WatchKeysStream = Pin<Box<dyn Stream<Item = Result<KeySnapshot, Status>> + Send>>;

    async fn watch_keys(&self, request: Request<KeyWatchRequest>) -> Result<tonic::Response<Self::WatchKeysStream>, Status> {
        let node = request.into_inner().node;
        log::info!("data plane {node} watching API keys");
        // WatchStream yields the current value first, then every change.
        let stream = tokio_stream::wrappers::WatchStream::new(self.0.keys.subscribe()).map(|s| Ok(s.as_ref().clone()));
        Ok(tonic::Response::new(Box::pin(stream)))
    }
}

// ---- HTTP ----

#[derive(Deserialize, Default)]
struct ExportParams {
    #[serde(default)]
    since_us: u64,
    /// Row-id cursor: the rows stored after this one, in id order.
    after_id: Option<i64>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct IssuedKey {
    #[serde(flatten)]
    row: KeyRow,
    /// Shown once.
    key: String,
}

fn admin_ok(shared: &Shared, headers: &HeaderMap) -> Result<(), Box<Response>> {
    let Some(expected) = shared.admin_token.as_deref() else {
        return Err(Box::new((StatusCode::FORBIDDEN, "admin API disabled: set LEDGER_ADMIN_TOKEN").into_response()));
    };
    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    let same: bool = Sha256::digest(presented.as_bytes()).ct_eq(&Sha256::digest(expected.as_bytes())).into();
    if same { Ok(()) } else { Err(Box::new((StatusCode::UNAUTHORIZED, "invalid admin token").into_response())) }
}

fn storage_error(e: String) -> Response {
    log::error!("storage: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "storage error").into_response()
}

async fn health() -> &'static str {
    "ok"
}

/// Expiry of the gRPC server certificate in use (Unix seconds).
static GRPC_CERT_EXPIRY: std::sync::OnceLock<std::sync::atomic::AtomicI64> = std::sync::OnceLock::new();

async fn metrics(State(shared): State<Arc<Shared>>) -> Response {
    let stored = shared.run(Op::Count).await.unwrap_or(0);
    let dropped: u64 = shared.stats.dataplane_dropped.lock().map(|m| m.values().flat_map(|nodes| nodes.values()).sum()).unwrap_or(0);
    let live_keys = shared.keys.borrow().keys.len();
    let mut body = format!(
        "# TYPE ledger_batches_total counter\nledger_batches_total {}\n\
         # TYPE ledger_records_total counter\nledger_records_total {}\n\
         # TYPE ledger_write_errors_total counter\nledger_write_errors_total {}\n\
         # TYPE ledger_records_stored gauge\nledger_records_stored {}\n\
         # TYPE ledger_dataplane_dropped_total gauge\nledger_dataplane_dropped_total {}\n\
         # TYPE ledger_records_out_of_scope_total counter\nledger_records_out_of_scope_total {}\n\
         # TYPE ledger_api_keys_live gauge\nledger_api_keys_live {}\n\
         # TYPE ledger_key_snapshot_version gauge\nledger_key_snapshot_version {}\n\
         # TYPE ledger_budget_syncs_total counter\nledger_budget_syncs_total {}\n\
         # TYPE ledger_budget_tokens_total counter\nledger_budget_tokens_total {}\n\
         # TYPE ledger_events_pending gauge\nledger_events_pending {}\n\
         # TYPE ledger_events_delivered_total counter\nledger_events_delivered_total {}\n\
         # TYPE ledger_events_failed_total counter\nledger_events_failed_total {}\n\
         # TYPE ledger_events_dropped_total counter\nledger_events_dropped_total {}\n",
        shared.stats.batches.load(Ordering::Relaxed),
        shared.stats.records.load(Ordering::Relaxed),
        shared.stats.write_errors.load(Ordering::Relaxed),
        stored,
        dropped,
        shared.stats.out_of_scope.load(Ordering::Relaxed),
        live_keys,
        shared.key_version.load(Ordering::Relaxed),
        shared.stats.syncs.load(Ordering::Relaxed),
        shared.stats.synced_tokens.load(Ordering::Relaxed),
        shared.run(Op::EventsPending).await.unwrap_or(0),
        shared.stats.events_delivered.load(Ordering::Relaxed),
        shared.stats.events_failed.load(Ordering::Relaxed),
        shared.stats.events_dropped.load(Ordering::Relaxed),
    );
    if let Some(not_after) = GRPC_CERT_EXPIRY.get() {
        body += &format!(
            "# HELP portus_cert_expiry_timestamp_seconds When the certificate this process presents expires (Unix seconds).\n# TYPE portus_cert_expiry_timestamp_seconds gauge\nportus_cert_expiry_timestamp_seconds{{cert=\"server\"}} {}\n",
            not_after.load(Ordering::Relaxed)
        );
    }
    ([(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

/// Usage rows name keys, tenants and subjects, so they are behind the admin
/// token unless the operator opened them on purpose.
fn reads_ok(shared: &Shared, headers: &HeaderMap) -> Result<(), Box<Response>> {
    if shared.open_reads { Ok(()) } else { admin_ok(shared, headers) }
}

async fn export(State(shared): State<Arc<Shared>>, headers: HeaderMap, Query(p): Query<ExportParams>) -> Response {
    if let Err(r) = reads_ok(&shared, &headers) {
        return *r;
    }
    let limit = p.limit.unwrap_or(10_000).clamp(1, 100_000);
    let after_id = p.after_id.map(|a| a.max(0));
    match shared.run(|done| Op::Export { since: p.since_us, after_id, limit, done }).await {
        Ok(rows) => {
            // The cursor for the next page: the last row's id, or the one
            // asked for when there were no newer rows.
            let next = rows.last().map(|r| r.id).or(after_id).unwrap_or(0);
            let mut out = String::new();
            for row in rows {
                if let Ok(line) = serde_json::to_string(&row) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
            (
                [(axum::http::header::CONTENT_TYPE, "application/x-ndjson".to_string()), (axum::http::HeaderName::from_static("x-portus-next-after-id"), next.to_string())],
                out,
            )
                .into_response()
        }
        Err(e) => storage_error(e),
    }
}

/// Totals over the last `hours` (default 24), grouped by `by` (default
/// key), biggest spenders first.
async fn summary(State(shared): State<Arc<Shared>>, headers: HeaderMap, Query(p): Query<SummaryParams>) -> Response {
    if let Err(r) = reads_ok(&shared, &headers) {
        return *r;
    }
    let Some(by) = GroupBy::parse(p.by.as_deref().unwrap_or("")) else {
        return (StatusCode::BAD_REQUEST, "by must be key, subject, model, tool, tenant or route").into_response();
    };
    let since = now_micros().saturating_sub(p.hours.unwrap_or(24).clamp(1, 24 * 366) * 3_600_000_000);
    match shared.run(|done| Op::Summary { since, by, done }).await {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => storage_error(e),
    }
}

/// Totals per time bucket over the last `hours` (default 24), `bucket_secs`
/// wide (default 3600, 60 s to 7 d), grouped by `by` inside each bucket.
async fn series(State(shared): State<Arc<Shared>>, headers: HeaderMap, Query(p): Query<SummaryParams>) -> Response {
    if let Err(r) = reads_ok(&shared, &headers) {
        return *r;
    }
    let Some(by) = GroupBy::parse(p.by.as_deref().unwrap_or("")) else {
        return (StatusCode::BAD_REQUEST, "by must be key, subject, model, tool, tenant or route").into_response();
    };
    let hours = p.hours.unwrap_or(24).clamp(1, 24 * 366);
    let bucket_secs = p.bucket_secs.unwrap_or(3600).clamp(60, 7 * 86_400);
    let since = now_micros().saturating_sub(hours * 3_600_000_000);
    match shared.run(|done| Op::Series { since, bucket_micros: bucket_secs * 1_000_000, by, done }).await {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => storage_error(e),
    }
}

/// Every budget policy the data planes have synced, with the current
/// window's spend and remaining per subject, and the key overrides in
/// force. What a hub reads instead of the AIUsagePolicy objects.
async fn limits(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    if let Err(r) = reads_ok(&shared, &headers) {
        return *r;
    }
    let now = now_micros();
    let policies = match shared.run(|done| Op::Limits { now_micros: now, done }).await {
        Ok(p) => p,
        Err(e) => return storage_error(e),
    };
    let keys = match shared.run(Op::ListKeys).await {
        Ok(k) => k,
        Err(e) => return storage_error(e),
    };
    let overrides: Vec<KeyBudget> = keys
        .into_iter()
        .filter(|k| k.revoked_unix_micros.is_none() && (k.token_limit.is_some() || k.call_limit.is_some()))
        .map(|k| KeyBudget { key_id: k.id, tenant: k.tenant, name: k.name, token_limit: k.token_limit, call_limit: k.call_limit, labels: k.labels })
        .collect();
    Json(Limits { now_unix_micros: now, policies, key_budgets: overrides }).into_response()
}

#[derive(Serialize)]
struct Limits {
    now_unix_micros: u64,
    policies: Vec<budget::PolicyLimits>,
    /// Live keys with a budget of their own.
    key_budgets: Vec<KeyBudget>,
}

#[derive(Serialize)]
struct KeyBudget {
    key_id: u64,
    tenant: String,
    name: String,
    token_limit: Option<u64>,
    call_limit: Option<u64>,
    #[serde(skip_serializing_if = "keys::Labels::is_empty")]
    labels: keys::Labels,
}

#[derive(Deserialize, Default)]
struct SummaryParams {
    hours: Option<u64>,
    by: Option<String>,
    bucket_secs: Option<u64>,
}

async fn issue_key(State(shared): State<Arc<Shared>>, headers: HeaderMap, Json(mut new): Json<NewKey>) -> Response {
    if let Err(r) = admin_ok(&shared, &headers) {
        return *r;
    }
    new.tenant = new.tenant.trim().to_string();
    new.name = new.name.trim().to_string();
    new.plaintext = new.plaintext.as_deref().map(str::trim).map(str::to_string);
    if new.name.is_empty() {
        return (StatusCode::BAD_REQUEST, "name is required").into_response();
    }
    // Every data plane holds every key's SHA-256, so a short key could be
    // guessed offline from any one of them.
    if new.plaintext.as_deref().is_some_and(|k| k.len() < MIN_IMPORTED_KEY_LEN) {
        return (StatusCode::BAD_REQUEST, "an imported key must be at least 32 characters with at least 128 bits of randomness (32 hex digits)").into_response();
    }
    if let Err(e) = keys::validate_labels(&new.labels) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }
    let issued = shared.run(|done| Op::IssueKey { new, done }).await;
    match issued {
        Ok((row, key)) => {
            if let Err(e) = shared.publish_keys().await {
                return storage_error(e);
            }
            (StatusCode::CREATED, Json(IssuedKey { row, key })).into_response()
        }
        Err(e) if e.contains("UNIQUE") => (StatusCode::CONFLICT, "a key with this value already exists").into_response(),
        Err(e) => storage_error(e),
    }
}

async fn list_keys(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    if let Err(r) = admin_ok(&shared, &headers) {
        return *r;
    }
    match shared.run(Op::ListKeys).await {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => storage_error(e),
    }
}

/// Change a live key's tenant, name, allow lists or expiry in place; the
/// plaintext stays valid and the data planes pick the change up with the
/// next snapshot, so nothing restarts.
async fn update_key(State(shared): State<Arc<Shared>>, headers: HeaderMap, Path(id): Path<u64>, Json(patch): Json<KeyPatch>) -> Response {
    if let Err(r) = admin_ok(&shared, &headers) {
        return *r;
    }
    if patch.name.as_deref().is_some_and(|n| n.trim().is_empty()) {
        return (StatusCode::BAD_REQUEST, "name cannot be empty").into_response();
    }
    if let Some(Err(e)) = patch.labels.as_ref().map(keys::validate_labels) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }
    match shared.run(|done| Op::UpdateKey { id, patch, done }).await {
        Ok(Some(row)) => match shared.publish_keys().await {
            Ok(()) => Json(row).into_response(),
            Err(e) => storage_error(e),
        },
        Ok(None) => (StatusCode::NOT_FOUND, "no live key with that id").into_response(),
        Err(e) => storage_error(e),
    }
}

async fn revoke_key(State(shared): State<Arc<Shared>>, headers: HeaderMap, Path(id): Path<u64>) -> Response {
    if let Err(r) = admin_ok(&shared, &headers) {
        return *r;
    }
    match shared.run(|done| Op::RevokeKey { id, done }).await {
        Ok(true) => match shared.publish_keys().await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => storage_error(e),
        },
        Ok(false) => (StatusCode::NOT_FOUND, "no live key with that id").into_response(),
        Err(e) => storage_error(e),
    }
}

fn router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(health))
        .route("/metrics", get(metrics))
        .route("/export.jsonl", get(export))
        .route("/v1/summary", get(summary))
        .route("/v1/series", get(series))
        .route("/v1/limits", get(limits))
        .route("/v1/keys", get(list_keys).post(issue_key))
        .route("/v1/keys/{id}", axum::routing::delete(revoke_key).patch(update_key))
        .with_state(shared)
}

/// Deliver outbox events in id order: POST each one, delete it on a 2xx,
/// back off on anything else, drop it after `events::MAX_ATTEMPTS`.
async fn deliver_events(shared: Arc<Shared>, url: String, secret: Option<String>) {
    let client = match portus_types::jwks::client_builder().timeout(std::time::Duration::from_secs(10)).build() {
        Ok(c) => c,
        Err(e) => {
            log::error!("webhook client: {e}; no events will be delivered");
            return;
        }
    };
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    loop {
        tick.tick().await;
        let due = match shared.run(|done| Op::DueEvents { now_micros: now_micros(), limit: 100, done }).await {
            Ok(d) => d,
            Err(e) => {
                log::warn!("reading the event outbox: {e}");
                continue;
            }
        };
        for event in due {
            let mut req = client
                .post(&url)
                .header("content-type", "application/json")
                .header("x-portus-event-id", event.id.to_string())
                .body(event.body.clone());
            if let Some(s) = &secret {
                req = req.header("x-portus-signature", events::signature(s, &event.body));
            }
            let outcome = match req.send().await {
                Ok(resp) if resp.status().is_success() => Ok(()),
                Ok(resp) => Err(format!("answered {}", resp.status())),
                Err(e) => Err(e.to_string()),
            };
            let (id, attempts) = (event.id, event.attempts);
            match outcome {
                Ok(()) => {
                    shared.stats.events_delivered.fetch_add(1, Ordering::Relaxed);
                    if let Err(e) = shared.run(|done| Op::EventDelivered { id, done }).await {
                        log::warn!("event {id} delivered but not cleared: {e}; it will be sent again");
                    }
                }
                Err(why) => {
                    shared.stats.events_failed.fetch_add(1, Ordering::Relaxed);
                    match shared.run(|done| Op::EventFailed { id, attempts, now_micros: now_micros(), done }).await {
                        Ok(true) => {
                            shared.stats.events_dropped.fetch_add(1, Ordering::Relaxed);
                            log::error!("event {id} dropped after {} attempts to {url}: {why}", events::MAX_ATTEMPTS);
                        }
                        Ok(false) => log::warn!("event {id} to {url} failed (attempt {}): {why}", attempts + 1),
                        Err(e) => log::warn!("event {id}: {e}"),
                    }
                    // The receiver is down: stop this round, keep the order.
                    break;
                }
            }
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    // tonic and reqwest both use rustls; one process-wide provider, chosen here.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // gRPC mTLS material, re-read while the ledger runs. Required: there is
    // no plaintext gRPC.
    let tls = portus_types::mtls::TlsMaterial::load(portus_types::mtls::TlsFiles::from_env()?)?;
    let handshakes_per_address = portus_types::mtls::handshakes_per_address()?;
    let signer = std::env::var("PORTUS_GRANT_SIGNER")
        .map_err(|_| "PORTUS_GRANT_SIGNER is not set: give the DNS name on the controller's gRPC certificate (the Helm chart sets it)")?;
    let expiry = GRPC_CERT_EXPIRY.get_or_init(Default::default);
    tls.spawn_reloader(move |not_after| expiry.store(not_after, Ordering::Relaxed));
    let db_path = PathBuf::from(env_or("LEDGER_DB_PATH", "/data/ledger.db"));
    let grpc_addr: std::net::SocketAddr = env_or("LEDGER_GRPC_ADDR", "0.0.0.0:9444").parse()?;
    let http_addr = env_or("LEDGER_HTTP_ADDR", "0.0.0.0:8083");
    let admin_token = std::env::var("LEDGER_ADMIN_TOKEN").ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    let open_reads = std::env::var("LEDGER_OPEN_READS").ok().is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    if open_reads {
        log::warn!("LEDGER_OPEN_READS is set: /export.jsonl and /v1/summary answer without the admin token");
    }

    if let Some(dir) = db_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Budget and refusal events for a webhook, when one is configured.
    let webhook_url = std::env::var("LEDGER_WEBHOOK_URL").ok().map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
    let webhook_secret = std::env::var("LEDGER_WEBHOOK_SECRET").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let mut store = Store::open(&db_path)?;
    if let Some(url) = &webhook_url {
        let config = events::EventConfig::parse(
            &env_or("LEDGER_WEBHOOK_THRESHOLDS", "80,100"),
            &env_or("LEDGER_WEBHOOK_REFUSALS", "model_not_allowed,tool_not_allowed,budget_exhausted"),
        )?;
        log::info!("budget events to {url}: thresholds {:?}%, refusals {:?}{}", config.thresholds, config.refusals, if webhook_secret.is_some() { ", signed" } else { ", UNSIGNED (set LEDGER_WEBHOOK_SECRET)" });
        store = store.with_events(config);
    }
    let initial = store.key_snapshot(store.key_version()?)?;
    log::info!("ledger store at {} ({} live API keys, key snapshot v{})", db_path.display(), initial.keys.len(), initial.version);

    let (ops_tx, ops_rx) = mpsc::channel::<Op>(1024);
    std::thread::Builder::new().name("ledger-storage".into()).spawn(move || storage_thread(store, ops_rx))?;
    let (keys_tx, _keys_rx) = watch::channel(Arc::new(initial));
    let initial_version = keys_tx.borrow().version;
    let shared = Arc::new(Shared { ops: ops_tx, stats: Stats::default(), keys: keys_tx, key_version: AtomicU64::new(initial_version), admin_token, open_reads, jwks: std::sync::Mutex::new(Vec::new()) });
    if shared.admin_token.is_none() {
        log::warn!("LEDGER_ADMIN_TOKEN is not set; the key admin API is disabled");
    }
    // OAuth issuers: fetch their JWKS now and every few minutes; a change
    // goes out in a new key snapshot.
    let issuers = jwks::issuers_from_env(&std::env::var("LEDGER_JWT_ISSUERS").unwrap_or_default());
    if !issuers.is_empty() {
        log::info!("OAuth issuers: {}", issuers.join(", "));
        let refresher = Arc::clone(&shared);
        tokio::spawn(async move {
            let client = jwks::client();
            let mut tick = tokio::time::interval(jwks::REFRESH_INTERVAL);
            loop {
                tick.tick().await;
                let current = refresher.jwks.lock().map(|j| j.clone()).unwrap_or_default();
                let fresh = jwks::refresh(&client, &issuers, &current).await;
                if fresh != current {
                    if let Ok(mut j) = refresher.jwks.lock() {
                        *j = fresh;
                    }
                    if let Err(e) = refresher.publish_keys().await {
                        log::warn!("publishing JWKS: {e}");
                    }
                }
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(&http_addr).await?;
    log::info!("ledger HTTP endpoint listening on {http_addr}");
    tokio::spawn(axum::serve(listener, router(Arc::clone(&shared))).into_future());
    // Keys expire on their own: every minute, revoke the ones whose time has
    // passed and push a snapshot without them.
    let expirer = Arc::clone(&shared);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            match expirer.run(|done| Op::ExpireKeys { now_secs: now_micros() / 1_000_000, done }).await {
                Ok(n) if n > 0 => {
                    log::info!("{n} API key(s) expired");
                    if let Err(e) = expirer.publish_keys().await {
                        log::warn!("publishing keys after expiry: {e}");
                    }
                }
                Ok(_) => {}
                Err(e) => log::warn!("expiring keys: {e}"),
            }
        }
    });
    if let Some(url) = webhook_url {
        tokio::spawn(deliver_events(Arc::clone(&shared), url, webhook_secret));
    }
    // Closed budget windows are dead weight; sweep them hourly.
    let sweeper = Arc::clone(&shared);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            if let Ok(n) = sweeper.run(|done| Op::PruneSpend { now_micros: now_micros(), done }).await
                && n > 0
            {
                log::info!("pruned {n} closed budget windows");
            }
        }
    });

    log::info!("ledger gRPC listening on {grpc_addr} (mTLS, data plane certificates only)");
    let listener = tokio::net::TcpListener::bind(grpc_addr).await?;
    let config = tls.server_config();
    let grants = Arc::new(Grants { tls, signer });
    grpc_router(shared, grants).serve_with_incoming(portus_types::mtls::incoming(listener, config, handshakes_per_address)).await?;
    Ok(())
}

/// The ledger's gRPC services. Every call they serve (report, watch_keys,
/// sync, declare) is a data plane's; the controller makes none. So only a
/// client certificate naming a Gateway gets in, and [`Scope`] limits what
/// it may touch, checking grants against `grants`.
fn grpc_router(shared: Arc<Shared>, grants: Arc<Grants>) -> tonic::transport::server::Router {
    use tonic::service::interceptor::InterceptedService;
    let data_planes_only = |request: Request<()>| -> Result<Request<()>, Status> {
        portus_types::mtls::peer_gateway(&request)?;
        Ok(request)
    };
    tonic::transport::Server::builder()
        .max_concurrent_streams(portus_types::mtls::MAX_STREAMS_PER_CONNECTION)
        .http2_keepalive_interval(Some(std::time::Duration::from_secs(15)))
        .http2_keepalive_timeout(Some(std::time::Duration::from_secs(60)))
        .add_service(InterceptedService::new(
            LedgerIngestServer::new(Ingest(Arc::clone(&shared), Arc::clone(&grants))).max_decoding_message_size(16 * 1024 * 1024),
            data_planes_only,
        ))
        .add_service(InterceptedService::new(KeyDistributionServer::new(Keys(Arc::clone(&shared))), data_planes_only))
        .add_service(InterceptedService::new(BudgetServer::new(Spend(shared, grants)), data_planes_only))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    async fn app() -> (Router, Arc<Shared>) {
        let store = Store::in_memory().unwrap();
        let initial = store.key_snapshot(store.key_version().unwrap()).unwrap();
        let (ops_tx, ops_rx) = mpsc::channel::<Op>(64);
        std::thread::spawn(move || storage_thread(store, ops_rx));
        let (keys_tx, _rx) = watch::channel(Arc::new(initial));
        let shared = Arc::new(Shared {
            ops: ops_tx,
            stats: Stats::default(),
            keys: keys_tx,
            key_version: AtomicU64::new(1),
            admin_token: Some("secret-admin".into()),
            open_reads: false,
            jwks: std::sync::Mutex::new(Vec::new()),
        });
        (router(Arc::clone(&shared)), shared)
    }

    #[tokio::test]
    async fn export_pages_by_row_id_and_names_the_next_cursor() {
        let (app, shared) = app().await;
        let rows: Vec<portus_types::proto::portus::ledger::v1::UsageRecord> =
            (0..3).map(|i| portus_types::proto::portus::ledger::v1::UsageRecord { ts_unix_micros: 5, dialect: "anthropic".into(), request_id: i, ..Default::default() }).collect();
        shared.run(|done| Op::Write { node: "pod".into(), records: rows, done }).await.unwrap();
        let page = |after: i64| {
            let app = app.clone();
            async move {
                let req = HttpRequest::builder().uri(format!("/export.jsonl?after_id={after}&limit=2")).header("authorization", "Bearer secret-admin").body(Body::empty()).unwrap();
                let resp = app.oneshot(req).await.unwrap();
                let next: i64 = resp.headers().get("x-portus-next-after-id").unwrap().to_str().unwrap().parse().unwrap();
                let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
                (String::from_utf8_lossy(&body).lines().count(), next)
            }
        };
        let (n1, c1) = page(0).await;
        let (n2, c2) = page(c1).await;
        let (n3, c3) = page(c2).await;
        assert_eq!((n1, n2, n3), (2, 1, 0), "three rows with one timestamp, each once");
        assert_eq!(c3, c2, "an empty page keeps the cursor");
    }

    #[tokio::test]
    async fn usage_reads_need_the_admin_token_unless_opened_on_purpose() {
        let (app, shared) = app().await;
        for uri in ["/export.jsonl?limit=10", "/v1/summary?hours=1"] {
            assert_eq!(call(&app, "GET", uri, None, None).await.0, StatusCode::UNAUTHORIZED, "{uri} without a token");
            assert_eq!(call(&app, "GET", uri, Some("Bearer wrong"), None).await.0, StatusCode::UNAUTHORIZED, "{uri} with a wrong token");
            assert_eq!(call(&app, "GET", uri, Some("Bearer secret-admin"), None).await.0, StatusCode::OK, "{uri} with the token");
        }
        assert_eq!(call(&app, "GET", "/metrics", None, None).await.0, StatusCode::OK, "metrics stay open");
        assert_eq!(call(&app, "GET", "/healthz", None, None).await.0, StatusCode::OK);
        // No admin token configured: the reads are closed, not open.
        let closed = Arc::new(Shared { ops: shared.ops.clone(), stats: Stats::default(), keys: watch::channel(Arc::new(KeySnapshot::default())).0, key_version: AtomicU64::new(1), admin_token: None, open_reads: false, jwks: std::sync::Mutex::new(Vec::new()) });
        assert_eq!(call(&router(closed), "GET", "/v1/summary", None, None).await.0, StatusCode::FORBIDDEN);
        // The explicit opt-out serves them to anyone.
        let open = Arc::new(Shared { ops: shared.ops.clone(), stats: Stats::default(), keys: watch::channel(Arc::new(KeySnapshot::default())).0, key_version: AtomicU64::new(1), admin_token: None, open_reads: true, jwks: std::sync::Mutex::new(Vec::new()) });
        assert_eq!(call(&router(open), "GET", "/export.jsonl", None, None).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn grpc_calls_need_a_data_plane_certificate() {
        use portus_types::mtls::{self, testing::*};
        use portus_types::proto::portus::ledger::v1::{
            budget_client::BudgetClient, key_distribution_client::KeyDistributionClient, ledger_ingest_client::LedgerIngestClient,
        };
        let (_app, shared) = app().await;
        let ca = TestCa::new("ca");
        let (cert, key) = ca.leaf(&["ledger"], &[]);
        let server_tls = mtls::TlsMaterial::load(files(&write_dir("ledger", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let grants = Arc::new(Grants { tls: Arc::clone(&server_tls), signer: "controller".into() });
        tokio::spawn(grpc_router(shared, grants).serve_with_incoming(mtls::incoming(listener, server_tls.server_config(), mtls::DEFAULT_HANDSHAKES_PER_ADDRESS)));

        let channel = |uris: &[&str]| {
            let (cert, key) = ca.leaf(&["client"], uris);
            let tls = mtls::TlsMaterial::load(files(&write_dir("client", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap();
            let connector = mtls::Connector::new(tls.client_config(), "ledger").unwrap();
            tonic::transport::Endpoint::from_shared(format!("http://{addr}")).unwrap().connect_with_connector_lazy(connector)
        };
        // A data plane makes every ledger call; any other certificate from the
        // CA (the controller's, a hand-made one) makes none.
        for (who, uris, allowed) in [("data plane", vec![mtls::gateway_uri("ns", "gw")], true), ("not a data plane", vec![], false)] {
            let uris: Vec<&str> = uris.iter().map(String::as_str).collect();
            let ch = channel(&uris);
            let codes = [
                LedgerIngestClient::new(ch.clone()).report(UsageBatch { node: "n".into(), ..Default::default() }).await.err().map(|e| e.code()),
                KeyDistributionClient::new(ch.clone()).watch_keys(KeyWatchRequest { node: "n".into() }).await.err().map(|e| e.code()),
                BudgetClient::new(ch.clone()).declare(PolicyDeclaration { node: "n".into(), policies: vec![] }).await.err().map(|e| e.code()),
                BudgetClient::new(ch).sync(SyncRequest::default()).await.err().map(|e| e.code()),
            ];
            let expect_last = if allowed { Some(tonic::Code::InvalidArgument) } else { Some(tonic::Code::PermissionDenied) };
            let expect = if allowed { [None, None, None, expect_last] } else { [expect_last; 4] };
            assert_eq!(codes, expect, "{who}: report, watch_keys, declare, sync");
        }
    }

    /// A request from Gateway `namespace/gw`'s data plane, as `mtls::incoming`
    /// hands it over, with `grant` in its metadata.
    fn from_gateway<T>(msg: T, namespace: &str, grant: Option<&[u8]>) -> Request<T> {
        let mut request = Request::new(msg);
        request.extensions_mut().insert(portus_types::mtls::Peer { gateway: Some((namespace.into(), "gw".into())), not_after: i64::MAX });
        if let Some(g) = grant {
            request.metadata_mut().insert_bin(portus_types::mtls::GRANT_METADATA, tonic::metadata::MetadataValue::from_bytes(g));
        }
        request
    }

    fn test_grants() -> Arc<Grants> {
        use portus_types::mtls::testing::*;
        let ca = TestCa::new("ca");
        let (cert, key) = ca.leaf(&["ledger"], &[]);
        let tls = portus_types::mtls::TlsMaterial::load(files(&write_dir("ledger", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap();
        Arc::new(Grants { tls, signer: "controller".into() })
    }

    /// A data plane syncs, declares and reports only for its own namespace
    /// and the namespaces its controller-signed grant names (R-14).
    #[tokio::test]
    async fn a_data_plane_touches_only_its_own_and_its_granted_namespaces() {
        use portus_types::mtls::{testing::*, TlsMaterial};
        use portus_types::proto::portus::ledger::v1::DeclaredPolicy;
        let (_app, shared) = app().await;
        let ca = TestCa::new("ca");
        let load = |ca: &TestCa, dns: &str| {
            let (cert, key) = ca.leaf(&[dns], &[]);
            TlsMaterial::load(files(&write_dir(dns, &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap()
        };
        let (controller, ledger, forger) = (load(&ca, "controller"), load(&ca, "ledger"), load(&TestCa::new("other"), "controller"));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let apps = |signer: &TlsMaterial, gateway: (&str, &str), not_after: i64| Some(signer.sign_grant(gateway, vec!["apps".into()], vec![], not_after).unwrap());
        let spend = Spend(Arc::clone(&shared), Arc::new(Grants { tls: Arc::clone(&ledger), signer: "controller".into() }));
        let sync = |policy: &str| SyncRequest { node: "n".into(), policy: policy.into(), subject: "s".into(), window: "DAILY".into(), spent_delta: 1, ..Default::default() };
        let cases = [
            ("own namespace, no grant", "infra/own", None, true),
            ("other namespace, no grant", "apps/daily", None, false),
            ("granted namespace", "apps/daily", apps(&controller, ("infra", "gw"), now + 3600), true),
            ("namespace not in the grant", "victim/daily", apps(&controller, ("infra", "gw"), now + 3600), false),
            ("forged grant", "apps/daily", apps(&forger, ("infra", "gw"), now + 3600), false),
            ("another Gateway's grant", "apps/daily", apps(&controller, ("apps", "gw"), now + 3600), false),
            ("expired grant", "apps/daily", apps(&controller, ("infra", "gw"), now - 1), false),
        ];
        for (what, policy, grant, allowed) in cases {
            let sync = spend.sync(from_gateway(sync(policy), "infra", grant.as_deref())).await.err().map(|e| e.code());
            let declare = PolicyDeclaration { node: "n".into(), policies: vec![DeclaredPolicy { policy: "infra/own".into(), ..Default::default() }, DeclaredPolicy { policy: policy.into(), ..Default::default() }] };
            let declare = spend.declare(from_gateway(declare, "infra", grant.as_deref())).await.err().map(|e| e.code());
            let expect = if allowed { None } else { Some(tonic::Code::PermissionDenied) };
            assert_eq!([sync, declare], [expect; 2], "{what}: sync, declare");
        }
    }

    /// Report checks every row on its own: on the Gateway's AI route hosts
    /// (from its grant), for a key that exists with the row's tenant, and a
    /// refusal's budget in scope. Failing rows are dropped and counted; the
    /// rest of the batch lands, stamped with the reporting Gateway.
    #[tokio::test]
    async fn report_drops_each_row_outside_the_gateways_scope_and_keeps_the_rest() {
        use portus_types::mtls::{testing::*, TlsMaterial};
        use portus_types::proto::portus::ledger::v1::{KeyEntry, UsageRecord};
        let (_app, shared) = app().await;
        shared.keys.send_replace(Arc::new(KeySnapshot { version: 2, keys: vec![KeyEntry { id: 7, tenant: "team-a".into(), ..Default::default() }], ..Default::default() }));
        let ca = TestCa::new("ca");
        let load = |dns: &str| {
            let (cert, key) = ca.leaf(&[dns], &[]);
            TlsMaterial::load(files(&write_dir(dns, &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap()
        };
        let (controller, ledger) = (load("controller"), load("ledger"));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let grant = controller.sign_grant(("infra", "gw"), vec!["apps".into()], vec!["llm.example.com".into(), "*.ai.example.com".into()], now + 3600).unwrap();
        let ingest = Ingest(Arc::clone(&shared), Arc::new(Grants { tls: ledger, signer: "controller".into() }));
        let row = |host: &str, key_id: u64, tenant: &str, rule: &str| UsageRecord { ts_unix_micros: 1, route_host: host.into(), key_id, tenant: tenant.into(), rule: rule.into(), ..Default::default() };
        let good = row("llm.example.com", 0, "", "");
        let cases = [
            ("OAuth row on the route host", good.clone(), true),
            ("host with a port", row("llm.example.com:443", 0, "", ""), true),
            ("name under a wildcard route", row("x.ai.example.com", 0, "", ""), true),
            ("the wildcard's own name", row("ai.example.com", 0, "", ""), false),
            ("another Gateway's host", row("other.example.com", 0, "", ""), false),
            ("no host", row("", 0, "", ""), false),
            ("a real key with its tenant", row("llm.example.com", 7, "team-a", ""), true),
            ("a real key under another tenant", row("llm.example.com", 7, "team-b", ""), false),
            ("a key the ledger does not have", row("llm.example.com", 8, "team-a", ""), false),
            ("refused by a granted budget", row("llm.example.com", 0, "", "apps/daily"), true),
            ("refused by a budget outside the grant", row("llm.example.com", 0, "", "victim/daily"), false),
            ("refused by an allow list", row("llm.example.com", 0, "", "key"), true),
        ];
        for (what, r, kept) in cases {
            let batch = UsageBatch { node: "pod".into(), records: vec![r, good.clone()], dropped_total: 0 };
            let before = shared.stats.out_of_scope.load(Ordering::Relaxed);
            let accepted = ingest.report(from_gateway(batch, "infra", Some(&grant))).await.map(|r| r.into_inner().accepted).map_err(|e| e.code());
            let dropped = shared.stats.out_of_scope.load(Ordering::Relaxed) - before;
            assert_eq!((accepted, dropped), if kept { (Ok(2), 0) } else { (Ok(1), 1) }, "{what}: accepted, dropped");
        }
        let batch = UsageBatch { node: "pod".into(), records: vec![good.clone()], dropped_total: 0 };
        let accepted = ingest.report(from_gateway(batch, "infra", None)).await.map(|r| r.into_inner().accepted).map_err(|e| e.code());
        assert_eq!(accepted, Ok(0), "without a grant no host is the Gateway's");
        let rows = shared.run(|done| Op::Export { since: 0, after_id: None, limit: 100, done }).await.unwrap();
        assert!(!rows.is_empty() && rows.iter().all(|r| r.node == "infra/gw/pod"), "rows name the reporting Gateway: {:?}", rows.iter().map(|r| &r.node).collect::<Vec<_>>());

        // Node names are the client's: one Gateway tracks at most
        // MAX_NODES_PER_GATEWAY drop counters, and a known node still updates.
        for i in 0..MAX_NODES_PER_GATEWAY + 10 {
            let batch = UsageBatch { node: format!("n{i}"), records: vec![], dropped_total: 1 };
            ingest.report(from_gateway(batch, "infra", Some(&grant))).await.unwrap();
        }
        let batch = UsageBatch { node: "n0".into(), records: vec![], dropped_total: 5 };
        ingest.report(from_gateway(batch, "infra", Some(&grant))).await.unwrap();
        let m = shared.stats.dataplane_dropped.lock().unwrap();
        let nodes = &m[&("infra".to_string(), "gw".to_string())];
        assert_eq!((nodes.len(), nodes["n0"]), (MAX_NODES_PER_GATEWAY, 5), "node names per Gateway are capped");
    }

    async fn call(app: &Router, method: &str, uri: &str, auth: Option<&str>, body: Option<&str>) -> (StatusCode, String) {
        let mut req = HttpRequest::builder().method(method).uri(uri);
        if let Some(a) = auth {
            req = req.header("authorization", a);
        }
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let resp = app.clone().oneshot(req.body(Body::from(body.unwrap_or("").to_string())).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn keys_are_issued_listed_revoked_and_pushed_as_snapshots() {
        let (app, shared) = app().await;
        let mut rx = shared.keys.subscribe();
        assert_eq!(rx.borrow_and_update().keys.len(), 0);

        let (status, body) = call(&app, "POST", "/v1/keys", Some("Bearer secret-admin"), Some(r#"{"tenant":"team-a","name":"ci","allowed_models":["claude-haiku-4-5"],"allowed_tools":["github.*"]}"#)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
        let key = issued["key"].as_str().unwrap().to_string();
        assert!(key.starts_with(keys::KEY_PREFIX));
        let id = issued["id"].as_u64().unwrap();

        rx.changed().await.unwrap();
        let snap = rx.borrow_and_update().clone();
        assert_eq!((snap.version, snap.keys.len()), (2, 1));
        assert_eq!(snap.keys[0].hash_sha256, keys::hash_key(&key).to_vec());
        assert_eq!(snap.keys[0].allowed_models, vec!["claude-haiku-4-5".to_string()]);
        assert_eq!(snap.keys[0].allowed_tools, vec!["github.*".to_string()]);

        let (status, body) = call(&app, "GET", "/v1/keys", Some("Bearer secret-admin"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"name\":\"ci\"") && !body.contains(&key), "listing never shows the plaintext: {body}");

        // PATCH changes the lists in place: same key, new snapshot.
        let (status, body) = call(&app, "PATCH", &format!("/v1/keys/{id}"), Some("Bearer secret-admin"), Some(r#"{"allowed_models":["claude-opus-5"],"expires_in_secs":3600}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let patched: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(patched["allowed_models"], serde_json::json!(["claude-opus-5"]));
        assert_eq!(patched["allowed_tools"], serde_json::json!(["github.*"]), "untouched fields stay");
        assert!(patched["expires_unix_secs"].as_u64().is_some());
        assert!(!body.contains(&key), "a patch never shows the plaintext");
        rx.changed().await.unwrap();
        let snap = rx.borrow_and_update().clone();
        assert_eq!((snap.version, snap.keys.len()), (3, 1));
        assert_eq!(snap.keys[0].hash_sha256, keys::hash_key(&key).to_vec(), "the same key keeps working");
        assert_eq!(snap.keys[0].allowed_models, vec!["claude-opus-5".to_string()]);
        assert!(snap.keys[0].expires_unix_secs > 0);
        assert_eq!(call(&app, "PATCH", "/v1/keys/12345", Some("Bearer secret-admin"), Some("{}")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, "PATCH", &format!("/v1/keys/{id}"), Some("Bearer secret-admin"), Some(r#"{"name":" "}"#)).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&app, "PATCH", &format!("/v1/keys/{id}"), None, Some("{}")).await.0, StatusCode::UNAUTHORIZED);

        let (status, _) = call(&app, "DELETE", &format!("/v1/keys/{id}"), Some("Bearer secret-admin"), None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        rx.changed().await.unwrap();
        assert_eq!(rx.borrow_and_update().keys.len(), 0);
        let (status, _) = call(&app, "DELETE", &format!("/v1/keys/{id}"), Some("Bearer secret-admin"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_admin_api_needs_the_token_and_validates_input() {
        let (app, _) = app().await;
        assert_eq!(call(&app, "GET", "/v1/keys", None, None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&app, "GET", "/v1/keys", Some("Bearer wrong"), None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&app, "POST", "/v1/keys", Some("Bearer secret-admin"), Some(r#"{"name":"  "}"#)).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&app, "POST", "/v1/keys", Some("Bearer secret-admin"), Some(r#"{"name":"x","key":"short"}"#)).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&app, "POST", "/v1/keys", Some("Bearer secret-admin"), Some(r#"{"name":"x","key":"sk-external-0123456789abcdef012"}"#)).await.0, StatusCode::BAD_REQUEST, "31 characters");
        let (status, body) = call(&app, "POST", "/v1/keys", Some("Bearer secret-admin"), Some(r#"{"name":"ext","key":"sk-external-0123456789abcdef0123"}"#)).await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(body.contains("\"external\":true") && body.contains("sk-external-0123456789abcdef0123"));
        assert_eq!(call(&app, "POST", "/v1/keys", Some("Bearer secret-admin"), Some(r#"{"name":"again","key":"sk-external-0123456789abcdef0123"}"#)).await.0, StatusCode::CONFLICT);
        assert_eq!(call(&app, "GET", "/healthz", None, None).await, (StatusCode::OK, "ok".to_string()));
        let (status, body) = call(&app, "GET", "/metrics", None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("ledger_api_keys_live 1"), "{body}");
        let (status, body) = call(&app, "GET", "/v1/summary?hours=1", Some("Bearer secret-admin"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "[]", "no usage yet");
        assert_eq!(call(&app, "GET", "/v1/summary?by=subject", Some("Bearer secret-admin"), None).await.0, StatusCode::OK);
        assert_eq!(call(&app, "GET", "/v1/summary?by=bogus", Some("Bearer secret-admin"), None).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&app, "GET", "/v1/series?bucket_secs=300&by=model", Some("Bearer secret-admin"), None).await, (StatusCode::OK, "[]".to_string()));
        assert_eq!(call(&app, "GET", "/v1/series", None, None).await.0, StatusCode::UNAUTHORIZED, "the series is a usage read");
        assert_eq!(call(&app, "GET", "/v1/limits", None, None).await.0, StatusCode::UNAUTHORIZED, "limits name keys");
    }

    #[tokio::test]
    async fn limits_list_synced_policies_and_key_budgets() {
        let (app, shared) = app().await;
        let (status, body) = call(&app, "POST", "/v1/keys", Some("Bearer secret-admin"), Some(r#"{"tenant":"team-a","name":"big","token_limit":200000000,"call_limit":50,"labels":{"expert":"ns"}}"#)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_u64().unwrap();
        let (status, body) = call(&app, "POST", "/v1/keys", Some("Bearer secret-admin"), Some(r#"{"tenant":"team-a","name":"plain"}"#)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        // A data plane syncs the big key's spend under a daily policy.
        let spend = Spend(Arc::clone(&shared), test_grants());
        let req = SyncRequest { node: "pod".into(), policy: "llm/daily".into(), subject: id.to_string(), window: "DAILY".into(), spent_delta: 1_500, limit: 1_000_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: true, subject_limit: 200_000_000 };
        assert_eq!(spend.sync(from_gateway(req, "llm", None)).await.unwrap().into_inner().spent_total, 1_500);
        let (status, body) = call(&app, "GET", "/v1/limits", Some("Bearer secret-admin"), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["policies"][0]["policy"], "llm/daily");
        assert_eq!((v["policies"][0]["limit"].as_u64(), v["policies"][0]["unit"].as_str(), v["policies"][0]["per"].as_str()), (Some(1_000_000), Some("TOKENS"), Some("KEY")));
        let s = &v["policies"][0]["subjects"][0];
        assert_eq!((s["subject"].as_str(), s["limit"].as_u64(), s["spent"].as_u64(), s["remaining"].as_i64()), (Some(id.to_string().as_str()), Some(200_000_000), Some(1_500), Some(199_998_500)));
        assert_eq!(v["key_budgets"].as_array().unwrap().len(), 1, "only keys with their own budget: {body}");
        assert_eq!((v["key_budgets"][0]["name"].as_str(), v["key_budgets"][0]["token_limit"].as_u64(), v["key_budgets"][0]["call_limit"].as_u64()), (Some("big"), Some(200_000_000), Some(50)));
        assert_eq!(v["key_budgets"][0]["labels"]["expert"], "ns");
        // The snapshot carries both limits and the labels to the data planes.
        let entry = shared.keys.borrow().keys.iter().find(|k| k.id == id).unwrap().clone();
        assert_eq!((entry.token_limit, entry.call_limit, entry.labels.get("expert").map(String::as_str)), (200_000_000, 50, Some("ns")));
        // A declared policy shows before any spend.
        let ack = spend.declare(from_gateway(PolicyDeclaration { node: "pod".into(), policies: vec![portus_types::proto::portus::ledger::v1::DeclaredPolicy { policy: "mcp/calls".into(), limit: 100, unit: "CALLS".into(), window: "DAILY".into(), per: "SUBJECT".into(), fail_open: false }] }, "mcp", None)).await.unwrap().into_inner();
        assert_eq!(ack.accepted, 1);
        let (_, body) = call(&app, "GET", "/v1/limits", Some("Bearer secret-admin"), None).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let calls = v["policies"].as_array().unwrap().iter().find(|p| p["policy"] == "mcp/calls").expect("declared policy listed").clone();
        assert_eq!((calls["limit"].as_u64(), calls["subjects"].as_array().map(Vec::len)), (Some(100), Some(0)));
        // Bad labels are refused on POST and PATCH.
        assert_eq!(call(&app, "POST", "/v1/keys", Some("Bearer secret-admin"), Some(r#"{"name":"x","labels":{"bad key":"v"}}"#)).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&app, "PATCH", &format!("/v1/keys/{id}"), Some("Bearer secret-admin"), Some(r#"{"labels":{"":"v"}}"#)).await.0, StatusCode::BAD_REQUEST);
    }
}
