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
//! - `LEDGER_DB_PATH` (default `/data/ledger.db`): one replica's SQLite file.
//! - `LEDGER_POSTGRES_URL` (`postgres://user@host:5432/database`) and
//!   `LEDGER_POSTGRES_PASSWORD`: keep everything in Postgres instead, which
//!   two or more replicas share; `LEDGER_DB_PATH` is then unused. With it,
//!   either `LEDGER_POSTGRES_CA_FILE` (PEM: TLS required, the server's
//!   certificate verified against it) or `LEDGER_POSTGRES_PLAINTEXT=true`.
//! - `LEDGER_RETENTION` (default `90d`): usage rows older than this many
//!   days are deleted, once at start and then daily.
//! - `GRPC_TLS_CA`, `GRPC_TLS_CERT`, `GRPC_TLS_KEY` (required): serve mutual
//!   TLS and accept only data plane certificates (a URI SAN naming a
//!   Gateway); the files are re-read while the ledger runs. A data plane
//!   touches only its own namespace's budgets and those its controller-signed
//!   grant names.

mod budget;
mod events;
mod keys;
mod store;

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use portus_types::proto::portus::ledger::v1::budget_server::{Budget, BudgetServer};
use portus_types::proto::portus::ledger::v1::key_distribution_server::{KeyDistribution, KeyDistributionServer};
use portus_types::proto::portus::ledger::v1::ledger_ingest_server::{LedgerIngest, LedgerIngestServer};
use portus_types::proto::portus::ledger::v1::{
    DeclareAck, KeySnapshot, KeyWatchRequest, PolicyDeclaration, ReportAck, SpendTotal, SyncBatch, SyncBatchResponse, UsageBatch,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Status};

use keys::{KeyPatch, KeyRow, NewKey};
use store::{GroupBy, Store, StoreError};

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
    /// Usage rows and undelivered events at the last count, or [`UNCOUNTED`].
    stored: AtomicU64,
    pending: AtomicU64,
    /// Times the stored key version was found below the one held.
    key_version_regressions: AtomicU64,
}

/// Node names tracked per Gateway for `dataplane_dropped`, as the controller
/// bounds the node ids it tracks.
const MAX_NODES_PER_GATEWAY: usize = 256;

/// A count not taken yet, or whose last attempt failed: left out of
/// `/metrics` rather than shown as 0.
const UNCOUNTED: u64 = u64::MAX;
/// How often the row counts behind `/metrics` are taken. A scrape never
/// counts: COUNT(*) reads the whole table, and scrapers are many.
const COUNT_EVERY: Duration = Duration::from_secs(60);

impl Default for Stats {
    fn default() -> Self {
        Self {
            batches: AtomicU64::new(0),
            records: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            syncs: AtomicU64::new(0),
            synced_tokens: AtomicU64::new(0),
            events_delivered: AtomicU64::new(0),
            events_failed: AtomicU64::new(0),
            events_dropped: AtomicU64::new(0),
            out_of_scope: AtomicU64::new(0),
            dataplane_dropped: std::sync::Mutex::default(),
            stored: AtomicU64::new(UNCOUNTED),
            pending: AtomicU64::new(UNCOUNTED),
            key_version_regressions: AtomicU64::new(0),
        }
    }
}

/// Take the counts `/metrics` shows; a failed one is logged and becomes unknown.
async fn count_rows(shared: &Shared) {
    let stored = shared.store.count().await.inspect_err(|e| log::warn!("metrics: counting usage rows: {e}")).unwrap_or(UNCOUNTED);
    shared.stats.stored.store(stored, Ordering::Relaxed);
    let pending = shared.store.events_pending().await.inspect_err(|e| log::warn!("metrics: counting pending events: {e}")).unwrap_or(UNCOUNTED);
    shared.stats.pending.store(pending, Ordering::Relaxed);
}

/// Shared by the gRPC services and the HTTP API.
struct Shared {
    store: Arc<dyn Store>,
    stats: Stats,
    /// Latest key snapshot; every data plane holds the receiver.
    keys: watch::Sender<Arc<KeySnapshot>>,
    admin_token: Option<String>,
    /// Serve the usage reads without the admin token.
    open_reads: bool,
    /// Where shutdown has got to: key streams end and readiness fails from
    /// `Draining`, servers stop at `Closing`.
    phase: watch::Sender<Phase>,
    /// Key refreshes failed in a row.
    key_refresh_failures: std::sync::atomic::AtomicU32,
    /// Set after [`KEY_REFRESH_TRIES`] failed refreshes: this replica cannot
    /// see key changes, so it ends its key streams and refuses new ones.
    keys_cut: watch::Sender<bool>,
    /// The last stored key version seen below the one held, so a regression
    /// is logged and counted once, not every refresh.
    regressed_to: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Serving,
    Draining,
    Closing,
}

/// A key refresh, failed if it takes longer than [`KEY_REFRESH`]: one
/// blocked on an unreachable store (a pool wait is 5 s) still counts toward
/// [`KEY_REFRESH_TRIES`], so a cut-off replica ends its streams in about
/// three refresh intervals.
async fn within_refresh(refresh: impl std::future::Future<Output = Result<(), StoreError>>) -> Result<(), StoreError> {
    tokio::time::timeout(KEY_REFRESH, refresh)
        .await
        .unwrap_or_else(|_| Err(StoreError::Unavailable(format!("the key store did not answer within {KEY_REFRESH:?}"))))
}

/// After SIGTERM the ledger ends its key streams at once (data planes
/// reconnect to another replica before this one goes), then keeps serving
/// syncs and ingest, unready, for this long while the Service stops sending
/// it new calls; then it finishes the calls in flight and closes the store.
const DRAIN: Duration = Duration::from_secs(5);
/// How long calls in flight get to finish after the drain.
const FINISH: Duration = Duration::from_secs(15);

/// How often a replica checks the stored key version, so a change made on
/// another replica reaches the data planes this one serves.
const KEY_REFRESH: Duration = Duration::from_secs(1);
/// Failed refreshes in a row before a replica ends its key streams: three
/// seconds, so a revoke reaches every data plane within about that plus a
/// reconnect, while one slow query does not move every data plane.
const KEY_REFRESH_TRIES: u32 = 3;
/// Subjects one budget sync call may carry.
const MAX_SYNC_SUBJECTS: usize = 4096;

impl Shared {
    fn new(store: Arc<dyn Store>, initial: KeySnapshot, admin_token: Option<String>, open_reads: bool) -> Self {
        Self {
            store,
            stats: Stats::default(),
            keys: watch::channel(Arc::new(initial)).0,
            admin_token,
            open_reads,
            phase: watch::channel(Phase::Serving).0,
            key_refresh_failures: std::sync::atomic::AtomicU32::new(0),
            keys_cut: watch::channel(false).0,
            regressed_to: AtomicU64::new(0),
        }
    }

    /// Resolves when this replica's key streams must end: shutdown has
    /// begun, or the store has been out of reach for [`KEY_REFRESH_TRIES`]
    /// refreshes.
    async fn key_streams_end(&self) {
        let (mut phase, mut cut) = (self.phase.subscribe(), self.keys_cut.subscribe());
        // An error means the sender is gone: the process is ending anyway.
        tokio::select! {
            _ = phase.wait_for(|p| *p >= Phase::Draining) => {}
            _ = cut.wait_for(|c| *c) => {}
        }
    }

    /// Record how a periodic key refresh went. A replica cut off from the
    /// store would keep serving its last snapshot, missing revokes made on
    /// other replicas; after [`KEY_REFRESH_TRIES`] failures in a row it ends
    /// its key streams so data planes reconnect to a replica that can see
    /// the store.
    fn note_key_refresh(&self, outcome: Result<(), StoreError>) {
        match outcome {
            Ok(()) => {
                self.key_refresh_failures.store(0, Ordering::Relaxed);
                if self.keys_cut.send_replace(false) {
                    log::info!("the key store answers again; serving key streams");
                }
            }
            Err(e) => {
                let failures = self.key_refresh_failures.fetch_add(1, Ordering::Relaxed) + 1;
                log::warn!("refreshing the key snapshot ({failures} in a row): {e}");
                if failures == KEY_REFRESH_TRIES {
                    log::error!("the key store has not answered for {failures} refreshes: ending key streams so data planes reconnect to another replica");
                    self.keys_cut.send_replace(true);
                }
            }
        }
    }

    /// Resolves once shutdown reaches `phase`.
    async fn reached(&self, phase: Phase) {
        let mut rx = self.phase.subscribe();
        // An error means the sender is gone: the process is ending anyway.
        let _ = rx.wait_for(|p| *p >= phase).await;
    }

    /// Publish the stored key snapshot if its version is newer than the
    /// one this replica holds: a change made here or on another replica.
    /// Every key change stores its version in the same write, so a failed
    /// publish is only late: the next refresh (each [`KEY_REFRESH`]) sends it.
    async fn refresh_keys(&self) -> Result<(), StoreError> {
        let version = self.store.key_version().await?;
        let held = self.keys.borrow().version;
        if version < held && self.regressed_to.swap(version, Ordering::Relaxed) != version {
            self.stats.key_version_regressions.fetch_add(1, Ordering::Relaxed);
            log::error!(
                "the stored key version {version} is older than the {held} this replica serves: the database was restored or failed over to a standby that missed writes, \
                 and keys revoked since may be live in it again. Data planes keep v{held} until a key changes"
            );
        }
        if version <= held {
            return Ok(());
        }
        let snapshot = self.store.key_snapshot(version).await?;
        // send_if_modified also updates the value with no data plane
        // connected (`send` would not); only a newer version replaces, so two
        // refreshes racing never put an older snapshot back.
        let newer = self.keys.send_if_modified(|current| {
            let newer = snapshot.version > current.version;
            if newer {
                *current = Arc::new(snapshot);
            }
            newer
        });
        if newer {
            let current = self.keys.borrow();
            log::info!("key snapshot v{}: {} live keys", current.version, current.keys.len());
        }
        Ok(())
    }

    /// After a key change is stored: publish now rather than at the next tick.
    async fn publish_after_change(&self) {
        if let Err(e) = self.refresh_keys().await {
            log::warn!("publishing the key snapshot after a change: {e}; the next refresh retries");
        }
    }
}

// ---- gRPC ----

fn status(what: &str, e: &StoreError) -> Status {
    log::error!("{what} failed: {e}");
    match e {
        StoreError::Unavailable(_) => Status::unavailable(format!("{what} failed: the ledger store is unavailable")),
        _ => Status::internal(format!("{what} failed")),
    }
}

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
    /// for a key that exists with the row's tenant, or for no key (0) or a
    /// JWT subject (its id a hash of issuer and `sub`, the row naming the
    /// issuer), which the ledger has no record of; and, for a refusal whose
    /// `rule` names an AIUsagePolicy (else "key"/"jwt"), in its scope.
    /// It can still put usage of a real key on its own routes.
    fn keeps(&self, row: &portus_types::proto::portus::ledger::v1::UsageRecord, tenants: &std::collections::HashMap<u64, &str>) -> bool {
        let host = row.route_host.rsplit_once(':').map_or(row.route_host.as_str(), |(h, _)| h);
        let on_my_routes = !host.is_empty() && self.hosts.iter().any(|p| host_matches(p, host));
        let key_ok = match tenants.get(&row.key_id) {
            Some(tenant) => *tenant == row.tenant,
            None => row.key_id == 0 || !row.issuer.is_empty(),
        };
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
        match self.0.store.insert_report(batch.node, batch.batch_id, batch.records).await {
            Ok(written) => {
                self.0.stats.batches.fetch_add(1, Ordering::Relaxed);
                self.0.stats.records.fetch_add(written as u64, Ordering::Relaxed);
                Ok(tonic::Response::new(ReportAck { accepted: written as u64 }))
            }
            Err(e) => {
                self.0.stats.write_errors.fetch_add(1, Ordering::Relaxed);
                Err(status(&format!("storing a batch of {n} records"), &e))
            }
        }
    }
}

struct Spend(Arc<Shared>, Arc<Grants>);

#[tonic::async_trait]
impl Budget for Spend {
    async fn sync_all(&self, request: Request<SyncBatch>) -> Result<tonic::Response<SyncBatchResponse>, Status> {
        let scope = Scope::of(&request, &self.1)?;
        let mut batch = request.into_inner();
        // The node names its Gateway, as usage rows do: sync ids are per node.
        batch.node = format!("{}/{}/{}", scope.gateway.0, scope.gateway.1, batch.node);
        if batch.subjects.len() > MAX_SYNC_SUBJECTS {
            return Err(Status::invalid_argument(format!("{} subjects in one sync; at most {MAX_SYNC_SUBJECTS}", batch.subjects.len())));
        }
        // Entries without a policy or subject, or outside the namespaces this
        // Gateway may use, keep window 0 and are not stored: one refused
        // entry must not stall the rest, which a refused call would (the
        // data plane resends it unchanged).
        let mut totals = vec![SpendTotal::default(); batch.subjects.len()];
        let (mut index, mut syncs) = (Vec::new(), Vec::new());
        let in_scope = |s: &portus_types::proto::portus::ledger::v1::SpendSync| scope.allow(&s.policy).is_ok();
        for (i, s) in batch.subjects.into_iter().enumerate().filter(|(_, s)| !s.policy.is_empty() && !s.subject.is_empty() && in_scope(s)) {
            let shape = (s.limit > 0).then_some(budget::Shape { limit: s.limit, unit: s.unit, per: s.per, fail_open: s.fail_open, subject_limit: s.subject_limit });
            index.push(i);
            syncs.push(budget::SpendSync { policy: s.policy, subject: s.subject, window: s.window, delta: s.spent_delta, shape });
        }
        let delta: u64 = syncs.iter().map(|s| s.delta).sum();
        let once = (!batch.sync_id.is_empty()).then(|| (batch.node.clone(), batch.sync_id));
        let results = self.0.store.sync_spend(once, syncs, now_micros()).await.map_err(|e| status(&format!("budget sync from {}", batch.node), &e))?;
        for (i, synced) in index.into_iter().zip(results) {
            if let Some(s) = synced {
                totals[i] = SpendTotal { spent_total: s.spent_total, window_end_unix_micros: s.window_end_unix_micros };
            }
        }
        self.0.stats.syncs.fetch_add(1, Ordering::Relaxed);
        self.0.stats.synced_tokens.fetch_add(delta, Ordering::Relaxed);
        Ok(tonic::Response::new(SyncBatchResponse { totals }))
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
        match self.0.store.declare(policies, now_micros()).await {
            Ok(n) => Ok(tonic::Response::new(DeclareAck { accepted: n as u64 })),
            Err(e) => Err(status(&format!("policy declaration from {}", req.node), &e)),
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
        // A data plane takes the first snapshot of a stream as the truth, so
        // it must be the store's latest, not one this replica has not
        // refreshed yet.
        if *self.0.phase.borrow() != Phase::Serving || *self.0.keys_cut.borrow() {
            return Err(Status::unavailable("this ledger replica is shutting down or cannot read its store; reconnect to another"));
        }
        self.0.refresh_keys().await.map_err(|e| status("reading the key snapshot", &e))?;
        // WatchStream yields the current value first, then every change. The
        // stream ends as soon as this replica starts shutting down or loses
        // its store, so the data plane reconnects to another replica.
        let shared = Arc::clone(&self.0);
        let ended = Box::pin(async move { shared.key_streams_end().await });
        let stream = futures::StreamExt::take_until(tokio_stream::wrappers::WatchStream::new(self.0.keys.subscribe()), ended).map(|s| Ok(s.as_ref().clone()));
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

fn storage_error(e: StoreError) -> Response {
    log::error!("storage: {e}");
    match e {
        StoreError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "the ledger store is unavailable; retry").into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "storage error").into_response(),
    }
}

async fn health() -> &'static str {
    "ok"
}

/// Ready only while the store answers: a replica that cannot reach it takes
/// no data plane streams.
async fn ready(State(shared): State<Arc<Shared>>) -> Response {
    if *shared.phase.borrow() != Phase::Serving {
        return (StatusCode::SERVICE_UNAVAILABLE, "the ledger is shutting down").into_response();
    }
    match shared.store.ping().await {
        Ok(()) => "ok".into_response(),
        Err(e) => {
            log::warn!("not ready: {e}");
            (StatusCode::SERVICE_UNAVAILABLE, "the ledger store cannot be reached").into_response()
        }
    }
}

/// Expiry of the gRPC server certificate in use (Unix seconds).
static GRPC_CERT_EXPIRY: std::sync::OnceLock<std::sync::atomic::AtomicI64> = std::sync::OnceLock::new();

async fn metrics(State(shared): State<Arc<Shared>>) -> Response {
    let dropped: u64 = shared.stats.dataplane_dropped.lock().map(|m| m.values().flat_map(|nodes| nodes.values()).sum()).unwrap_or(0);
    let (live_keys, key_version) = {
        let snap = shared.keys.borrow();
        (snap.keys.len(), snap.version)
    };
    let st = &shared.stats;
    let mut body = String::new();
    let mut put = |kind: &str, name: &str, value: u64| {
        if value != UNCOUNTED {
            body.push_str(&format!("# TYPE {name} {kind}\n{name} {value}\n"));
        }
    };
    put("counter", "ledger_batches_total", st.batches.load(Ordering::Relaxed));
    put("counter", "ledger_records_total", st.records.load(Ordering::Relaxed));
    put("counter", "ledger_write_errors_total", st.write_errors.load(Ordering::Relaxed));
    put("gauge", "ledger_records_stored", st.stored.load(Ordering::Relaxed));
    put("gauge", "ledger_dataplane_dropped_total", dropped);
    put("counter", "ledger_records_out_of_scope_total", st.out_of_scope.load(Ordering::Relaxed));
    put("gauge", "ledger_api_keys_live", live_keys as u64);
    put("gauge", "ledger_key_snapshot_version", key_version);
    put("counter", "ledger_key_version_regressions_total", st.key_version_regressions.load(Ordering::Relaxed));
    put("counter", "ledger_budget_syncs_total", st.syncs.load(Ordering::Relaxed));
    put("counter", "ledger_budget_tokens_total", st.synced_tokens.load(Ordering::Relaxed));
    put("gauge", "ledger_events_pending", st.pending.load(Ordering::Relaxed));
    put("counter", "ledger_events_delivered_total", st.events_delivered.load(Ordering::Relaxed));
    put("counter", "ledger_events_failed_total", st.events_failed.load(Ordering::Relaxed));
    put("counter", "ledger_events_dropped_total", st.events_dropped.load(Ordering::Relaxed));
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
    match shared.store.export(p.since_us, after_id, limit).await {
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
    match shared.store.summary(since, by).await {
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
    match shared.store.series(since, bucket_secs * 1_000_000, by).await {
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
    let policies = match shared.store.limits(now).await {
        Ok(p) => p,
        Err(e) => return storage_error(e),
    };
    let keys = match shared.store.list_keys().await {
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
    if let Err(e) = keys::validate_labels(&new.labels)
        .and(keys::validate_allow_list("allowed_models", &new.allowed_models))
        .and(keys::validate_allow_list("allowed_tools", &new.allowed_tools))
    {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }
    match shared.store.issue_key(new).await {
        Ok((row, key)) => {
            shared.publish_after_change().await;
            (StatusCode::CREATED, Json(IssuedKey { row, key })).into_response()
        }
        Err(StoreError::Conflict(_)) => (StatusCode::CONFLICT, "a key with this value already exists").into_response(),
        Err(e) => storage_error(e),
    }
}

async fn list_keys(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    if let Err(r) = admin_ok(&shared, &headers) {
        return *r;
    }
    match shared.store.list_keys().await {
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
    let lists = [("allowed_models", &patch.allowed_models), ("allowed_tools", &patch.allowed_tools)];
    if let Some(Err(e)) = patch.labels.as_ref().map(keys::validate_labels) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }
    if let Some(e) = lists.iter().find_map(|(name, l)| l.as_deref().and_then(|l| keys::validate_allow_list(name, l).err())) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }
    match shared.store.update_key(id, patch).await {
        Ok(Some(row)) => {
            shared.publish_after_change().await;
            Json(row).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, "no live key with that id").into_response(),
        Err(e) => storage_error(e),
    }
}

async fn revoke_key(State(shared): State<Arc<Shared>>, headers: HeaderMap, Path(id): Path<u64>) -> Response {
    if let Err(r) = admin_ok(&shared, &headers) {
        return *r;
    }
    match shared.store.revoke_key(id).await {
        Ok(true) => {
            shared.publish_after_change().await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, "no live key with that id").into_response(),
        Err(e) => storage_error(e),
    }
}

fn router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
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
    let client = match portus_types::https::client_builder().timeout(std::time::Duration::from_secs(10)).build() {
        Ok(c) => c,
        Err(e) => {
            log::error!("webhook client: {e}; no events will be delivered");
            return;
        }
    };
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        let due = match shared.store.due_events(now_micros(), 100).await {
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
                    if let Err(e) = shared.store.event_delivered(id).await {
                        log::warn!("event {id} delivered but not cleared: {e}; it will be sent again");
                    }
                }
                Err(why) => {
                    shared.stats.events_failed.fetch_add(1, Ordering::Relaxed);
                    match shared.store.event_failed(id, attempts, now_micros()).await {
                        Ok(true) => {
                            shared.stats.events_dropped.fetch_add(1, Ordering::Relaxed);
                            log::error!("event {id} dropped after {} attempts to {url}: {why}", events::MAX_ATTEMPTS);
                        }
                        Ok(false) => log::warn!("event {id} to {url} failed (attempt {}): {why}", attempts + 1),
                        Err(e) => log::warn!("event {id}: {e}"),
                    }
                    // The receiver is down: stop this round. The rest of the
                    // claimed events go out when their claim runs out.
                    break;
                }
            }
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

/// SQLite at `LEDGER_DB_PATH`, or Postgres when `LEDGER_POSTGRES_URL` is set.
async fn open_store(events: Option<events::EventConfig>) -> Result<Arc<dyn Store>, Box<dyn std::error::Error>> {
    if let Some(pg) = connect_postgres(events.clone()).await? {
        log::info!("ledger store in Postgres");
        return Ok(Arc::new(pg));
    }
    let db_path = PathBuf::from(env_or("LEDGER_DB_PATH", "/data/ledger.db"));
    if let Some(dir) = db_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let sqlite = store::Sqlite::open(&db_path, events)?;
    log::info!("ledger store at {}", db_path.display());
    Ok(Arc::new(sqlite))
}

/// The Postgres store `LEDGER_POSTGRES_URL` names, or None when it is unset.
async fn connect_postgres(events: Option<events::EventConfig>) -> Result<Option<store::postgres::Postgres>, Box<dyn std::error::Error>> {
    if let Some(url) = std::env::var("LEDGER_POSTGRES_URL").ok().filter(|v| !v.is_empty()) {
        let password = std::env::var("LEDGER_POSTGRES_PASSWORD").ok().filter(|v| !v.is_empty()).ok_or("LEDGER_POSTGRES_PASSWORD is empty: set aiGateway.ledger.storage.postgres.passwordSecret")?;
        let transport = match (std::env::var("LEDGER_POSTGRES_CA_FILE").ok().filter(|v| !v.is_empty()), env_or("LEDGER_POSTGRES_PLAINTEXT", "false").as_str()) {
            (Some(path), _) => store::postgres::Transport::Tls { ca_pem: std::fs::read(&path).map_err(|e| format!("reading the Postgres CA file {path}: {e}"))? },
            (None, "true") => store::postgres::Transport::Plaintext,
            (None, _) => return Err("LEDGER_POSTGRES_URL is set without LEDGER_POSTGRES_CA_FILE: set aiGateway.ledger.storage.postgres.tls.caSecret, or aiGateway.ledger.storage.postgres.tls.plaintext: true for a test database".into()),
        };
        return Ok(Some(store::postgres::Postgres::connect(&url, &password, transport, events).await?));
    }
    Ok(None)
}

/// `portus-ledger migrate [path]`: copy the SQLite ledger at `path` (default
/// `LEDGER_DB_PATH`) into the empty Postgres the `LEDGER_POSTGRES_*`
/// variables name, then exit. Run it with every ledger replica stopped.
async fn migrate(path: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let path = PathBuf::from(path.unwrap_or_else(|| env_or("LEDGER_DB_PATH", "/data/ledger.db")));
    if !path.is_file() {
        return Err(format!("migrate: no SQLite ledger at {}; name the file: portus-ledger migrate /data/ledger.db", path.display()).into());
    }
    let pg = connect_postgres(None).await?.ok_or("migrate: LEDGER_POSTGRES_URL is not set; it names the Postgres to copy into")?;
    for (table, rows) in pg.migrate_from_sqlite(&path).await? {
        log::info!("migrate: {table}: {rows} rows");
    }
    log::info!("migrate: {} copied into Postgres; start the ledger with Postgres storage", path.display());
    Ok(())
}

/// Days from `LEDGER_RETENTION`: `<n>d`, n at least 1.
fn retention_days(value: &str) -> Result<u64, String> {
    value
        .trim()
        .strip_suffix('d')
        .and_then(|n| n.parse::<u64>().ok())
        .filter(|n| *n >= 1)
        .ok_or_else(|| format!("LEDGER_RETENTION {value:?} is not a number of days like 90d (aiGateway.ledger.retention)"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    portus_types::panic::abort_on_uncaught_panic();
    portus_types::logging::init("info");
    // tonic and reqwest both use rustls; one process-wide provider, chosen here.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None => {}
        Some("migrate") => return migrate(args.next()).await,
        Some(other) => return Err(format!("unknown command {other:?}; the only one is: portus-ledger migrate [sqlite path]").into()),
    }

    // gRPC mTLS material, re-read while the ledger runs. Required: there is
    // no plaintext gRPC.
    let tls = portus_types::mtls::TlsMaterial::load(portus_types::mtls::TlsFiles::from_env()?)?;
    let handshakes_per_address = portus_types::mtls::handshakes_per_address()?;
    let signer = std::env::var("PORTUS_GRANT_SIGNER")
        .map_err(|_| "PORTUS_GRANT_SIGNER is not set: give the DNS name on the controller's gRPC certificate (the Helm chart sets it)")?;
    let expiry = GRPC_CERT_EXPIRY.get_or_init(Default::default);
    tls.spawn_reloader(move |not_after| expiry.store(not_after, Ordering::Relaxed));
    let grpc_addr: std::net::SocketAddr = env_or("LEDGER_GRPC_ADDR", "0.0.0.0:9444").parse()?;
    let http_addr = env_or("LEDGER_HTTP_ADDR", "0.0.0.0:8083");
    let admin_token = std::env::var("LEDGER_ADMIN_TOKEN").ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    let open_reads = std::env::var("LEDGER_OPEN_READS").ok().is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    if open_reads {
        log::warn!("LEDGER_OPEN_READS is set: /export.jsonl and /v1/summary answer without the admin token");
    }

    let retention_days = retention_days(&env_or("LEDGER_RETENTION", "90d"))?;
    // Budget and refusal events for a webhook, when one is configured.
    let webhook_url = std::env::var("LEDGER_WEBHOOK_URL").ok().map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
    let webhook_secret = std::env::var("LEDGER_WEBHOOK_SECRET").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let mut event_config = None;
    if let Some(url) = &webhook_url {
        let config = events::EventConfig::parse(
            &env_or("LEDGER_WEBHOOK_THRESHOLDS", "80,100"),
            &env_or("LEDGER_WEBHOOK_REFUSALS", "model_not_allowed,tool_not_allowed,budget_exhausted"),
        )?;
        log::info!("budget events to {url}: thresholds {:?}%, refusals {:?}{}", config.thresholds, config.refusals, if webhook_secret.is_some() { ", signed" } else { ", UNSIGNED (set LEDGER_WEBHOOK_SECRET)" });
        event_config = Some(config);
    }
    let store = open_store(event_config).await?;
    let initial = store.key_snapshot(store.key_version().await?).await?;
    log::info!("{} live API keys, key snapshot v{}; usage kept {retention_days} days", initial.keys.len(), initial.version);

    let shared = Arc::new(Shared::new(store, initial, admin_token, open_reads));
    if shared.admin_token.is_none() {
        log::warn!("LEDGER_ADMIN_TOKEN is not set; the key admin API is disabled");
    }

    let listener = tokio::net::TcpListener::bind(&http_addr).await?;
    log::info!("ledger HTTP endpoint listening on {http_addr}");
    let http_closing = Arc::clone(&shared);
    let http_server = axum::serve(listener, router(Arc::clone(&shared))).with_graceful_shutdown(async move { http_closing.reached(Phase::Closing).await });
    let http = tokio::spawn(async move { http_server.await.map_err(|e| e.to_string()) });
    tokio::spawn(shut_down_on_sigterm(Arc::clone(&shared)));
    // Keys expire on their own: every minute, revoke the ones whose time has
    // passed and push a snapshot without them.
    let expirer = Arc::clone(&shared);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            match expirer.store.expire_keys(now_micros() / 1_000_000).await {
                Ok(n) if n > 0 => {
                    log::info!("{n} API key(s) expired");
                    expirer.publish_after_change().await;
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
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            match sweeper.store.prune_spend(now_micros()).await {
                Ok(n) if n > 0 => log::info!("pruned {n} closed budget windows"),
                Ok(_) => {}
                Err(e) => log::warn!("pruning closed budget windows: {e}"),
            }
        }
    });
    let counter = Arc::clone(&shared);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(COUNT_EVERY);
        loop {
            tick.tick().await;
            count_rows(&counter).await;
        }
    });
    // Usage past the retention goes daily, and once at start.
    let pruner = Arc::clone(&shared);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(86_400));
        loop {
            tick.tick().await;
            let cutoff = now_micros().saturating_sub(retention_days * 86_400_000_000);
            // A data plane resends a batch within minutes; a day covers that.
            if let Err(e) = pruner.store.forget_batches(now_micros().saturating_sub(86_400_000_000)).await {
                log::warn!("forgetting stored usage batch ids: {e}");
            }
            match pruner.store.prune_usage(cutoff).await {
                Ok(n) => log::info!("deleted {n} usage rows older than {retention_days} days"),
                Err(e) => log::warn!("deleting usage rows older than {retention_days} days: {e}"),
            }
        }
    });
    // Key changes made on another replica (or restored) reach this one's data planes.
    let refresher = Arc::clone(&shared);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(KEY_REFRESH);
        loop {
            tick.tick().await;
            refresher.note_key_refresh(within_refresh(refresher.refresh_keys()).await);
        }
    });

    log::info!("ledger gRPC listening on {grpc_addr} (mTLS, data plane certificates only)");
    let listener = tokio::net::TcpListener::bind(grpc_addr).await?;
    let config = tls.server_config();
    let grants = Arc::new(Grants { tls, signer });
    let grpc_closing = Arc::clone(&shared);
    let grpc_server = grpc_router(Arc::clone(&shared), grants)
        .serve_with_incoming_shutdown(portus_types::mtls::incoming(listener, config, handshakes_per_address), async move { grpc_closing.reached(Phase::Closing).await });
    let mut grpc = tokio::spawn(async move { grpc_server.await.map_err(|e| e.to_string()) });
    tokio::select! {
        // The gRPC server stopping on its own (it could not bind) is fatal.
        ended = &mut grpc => {
            let e = match ended {
                Ok(Ok(())) => "stopped".to_string(),
                Ok(Err(e)) => e,
                Err(e) => e.to_string(),
            };
            return Err(format!("ledger gRPC server on {grpc_addr}: {e}").into());
        }
        _ = shared.reached(Phase::Closing) => {}
    }
    finish_and_close(&shared, [("gRPC", grpc), ("HTTP", http)]).await;
    Ok(())
}

/// Give the servers' calls in flight [`FINISH`] in all, then close the
/// store whatever is still running, so shutdown ends within the pod's grace
/// period (DRAIN + FINISH, inside the default 30 s).
async fn finish_and_close(shared: &Shared, servers: [(&str, tokio::task::JoinHandle<Result<(), String>>); 2]) {
    let deadline = tokio::time::Instant::now() + FINISH;
    for (name, server) in servers {
        match tokio::time::timeout_at(deadline, server).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => log::warn!("{name} server: {e}"),
            Ok(Err(e)) => log::warn!("{name} server task: {e}"),
            Err(_) => log::warn!("{name} calls still running after {} s; closing the store anyway", FINISH.as_secs()),
        }
    }
    match shared.store.close().await {
        Ok(()) => log::info!("store closed; exiting"),
        Err(e) => log::error!("closing the store: {e}"),
    }
}

/// On SIGTERM: report unready for [`DRAIN`] while still serving, then stop
/// the servers and key streams. `main` then closes the store.
async fn shut_down_on_sigterm(shared: Arc<Shared>) {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut sigterm) => {
            sigterm.recv().await;
        }
        Err(e) => {
            log::error!("cannot watch for SIGTERM ({e}); the ledger will be killed without closing its store");
            return;
        }
    }
    log::info!("SIGTERM: key streams ended, unready, serving {} s more while the Service drains", DRAIN.as_secs());
    shared.phase.send_replace(Phase::Draining);
    tokio::time::sleep(DRAIN).await;
    log::info!("finishing calls in flight");
    shared.phase.send_replace(Phase::Closing);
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
    use portus_types::proto::portus::ledger::v1::SpendSync;
    use tower::ServiceExt;

    async fn app() -> (Router, Arc<Shared>) {
        let store: Arc<dyn Store> = Arc::new(store::Sqlite::temp(None).unwrap());
        let initial = store.key_snapshot(store.key_version().await.unwrap()).await.unwrap();
        let shared = Arc::new(Shared::new(store, initial, Some("secret-admin".into()), false));
        (router(Arc::clone(&shared)), shared)
    }

    #[tokio::test]
    async fn export_pages_by_row_id_and_names_the_next_cursor() {
        let (app, shared) = app().await;
        let rows: Vec<portus_types::proto::portus::ledger::v1::UsageRecord> =
            (0..3).map(|i| portus_types::proto::portus::ledger::v1::UsageRecord { ts_unix_micros: 5, dialect: "anthropic".into(), request_id: i, ..Default::default() }).collect();
        shared.store.insert_report("pod".into(), String::new(), rows).await.unwrap();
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
        let closed = Arc::new(Shared::new(Arc::clone(&shared.store), KeySnapshot::default(), None, false));
        assert_eq!(call(&router(closed), "GET", "/v1/summary", None, None).await.0, StatusCode::FORBIDDEN);
        // The explicit opt-out serves them to anyone.
        let open = Arc::new(Shared::new(Arc::clone(&shared.store), KeySnapshot::default(), None, true));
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
                BudgetClient::new(ch).sync_all(SyncBatch::default()).await.err().map(|e| e.code()),
            ];
            let expect = if allowed { None } else { Some(tonic::Code::PermissionDenied) };
            assert_eq!(codes, [expect; 4], "{who}: report, watch_keys, declare, sync_all");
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
        let sync = |policy: &str| SyncBatch { node: "n".into(), sync_id: String::new(), subjects: vec![spend_sync(policy, 1)] };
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
            // A subject out of scope is left out (window 0), not the call.
            let totals = spend.sync_all(from_gateway(sync(policy), "infra", grant.as_deref())).await.unwrap().into_inner().totals;
            let declare = PolicyDeclaration { node: "n".into(), policies: vec![DeclaredPolicy { policy: "infra/own".into(), ..Default::default() }, DeclaredPolicy { policy: policy.into(), ..Default::default() }] };
            let declare = spend.declare(from_gateway(declare, "infra", grant.as_deref())).await.err().map(|e| e.code());
            let expect = if allowed { None } else { Some(tonic::Code::PermissionDenied) };
            assert_eq!((totals[0].window_end_unix_micros > 0, declare), (allowed, expect), "{what}: synced, declare");
        }
    }

    fn spend_sync(policy: &str, delta: u64) -> SpendSync {
        SpendSync { policy: policy.into(), subject: "s".into(), window: "DAILY".into(), spent_delta: delta, limit: 1_000, unit: "TOKENS".into(), per: "KEY".into(), ..Default::default() }
    }

    /// Sync ids are per data plane, and node names are the client's: two
    /// Gateways' pods with one name and one sync id are two syncs.
    #[tokio::test]
    async fn a_sync_is_deduplicated_per_gateway_and_node() {
        let (_app, shared) = app().await;
        let spend = Spend(Arc::clone(&shared), test_grants());
        let sync = |policy: &str| SyncBatch { node: "pod".into(), sync_id: "s1".into(), subjects: vec![spend_sync(policy, 10)] };
        let mut spent = Vec::new();
        for (namespace, policy) in [("infra", "infra/p"), ("apps", "apps/p"), ("infra", "infra/p")] {
            let totals = spend.sync_all(from_gateway(sync(policy), namespace, None)).await.unwrap().into_inner().totals;
            spent.push(totals[0].spent_total);
        }
        assert_eq!(spent, [10, 10, 10], "infra's sync, apps' sync under the same node and id, infra's resend");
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
        shared.keys.send_replace(Arc::new(KeySnapshot { version: 2, keys: vec![KeyEntry { id: 7, tenant: "team-a".into(), ..Default::default() }] }));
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
        let jwt = |key_id: u64, tenant: &str| UsageRecord { issuer: "https://login.example.com".into(), ..row("llm.example.com", key_id, tenant, "") };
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
            ("a JWT subject: a hashed id and its issuer", jwt(0x1234_5678, "team-x"), true),
            ("a hashed id without an issuer", row("llm.example.com", 0x1234_5678, "team-x", ""), false),
            ("a JWT row claiming a real key of another tenant", jwt(7, "team-b"), false),
        ];
        for (what, r, kept) in cases {
            let batch = UsageBatch { node: "pod".into(), records: vec![r, good.clone()], dropped_total: 0, batch_id: String::new() };
            let before = shared.stats.out_of_scope.load(Ordering::Relaxed);
            let accepted = ingest.report(from_gateway(batch, "infra", Some(&grant))).await.map(|r| r.into_inner().accepted).map_err(|e| e.code());
            let dropped = shared.stats.out_of_scope.load(Ordering::Relaxed) - before;
            assert_eq!((accepted, dropped), if kept { (Ok(2), 0) } else { (Ok(1), 1) }, "{what}: accepted, dropped");
        }
        let batch = UsageBatch { node: "pod".into(), records: vec![good.clone()], dropped_total: 0, batch_id: String::new() };
        let accepted = ingest.report(from_gateway(batch, "infra", None)).await.map(|r| r.into_inner().accepted).map_err(|e| e.code());
        assert_eq!(accepted, Ok(0), "without a grant no host is the Gateway's");
        let rows = shared.store.export(0, None, 100).await.unwrap();
        assert!(!rows.is_empty() && rows.iter().all(|r| r.node == "infra/gw/pod"), "rows name the reporting Gateway: {:?}", rows.iter().map(|r| &r.node).collect::<Vec<_>>());

        // Node names are the client's: one Gateway tracks at most
        // MAX_NODES_PER_GATEWAY drop counters, and a known node still updates.
        for i in 0..MAX_NODES_PER_GATEWAY + 10 {
            let batch = UsageBatch { node: format!("n{i}"), records: vec![], dropped_total: 1, batch_id: String::new() };
            ingest.report(from_gateway(batch, "infra", Some(&grant))).await.unwrap();
        }
        let batch = UsageBatch { node: "n0".into(), records: vec![], dropped_total: 5, batch_id: String::new() };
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
        assert_eq!(snap.keys.len(), 1);
        let issued_version = snap.version;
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
        assert!(snap.version > issued_version);
        assert_eq!(snap.keys.len(), 1);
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
    async fn a_key_change_whose_publish_failed_still_reaches_every_replica_and_an_older_version_never_replaces_a_newer() {
        // Two replicas on one store. The revoke is stored on A and never
        // published there (as if the publish had failed): B's refresh sends it.
        let (_, a) = app().await;
        let b = Arc::new(Shared::new(Arc::clone(&a.store), KeySnapshot::default(), None, false));
        let (row, _) = a.store.issue_key(keys::new_key("t", "k")).await.unwrap();
        b.refresh_keys().await.unwrap();
        assert_eq!(b.keys.borrow().keys.len(), 1);
        assert!(a.store.revoke_key(row.id).await.unwrap());
        b.refresh_keys().await.unwrap();
        assert_eq!(b.keys.borrow().keys.len(), 0, "the revoke reached B with nothing published on A");

        // A replica holding a newer snapshot than the store (a restore from
        // an older backup) keeps it rather than going back.
        let newer = Arc::new(KeySnapshot { version: u64::MAX - 1, ..Default::default() });
        b.keys.send_replace(Arc::clone(&newer));
        a.store.issue_key(keys::new_key("t", "k2")).await.unwrap();
        b.refresh_keys().await.unwrap();
        assert_eq!(b.keys.borrow().version, u64::MAX - 1, "an older stored version never replaces a newer snapshot");
        assert_eq!(b.stats.key_version_regressions.load(Ordering::Relaxed), 1, "and the regression is counted");
    }

    #[tokio::test]
    async fn on_shutdown_key_streams_end_first_and_readiness_fails() {
        let (app, shared) = app().await;
        assert_eq!(call(&app, "GET", "/readyz", None, None).await.0, StatusCode::OK);
        let mut stream = Keys(Arc::clone(&shared)).watch_keys(Request::new(KeyWatchRequest { node: "pod".into() })).await.unwrap().into_inner();
        assert!(stream.next().await.is_some(), "the current snapshot first");
        shared.phase.send_replace(Phase::Draining);
        let ended = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("the key stream ends when draining starts");
        assert!(ended.is_none());
        assert_eq!(call(&app, "GET", "/readyz", None, None).await.0, StatusCode::SERVICE_UNAVAILABLE, "unready while draining");
        let refused = Keys(Arc::clone(&shared)).watch_keys(Request::new(KeyWatchRequest { node: "pod".into() })).await.err().map(|s| s.code());
        assert_eq!(refused, Some(tonic::Code::Unavailable), "a data plane reconnecting is sent elsewhere");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_closes_the_store_within_its_bound_even_with_a_call_that_never_ends() {
        let (_, shared) = app().await;
        let stuck = || tokio::spawn(std::future::pending::<Result<(), String>>());
        let t = tokio::time::Instant::now();
        finish_and_close(&shared, [("gRPC", stuck()), ("HTTP", stuck())]).await;
        assert!(t.elapsed() <= FINISH + Duration::from_millis(100), "shutdown took {:?}", t.elapsed());
        assert!(DRAIN + FINISH < Duration::from_secs(30), "inside the default grace period");
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_refresh_that_hangs_counts_as_failed_within_the_interval() {
        let t = tokio::time::Instant::now();
        let got = within_refresh(std::future::pending()).await;
        assert!(matches!(got, Err(StoreError::Unavailable(_))), "{got:?}");
        assert_eq!(t.elapsed(), KEY_REFRESH);
    }

    #[tokio::test]
    async fn a_replica_that_cannot_read_its_keys_ends_its_key_streams_until_it_can() {
        let (_, shared) = app().await;
        let watch = || {
            let keys = Keys(Arc::clone(&shared));
            async move { keys.watch_keys(Request::new(KeyWatchRequest { node: "pod".into() })).await }
        };
        let mut stream = watch().await.unwrap().into_inner();
        assert!(stream.next().await.is_some());
        let down = || Err(StoreError::Unavailable("store: connection refused".into()));
        for _ in 1..KEY_REFRESH_TRIES {
            shared.note_key_refresh(down());
        }
        let open = tokio::time::timeout(Duration::from_millis(100), stream.next()).await;
        assert!(open.is_err(), "a failed refresh or two keeps the streams");
        shared.note_key_refresh(down());
        let ended = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("ended after the last allowed try");
        assert!(ended.is_none());
        assert_eq!(watch().await.err().map(|s| s.code()), Some(tonic::Code::Unavailable), "refused while the store is out of reach");
        shared.note_key_refresh(Ok(()));
        assert!(watch().await.is_ok(), "served again once a refresh succeeds");
    }

    #[tokio::test]
    async fn metrics_show_the_last_row_count_and_leave_out_one_not_taken_or_failed() {
        let (app, shared) = app().await;
        let scrape = || async { call(&app, "GET", "/metrics", None, None).await.1 };
        assert!(!scrape().await.contains("ledger_records_stored"), "not counted yet, so not 0");
        shared.store.insert_report("pod".into(), String::new(), vec![portus_types::proto::portus::ledger::v1::UsageRecord { ts_unix_micros: 5, dialect: "anthropic".into(), ..Default::default() }]).await.unwrap();
        count_rows(&shared).await;
        assert!(scrape().await.contains("ledger_records_stored 1\n"));
        shared.store.insert_report("pod".into(), String::new(), vec![portus_types::proto::portus::ledger::v1::UsageRecord { ts_unix_micros: 5, dialect: "anthropic".into(), ..Default::default() }]).await.unwrap();
        assert!(scrape().await.contains("ledger_records_stored 1\n"), "a scrape does not count");
        shared.stats.stored.store(UNCOUNTED, Ordering::Relaxed);
        let body = scrape().await;
        assert!(!body.contains("ledger_records_stored") && body.contains("ledger_api_keys_live 0\n"), "a failed count is left out: {body}");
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
        let req = SpendSync { policy: "llm/daily".into(), subject: id.to_string(), window: "DAILY".into(), spent_delta: 1_500, limit: 1_000_000, unit: "TOKENS".into(), per: "KEY".into(), fail_open: true, subject_limit: 200_000_000 };
        let batch = SyncBatch { node: "pod".into(), sync_id: String::new(), subjects: vec![SpendSync { policy: String::new(), ..req.clone() }, req] };
        let totals = spend.sync_all(from_gateway(batch, "llm", None)).await.unwrap().into_inner().totals;
        assert_eq!((totals[0].window_end_unix_micros, totals[1].spent_total), (0, 1_500), "a subject without a policy is not counted; the next is");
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
