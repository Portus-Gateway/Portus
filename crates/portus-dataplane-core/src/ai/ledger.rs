//! Shipping usage records to the ledger: one drain task per data plane pod
//! pops the ring in batches and sends them over gRPC. The request path only
//! ever touches the ring.
//!
//! The ledger is optional. Without `PORTUS_LEDGER_ADDR` nothing is
//! recorded; with it, records survive a ledger outage for as long as the
//! ring and a few retained batches hold, then the oldest are dropped and
//! counted.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use portus_types::proto::portus::ledger::v1::key_distribution_client::KeyDistributionClient;
use portus_types::proto::portus::ledger::v1::ledger_ingest_client::LedgerIngestClient;
use portus_types::proto::portus::ledger::v1::{KeyWatchRequest, UsageBatch, UsageRecord as WireRecord};

use super::budget::Budgets;
use super::keys::KeySet;
use super::usage::{UsageRecord, UsageRing};

/// Builds the gRPC endpoint for the ledger's address; a parameter so tests
/// can use their own certificates.
type EndpointFor = fn(&str) -> Result<crate::config_receiver::GrpcEndpoint, Box<dyn std::error::Error + Send + Sync>>;

/// The controller-signed grant from the latest config message: which other
/// namespaces' budgets this Gateway may use. Empty until the first config.
static GRANT: LazyLock<ArcSwap<Vec<u8>>> = LazyLock::new(|| ArcSwap::from_pointee(Vec::new()));

/// Hold `grant` for the next Sync, Declare and Report calls.
pub(crate) fn set_grant(grant: &[u8]) {
    if GRANT.load().as_slice() != grant {
        GRANT.store(Arc::new(grant.to_vec()));
    }
}

/// `msg` as a ledger call carrying the grant this data plane holds. The
/// ledger limits a call without one to the Gateway's own namespace.
pub(crate) fn with_grant<T>(msg: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(msg);
    let grant = GRANT.load();
    if !grant.is_empty() {
        request.metadata_mut().insert_bin(portus_types::mtls::GRANT_METADATA, tonic::metadata::MetadataValue::from_bytes(grant.as_slice()));
    }
    request
}

/// Verified OAuth tokens remembered per pod.
const TOKEN_CACHE_CAPACITY: usize = 65_536;
/// Records held per pod between drains.
pub const RING_CAPACITY: usize = 65_536;
/// Records per batch, and the ring depth that triggers an early drain.
pub const BATCH_SIZE: usize = 512;
/// How often the drain runs when the ring stays below `BATCH_SIZE`.
pub const DRAIN_INTERVAL: Duration = Duration::from_secs(1);
/// Batches kept while the ledger is unreachable; older ones are dropped.
pub const RETAINED_BATCHES: usize = 8;
const RETRY_MAX: Duration = Duration::from_secs(30);

/// How the pod's link to the ledger stands, on the data plane's `/metrics`.
/// A ledger outage does not fail requests (usage is buffered), so these are
/// how it is noticed: alert on `proxy_ledger_connected{stream="keys"} == 0`
/// or a growing `proxy_ledger_pending_records`.
pub struct LedgerMetrics {
    /// 1 while the stream is up. `keys`: the key-snapshot stream, held open
    /// all the time. `usage`: whether the last usage report got through (0
    /// until the first one does).
    pub connected: prometheus::IntGaugeVec,
    /// Usage records waiting to be sent: retained batches plus the ring.
    pub pending_records: prometheus::IntGauge,
    pub records_sent: prometheus::IntCounter,
    pub send_failures: prometheus::IntCounter,
    /// Records dropped because retained batches overflowed during an outage.
    pub records_discarded: prometheus::IntCounter,
}

pub static METRICS: LazyLock<LedgerMetrics> = LazyLock::new(|| LedgerMetrics {
    connected: prometheus::register_int_gauge_vec!(
        "proxy_ledger_connected",
        "1 while the stream to the ledger is up (keys: key snapshots; usage: the last usage report succeeded)",
        &["stream"]
    )
    .expect("proxy_ledger_connected metric registration failed (duplicate?)"),
    pending_records: prometheus::register_int_gauge!("proxy_ledger_pending_records", "Usage records not yet sent to the ledger")
        .expect("proxy_ledger_pending_records metric registration failed (duplicate?)"),
    records_sent: prometheus::register_int_counter!("proxy_ledger_records_sent_total", "Usage records the ledger accepted")
        .expect("proxy_ledger_records_sent_total metric registration failed (duplicate?)"),
    send_failures: prometheus::register_int_counter!("proxy_ledger_send_failures_total", "Usage reports that could not reach the ledger")
        .expect("proxy_ledger_send_failures_total metric registration failed (duplicate?)"),
    records_discarded: prometheus::register_int_counter!(
        "proxy_ledger_records_discarded_total",
        "Usage records dropped after the retained batches overflowed during a ledger outage"
    )
    .expect("proxy_ledger_records_discarded_total metric registration failed (duplicate?)"),
});

/// The pod's ring and the drain task feeding the ledger, plus the API key
/// snapshot the ledger pushes back.
pub struct LedgerReporter {
    pub ring: Arc<UsageRing>,
    /// Replaced whole on every snapshot; empty until the first arrives, so
    /// key-requiring routes fail closed while the ledger is unreachable.
    pub keys: Arc<ArcSwap<KeySet>>,
    /// Token allowances per policy and subject, refilled by ledger grants.
    pub budgets: Arc<Budgets>,
    /// OAuth tokens verified on this pod, until they expire.
    pub tokens: Arc<super::jwt::TokenCache>,
    addr: String,
    node: String,
}

/// How often the data plane checks its config for budget policies to
/// declare, and the longest it goes without redeclaring them.
const DECLARE_CHECK: Duration = Duration::from_secs(5);
const DECLARE_EVERY: Duration = Duration::from_secs(60);

/// The policies as the ledger's Declare call takes them.
pub fn declared(policies: &[super::budget::BudgetPolicy]) -> Vec<portus_types::proto::portus::ledger::v1::DeclaredPolicy> {
    policies
        .iter()
        .map(|p| portus_types::proto::portus::ledger::v1::DeclaredPolicy {
            policy: p.id.to_string(),
            limit: p.route_limit,
            unit: p.unit.as_str().to_string(),
            window: p.window.as_str().to_string(),
            per: p.per.as_str().to_string(),
            fail_open: p.fail_open,
        })
        .collect()
}

impl LedgerReporter {
    /// Start reporting to `PORTUS_LEDGER_ADDR` if it is set. Must be called
    /// on a tokio runtime.
    pub fn from_env() -> Option<Arc<Self>> {
        let addr = std::env::var("PORTUS_LEDGER_ADDR").ok().filter(|a| !a.trim().is_empty())?;
        Some(Self::start(addr.trim().to_string()))
    }

    pub fn start(addr: String) -> Arc<Self> {
        let node = std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string());
        let reporter = Arc::new(Self {
            ring: Arc::new(UsageRing::new(RING_CAPACITY)),
            keys: Arc::new(ArcSwap::from_pointee(KeySet::default())),
            budgets: Budgets::start(addr.clone(), node.clone()),
            tokens: Arc::new(super::jwt::TokenCache::new(TOKEN_CACHE_CAPACITY)),
            addr: addr.clone(),
            node: node.clone(),
        });
        let endpoint_for: EndpointFor = crate::config_receiver::grpc_client_endpoint;
        tokio::spawn(drain_loop(addr.clone(), node.clone(), Arc::clone(&reporter.ring), endpoint_for));
        tokio::spawn(watch_keys_loop(addr, node, Arc::clone(&reporter.keys), endpoint_for));
        log::info!("usage records are reported to the ledger at {}", reporter_addr_for_log());
        reporter
    }
}

impl LedgerReporter {
    /// Tell the ledger which budget policies this pod's config holds: at
    /// once, whenever the set changes, and every minute (the ledger drops a
    /// policy nobody has declared for ten minutes).
    pub fn declare_policies_from(self: &Arc<Self>, snapshot: crate::router::SnapshotSlot) {
        let (addr, node) = (self.addr.clone(), self.node.clone());
        tokio::spawn(async move {
            use portus_types::proto::portus::ledger::v1::budget_client::BudgetClient;
            use portus_types::proto::portus::ledger::v1::PolicyDeclaration;
            let mut client: Option<BudgetClient<tonic::transport::Channel>> = None;
            let mut sent: Option<(Vec<portus_types::proto::portus::ledger::v1::DeclaredPolicy>, tokio::time::Instant)> = None;
            let mut tick = tokio::time::interval(DECLARE_CHECK);
            loop {
                tick.tick().await;
                let policies = declared(&snapshot.load().budget_policies);
                let due = match &sent {
                    Some((last, at)) => *last != policies || at.elapsed() >= DECLARE_EVERY,
                    None => true,
                };
                if !due || (policies.is_empty() && sent.is_none()) {
                    continue;
                }
                if client.is_none() {
                    match crate::config_receiver::grpc_client_endpoint(&addr) {
                        Ok(endpoint) => match endpoint.connect().await {
                            Ok(channel) => client = Some(BudgetClient::new(channel)),
                            Err(e) => {
                                log::warn!("ledger at {addr} unreachable for policy declaration: {e}");
                                continue;
                            }
                        },
                        Err(e) => {
                            log::error!("ledger endpoint {addr} is invalid: {e}; budget policies are not declared");
                            return;
                        }
                    }
                }
                let Some(c) = client.as_mut() else { continue };
                match c.declare(with_grant(PolicyDeclaration { node: node.clone(), policies: policies.clone() })).await {
                    Ok(_) => sent = Some((policies, tokio::time::Instant::now())),
                    Err(e) => {
                        log::warn!("declaring budget policies to the ledger failed: {e}");
                        client = None;
                    }
                }
            }
        });
    }
}

fn reporter_addr_for_log() -> String {
    std::env::var("PORTUS_LEDGER_ADDR").unwrap_or_default()
}

pub fn to_wire(r: &UsageRecord) -> WireRecord {
    let t = r.tokens.unwrap_or_default();
    WireRecord {
        ts_unix_micros: r.ts_unix_micros,
        duration_micros: r.duration_micros,
        status: u32::from(r.status),
        dialect: r.dialect.as_str().to_string(),
        stream: r.stream,
        provider: r.provider.to_string(),
        route_host: r.route_host.to_string(),
        requested_model: r.requested_model.to_string(),
        served_model: r.served_model.to_string(),
        has_usage: r.tokens.is_some(),
        input_tokens: t.input,
        output_tokens: t.output,
        cache_read_tokens: t.cache_read,
        cache_creation_tokens: t.cache_creation,
        request_bytes: r.request_bytes,
        response_bytes: r.response_bytes,
        key_id: r.key_id,
        tenant: r.tenant.to_string(),
        subject: r.subject.to_string(),
        request_id: r.request_id,
        refusal: r.refusal.map_or("", |k| k.as_str()).to_string(),
        rule: r.rule.to_string(),
        client_request_id: r.client_request_id.to_string(),
        first_byte_micros: r.first_byte_micros,
        on_behalf_of: r.on_behalf_of.to_string(),
        upstream_client: r.upstream_client.to_string(),
    }
}

async fn drain_loop(addr: String, node: String, ring: Arc<UsageRing>, endpoint_for: EndpointFor) {
    let m = &*METRICS;
    m.connected.with_label_values(&["usage"]).set(0);
    let mut client: Option<LedgerIngestClient<tonic::transport::Channel>> = None;
    let mut pending: std::collections::VecDeque<Vec<WireRecord>> = std::collections::VecDeque::new();
    let mut backoff = Duration::from_secs(1);
    let mut scratch: Vec<UsageRecord> = Vec::with_capacity(BATCH_SIZE);
    loop {
        // Wait for a full batch or the interval, whichever comes first.
        let deadline = tokio::time::Instant::now() + DRAIN_INTERVAL;
        while ring.len() < BATCH_SIZE && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        scratch.clear();
        if ring.drain_into(&mut scratch, BATCH_SIZE) > 0 {
            pending.push_back(scratch.iter().map(to_wire).collect());
        }
        while pending.len() > RETAINED_BATCHES {
            if let Some(dropped) = pending.pop_front() {
                m.records_discarded.inc_by(dropped.len() as u64);
            }
        }
        m.pending_records.set((pending.iter().map(Vec::len).sum::<usize>() + ring.len()) as i64);
        let Some(batch) = pending.front() else { continue };

        if client.is_none() {
            match endpoint_for(&addr) {
                Ok(endpoint) => match endpoint.connect().await {
                    Ok(channel) => client = Some(LedgerIngestClient::new(channel)),
                    Err(e) => {
                        log::warn!("ledger at {addr} unreachable: {e}; retrying in {backoff:?}");
                    }
                },
                Err(e) => {
                    log::error!("ledger endpoint {addr} is invalid: {e}; usage records will be discarded");
                    m.send_failures.inc();
                    tokio::time::sleep(RETRY_MAX).await;
                    continue;
                }
            }
        }
        let Some(c) = client.as_mut() else {
            m.send_failures.inc();
            m.connected.with_label_values(&["usage"]).set(0);
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(RETRY_MAX);
            continue;
        };
        let request = UsageBatch { node: node.clone(), records: batch.clone(), dropped_total: ring.dropped() };
        match c.report(with_grant(request)).await {
            Ok(_) => {
                let sent = batch.len() as u64;
                pending.pop_front();
                m.records_sent.inc_by(sent);
                m.connected.with_label_values(&["usage"]).set(1);
                m.pending_records.set((pending.iter().map(Vec::len).sum::<usize>() + ring.len()) as i64);
                backoff = Duration::from_secs(1);
            }
            Err(e) => {
                log::warn!("ledger report failed: {e}; {} batches retained", pending.len());
                m.send_failures.inc();
                m.connected.with_label_values(&["usage"]).set(0);
                client = None;
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(RETRY_MAX);
            }
        }
    }
}

/// Hold a key-snapshot stream open to the ledger, applying each newer
/// snapshot; reconnect with backoff when it drops.
async fn watch_keys_loop(addr: String, node: String, keys: Arc<ArcSwap<KeySet>>, endpoint_for: EndpointFor) {
    let connected = METRICS.connected.with_label_values(&["keys"]);
    connected.set(0);
    let mut backoff = Duration::from_secs(1);
    loop {
        let endpoint = match endpoint_for(&addr) {
            Ok(e) => e,
            Err(e) => {
                log::error!("ledger endpoint {addr} is invalid: {e}; API keys cannot be validated");
                tokio::time::sleep(RETRY_MAX).await;
                continue;
            }
        };
        let stream = match endpoint.connect().await {
            Ok(channel) => KeyDistributionClient::new(channel).watch_keys(KeyWatchRequest { node: node.clone() }).await,
            Err(e) => Err(tonic::Status::unavailable(e.to_string())),
        };
        match stream {
            Ok(response) => {
                backoff = Duration::from_secs(1);
                connected.set(1);
                let mut inbound = response.into_inner();
                // The first message of a stream is the ledger's current truth,
                // whatever version number it carries (the ledger may have
                // restarted); later messages must move forward.
                let mut first = true;
                loop {
                    match inbound.message().await {
                        Ok(Some(snapshot)) => {
                            let current = keys.load();
                            if first || snapshot.version > current.version || current.is_empty() {
                                first = false;
                                let set = KeySet::from_snapshot(&snapshot);
                                log::info!("API key snapshot v{} applied: {} keys, {} OAuth issuers", set.version, set.len(), set.jwks.issuer_count());
                                keys.store(Arc::new(set));
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            log::warn!("key snapshot stream from the ledger ended: {e}");
                            break;
                        }
                    }
                }
                connected.set(0);
            }
            Err(e) => log::warn!(
                "cannot watch API keys at {addr}: {e}; retrying in {backoff:?}. Until a snapshot arrives every key is refused (401). \
                 A TLS or transport error usually means the grpc-tls Secret predates the ledger: delete it once so the chart regenerates it with the ledger's names"
            ),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(RETRY_MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai::usage::{Dialect, Tokens};
    use arrayvec::ArrayString;

    /// A ledger address nothing listens on.
    fn dead_ledger() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        addr.to_string()
    }

    fn test_endpoint(addr: &str) -> Result<crate::config_receiver::GrpcEndpoint, Box<dyn std::error::Error + Send + Sync>> {
        use portus_types::mtls::testing::*;
        let ca = TestCa::new("ca");
        let (cert, key) = ca.client_leaf(&portus_types::mtls::gateway_uri("ns", "gw"));
        let tls = portus_types::mtls::TlsMaterial::load(files(&write_dir("dp", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)])))?;
        Ok(crate::config_receiver::GrpcEndpoint {
            endpoint: tonic::transport::Endpoint::from_shared(format!("http://{addr}"))?,
            connector: portus_types::mtls::Connector::new(tls.client_config(), "ledger")?,
        })
    }

    #[tokio::test]
    async fn an_unreachable_ledger_shows_on_metrics_not_only_in_the_log() {
        let ring = Arc::new(UsageRing::new(16));
        ring.push(UsageRecord {
            ts_unix_micros: 0,
            duration_micros: 0,
            status: 200,
            dialect: Dialect::Anthropic,
            stream: false,
            provider: UsageRecord::name("anthropic"),
            route_host: UsageRecord::name("llm.example.com"),
            requested_model: ArrayString::new(),
            served_model: ArrayString::new(),
            tokens: None,
            tenant: ArrayString::new(),
            subject: ArrayString::new(),
            request_bytes: 0,
            response_bytes: 0,
            key_id: 0,
            request_id: 1,
            refusal: None,
            rule: ArrayString::new(),
            client_request_id: ArrayString::new(),
            first_byte_micros: 0,
            on_behalf_of: ArrayString::new(),
            upstream_client: ArrayString::new(),
        });
        let (drain, keys) = (
            tokio::spawn(drain_loop(dead_ledger(), "n".into(), Arc::clone(&ring), test_endpoint)),
            tokio::spawn(watch_keys_loop(dead_ledger(), "n".into(), Arc::new(ArcSwap::from_pointee(KeySet::default())), test_endpoint)),
        );
        let failures = METRICS.send_failures.get();
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        drain.abort();
        keys.abort();
        assert_eq!(METRICS.connected.with_label_values(&["usage"]).get(), 0);
        assert_eq!(METRICS.connected.with_label_values(&["keys"]).get(), 0);
        assert!(METRICS.pending_records.get() >= 1, "the buffered record is counted");
        assert!(METRICS.send_failures.get() > failures, "the failed report is counted");
        let text = prometheus::TextEncoder::new().encode_to_string(&prometheus::gather()).unwrap();
        assert!(text.contains("proxy_ledger_connected{stream=\"keys\"} 0"), "exported on /metrics");
    }

    #[test]
    fn declared_policies_carry_the_route_limit_not_a_key_override() {
        use crate::ai::budget::{BudgetPolicy, Scope, Unit, Window};
        let p = BudgetPolicy { id: Arc::from("llm/d"), limit: 1_000, route_limit: 1_000, unit: Unit::Calls, window: Window::Daily, per: Scope::Subject, fail_open: false, fallback: None };
        let keyed = p.for_key(0, 5).unwrap();
        let d = declared(&[keyed]);
        assert_eq!((d[0].policy.as_str(), d[0].limit, d[0].unit.as_str(), d[0].window.as_str(), d[0].per.as_str(), d[0].fail_open), ("llm/d", 1_000, "CALLS", "DAILY", "SUBJECT", false));
    }

    #[test]
    fn wire_records_carry_every_field_and_flag_missing_usage() {
        let mut r = UsageRecord {
            ts_unix_micros: 1,
            duration_micros: 2,
            status: 200,
            dialect: Dialect::OpenAi,
            stream: true,
            provider: UsageRecord::name("echo"),
            route_host: UsageRecord::name("llm.bench"),
            requested_model: UsageRecord::name("gpt-5"),
            served_model: ArrayString::new(),
            tokens: Some(Tokens { input: 9, output: 12, cache_read: 3, cache_creation: 0 }),
            request_bytes: 100,
            response_bytes: 200,
            key_id: 7,
            tenant: UsageRecord::name("team-a"),
            subject: UsageRecord::name("alice@example.com"),
            request_id: 42,
            refusal: None,
            rule: ArrayString::new(),
            client_request_id: UsageRecord::name("turn-7"),
            first_byte_micros: 1,
            on_behalf_of: UsageRecord::name("bob@example.com"),
            upstream_client: UsageRecord::name("tools-client"),
        };
        let w = to_wire(&r);
        assert_eq!(w.refusal, "");
        assert_eq!((w.tenant.as_str(), w.subject.as_str()), ("team-a", "alice@example.com"));
        assert_eq!((w.status, w.dialect.as_str(), w.stream, w.has_usage), (200, "openai", true, true));
        assert_eq!((w.input_tokens, w.output_tokens, w.cache_read_tokens), (9, 12, 3));
        assert_eq!((w.provider.as_str(), w.route_host.as_str(), w.requested_model.as_str(), w.served_model.as_str()), ("echo", "llm.bench", "gpt-5", ""));
        assert_eq!((w.request_bytes, w.response_bytes, w.key_id, w.request_id), (100, 200, 7, 42));
        assert_eq!((w.rule.as_str(), w.client_request_id.as_str(), w.first_byte_micros, w.on_behalf_of.as_str()), ("", "turn-7", 1, "bob@example.com"));
        assert_eq!(w.upstream_client, "tools-client");
        r.tokens = None;
        r.refusal = Some(crate::ai::usage::RefusalKind::BudgetExhausted);
        r.rule = UsageRecord::name("llm/daily");
        let w = to_wire(&r);
        assert!(!w.has_usage);
        assert_eq!((w.refusal.as_str(), w.rule.as_str()), ("budget_exhausted", "llm/daily"));
        assert_eq!((w.input_tokens, w.output_tokens), (0, 0));
    }
}
