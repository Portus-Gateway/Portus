//! The controller's probes and metrics endpoint on :8082, served from before
//! leader election so a standby answers its probes too.
//!
//! - `/readyz`: 503 until this replica has removed a leader label left on its
//!   pod by an earlier container. Then on the leader, 200 once every watched
//!   kind has listed and the first compile has run; a standby (which watches
//!   nothing) is 200. Data planes reach only the leader through its pod label
//!   ([`crate::leader_election::LEADER_LABEL`]), not through readiness.
//! - `/healthz`: 503 when a compile cycle has been running for
//!   [`STALL_LIMIT`], or the leader's caches have not all listed within
//!   [`SYNC_LIMIT`]; 200 otherwise.
//! - `/metrics`: Prometheus text.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::time::Instant;

use crate::store::ConfigStore;

/// A compile cycle running longer than this fails liveness.
pub const STALL_LIMIT: Duration = Duration::from_secs(60);

/// A leader whose caches have not all listed by then fails liveness: a kind
/// that never lists (its CRD is missing) would otherwise leave it unready for
/// ever with `/healthz` green.
pub const SYNC_LIMIT: Duration = Duration::from_secs(300);

pub struct Health {
    label_cleared: AtomicBool,
    /// When this replica became leader; None on a standby.
    leader_since: Mutex<Option<Instant>>,
    synced: tokio::sync::watch::Sender<bool>,
    compiled: AtomicBool,
    /// When the running compile cycle started; None between cycles.
    cycle_started: Mutex<Option<Instant>>,
    /// The Secret and ConfigMap cache gauges, set once the leader's watches
    /// exist (a standby has none).
    cache_metrics: OnceLock<CacheMetrics>,
}

/// Renders Prometheus text for the referenced-object caches.
pub type CacheMetrics = Box<dyn Fn() -> String + Send + Sync>;

impl Default for Health {
    fn default() -> Self {
        Self {
            label_cleared: AtomicBool::new(false),
            leader_since: Mutex::new(None),
            synced: tokio::sync::watch::Sender::new(false),
            compiled: AtomicBool::new(false),
            cycle_started: Mutex::new(None),
            cache_metrics: OnceLock::new(),
        }
    }
}

impl Health {
    /// This replica's pod no longer carries a leader label from an earlier
    /// container, so the controller Service cannot send it data planes.
    pub fn set_label_cleared(&self) {
        self.label_cleared.store(true, Ordering::Release);
    }

    /// Serve `render`'s gauges on `/metrics` from now on.
    pub fn set_cache_metrics(&self, render: CacheMetrics) {
        if self.cache_metrics.set(render).is_err() {
            log::error!("BUG: cache metrics set twice; keeping the first");
        }
    }

    pub fn set_leader(&self) {
        *self.leader_since.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    fn leader_since(&self) -> Option<Instant> {
        *self.leader_since.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every watched kind has listed: let the compile loop start, and wake it
    /// so an empty cluster still gets its first compile.
    pub fn mark_synced(&self, store: &ConfigStore) {
        self.synced.send_replace(true);
        store.notify_change();
    }

    pub async fn wait_synced(&self) {
        // `self` holds the sender, so the channel cannot close while we wait.
        let _ = self.synced.subscribe().wait_for(|synced| *synced).await;
    }

    pub fn cycle_started(&self) {
        *self.cycle_started.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    pub fn cycle_done(&self) {
        *self.cycle_started.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// A compile ran and its config was published.
    pub fn set_compiled(&self) {
        self.compiled.store(true, Ordering::Release);
    }

    pub fn ready(&self) -> bool {
        self.label_cleared.load(Ordering::Acquire)
            && (self.leader_since().is_none() || (*self.synced.borrow() && self.compiled.load(Ordering::Acquire)))
    }

    pub fn live(&self) -> bool {
        let cycling = self
            .cycle_started
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none_or(|started| started.elapsed() < STALL_LIMIT);
        let syncing = *self.synced.borrow() || self.leader_since().is_none_or(|since| since.elapsed() < SYNC_LIMIT);
        cycling && syncing
    }

    /// Leader, synced, nothing compiled yet: what the compile loop tests start from.
    #[cfg(test)]
    pub fn synced() -> Arc<Self> {
        let health = Self::default();
        health.set_label_cleared();
        health.set_leader();
        health.synced.send_replace(true);
        Arc::new(health)
    }
}

/// A named wait for one watched kind's initial list.
pub type ListWait<'a, E> = (&'static str, std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), E>> + Send + 'a>>);

/// Wait for every kind to list, calling `report` with the kinds still
/// waiting every `report_every`, so a kind that never lists (its CRD is not
/// installed) is named in the log instead of the controller waiting silently.
pub async fn wait_listed<E>(kinds: Vec<ListWait<'_, E>>, report_every: Duration, mut report: impl FnMut(&[&'static str])) -> Result<(), E> {
    use futures::StreamExt;
    let mut pending: Vec<&'static str> = kinds.iter().map(|(name, _)| *name).collect();
    let mut waits: futures::stream::FuturesUnordered<_> =
        kinds.into_iter().map(|(name, wait)| async move { (name, wait.await) }).collect();
    let mut ticker = tokio::time::interval_at(Instant::now() + report_every, report_every);
    loop {
        tokio::select! {
            done = waits.next() => match done {
                None => return Ok(()),
                Some((name, result)) => {
                    result?;
                    pending.retain(|kind| *kind != name);
                }
            },
            _ = ticker.tick() => report(&pending),
        }
    }
}

/// Data planes whose applied config is not their Gateway's current slice
/// (still catching up, or refusing it).
fn dataplanes_behind(store: &ConfigStore) -> usize {
    store
        .compiled.data_plane_applied
        .iter()
        .filter(|e| store.compiled.compiled_gateway_fingerprints.get(&e.gateway).is_none_or(|fp| *fp != e.fingerprint))
        .count()
}

/// `portus_cert_expiry_timestamp_seconds` for one certificate, in Prometheus text.
fn cert_expiry_metric(cert: &str, not_after: i64) -> String {
    format!(
        "# HELP portus_cert_expiry_timestamp_seconds When the certificate this process presents expires (Unix seconds).\n# TYPE portus_cert_expiry_timestamp_seconds gauge\nportus_cert_expiry_timestamp_seconds{{cert=\"{cert}\"}} {not_after}\n"
    )
}

/// The answer to a raw HTTP request head; `server_not_after` is the expiry
/// of the gRPC server certificate.
fn respond(request: &str, health: &Health, store: &ConfigStore, server_not_after: i64) -> String {
    let status = |ok: bool| {
        if ok {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
        } else {
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_string()
        }
    };
    if request.starts_with("GET /healthz") {
        status(health.live())
    } else if request.starts_with("GET /readyz") {
        status(health.ready())
    } else if request.starts_with("GET /metrics") {
        let body = crate::registry::STATS.render()
            + &crate::reconcilers::ai_credential::render_metrics()
            + &crate::compiler::render_metrics()
            + &cert_expiry_metric("server", server_not_after)
            + &health.cache_metrics.get().map_or_else(String::new, |render| render())
            + &store.render_slice_metrics()
            + &format!(
                "# HELP portus_dataplanes_behind Data planes not running their Gateway's current config\n\
                 # TYPE portus_dataplanes_behind gauge\nportus_dataplanes_behind {}\n",
                dataplanes_behind(store)
            );
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\r\n{}", body.len(), body)
    } else {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
    }
}

/// Serve the probes and metrics on :8082 until the process exits.
pub async fn serve(health: Arc<Health>, store: Arc<ConfigStore>, server_tls: Arc<portus_types::mtls::TlsMaterial>) {
    let listener = match tokio::net::TcpListener::bind("[::]:8082").await {
        Ok(l) => l,
        Err(e) => {
            log::error!("failed to bind health endpoint on :8082: {e}");
            return;
        }
    };
    log::info!("controller health endpoint listening on :8082");
    loop {
        let mut stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                log::warn!("health endpoint accept failed: {e}");
                continue;
            }
        };
        let (health, store, server_not_after) = (Arc::clone(&health), Arc::clone(&store), server_tls.not_after());
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let response = respond(std::str::from_utf8(&buf[..n]).unwrap_or(""), &health, &store, server_not_after);
            if let Err(e) = stream.write_all(response.as_bytes()).await {
                log::debug!("health endpoint write failed: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{AppliedState, NamespacedName};

    fn code(health: &Health, path: &str) -> u16 {
        let response = respond(&format!("GET {path} HTTP/1.1\r\n\r\n"), health, &ConfigStore::new(), 0);
        response[9..12].parse().unwrap()
    }

    #[test]
    fn metrics_serve_the_compile_panic_counter_and_the_server_certificate_expiry() {
        let answer = respond("GET /metrics HTTP/1.1\r\nhost: x\r\n\r\n", &Health::default(), &ConfigStore::new(), 1_800_000_000);
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.contains("\nportus_controller_compile_panics_total "), "{answer}");
        assert!(answer.contains("\nportus_cert_expiry_timestamp_seconds{cert=\"server\"} 1800000000\n"), "{answer}");
        assert!(answer.contains("\nportus_dataplanes_behind 0\n"), "{answer}");
    }

    #[test]
    fn readyz_is_200_on_a_standby_and_on_the_leader_once_synced_and_compiled() {
        let store = ConfigStore::new();
        let health = Health::default();
        assert_eq!(code(&health, "/readyz"), 503, "an earlier container's leader label may still be on the pod");
        health.set_label_cleared();
        assert_eq!(code(&health, "/readyz"), 200, "standby");
        assert_eq!(code(&health, "/healthz"), 200, "a standby is alive");

        health.set_leader();
        assert_eq!(code(&health, "/readyz"), 503, "leader, caches not listed");
        health.mark_synced(&store);
        assert_eq!(code(&health, "/readyz"), 503, "leader, synced, nothing compiled");
        health.set_compiled();
        assert_eq!(code(&health, "/readyz"), 200);
    }

    #[tokio::test(start_paused = true)]
    async fn healthz_fails_when_a_compile_cycle_stalls() {
        let health = Health::default();
        health.cycle_started();
        tokio::time::advance(STALL_LIMIT - Duration::from_secs(1)).await;
        assert_eq!(code(&health, "/healthz"), 200);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(code(&health, "/healthz"), 503, "stalled cycle");
        health.cycle_done();
        assert_eq!(code(&health, "/healthz"), 200);
    }

    #[tokio::test(start_paused = true)]
    async fn healthz_fails_when_the_leader_has_not_synced_within_the_limit() {
        let health = Health::default();
        tokio::time::advance(SYNC_LIMIT * 2).await;
        assert_eq!(code(&health, "/healthz"), 200, "a standby waits for no cache");
        health.set_leader();
        tokio::time::advance(SYNC_LIMIT - Duration::from_secs(1)).await;
        assert_eq!(code(&health, "/healthz"), 200);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(code(&health, "/healthz"), 503, "a kind never listed");
        health.mark_synced(&ConfigStore::new());
        assert_eq!(code(&health, "/healthz"), 200);
    }

    #[tokio::test(start_paused = true)]
    async fn wait_listed_names_the_kinds_still_waiting_until_all_have_listed() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let kinds: Vec<ListWait<'_, ()>> = vec![
            ("Gateway", Box::pin(async { Ok(()) })),
            ("TLSRoute", Box::pin(async move { rx.await.map_err(|_| ()) })),
        ];
        let reports = std::sync::Mutex::new(Vec::new());
        let wait = wait_listed(kinds, Duration::from_secs(30), |pending| reports.lock().unwrap().push(pending.to_vec()));
        tokio::pin!(wait);
        assert!(tokio::time::timeout(Duration::from_secs(61), &mut wait).await.is_err(), "TLSRoute has not listed");
        assert_eq!(*reports.lock().unwrap(), vec![vec!["TLSRoute"], vec!["TLSRoute"]]);
        tx.send(()).unwrap();
        assert_eq!(wait.await, Ok(()));
    }

    #[tokio::test]
    async fn wait_listed_fails_when_a_store_closes_before_listing() {
        let kinds: Vec<ListWait<'_, &str>> = vec![("Gateway", Box::pin(async { Err("writer dropped") }))];
        assert_eq!(wait_listed(kinds, Duration::from_secs(30), |_| {}).await, Err("writer dropped"));
    }

    #[test]
    fn dataplanes_behind_counts_those_not_on_their_gateways_slice() {
        let store = ConfigStore::new();
        let gw = |name: &str| NamespacedName { namespace: "ns".into(), name: name.into() };
        store.compiled.compiled_gateway_fingerprints.insert(gw("a"), 0xa);
        for (node, gateway, fingerprint) in [("current", "a", 0xa), ("behind", "a", 0x1), ("no-slice", "b", 0xb)] {
            store.compiled.data_plane_applied.insert((gw(gateway), node.into()), AppliedState { gateway: gw(gateway), fingerprint });
        }
        assert_eq!(dataplanes_behind(&store), 2);
    }
}

#[cfg(test)]
mod alert_rules {
    /// Every metric an alert in the chart's PrometheusRule reads is one some
    /// Portus binary exports; a misspelt name is an alert that never fires.
    #[test]
    fn every_metric_an_alert_reads_is_exported_by_the_code() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let rules = std::fs::read_to_string(root.join("deploy/helm/templates/monitoring.yaml")).unwrap();
        let metrics: std::collections::BTreeSet<&str> = rules
            .lines()
            .filter_map(|line| line.trim().strip_prefix("expr:"))
            .flat_map(|expr| expr.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
            .filter(|token| token.contains('_') && !token.starts_with(|c: char| c.is_ascii_digit()))
            .collect();
        assert_eq!(metrics.len(), 6, "{metrics:?}");

        let mut source = String::new();
        let mut dirs = vec![root.join("crates")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().map(Result::unwrap) {
                let path = entry.path();
                if path.is_dir() && !path.ends_with("target") {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    source.push_str(&std::fs::read_to_string(&path).unwrap());
                }
            }
        }
        let missing: Vec<_> = metrics.iter().filter(|m| !source.contains(&format!("\"{m}\"")) && !source.contains(&format!(" {m} "))).collect();
        assert!(missing.is_empty(), "alerts read metrics no binary exports: {missing:?}");
    }
}
