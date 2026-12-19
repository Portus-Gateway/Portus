//! The controller's probes and metrics endpoint on :8082, served from before
//! leader election so a standby answers its probes too.
//!
//! - `/readyz`: 200 once this replica leads, every watched kind has listed and
//!   the first compile has run; 503 before (and on a standby, which keeps the
//!   controller Service, and so the data planes, on the leader).
//! - `/healthz`: 503 when a compile cycle has been running for
//!   [`STALL_LIMIT`]; 200 otherwise (a standby has no cycles).
//! - `/metrics`: Prometheus text.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use crate::store::ConfigStore;

/// A compile cycle running longer than this fails liveness.
pub const STALL_LIMIT: Duration = Duration::from_secs(60);

pub struct Health {
    leader: AtomicBool,
    synced: tokio::sync::watch::Sender<bool>,
    compiled: AtomicBool,
    /// When the running compile cycle started; None between cycles.
    cycle_started: Mutex<Option<Instant>>,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            leader: AtomicBool::new(false),
            synced: tokio::sync::watch::Sender::new(false),
            compiled: AtomicBool::new(false),
            cycle_started: Mutex::new(None),
        }
    }
}

impl Health {
    pub fn set_leader(&self) {
        self.leader.store(true, Ordering::Release);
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
        self.leader.load(Ordering::Acquire) && *self.synced.borrow() && self.compiled.load(Ordering::Acquire)
    }

    pub fn live(&self) -> bool {
        self.cycle_started
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none_or(|started| started.elapsed() < STALL_LIMIT)
    }

    /// Leader, synced, nothing compiled yet: what the compile loop tests start from.
    #[cfg(test)]
    pub fn synced() -> Arc<Self> {
        let health = Self::default();
        health.set_leader();
        health.synced.send_replace(true);
        Arc::new(health)
    }
}

/// Data planes whose applied config is not their Gateway's current slice
/// (still catching up, or refusing it).
fn dataplanes_behind(store: &ConfigStore) -> usize {
    store
        .data_plane_applied
        .iter()
        .filter(|e| store.compiled_gateway_fingerprints.get(&e.gateway).is_none_or(|fp| *fp != e.fingerprint))
        .count()
}

fn respond(request: &str, health: &Health, store: &ConfigStore) -> String {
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
pub async fn serve(health: Arc<Health>, store: Arc<ConfigStore>) {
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
        let (health, store) = (Arc::clone(&health), Arc::clone(&store));
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let response = respond(std::str::from_utf8(&buf[..n]).unwrap_or(""), &health, &store);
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
        let response = respond(&format!("GET {path} HTTP/1.1\r\n\r\n"), health, &ConfigStore::new());
        response[9..12].parse().unwrap()
    }

    #[test]
    fn readyz_is_503_until_leader_synced_and_compiled() {
        let store = ConfigStore::new();
        let health = Health::default();
        // A standby that somehow saw its caches list and compile is still unready.
        health.mark_synced(&store);
        health.set_compiled();
        assert_eq!(code(&health, "/readyz"), 503, "standby");
        assert_eq!(code(&health, "/healthz"), 200, "a standby is alive");

        let health = Health::default();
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

    #[test]
    fn dataplanes_behind_counts_those_not_on_their_gateways_slice() {
        let store = ConfigStore::new();
        let gw = |name: &str| NamespacedName { namespace: "ns".into(), name: name.into() };
        store.compiled_gateway_fingerprints.insert(gw("a"), 0xa);
        for (node, gateway, fingerprint) in [("current", "a", 0xa), ("behind", "a", 0x1), ("no-slice", "b", 0xb)] {
            store.data_plane_applied.insert(node.into(), AppliedState { gateway: gw(gateway), fingerprint });
        }
        assert_eq!(dataplanes_behind(&store), 2);
    }
}
