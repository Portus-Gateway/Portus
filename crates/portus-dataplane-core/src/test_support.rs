//! Helpers shared by this crate's tests.

use std::sync::atomic::AtomicU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

use crate::config_receiver::{ProxyState, TlsCertSlot};
use crate::l4_proxy::L4Config;
use crate::router::PathRoute;
use crate::types::*;

/// Poll `cond` every 10 ms for up to `within`, for waits on something real
/// (a file watcher, a socket, another thread); true once it holds.
#[must_use = "assert the condition was met"]
pub(crate) fn eventually(within: Duration, cond: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    cond()
}

/// Write `contents` to `path` until `seen` holds, waiting up to 1 s after
/// each write (at most 10): a reloader adds its file watches after it
/// starts, so a write made at once can go unseen.
pub(crate) fn write_until_seen(path: &std::path::Path, contents: impl AsRef<[u8]>, seen: impl Fn() -> bool) -> bool {
    (0..10).any(|_| {
        std::fs::write(path, contents.as_ref()).unwrap();
        eventually(Duration::from_secs(1), &seen)
    })
}

/// [`eventually`] for async tests: yields to the runtime between polls.
#[must_use = "assert the condition was met"]
pub(crate) async fn eventually_async(within: Duration, cond: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cond()
}

/// A Prefix/Exact/regex rule to `test-svc:8080` with nothing else set.
pub fn path_route(path: &str, match_type: PathMatchType) -> PathRoute {
    PathRoute {
        path: Arc::from(path),
        match_type,
        service_name: Arc::from("test-svc"),
        port: 8080,
        connect_timeout: None,
        read_timeout: None,
        write_timeout: None,
        rate_limiter: None,
        max_retries: 0,
        upstream_tls: false,
        upstream_sni: Arc::from("test-svc"),
        upstream_verify: true,
        protocol: BackendProtocol::Http,
        request_headers_add: Arc::new(Vec::new()),
        request_headers_set: Arc::new(Vec::new()),
        request_headers_remove: Arc::new(Vec::new()),
        response_headers_add: Arc::new(Vec::new()),
        response_headers_set: Arc::new(Vec::new()),
        response_headers_remove: Arc::new(Vec::new()),
        header_matches: Vec::new(),
        method_match: None,
        query_param_matches: Vec::new(),
        redirect: None,
        url_rewrite: None,
        listener_name: Arc::from(""),
        mirror_backends: Vec::new(),
        weighted_backends: Vec::new(),
        request_timeout: None,
        backend_request_timeout: None,
        auth_config: None,
        ext_auth: None,
        cors: None,
        ip_allow_cidrs: Vec::new(),
        ip_deny_cidrs: Vec::new(),
        ip_trusted_proxy_cidrs: Vec::new(),
        max_request_body_bytes: 0,
        retry_on: Arc::new(Vec::new()),
        retry_codes: Arc::new(Vec::new()),
        circuit_breaker: None,
        connection_limiter: None,
        total_weight: 0,
        ai: None,
    }
}

pub(crate) fn proxy_state() -> Arc<ProxyState> {
    let tls_cert: TlsCertSlot = Arc::new(ArcSwap::from_pointee(None));
    Arc::new(ProxyState {
        snapshot: Arc::new(ArcSwap::from_pointee(crate::router::ProxySnapshot::default())),
        lbs: Arc::new(ArcSwap::from_pointee(Default::default())),
        l4_config: Arc::new(ArcSwap::from_pointee(L4Config::default())),
        tls_cert,
        tls_cert_notify: Arc::new(tokio::sync::Notify::new()),
        health_check_min_interval: Arc::new(AtomicU32::new(10)),
    })
}

/// Compile with no DNS table (IP-literal backends only).
pub(crate) fn compile(config: &crate::standalone::StandaloneConfig) -> Result<portus_types::CompiledConfig, String> {
    crate::standalone::to_compiled_config(config, &crate::standalone::DnsTable::new()).map(|c| c.config)
}

/// A fake ledger over mTLS for tests: one CA, a server certificate for
/// "ledger" and a data plane client certificate.
pub(crate) mod ledger {
    use std::sync::{Arc, LazyLock};

    use portus_types::mtls::{TlsMaterial, testing::*};

    static TLS: LazyLock<(Arc<TlsMaterial>, Arc<TlsMaterial>)> = LazyLock::new(|| {
        let ca = TestCa::new("ca");
        let (cert, key) = ca.leaf(&["ledger"], &[]);
        let server = TlsMaterial::load(files(&write_dir("ledger", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).expect("server TLS");
        let (cert, key) = ca.client_leaf(&portus_types::mtls::gateway_uri("ns", "gw"));
        let client = TlsMaterial::load(files(&write_dir("dp", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).expect("client TLS");
        (server, client)
    });

    /// An [`crate::ai::ledger::EndpointFor`] dialling the fake ledger at `addr`.
    pub(crate) fn endpoint(addr: &str) -> Result<crate::config_receiver::GrpcEndpoint, Box<dyn std::error::Error + Send + Sync>> {
        Ok(crate::config_receiver::GrpcEndpoint {
            endpoint: tonic::transport::Endpoint::from_shared(format!("http://{addr}"))?,
            connector: portus_types::mtls::Connector::new(TLS.1.client_config(), "ledger")?,
        })
    }

    /// The fake ledger's connections on `listener`, after the handshake.
    pub(crate) fn incoming(listener: tokio::net::TcpListener) -> impl tokio_stream::Stream<Item = Result<portus_types::mtls::PeerConn, std::io::Error>> {
        portus_types::mtls::incoming(listener, TLS.0.server_config(), portus_types::mtls::DEFAULT_HANDSHAKES_PER_ADDRESS)
    }
}
