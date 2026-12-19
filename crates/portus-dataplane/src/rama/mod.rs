//! The Rama network stack: turns a [`Bootstrap`] into a running proxy on one
//! multi-thread tokio runtime.
//!

mod body;
mod client;
pub mod drain;
mod federation;
mod usage;
mod health;
mod proxy;
mod serve;
mod tls;

use std::sync::Arc;

use log::{error, info};
use rama::http::server::HttpServer;
use rama::rt::Executor;
use rama::tcp::server::TcpListener;

use portus_dataplane_core::bootstrap::{fatal, Bootstrap};
use portus_dataplane_core::h2::{H2_CONNECTION_WINDOW, H2_STREAM_WINDOW};
use portus_dataplane_core::runtime::worker_threads;

use self::drain::{graceful_shutdown, DrainSettings};
use self::health::{HealthService, MetricsService};
use self::proxy::ProxyService;
use self::tls::PortTlsAcceptor;

/// Bounds on HTTP/2 SETTINGS advertised to clients: h2c on a public port must
/// never run with unbounded defaults (memory-exhaustion vector).
const H2_MAX_CONCURRENT_STREAMS: u32 = 100;
const H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
/// Larger frames than the 16 KiB default for the large-body rungs.
const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
const H1_MAX_BUF_SIZE: usize = 64 * 1024;


/// Serve on Rama until SIGTERM/SIGINT, then drain as `drain` says and exit.
pub fn run(boot: Bootstrap, drain: DrainSettings) -> ! {
    let threads = worker_threads();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .unwrap_or_else(|e| fatal(&format!("rama: failed to build the tokio runtime: {e}")));
    info!("rama: {threads} worker threads");

    let exit_code = runtime.block_on(async move {
        let Bootstrap { snapshot, readiness, metrics, outliers, tls, http_handoff, https_handoff, l4_drain, refused, .. } = boot;
        // The graceful executor and every task it spawns hold the shutdown
        // guard, so only the hand-off loops and the connections they serve
        // may use it; the upstream client, health, metrics and this scope run
        // without one or the drain would never complete.
        let refusal = Arc::new(std::sync::OnceLock::new());
        let signal = drain::stop_signal(rama::graceful::default_signal(), refused, refusal.clone());
        let shutdown = graceful_shutdown(signal, drain.delay, readiness.clone(), l4_drain);
        let exec = Executor::graceful(shutdown.guard());
        let plain = Executor::default();
        // An HTTP/1.1 + HTTP/2 (prior knowledge or ALPN) server with the
        // windows every stack advertises.
        let http_server = |exec: Executor| {
            let mut server = HttpServer::auto(exec);
            let h2 = server.h2_mut();
            h2.set_initial_stream_window_size(H2_STREAM_WINDOW);
            h2.set_initial_connection_window_size(H2_CONNECTION_WINDOW);
            h2.set_max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
            h2.set_max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
            h2.set_max_frame_size(H2_MAX_FRAME_SIZE);
            h2.set_adaptive_window(true);
            // hyper grows the HTTP/1 read buffer to 400 KiB per connection under
            // load; 64 KiB keeps 256 connections at 16 MiB instead of 100.
            if let Err(e) = server.http1_mut().try_set_max_buf_size(H1_MAX_BUF_SIZE) {
                fatal(&format!("rama: http1 max_buf_size: {e}"));
            }
            server
        };

        // Usage records for AI routes go to the ledger when one is configured.
        let ledger = portus_dataplane_core::ai::ledger::LedgerReporter::from_env();
        if let Some(l) = ledger.as_ref() {
            l.declare_policies_from(snapshot.clone());
        }
        let proxy = Arc::new(ProxyService::new(snapshot, metrics, outliers, client::Upstream::new(plain.clone()), ledger));

        let http = http_server(exec.clone()).service(proxy.clone());
        let https = PortTlsAcceptor::new(Arc::new(tls), http_server(exec.clone()).service(proxy));

        exec.spawn_task(serve::handoff_loop(http_handoff, http, exec.clone()));
        exec.spawn_task(serve::handoff_loop(https_handoff, https, exec.clone()));
        drop(exec);
        info!("rama: HTTP and HTTPS proxies accepting connections handed off by the listener manager");

        // Health and metrics on their own ports, bound here like every stack.
        // They answer until the process exits; readiness flips to false the
        // moment the drain starts so the Service stops sending new connections.
        for (addr, what) in [("0.0.0.0:8081", "health"), ("0.0.0.0:9090", "metrics")] {
            let listener = TcpListener::bind_address(addr, plain.clone())
                .await
                .unwrap_or_else(|e| fatal(&format!("rama: bind {what} on {addr}: {e}")));
            match what {
                "health" => {
                    let svc = HttpServer::auto(plain.clone()).service(HealthService(readiness.clone()));
                    plain.spawn_task(listener.serve(svc));
                }
                _ => {
                    let svc = HttpServer::auto(plain.clone()).service(MetricsService);
                    plain.spawn_task(listener.serve(svc));
                }
            }
            info!("rama: {what} on {addr}");
        }
        match shutdown.shutdown_with_limit(drain.drain).await {
            Ok(elapsed) => {
                info!("rama: drained in {elapsed:?}, exiting");
                i32::from(refusal.get().is_some())
            }
            Err(e) => {
                error!("rama: drain did not finish within {:?} ({e}); exiting with requests or sessions in flight", drain.drain);
                1
            }
        }
    });
    std::process::exit(exit_code)
}
