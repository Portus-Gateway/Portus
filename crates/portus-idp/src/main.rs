//! portus-idp: Portus as an OpenID Connect provider. It serves every
//! IdentityProvider the controller hands it (discovery, JWKS, authorize,
//! token, userinfo) and hands each login to that provider's upstream.
//!
//! Configuration (environment):
//! - `IDP_HTTP_ADDR` (default `0.0.0.0:8080`): the issuer endpoints, reached
//!   through the Gateway (the controller writes an HTTPRoute per issuer).
//! - `IDP_OPS_ADDR` (default `0.0.0.0:8081`): `/healthz`, `/readyz`, `/metrics`.
//! - `IDP_DB_PATH` (default `/data/idp.db`): sessions, codes, issued tokens,
//!   in SQLite, for one replica.
//! - `IDP_POSTGRES_URL` (`postgres://user@host:5432/database`) and
//!   `IDP_POSTGRES_PASSWORD`: keep them in Postgres instead, which two or more
//!   replicas can share. `IDP_DB_PATH` is then unused. With it, either
//!   `IDP_POSTGRES_CA_FILE` (PEM: TLS required, the server's certificate
//!   verified against it) or `IDP_POSTGRES_PLAINTEXT=true`.
//! - `IDP_BACKCHANNEL_CA_FILE` (PEM, optional): CA certificates that
//!   back-channel logout receivers' certificates may chain to, besides the
//!   public roots.
//! - `IDP_UPSTREAM_CA_FILE` (PEM, optional): the same for upstream OpenID
//!   providers.
//! - `IDP_CONFIG_SECRET` (default `portus-idp-config`) in `IDP_NAMESPACE`:
//!   the Secret the controller writes; watched. Or `IDP_CONFIG_FILE`: a file
//!   with the same JSON, re-read every few seconds (local runs and tests).

mod agents;
mod backchannel;
mod certs;
mod cimd;
mod config;
mod jwt;
mod metrics;
mod oidc;
mod store;
mod upstream;
mod workload;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use futures::StreamExt;
use k8s_openapi::api::core::v1::Secret;
use kube::runtime::{watcher, WatchStreamExt};
use portus_types::idp::IdpConfig;

use config::Runtime;
use oidc::App;

static READY: AtomicBool = AtomicBool::new(false);

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

fn load(app: &App, raw: &[u8], source: &str) {
    match serde_json::from_slice::<IdpConfig>(raw) {
        Ok(cfg) => {
            let rt = Runtime::build(&cfg);
            log::info!(
                "config from {source}: {} provider(s): {}",
                rt.providers.len(),
                rt.providers.iter().map(|p| format!("{} ({} client(s))", p.cfg.issuer, p.cfg.clients.len())).collect::<Vec<_>>().join(", ")
            );
            app.runtime.store(Arc::new(rt));
            READY.store(true, Ordering::Release);
        }
        Err(e) => log::error!("config from {source}: {e}; keeping the previous one"),
    }
}

async fn watch_file(app: Arc<App>, path: PathBuf) {
    let mut last: Option<Vec<u8>> = None;
    loop {
        match tokio::fs::read(&path).await {
            Ok(raw) if last.as_ref() != Some(&raw) => {
                load(&app, &raw, &path.display().to_string());
                last = Some(raw);
            }
            Ok(_) => {}
            Err(e) => log::warn!("{}: {e}", path.display()),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn watch_secret(app: Arc<App>, namespace: String, name: String) -> Result<(), Box<dyn std::error::Error>> {
    let client = kube::Client::try_default().await?;
    let api: kube::Api<Secret> = kube::Api::namespaced(client, &namespace);
    // A 60 s watch call (the client gives up 5 s later): a connection cut
    // without a reset is noticed in about a minute, not kube's default 295 s.
    let cfg = watcher::Config::default().fields(&format!("metadata.name={name}")).timeout(60);
    let mut stream = std::pin::pin!(watcher(api, cfg).default_backoff().applied_objects());
    while let Some(event) = stream.next().await {
        match event {
            Ok(secret) => match secret.data.as_ref().and_then(|d| d.get("config.json")) {
                Some(raw) => load(&app, &raw.0, &format!("Secret {namespace}/{name}")),
                None => log::warn!("Secret {namespace}/{name} has no config.json"),
            },
            Err(e) => log::warn!("watching Secret {namespace}/{name}: {e}"),
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    portus_types::panic::abort_on_uncaught_panic();
    portus_types::logging::init("info");
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Workload logins ask the API server (TokenReview); local runs have none.
    let workloads = match kube::Client::try_default().await {
        Ok(c) => workload::Workloads::Kube(c),
        Err(e) => {
            log::info!("no Kubernetes API ({e}): Agents cannot log in");
            workload::Workloads::Off
        }
    };
    let ca_file = |var: &str, what: &str| -> Result<Option<Vec<u8>>, String> {
        match std::env::var(var).ok().filter(|v| !v.is_empty()) {
            Some(path) => std::fs::read(&path).map(Some).map_err(|e| format!("reading the {what} CA file {path} ({var}): {e}")),
            None => Ok(None),
        }
    };
    let backchannel_ca = ca_file("IDP_BACKCHANNEL_CA_FILE", "back-channel logout")?;
    let backchannel = backchannel::Sender::new(backchannel::http_client(backchannel_ca.as_deref())?);
    let upstream_ca = ca_file("IDP_UPSTREAM_CA_FILE", "upstream")?;
    let upstreams = upstream::Upstreams::new(upstream_ca.as_deref()).map_err(|e| format!("upstream HTTP client: {e}; check idp.upstream.caSecret"))?;
    let app = Arc::new(App::new(open_store().await?, upstreams, workloads, backchannel));

    match std::env::var("IDP_CONFIG_FILE").ok().filter(|v| !v.is_empty()) {
        Some(path) => {
            tokio::spawn(watch_file(Arc::clone(&app), PathBuf::from(path)));
        }
        None => {
            let (ns, name) = (env_or("IDP_NAMESPACE", "portus"), env_or("IDP_CONFIG_SECRET", "portus-idp-config"));
            let watcher_app = Arc::clone(&app);
            tokio::spawn(async move {
                if let Err(e) = watch_secret(watcher_app, ns, name).await {
                    log::error!("config watch stopped: {e}");
                }
            });
        }
    }

    // Expired sessions, codes and tokens go; a used code is kept a day so a
    // late replay still revokes what it produced.
    let purger = Arc::clone(&app);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            if let Err(e) = purger.store.purge(oidc::now(), 86_400).await {
                log::warn!("{e}");
            }
        }
    });

    let ops = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(ready).with_state(Arc::clone(&app)))
        .route(
            "/metrics",
            get(|| async {
                let _ = &*metrics::METRICS;
                let mut out = String::new();
                let _ = prometheus::TextEncoder::new().encode_utf8(&prometheus::gather(), &mut out);
                out
            }),
        );
    let ops_addr = env_or("IDP_OPS_ADDR", "0.0.0.0:8081");
    let ops_listener = tokio::net::TcpListener::bind(&ops_addr).await?;
    tokio::spawn(axum::serve(ops_listener, ops).into_future());

    let http_addr = env_or("IDP_HTTP_ADDR", "0.0.0.0:8080");
    let listener = tokio::net::TcpListener::bind(&http_addr).await?;
    log::info!("portus-idp listening on {http_addr} (ops {ops_addr})");
    axum::serve(listener, Router::new().fallback(oidc::handle).with_state(app)).with_graceful_shutdown(terminated()).await?;
    Ok(())
}

async fn open_store() -> Result<Box<dyn store::Store>, Box<dyn std::error::Error>> {
    if let Some(url) = std::env::var("IDP_POSTGRES_URL").ok().filter(|v| !v.is_empty()) {
        let password = std::env::var("IDP_POSTGRES_PASSWORD").ok().filter(|v| !v.is_empty()).ok_or("IDP_POSTGRES_PASSWORD is empty: set idp.storage.postgres.passwordSecret")?;
        let transport = match (std::env::var("IDP_POSTGRES_CA_FILE").ok().filter(|v| !v.is_empty()), env_or("IDP_POSTGRES_PLAINTEXT", "false").as_str()) {
            (Some(path), _) => store::postgres::Transport::Tls { ca_pem: std::fs::read(&path).map_err(|e| format!("reading the Postgres CA file {path}: {e}"))? },
            (None, "true") => store::postgres::Transport::Plaintext,
            (None, _) => return Err("IDP_POSTGRES_URL is set without IDP_POSTGRES_CA_FILE: set idp.storage.postgres.tls.caSecret, or idp.storage.postgres.tls.plaintext: true for a test database".into()),
        };
        let pg = store::postgres::Postgres::connect(&url, &password, transport).await?;
        log::info!("portus-idp store in Postgres");
        return Ok(Box::new(pg));
    }
    let db_path = PathBuf::from(env_or("IDP_DB_PATH", "/data/idp.db"));
    if let Some(dir) = db_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let sqlite = store::Sqlite::open(&db_path)?;
    log::info!("portus-idp store at {}", db_path.display());
    Ok(Box::new(sqlite))
}

/// Ready once configured, and only while the store answers: a replica that
/// cannot reach its store takes no logins.
async fn ready(axum::extract::State(app): axum::extract::State<Arc<App>>) -> (StatusCode, String) {
    if !READY.load(Ordering::Acquire) {
        return (StatusCode::SERVICE_UNAVAILABLE, "no configuration yet".into());
    }
    match app.store.ping().await {
        Ok(()) => (StatusCode::OK, "ready".into()),
        Err(e) => {
            log::warn!("not ready: {e}");
            (StatusCode::SERVICE_UNAVAILABLE, "the store cannot be reached".into())
        }
    }
}

/// Resolves a while after SIGTERM. A deleted pod goes on serving for
/// `DRAIN` while the Service stops sending it requests, then finishes the
/// ones in flight (within the pod's termination grace period), so a login or
/// refresh in progress completes here or lands on another replica.
async fn terminated() {
    const DRAIN: Duration = Duration::from_secs(5);
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut sigterm) => {
            sigterm.recv().await;
        }
        Err(e) => {
            log::error!("cannot watch for SIGTERM ({e}); shutting down abruptly when killed");
            std::future::pending::<()>().await;
        }
    }
    log::info!("SIGTERM: serving {} s more while the Service drains, then finishing requests in flight", DRAIN.as_secs());
    tokio::time::sleep(DRAIN).await;
}
