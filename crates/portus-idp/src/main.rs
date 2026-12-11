//! portus-idp: Portus as an OpenID Connect provider. It serves every
//! IdentityProvider the controller hands it (discovery, JWKS, authorize,
//! token, userinfo) and hands each login to that provider's upstream.
//!
//! Configuration (environment):
//! - `IDP_HTTP_ADDR` (default `0.0.0.0:8080`): the issuer endpoints, reached
//!   through the Gateway (the controller writes an HTTPRoute per issuer).
//! - `IDP_OPS_ADDR` (default `0.0.0.0:8081`): `/healthz`, `/readyz`, `/metrics`.
//! - `IDP_DB_PATH` (default `/data/idp.db`): sessions, codes, issued tokens.
//! - `IDP_CONFIG_SECRET` (default `portus-idp-config`) in `IDP_NAMESPACE`:
//!   the Secret the controller writes; watched. Or `IDP_CONFIG_FILE`: a file
//!   with the same JSON, re-read every few seconds (local runs and tests).

mod agents;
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
    let cfg = watcher::Config::default().fields(&format!("metadata.name={name}"));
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
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let db_path = PathBuf::from(env_or("IDP_DB_PATH", "/data/idp.db"));
    if let Some(dir) = db_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let http = portus_types::jwks::client_builder().timeout(Duration::from_secs(10)).build()?;
    // Workload logins ask the API server (TokenReview); local runs have none.
    let workloads = match kube::Client::try_default().await {
        Ok(c) => workload::Workloads::Kube(c),
        Err(e) => {
            log::info!("no Kubernetes API ({e}): Agents cannot log in");
            workload::Workloads::Off
        }
    };
    let app = Arc::new(App::new(store::Store::open(&db_path)?, upstream::Upstreams::new(http), workloads));
    log::info!("portus-idp store at {}", db_path.display());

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
            if let Err(e) = purger.store.purge(oidc::now(), 86_400) {
                log::warn!("{e}");
            }
        }
    });

    let ops = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(|| async { if READY.load(Ordering::Acquire) { (StatusCode::OK, "ready") } else { (StatusCode::SERVICE_UNAVAILABLE, "no configuration yet") } }))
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
    axum::serve(listener, Router::new().fallback(oidc::handle).with_state(app)).await?;
    Ok(())
}
