//! OpenID Connect Back-Channel Logout 1.0. When a user logs out, each client
//! that got tokens in that browser session and registered a
//! `backchannel_logout_uri` gets a signed logout token, POSTed from here.
//! Delivery never holds up the logout: tokens wait on a bounded queue and go
//! out in the background, with a few retries. A delivery still queued when
//! the pod dies is lost, which the specification allows.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::Semaphore;

use crate::config::ProviderRt;
use crate::metrics::METRICS;
use crate::oidc::{now, random_token, App};

/// Deliveries waiting to go out; one more is dropped.
const QUEUE: usize = 1024;
/// Deliveries in flight at once.
const CONCURRENT: usize = 16;
/// Bound on one POST, connecting included.
const TIMEOUT: Duration = Duration::from_secs(5);
/// The wait before each retry; one retry per entry.
const RETRY_BACKOFF: [Duration; 3] = [Duration::from_millis(500), Duration::from_secs(1), Duration::from_secs(2)];
/// How long a logout token is valid.
const TOKEN_TTL: u64 = 120;
const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// One logout token for one client.
pub struct Delivery {
    pub client_id: String,
    pub uri: String,
    pub token: String,
}

/// The queue of deliveries, and the task sending them.
pub struct Sender {
    tx: mpsc::Sender<Delivery>,
}

impl Sender {
    /// Start sending with `http` (see [`http_client`]).
    pub fn start(http: reqwest::Client) -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        tokio::spawn(run(http, rx));
        Self { tx }
    }

    /// Queue `d` without waiting: when the queue is full it is dropped.
    pub fn send(&self, d: Delivery) {
        let (why, d) = match self.tx.try_send(d) {
            Ok(()) => return,
            Err(TrySendError::Full(d)) => ("the queue is full", d),
            Err(TrySendError::Closed(d)) => ("the sender has stopped", d),
        };
        METRICS.backchannel_logouts.with_label_values(&["dropped"]).inc();
        log::warn!("back-channel logout to client {} dropped: {why}", d.client_id);
    }
}

/// The client deliveries use: bounded in time, and it never follows a
/// redirect, so a logout token goes only to the registered URI.
pub fn http_client() -> reqwest::Result<reqwest::Client> {
    portus_types::jwks::client_builder().timeout(TIMEOUT).redirect(reqwest::redirect::Policy::none()).build()
}

async fn run(http: reqwest::Client, mut rx: mpsc::Receiver<Delivery>) {
    let slots = Arc::new(Semaphore::new(CONCURRENT));
    while let Some(d) = rx.recv().await {
        let Ok(slot) = slots.clone().acquire_owned().await else { return };
        let http = http.clone();
        tokio::spawn(async move {
            deliver(&http, &d).await;
            drop(slot);
        });
    }
}

/// POST the token; retry only when the client could not answer (no
/// connection, a timeout, a 5xx). Any other answer is final.
async fn deliver(http: &reqwest::Client, d: &Delivery) {
    let mut last = String::new();
    for attempt in 0..=RETRY_BACKOFF.len() {
        if let Some(wait) = attempt.checked_sub(1).map(|i| RETRY_BACKOFF[i]) {
            tokio::time::sleep(wait).await;
        }
        match http.post(&d.uri).form(&[("logout_token", d.token.as_str())]).send().await {
            Ok(r) if r.status().is_success() => {
                METRICS.backchannel_logouts.with_label_values(&["ok"]).inc();
                log::info!("back-channel logout delivered to client {}", d.client_id);
                return;
            }
            Ok(r) if !r.status().is_server_error() => {
                METRICS.backchannel_logouts.with_label_values(&["failed"]).inc();
                log::warn!("back-channel logout to client {} at {}: refused with HTTP {}", d.client_id, d.uri, r.status());
                return;
            }
            Ok(r) => last = format!("HTTP {}", r.status()),
            Err(e) => last = e.to_string(),
        }
    }
    METRICS.backchannel_logouts.with_label_values(&["failed"]).inc();
    log::warn!("back-channel logout to client {} at {}: no answer after {} retries ({last})", d.client_id, d.uri, RETRY_BACKOFF.len());
}

/// A logout token (Back-Channel Logout 1.0 §2.4) for `client_id`.
fn logout_token(p: &ProviderRt, client_id: &str, sub: &str, sid: &str, now: u64) -> Result<String, String> {
    let claims = json!({
        "iss": p.cfg.issuer, "aud": client_id, "iat": now, "exp": now + TOKEN_TTL, "jti": random_token(),
        "sub": sub, "sid": sid, "events": { EVENT: {} },
    });
    crate::jwt::sign(p, "logout+jwt", &claims, now)
}

/// Queue a logout token for each client that got tokens in the session whose
/// public id is `sid` and registered a back-channel logout URI.
pub async fn notify(app: &App, p: &ProviderRt, sub: &str, sid: &str) {
    let clients = match app.store.take_session_clients(sid).await {
        Ok(c) => c,
        Err(e) => {
            log::error!("{}: back-channel logout for sub={sub} not sent: {e}", p.cfg.key);
            return;
        }
    };
    let now = now();
    for client_id in clients {
        let Some(uri) = p.cfg.client(&client_id).and_then(|c| c.backchannel_logout_uri.clone()) else { continue };
        match logout_token(p, &client_id, sub, sid, now) {
            Ok(token) => app.backchannel.send(Delivery { client_id, uri, token }),
            Err(e) => {
                METRICS.backchannel_logouts.with_label_values(&["failed"]).inc();
                log::error!("{}: back-channel logout to client {client_id} not signed: {e}", p.cfg.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    /// A client endpoint answering every POST to `/<status>` with that
    /// status (`/302` redirects to `/200`), counting what each path got.
    async fn receiver() -> (String, Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>) {
        let hits = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (h, b) = (hits.clone(), base.clone());
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let (h, b) = (h.clone(), b.clone());
            async move {
                let path = uri.path().trim_start_matches('/').to_string();
                *h.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
                let status = StatusCode::from_u16(path.parse().unwrap()).unwrap();
                let mut r = axum::response::Response::new(axum::body::Body::empty());
                *r.status_mut() = status;
                if status == StatusCode::FOUND {
                    r.headers_mut().insert("location", format!("{b}/200").parse().unwrap());
                }
                r
            }
        });
        tokio::spawn(axum::serve(listener, app).into_future());
        (base, hits)
    }

    #[tokio::test]
    async fn deliveries_retry_only_when_the_client_could_not_answer_and_never_follow_a_redirect() {
        let (base, hits) = receiver().await;
        let http = http_client().unwrap();
        let d = |status: &str| Delivery { client_id: "c".into(), uri: format!("{base}/{status}"), token: "t".into() };
        let (ok, refused, redirected, down) = (d("200"), d("400"), d("302"), d("503"));
        tokio::join!(deliver(&http, &ok), deliver(&http, &refused), deliver(&http, &redirected), deliver(&http, &down));
        let hits = hits.lock().unwrap().clone();
        let n = |p: &str| hits.get(p).copied().unwrap_or(0);
        assert_eq!((n("200"), n("400"), n("302"), n("503")), (1, 1, 1, 4), "the redirect is not followed; a 5xx gets 3 retries");
    }

    #[tokio::test]
    async fn a_full_queue_drops_the_delivery_instead_of_waiting() {
        let (tx, _rx) = mpsc::channel(1);
        let s = Sender { tx };
        let dropped = || METRICS.backchannel_logouts.with_label_values(&["dropped"]).get();
        let before = dropped();
        let d = || Delivery { client_id: "c".into(), uri: "http://x".into(), token: "t".into() };
        s.send(d());
        assert_eq!(dropped(), before);
        s.send(d());
        assert_eq!(dropped(), before + 1);
    }
}
