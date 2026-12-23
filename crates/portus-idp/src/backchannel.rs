//! OpenID Connect Back-Channel Logout 1.0. When a user logs out at
//! `/logout`, each client that got tokens in that browser session and
//! registered a `backchannel_logout_uri` gets a signed logout token, POSTed
//! from here. Delivery never holds up the logout: tokens go out in the
//! background, a bounded number at a time, with a few retries. A delivery
//! still waiting when the pod dies is lost, which the specification allows.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tokio::sync::Semaphore;

use crate::config::ProviderRt;
use crate::metrics::METRICS;
use crate::oidc::{now, random_token, App};

/// Deliveries waiting or in flight; one more is dropped.
const QUEUE: usize = 1024;
/// Deliveries in flight at once.
const CONCURRENT: usize = 16;
/// Deliveries in flight at once to one receiver (scheme, host, port), so a
/// receiver that never answers holds 2 of the 16 slots, not all of them.
const PER_ORIGIN: usize = 2;
/// Deliveries waiting or in flight to one receiver; one more is dropped, so
/// a receiver that never answers can't fill the queue for the others.
const PER_ORIGIN_QUEUED: usize = 64;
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
    pub url: reqwest::Url,
    pub token: String,
}

impl Delivery {
    /// Scheme, host and port: what logs name instead of the URI, whose path
    /// and query may carry the receiver's own secrets.
    fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }
}

/// Sends logout tokens in the background.
pub struct Sender {
    inner: Arc<Inner>,
}

struct Inner {
    http: reqwest::Client,
    queued: Arc<Semaphore>,
    slots: Arc<Semaphore>,
    /// The limits of each receiver origin. Entries with nothing queued are
    /// dropped, so it never has more entries than deliveries queued.
    origins: Mutex<HashMap<String, Origin>>,
}

/// One receiver's limits: [`PER_ORIGIN_QUEUED`] and [`PER_ORIGIN`].
#[derive(Clone)]
struct Origin {
    queued: Arc<Semaphore>,
    sending: Arc<Semaphore>,
}

impl Sender {
    /// Send with `http` (see [`http_client`]).
    pub fn new(http: reqwest::Client) -> Self {
        let origins = Mutex::new(HashMap::new());
        Self { inner: Arc::new(Inner { http, queued: Arc::new(Semaphore::new(QUEUE)), slots: Arc::new(Semaphore::new(CONCURRENT)), origins }) }
    }

    /// Queue `d` without waiting: when the queue is full it is dropped.
    pub fn send(&self, d: Delivery) {
        let drop_it = |why: &str| {
            METRICS.backchannel_logouts.with_label_values(&["dropped"]).inc();
            log::warn!("back-channel logout to client {} at {} dropped: {why}", d.client_id, d.origin());
        };
        // The receiver's own cap first, so one that never answers can't take
        // the shared queue.
        let origin = self.inner.origin(&d.origin());
        let Ok(origin_queued) = origin.queued.try_acquire_owned() else {
            return drop_it("this receiver's own queue is full");
        };
        let Ok(queued) = self.inner.queued.clone().try_acquire_owned() else {
            return drop_it("the queue is full");
        };
        let inner = self.inner.clone();
        tokio::spawn(async move {
            // The receiver's own limit first, so a delivery waiting on a slow
            // receiver holds no shared slot.
            let (Ok(_sending), Ok(_slot)) = (origin.sending.acquire_owned().await, inner.slots.clone().acquire_owned().await) else {
                log::error!("back-channel logout to client {}: delivery limits closed", d.client_id);
                return;
            };
            deliver(&inner.http, &d).await;
            drop((queued, origin_queued));
        });
    }
}

impl Inner {
    fn origin(&self, origin: &str) -> Origin {
        let mut map = self.origins.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // A queued delivery holds a permit, and so a reference, of `queued`.
        map.retain(|_, o| Arc::strong_count(&o.queued) > 1);
        map.entry(origin.to_string())
            .or_insert_with(|| Origin { queued: Arc::new(Semaphore::new(PER_ORIGIN_QUEUED)), sending: Arc::new(Semaphore::new(PER_ORIGIN)) })
            .clone()
    }
}

/// The client deliveries use: bounded in time, and it never follows a
/// redirect, so a logout token goes only to the registered URI. It trusts
/// the public roots, plus the PEM CA certificates in `extra_ca` (receivers
/// with certificates from a private CA).
pub fn http_client(extra_ca: Option<&[u8]>) -> Result<reqwest::Client, String> {
    // The URI was checked when the OIDCClient was accepted; its name is
    // checked again on every connect, so DNS cannot turn it inward later.
    let mut b = portus_types::jwks::connect_guard(portus_types::https::client_builder()).timeout(TIMEOUT).redirect(reqwest::redirect::Policy::none());
    if let Some(pem) = extra_ca {
        let certs = reqwest::Certificate::from_pem_bundle(pem).map_err(|e| format!("the back-channel logout CA file is not PEM ({e})"))?;
        if certs.is_empty() {
            return Err("the back-channel logout CA file holds no certificate; check idp.backchannelLogout.caSecret".into());
        }
        b = b.tls_certs_merge(certs);
    }
    b.build().map_err(|e| format!("back-channel logout HTTP client: {e}"))
}

/// An error and its causes, without the URL reqwest puts in it.
fn why(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut out = e.to_string();
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        out = format!("{out}: {c}");
        cause = c.source();
    }
    out
}

/// POST the token; retry only when the client could not answer (no
/// connection, a timeout, a 5xx). Any other answer is final.
async fn deliver(http: &reqwest::Client, d: &Delivery) {
    let mut last = String::new();
    for attempt in 0..=RETRY_BACKOFF.len() {
        if let Some(wait) = attempt.checked_sub(1).map(|i| RETRY_BACKOFF[i]) {
            tokio::time::sleep(wait).await;
        }
        match http.post(d.url.clone()).form(&[("logout_token", d.token.as_str())]).send().await {
            Ok(r) if r.status().is_success() => {
                METRICS.backchannel_logouts.with_label_values(&["ok"]).inc();
                log::info!("back-channel logout delivered to client {} at {}", d.client_id, d.origin());
                return;
            }
            Ok(r) if !r.status().is_server_error() => {
                METRICS.backchannel_logouts.with_label_values(&["failed"]).inc();
                log::warn!("back-channel logout to client {} at {}: refused with HTTP {}", d.client_id, d.origin(), r.status());
                return;
            }
            Ok(r) => last = format!("HTTP {}", r.status()),
            Err(e) => last = why(e),
        }
    }
    METRICS.backchannel_logouts.with_label_values(&["failed"]).inc();
    log::warn!("back-channel logout to client {} at {}: no answer after {} retries ({last})", d.client_id, d.origin(), RETRY_BACKOFF.len());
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
            METRICS.backchannel_logouts.with_label_values(&["failed"]).inc();
            log::error!("{}: back-channel logout for sub={sub} not sent: its clients could not be read: {e}", p.cfg.key);
            return;
        }
    };
    let now = now();
    for client_id in clients {
        let Some(uri) = p.cfg.client(&client_id).and_then(|c| c.backchannel_logout_uri.as_deref()) else { continue };
        let token = reqwest::Url::parse(uri).map_err(|e| format!("its backchannelLogoutURI is not a URL ({e})")).and_then(|url| Ok((url, logout_token(p, &client_id, sub, sid, now)?)));
        match token {
            Ok((url, token)) => app.backchannel.send(Delivery { client_id, url, token }),
            Err(e) => {
                METRICS.backchannel_logouts.with_label_values(&["failed"]).inc();
                log::error!("{}: back-channel logout to client {client_id} not sent: {e}", p.cfg.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use std::time::Instant;

    type Hits = Arc<Mutex<HashMap<String, usize>>>;

    /// A client endpoint answering every POST to `/<status>` with that
    /// status (`/302` redirects to `/200`; `/hang` never answers), counting
    /// what each path got.
    async fn receiver() -> (String, Hits) {
        let hits: Hits = Arc::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (h, b) = (hits.clone(), base.clone());
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let (h, b) = (h.clone(), b.clone());
            async move {
                let path = uri.path().trim_start_matches('/').to_string();
                *h.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
                if path == "hang" {
                    std::future::pending::<()>().await;
                }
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

    fn delivery(base: &str, path: &str) -> Delivery {
        Delivery { client_id: "c".into(), url: format!("{base}/{path}").parse().unwrap(), token: "t".into() }
    }

    fn hits(h: &Hits, path: &str) -> usize {
        h.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    #[tokio::test(start_paused = true)]
    async fn deliveries_retry_only_when_the_client_could_not_answer_and_never_follow_a_redirect() {
        let (base, h) = receiver().await;
        let http = http_client(None).unwrap();
        let (ok, refused, redirected, down) = (delivery(&base, "200"), delivery(&base, "400"), delivery(&base, "302"), delivery(&base, "503"));
        tokio::join!(deliver(&http, &ok), deliver(&http, &refused), deliver(&http, &redirected), deliver(&http, &down));
        assert_eq!((hits(&h, "200"), hits(&h, "400"), hits(&h, "302"), hits(&h, "503")), (1, 1, 1, 4), "the redirect is not followed; a 5xx gets 3 retries");
    }

    #[tokio::test]
    async fn a_receiver_that_never_answers_does_not_hold_up_the_others() {
        let ((slow, slow_hits), (fast, fast_hits)) = (receiver().await, receiver().await);
        let s = Sender::new(http_client(None).unwrap());
        for _ in 0..20 {
            s.send(delivery(&slow, "hang"));
        }
        s.send(delivery(&fast, "200"));
        let start = Instant::now();
        while hits(&fast_hits, "200") == 0 && start.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(hits(&fast_hits, "200"), 1, "the healthy receiver's token arrives within 5 s");
        assert_eq!(hits(&slow_hits, "hang"), PER_ORIGIN, "the slow receiver holds its own 2 slots");
        // Once the healthy receiver's delivery has finished, a lookup drops
        // its idle limit; the extra tokens only queue behind the slow one.
        let start = Instant::now();
        while s.inner.origins.lock().unwrap().len() != 1 && start.elapsed() < Duration::from_secs(5) {
            s.send(delivery(&slow, "hang"));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(s.inner.origins.lock().unwrap().len(), 1, "the healthy receiver's idle limit is dropped at the next lookup");
    }

    /// 200 tokens for a receiver that never answers, with only 100 places
    /// left in the shared queue: it takes 64 of them, and the healthy
    /// receiver's token still goes out.
    #[tokio::test]
    async fn a_receiver_that_never_answers_cannot_fill_the_queue() {
        let ((slow, slow_hits), (fast, fast_hits)) = (receiver().await, receiver().await);
        let s = Sender::new(http_client(None).unwrap());
        let _others = s.inner.queued.clone().try_acquire_many_owned((QUEUE - 100) as u32).unwrap();
        for _ in 0..200 {
            s.send(delivery(&slow, "hang"));
        }
        s.send(delivery(&fast, "200"));
        let start = Instant::now();
        while hits(&fast_hits, "200") == 0 && start.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(hits(&fast_hits, "200"), 1, "the healthy receiver's token arrives within 5 s");
        assert_eq!(hits(&slow_hits, "hang"), PER_ORIGIN);
    }

    #[tokio::test]
    async fn a_full_queue_drops_the_delivery_instead_of_waiting() {
        let s = Sender::new(http_client(None).unwrap());
        let dropped = || METRICS.backchannel_logouts.with_label_values(&["dropped"]).get();
        let _full = s.inner.queued.clone().try_acquire_many_owned(QUEUE as u32).unwrap();
        let before = dropped();
        s.send(delivery("http://127.0.0.1:9", "200"));
        assert_eq!(dropped(), before + 1);
    }
}
