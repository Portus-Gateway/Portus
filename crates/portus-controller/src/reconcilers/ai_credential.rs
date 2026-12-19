//! `AIProvider.spec.credential.oauth2`: the controller mints the provider's
//! token with the OAuth 2.0 client credentials grant and keeps it fresh.
//!
//! - The client secret stays in the controller. The data plane only ever
//!   receives the short-lived token, in the compiled config, the way it
//!   receives a static key.
//! - One fetch per provider serves every data plane replica. A lock per
//!   provider makes the reconciler and the refresh loop share one fetch.
//! - A token is replaced at 80 % of its lifetime. A refresh_token, when the
//!   server issued one, is tried first; client credentials otherwise.
//! - Failures back off (5 s, doubling, at most 5 min) while a still-valid
//!   token stays in use. Once it has expired it is dropped and the
//!   provider's routes answer 503: nothing goes out without the credential.
//! - A change to the client Secret or to the settings drops the token and
//!   mints a new one at once.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use dashmap::DashMap;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::ai_types::AICredentialStatus;
use portus_types::jwks::JwksClient;
use crate::store::{AICredentialSource, ConfigStore, Event, MintedToken, NamespacedName, OAuth2Settings};

/// How often the refresh loop looks at every minted credential.
pub const TICK: Duration = Duration::from_secs(5);
const BACKOFF_FIRST_SECS: u64 = 5;
const BACKOFF_MAX_SECS: u64 = 300;
/// Lifetime assumed for a token that states none (no `expires_in`, not a JWT).
const DEFAULT_LIFETIME_SECS: u64 = 3600;
/// Token responses larger than this are refused.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// A minter nobody has asked for in this long, whose provider no longer
/// mints, is forgotten by the refresh loop.
const IDLE_FORGET_SECS: u64 = 30;

/// Per-provider minting state, behind one lock each.
#[derive(Default)]
pub struct Minters {
    map: DashMap<NamespacedName, Arc<Mutex<Minter>>>,
}

#[derive(Default)]
struct Minter {
    /// Settings and client credentials the current token was minted with.
    fingerprint: [u8; 32],
    /// The token endpoint, as configured or discovered.
    endpoint: Option<String>,
    refresh_token: Option<String>,
    issued_at: u64,
    expires_at: u64,
    failures: u32,
    /// No fetch before this (unix seconds): the backoff.
    next_attempt: u64,
    /// Last time anything asked for this provider's token.
    touched: u64,
}

/// What the token endpoint answered.
#[derive(Debug, PartialEq, Eq)]
pub struct Fetched {
    pub access_token: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
}

/// Why a fetch failed. Display is what status and logs show: an OAuth error
/// code, an HTTP status or a transport error; never a token or a secret.
#[derive(Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The server answered with an OAuth error (`error` in the body).
    OAuth { status: u16, code: String },
    Http(u16),
    Transport(String),
    Malformed(String),
    Discovery(String),
}

impl FetchError {
    /// The server could not answer (5xx, 429, transport), as opposed to
    /// refusing the request.
    pub fn is_transient(&self) -> bool {
        match self {
            FetchError::OAuth { status, .. } | FetchError::Http(status) => *status >= 500 || *status == 429,
            FetchError::Transport(_) | FetchError::Discovery(_) => true,
            FetchError::Malformed(_) => false,
        }
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::OAuth { status, code } => write!(f, "{code} (HTTP {status})"),
            FetchError::Http(status) => write!(f, "HTTP {status}"),
            FetchError::Transport(e) => write!(f, "transport: {e}"),
            FetchError::Malformed(e) => write!(f, "malformed token response: {e}"),
            FetchError::Discovery(e) => write!(f, "discovery: {e}"),
        }
    }
}

struct ClientCredentials {
    id: String,
    secret: String,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// RFC 3339 in UTC, for status.
pub fn rfc3339(unix: u64) -> String {
    k8s_openapi::jiff::Timestamp::from_second(i64::try_from(unix).unwrap_or(i64::MAX))
        .map(|t| t.to_string())
        .unwrap_or_default()
}

/// The token is due for replacement: 80 % of its lifetime has passed.
pub fn refresh_due(issued_at: u64, expires_at: u64, now: u64) -> bool {
    let lifetime = expires_at.saturating_sub(issued_at);
    now >= issued_at + lifetime * 4 / 5
}

/// Seconds to wait after the `failures`-th failure in a row.
pub fn backoff_secs(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(1).min(16);
    (BACKOFF_FIRST_SECS << doublings).min(BACKOFF_MAX_SECS)
}

/// A JWT's `exp`, read without verifying (the token is not ours to verify;
/// this only bounds how long it is used).
fn jwt_exp(token: &str) -> Option<u64> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice::<serde_json::Value>(&bytes).ok()?.get("exp")?.as_u64()
}

/// How long a fetched token may be used: the shorter of `expires_in` and a
/// JWT's own `exp`, else an hour.
pub fn lifetime(fetched: &Fetched, now: u64) -> u64 {
    let from_jwt = jwt_exp(&fetched.access_token).map(|exp| exp.saturating_sub(now));
    let secs = match (fetched.expires_in, from_jwt) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => DEFAULT_LIFETIME_SECS,
    };
    secs.max(1)
}

/// An OAuth error code fit to show: the `error` field, letters, digits and
/// `_.-` only, at most 64 characters.
fn safe_code(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')).take(64).collect()
}

/// Read a token endpoint's answer (RFC 6749 §5.1 and §5.2).
pub fn parse_token_response(status: u16, body: &[u8]) -> Result<Fetched, FetchError> {
    let json: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    if !(200..300).contains(&status) {
        let code = json.as_ref().and_then(|j| j.get("error")?.as_str().map(safe_code)).filter(|c| !c.is_empty());
        return Err(match code {
            Some(code) => FetchError::OAuth { status, code },
            None => FetchError::Http(status),
        });
    }
    let json = json.ok_or_else(|| FetchError::Malformed("not JSON".to_string()))?;
    let access_token = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| FetchError::Malformed("no access_token".to_string()))?;
    if access_token.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(FetchError::Malformed("access_token is not a header-safe token".to_string()));
    }
    if let Some(kind) = json.get("token_type").and_then(|v| v.as_str())
        && !kind.eq_ignore_ascii_case("bearer")
    {
        return Err(FetchError::Malformed(format!("token_type {} is not Bearer", safe_code(kind))));
    }
    let expires_in = match json.get("expires_in") {
        Some(serde_json::Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    };
    let refresh_token = json.get("refresh_token").and_then(|v| v.as_str()).filter(|t| !t.is_empty()).map(str::to_string);
    Ok(Fetched { access_token: access_token.to_string(), expires_in, refresh_token })
}

/// The form a token request sends. `refresh` switches to the refresh_token
/// grant. With `client_secret_post` the client credentials go in the form.
fn form_body(s: &OAuth2Settings, client: &ClientCredentials, refresh: Option<&str>) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    match refresh {
        Some(rt) => {
            form.append_pair("grant_type", "refresh_token");
            form.append_pair("refresh_token", rt);
        }
        None => {
            form.append_pair("grant_type", "client_credentials");
        }
    }
    let scope = s.scopes.join(" ");
    if !scope.is_empty() {
        form.append_pair("scope", &scope);
    }
    if let Some(a) = &s.audience {
        form.append_pair("audience", a);
    }
    if let Some(r) = &s.resource {
        form.append_pair("resource", r);
    }
    if s.post {
        form.append_pair("client_id", &client.id);
        form.append_pair("client_secret", &client.secret);
    }
    form.finish()
}

/// HTTP Basic for `client_secret_basic`: both parts form-encoded first
/// (RFC 6749 §2.3.1).
fn basic_auth(client: &ClientCredentials) -> String {
    let enc = |v: &str| form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", enc(&client.id), enc(&client.secret))))
}

fn fingerprint(s: &OAuth2Settings, client: &ClientCredentials) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(format!("{s:?}").as_bytes());
    h.update([0]);
    h.update(client.id.as_bytes());
    h.update([0]);
    h.update(client.secret.as_bytes());
    h.finalize().into()
}

fn client_of(store: &ConfigStore, namespace: &str, s: &OAuth2Settings) -> Result<ClientCredentials, String> {
    let secret = store
        .referenced.secrets
        .get(&NamespacedName { namespace: namespace.to_string(), name: s.secret_name.clone() })
        .ok_or_else(|| format!("Secret {namespace}/{} not found", s.secret_name))?;
    let get = |k: &str| secret.data.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let id = get(&s.id_key).ok_or_else(|| format!("Secret {namespace}/{} has no key {:?}", s.secret_name, s.id_key))?;
    let secret = get(&s.secret_key).ok_or_else(|| format!("Secret {namespace}/{} has no key {:?}", s.secret_name, s.secret_key))?;
    Ok(ClientCredentials { id, secret })
}

/// The client for user-named URLs (https, no metadata addresses, capped
/// reads), following no redirect: one would carry the client credentials
/// somewhere else.
fn http_client() -> Result<&'static JwksClient, FetchError> {
    static CLIENT: LazyLock<Result<JwksClient, String>> = LazyLock::new(JwksClient::without_redirects);
    CLIENT.as_ref().map_err(|e| FetchError::Transport(e.clone()))
}

/// Send `request`; the status and at most [`MAX_RESPONSE_BYTES`] of body.
/// Status shows the failure's class; the detail goes to the log.
async fn send(client: &JwksClient, request: reqwest::RequestBuilder, error: fn(String) -> FetchError) -> Result<(u16, Vec<u8>), FetchError> {
    client.execute(request, MAX_RESPONSE_BYTES).await.map_err(|e| {
        log::warn!("AIProvider credential fetch: {e}");
        error(e.class().to_string())
    })
}

/// The token endpoint: configured, or from the issuer's discovery document.
async fn token_endpoint(s: &OAuth2Settings) -> Result<String, FetchError> {
    if let Some(url) = &s.token_url {
        return Ok(url.clone());
    }
    let issuer = s.issuer.as_deref().unwrap_or_default().trim_end_matches('/');
    let url = format!("{issuer}/.well-known/openid-configuration");
    let http = http_client()?;
    let (status, body) = send(http, http.request(reqwest::Method::GET, &url), FetchError::Discovery).await?;
    if !(200..300).contains(&status) {
        return Err(FetchError::Discovery(format!("{url} answered HTTP {status}")));
    }
    let endpoint = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|d| d.get("token_endpoint")?.as_str().map(str::to_string))
        .ok_or_else(|| FetchError::Discovery(format!("{url} names no token_endpoint")))?;
    // The credentials go to the endpoint: it must be as protected as the issuer.
    if issuer.starts_with("https://") && !endpoint.starts_with("https://") {
        return Err(FetchError::Discovery(format!("token_endpoint {endpoint} is not https")));
    }
    Ok(endpoint)
}

async fn request_token(endpoint: &str, s: &OAuth2Settings, client: &ClientCredentials, refresh: Option<&str>) -> Result<Fetched, FetchError> {
    let http = http_client()?;
    let mut req = http
        .request(reqwest::Method::POST, endpoint)
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(reqwest::header::ACCEPT, "application/json")
        .body(form_body(s, client, refresh));
    if !s.post {
        req = req.header(reqwest::header::AUTHORIZATION, basic_auth(client));
    }
    let (status, body) = send(http, req, FetchError::Transport).await?;
    parse_token_response(status, &body)
}

async fn mint(m: &mut Minter, s: &OAuth2Settings, client: &ClientCredentials, label: &str) -> Result<Fetched, FetchError> {
    let endpoint = match &m.endpoint {
        Some(e) => e.clone(),
        None => {
            let e = token_endpoint(s).await?;
            m.endpoint = Some(e.clone());
            e
        }
    };
    if let Some(rt) = m.refresh_token.take() {
        match request_token(&endpoint, s, client, Some(&rt)).await {
            Ok(f) => return Ok(f),
            // The server could not answer: the refresh token may still be
            // good, so keep it for the next attempt.
            Err(e) if e.is_transient() => {
                m.refresh_token = Some(rt);
                return Err(e);
            }
            Err(e) => log::info!("AIProvider {label}: refresh_token refused ({e}); using client credentials"),
        }
    }
    request_token(&endpoint, s, client, None).await
}

/// Fetches and failures per provider, for `/metrics`.
static METRICS: LazyLock<DashMap<String, (AtomicU64, AtomicU64)>> = LazyLock::new(DashMap::new);

fn count(label: &str, failed: bool) {
    let entry = METRICS.entry(label.to_string()).or_default();
    entry.0.fetch_add(1, Ordering::Relaxed);
    if failed {
        entry.1.fetch_add(1, Ordering::Relaxed);
    }
}

/// Prometheus text for the credential fetch counters.
pub fn render_metrics() -> String {
    let mut rows: Vec<(String, u64, u64)> =
        METRICS.iter().map(|e| (e.key().clone(), e.value().0.load(Ordering::Relaxed), e.value().1.load(Ordering::Relaxed))).collect();
    rows.sort();
    let mut out = String::from("# TYPE portus_controller_ai_credential_fetches_total counter\n");
    for (p, n, _) in &rows {
        out.push_str(&format!("portus_controller_ai_credential_fetches_total{{provider=\"{p}\"}} {n}\n"));
    }
    out.push_str("# TYPE portus_controller_ai_credential_fetch_failures_total counter\n");
    for (p, _, f) in &rows {
        out.push_str(&format!("portus_controller_ai_credential_fetch_failures_total{{provider=\"{p}\"}} {f}\n"));
    }
    out
}

/// Record what status shows; publish only when it changed.
fn set_status(store: &ConfigStore, key: &NamespacedName, status: AICredentialStatus) {
    if store.ai.ai_credential_status.get(key).is_some_and(|s| *s == status) {
        return;
    }
    store.ai.ai_credential_status.insert(key.clone(), status);
    // With no token held, routes answer 503 with the last error: compile
    // again so they say the current one.
    if !store.ai.ai_provider_tokens.contains_key(key) {
        store.notify_change();
    }
    store.publish(Event::AIProviderCredential(key.clone()));
}

/// Drop a token that has expired: the provider's routes answer 503 until a
/// new one is minted.
fn drop_if_expired(store: &ConfigStore, key: &NamespacedName, now: u64) {
    let expired = store.ai.ai_provider_tokens.get(key).is_some_and(|t| now >= t.expires_at);
    if expired && store.remove_and_notify(&store.ai.ai_provider_tokens, key).is_some() {
        log::warn!("AIProvider {}/{}: its token expired and no new one could be minted; requests answer 503", key.namespace, key.name);
        if let Some(mut s) = store.ai.ai_credential_status.get(key).map(|s| s.clone()) {
            s.expires_at = None;
            set_status(store, key, s);
        }
        store.publish(Event::AIProviderCredential(key.clone()));
    }
}

/// Make sure `key` holds a token that is not due for replacement, minting
/// one if needed (unless backing off). Concurrent callers share one fetch.
pub async fn ensure(store: &ConfigStore, key: &NamespacedName, settings: &OAuth2Settings) {
    let label = format!("{}/{}", key.namespace, key.name);
    let cell = store.ai.ai_minters.map.entry(key.clone()).or_default().clone();
    let mut m = cell.lock().await;
    let now = unix_now();
    m.touched = now;
    let client = match client_of(store, &key.namespace, settings) {
        Ok(c) => c,
        Err(e) => {
            // Nothing to fetch with; a token already held stays until it expires.
            let mut s = store.ai.ai_credential_status.get(key).map(|s| s.clone()).unwrap_or_default();
            s.last_error = Some(e);
            set_status(store, key, s);
            drop_if_expired(store, key, now);
            return;
        }
    };
    let fp = fingerprint(settings, &client);
    if fp != m.fingerprint {
        if m.fingerprint != [0; 32] {
            log::info!("AIProvider {label}: credential settings or client Secret changed; minting a new token");
        }
        *m = Minter { fingerprint: fp, touched: now, ..Minter::default() };
        if store.remove_and_notify(&store.ai.ai_provider_tokens, key).is_some() {
            if let Some(mut s) = store.ai.ai_credential_status.get(key).map(|s| s.clone()) {
                s.expires_at = None;
                set_status(store, key, s);
            }
            store.publish(Event::AIProviderCredential(key.clone()));
        }
    }
    let held = store.ai.ai_provider_tokens.contains_key(key);
    if held && !refresh_due(m.issued_at, m.expires_at, now) {
        return;
    }
    if now < m.next_attempt {
        drop_if_expired(store, key, now);
        return;
    }
    let result = mint(&mut m, settings, &client, &label).await;
    let now = unix_now();
    let previous = store.ai.ai_credential_status.get(key).map(|s| s.clone()).unwrap_or_default();
    match result {
        Ok(fetched) => {
            let secs = lifetime(&fetched, now);
            m.issued_at = now;
            m.expires_at = now + secs;
            m.failures = 0;
            m.next_attempt = 0;
            m.refresh_token = fetched.refresh_token;
            count(&label, false);
            store.insert_and_notify(
                &store.ai.ai_provider_tokens,
                key.clone(),
                MintedToken { value: fetched.access_token, client_id: client.id.clone(), expires_at: m.expires_at },
            );
            log::info!("AIProvider {label}: minted a token for client {} (valid {secs}s)", client.id);
            set_status(
                store,
                key,
                AICredentialStatus {
                    client_id: client.id,
                    last_fetch_time: Some(rfc3339(now)),
                    expires_at: Some(rfc3339(m.expires_at)),
                    last_error: None,
                    consecutive_failures: 0,
                },
            );
        }
        Err(e) => {
            m.failures = m.failures.saturating_add(1);
            m.next_attempt = now + backoff_secs(m.failures);
            count(&label, true);
            log::warn!("AIProvider {label}: minting a token for client {} failed: {e}; retrying in {}s", client.id, backoff_secs(m.failures));
            set_status(
                store,
                key,
                AICredentialStatus {
                    client_id: client.id,
                    last_error: Some(e.to_string()),
                    consecutive_failures: m.failures,
                    ..previous
                },
            );
            drop_if_expired(store, key, now);
        }
    }
}

/// Forget everything about `key`'s minted credential: the provider is gone
/// or no longer mints.
pub fn forget(store: &ConfigStore, key: &NamespacedName) {
    store.ai.ai_minters.map.remove(key);
    store.ai.ai_credential_status.remove(key);
    store.remove_and_notify(&store.ai.ai_provider_tokens, key);
}

/// One pass over every provider that mints: refresh what is due, drop what
/// expired, forget providers that stopped minting.
pub async fn refresh_all(store: &ConfigStore) {
    let wanted: Vec<(NamespacedName, OAuth2Settings)> = store
        .ai.ai_providers
        .iter()
        .filter_map(|e| match e.value().credential.as_ref().map(|c| &c.source) {
            Some(AICredentialSource::OAuth2(s)) => Some((e.key().clone(), s.clone())),
            _ => None,
        })
        .collect();
    let keep: HashSet<&NamespacedName> = wanted.iter().map(|(k, _)| k).collect();
    let now = unix_now();
    // A reconcile mints before its provider lands in the store: leave
    // minters that were just used.
    let stale: Vec<NamespacedName> = store
        .ai.ai_minters
        .map
        .iter()
        .filter(|e| !keep.contains(e.key()))
        .filter(|e| e.value().try_lock().is_ok_and(|m| now.saturating_sub(m.touched) > IDLE_FORGET_SECS))
        .map(|e| e.key().clone())
        .collect();
    for key in stale {
        forget(store, &key);
    }
    futures::future::join_all(wanted.iter().map(|(k, s)| ensure(store, k, s))).await;
}

/// Keep every minted credential fresh, forever.
pub async fn refresh_loop(store: Arc<ConfigStore>) {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        refresh_all(&store).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{AICredentialState, AIProviderState, SecretState};
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A token endpoint on a loopback port: every request is recorded and
    /// answered by `answer`, one request per connection.
    struct MockAs {
        url: String,
        requests: Arc<StdMutex<Vec<String>>>,
    }

    impl MockAs {
        fn count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
        fn last(&self) -> String {
            self.requests.lock().unwrap().last().cloned().unwrap_or_default()
        }
    }

    async fn mock_as(answer: impl Fn(&str, usize) -> (u16, String) + Send + Sync + 'static) -> MockAs {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://as.test.svc:{}", listener.local_addr().unwrap().port());
        let requests: Arc<StdMutex<Vec<String>>> = Arc::default();
        let seen = requests.clone();
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                let seen = seen.clone();
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = stream.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(end) = text.find("\r\n\r\n") {
                            let len = text[..end]
                                .lines()
                                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                                .unwrap_or(0);
                            if buf.len() >= end + 4 + len {
                                break;
                            }
                        }
                    }
                    let request = String::from_utf8_lossy(&buf).to_string();
                    let n = {
                        let mut r = seen.lock().unwrap();
                        r.push(request.clone());
                        r.len()
                    };
                    let (status, body) = answer(&request, n);
                    let response = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        MockAs { url, requests }
    }

    fn settings(token_url: &str) -> OAuth2Settings {
        OAuth2Settings {
            token_url: Some(format!("{token_url}/token")),
            issuer: None,
            secret_name: "tools-client".into(),
            id_key: "client_id".into(),
            secret_key: "client_secret".into(),
            post: false,
            scopes: vec!["mcp".into(), "read".into()],
            audience: None,
            resource: None,
        }
    }

    /// The review of S-3: token fetches follow the R-7 rules (https or
    /// `*.svc`, no metadata address, a capped read), and status shows only
    /// the failure's class.
    #[tokio::test]
    async fn token_fetches_stay_within_the_fetch_rules() {
        let creds = ClientCredentials { id: "c".into(), secret: "s".into() };
        for url in ["http://as.example.com", "https://169.254.169.254", "https://[fd20:ce::254]"] {
            let err = request_token(&format!("{url}/token"), &settings(url), &creds, None).await.unwrap_err();
            assert!(matches!(&err, FetchError::Transport(m) if m.starts_with("refused")), "{url}: {err}");
        }
        let big = "x".repeat(MAX_RESPONSE_BYTES + 1);
        let server = mock_as(move |_, _| (200, big.clone())).await;
        let err = request_token(&format!("{}/token", server.url), &settings(&server.url), &creds, None).await.unwrap_err();
        assert_eq!(err, FetchError::Transport("answer too large".into()));
    }

    fn store_with_client(id: &str, secret: &str) -> ConfigStore {
        let store = ConfigStore::new();
        set_client(&store, id, secret);
        store
    }

    fn set_client(store: &ConfigStore, id: &str, secret: &str) {
        store.referenced.secrets.insert(
            NamespacedName { namespace: "apps".into(), name: "tools-client".into() },
            SecretState { data: [("client_id".to_string(), id.to_string()), ("client_secret".to_string(), secret.to_string())].into_iter().collect() },
        );
    }

    fn key() -> NamespacedName {
        NamespacedName { namespace: "apps".into(), name: "tools-prod".into() }
    }

    fn token_json(token: &str, expires_in: u64, refresh: Option<&str>) -> String {
        let mut v = serde_json::json!({"access_token": token, "token_type": "bearer", "expires_in": expires_in});
        if let Some(r) = refresh {
            v["refresh_token"] = serde_json::json!(r);
        }
        v.to_string()
    }

    /// Pretend the held token was minted `ago` seconds earlier than it was.
    async fn age_token(store: &ConfigStore, by: u64) {
        let cell = store.ai.ai_minters.map.get(&key()).unwrap().clone();
        let mut m = cell.lock().await;
        m.issued_at -= by;
        m.expires_at -= by;
        m.next_attempt = m.next_attempt.saturating_sub(by);
        if let Some(mut t) = store.ai.ai_provider_tokens.get_mut(&key()) {
            t.expires_at -= by;
        }
    }

    #[test]
    fn a_token_is_replaced_at_eighty_percent_of_its_lifetime() {
        assert!(!refresh_due(1000, 4600, 1000));
        assert!(!refresh_due(1000, 4600, 3879));
        assert!(refresh_due(1000, 4600, 3880), "80 % of 3600 s is 2880 s");
        assert!(refresh_due(1000, 1000, 1000), "a token with no lifetime is always due");
    }

    #[test]
    fn failures_back_off_from_five_seconds_to_five_minutes() {
        assert_eq!((1..=8).map(backoff_secs).collect::<Vec<_>>(), vec![5, 10, 20, 40, 80, 160, 300, 300]);
        assert_eq!(backoff_secs(u32::MAX), 300);
    }

    #[test]
    fn the_lifetime_is_the_shorter_of_expires_in_and_the_jwt_exp() {
        let jwt = |exp: u64| format!("h.{}.s", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#)));
        let fetched = |t: String, e: Option<u64>| Fetched { access_token: t, expires_in: e, refresh_token: None };
        assert_eq!(lifetime(&fetched(jwt(1600), Some(3600)), 1000), 600);
        assert_eq!(lifetime(&fetched(jwt(9000), Some(3600)), 1000), 3600);
        assert_eq!(lifetime(&fetched(jwt(1300), None), 1000), 300);
        assert_eq!(lifetime(&fetched("opaque".into(), Some(120)), 1000), 120);
        assert_eq!(lifetime(&fetched("opaque".into(), None), 1000), 3600, "nothing stated: an hour");
        assert_eq!(lifetime(&fetched(jwt(900), None), 1000), 1, "already expired: due at once");
    }

    #[test]
    fn token_responses_are_read_per_rfc_6749() {
        assert_eq!(
            parse_token_response(200, br#"{"access_token":"abc","token_type":"Bearer","expires_in":"3599","refresh_token":"r1"}"#),
            Ok(Fetched { access_token: "abc".into(), expires_in: Some(3599), refresh_token: Some("r1".into()) })
        );
        assert_eq!(parse_token_response(200, br#"{"access_token":"abc"}"#).map(|f| f.expires_in), Ok(None), "token_type and expires_in are optional");
        assert_eq!(
            parse_token_response(401, br#"{"error":"invalid_client","error_description":"secret abc is wrong"}"#),
            Err(FetchError::OAuth { status: 401, code: "invalid_client".into() }),
            "only the error code is kept, never the description"
        );
        assert_eq!(parse_token_response(400, br#"{"error":"bad <script>"}"#), Err(FetchError::OAuth { status: 400, code: "badscript".into() }));
        assert_eq!(parse_token_response(502, b"<html>gateway</html>"), Err(FetchError::Http(502)));
        assert!(matches!(parse_token_response(200, b"not json"), Err(FetchError::Malformed(_))));
        assert!(matches!(parse_token_response(200, br#"{"access_token":""}"#), Err(FetchError::Malformed(_))));
        assert!(matches!(parse_token_response(200, br#"{"access_token":"a b"}"#), Err(FetchError::Malformed(_))), "must fit in a header");
        assert!(matches!(parse_token_response(200, br#"{"access_token":"a\r\nx: y"}"#), Err(FetchError::Malformed(_))));
        assert!(matches!(parse_token_response(200, br#"{"access_token":"abc","token_type":"DPoP"}"#), Err(FetchError::Malformed(_))));
        assert_eq!(FetchError::OAuth { status: 401, code: "invalid_client".into() }.to_string(), "invalid_client (HTTP 401)");
    }

    #[test]
    fn the_form_and_client_authentication_follow_the_auth_method() {
        let client = ClientCredentials { id: "svc:a".into(), secret: "p&ss word".into() };
        let mut s = settings("https://as.example.com");
        assert_eq!(form_body(&s, &client, None), "grant_type=client_credentials&scope=mcp+read");
        assert_eq!(
            basic_auth(&client),
            format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("svc%3Aa:p%26ss+word")),
            "both parts are form-encoded before base64 (RFC 6749 2.3.1)"
        );
        s.post = true;
        s.scopes.clear();
        s.audience = Some("tools".into());
        s.resource = Some("https://tools.example.com/mcp".into());
        assert_eq!(
            form_body(&s, &client, Some("r1")),
            "grant_type=refresh_token&refresh_token=r1&audience=tools&resource=https%3A%2F%2Ftools.example.com%2Fmcp&client_id=svc%3Aa&client_secret=p%26ss+word"
        );
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_fetch_and_the_token_lands_in_the_store() {
        let mock = mock_as(|_, _| (200, token_json("tok-1", 3600, None))).await;
        let store = store_with_client("svc-a", "s3cret");
        let s = settings(&mock.url);
        let k = key();
        futures::future::join_all((0..8).map(|_| ensure(&store, &k, &s))).await;
        assert_eq!(mock.count(), 1, "one fetch for every caller");
        let req = mock.last();
        assert!(req.starts_with("POST /token "), "{req}");
        assert!(req.contains("grant_type=client_credentials&scope=mcp+read"), "{req}");
        let basic = basic_auth(&ClientCredentials { id: "svc-a".into(), secret: "s3cret".into() });
        assert!(req.to_ascii_lowercase().contains(&format!("authorization: {}", basic.to_ascii_lowercase())), "{req}");
        let token = store.ai.ai_provider_tokens.get(&key()).unwrap().clone();
        assert_eq!((token.value.as_str(), token.client_id.as_str()), ("tok-1", "svc-a"));
        assert!(token.expires_at >= unix_now() + 3590);
        let status = store.ai.ai_credential_status.get(&key()).unwrap().clone();
        assert_eq!((status.client_id.as_str(), status.last_error.as_ref(), status.consecutive_failures), ("svc-a", None, 0));
        assert!(status.last_fetch_time.is_some() && status.expires_at.is_some());
        assert!(!format!("{token:?}").contains("tok-1"), "Debug never shows the token");
        ensure(&store, &key(), &s).await;
        assert_eq!(mock.count(), 1, "a fresh token is not fetched again");
    }

    #[tokio::test]
    async fn a_due_token_is_refreshed_with_the_refresh_token_then_with_client_credentials() {
        let mock = mock_as(|req, n| match n {
            1 => (200, token_json("tok-1", 3600, Some("r1"))),
            2 if req.contains("grant_type=refresh_token&refresh_token=r1") => (200, token_json("tok-2", 3600, Some("r2"))),
            3 if req.contains("grant_type=refresh_token&refresh_token=r2") => (400, r#"{"error":"invalid_grant"}"#.into()),
            4 if req.contains("grant_type=client_credentials") => (200, token_json("tok-3", 3600, None)),
            _ => (500, "{}".into()),
        })
        .await;
        let store = store_with_client("svc-a", "s3cret");
        let s = settings(&mock.url);
        ensure(&store, &key(), &s).await;
        age_token(&store, 2900).await;
        ensure(&store, &key(), &s).await;
        assert_eq!(store.ai.ai_provider_tokens.get(&key()).unwrap().value, "tok-2");
        age_token(&store, 2900).await;
        ensure(&store, &key(), &s).await;
        assert_eq!(mock.count(), 4, "a refused refresh_token falls back to client credentials at once");
        assert_eq!(store.ai.ai_provider_tokens.get(&key()).unwrap().value, "tok-3");
        assert_eq!(store.ai.ai_credential_status.get(&key()).unwrap().last_error, None);
    }

    #[tokio::test]
    async fn a_failing_refresh_keeps_the_valid_token_backs_off_and_drops_it_once_expired() {
        let mock = mock_as(|_, n| if n == 1 { (200, token_json("tok-1", 3600, None)) } else { (503, r#"{"error":"temporarily_unavailable"}"#.into()) }).await;
        let store = store_with_client("svc-a", "s3cret");
        let s = settings(&mock.url);
        ensure(&store, &key(), &s).await;
        age_token(&store, 3000).await;
        ensure(&store, &key(), &s).await;
        assert_eq!(mock.count(), 2);
        assert_eq!(store.ai.ai_provider_tokens.get(&key()).unwrap().value, "tok-1", "still valid: kept");
        let status = store.ai.ai_credential_status.get(&key()).unwrap().clone();
        assert_eq!((status.last_error.as_deref(), status.consecutive_failures), (Some("temporarily_unavailable (HTTP 503)"), 1));
        assert!(status.expires_at.is_some(), "the held token's expiry is still reported");
        ensure(&store, &key(), &s).await;
        assert_eq!(mock.count(), 2, "backing off: no second attempt within 5 s");
        age_token(&store, 700).await;
        ensure(&store, &key(), &s).await;
        assert_eq!(mock.count(), 3);
        assert!(store.ai.ai_provider_tokens.get(&key()).is_none(), "expired and not replaced: dropped, so requests answer 503");
        let status = store.ai.ai_credential_status.get(&key()).unwrap().clone();
        assert_eq!((status.consecutive_failures, status.expires_at), (2, None));
    }

    #[tokio::test]
    async fn an_unavailable_server_keeps_the_refresh_token_for_the_next_attempt() {
        let mock = mock_as(|req, n| match n {
            1 => (200, token_json("tok-1", 3600, Some("r1"))),
            2 => (503, r#"{"error":"temporarily_unavailable"}"#.into()),
            3 if req.contains("grant_type=refresh_token&refresh_token=r1") => (200, token_json("tok-2", 3600, None)),
            _ => (500, "{}".into()),
        })
        .await;
        let store = store_with_client("svc-a", "s3cret");
        let s = settings(&mock.url);
        ensure(&store, &key(), &s).await;
        age_token(&store, 2900).await;
        ensure(&store, &key(), &s).await;
        assert_eq!(mock.count(), 2, "a 503 on the refresh grant is not followed by client credentials");
        age_token(&store, 10).await;
        ensure(&store, &key(), &s).await;
        assert_eq!(mock.count(), 3);
        assert_eq!(store.ai.ai_provider_tokens.get(&key()).unwrap().value, "tok-2", "the same refresh token worked on the retry");
        assert!(FetchError::Http(429).is_transient() && !FetchError::OAuth { status: 400, code: "invalid_grant".into() }.is_transient());
    }

    #[tokio::test]
    async fn a_rotation_that_fails_reports_no_expiry_and_recompiles_with_the_reason() {
        let mock = mock_as(|_, n| if n == 1 { (200, token_json("tok-1", 3600, None)) } else { (401, r#"{"error":"invalid_client"}"#.into()) }).await;
        let store = store_with_client("svc-a", "old");
        let s = settings(&mock.url);
        ensure(&store, &key(), &s).await;
        assert!(store.ai.ai_credential_status.get(&key()).unwrap().expires_at.is_some());
        set_client(&store, "svc-a", "wrong");
        store.take_dirty();
        ensure(&store, &key(), &s).await;
        let status = store.ai.ai_credential_status.get(&key()).unwrap().clone();
        assert_eq!((status.expires_at, status.last_error.as_deref()), (None, Some("invalid_client (HTTP 401)")), "the dropped token's expiry is not reported");
        assert!(store.take_dirty(), "the config is compiled again so the 503 names the current error");
    }

    #[tokio::test]
    async fn a_refused_client_gets_no_token_and_says_why() {
        let mock = mock_as(|_, _| (401, r#"{"error":"invalid_client","error_description":"bad secret s3cret"}"#.into())).await;
        let store = store_with_client("svc-a", "s3cret");
        ensure(&store, &key(), &settings(&mock.url)).await;
        assert!(store.ai.ai_provider_tokens.get(&key()).is_none());
        let status = store.ai.ai_credential_status.get(&key()).unwrap().clone();
        assert_eq!(status.last_error.as_deref(), Some("invalid_client (HTTP 401)"));
        assert!(!format!("{status:?}").contains("s3cret"), "the description (and anything in it) is never kept");
        assert!(render_metrics().contains("portus_controller_ai_credential_fetch_failures_total{provider=\"apps/tools-prod\"}"));
    }

    #[tokio::test]
    async fn a_rotated_client_secret_drops_the_token_and_mints_with_the_new_one() {
        let mock = mock_as(|req, _| {
            let token = if req.to_ascii_lowercase().contains(&basic_auth(&ClientCredentials { id: "svc-a".into(), secret: "new".into() }).to_ascii_lowercase()) { "tok-new" } else { "tok-old" };
            (200, token_json(token, 3600, None))
        })
        .await;
        let store = store_with_client("svc-a", "old");
        let s = settings(&mock.url);
        ensure(&store, &key(), &s).await;
        assert_eq!(store.ai.ai_provider_tokens.get(&key()).unwrap().value, "tok-old");
        set_client(&store, "svc-a", "new");
        ensure(&store, &key(), &s).await;
        assert_eq!(mock.count(), 2, "not due, but the Secret changed");
        assert_eq!(store.ai.ai_provider_tokens.get(&key()).unwrap().value, "tok-new");
        let mut changed = s.clone();
        changed.scopes = vec!["mcp".into()];
        ensure(&store, &key(), &changed).await;
        assert_eq!(mock.count(), 3, "changed settings mint again too");
    }

    #[tokio::test]
    async fn a_missing_secret_is_reported_and_nothing_is_fetched() {
        let mock = mock_as(|_, _| (200, token_json("tok", 3600, None))).await;
        let store = ConfigStore::new();
        ensure(&store, &key(), &settings(&mock.url)).await;
        assert_eq!(mock.count(), 0);
        assert_eq!(store.ai.ai_credential_status.get(&key()).unwrap().last_error.as_deref(), Some("Secret apps/tools-client not found"));
    }

    #[tokio::test]
    async fn the_token_endpoint_can_come_from_issuer_discovery() {
        let mock = mock_as(|req, _| {
            if req.starts_with("GET /.well-known/openid-configuration ") {
                let host = req.lines().find_map(|l| l.strip_prefix("host: ").or_else(|| l.strip_prefix("Host: "))).unwrap_or_default().trim().to_string();
                (200, serde_json::json!({"issuer": format!("http://{host}"), "token_endpoint": format!("http://{host}/oauth/token")}).to_string())
            } else if req.starts_with("POST /oauth/token ") {
                (200, token_json("tok-d", 600, None))
            } else {
                (404, "{}".into())
            }
        })
        .await;
        let store = store_with_client("svc-a", "s3cret");
        let mut s = settings(&mock.url);
        s.token_url = None;
        s.issuer = Some(format!("{}/", mock.url));
        ensure(&store, &key(), &s).await;
        assert_eq!(store.ai.ai_provider_tokens.get(&key()).map(|t| t.value.clone()), Some("tok-d".into()));
        age_token(&store, 500).await;
        ensure(&store, &key(), &s).await;
        assert_eq!(mock.count(), 3, "discovery once, then two token requests");
    }

    #[tokio::test]
    async fn the_refresh_loop_mints_for_providers_and_forgets_ones_that_stop() {
        let mock = mock_as(|_, _| (200, token_json("tok", 3600, None))).await;
        let store = store_with_client("svc-a", "s3cret");
        let provider = AIProviderState {
            namespace: "apps".into(),
            name: "tools-prod".into(),
            r#type: "mcp".into(),
            tls: true,
            host: "tools.example.com".into(),
            port: 443,
            credential: Some(AICredentialState { source: AICredentialSource::OAuth2(settings(&mock.url)), header: "authorization".into(), prefix: "Bearer ".into() }),
            session_affinity: true,
            members: Vec::new(),
            generation: 1,
        };
        store.ai.ai_providers.insert(key(), provider);
        refresh_all(&store).await;
        assert!(store.ai.ai_provider_tokens.contains_key(&key()));
        store.ai.ai_providers.remove(&key());
        refresh_all(&store).await;
        assert!(store.ai.ai_provider_tokens.contains_key(&key()), "just used: kept for a reconcile in flight");
        store.ai.ai_minters.map.get(&key()).unwrap().lock().await.touched -= IDLE_FORGET_SECS + 1;
        refresh_all(&store).await;
        assert!(!store.ai.ai_provider_tokens.contains_key(&key()) && !store.ai.ai_credential_status.contains_key(&key()));
    }
}
