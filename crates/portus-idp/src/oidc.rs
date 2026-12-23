//! The OpenID provider endpoints: discovery, JWKS, authorize, the upstream's
//! callback, token and userinfo. One handler takes every request and finds
//! the provider by host and issuer path ([`crate::config::Runtime::route`]).
//!
//! The authorization-code flow with an upstream login:
//! 1. `/authorize` checks the client and its redirect URI (errors before that
//!    point are shown on a page, never redirected), then the request. With a
//!    live session at the issuer (and no `prompt=login` or stale `max_age`)
//!    it issues a code at once; otherwise it sends the browser to the
//!    upstream with its own state, nonce and PKCE, and a browser-binding
//!    cookie.
//! 2. `/callback` takes the pending login once, checks the binding cookie,
//!    exchanges the upstream's code and verifies its ID token, starts a
//!    session and resumes the client's request.
//! 3. `/token` authenticates the client, uses the code once (a replay revokes
//!    what it produced), checks the redirect URI and PKCE, and signs an
//!    access token (`at+jwt`) and an ID token; with `offline_access`, also a
//!    refresh token.
//!
//! Refresh tokens are opaque and rotate on every use; a rotated-away token
//! presented again revokes its whole family. With `revalidate` on, each
//! refresh first asks the upstream (with the upstream's own refresh token,
//! kept encrypted) whether the user may still log in, and fails closed.
//! `/revoke` is RFC 7009; `/logout` is OpenID RP-Initiated Logout, and tells
//! the session's clients by Back-Channel Logout ([`crate::backchannel`]).
//!
//! Besides the registered OIDCClients, an issuer may accept clients that
//! identify themselves by a metadata-document URL ([`crate::cimd`]). They are
//! strangers, so the user is asked once (per client, per scope) on a consent
//! page before they get a code.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::Response;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::agents::Caller;
use crate::config::{ProviderRt, Runtime};
use crate::jwt;
use crate::metrics::METRICS;
use crate::cimd::MetadataClient;
use crate::store::{Code, CodeUse, ConsentPending, Grant, Pending, RefreshGrant, RefreshState, Session, Store, StoreError, R};
use crate::upstream::{self, RefreshError, Upstreams};

/// Authorization codes live this long.
pub const CODE_TTL: u64 = 60;
/// An upstream login must come back within this long.
pub const LOGIN_TTL: u64 = 600;
/// A consent page must be answered within this long.
const CONSENT_PAGE_TTL: u64 = 600;
/// How long a user's consent to a metadata-document client lasts.
const CONSENT_TTL: u64 = 30 * 86_400;

pub struct App {
    pub runtime: ArcSwap<Runtime>,
    pub store: Box<dyn Store>,
    pub upstreams: Upstreams,
    /// Clients known by their metadata documents.
    pub cimd: crate::cimd::Fetcher,
    /// Who a workload's service-account token belongs to.
    pub workloads: crate::workload::Workloads,
    /// Logout tokens on their way to clients.
    pub backchannel: crate::backchannel::Sender,
}

impl App {
    pub fn new(store: Box<dyn Store>, upstreams: Upstreams, workloads: crate::workload::Workloads, backchannel: crate::backchannel::Sender) -> Self {
        Self { runtime: ArcSwap::from_pointee(Runtime::empty()), store, upstreams, cimd: crate::cimd::Fetcher::new(), workloads, backchannel }
    }

    /// A registered client, or one known by its metadata document; None when
    /// neither (a document that cannot be used is logged).
    async fn client(&self, p: &ProviderRt, client_id: &str) -> Option<Known> {
        if let Some(c) = p.cfg.client(client_id) {
            return Some(Known { client: c.clone(), metadata: None });
        }
        match self.cimd.client(&p.cfg.client_metadata_hosts, client_id).await {
            Ok(Some(m)) => Some(Known { client: m.client.clone(), metadata: Some(m) }),
            Ok(None) => None,
            Err(e) => {
                log::info!("{}: client {client_id} refused: {e}", p.cfg.key);
                None
            }
        }
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// 256 random bits, URL-safe.
pub fn random_token() -> String {
    let bytes: [u8; 32] = rand::random();
    b64url(&bytes)
}

/// A session's public id: the `sid` claim of its ID tokens and logout
/// tokens. Derived one way from the session id, which is the browser's
/// cookie and must stay secret.
pub fn public_sid(session_id: &str) -> String {
    b64url(&Sha256::digest(format!("portus-idp/sid/{session_id}").as_bytes()))
}

/// The PKCE S256 challenge of a verifier.
pub fn s256(verifier: &str) -> String {
    b64url(&Sha256::digest(verifier.as_bytes()))
}

/// A client portus-idp will deal with.
struct Known {
    client: portus_types::idp::Client,
    /// Set for a client known by its metadata document: it needs consent.
    metadata: Option<Arc<MetadataClient>>,
}

/// The client's authorization request, kept while the user logs in upstream.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuthRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub resource: Option<String>,
    /// `prompt=consent`: ask again even if the user agreed before.
    #[serde(default)]
    pub prompt_consent: bool,
}

// ---- Responses ----

fn respond(status: StatusCode, content_type: &str, body: impl Into<Body>) -> Response {
    let mut r = Response::new(body.into());
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap_or(HeaderValue::from_static("text/plain")));
    r
}

pub(crate) fn json_response(status: StatusCode, v: &Value) -> Response {
    let mut r = respond(status, "application/json", v.to_string());
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// The page for a `client_id` this issuer does not know.
const NOT_REGISTERED: &str = "The client is not registered with this issuer: client_id must be <namespace>.<name> of an OIDCClient whose identityProviderRef names this IdentityProvider (its Secret's client_id key), or a metadata document URL on a host in the IdentityProvider's clientIDMetadataDocuments.allowedHosts.";

/// An error the user sees: used when the redirect URI cannot be trusted.
fn error_page(status: StatusCode, message: &str) -> Response {
    METRICS.denials.with_label_values(&["error_page"]).inc();
    let body = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Login error</title></head><body><h1>Login error</h1><p>{}</p></body></html>",
        html_escape(message)
    );
    let mut r = respond(status, "text/html; charset=utf-8", body);
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn redirect(location: &str, cookies: &[String]) -> Response {
    let mut r = respond(StatusCode::FOUND, "text/plain", "");
    if let Ok(v) = HeaderValue::from_str(location) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            r.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    r
}

fn with_query(base: &str, params: &[(&str, &str)]) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}{}", serde_urlencoded::to_string(params).unwrap_or_default())
}

/// An authorization error sent back to the client's (registered) redirect URI.
fn client_error(p: &ProviderRt, redirect_uri: &str, state: Option<&str>, error: &str, description: &str, cookies: &[String]) -> Response {
    METRICS.denials.with_label_values(&[error]).inc();
    let mut q = vec![("error", error), ("error_description", description)];
    if let Some(s) = state {
        q.push(("state", s));
    }
    q.push(("iss", p.cfg.issuer.as_str()));
    redirect(&with_query(redirect_uri, &q), cookies)
}

pub(crate) fn token_error(status: StatusCode, error: &str, description: &str) -> Response {
    METRICS.denials.with_label_values(&[error]).inc();
    let mut r = json_response(status, &json!({ "error": error, "error_description": description }));
    if status == StatusCode::UNAUTHORIZED {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"portus\""));
    }
    r
}

// ---- Parameters and cookies ----

/// Form or query parameters; a repeated parameter is an error (OIDC Core §3.1.2.1).
fn params(raw: &str) -> Result<HashMap<String, String>, String> {
    let pairs: Vec<(String, String)> = serde_urlencoded::from_str(raw).map_err(|e| format!("malformed parameters: {e}"))?;
    let mut map = HashMap::new();
    for (k, v) in pairs {
        if v.is_empty() {
            continue;
        }
        if map.insert(k.clone(), v).is_some() {
            return Err(format!("parameter {k} is repeated"));
        }
    }
    Ok(map)
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn secure(p: &ProviderRt) -> bool {
    p.cfg.issuer.starts_with("https://")
}

fn session_cookie_name(p: &ProviderRt) -> String {
    format!("{}pidp-{}", if secure(p) { "__Host-" } else { "" }, p.cookie_tag)
}

/// Carries where a logout returns to while the browser visits the upstream.
fn logout_cookie_name(p: &ProviderRt) -> String {
    format!("{}pidp-logout-{}", if secure(p) { "__Host-" } else { "" }, p.cookie_tag)
}

/// How long the browser has to come back from the upstream's logout.
const LOGOUT_RETURN_SECS: u64 = 600;

fn login_cookie_name(p: &ProviderRt) -> String {
    format!("{}pidp-login-{}", if secure(p) { "__Host-" } else { "" }, p.cookie_tag)
}

fn set_cookie(p: &ProviderRt, name: &str, value: &str, max_age: u64) -> String {
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{}", if secure(p) { "; Secure" } else { "" })
}

// ---- Claims ----

const PROFILE: &[&str] = &[
    "name", "family_name", "given_name", "middle_name", "nickname", "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale",
    "updated_at",
];
const EMAIL: &[&str] = &["email", "email_verified"];
const ADDRESS: &[&str] = &["address"];
const PHONE: &[&str] = &["phone_number", "phone_number_verified"];

/// The user's claims as portus-idp keeps them: the standard ones the
/// upstream gave, plus `groups` copied from the configured upstream claim.
pub fn user_claims(upstream: &Map<String, Value>, groups_claim: &str) -> Map<String, Value> {
    let mut out = Map::new();
    for k in PROFILE.iter().chain(EMAIL).chain(ADDRESS).chain(PHONE) {
        if let Some(v) = upstream.get(*k).filter(|v| !v.is_null()) {
            out.insert((*k).to_string(), v.clone());
        }
    }
    let groups: Vec<Value> = match upstream.get(groups_claim) {
        Some(Value::Array(a)) => a.iter().filter(|v| v.is_string()).cloned().collect(),
        Some(Value::String(s)) => s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| Value::String(s.into())).collect(),
        _ => Vec::new(),
    };
    out.insert("groups".into(), Value::Array(groups));
    out
}

/// The claims a scope string releases (OIDC Core §5.4); `groups` with the
/// `groups` scope.
pub fn scoped_claims(claims: &Value, scope: &str) -> Map<String, Value> {
    let mut out = Map::new();
    let scopes: Vec<&str> = scope.split(' ').collect();
    let mut release = |names: &[&str]| {
        for n in names {
            if let Some(v) = claims.get(*n) {
                out.insert((*n).to_string(), v.clone());
            }
        }
    };
    if scopes.contains(&"profile") {
        release(PROFILE);
    }
    if scopes.contains(&"email") {
        release(EMAIL);
    }
    if scopes.contains(&"address") {
        release(ADDRESS);
    }
    if scopes.contains(&"phone") {
        release(PHONE);
    }
    if scopes.contains(&"groups") {
        release(&["groups"]);
    }
    out
}

pub(crate) fn groups(claims: &Value) -> Vec<&str> {
    claims.get("groups").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default()
}

// ---- Endpoints ----

pub fn discovery(p: &ProviderRt) -> Response {
    let doc = json!({
        "issuer": p.cfg.issuer,
        "authorization_endpoint": p.url("/authorize"),
        "token_endpoint": p.url("/token"),
        "userinfo_endpoint": p.url("/userinfo"),
        "jwks_uri": p.url("/keys"),
        "revocation_endpoint": p.url("/revoke"),
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "end_session_endpoint": p.url("/logout"),
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials", crate::agents::TOKEN_EXCHANGE, crate::agents::JWT_BEARER],
        "tls_client_certificate_bound_access_tokens": true,
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none", "tls_client_auth"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "email", "address", "phone", "groups", "offline_access"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "azp", "sid", "name", "family_name", "given_name", "middle_name", "nickname",
            "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at", "email", "email_verified", "address",
            "phone_number", "phone_number_verified", "groups"],
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": !p.cfg.client_metadata_hosts.is_empty(),
    });
    let mut r = respond(StatusCode::OK, "application/json", doc.to_string());
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    r
}

fn jwks(p: &ProviderRt) -> Response {
    let mut r = respond(StatusCode::OK, "application/json", p.jwks_json.clone());
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    r
}

async fn authorize(app: &App, p: &ProviderRt, raw: &str, headers: &HeaderMap) -> Response {
    let q = match params(raw) {
        Ok(q) => q,
        Err(e) => return error_page(StatusCode::BAD_REQUEST, &e),
    };
    let Some(client_id) = q.get("client_id") else { return error_page(StatusCode::BAD_REQUEST, "The request names no client_id.") };
    let Some(Known { client, .. }) = app.client(p, client_id).await else { return error_page(StatusCode::BAD_REQUEST, NOT_REGISTERED) };
    let Some(redirect_uri) = q.get("redirect_uri") else { return error_page(StatusCode::BAD_REQUEST, "The request names no redirect_uri.") };
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        // Not echoed: this page is on the issuer's origin and the URI is the requester's text.
        return error_page(StatusCode::BAD_REQUEST, "The redirect_uri is not registered for this client: add it, exactly, to its OIDCClient's redirectURIs.");
    }
    let state = q.get("state").map(String::as_str);
    let fail = |error: &str, description: &str| client_error(p, redirect_uri, state, error, description, &[]);

    if q.contains_key("request") {
        return fail("request_not_supported", "request objects are not supported");
    }
    if q.contains_key("request_uri") {
        return fail("request_uri_not_supported", "request_uri is not supported");
    }
    match q.get("response_type").map(String::as_str) {
        None => return fail("invalid_request", "response_type is required"),
        Some("code") => {}
        Some(_) => return fail("unsupported_response_type", "only response_type=code is supported"),
    }
    if q.get("response_mode").is_some_and(|m| m != "query") {
        return fail("invalid_request", "only response_mode=query is supported");
    }
    let challenge = q.get("code_challenge").cloned();
    match (&challenge, q.get("code_challenge_method").map(String::as_str)) {
        (Some(c), Some("S256")) if (43..=128).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)) => {}
        (Some(_), Some("S256")) => return fail("invalid_request", "code_challenge is malformed"),
        (Some(_), _) => return fail("invalid_request", "code_challenge_method must be S256"),
        (None, Some(_)) => return fail("invalid_request", "code_challenge_method without code_challenge"),
        (None, None) if client.require_pkce => return fail("invalid_request", "this client must use PKCE (S256): send code_challenge, or set requirePKCE: false on its OIDCClient (Confidential clients only)"),
        (None, None) => {}
    }
    let prompts: Vec<&str> = q.get("prompt").map(|p| p.split(' ').filter(|s| !s.is_empty()).collect()).unwrap_or_default();
    if prompts.contains(&"none") && prompts.len() > 1 {
        return fail("invalid_request", "prompt=none cannot be combined with other values");
    }
    let max_age = match q.get("max_age").map(|m| m.parse::<u64>()) {
        None => None,
        Some(Ok(m)) => Some(m),
        Some(Err(_)) => return fail("invalid_request", "max_age must be a number of seconds"),
    };
    if q.get("nonce").is_some_and(|n| n.len() > 512) || state.is_some_and(|s| s.len() > 2048) {
        return fail("invalid_request", "nonce or state is too long");
    }
    if q.get("scope").is_some_and(|s| !valid_scope(s)) {
        return fail("invalid_scope", "scope is malformed");
    }
    if q.get("resource").is_some_and(|r| !valid_resource(r)) {
        return fail("invalid_target", "resource must be an absolute URI without a fragment");
    }
    let request = AuthRequest {
        client_id: client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        scope: q.get("scope").cloned().unwrap_or_default(),
        state: state.map(str::to_string),
        nonce: q.get("nonce").cloned(),
        code_challenge: challenge,
        resource: q.get("resource").cloned(),
        prompt_consent: prompts.contains(&"consent"),
    };

    let now = now();
    let sid = cookie(headers, &session_cookie_name(p)).unwrap_or_default();
    let session = if sid.is_empty() { None } else { Some(app.store.session(sid, &p.cfg.key, now).await) };
    let session = match session {
        Some(Ok(s)) => s,
        Some(Err(e)) => {
            log::error!("{}: {e}", p.cfg.key);
            None
        }
        None => None,
    };
    // A hint naming someone else is a request to log in as them.
    let hint_sub = q.get("id_token_hint").and_then(|t| jwt::unverified_claims(t)).and_then(|c| c.get("sub")?.as_str().map(str::to_string));
    let session = session.filter(|s| hint_sub.as_ref().is_none_or(|h| *h == s.sub));
    // max_age=0 is prompt=login (OIDC Core §3.1.2.1).
    let stale = |s: &Session| max_age.is_some_and(|m| m == 0 || now.saturating_sub(s.auth_time) > m);
    let force = prompts.contains(&"login") || session.as_ref().is_some_and(stale) || (session.is_none() && max_age == Some(0));
    if prompts.contains(&"none") {
        return match session {
            Some(s) if !force => grant(app, p, &request, &s, sid, true, Vec::new()).await,
            _ => fail("login_required", "no current login at the issuer"),
        };
    }
    match session {
        Some(s) if !force => grant(app, p, &request, &s, sid, false, Vec::new()).await,
        _ => start_upstream(app, p, request, force, max_age, q.get("login_hint").map(String::as_str)).await,
    }
}

async fn start_upstream(app: &App, p: &ProviderRt, request: AuthRequest, force: bool, max_age: Option<u64>, login_hint: Option<&str>) -> Response {
    let discovery = match app.upstreams.discovery(&p.cfg.upstream).await {
        Ok(d) => d,
        Err(e) => {
            log::warn!("{}: upstream {}: {e}", p.cfg.key, p.cfg.upstream.issuer);
            return client_error(p, &request.redirect_uri, request.state.as_deref(), "temporarily_unavailable", "the upstream identity provider cannot be reached", &[]);
        }
    };
    let (state, nonce, verifier, binding) = (random_token(), random_token(), random_token(), random_token());
    let pending = Pending { provider: p.cfg.key.clone(), request: request.clone(), nonce: nonce.clone(), verifier: verifier.clone(), binding_hash: sha256_hex(&binding), expires: now() + LOGIN_TTL };
    if let Err(e) = app.store.put_pending(&state, &pending).await {
        log::error!("{}: {e}", p.cfg.key);
        return client_error(p, &request.redirect_uri, request.state.as_deref(), "server_error", "the login could not be started", &[]);
    }
    let url = upstream::authorize_url(&discovery, &p.cfg.upstream, &p.url("/callback"), &state, &nonce, &s256(&verifier), force, max_age, login_hint);
    redirect(&url, &[set_cookie(p, &login_cookie_name(p), &binding, LOGIN_TTL)])
}

async fn callback(app: &App, p: &ProviderRt, raw: &str, headers: &HeaderMap) -> Response {
    let q = match params(raw) {
        Ok(q) => q,
        Err(e) => return error_page(StatusCode::BAD_REQUEST, &e),
    };
    let now = now();
    let pending = match q.get("state") {
        Some(state) => Some(app.store.take_pending(state, now).await),
        None => None,
    };
    let pending = match pending {
        Some(Ok(Some(pending))) if pending.provider == p.cfg.key => pending,
        Some(Err(e)) => {
            log::error!("{}: {e}", p.cfg.key);
            return error_page(StatusCode::INTERNAL_SERVER_ERROR, "The login could not be completed.");
        }
        _ => return error_page(StatusCode::BAD_REQUEST, "This login has expired or was already completed. Start again from the application."),
    };
    let bound = cookie(headers, &login_cookie_name(p)).is_some_and(|b| bool::from(sha256_hex(b).as_bytes().ct_eq(pending.binding_hash.as_bytes())));
    if !bound {
        METRICS.logins.with_label_values(&["unbound"]).inc();
        return error_page(StatusCode::BAD_REQUEST, "This login was started in another browser. Start again from the application.");
    }
    let clear_binding = set_cookie(p, &login_cookie_name(p), "", 0);
    let req = &pending.request;
    if let Some(err) = q.get("error") {
        METRICS.logins.with_label_values(&["upstream_denied"]).inc();
        log::info!("{}: upstream refused the login: {err}", p.cfg.key);
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "access_denied", "the login was not completed", &[clear_binding]);
    }
    let Some(code) = q.get("code") else { return error_page(StatusCode::BAD_REQUEST, "The identity provider returned no code.") };
    let login = match app.upstreams.finish(&p.cfg.upstream, code, &p.url("/callback"), &pending.verifier, &pending.nonce, now).await {
        Ok(l) => l,
        Err(e) => {
            METRICS.logins.with_label_values(&["failed"]).inc();
            log::warn!("{}: upstream login failed: {e}", p.cfg.key);
            return client_error(p, &req.redirect_uri, req.state.as_deref(), "server_error", "the login at the identity provider could not be verified", &[clear_binding]);
        }
    };
    let session = Session {
        provider: p.cfg.key.clone(),
        sub: login.sub.clone(),
        claims: Value::Object(user_claims(&login.claims, &p.cfg.groups_claim)),
        auth_time: login.auth_time.filter(|t| *t <= now).unwrap_or(now),
        expires: now + p.cfg.session_ttl_secs,
        upstream_refresh: if p.cfg.upstream.revalidate { login.refresh_token.as_deref().and_then(|t| p.seal(t)) } else { None },
        upstream_logout: login.logout_hint.as_deref().and_then(|t| p.seal(t)),
    };
    let sid = random_token();
    if let Err(e) = app.store.put_session(&sid, &session).await {
        log::error!("{}: {e}", p.cfg.key);
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "server_error", "the session could not be saved", &[clear_binding]);
    }
    METRICS.logins.with_label_values(&["ok"]).inc();
    log::info!("{}: login sub={} for client {}", p.cfg.key, session.sub, req.client_id);
    let cookies = vec![clear_binding, set_cookie(p, &session_cookie_name(p), &sid, p.cfg.session_ttl_secs)];
    grant(app, p, req, &session, &sid, false, cookies).await
}

/// A logged-in user's authorization request: refused if the user is not in
/// the client's groups; for a client known by its metadata document, the
/// consent page unless the user already let it have these scopes; else a
/// code. `prompt_none` answers `consent_required` instead of a page.
#[allow(clippy::too_many_arguments)]
async fn grant(app: &App, p: &ProviderRt, req: &AuthRequest, session: &Session, sid: &str, prompt_none: bool, cookies: Vec<String>) -> Response {
    let Some(known) = app.client(p, &req.client_id).await else { return error_page(StatusCode::BAD_REQUEST, "The client is no longer registered.") };
    if !in_allowed_groups(&known.client, &session.claims) {
        log::info!("{}: sub={} is in none of client {}'s allowedGroups", p.cfg.key, session.sub, req.client_id);
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "access_denied", "you are not in a group allowed to use this application (its OIDCClient's allowedGroups)", &cookies);
    }
    let Some(meta) = &known.metadata else { return issue_code(app, p, req, session, sid, cookies).await };
    let consented = match app.store.consented(&p.cfg.key, &session.sub, &req.client_id, now()).await {
        Ok(c) => c,
        Err(e) => {
            log::error!("{}: {e}", p.cfg.key);
            return client_error(p, &req.redirect_uri, req.state.as_deref(), "server_error", "consent could not be checked", &cookies);
        }
    };
    let covered = req.scope.split(' ').filter(|s| !s.is_empty()).all(|s| consented.iter().any(|c| c == s));
    if covered && !req.prompt_consent {
        return issue_code(app, p, req, session, sid, cookies).await;
    }
    if prompt_none {
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "consent_required", "the user has not agreed to this client yet", &cookies);
    }
    let id = random_token();
    let pending = ConsentPending { provider: p.cfg.key.clone(), request: req.clone(), sid_hash: sha256_hex(sid), expires: now() + CONSENT_PAGE_TTL };
    if let Err(e) = app.store.put_consent_pending(&id, &pending).await {
        log::error!("{}: {e}", p.cfg.key);
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "server_error", "consent could not be asked", &cookies);
    }
    consent_page(p, meta, req, &id, &cookies)
}

/// The page asking the user to let a metadata-document client in. It names
/// the client's host (which its client id proves), not only the name it
/// chose for itself.
fn consent_page(p: &ProviderRt, meta: &MetadataClient, req: &AuthRequest, id: &str, cookies: &[String]) -> Response {
    let scopes: String = req.scope.split(' ').filter(|s| !s.is_empty()).map(|s| format!("<li><code>{}</code></li>", html_escape(s))).collect();
    let resource = req.resource.as_deref().map(|r| format!("<p>For: <code>{}</code></p>", html_escape(r))).unwrap_or_default();
    let body = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Allow access?</title></head><body>\
         <h1>Allow {name}?</h1><p><b>{name}</b> at <b>{host}</b> asks to sign you in and use:</p><ul>{scopes}</ul>{resource}\
         <p>It will return to <code>{redirect}</code>.</p>\
         <form method=\"post\" action=\"{action}\"><input type=\"hidden\" name=\"id\" value=\"{id}\">\
         <button type=\"submit\" name=\"decision\" value=\"allow\">Allow</button> \
         <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form></body></html>",
        name = html_escape(&meta.name),
        host = html_escape(&meta.host),
        redirect = html_escape(&req.redirect_uri),
        action = html_escape(&p.url("/consent")),
    );
    let mut r = respond(StatusCode::OK, "text/html; charset=utf-8", body);
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // Never inside another site's frame: a click there would be a click here.
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'; form-action 'self'"));
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            h.append(header::SET_COOKIE, v);
        }
    }
    r
}

/// The consent page's answer. Only the browser session it was shown to can
/// answer it, once.
async fn consent(app: &App, p: &ProviderRt, body: &str, headers: &HeaderMap) -> Response {
    let Ok(form) = params(body) else { return error_page(StatusCode::BAD_REQUEST, "Malformed consent.") };
    let now = now();
    let pending = match form.get("id") {
        Some(id) => Some(app.store.take_consent_pending(id, now).await),
        None => None,
    };
    let pending = match pending {
        Some(Ok(Some(c))) if c.provider == p.cfg.key => c,
        Some(Err(e)) => {
            log::error!("{}: {e}", p.cfg.key);
            return error_page(StatusCode::INTERNAL_SERVER_ERROR, "The answer could not be recorded.");
        }
        _ => return error_page(StatusCode::BAD_REQUEST, "This request has expired or was already answered. Start again from the application."),
    };
    let sid = cookie(headers, &session_cookie_name(p)).unwrap_or_default();
    let session = if !sid.is_empty() && bool::from(sha256_hex(sid).as_bytes().ct_eq(pending.sid_hash.as_bytes())) {
        app.store.session(sid, &p.cfg.key, now).await.ok().flatten()
    } else {
        None
    };
    let Some(session) = session else { return error_page(StatusCode::BAD_REQUEST, "This answer comes from another browser session.") };
    let req = &pending.request;
    if form.get("decision").map(String::as_str) != Some("allow") {
        METRICS.consents.with_label_values(&["denied"]).inc();
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "access_denied", "the user did not allow this client", &[]);
    }
    if let Err(e) = app.store.put_consent(&p.cfg.key, &session.sub, &req.client_id, &req.scope, now + CONSENT_TTL).await {
        log::error!("{}: {e}", p.cfg.key);
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "server_error", "consent could not be recorded", &[]);
    }
    METRICS.consents.with_label_values(&["allowed"]).inc();
    log::info!("{}: sub={} allowed client {} scopes {:?}", p.cfg.key, session.sub, req.client_id, req.scope);
    issue_code(app, p, req, &session, sid, Vec::new()).await
}

/// RFC 6749 §3.3 scope tokens, space-separated.
fn valid_scope(scope: &str) -> bool {
    scope.len() <= 2048 && scope.split(' ').all(|t| t.bytes().all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b)))
}

/// RFC 8707 §2: an absolute URI without a fragment.
fn valid_resource(r: &str) -> bool {
    r.len() <= 2048 && reqwest::Url::parse(r).is_ok_and(|u| u.fragment().is_none())
}

async fn issue_code(app: &App, p: &ProviderRt, req: &AuthRequest, session: &Session, session_id: &str, cookies: Vec<String>) -> Response {
    let code = random_token();
    let grant = Code {
        provider: p.cfg.key.clone(),
        client_id: req.client_id.clone(),
        redirect_uri: req.redirect_uri.clone(),
        scope: req.scope.clone(),
        nonce: req.nonce.clone(),
        challenge: req.code_challenge.clone(),
        resource: req.resource.clone(),
        sub: session.sub.clone(),
        claims: session.claims.clone(),
        auth_time: session.auth_time,
        expires: now() + CODE_TTL,
        upstream_refresh: session.upstream_refresh.clone(),
        sid: Some(public_sid(session_id)),
        session_hash: Some(sha256_hex(session_id)),
    };
    if let Err(e) = app.store.put_code(&code, &grant).await {
        log::error!("{}: {e}", p.cfg.key);
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "server_error", "the code could not be issued", &cookies);
    }
    let mut q = vec![("code", code.as_str())];
    if let Some(s) = &req.state {
        q.push(("state", s));
    }
    q.push(("iss", p.cfg.issuer.as_str()));
    redirect(&with_query(&req.redirect_uri, &q), &cookies)
}

/// Who is calling the token endpoint, from Basic or the form.
async fn authenticate(app: &App, p: &ProviderRt, headers: &HeaderMap, form: &HashMap<String, String>) -> Result<portus_types::idp::Client, Response> {
    let basic = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")));
    let unauthorized = || token_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed");
    let (id, secret) = match (basic, form.get("client_secret")) {
        (Some(_), Some(_)) => return Err(token_error(StatusCode::BAD_REQUEST, "invalid_request", "use one client authentication method")),
        (Some(b), None) => {
            let decoded = base64::engine::general_purpose::STANDARD.decode(b.trim()).map_err(|_| unauthorized())?;
            let decoded = String::from_utf8(decoded).map_err(|_| unauthorized())?;
            let (id, secret) = decoded.split_once(':').ok_or_else(unauthorized)?;
            let unform = |s: &str| serde_urlencoded::from_str::<Vec<(String, String)>>(&format!("x={s}")).ok().and_then(|v| v.into_iter().next()).map(|(_, v)| v).unwrap_or_default();
            let (id, secret) = (unform(id), unform(secret));
            if form.get("client_id").is_some_and(|f| *f != id) {
                return Err(token_error(StatusCode::BAD_REQUEST, "invalid_request", "client_id does not match the credentials"));
            }
            (id, Some(secret))
        }
        (None, secret) => (form.get("client_id").cloned().ok_or_else(unauthorized)?, secret.cloned()),
    };
    let client = app.client(p, &id).await.ok_or_else(unauthorized)?.client;
    match (&client.secret_sha256, secret) {
        (Some(want), Some(got)) if bool::from(sha256_hex(&got).as_bytes().ct_eq(want.as_bytes())) => Ok(client),
        (None, None) => Ok(client),
        _ => Err(unauthorized()),
    }
}

/// What one token response is about.
struct Mint<'a> {
    client_id: &'a str,
    sub: &'a str,
    scope: &'a str,
    claims: &'a Value,
    auth_time: u64,
    audience: &'a str,
    nonce: Option<&'a str>,
    family: Option<&'a str>,
    /// The browser session's public id, for the ID token.
    sid: Option<&'a str>,
}

/// Sign an access token (and an ID token with `openid`), and record the
/// access token for userinfo and revocation: the response body and its jti.
async fn mint(app: &App, p: &ProviderRt, m: &Mint<'_>, now: u64) -> R<(Value, String)> {
    let jti = random_token();
    let access_exp = now + p.cfg.access_ttl_secs;
    let mut access_claims = json!({
        "iss": p.cfg.issuer, "sub": m.sub, "aud": m.audience, "client_id": m.client_id, "scope": m.scope,
        "iat": now, "exp": access_exp, "jti": jti, "auth_time": m.auth_time,
    });
    // With the groups scope, resource servers can authorize on groups
    // without calling userinfo.
    if has_scope(m.scope, "groups") {
        access_claims["groups"] = json!(groups(m.claims));
    }
    let access = jwt::sign(p, "at+jwt", &access_claims, now)?;
    let mut response = json!({ "access_token": access, "token_type": "Bearer", "expires_in": p.cfg.access_ttl_secs, "scope": m.scope });
    if has_scope(m.scope, "openid") {
        let mut id = scoped_claims(m.claims, m.scope);
        let digest = Sha256::digest(access.as_bytes());
        for (k, v) in [
            ("iss", json!(p.cfg.issuer)),
            ("sub", json!(m.sub)),
            ("aud", json!(m.client_id)),
            ("azp", json!(m.client_id)),
            ("iat", json!(now)),
            ("exp", json!(now + p.cfg.id_ttl_secs)),
            ("auth_time", json!(m.auth_time)),
            ("at_hash", json!(b64url(&digest[..16]))),
        ] {
            id.insert(k.into(), v);
        }
        if let Some(n) = m.nonce {
            id.insert("nonce".into(), json!(n));
        }
        if let Some(sid) = m.sid {
            id.insert("sid".into(), json!(sid));
        }
        response["id_token"] = json!(jwt::sign(p, "JWT", &Value::Object(id), now)?);
    }
    let stored = Grant { provider: p.cfg.key.clone(), scope: m.scope.to_string(), claims: with_sub(m.claims, m.sub), expires: access_exp };
    app.store.put_grant(&jti, &stored, m.family).await?;
    Ok((response, jti))
}

pub(crate) fn has_scope(scope: &str, want: &str) -> bool {
    scope.split(' ').any(|s| s == want)
}

pub(crate) fn in_allowed_groups(client: &portus_types::idp::Client, claims: &Value) -> bool {
    client.allowed_groups.is_empty() || groups(claims).iter().any(|g| client.allowed_groups.iter().any(|a| a == g))
}

/// A token request that failed in the store: 503 with `Retry-After` when the
/// store is unavailable, 500 otherwise.
pub(crate) fn server_error(p: &ProviderRt, e: &StoreError) -> Response {
    log::error!("{}: {e}", p.cfg.key);
    match e {
        StoreError::Unavailable(_) => {
            let mut r = token_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "the identity provider's store is busy or unreachable; retry later");
            r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            r
        }
        StoreError::Failed(_) => token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "try again"),
    }
}

async fn token(app: &App, p: &ProviderRt, headers: &HeaderMap, body: &str) -> Response {
    let form = match params(body) {
        Ok(f) => f,
        Err(e) => return token_error(StatusCode::BAD_REQUEST, "invalid_request", &e),
    };
    let caller = if form.contains_key("client_assertion_type") || form.contains_key("client_assertion") {
        crate::agents::authenticate_workload(app, p, headers, &form).await
    } else if form.get("client_id").is_some_and(|c| c.starts_with("agent:")) {
        crate::agents::authenticate_certificate(p, headers, &form)
    } else {
        authenticate(app, p, headers, &form).await.map(Caller::Client)
    };
    let caller = match caller {
        Ok(c) => c,
        Err(r) => return r,
    };
    if form.get("resource").is_some_and(|r| !valid_resource(r)) {
        return token_error(StatusCode::BAD_REQUEST, "invalid_target", "resource must be an absolute URI without a fragment");
    }
    if form.get("scope").is_some_and(|s| !valid_scope(s)) {
        return token_error(StatusCode::BAD_REQUEST, "invalid_scope", "scope is malformed");
    }
    use crate::agents::{JWT_BEARER, TOKEN_EXCHANGE};
    match (form.get("grant_type").map(String::as_str), &caller) {
        (Some("authorization_code"), Caller::Client(client)) => code_grant(app, p, &form, &client.client_id).await,
        (Some("refresh_token"), Caller::Client(client)) => refresh_grant(app, p, &form, client).await,
        (Some("authorization_code" | "refresh_token"), Caller::Agent { .. }) => token_error(StatusCode::BAD_REQUEST, "unauthorized_client", "Agents use client_credentials, token exchange or an ID-JAG"),
        (Some("client_credentials"), _) => crate::agents::client_credentials(app, p, &form, &caller).await,
        (Some(TOKEN_EXCHANGE), _) => crate::agents::exchange(app, p, &form, &caller).await,
        (Some(JWT_BEARER), _) => crate::agents::id_jag(app, p, &form, &caller).await,
        (None, _) => token_error(StatusCode::BAD_REQUEST, "invalid_request", "grant_type is required"),
        (Some(_), _) => token_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "grant_type is not supported"),
    }
}

async fn code_grant(app: &App, p: &ProviderRt, form: &HashMap<String, String>, client_id: &str) -> Response {
    let Some(code) = form.get("code") else { return token_error(StatusCode::BAD_REQUEST, "invalid_request", "code is required") };
    let now = now();
    let grant = match app.store.use_code(code, now).await {
        Ok(CodeUse::Fresh(g)) => g,
        Ok(CodeUse::Reused { jtis, family }) => {
            METRICS.code_replays.inc();
            log::warn!("{}: authorization code replayed; revoking {} token(s) and the refresh family it produced", p.cfg.key, jtis.len());
            let revoked = match (app.store.revoke(&jtis).await, family) {
                (Ok(()), Some(f)) => app.store.revoke_family(&f).await.map(drop),
                (r, _) => r,
            };
            if let Err(e) = revoked {
                log::error!("{}: {e}", p.cfg.key);
            }
            return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code was already used");
        }
        Ok(CodeUse::Unknown) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code is unknown or expired"),
        Err(e) => return server_error(p, &e),
    };
    if grant.provider != p.cfg.key || grant.client_id != client_id {
        return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code was issued to another client");
    }
    if form.get("redirect_uri") != Some(&grant.redirect_uri) {
        return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "redirect_uri does not match the authorization request");
    }
    match (&grant.challenge, form.get("code_verifier")) {
        (Some(c), Some(v)) if bool::from(s256(v).as_bytes().ct_eq(c.as_bytes())) => {}
        (None, None) => {}
        _ => return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "PKCE verification failed"),
    }
    let audience = match (&grant.resource, form.get("resource")) {
        (Some(a), Some(b)) if a != b => return token_error(StatusCode::BAD_REQUEST, "invalid_target", "resource differs from the authorization request"),
        (Some(a), _) | (None, Some(a)) => a.clone(),
        (None, None) => client_id.to_string(),
    };
    // A refresh token with offline_access; with revalidation on, only when
    // the upstream gave one to revalidate with.
    let family = (has_scope(&grant.scope, "offline_access") && (!p.cfg.upstream.revalidate || grant.upstream_refresh.is_some())).then(random_token);
    if has_scope(&grant.scope, "offline_access") && family.is_none() {
        log::warn!("{}: no refresh token for client {}: the upstream gave none to revalidate with (ask it for offline_access)", p.cfg.key, client_id);
    }
    // Recorded before any token exists, and only while the session lives,
    // so a logout always reaches a client holding tokens from this session.
    if let (Some(sid), Some(session_hash)) = (&grant.sid, &grant.session_hash) {
        match app.store.add_session_client(session_hash, sid, client_id, now + p.cfg.session_ttl_secs, now).await {
            Ok(true) => {}
            Ok(false) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant", &format!("the browser session {sid} this code was issued in has ended; sign in again")),
            Err(e) => return server_error(p, &e),
        }
    }
    let m = Mint {
        client_id,
        sub: &grant.sub,
        scope: &grant.scope,
        claims: &grant.claims,
        auth_time: grant.auth_time,
        audience: &audience,
        nonce: grant.nonce.as_deref(),
        family: family.as_deref(),
        sid: grant.sid.as_deref(),
    };
    let (mut response, jti) = match mint(app, p, &m, now).await {
        Ok(r) => r,
        Err(e) => return server_error(p, &e),
    };
    if let Some(family) = &family {
        let token = random_token();
        let rg = RefreshGrant {
            provider: p.cfg.key.clone(),
            client_id: client_id.to_string(),
            sub: grant.sub.clone(),
            scope: grant.scope.clone(),
            claims: grant.claims.clone(),
            auth_time: grant.auth_time,
            resource: grant.resource.clone().or_else(|| form.get("resource").cloned()),
            sid: grant.sid.clone(),
        };
        if let Err(e) = app.store.put_family(family, now + p.cfg.refresh_ttl_secs, grant.upstream_refresh.as_deref(), &token, &rg).await {
            return server_error(p, &e);
        }
        response["refresh_token"] = json!(token);
    }
    match app.store.code_issued(code, std::slice::from_ref(&jti), family.as_deref()).await {
        Ok(false) => {}
        // Replayed while these tokens were being made: the replay could not
        // name them, so they are revoked here.
        Ok(true) => {
            METRICS.code_replays.inc();
            log::warn!("{}: authorization code replayed during its first exchange; revoking the tokens it produced", p.cfg.key);
            let revoked = match (app.store.revoke(std::slice::from_ref(&jti)).await, family.as_deref()) {
                (Ok(()), Some(f)) => app.store.revoke_family(f).await.map(drop),
                (r, _) => r,
            };
            if let Err(e) = revoked {
                log::error!("{}: {e}", p.cfg.key);
            }
            return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code was already used");
        }
        Err(e) => return server_error(p, &e),
    }
    METRICS.tokens.inc();
    json_response(StatusCode::OK, &response)
}

/// End a refresh family because of `why`, and say so.
async fn end_family(app: &App, p: &ProviderRt, family: &str, result: &str, why: &str) -> Response {
    METRICS.refreshes.with_label_values(&[result]).inc();
    log::warn!("{}: refresh family revoked: {why}", p.cfg.key);
    if let Err(e) = app.store.revoke_family(family).await {
        log::error!("{}: {e}", p.cfg.key);
    }
    token_error(StatusCode::BAD_REQUEST, "invalid_grant", why)
}

async fn refresh_grant(app: &App, p: &ProviderRt, form: &HashMap<String, String>, client: &portus_types::idp::Client) -> Response {
    let client_id = client.client_id.as_str();
    let Some(token) = form.get("refresh_token") else { return token_error(StatusCode::BAD_REQUEST, "invalid_request", "refresh_token is required") };
    let now = now();
    let family = match app.store.peek_refresh(token, now).await {
        Ok(RefreshState::Live(rec)) => rec.family,
        Ok(RefreshState::Reused { family }) => return end_family(app, p, &family, "reused", "the refresh token was already used").await,
        Ok(RefreshState::Unknown) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "the refresh token is unknown, expired or revoked"),
        Err(e) => return server_error(p, &e),
    };
    // Serialise refreshes of one family, then look again: a racing refresh
    // may have rotated this token meanwhile.
    let _held = match app.store.lock_family(&family).await {
        Ok(held) => held,
        Err(e) => return server_error(p, &e),
    };
    let rec = match app.store.peek_refresh(token, now).await {
        Ok(RefreshState::Live(rec)) => rec,
        Ok(RefreshState::Reused { family }) => return end_family(app, p, &family, "reused", "the refresh token was already used").await,
        Ok(RefreshState::Unknown) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "the refresh token is unknown, expired or revoked"),
        Err(e) => return server_error(p, &e),
    };
    let mut grant = rec.grant;
    if grant.provider != p.cfg.key || grant.client_id != client_id {
        return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "the refresh token was issued to another client");
    }
    let scope = match form.get("scope") {
        Some(asked) if asked.split(' ').filter(|s| !s.is_empty()).all(|s| has_scope(&grant.scope, s)) => asked.split(' ').filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" "),
        Some(_) => return token_error(StatusCode::BAD_REQUEST, "invalid_scope", "scope exceeds the original grant"),
        None => grant.scope.clone(),
    };
    let audience = match (&grant.resource, form.get("resource")) {
        (Some(a), Some(b)) if a != b => return token_error(StatusCode::BAD_REQUEST, "invalid_target", "resource differs from the original grant"),
        (Some(a), _) => a.clone(),
        (None, Some(_)) => return token_error(StatusCode::BAD_REQUEST, "invalid_target", "the original grant named no resource"),
        (None, None) => client_id.to_string(),
    };
    let mut upstream_refresh = None;
    if p.cfg.upstream.revalidate {
        let Some(sealed) = &rec.upstream_refresh else { return end_family(app, p, &family, "upstream_refused", "nothing to revalidate the login with").await };
        let Some(up_token) = p.open(sealed) else { return end_family(app, p, &family, "upstream_refused", "the upstream refresh token could not be read").await };
        match app.upstreams.refresh(&p.cfg.upstream, &up_token, &grant.sub, now).await {
            Ok(r) => {
                if let Some(c) = r.claims {
                    grant.claims = Value::Object(user_claims(&c, &p.cfg.groups_claim));
                }
                upstream_refresh = r.refresh_token.as_deref().and_then(|t| p.seal(t));
            }
            Err(RefreshError::Refused(e)) => return end_family(app, p, &family, "upstream_refused", &format!("the upstream no longer accepts this login ({e})")).await,
            Err(RefreshError::Unavailable(e)) => {
                METRICS.refreshes.with_label_values(&["upstream_unavailable"]).inc();
                log::warn!("{}: refresh for sub={} deferred: {e}", p.cfg.key, grant.sub);
                return token_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "the upstream identity provider cannot be reached; retry later");
            }
        }
    }
    if !in_allowed_groups(client, &grant.claims) {
        return end_family(app, p, &family, "denied", "the user is in none of the client's allowed groups").await;
    }
    let new_token = random_token();
    match app.store.rotate_refresh(token, &new_token, &family, &grant, upstream_refresh.as_deref()).await {
        Ok(true) => {}
        Ok(false) => return end_family(app, p, &family, "reused", "the refresh token was already used").await,
        Err(e) => return server_error(p, &e),
    }
    let m = Mint { client_id, sub: &grant.sub, scope: &scope, claims: &grant.claims, auth_time: grant.auth_time, audience: &audience, nonce: None, family: Some(&family), sid: grant.sid.as_deref() };
    let (mut response, _) = match mint(app, p, &m, now).await {
        Ok(r) => r,
        Err(e) => return server_error(p, &e),
    };
    response["refresh_token"] = json!(new_token);
    METRICS.refreshes.with_label_values(&["ok"]).inc();
    METRICS.tokens.inc();
    log::info!("{}: refresh sub={} for client {}", p.cfg.key, grant.sub, client_id);
    json_response(StatusCode::OK, &response)
}

/// RFC 7009. Unknown tokens, and tokens of another client, are answered
/// 200 like any other so the endpoint reveals nothing.
async fn revoke(app: &App, p: &ProviderRt, headers: &HeaderMap, body: &str) -> Response {
    let form = match params(body) {
        Ok(f) => f,
        Err(e) => return token_error(StatusCode::BAD_REQUEST, "invalid_request", &e),
    };
    let client_id = match authenticate(app, p, headers, &form).await {
        Ok(c) => c.client_id,
        Err(r) => return r,
    };
    let Some(token) = form.get("token") else { return token_error(StatusCode::BAD_REQUEST, "invalid_request", "token is required") };
    let result = if let Ok(claims) = jwt::verify(p, token, jwt::Accept::Live("at+jwt")) {
        match claims.get("jti").and_then(Value::as_str) {
            Some(jti) if claims.get("client_id").and_then(Value::as_str) == Some(client_id.as_str()) => {
                METRICS.revocations.with_label_values(&["access_token"]).inc();
                app.store.revoke(&[jti.to_string()]).await
            }
            _ => Ok(()),
        }
    } else {
        match app.store.refresh_owner(token).await {
            Ok(Some((family, owner))) if owner == client_id => {
                METRICS.revocations.with_label_values(&["refresh_token"]).inc();
                log::info!("{}: client {} revoked a refresh family", p.cfg.key, client_id);
                match app.store.revoke_family(&family).await {
                    Ok(upstream) => {
                        if let Some(t) = upstream.as_deref().and_then(|s| p.open(s)) {
                            revoke_upstream(app, p, &t).await;
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    };
    match result {
        Ok(()) => json_response(StatusCode::OK, &json!({})),
        Err(e) => server_error(p, &e),
    }
}

/// Revoke the upstream refresh token a revoked family held (RFC 7009), so the
/// upstream's grant ends too. Best effort: the family is already revoked here.
async fn revoke_upstream(app: &App, p: &ProviderRt, token: &str) {
    match app.upstreams.revoke(&p.cfg.upstream, token).await {
        Ok(()) => {
            METRICS.revocations.with_label_values(&["upstream_refresh_token"]).inc();
            log::info!("{}: revoked the upstream refresh token", p.cfg.key);
        }
        Err(e) => log::warn!("{}: upstream refresh token not revoked: {e}", p.cfg.key),
    }
}

/// A page the user sees after logging out.
fn logged_out_page(cookies: &[String]) -> Response {
    let body = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Logged out</title></head><body><h1>Logged out</h1><p>You have been logged out.</p></body></html>";
    let mut r = respond(StatusCode::OK, "text/html; charset=utf-8", body);
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            r.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    r
}

/// OpenID RP-Initiated Logout 1.0. The browser's session ends; the user is
/// sent back to `post_logout_redirect_uri` only when an ID token we issued
/// names the client and the URI is registered for it, else shown a page.
async fn logout(app: &App, p: &ProviderRt, raw: &str, headers: &HeaderMap) -> Response {
    let refuse = |msg: &str| {
        METRICS.logouts.with_label_values(&["refused"]).inc();
        error_page(StatusCode::BAD_REQUEST, msg)
    };
    let q = match params(raw) {
        Ok(q) => q,
        Err(e) => return refuse(&e),
    };
    let hint = match q.get("id_token_hint").map(|t| jwt::verify(p, t, jwt::Accept::Hint)) {
        None => None,
        Some(Ok(c)) => Some(c),
        Some(Err(_)) => return refuse("The logout request carries an ID token this issuer did not sign."),
    };
    let hint_client = hint.as_ref().and_then(|c| c.get("azp").or_else(|| c.get("aud")).and_then(Value::as_str));
    if let (Some(asked), Some(h)) = (q.get("client_id"), hint_client)
        && asked != h
    {
        return refuse("The logout request names another client than its ID token.");
    }
    let target = match q.get("post_logout_redirect_uri") {
        None => None,
        Some(uri) => {
            let Some(client_id) = hint_client else { return refuse("A logout that returns to the application needs its id_token_hint.") };
            match app.client(p, client_id).await {
                Some(c) if c.client.post_logout_redirect_uris.iter().any(|u| u == uri) => Some(uri),
                _ => return refuse("The post_logout_redirect_uri is not registered for this client: add it, exactly, to its OIDCClient's postLogoutRedirectURIs."),
            }
        }
    };
    let mut upstream_hint = None;
    if let Some(sid) = cookie(headers, &session_cookie_name(p)) {
        let session = match app.store.session(sid, &p.cfg.key, now()).await {
            Ok(s) => s,
            Err(e) => {
                // Who to tell cannot be known; the cookie is still cleared.
                METRICS.backchannel_logouts.with_label_values(&["failed"]).inc();
                log::error!("{}: logout: the session could not be read, so no back-channel logout is sent: {e}", p.cfg.key);
                None
            }
        };
        if let Some(s) = &session {
            log::info!("{}: logout sub={}", p.cfg.key, s.sub);
            upstream_hint = s.upstream_logout.as_deref().and_then(|h| p.open(h));
        }
        if let Err(e) = app.store.delete_session(sid).await {
            log::error!("{}: {e}", p.cfg.key);
        }
        if let Some(s) = &session {
            crate::backchannel::notify(app, p, &s.sub, &public_sid(sid)).await;
        }
    }
    let mut cookies = vec![set_cookie(p, &session_cookie_name(p), "", 0)];
    // The upstream's session ends too: the browser goes there and comes back
    // to /logout/callback, which finishes with what this request asked for.
    if p.cfg.upstream.logout.is_some() {
        let upstream_url = match app.upstreams.discovery(&p.cfg.upstream).await {
            Ok(d) => upstream::logout_url(&d, &p.cfg.upstream, upstream_hint.as_deref(), &p.url("/logout/callback")),
            Err(e) => {
                log::warn!("{}: upstream logout skipped: {e}", p.cfg.key);
                None
            }
        };
        let back = LogoutReturn { uri: target.cloned(), state: q.get("state").cloned() };
        if let Some(url) = upstream_url
            && let Some(sealed) = serde_json::to_string(&back).ok().and_then(|b| p.seal(&b))
        {
            METRICS.logouts.with_label_values(&["upstream"]).inc();
            cookies.push(set_cookie(p, &logout_cookie_name(p), &sealed, LOGOUT_RETURN_SECS));
            return redirect(&url, &cookies);
        }
    }
    finish_logout(target.map(String::as_str), q.get("state").map(String::as_str), &cookies)
}

/// Where a logout that visits the upstream returns to: the application's
/// `post_logout_redirect_uri` (already checked) and its `state`.
#[derive(Serialize, Deserialize)]
struct LogoutReturn {
    uri: Option<String>,
    state: Option<String>,
}

fn finish_logout(uri: Option<&str>, state: Option<&str>, cookies: &[String]) -> Response {
    match uri {
        Some(uri) => {
            METRICS.logouts.with_label_values(&["redirected"]).inc();
            redirect(&match state {
                Some(s) => with_query(uri, &[("state", s)]),
                None => uri.to_string(),
            }, cookies)
        }
        None => {
            METRICS.logouts.with_label_values(&["ok"]).inc();
            logged_out_page(cookies)
        }
    }
}

/// Back from the upstream's logout: on to the application, as the logout
/// request asked. Without the cookie (expired, another browser) the user
/// gets the logged-out page.
fn logout_callback(p: &ProviderRt, headers: &HeaderMap) -> Response {
    let cookies = vec![set_cookie(p, &logout_cookie_name(p), "", 0)];
    let back: Option<LogoutReturn> = cookie(headers, &logout_cookie_name(p)).and_then(|c| p.open(c)).and_then(|b| serde_json::from_str(&b).ok());
    match back {
        Some(b) => finish_logout(b.uri.as_deref(), b.state.as_deref(), &cookies),
        None => finish_logout(None, None, &cookies),
    }
}

pub(crate) fn with_sub(claims: &Value, sub: &str) -> Value {
    let mut c = claims.clone();
    if let Value::Object(m) = &mut c {
        m.insert("sub".into(), json!(sub));
    }
    c
}

fn bearer_error(status: StatusCode, error: &str) -> Response {
    let mut r = json_response(status, &json!({ "error": error }));
    if let Ok(v) = HeaderValue::from_str(&format!("Bearer realm=\"portus\", error=\"{error}\"")) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

async fn userinfo(app: &App, p: &ProviderRt, headers: &HeaderMap, method: &Method, body: &str) -> Response {
    let header_token = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")));
    let form_token = if *method == Method::POST { params(body).ok().and_then(|f| f.get("access_token").cloned()) } else { None };
    let token = match (header_token, &form_token) {
        (Some(_), Some(_)) => return bearer_error(StatusCode::BAD_REQUEST, "invalid_request"),
        (Some(t), None) => t.trim().to_string(),
        (None, Some(t)) => t.clone(),
        (None, None) => {
            let mut r = respond(StatusCode::UNAUTHORIZED, "text/plain", "");
            r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer realm=\"portus\""));
            return r;
        }
    };
    let now = now();
    let Ok(claims) = jwt::verify(p, &token, jwt::Accept::Live("at+jwt")) else { return bearer_error(StatusCode::UNAUTHORIZED, "invalid_token") };
    let grant = match claims.get("jti").and_then(Value::as_str) {
        Some(j) => app.store.grant(j, now).await.ok().flatten(),
        None => None,
    };
    let Some(grant) = grant else {
        return bearer_error(StatusCode::UNAUTHORIZED, "invalid_token");
    };
    if grant.provider != p.cfg.key {
        return bearer_error(StatusCode::UNAUTHORIZED, "invalid_token");
    }
    if let Some(cnf) = claims.get("cnf") {
        let bound = cnf.get("x5t#S256").and_then(Value::as_str);
        if bound.is_none() || bound.map(str::to_string) != crate::certs::presented(headers).map(|c| c.thumbprint) {
            return bearer_error(StatusCode::UNAUTHORIZED, "invalid_token");
        }
    }
    if !grant.scope.split(' ').any(|s| s == "openid") {
        return bearer_error(StatusCode::FORBIDDEN, "insufficient_scope");
    }
    let mut out = scoped_claims(&grant.claims, &grant.scope);
    out.insert("sub".into(), grant.claims.get("sub").cloned().unwrap_or(Value::Null));
    let mut r = respond(StatusCode::OK, "application/json", Value::Object(out).to_string());
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Every request: find the provider, then the endpoint.
pub async fn handle(State(app): State<Arc<App>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).or(uri.authority().map(|a| a.as_str())).unwrap_or_default();
    let runtime = app.runtime.load();
    let Some((p, endpoint)) = runtime.route(host, uri.path()) else { return respond(StatusCode::NOT_FOUND, "text/plain", "not found") };
    let query = uri.query().unwrap_or_default();
    let form = || std::str::from_utf8(&body).unwrap_or_default().to_string();
    match (endpoint.as_str(), &method) {
        ("/.well-known/openid-configuration" | "/.well-known/oauth-authorization-server", &Method::GET) => discovery(&p),
        ("/keys", &Method::GET) => jwks(&p),
        ("/authorize", &Method::GET) => authorize(&app, &p, query, &headers).await,
        ("/authorize", &Method::POST) => authorize(&app, &p, &form(), &headers).await,
        ("/callback", &Method::GET) => callback(&app, &p, query, &headers).await,
        ("/token", &Method::POST) => token(&app, &p, &headers, &form()).await,
        ("/revoke", &Method::POST) => revoke(&app, &p, &headers, &form()).await,
        ("/consent", &Method::POST) => consent(&app, &p, &form(), &headers).await,
        ("/userinfo", &Method::GET | &Method::POST) => userinfo(&app, &p, &headers, &method, &form()).await,
        ("/logout", &Method::GET) => logout(&app, &p, query, &headers).await,
        ("/logout", &Method::POST) => logout(&app, &p, &form(), &headers).await,
        ("/logout/callback", &Method::GET) => logout_callback(&p, &headers),
        ("/.well-known/openid-configuration" | "/.well-known/oauth-authorization-server" | "/keys" | "/authorize" | "/callback" | "/token" | "/revoke" | "/consent" | "/userinfo" | "/logout" | "/logout/callback", _) => {
            respond(StatusCode::METHOD_NOT_ALLOWED, "text/plain", "method not allowed")
        }
        _ => respond(StatusCode::NOT_FOUND, "text/plain", "not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::provider;
    use axum::routing::{get, post};
    use axum::Router;
    use http_body_util::BodyExt;
    use portus_types::idp::{Client, IdpConfig};
    use tower::ServiceExt;

    const ISSUER: &str = "https://login.example.com";
    const REDIRECT: &str = "https://notes.example.com/cb";
    const MCP_REDIRECT: &str = "http://127.0.0.1:7777/cb";

    /// How the mock upstream answers a refresh.
    #[derive(Default)]
    struct MockCtl {
        /// Refuse refreshes (the user was removed upstream).
        refuse: bool,
        /// Answer refreshes with 503.
        down: bool,
        /// Claims for refreshed ID tokens instead of the login's.
        claims: Option<Value>,
        /// The upstream refresh tokens portus-idp sent back.
        seen: Vec<String>,
        /// Like WorkOS: the access token is a JWT for another audience
        /// carrying these claims (and `sub`, unless they name one).
        access_claims: Option<Value>,
        /// Tokens revoked at the upstream's revocation endpoint.
        revoked: Vec<String>,
        /// Answer refreshes this much later (to make racing refreshes overlap).
        delay: Option<std::time::Duration>,
    }

    /// An upstream OpenID provider on a real port. Its "code" is the claims
    /// it should put in the ID token, base64url JSON, so a test can log in as
    /// anyone; its refresh tokens are `rt<n>.<the same>`. Its token endpoint
    /// checks portus-idp's client credentials.
    async fn mock_upstream(ctl: Arc<std::sync::Mutex<MockCtl>>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Upstream fetches follow the rules for user-named URLs: plain http
        // only to a Service name, which the tests resolve to loopback.
        let base = format!("http://upstream.test.svc:{}", listener.local_addr().unwrap().port());
        let mut signer_cfg = provider(&base, "unused");
        signer_cfg.key = "upstream".into();
        let signer = Arc::new(ProviderRt::build(&signer_cfg).unwrap());
        let disc = json!({
            "issuer": base, "authorization_endpoint": format!("{base}/auth"), "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/keys"), "userinfo_endpoint": format!("{base}/userinfo"),
            "end_session_endpoint": format!("{base}/end-session"), "revocation_endpoint": format!("{base}/revoke"),
        });
        let jwks = signer.jwks_json.clone();
        let (s2, b2) = (signer.clone(), base.clone());
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(move || { let d = disc.clone(); async move { axum::Json(d) } }))
            .route("/keys", get(move || { let j = jwks.clone(); async move { ([(header::CONTENT_TYPE, "application/json")], j) } }))
            .route("/userinfo", get(|| async { axum::Json(json!({ "sub": "alice", "phone_number": "+1 555 0100" })) }))
            .route("/revoke", post({
                let ctl = ctl.clone();
                move |headers: HeaderMap, body: String| {
                    let ctl = ctl.clone();
                    async move {
                        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                        if auth != format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("up-client:up-secret")) {
                            return StatusCode::UNAUTHORIZED;
                        }
                        let form = params(&body).unwrap();
                        assert_eq!(form.get("token_type_hint").map(String::as_str), Some("refresh_token"));
                        ctl.lock().unwrap().revoked.push(form["token"].clone());
                        StatusCode::OK
                    }
                }
            }))
            // Tests get ID-JAGs signed by the upstream here: the body is the claims.
            .route("/sign-jag", post({
                let signer = signer.clone();
                move |body: String| {
                    let signer = signer.clone();
                    async move { jwt::sign(&signer, "oauth-id-jag+jwt", &serde_json::from_str(&body).unwrap(), now()).unwrap() }
                }
            }))
            .route("/client.json", get({
                let doc = json!({ "client_id": format!("{}/client.json", loopback(&base)), "client_name": "Mock <MCP>", "redirect_uris": [MCP_REDIRECT] });
                move || { let d = doc.clone(); async move { axum::Json(d) } }
            }))
            .route(
                "/token",
                post(move |headers: HeaderMap, body: String| {
                    let (signer, base, ctl) = (s2.clone(), b2.clone(), ctl.clone());
                    async move {
                        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                        if auth != format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("up-client:up-secret")) {
                            return (StatusCode::UNAUTHORIZED, axum::Json(json!({ "error": "invalid_client" })));
                        }
                        let form = params(&body).unwrap();
                        let decode = |b: &str| -> Value { serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b).unwrap()).unwrap() };
                        let (mut claims, generation) = if form["grant_type"] == "refresh_token" {
                            let delay = ctl.lock().unwrap().delay;
                            if let Some(d) = delay {
                                tokio::time::sleep(d).await;
                            }
                            let mut c = ctl.lock().unwrap();
                            c.seen.push(form["refresh_token"].clone());
                            if c.down {
                                return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(json!({ "error": "temporarily_unavailable" })));
                            }
                            if c.refuse {
                                return (StatusCode::BAD_REQUEST, axum::Json(json!({ "error": "invalid_grant" })));
                            }
                            let (n, b) = form["refresh_token"].strip_prefix("rt").unwrap().split_once('.').unwrap();
                            let mut claims = c.claims.clone().unwrap_or_else(|| decode(b));
                            claims.as_object_mut().unwrap().remove("nonce");
                            (claims, n.parse::<u32>().unwrap() + 1)
                        } else {
                            assert!(form.contains_key("code_verifier"), "portus-idp uses PKCE upstream");
                            (decode(&form["code"]), 1)
                        };
                        let rt = format!("rt{generation}.{}", upstream_code(json!({ "sub": claims["sub"], "groups": claims["groups"] })));
                        claims["iss"] = json!(base);
                        claims["aud"] = json!("up-client");
                        claims["exp"] = json!(now() + 300);
                        claims["iat"] = json!(now());
                        let id_token = jwt::sign(&signer, "JWT", &claims, now()).unwrap();
                        let access_token = match ctl.lock().unwrap().access_claims.clone() {
                            Some(extra) => {
                                let mut at = json!({ "iss": base, "sub": claims["sub"], "aud": "environment-client", "exp": now() + 300, "iat": now() });
                                for (k, v) in extra.as_object().unwrap() {
                                    at[k] = v.clone();
                                }
                                jwt::sign(&signer, "JWT", &at, now()).unwrap()
                            }
                            None => "up-at".to_string(),
                        };
                        (StatusCode::OK, axum::Json(json!({ "id_token": id_token, "access_token": access_token, "token_type": "Bearer", "refresh_token": rt })))
                    }
                }),
            );
        tokio::spawn(axum::serve(listener, router).into_future());
        base
    }

    struct Harness {
        app: Arc<App>,
        router: Router,
        upstream: String,
        ctl: Arc<std::sync::Mutex<MockCtl>>,
    }

    impl Harness {
        async fn new(edit: impl FnOnce(&mut portus_types::idp::Provider)) -> Self {
            Self::with_store(Box::new(crate::store::Sqlite::memory().unwrap()), edit).await
        }

        async fn with_store(store: Box<dyn Store>, edit: impl FnOnce(&mut portus_types::idp::Provider)) -> Self {
            let ctl = Arc::new(std::sync::Mutex::new(MockCtl::default()));
            let upstream = mock_upstream(ctl.clone()).await;
            let mut p = provider(ISSUER, &upstream);
            p.clients.push(Client {
                client_id: "cli.public".into(),
                secret_sha256: None,
                redirect_uris: vec!["http://127.0.0.1:9999/cb".into()],
                allowed_groups: Vec::new(),
                require_pkce: true,
                post_logout_redirect_uris: Vec::new(),
                exchange_agents: Vec::new(),
                backchannel_logout_uri: None,
            });
            edit(&mut p);
            let workloads = crate::workload::Workloads::Fixed(
                [("sa-helper", "apps/helper"), ("sa-second", "apps/second"), ("sa-stranger", "apps/stranger"), ("sa-shared", "apps/shared")]
                    .into_iter()
                    .map(|(t, sa)| (t.to_string(), crate::workload::Workload { id: sa.into(), pod: Some(format!("{t}-pod")), client_cert: None }))
                    .collect(),
            );
            let mut app = App::new(store, Upstreams::new(None).unwrap(), workloads, backchannel());
            app.cimd = crate::cimd::Fetcher::allowing_private();
            let app = Arc::new(app);
            app.runtime.store(Arc::new(Runtime::build(&IdpConfig { providers: vec![p] })));
            let router = Router::new().fallback(handle).with_state(app.clone());
            Self { app, router, upstream, ctl }
        }

        /// Another replica: same configuration and upstream, its own store.
        fn replica(&self, store: Box<dyn Store>) -> Self {
            let app = Arc::new(App::new(store, Upstreams::new(None).unwrap(), crate::workload::Workloads::Off, backchannel()));
            app.runtime.store(self.app.runtime.load_full());
            let router = Router::new().fallback(handle).with_state(app.clone());
            Self { app, router, upstream: self.upstream.clone(), ctl: self.ctl.clone() }
        }

        async fn send(&self, method: Method, path_and_query: &str, headers: &[(&str, String)], body: &str) -> (StatusCode, HeaderMap, String) {
            let mut req = axum::http::Request::builder().method(method).uri(path_and_query).header(header::HOST, "login.example.com");
            for (k, v) in headers {
                req = req.header(*k, v);
            }
            let resp = self.router.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
            let (parts, body) = resp.into_parts();
            (parts.status, parts.headers, String::from_utf8(body.collect().await.unwrap().to_bytes().to_vec()).unwrap())
        }

        async fn get(&self, path_and_query: &str, cookies: &str) -> (StatusCode, HeaderMap, String) {
            let headers = if cookies.is_empty() { vec![] } else { vec![("cookie", cookies.to_string())] };
            self.send(Method::GET, path_and_query, &headers, "").await
        }
    }

    /// The mock upstream by address, for what reaches it without portus-idp's
    /// upstream client: a metadata document URL, the test itself.
    fn loopback(upstream: &str) -> String {
        upstream.replace("upstream.test.svc", "127.0.0.1")
    }

    fn location(h: &HeaderMap) -> String {
        h.get(header::LOCATION).unwrap().to_str().unwrap().to_string()
    }

    fn query_of(url: &str) -> HashMap<String, String> {
        serde_urlencoded::from_str(url.split_once('?').map(|(_, q)| q).unwrap_or_default()).unwrap()
    }

    /// `name=value` of every Set-Cookie with a value.
    fn cookies(h: &HeaderMap) -> String {
        h.get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()?.split(';').next()).filter(|kv| !kv.ends_with('=')).collect::<Vec<_>>().join("; ")
    }

    fn upstream_code(claims: Value) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string())
    }

    fn authorize_path(extra: &str) -> String {
        format!("/authorize?client_id=notes.notes&redirect_uri={}&response_type=code&scope=openid%20email%20profile%20groups&state=xyz&nonce=n-1{extra}", form_encode(REDIRECT))
    }

    fn form_encode(s: &str) -> String {
        crate::upstream::form_encode(s)
    }

    /// Log in through the upstream as `claims`; returns the client redirect
    /// and the browser's cookies after it.
    async fn login(h: &Harness, authorize: &str, claims: Value) -> (String, String) {
        let (status, headers, _) = h.get(authorize, "").await;
        assert_eq!(status, StatusCode::FOUND);
        let up = location(&headers);
        assert!(up.starts_with(&format!("{}/auth?", h.upstream)), "{up}");
        let q = query_of(&up);
        assert_eq!(q["redirect_uri"], format!("{ISSUER}/callback"));
        let mut claims = claims;
        claims["nonce"] = json!(q["nonce"]);
        let binding = cookies(&headers);
        let (status, headers, body) = h.get(&format!("/callback?state={}&code={}", q["state"], upstream_code(claims)), &binding).await;
        assert_eq!(status, StatusCode::FOUND, "{body}");
        (location(&headers), cookies(&headers))
    }

    async fn exchange(h: &Harness, code: &str, extra: &str) -> (StatusCode, Value) {
        let basic = base64::engine::general_purpose::STANDARD.encode("notes.notes:s3cret");
        let body = format!("grant_type=authorization_code&code={code}&redirect_uri={}{extra}", form_encode(REDIRECT));
        let (status, headers, body) = h
            .send(Method::POST, "/token", &[("authorization", format!("Basic {basic}")), ("content-type", "application/x-www-form-urlencoded".into())], &body)
            .await;
        if status == StatusCode::OK {
            assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
        }
        (status, serde_json::from_str(&body).unwrap())
    }

    fn alice() -> Value {
        json!({ "sub": "alice", "email": "alice@example.com", "email_verified": true, "name": "Alice", "groups": ["notes-users", "staff"], "secret_claim": "x" })
    }

    #[tokio::test]
    async fn a_login_through_the_upstream_yields_verifiable_tokens_and_userinfo() {
        let h = Harness::new(|_| {}).await;
        let (back, _) = login(&h, &authorize_path(""), alice()).await;
        assert!(back.starts_with(REDIRECT), "{back}");
        let q = query_of(&back);
        assert_eq!((q["state"].as_str(), q["iss"].as_str()), ("xyz", ISSUER), "RFC 9207 iss in the response");

        let (status, tokens) = exchange(&h, &q["code"], "").await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        let p = h.app.runtime.load().providers[0].clone();
        let id = jwt::verify(&p, tokens["id_token"].as_str().unwrap(), jwt::Accept::Live("JWT")).unwrap();
        assert_eq!((id["sub"].as_str(), id["aud"].as_str(), id["nonce"].as_str()), (Some("alice"), Some("notes.notes"), Some("n-1")));
        assert_eq!(id["email"], "alice@example.com");
        assert_eq!(id["groups"], json!(["notes-users", "staff"]), "groups scope releases groups");
        assert!(id.get("secret_claim").is_none(), "only standard claims pass through");
        assert!(id.get("phone_number").is_none(), "no phone scope");
        let access = tokens["access_token"].as_str().unwrap();
        let at = jwt::verify(&p, access, jwt::Accept::Live("at+jwt")).unwrap();
        assert_eq!((at["aud"].as_str(), at["client_id"].as_str()), (Some("notes.notes"), Some("notes.notes")));

        let (status, _, body) = h.send(Method::GET, "/userinfo", &[("authorization", format!("Bearer {access}"))], "").await;
        assert_eq!(status, StatusCode::OK);
        let info: Value = serde_json::from_str(&body).unwrap();
        assert_eq!((info["sub"].as_str(), info["email"].as_str(), info["name"].as_str()), (Some("alice"), Some("alice@example.com"), Some("Alice")));
        let (status, _, body) = h.send(Method::POST, "/userinfo", &[("content-type", "application/x-www-form-urlencoded".into())], &format!("access_token={access}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn a_session_skips_the_upstream_and_prompt_none_needs_one() {
        let h = Harness::new(|_| {}).await;
        let (status, headers, _) = h.get(&authorize_path("&prompt=none"), "").await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(query_of(&location(&headers))["error"], "login_required");

        let (_, session) = login(&h, &authorize_path(""), alice()).await;
        let (_, headers, _) = h.get(&authorize_path("&prompt=none"), &session).await;
        assert!(query_of(&location(&headers)).contains_key("code"), "a live session answers without the upstream");
        let (_, headers, _) = h.get(&authorize_path(""), &session).await;
        assert!(location(&headers).starts_with(REDIRECT));
    }

    #[tokio::test]
    async fn prompt_login_and_max_age_force_a_fresh_upstream_login() {
        let h = Harness::new(|_| {}).await;
        let (_, session) = login(&h, &authorize_path(""), alice()).await;
        for extra in ["&prompt=login", "&max_age=0"] {
            let (_, headers, _) = h.get(&authorize_path(extra), &session).await;
            let up = location(&headers);
            assert!(up.starts_with(&h.upstream), "{extra}: {up}");
            assert_eq!(query_of(&up).get("prompt").map(String::as_str), Some("login"), "{extra}");
        }
        let (_, headers, _) = h.get(&authorize_path("&max_age=10000"), &session).await;
        assert!(location(&headers).starts_with(REDIRECT), "a recent login satisfies max_age");
        let (_, headers, _) = h.get(&authorize_path("&prompt=none&max_age=0"), &session).await;
        assert_eq!(query_of(&location(&headers))["error"], "login_required");
    }

    #[tokio::test]
    async fn a_replayed_code_is_refused_and_revokes_the_tokens_it_produced() {
        let h = Harness::new(|_| {}).await;
        let (back, _) = login(&h, &authorize_path(""), alice()).await;
        let code = query_of(&back)["code"].clone();
        let (_, tokens) = exchange(&h, &code, "").await;
        let access = tokens["access_token"].as_str().unwrap().to_string();
        let (status, err) = exchange(&h, &code, "").await;
        assert_eq!((status, err["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));
        let (status, _, _) = h.send(Method::GET, "/userinfo", &[("authorization", format!("Bearer {access}"))], "").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "revoked");
    }

    #[tokio::test]
    async fn the_token_endpoint_checks_the_client_its_redirect_uri_and_pkce() {
        let h = Harness::new(|_| {}).await;
        let (back, _) = login(&h, &authorize_path(""), alice()).await;
        let code = query_of(&back)["code"].clone();
        // Wrong secret.
        let bad = base64::engine::general_purpose::STANDARD.encode("notes.notes:nope");
        let (status, headers, _) = h.send(Method::POST, "/token", &[("authorization", format!("Basic {bad}"))], &format!("grant_type=authorization_code&code={code}")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(headers.contains_key(header::WWW_AUTHENTICATE));
        // client_secret_post works, a different redirect_uri does not.
        let body = format!("grant_type=authorization_code&code={code}&client_id=notes.notes&client_secret=s3cret&redirect_uri=https%3A%2F%2Fevil.example.com%2Fcb");
        let (_, _, body) = h.send(Method::POST, "/token", &[], &body).await;
        assert!(body.contains("invalid_grant"), "{body}");

        // PKCE: the verifier must match the challenge.
        let verifier = random_token();
        let (back, _) = login(&h, &authorize_path(&format!("&code_challenge={}&code_challenge_method=S256", s256(&verifier))), alice()).await;
        let code = query_of(&back)["code"].clone();
        let (status, _) = exchange(&h, &code, "&code_verifier=wrong-verifier-wrong-verifier-wrong-verifier").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (back, _) = login(&h, &authorize_path(&format!("&code_challenge={}&code_challenge_method=S256", s256(&verifier))), alice()).await;
        let (status, _) = exchange(&h, &query_of(&back)["code"], &format!("&code_verifier={verifier}")).await;
        assert_eq!(status, StatusCode::OK);
        // A verifier with no challenge is a downgrade.
        let (back, _) = login(&h, &authorize_path(""), alice()).await;
        let (status, _) = exchange(&h, &query_of(&back)["code"], &format!("&code_verifier={verifier}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn untrusted_redirect_uris_get_a_page_and_bad_requests_go_back_to_the_client() {
        let h = Harness::new(|_| {}).await;
        let (status, headers, body) = h.get(&authorize_path("").replace("notes.example.com", "evil.example.com"), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!headers.contains_key(header::LOCATION), "never redirect to an unregistered URI");
        assert!(body.contains("not registered"));
        let (status, _, _) = h.get("/authorize?client_id=nobody&redirect_uri=https%3A%2F%2Fx&response_type=code", "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let errors = [
            (authorize_path("").replace("&response_type=code", ""), "invalid_request"),
            (authorize_path("").replace("response_type=code", "response_type=token"), "unsupported_response_type"),
            (authorize_path("&request=eyJ"), "request_not_supported"),
            (authorize_path("&code_challenge=abc&code_challenge_method=plain"), "invalid_request"),
            (authorize_path("&prompt=none%20login"), "invalid_request"),
        ];
        for (path, want) in errors {
            let (status, headers, body) = h.get(&path, "").await;
            assert_eq!(status, StatusCode::FOUND, "{path}: {body}");
            let q = query_of(&location(&headers));
            assert_eq!(q["error"], want, "{path}");
            assert_eq!(q["iss"], ISSUER);
        }
        // A repeated parameter makes the request untrustworthy: a page.
        let (status, headers, _) = h.get(&authorize_path("&state=again"), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!headers.contains_key(header::LOCATION));
        // Unknown parameters are ignored.
        let (status, headers, _) = h.get(&authorize_path("&display=page&ui_locales=fr&acr_values=x&claims_locales=de&unknown=1"), "").await;
        assert_eq!(status, StatusCode::FOUND);
        assert!(location(&headers).starts_with(&h.upstream));
    }

    #[tokio::test]
    async fn login_refusals_a_misconfigured_client_causes_name_the_setting() {
        let h = Harness::new(|p| p.clients[0].allowed_groups = vec!["admins".into()]).await;
        let page = |msg: &str| format!("<p>{}</p>", html_escape(msg));
        let (_, _, body) = h.get("/authorize?client_id=nobody&redirect_uri=https%3A%2F%2Fx&response_type=code", "").await;
        assert!(body.contains(&page("The client is not registered with this issuer: client_id must be <namespace>.<name> of an OIDCClient whose identityProviderRef names this IdentityProvider (its Secret's client_id key), or a metadata document URL on a host in the IdentityProvider's clientIDMetadataDocuments.allowedHosts.")), "{body}");
        let (_, _, body) = h.get(&authorize_path("").replace("notes.example.com", "evil.example.com"), "").await;
        assert!(body.contains(&page("The redirect_uri is not registered for this client: add it, exactly, to its OIDCClient's redirectURIs.")), "{body}");
        let (_, headers, _) = h.get("/authorize?client_id=cli.public&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&response_type=code&scope=openid", "").await;
        assert_eq!(query_of(&location(&headers))["error_description"], "this client must use PKCE (S256): send code_challenge, or set requirePKCE: false on its OIDCClient (Confidential clients only)");
        let (back, _) = login(&h, &authorize_path(""), alice()).await;
        assert_eq!(query_of(&back)["error_description"], "you are not in a group allowed to use this application (its OIDCClient's allowedGroups)");
        let h = Harness::new(|_| {}).await;
        let (back, session) = login(&h, &authorize_path(""), alice()).await;
        let (_, tokens) = exchange(&h, &query_of(&back)["code"], "").await;
        let hint = tokens["id_token"].as_str().unwrap();
        let (_, _, body) = h.get(&format!("/logout?id_token_hint={hint}&post_logout_redirect_uri={}", form_encode("https://evil.example.com/bye")), &session).await;
        assert!(body.contains(&page("The post_logout_redirect_uri is not registered for this client: add it, exactly, to its OIDCClient's postLogoutRedirectURIs.")), "{body}");
    }

    #[tokio::test]
    async fn a_public_client_must_use_pkce_and_authenticates_with_nothing_else() {
        let h = Harness::new(|_| {}).await;
        let path = "/authorize?client_id=cli.public&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&response_type=code&scope=openid";
        let (_, headers, _) = h.get(path, "").await;
        assert_eq!(query_of(&location(&headers))["error"], "invalid_request");
        let verifier = random_token();
        let (back, _) = login(&h, &format!("{path}&code_challenge={}&code_challenge_method=S256", s256(&verifier)), alice()).await;
        let body = format!("grant_type=authorization_code&code={}&client_id=cli.public&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&code_verifier={verifier}", query_of(&back)["code"]);
        let (status, _, body) = h.send(Method::POST, "/token", &[], &body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn allowed_groups_keep_out_users_in_none_of_them() {
        let h = Harness::new(|p| p.clients[0].allowed_groups = vec!["admins".into()]).await;
        let (back, _) = login(&h, &authorize_path(""), alice()).await;
        assert_eq!(query_of(&back)["error"], "access_denied");
        let h = Harness::new(|p| p.clients[0].allowed_groups = vec!["staff".into()]).await;
        let (back, _) = login(&h, &authorize_path(""), alice()).await;
        assert!(query_of(&back).contains_key("code"));
    }

    #[tokio::test]
    async fn a_callback_in_another_browser_or_replayed_is_refused() {
        let h = Harness::new(|_| {}).await;
        let (_, headers, _) = h.get(&authorize_path(""), "").await;
        let q = query_of(&location(&headers));
        let code = upstream_code(json!({ "sub": "mallory", "nonce": q["nonce"] }));
        let (status, _, body) = h.get(&format!("/callback?state={}&code={code}", q["state"]), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "no binding cookie: {body}");
        let (status, _, _) = h.get(&format!("/callback?state={}&code={code}", q["state"]), &cookies(&headers)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "the state was used up by the first attempt");
    }

    #[tokio::test]
    async fn an_upstream_id_token_with_the_wrong_nonce_is_refused() {
        let h = Harness::new(|_| {}).await;
        let (_, headers, _) = h.get(&authorize_path(""), "").await;
        let q = query_of(&location(&headers));
        let code = upstream_code(json!({ "sub": "alice", "nonce": "not-the-nonce" }));
        let (status, headers, _) = h.get(&format!("/callback?state={}&code={code}", q["state"]), &cookies(&headers)).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(query_of(&location(&headers))["error"], "server_error");
    }

    #[tokio::test]
    async fn discovery_and_keys_describe_exactly_what_is_supported() {
        let h = Harness::new(|_| {}).await;
        let (status, _, body) = h.get("/.well-known/openid-configuration", "").await;
        assert_eq!(status, StatusCode::OK);
        let d: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(d["issuer"], ISSUER);
        assert_eq!(d["token_endpoint"], format!("{ISSUER}/token"));
        assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(d["response_types_supported"], json!(["code"]));
        assert_eq!(d["grant_types_supported"], json!(["authorization_code", "refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange", "urn:ietf:params:oauth:grant-type:jwt-bearer"]));
        assert_eq!(d["tls_client_certificate_bound_access_tokens"], true);
        assert_eq!(d["token_endpoint_auth_methods_supported"], json!(["client_secret_basic", "client_secret_post", "none", "tls_client_auth"]));
        assert_eq!((d["revocation_endpoint"].as_str(), d["end_session_endpoint"].as_str()), (Some("https://login.example.com/revoke"), Some("https://login.example.com/logout")));
        assert!(d["scopes_supported"].as_array().unwrap().contains(&json!("offline_access")));
        let (_, _, keys) = h.get("/keys", "").await;
        assert!(serde_json::from_str::<serde_json::Value>(&keys).unwrap()["keys"].as_array().is_some_and(|k| !k.is_empty()), "{keys}");
        let (status, _, _) = h.send(Method::POST, "/keys", &[], "").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let (status, _, _) = h.get("/nothing", "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // ---- Refresh tokens, revocation, logout ----

    fn offline_path() -> String {
        authorize_path("").replace("groups&state", "groups%20offline_access&state")
    }

    async fn post_form(h: &Harness, path: &str, basic: Option<&str>, body: &str) -> (StatusCode, HeaderMap, String) {
        let mut headers = vec![("content-type", "application/x-www-form-urlencoded".to_string())];
        if let Some(b) = basic {
            headers.push(("authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(b))));
        }
        h.send(Method::POST, path, &headers, body).await
    }

    async fn refresh(h: &Harness, token: &str, extra: &str) -> (StatusCode, Value) {
        let (status, _, body) = post_form(h, "/token", Some("notes.notes:s3cret"), &format!("grant_type=refresh_token&refresh_token={token}{extra}")).await;
        (status, serde_json::from_str(&body).unwrap())
    }

    /// Log in with offline_access: the token response.
    async fn offline_tokens(h: &Harness, claims: Value) -> Value {
        let (back, _) = login(h, &offline_path(), claims).await;
        let (status, tokens) = exchange(h, &query_of(&back)["code"], "").await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        tokens
    }

    fn rt(v: &Value) -> String {
        v["refresh_token"].as_str().unwrap().to_string()
    }

    async fn userinfo_status(h: &Harness, access: &Value) -> StatusCode {
        h.send(Method::GET, "/userinfo", &[("authorization", format!("Bearer {}", access.as_str().unwrap()))], "").await.0
    }

    #[tokio::test]
    async fn a_refresh_token_comes_only_with_offline_access_and_rotates_keeping_the_id_token_s_identity() {
        let h = Harness::new(|_| {}).await;
        let (back, _) = login(&h, &authorize_path(""), alice()).await;
        let (_, plain) = exchange(&h, &query_of(&back)["code"], "").await;
        assert!(plain.get("refresh_token").is_none(), "no offline_access, no refresh token");

        let first = offline_tokens(&h, alice()).await;
        let p = h.app.runtime.load().providers[0].clone();
        let id1 = jwt::verify(&p, first["id_token"].as_str().unwrap(), jwt::Accept::Live("JWT")).unwrap();
        let (status, second) = refresh(&h, &rt(&first), "&scope=openid%20email%20offline_access").await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_ne!(rt(&second), rt(&first), "rotated");
        assert_eq!(second["scope"], "openid email offline_access");
        let id2 = jwt::verify(&p, second["id_token"].as_str().unwrap(), jwt::Accept::Live("JWT")).unwrap();
        for k in ["iss", "sub", "aud", "azp", "auth_time"] {
            assert_eq!(id1[k], id2[k], "{k} is kept across a refresh");
        }
        assert!(id2.get("nonce").is_none(), "a refreshed ID token carries no nonce");
        assert!(id2.get("name").is_none(), "the narrower scope releases less");
        assert_eq!(userinfo_status(&h, &second["access_token"]).await, StatusCode::OK);
        assert_eq!(h.ctl.lock().unwrap().seen.len(), 1, "the refresh asked the upstream");
        let (status, third) = refresh(&h, &rt(&second), "").await;
        assert_eq!(status, StatusCode::OK, "{third}");
        let seen = h.ctl.lock().unwrap().seen.clone();
        assert!(seen[0].starts_with("rt1.") && seen[1].starts_with("rt2."), "the upstream's rotated token is the one sent next: {seen:?}");
        let (status, err) = refresh(&h, &rt(&third), "&scope=openid%20phone").await;
        assert_eq!((status, err["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_scope")), "never wider than the grant");
    }

    /// R-2: replicas share the store, so they also share the family lock.
    /// The upstream sees its token once; the loser presented a spent token,
    /// which can't be told from theft, so the family ends, winner's new
    /// token included.
    #[tokio::test]
    #[ignore = "needs Postgres: set IDP_TEST_POSTGRES_URL"]
    async fn two_replicas_refreshing_one_family_at_once_ask_the_upstream_once() {
        let mut db = crate::store::postgres::tests::shared(2).await;
        let a = Harness::with_store(Box::new(db.stores.remove(0)), |_| {}).await;
        let b = a.replica(Box::new(db.stores.remove(0)));
        let tokens = offline_tokens(&a, alice()).await;
        a.ctl.lock().unwrap().delay = Some(std::time::Duration::from_millis(500));
        let body = format!("grant_type=refresh_token&refresh_token={}", rt(&tokens));
        let (ra, rb) = tokio::join!(post_form(&a, "/token", Some("notes.notes:s3cret"), &body), post_form(&b, "/token", Some("notes.notes:s3cret"), &body));
        let calls = a.ctl.lock().unwrap().seen.len();
        let mut outcomes: Vec<(StatusCode, Value)> = [ra, rb].into_iter().map(|(status, _, body)| (status, serde_json::from_str(&body).unwrap())).collect();
        outcomes.sort_by_key(|o| o.0);
        let (winner, loser) = (&outcomes[0], &outcomes[1]);
        let (status, after) = refresh(&a, &rt(&winner.1), "").await;
        println!("upstream refresh calls: {calls}; winner: {}; loser: {} {}; winner's new refresh token: {status} {}", winner.0, loser.0, loser.1["error"], after["error"]);
        assert_eq!(calls, 1, "the upstream saw its refresh token once");
        assert_eq!(winner.0, StatusCode::OK, "{outcomes:?}");
        assert_eq!((loser.0, loser.1["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "{outcomes:?}");
        assert_eq!((status, after["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "the winner's new token went with the family");
    }

    /// A replay that lands after the first exchange used the code but before
    /// it recorded the tokens it made: those tokens are revoked all the same.
    #[tokio::test]
    #[ignore = "needs Postgres: set IDP_TEST_POSTGRES_URL"]
    async fn a_code_replayed_during_its_first_exchange_revokes_what_that_exchange_made() {
        let mut db = crate::store::postgres::tests::shared(1).await;
        let (blocker, rows) = (db.client().await, db.client().await);
        let h = Harness::with_store(Box::new(db.stores.remove(0)), |_| {}).await;
        let (back, _) = login(&h, &offline_path(), alice()).await;
        let code = query_of(&back)["code"].clone();
        // The first exchange's access-token insert waits on this lock, after
        // it used the code and before it records what it made.
        blocker.batch_execute("BEGIN; LOCK TABLE grants IN EXCLUSIVE MODE").await.unwrap();
        let count = |sql: &'static str| {
            let rows = &rows;
            async move { rows.query_one(sql, &[]).await.unwrap().get::<_, i64>(0) }
        };
        let wait_for = |sql: &'static str| async move {
            for _ in 0..100 {
                if count(sql).await > 0 {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            panic!("timed out waiting for: {sql}");
        };
        let ((first, _), (replay, _)) = tokio::join!(exchange(&h, &code, ""), async {
            wait_for("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%INSERT INTO grants%'").await;
            let replay = exchange(&h, &code, "");
            let release = async {
                wait_for("SELECT count(*) FROM codes WHERE replayed").await;
                blocker.batch_execute("COMMIT").await.unwrap();
            };
            tokio::join!(replay, release).0
        });
        let live_grants = count("SELECT count(*) FROM grants WHERE NOT revoked").await;
        let live_families = count("SELECT count(*) FROM families WHERE NOT revoked").await;
        println!("first exchange: {first}; replay: {replay}; live access tokens: {live_grants}; live refresh families: {live_families}");
        assert_eq!(first, StatusCode::BAD_REQUEST, "the first exchange learns of the replay");
        assert_eq!(replay, StatusCode::BAD_REQUEST);
        assert_eq!((live_grants, live_families), (0, 0), "what the first exchange made is revoked");
    }

    /// A refresh that cannot get a lock connection within the pool's bound
    /// is told to retry, and its refresh token is not used up.
    #[tokio::test]
    #[ignore = "needs Postgres: set IDP_TEST_POSTGRES_URL"]
    async fn a_refresh_that_cannot_get_a_lock_in_time_is_told_to_retry() {
        let mut db = crate::store::postgres::tests::shared(1).await;
        let h = Harness::with_store(Box::new(db.stores.remove(0)), |_| {}).await;
        let tokens = offline_tokens(&h, alice()).await;
        let mut held = Vec::new();
        for i in 0..crate::store::postgres::LOCK_POOL_SIZE {
            held.push(h.app.store.lock_family(&format!("other{i}")).await.unwrap());
        }
        let body = format!("grant_type=refresh_token&refresh_token={}", rt(&tokens));
        let (status, headers, body) = post_form(&h, "/token", Some("notes.notes:s3cret"), &body).await;
        println!("lock pool full: {status} retry-after={:?} {body}", headers.get(header::RETRY_AFTER));
        let err: Value = serde_json::from_str(&body).unwrap();
        assert_eq!((status, err["error"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("temporarily_unavailable")));
        assert_eq!(headers.get(header::RETRY_AFTER).map(|v| v.to_str().unwrap()), Some("1"));
        drop(held);
        let (status, again) = refresh(&h, &rt(&tokens), "").await;
        println!("after the locks are released: {status}");
        assert_eq!(status, StatusCode::OK, "the retry works: {again}");
    }

    /// 40 refreshes at once on one replica (20 families, two each) with a
    /// slow upstream: a refresh holding its family's lock never waits on the
    /// same pool for a statement, so none starves, and readiness still
    /// answers.
    #[tokio::test]
    #[ignore = "needs Postgres: set IDP_TEST_POSTGRES_URL"]
    async fn forty_refreshes_at_once_on_one_replica_neither_starve_nor_block_readiness() {
        let mut db = crate::store::postgres::tests::shared(1).await;
        let h = Harness::with_store(Box::new(db.stores.remove(0)), |_| {}).await;
        let mut tokens = Vec::new();
        for _ in 0..20 {
            tokens.push(rt(&offline_tokens(&h, alice()).await));
        }
        h.ctl.lock().unwrap().delay = Some(std::time::Duration::from_millis(200));
        let storm = futures::future::join_all(tokens.iter().flat_map(|t| [t, t]).map(|t| refresh(&h, t, "")));
        let ping = async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            h.app.store.ping().await
        };
        let started = std::time::Instant::now();
        let (results, ping) = tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(storm, ping) }).await.expect("done within 30 s");
        let statuses: Vec<u16> = results.iter().map(|(s, _)| s.as_u16()).collect();
        println!("40 refreshes in {:?}; statuses: {statuses:?}; ping mid-storm: {ping:?}", started.elapsed());
        assert!(ping.is_ok(), "readiness answers mid-storm: {ping:?}");
        for (family, pair) in results.chunks(2).enumerate() {
            let won = pair.iter().filter(|(s, _)| *s == StatusCode::OK).count();
            let lost = pair.iter().filter(|(s, v)| *s == StatusCode::BAD_REQUEST && v["error"] == "invalid_grant").count();
            assert_eq!((won, lost), (1, 1), "family {family}: {pair:?}");
        }
    }

    #[tokio::test]
    async fn a_reused_refresh_token_revokes_its_whole_family() {
        let h = Harness::new(|_| {}).await;
        let first = offline_tokens(&h, alice()).await;
        let (_, second) = refresh(&h, &rt(&first), "").await;
        let (status, err) = refresh(&h, &rt(&first), "").await;
        assert_eq!((status, err["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));
        let (status, _) = refresh(&h, &rt(&second), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "the family is gone, the thief's copy and the owner's alike");
        assert_eq!(userinfo_status(&h, &second["access_token"]).await, StatusCode::UNAUTHORIZED, "and the access tokens it produced");
        assert_eq!(userinfo_status(&h, &first["access_token"]).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_replayed_code_also_revokes_the_refresh_family_it_started() {
        let h = Harness::new(|_| {}).await;
        let (back, _) = login(&h, &offline_path(), alice()).await;
        let code = query_of(&back)["code"].clone();
        let (_, tokens) = exchange(&h, &code, "").await;
        exchange(&h, &code, "").await;
        let (status, _) = refresh(&h, &rt(&tokens), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn another_client_cannot_use_a_refresh_token_and_does_not_spoil_it() {
        let h = Harness::new(|_| {}).await;
        let tokens = offline_tokens(&h, alice()).await;
        let (status, _, body) = post_form(&h, "/token", None, &format!("grant_type=refresh_token&client_id=cli.public&refresh_token={}", rt(&tokens))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("invalid_grant"), "{body}");
        let (status, _) = refresh(&h, &rt(&tokens), "").await;
        assert_eq!(status, StatusCode::OK, "the owner's token still works");
    }

    #[tokio::test]
    async fn a_refresh_the_upstream_refuses_ends_the_family_and_an_unreachable_upstream_defers_it() {
        let h = Harness::new(|_| {}).await;
        let tokens = offline_tokens(&h, alice()).await;
        h.ctl.lock().unwrap().down = true;
        let (status, err) = refresh(&h, &rt(&tokens), "").await;
        assert_eq!((status, err["error"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("temporarily_unavailable")));
        h.ctl.lock().unwrap().down = false;
        let (status, next) = refresh(&h, &rt(&tokens), "").await;
        assert_eq!(status, StatusCode::OK, "a deferred refresh does not use the token up: {next}");

        h.ctl.lock().unwrap().refuse = true;
        let (status, err) = refresh(&h, &rt(&next), "").await;
        assert_eq!((status, err["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "fail closed");
        h.ctl.lock().unwrap().refuse = false;
        let (status, _) = refresh(&h, &rt(&next), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "the family stays ended");
    }

    #[tokio::test]
    async fn a_refresh_picks_up_the_upstream_s_new_claims_and_rechecks_allowed_groups() {
        let h = Harness::new(|p| p.clients[0].allowed_groups = vec!["notes-users".into()]).await;
        let tokens = offline_tokens(&h, alice()).await;
        h.ctl.lock().unwrap().claims = Some(json!({ "sub": "alice", "email": "alice@new.example.com", "groups": ["notes-users"] }));
        let (status, next) = refresh(&h, &rt(&tokens), "").await;
        assert_eq!(status, StatusCode::OK, "{next}");
        let p = h.app.runtime.load().providers[0].clone();
        assert_eq!(jwt::verify(&p, next["id_token"].as_str().unwrap(), jwt::Accept::Live("JWT")).unwrap()["email"], "alice@new.example.com");

        h.ctl.lock().unwrap().claims = Some(json!({ "sub": "alice", "groups": ["staff"] }));
        let (status, err) = refresh(&h, &rt(&next), "").await;
        assert_eq!((status, err["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "removed from the allowed group upstream");
        h.ctl.lock().unwrap().claims = None;
        let (status, _) = refresh(&h, &rt(&next), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn without_revalidation_a_refresh_never_calls_the_upstream() {
        let h = Harness::new(|p| p.upstream.revalidate = false).await;
        let tokens = offline_tokens(&h, alice()).await;
        h.ctl.lock().unwrap().refuse = true;
        let (status, _) = refresh(&h, &rt(&tokens), "").await;
        assert_eq!(status, StatusCode::OK);
        assert!(h.ctl.lock().unwrap().seen.is_empty());
    }

    #[tokio::test]
    async fn revocation_ends_refresh_families_and_access_tokens_of_the_calling_client_only() {
        let h = Harness::new(|_| {}).await;
        let tokens = offline_tokens(&h, alice()).await;
        let (status, _, _) = post_form(&h, "/revoke", None, &format!("client_id=cli.public&token={}", rt(&tokens))).await;
        assert_eq!(status, StatusCode::OK, "another client's token: answered, not revoked");
        let (status, _, _) = post_form(&h, "/revoke", None, &format!("client_id=cli.public&token={}", tokens["access_token"].as_str().unwrap())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(userinfo_status(&h, &tokens["access_token"]).await, StatusCode::OK);

        let (status, _, _) = post_form(&h, "/revoke", Some("notes.notes:s3cret"), &format!("token={}&token_type_hint=access_token", tokens["access_token"].as_str().unwrap())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(userinfo_status(&h, &tokens["access_token"]).await, StatusCode::UNAUTHORIZED);
        assert!(h.ctl.lock().unwrap().revoked.is_empty(), "nothing goes upstream for an access token or another client's token");
        let (status, _, _) = post_form(&h, "/revoke", Some("notes.notes:s3cret"), &format!("token={}", rt(&tokens))).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = refresh(&h, &rt(&tokens), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let revoked = h.ctl.lock().unwrap().revoked.clone();
        assert_eq!(revoked.len(), 1, "the upstream refresh token the family held is revoked there");
        assert!(revoked[0].starts_with("rt1."), "{revoked:?}");
        let (status, _, _) = post_form(&h, "/revoke", Some("notes.notes:s3cret"), &format!("token={}", rt(&tokens))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.ctl.lock().unwrap().revoked.len(), 1, "a second revocation sends nothing upstream");

        let (status, _, _) = post_form(&h, "/revoke", Some("notes.notes:s3cret"), "token=never-issued").await;
        assert_eq!(status, StatusCode::OK, "unknown tokens are not an error (RFC 7009 §2.2)");
        let (status, _, _) = post_form(&h, "/revoke", Some("notes.notes:wrong"), "token=x").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = post_form(&h, "/revoke", Some("notes.notes:s3cret"), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn logout_ends_the_session_and_returns_only_to_a_registered_uri_named_by_a_valid_hint() {
        let h = Harness::new(|_| {}).await;
        let (back, session) = login(&h, &authorize_path(""), alice()).await;
        let (_, tokens) = exchange(&h, &query_of(&back)["code"], "").await;
        let hint = tokens["id_token"].as_str().unwrap().to_string();
        let bye = form_encode("https://notes.example.com/bye");

        // Refused, and the session survives.
        let p = h.app.runtime.load().providers[0].clone();
        let mut forged = provider(ISSUER, "x");
        forged.keys = vec![crate::config::tests::signing_key("k1")];
        let forged = ProviderRt::build(&forged).unwrap();
        let foreign = jwt::sign(&forged, "JWT", &json!({ "iss": ISSUER, "sub": "alice", "aud": "notes.notes", "exp": now() + 60 }), now()).unwrap();
        let mut parts: Vec<&str> = hint.split('.').collect();
        let none_header = b64url(br#"{"alg":"none"}"#);
        parts[0] = &none_header;
        let unsigned = format!("{}.{}.", parts[0], parts[1]);
        for (q, why) in [
            (format!("post_logout_redirect_uri={bye}"), "a return address needs a hint"),
            (format!("id_token_hint={hint}&post_logout_redirect_uri={}", form_encode("https://evil.example.com/bye")), "unregistered"),
            (format!("id_token_hint={hint}&post_logout_redirect_uri={bye}%3Fx%3D1"), "registered plus a query is another URI"),
            (format!("id_token_hint={unsigned}&post_logout_redirect_uri={bye}"), "alg none"),
            (format!("id_token_hint={foreign}&post_logout_redirect_uri={bye}"), "signed by someone else"),
            (format!("id_token_hint={hint}&client_id=cli.public"), "the hint names another client"),
        ] {
            let (status, headers, _) = h.get(&format!("/logout?{q}"), &session).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{why}");
            assert!(headers.get(header::LOCATION).is_none(), "{why}");
        }
        let (_, headers, _) = h.get(&authorize_path("&prompt=none"), &session).await;
        assert!(query_of(&location(&headers)).contains_key("code"), "refused logouts leave the session");

        let (status, headers, _) = h.get(&format!("/logout?id_token_hint={hint}&post_logout_redirect_uri={bye}&state=s-1"), &session).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(location(&headers), "https://notes.example.com/bye?state=s-1");
        assert!(headers.get_all(header::SET_COOKIE).iter().any(|c| c.to_str().unwrap().contains("Max-Age=0")), "the cookie is cleared");
        let (_, headers, _) = h.get(&authorize_path("&prompt=none"), &session).await;
        assert_eq!(query_of(&location(&headers))["error"], "login_required", "the session has ended");

        // No parameters: a page. An expired hint still names its client.
        let (_, session) = login(&h, &authorize_path(""), alice()).await;
        let (status, _, body) = h.get("/logout", &session).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("logged out"), "{body}");
        let (_, headers, _) = h.get(&authorize_path("&prompt=none"), &session).await;
        assert_eq!(query_of(&location(&headers))["error"], "login_required");
        let expired = jwt::sign(&p, "JWT", &json!({ "iss": ISSUER, "sub": "alice", "aud": "notes.notes", "exp": now() - 3600 }), now()).unwrap();
        let (status, _, _) = h.send(Method::POST, "/logout", &[("content-type", "application/x-www-form-urlencoded".into())], &format!("id_token_hint={expired}&post_logout_redirect_uri={bye}")).await;
        assert_eq!(status, StatusCode::FOUND, "logout by POST, with an expired hint");
    }

    #[tokio::test]
    async fn logout_ends_the_upstream_session_and_comes_back_to_the_application() {
        use portus_types::idp::UpstreamLogout;
        let bye = form_encode("https://notes.example.com/bye");
        let back_here = form_encode(&format!("{ISSUER}/logout/callback"));

        // OpenID RP-Initiated Logout with the upstream's own ID token.
        let h = Harness::new(|p| p.upstream.logout = Some(UpstreamLogout::EndSession)).await;
        let (back, session) = login(&h, &authorize_path(""), alice()).await;
        let (_, tokens) = exchange(&h, &query_of(&back)["code"], "").await;
        let hint = tokens["id_token"].as_str().unwrap().to_string();
        let (status, headers, _) = h.get(&format!("/logout?id_token_hint={hint}&post_logout_redirect_uri={bye}&state=s-1"), &session).await;
        assert_eq!(status, StatusCode::FOUND);
        let up = location(&headers);
        assert!(up.starts_with(&format!("{}/end-session?id_token_hint=", h.upstream)), "{up}");
        assert!(up.ends_with(&format!("&client_id=up-client&post_logout_redirect_uri={back_here}")), "{up}");
        let up_hint = &query_of(&up)["id_token_hint"];
        assert_ne!(up_hint, &hint, "the upstream gets its own ID token, not ours");
        let up_claims: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(up_hint.split('.').nth(1).unwrap()).unwrap()).unwrap();
        assert_eq!(up_claims["iss"], json!(h.upstream));
        let (_, headers2, _) = h.get(&authorize_path("&prompt=none"), &session).await;
        assert_eq!(query_of(&location(&headers2))["error"], "login_required", "our session ended before the browser left");
        let returning = cookies(&headers);
        assert!(returning.contains("pidp-logout-"), "{returning}");
        let (status, headers, _) = h.get("/logout/callback", &returning).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(location(&headers), "https://notes.example.com/bye?state=s-1", "on to the application, with its state");
        assert!(headers.get_all(header::SET_COOKIE).iter().any(|c| c.to_str().unwrap().contains("pidp-logout-") && c.to_str().unwrap().contains("Max-Age=0")));
        let (status, _, body) = h.get("/logout/callback", "").await;
        assert_eq!((status, body.contains("logged out")), (StatusCode::OK, true), "no cookie (another browser, expired): the page");
        let (status, _, _) = h.get("/logout/callback", &format!("{returning}A")).await;
        assert_eq!(status, StatusCode::OK, "a cookie that does not open goes nowhere");

        // A session from before the setting holds no upstream ID token: only ours ends.
        let (_, session) = login(&h, &authorize_path(""), alice()).await;
        let sid = session.split("; ").find_map(|kv| kv.split_once('=').filter(|(k, _)| k.contains("pidp-") && !k.contains("pidp-log")).map(|(_, v)| v)).unwrap();
        let mut old = h.app.store.session(sid, "portus/corp", now()).await.unwrap().unwrap();
        old.upstream_logout = None;
        h.app.store.put_session(sid, &old).await.unwrap();
        let (status, headers, body) = h.get("/logout", &session).await;
        assert_eq!((status, body.contains("logged out")), (StatusCode::OK, true));
        assert!(!cookies(&headers).contains("pidp-logout-"));
    }

    fn backchannel() -> crate::backchannel::Sender {
        crate::backchannel::Sender::new(crate::backchannel::http_client(None).unwrap())
    }

    /// An application's back-channel logout endpoint: the path and the
    /// `logout_token` of every POST it gets.
    async fn logout_receiver() -> (String, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let g = got.clone();
        let router = Router::new().fallback(move |uri: Uri, body: String| {
            let g = g.clone();
            async move {
                let form = params(&body).unwrap();
                g.lock().unwrap().push((uri.path().to_string(), form["logout_token"].clone()));
                StatusCode::OK
            }
        });
        tokio::spawn(axum::serve(listener, router).into_future());
        (base, got)
    }

    /// R-5, R-6: one browser session signs in to two clients; only the one
    /// with a back-channel URI gets a logout token, within 5 s, carrying the
    /// ID token's `sid`, which is not the session cookie.
    #[tokio::test]
    async fn a_logout_posts_a_logout_token_to_each_client_of_the_session_with_a_backchannel_uri() {
        let (receiver, received) = logout_receiver().await;
        let h = Harness::new(|p| {
            p.clients[0].backchannel_logout_uri = Some(format!("{receiver}/notes/bcl"));
            p.clients.push(Client { client_id: "wiki.wiki".into(), secret_sha256: Some(sha256_hex("s3cret")), redirect_uris: vec![REDIRECT.into()], ..Default::default() });
        })
        .await;
        let (back, session) = login(&h, &authorize_path(""), alice()).await;
        let (_, notes) = exchange(&h, &query_of(&back)["code"], "").await;
        let (_, headers, _) = h.get(&authorize_path("").replace("notes.notes", "wiki.wiki"), &session).await;
        let code = query_of(&location(&headers))["code"].clone();
        let basic = base64::engine::general_purpose::STANDARD.encode("wiki.wiki:s3cret");
        let body = format!("grant_type=authorization_code&code={code}&redirect_uri={}", form_encode(REDIRECT));
        let (status, _, wiki) = h.send(Method::POST, "/token", &[("authorization", format!("Basic {basic}"))], &body).await;
        assert_eq!(status, StatusCode::OK, "{wiki}");
        let wiki: Value = serde_json::from_str(&wiki).unwrap();

        let p = h.app.runtime.load().providers[0].clone();
        let id = jwt::verify(&p, notes["id_token"].as_str().unwrap(), jwt::Accept::Live("JWT")).unwrap();
        let wiki_id = jwt::verify(&p, wiki["id_token"].as_str().unwrap(), jwt::Accept::Live("JWT")).unwrap();
        let sid = id["sid"].as_str().expect("the ID token carries sid").to_string();
        assert_eq!(wiki_id["sid"], json!(sid), "one browser session, one sid");
        let cookie = session.split("; ").find_map(|kv| kv.split_once('=').filter(|(k, _)| k.contains("pidp-") && !k.contains("pidp-log")).map(|(_, v)| v)).unwrap();
        assert!(!sid.contains(cookie) && !cookie.contains(&sid), "sid is public; the cookie is the session's secret");

        let ok = || METRICS.backchannel_logouts.with_label_values(&["ok"]).get();
        let before = ok();
        let (status, _, _) = h.get("/logout", &session).await;
        assert_eq!(status, StatusCode::OK);
        // Delivered and counted: the sender is done with this logout.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while (received.lock().unwrap().is_empty() || ok() == before) && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!received.lock().unwrap().is_empty(), "delivered within 5 s");
        // A second token would have been sent with the first.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let received = received.lock().unwrap().clone();
        assert_eq!(received.len(), 1, "one token, to the client with a URI: {received:?}");
        assert_eq!(received[0].0, "/notes/bcl");
        let token = &received[0].1;
        assert!(!token.contains(cookie));
        let claims = jwt::verify(&p, token, jwt::Accept::Live("logout+jwt")).expect("signed by the issuer, typ logout+jwt");
        assert_eq!((claims["aud"].as_str(), claims["sub"].as_str(), claims["sid"].as_str()), (Some("notes.notes"), Some("alice"), Some(sid.as_str())));
        assert_eq!(claims["events"], json!({ "http://schemas.openid.net/event/backchannel-logout": {} }));
        assert!(claims["iat"].is_u64() && claims["jti"].is_string() && claims.get("nonce").is_none(), "{claims}");
        assert!(ok() > before, "counted");

        let (_, headers, _) = h.get(&authorize_path("&prompt=none"), &session).await;
        assert_eq!(query_of(&location(&headers))["error"], "login_required");
    }

    fn session_id(cookies: &str) -> &str {
        cookies.split("; ").find_map(|kv| kv.split_once('=').filter(|(k, _)| k.contains("pidp-") && !k.contains("pidp-log")).map(|(_, v)| v)).unwrap()
    }

    /// A code issued before the logout and exchanged after it would give the
    /// client tokens for a session nobody will tell it has ended.
    #[tokio::test]
    async fn a_code_from_a_session_that_has_ended_is_refused() {
        let h = Harness::new(|_| {}).await;
        let (back, session) = login(&h, &authorize_path(""), alice()).await;
        let (status, _, _) = h.get("/logout", &session).await;
        assert_eq!(status, StatusCode::OK);
        let (status, err) = exchange(&h, &query_of(&back)["code"], "").await;
        let sid = public_sid(session_id(&session));
        assert_eq!((status, err["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "{err}");
        assert!(err["error_description"].as_str().unwrap().contains(&sid), "{err}");
        assert!(h.app.store.take_session_clients(&sid).await.unwrap().is_empty(), "no client recorded on the ended session");
    }

    /// A session written before sessions were keyed by `sid` (by an older
    /// replica, or before the upgrade) still completes its exchange, and
    /// still ends at logout.
    #[tokio::test]
    async fn a_session_from_before_the_upgrade_still_signs_in_and_still_ends() {
        let db = std::env::temp_dir().join(format!("portus-idp-pre-sid-{}.db", random_token()));
        let h = Harness::with_store(Box::new(crate::store::Sqlite::open(&db).unwrap()), |_| {}).await;
        let (_, session) = login(&h, &authorize_path(""), alice()).await;
        let raw = rusqlite::Connection::open(&db).unwrap();
        let (hash, body, expires): (String, String, i64) =
            raw.query_row("SELECT id_hash, body, expires FROM sessions", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        raw.execute("DELETE FROM sessions", []).unwrap();
        raw.execute("INSERT INTO sessions (id_hash, body, expires) VALUES (?1, ?2, ?3)", rusqlite::params![hash, body, expires]).unwrap();
        drop(raw);

        let first = query_of(&location(&h.get(&authorize_path(""), &session).await.1))["code"].clone();
        let later = query_of(&location(&h.get(&authorize_path(""), &session).await.1))["code"].clone();
        let (status, tokens) = exchange(&h, &first, "").await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        let (status, _, _) = h.get("/logout", &session).await;
        assert_eq!(status, StatusCode::OK);
        let (status, err) = exchange(&h, &later, "").await;
        let _ = std::fs::remove_file(&db);
        assert_eq!((status, err["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "{err}");
    }

    /// D-12: the login goes through one replica, the logout through another
    /// (one SQLite file shared, as Postgres is), and the client is told.
    #[tokio::test]
    async fn a_logout_on_another_replica_reaches_the_clients_of_the_session() {
        let (receiver, received) = logout_receiver().await;
        let db = std::env::temp_dir().join(format!("portus-idp-d12-{}.db", random_token()));
        let a = Harness::with_store(Box::new(crate::store::Sqlite::open(&db).unwrap()), |p| p.clients[0].backchannel_logout_uri = Some(format!("{receiver}/bcl"))).await;
        let b = a.replica(Box::new(crate::store::Sqlite::open(&db).unwrap()));
        let (back, session) = login(&a, &authorize_path(""), alice()).await;
        let (status, _) = exchange(&a, &query_of(&back)["code"], "").await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = b.get("/logout", &session).await;
        assert_eq!(status, StatusCode::OK);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while received.lock().unwrap().is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let got = received.lock().unwrap().clone();
        let _ = std::fs::remove_file(&db);
        assert_eq!(got.len(), 1, "{got:?}");
        let p = a.app.runtime.load().providers[0].clone();
        let claims = jwt::verify(&p, &got[0].1, jwt::Accept::Live("logout+jwt")).unwrap();
        assert_eq!(claims["sid"], json!(public_sid(session_id(&session))));
    }

    // ---- Clients known by their metadata documents ----

    fn mcp_client(h: &Harness) -> String {
        format!("{}/client.json", loopback(&h.upstream))
    }

    fn mcp_authorize(h: &Harness, scope: &str, extra: &str, verifier: &str) -> String {
        format!(
            "/authorize?client_id={}&redirect_uri={}&response_type=code&scope={}&state=st&code_challenge={}&code_challenge_method=S256&resource={}{extra}",
            form_encode(&mcp_client(h)),
            form_encode(MCP_REDIRECT),
            form_encode(scope),
            s256(verifier),
            form_encode("https://mcp.example.com/mcp")
        )
    }

    /// Through the upstream login: the response the callback gives, and the
    /// browser's cookies after it.
    async fn login_to_page(h: &Harness, authorize: &str) -> (StatusCode, HeaderMap, String, String) {
        let (status, headers, body) = h.get(authorize, "").await;
        assert_eq!(status, StatusCode::FOUND, "{body}");
        let q = query_of(&location(&headers));
        let mut claims = alice();
        claims["nonce"] = json!(q["nonce"]);
        let (status, headers, body) = h.get(&format!("/callback?state={}&code={}", q["state"], upstream_code(claims)), &cookies(&headers)).await;
        let session = cookies(&headers);
        (status, headers, body, session)
    }

    fn consent_id(page: &str) -> String {
        let at = page.find("name=\"id\" value=\"").unwrap() + 17;
        page[at..].split('"').next().unwrap().to_string()
    }

    async fn answer(h: &Harness, id: &str, decision: &str, session: &str) -> (StatusCode, HeaderMap, String) {
        h.send(Method::POST, "/consent", &[("content-type", "application/x-www-form-urlencoded".into()), ("cookie", session.to_string())], &format!("id={id}&decision={decision}")).await
    }

    fn mcp_harness_edit(p: &mut portus_types::idp::Provider) {
        p.client_metadata_hosts = vec!["127.0.0.1".into()];
    }

    #[tokio::test]
    async fn a_metadata_document_client_is_asked_about_once_and_gets_a_token_for_its_resource() {
        let h = Harness::new(mcp_harness_edit).await;
        let (_, _, body) = h.get("/.well-known/openid-configuration", "").await;
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["client_id_metadata_document_supported"], true);

        let verifier = random_token();
        let (status, headers, page, _) = login_to_page(&h, &mcp_authorize(&h, "openid mcp:tools", "", &verifier)).await;
        assert_eq!(status, StatusCode::OK, "a consent page, not a code: {page}");
        assert!(page.contains("Mock &lt;MCP&gt;") && page.contains("127.0.0.1") && page.contains("mcp:tools"), "{page}");
        assert_eq!(headers.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert!(headers.get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().contains("frame-ancestors 'none'"));
        let id = consent_id(&page);
        let (status, _, _) = answer(&h, &id, "allow", "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "only the session the page was shown to can answer");
        let (status, headers, page, session) = login_to_page(&h, &mcp_authorize(&h, "openid mcp:tools", "", &verifier)).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let id = consent_id(&page);
        let (status, headers2, _) = answer(&h, &id, "allow", &session).await;
        assert_eq!(status, StatusCode::FOUND);
        let back = location(&headers2);
        assert!(back.starts_with(MCP_REDIRECT), "{back}");
        let (status, _, _) = answer(&h, &id, "allow", &session).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "answered once");
        let _ = headers;

        let body = format!("grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={verifier}", query_of(&back)["code"], form_encode(MCP_REDIRECT), form_encode(&mcp_client(&h)));
        let (status, _, body) = h.send(Method::POST, "/token", &[("content-type", "application/x-www-form-urlencoded".into())], &body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tokens: Value = serde_json::from_str(&body).unwrap();
        let p = h.app.runtime.load().providers[0].clone();
        let at = jwt::verify(&p, tokens["access_token"].as_str().unwrap(), jwt::Accept::Live("at+jwt")).unwrap();
        assert_eq!((at["aud"].as_str(), at["scope"].as_str()), (Some("https://mcp.example.com/mcp"), Some("openid mcp:tools")));

        // Agreed already: straight to a code. More scopes, or prompt=consent: asked again.
        let (_, headers, _) = h.get(&mcp_authorize(&h, "openid mcp:tools", "", &verifier), &session).await;
        assert!(query_of(&location(&headers)).contains_key("code"));
        let (status, _, page) = h.get(&mcp_authorize(&h, "openid mcp:tools mcp:admin", "", &verifier), &session).await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains("mcp:admin"));
        let (status, _, _) = h.get(&mcp_authorize(&h, "openid mcp:tools", "&prompt=consent", &verifier), &session).await;
        assert_eq!(status, StatusCode::OK);
        let (_, headers, _) = h.get(&mcp_authorize(&h, "openid mcp:tools mcp:admin", "&prompt=none", &verifier), &session).await;
        assert_eq!(query_of(&location(&headers))["error"], "consent_required");
    }

    #[tokio::test]
    async fn denying_consent_sends_the_client_access_denied() {
        let h = Harness::new(mcp_harness_edit).await;
        let (_, _, page, session) = login_to_page(&h, &mcp_authorize(&h, "openid", "", &random_token())).await;
        let (status, headers, _) = answer(&h, &consent_id(&page), "deny", &session).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(query_of(&location(&headers))["error"], "access_denied");
    }

    #[tokio::test]
    async fn metadata_document_clients_need_an_allowed_host_and_pkce() {
        let h = Harness::new(|_| {}).await;
        let (status, _, body) = h.get(&mcp_authorize(&h, "openid", "", &random_token()), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "off unless the issuer names hosts");
        assert!(body.contains("not registered"));
        let h = Harness::new(|p| p.client_metadata_hosts = vec!["mcp.example.org".into()]).await;
        let (status, _, _) = h.get(&mcp_authorize(&h, "openid", "", &random_token()), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "host not allowed");
        let h = Harness::new(mcp_harness_edit).await;
        let no_pkce = mcp_authorize(&h, "openid", "", "x").replace("&code_challenge=", "&ignored=").replace("&code_challenge_method=S256", "");
        let (_, headers, _) = h.get(&no_pkce, "").await;
        assert_eq!(query_of(&location(&headers))["error"], "invalid_request");
    }

    #[tokio::test]
    async fn malformed_resources_and_scopes_are_refused() {
        let h = Harness::new(|_| {}).await;
        let (_, headers, _) = h.get(&authorize_path("&resource=%2Frelative"), "").await;
        assert_eq!(query_of(&location(&headers))["error"], "invalid_target");
        let (_, headers, _) = h.get(&authorize_path("&resource=https%3A%2F%2Fapi.example.com%2F%23frag"), "").await;
        assert_eq!(query_of(&location(&headers))["error"], "invalid_target");
        let (_, headers, _) = h.get(&authorize_path("").replace("scope=openid", "scope=openid%22x"), "").await;
        assert_eq!(query_of(&location(&headers))["error"], "invalid_scope");
    }

    // ---- Agents and services ----

    use crate::agents::{ACCESS_TOKEN_TYPE, CLIENT_ASSERTION_TYPE, JWT_BEARER, TOKEN_EXCHANGE};
    use portus_types::idp::{Agent, Delegation};

    const MCP: &str = "https://mcp.example.com/mcp";

    fn agent(name: &str, audiences: &[&str], delegation: Option<Delegation>) -> Agent {
        Agent {
            id: format!("agent:apps/{name}"),
            service_accounts: vec![format!("apps/{name}")],
            audiences: audiences.iter().map(|a| a.to_string()).collect(),
            tools: Vec::new(),
            delegation,
            token_ttl_secs: 300,
            certificate_bound: false,
            spiffe_ids: Vec::new(),
            revoked_before: Default::default(),
        }
    }

    fn delegating(max_depth: u32) -> Option<Delegation> {
        Some(Delegation { groups: Vec::new(), max_scopes: Vec::new(), max_depth, subject_audiences: Vec::new() })
    }

    async fn agent_harness(agents: Vec<Agent>) -> Harness {
        Harness::new(move |p| p.agents = agents).await
    }

    /// POST /token as the workload holding `sa_token`.
    async fn as_workload(h: &Harness, sa_token: &str, body: &str) -> (StatusCode, Value) {
        let body = format!("{body}&client_assertion_type={}&client_assertion={sa_token}", form_encode(CLIENT_ASSERTION_TYPE));
        let (status, _, body) = post_form(h, "/token", None, &body).await;
        (status, serde_json::from_str(&body).unwrap())
    }

    fn claims_of(token: &Value) -> Value {
        jwt::unverified_claims(token.as_str().unwrap()).unwrap()
    }

    /// alice's access token for `resource`, through the browser login.
    async fn user_token(h: &Harness, resource: &str, scope: &str, groups: &[&str]) -> String {
        let path = authorize_path(&format!("&resource={}", form_encode(resource))).replace("scope=openid%20email%20profile%20groups", &format!("scope={}", form_encode(scope)));
        let (back, _) = login(h, &path, json!({ "sub": "alice", "email": "alice@example.com", "groups": groups })).await;
        let (status, tokens) = exchange(h, &query_of(&back)["code"], "").await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        tokens["access_token"].as_str().unwrap().to_string()
    }

    async fn exchange_as(h: &Harness, sa_token: &str, subject: &str, extra: &str) -> (StatusCode, Value) {
        let body = format!("grant_type={}&subject_token={subject}&subject_token_type={}{extra}", form_encode(TOKEN_EXCHANGE), form_encode(ACCESS_TOKEN_TYPE));
        as_workload(h, sa_token, &body).await
    }

    #[tokio::test]
    async fn a_confidential_client_gets_a_token_for_itself_and_a_public_one_does_not() {
        let h = Harness::new(|_| {}).await;
        let (status, _, body) = post_form(&h, "/token", Some("notes.notes:s3cret"), &format!("grant_type=client_credentials&scope=reports.read&resource={}", form_encode(MCP))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let c = claims_of(&v["access_token"]);
        assert_eq!((c["sub"].as_str(), c["aud"].as_str(), c["scope"].as_str()), (Some("notes.notes"), Some(MCP), Some("reports.read")));
        assert!(v.get("refresh_token").is_none() && v.get("id_token").is_none());
        let (status, _, body) = post_form(&h, "/token", Some("notes.notes:s3cret"), "grant_type=client_credentials&scope=openid").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("invalid_scope"));
        let (status, _, body) = post_form(&h, "/token", None, "grant_type=client_credentials&client_id=cli.public").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("unauthorized_client"));
    }

    #[tokio::test]
    async fn an_agent_logs_in_with_its_workload_s_service_account_token() {
        let mut helper = agent("helper", &[MCP], None);
        helper.tools = vec!["github.*".into()];
        let mut shared_a = agent("shared-a", &[MCP], None);
        shared_a.service_accounts = vec!["apps/shared".into()];
        let mut shared_b = agent("shared-b", &[MCP], None);
        shared_b.service_accounts = vec!["apps/shared".into()];
        let h = agent_harness(vec![helper, shared_a, shared_b]).await;

        let (status, v) = as_workload(&h, "sa-helper", "grant_type=client_credentials").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let c = claims_of(&v["access_token"]);
        assert_eq!((c["sub"].as_str(), c["client_id"].as_str(), c["aud"].as_str()), (Some("agent:apps/helper"), Some("agent:apps/helper"), Some(MCP)), "its only audience");
        assert_eq!(c["agent_tools"], json!(["github.*"]));
        assert_eq!(v["expires_in"], 300);

        assert_eq!(as_workload(&h, "forged", "grant_type=client_credentials").await.0, StatusCode::UNAUTHORIZED, "the API server does not vouch for it");
        assert_eq!(as_workload(&h, "sa-stranger", "grant_type=client_credentials").await.0, StatusCode::UNAUTHORIZED, "a service account no Agent names");
        let (status, v) = as_workload(&h, "sa-helper", &format!("grant_type=client_credentials&resource={}", form_encode("https://elsewhere.example.com/"))).await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_target")));
        assert_eq!(as_workload(&h, "sa-shared", "grant_type=client_credentials").await.0, StatusCode::UNAUTHORIZED, "ambiguous without client_id");
        let (status, v) = as_workload(&h, "sa-shared", &format!("grant_type=client_credentials&client_id={}", form_encode("agent:apps/shared-b"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(claims_of(&v["access_token"])["sub"], "agent:apps/shared-b");
        assert_eq!(claims_of(&v["access_token"])["agent_tools"], json!([]), "no spec.tools: no tools, said explicitly");
        assert_eq!(as_workload(&h, "sa-helper", &format!("grant_type=client_credentials&client_id={}", form_encode("agent:apps/shared-a"))).await.0, StatusCode::UNAUTHORIZED, "not one this workload may be");
        let (status, v) = as_workload(&h, "sa-helper", "grant_type=authorization_code&code=x").await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("unauthorized_client")));
        let (status, _, _) = h
            .send(Method::POST, "/token", &[("authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("notes.notes:s3cret"))), ("content-type", "application/x-www-form-urlencoded".into())], &format!("grant_type=client_credentials&client_assertion_type={}&client_assertion=sa-helper", form_encode(CLIENT_ASSERTION_TYPE)))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "one authentication method");
    }

    /// POST /token through a data plane that saw the client certificate
    /// chain `cert` (a [`crate::certs::CLIENT_CERT_HEADER`] value).
    async fn token_with_cert(h: &Harness, cert: &str, body: &str) -> (StatusCode, Value) {
        let headers = [("content-type", "application/x-www-form-urlencoded".to_string()), (crate::certs::CLIENT_CERT_HEADER, cert.to_string())];
        let (status, _, body) = h.send(Method::POST, "/token", &headers, body).await;
        (status, serde_json::from_str(&body).unwrap())
    }

    /// [`as_workload`] through a data plane that saw `cert`.
    async fn as_workload_with_cert(h: &Harness, sa_token: &str, cert: &str, body: &str) -> (StatusCode, Value) {
        token_with_cert(h, cert, &format!("{body}&client_assertion_type={}&client_assertion={sa_token}", form_encode(CLIENT_ASSERTION_TYPE))).await
    }

    fn thumbprint(cert: &str) -> String {
        let mut h = HeaderMap::new();
        h.insert(crate::certs::CLIENT_CERT_HEADER, cert.parse().unwrap());
        crate::certs::presented(&h).unwrap().thumbprint
    }

    #[tokio::test]
    async fn agent_tokens_are_bound_to_the_certificate_the_agent_connected_with() {
        let mut helper = agent("helper", &[MCP], delegating(1));
        helper.certificate_bound = true;
        let h = agent_harness(vec![helper, agent("second", &[MCP], None)]).await;
        let cert = crate::certs::tests::Ca::new().header_for("spiffe://example.org/ns/apps/sa/helper");
        let cert_t = thumbprint(&cert);

        let (status, v) = as_workload(&h, "sa-helper", "grant_type=client_credentials").await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::UNAUTHORIZED, Some("invalid_client")), "no certificate: {v}");
        let (status, v) = as_workload_with_cert(&h, "sa-helper", "not a certificate!", "grant_type=client_credentials").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "a malformed chain is no certificate: {v}");

        let (status, v) = as_workload_with_cert(&h, "sa-helper", &cert, "grant_type=client_credentials").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(claims_of(&v["access_token"])["cnf"], json!({ "x5t#S256": cert_t }));

        let user = user_token(&h, "agent:apps/helper", "openid github.read", &[]).await;
        let (status, v) = as_workload_with_cert(&h, "sa-helper", &cert, &format!("grant_type={}&subject_token={user}&subject_token_type={}", form_encode(TOKEN_EXCHANGE), form_encode(ACCESS_TOKEN_TYPE))).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let c = claims_of(&v["access_token"]);
        assert_eq!((c["sub"].as_str(), c["cnf"]["x5t#S256"].as_str()), (Some("alice"), Some(cert_t.as_str())), "a delegated token is bound to the agent's certificate");

        let (status, v) = as_workload_with_cert(&h, "sa-second", &cert, "grant_type=client_credentials").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(claims_of(&v["access_token"])["cnf"]["x5t#S256"], cert_t, "any Agent that connects with a certificate is bound to it");
        let (status, v) = as_workload(&h, "sa-second", "grant_type=client_credentials").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert!(claims_of(&v["access_token"]).get("cnf").is_none(), "without one, an Agent that is not certificateBound gets a bearer token");
    }

    /// A CLI (public client, PKCE) logs a user in for an Agent, and the Agent,
    /// a remote site known only by its certificate, acts for that user.
    #[tokio::test]
    async fn a_public_client_s_login_for_an_agent_is_exchanged_by_that_agent_alone() {
        let ca = crate::certs::tests::Ca::new();
        let site = |name: &str| {
            let mut a = agent(name, &[MCP], delegating(1));
            a.service_accounts.clear();
            a.spiffe_ids = vec![format!("spiffe://example.org/site/{name}")];
            a
        };
        let (laptop, other, pem) = (site("laptop"), site("other"), ca.pem.clone());
        let h = Harness::new(move |p| {
            p.agents = vec![laptop, other];
            p.workload_cas = vec![pem];
        })
        .await;

        let cli_token = async |resource: &str| {
            let verifier = random_token();
            let redirect = form_encode("http://127.0.0.1:9999/cb");
            let path = format!("/authorize?client_id=cli.public&redirect_uri={redirect}&response_type=code&scope=openid&resource={}&code_challenge={}&code_challenge_method=S256", form_encode(resource), s256(&verifier));
            let (back, _) = login(&h, &path, alice()).await;
            let body = format!("grant_type=authorization_code&code={}&client_id=cli.public&redirect_uri={redirect}&code_verifier={verifier}", query_of(&back)["code"]);
            let (status, _, body) = post_form(&h, "/token", None, &body).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            serde_json::from_str::<Value>(&body).unwrap()["access_token"].clone()
        };
        let trade = async |name: &str, cert: &str, subject: &Value| {
            let body = format!(
                "grant_type={}&client_id={}&subject_token={}&subject_token_type={}",
                form_encode(TOKEN_EXCHANGE),
                form_encode(&format!("agent:apps/{name}")),
                subject.as_str().unwrap(),
                form_encode(ACCESS_TOKEN_TYPE)
            );
            token_with_cert(&h, cert, &body).await
        };
        let laptop_cert = ca.header_for("spiffe://example.org/site/laptop");

        let user = cli_token("agent:apps/laptop").await;
        let c = claims_of(&user);
        assert_eq!((c["sub"].as_str(), c["aud"].as_str(), c["client_id"].as_str()), (Some("alice"), Some("agent:apps/laptop"), Some("cli.public")));

        let (status, v) = trade("laptop", &laptop_cert, &user).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let c = claims_of(&v["access_token"]);
        assert_eq!((c["sub"].as_str(), c["aud"].as_str(), c["act"]["sub"].as_str()), (Some("alice"), Some(MCP), Some("agent:apps/laptop")));
        assert_eq!(c["cnf"]["x5t#S256"], thumbprint(&laptop_cert), "bound to the site's certificate");
        assert!(c.get("handoff_by").is_none(), "no app in between: {c}");

        let (status, v) = trade("other", &ca.header_for("spiffe://example.org/site/other"), &user).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "a token meant for another Agent: {v}");
        let hub = cli_token("https://hub.example.com/api").await;
        let (status, v) = trade("laptop", &laptop_cert, &hub).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "the CLI's token for an API is not the Agent's to exchange: {v}");
    }

    #[tokio::test]
    async fn an_agent_logs_in_with_its_workload_certificate_alone() {
        let ca = crate::certs::tests::Ca::new();
        let mut helper = agent("helper", &[MCP], delegating(1));
        helper.service_accounts.clear();
        helper.spiffe_ids = vec!["spiffe://example.org/ns/apps/sa/helper".into()];
        let pem = ca.pem.clone();
        let h = Harness::new(move |p| {
            p.agents = vec![helper, agent("second", &[MCP], None)];
            p.workload_cas = vec![pem];
        })
        .await;
        let login = |id: &str| format!("grant_type=client_credentials&client_id={}", form_encode(id));
        let mine = ca.header_for("spiffe://example.org/ns/apps/sa/helper");

        let (status, v) = token_with_cert(&h, &mine, &login("agent:apps/helper")).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let c = claims_of(&v["access_token"]);
        assert_eq!((c["sub"].as_str(), c["aud"].as_str()), (Some("agent:apps/helper"), Some(MCP)));
        assert_eq!(c["cnf"]["x5t#S256"], thumbprint(&mine), "always bound to the certificate it logged in with");

        let refused = |status: StatusCode, v: &Value, why: &str| assert_eq!((status, v["error"].as_str()), (StatusCode::UNAUTHORIZED, Some("invalid_client")), "{why}: {v}");
        let (status, v) = token_with_cert(&h, &ca.header_for("spiffe://example.org/ns/apps/sa/other"), &login("agent:apps/helper")).await;
        refused(status, &v, "another workload's SPIFFE id");
        let (status, v) = token_with_cert(&h, &crate::certs::tests::Ca::new().header_for("spiffe://example.org/ns/apps/sa/helper"), &login("agent:apps/helper")).await;
        refused(status, &v, "a CA the IdentityProvider does not trust");
        let (status, _, body) = post_form(&h, "/token", None, &login("agent:apps/helper")).await;
        refused(status, &serde_json::from_str(&body).unwrap(), "no certificate");
        let (status, v) = token_with_cert(&h, &mine, &login("agent:apps/second")).await;
        refused(status, &v, "an Agent without SPIFFE ids");
        let (status, v) = token_with_cert(&h, &mine, &login("agent:apps/nobody")).await;
        refused(status, &v, "no such Agent");

        let user = user_token(&h, "agent:apps/helper", "openid github.read", &[]).await;
        let body = format!("client_id={}&grant_type={}&subject_token={user}&subject_token_type={}", form_encode("agent:apps/helper"), form_encode(TOKEN_EXCHANGE), form_encode(ACCESS_TOKEN_TYPE));
        let (status, v) = token_with_cert(&h, &mine, &body).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(claims_of(&v["access_token"])["act"], json!({ "sub": "agent:apps/helper" }), "it acts for users like any Agent");
    }

    #[tokio::test]
    async fn a_certificate_issued_before_its_revocation_cut_off_no_longer_logs_in() {
        let ca = crate::certs::tests::Ca::new();
        let id = "spiffe://example.org/ns/apps/sa/helper";
        let cutoff = 1_700_000_000; // 2023-11-14
        let mut helper = agent("helper", &[MCP], None);
        helper.service_accounts.clear();
        helper.spiffe_ids = vec![id.into()];
        helper.revoked_before = [(id.to_string(), cutoff)].into();
        let pem = ca.pem.clone();
        let h = Harness::new(move |p| {
            p.agents = vec![helper];
            p.workload_cas = vec![pem];
        })
        .await;
        let login = format!("grant_type=client_credentials&client_id={}", form_encode("agent:apps/helper"));
        let (status, v) = token_with_cert(&h, &ca.header_issued(id, (2023, 1, 1)), &login).await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::UNAUTHORIZED, Some("invalid_client")), "issued before the cut-off: {v}");
        let (status, v) = token_with_cert(&h, &ca.header_issued(id, (2024, 1, 1)), &login).await;
        assert_eq!(status, StatusCode::OK, "a certificate issued after it logs in: {v}");

        let a = |cut: Option<u64>| Agent { id: "agent:apps/helper".into(), revoked_before: cut.map(|c| [(id.to_string(), c)].into()).unwrap_or_default(), ..agent("x", &[], None) };
        let chain = vec!["agent:apps/helper".to_string()];
        assert_eq!(crate::agents::revoked_in_chain(&[a(Some(100))], &chain, 99), Some("agent:apps/helper"), "a delegated token from before the cut-off is not exchanged on");
        assert_eq!(crate::agents::revoked_in_chain(&[a(Some(100))], &chain, 100), None);
        assert_eq!(crate::agents::revoked_in_chain(&[a(None)], &chain, 1), None);
    }

    #[tokio::test]
    async fn userinfo_honours_a_token_s_certificate_binding() {
        let h = Harness::new(|_| {}).await;
        let p = h.app.runtime.load().providers[0].clone();
        let now = super::now();
        let jti = "bound-jti";
        let grant = Grant { provider: p.cfg.key.clone(), scope: "openid".into(), claims: json!({ "sub": "alice" }), expires: now + 60 };
        h.app.store.put_grant(jti, &grant, None).await.unwrap();
        let ca = crate::certs::tests::Ca::new();
        let mine = ca.header_for("spiffe://example.org/ns/apps/sa/helper");
        let theirs = ca.header_for("spiffe://example.org/ns/apps/sa/helper");
        let claims = json!({ "iss": p.cfg.issuer, "sub": "alice", "aud": "x", "iat": now, "exp": now + 60, "jti": jti, "scope": "openid", "cnf": { "x5t#S256": thumbprint(&mine) } });
        let token = jwt::sign(&p, "at+jwt", &claims, now).unwrap();
        let ask = |cert: Option<&str>| {
            let mut headers = vec![("authorization", format!("Bearer {token}"))];
            if let Some(c) = cert {
                headers.push((crate::certs::CLIENT_CERT_HEADER, c.to_string()));
            }
            let h = &h;
            async move { h.send(Method::GET, "/userinfo", &headers, "").await.0 }
        };
        assert_eq!(ask(None).await, StatusCode::UNAUTHORIZED);
        assert_eq!(ask(Some(&theirs)).await, StatusCode::UNAUTHORIZED, "another key, same SPIFFE id");
        assert_eq!(ask(Some(&mine)).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn groups_can_come_from_the_upstream_access_token_like_workos() {
        // WorkOS: the ID token has no groups; its access token (a JWT for the
        // environment's client id) carries what the JWT template adds.
        let h = Harness::new(|p| p.upstream.access_token_claims = vec!["groups".into()]).await;
        h.ctl.lock().unwrap().access_claims = Some(json!({ "groups": ["admins"] }));
        let (back, _) = login(&h, &offline_path(), json!({ "sub": "alice", "email": "alice@example.com" })).await;
        let (status, tokens) = exchange(&h, &query_of(&back)["code"], "").await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        assert_eq!(claims_of(&tokens["id_token"])["groups"], json!(["admins"]));
        assert_eq!(claims_of(&tokens["access_token"])["groups"], json!(["admins"]), "access tokens carry groups with the groups scope");

        // Every refresh reads them again.
        h.ctl.lock().unwrap().access_claims = Some(json!({ "groups": ["admins", "ops"] }));
        h.ctl.lock().unwrap().claims = Some(json!({ "sub": "alice", "email": "alice@example.com" }));
        let (status, refreshed) = refresh(&h, &rt(&tokens), "").await;
        assert_eq!(status, StatusCode::OK, "{refreshed}");
        assert_eq!(claims_of(&refreshed["access_token"])["groups"], json!(["admins", "ops"]));

        // An access token for someone else gives nothing.
        h.ctl.lock().unwrap().access_claims = Some(json!({ "sub": "mallory", "groups": ["admins"] }));
        let (back, _) = login(&h, &offline_path(), json!({ "sub": "bob" })).await;
        let (_, tokens) = exchange(&h, &query_of(&back)["code"], "").await;
        assert_eq!(claims_of(&tokens["access_token"])["groups"], json!([]));
    }

    #[tokio::test]
    async fn each_claim_comes_only_from_its_source() {
        // The mock upstream's userinfo answers for alice with a phone number.
        let h = Harness::new(|p| {
            p.upstream.access_token_claims = vec!["email".into(), "groups".into()];
            p.upstream.userinfo_claims = vec!["phone_number".into()];
        })
        .await;
        h.ctl.lock().unwrap().access_claims = Some(json!({ "email": "alice@access.example" }));
        let id_claims = json!({ "sub": "alice", "email": "alice@id.example", "phone_number": "+1 000", "groups": ["from-id-token"], "name": "Alice" });
        let (back, _) = login(&h, &authorize_path("").replace("groups&state", "groups%20phone&state"), id_claims).await;
        let (_, tokens) = exchange(&h, &query_of(&back)["code"], "").await;
        let id = claims_of(&tokens["id_token"]);
        assert_eq!(id["email"], json!("alice@access.example"), "AccessToken wins over the ID token");
        assert_eq!(id["phone_number"], json!("+1 555 0100"), "UserInfo wins over the ID token");
        assert_eq!(id["name"], json!("Alice"), "unnamed claims stay with the ID token");
        assert_eq!(id["groups"], json!([]), "a claim the access token lacks is absent, not taken from the ID token");
    }

    #[tokio::test]
    async fn an_access_token_audience_when_given_must_match() {
        let h = Harness::new(|p| {
            p.upstream.access_token_claims = vec!["groups".into()];
            p.upstream.access_token_audience = Some("another-environment".into());
        })
        .await;
        h.ctl.lock().unwrap().access_claims = Some(json!({ "groups": ["admins"] }));
        let (back, _) = login(&h, &authorize_path(""), json!({ "sub": "alice" })).await;
        let (_, tokens) = exchange(&h, &query_of(&back)["code"], "").await;
        assert_eq!(claims_of(&tokens["access_token"])["groups"], json!([]), "aud environment-client is not another-environment");

        let h = Harness::new(|p| {
            p.upstream.access_token_claims = vec!["groups".into()];
            p.upstream.access_token_audience = Some("environment-client".into());
        })
        .await;
        h.ctl.lock().unwrap().access_claims = Some(json!({ "groups": ["admins"] }));
        let (back, _) = login(&h, &authorize_path(""), json!({ "sub": "alice" })).await;
        let (_, tokens) = exchange(&h, &query_of(&back)["code"], "").await;
        assert_eq!(claims_of(&tokens["access_token"])["groups"], json!(["admins"]));
    }

    #[tokio::test]
    async fn the_upstream_access_token_is_ignored_unless_asked_for() {
        let h = Harness::new(|_| {}).await;
        h.ctl.lock().unwrap().access_claims = Some(json!({ "groups": ["admins"] }));
        let (back, _) = login(&h, &authorize_path(""), json!({ "sub": "alice", "groups": ["staff"] })).await;
        let (_, tokens) = exchange(&h, &query_of(&back)["code"], "").await;
        assert_eq!(claims_of(&tokens["id_token"])["groups"], json!(["staff"]));
        assert_eq!(claims_of(&tokens["access_token"])["groups"], json!(["staff"]));
    }

    #[tokio::test]
    async fn a_client_hands_a_user_to_an_agent_even_with_no_user_present() {
        let h = Harness::new(|p| {
            p.agents = vec![agent("helper", &[MCP], delegating(1)), agent("plain", &[MCP], None), agent("elsewhere", &[MCP], delegating(1))];
            p.agents[2].id = "agent:other/elsewhere".into();
            p.clients[0].exchange_agents = vec!["agent:apps/helper".into(), "agent:apps/plain".into()];
        })
        .await;
        // The user is gone: the client holds their refresh token.
        let alice = json!({ "sub": "alice", "email": "alice@example.com", "groups": ["staff"] });
        let tokens = offline_tokens(&h, alice.clone()).await;
        h.ctl.lock().unwrap().claims = Some(alice);
        let (status, refreshed) = refresh(&h, &rt(&tokens), "").await;
        assert_eq!(status, StatusCode::OK, "{refreshed}");
        let user = refreshed["access_token"].as_str().unwrap().to_string();
        let handoff = |subject: &str, resource: &str| {
            let body = format!("grant_type={}&subject_token={subject}&subject_token_type={}&resource={}", form_encode(TOKEN_EXCHANGE), form_encode(ACCESS_TOKEN_TYPE), form_encode(resource));
            let h = &h;
            async move {
                let (status, _, body) = post_form(h, "/token", Some("notes.notes:s3cret"), &body).await;
                (status, serde_json::from_str::<Value>(&body).unwrap())
            }
        };

        let (status, v) = handoff(&user, "agent:apps/helper").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let c = claims_of(&v["access_token"]);
        assert_eq!((c["sub"].as_str(), c["aud"].as_str(), c["client_id"].as_str()), (Some("alice"), Some("agent:apps/helper"), Some("notes.notes")));
        assert!(c.get("act").is_none(), "the client hands the user over; it is not an actor");
        assert_eq!(c["handoff_by"], json!("notes.notes"));
        assert!(c["exp"].as_u64().unwrap() <= claims_of(&refreshed["access_token"])["exp"].as_u64().unwrap());
        let helper_ttl = h.app.runtime.load().providers[0].cfg.agents[0].token_ttl_secs;
        assert_eq!(v["expires_in"].as_u64(), Some(helper_ttl), "a handoff lives no longer than the Agent's own tokens");

        // The Agent takes it from there.
        let (status, d) = exchange_as(&h, "sa-helper", v["access_token"].as_str().unwrap(), "").await;
        assert_eq!(status, StatusCode::OK, "{d}");
        let c = claims_of(&d["access_token"]);
        assert_eq!((c["sub"].as_str(), c["email"].as_str(), c["aud"].as_str()), (Some("alice"), Some("alice@example.com"), Some(MCP)), "the ledger can name the user by address");
        assert_eq!(c["act"], json!({ "sub": "agent:apps/helper" }), "user → agent, one level");
        assert_eq!(c["handoff_by"], json!("notes.notes"), "the client that handed the user over stays named");

        let refused = |r: (StatusCode, Value), want: &str, why: &str| assert_eq!((r.0, r.1["error"].as_str()), (StatusCode::BAD_REQUEST, Some(want)), "{why}: {}", r.1);
        refused(handoff(&user, "agent:apps/plain").await, "invalid_target", "an Agent that may not act for users");
        refused(handoff(&user, "agent:other/elsewhere").await, "invalid_target", "not in tokenExchange.agents");
        refused(handoff(&user, "https://mcp.example.com/mcp").await, "invalid_target", "only Agents");
        refused(handoff(v["access_token"].as_str().unwrap(), "agent:apps/helper").await, "invalid_grant", "one hop: a token already for an Agent");
        let p = h.app.runtime.load().providers[0].clone();
        let now = super::now();
        h.app.store.put_grant("other-client", &Grant { provider: p.cfg.key.clone(), scope: "openid".into(), claims: json!({ "sub": "alice" }), expires: now + 60 }, None).await.unwrap();
        let theirs = jwt::sign(&p, "at+jwt", &json!({ "iss": p.cfg.issuer, "sub": "alice", "aud": "cli.public", "client_id": "cli.public", "iat": now, "exp": now + 60, "jti": "other-client" }), now).unwrap();
        refused(handoff(&theirs, "agent:apps/helper").await, "invalid_grant", "a token issued to another client");
        let own = d["access_token"].as_str().unwrap();
        refused(handoff(own, "agent:apps/helper").await, "invalid_grant", "a delegated token is not a user's own");
        let (status, _, body) = post_form(&h, "/token", None, &format!("grant_type={}&client_id=cli.public&subject_token={user}&subject_token_type={}&resource={}", form_encode(TOKEN_EXCHANGE), form_encode(ACCESS_TOKEN_TYPE), form_encode("agent:apps/helper"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("unauthorized_client"), "{body}");
    }

    #[tokio::test]
    async fn an_agent_exchanges_a_user_token_meant_for_it_for_one_that_acts_for_the_user() {
        let mut helper = agent("helper", &[MCP], delegating(1));
        helper.tools = vec!["github.*".into()];
        if let Some(d) = helper.delegation.as_mut() {
            d.max_scopes = vec!["github.read".into(), "github.write".into()];
        }
        let h = agent_harness(vec![helper, agent("second", &[MCP], None)]).await;
        let user = user_token(&h, "agent:apps/helper", "openid github.read github.write admin", &["staff"]).await;

        let (status, v) = exchange_as(&h, "sa-helper", &user, "").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["issued_token_type"], ACCESS_TOKEN_TYPE);
        let c = claims_of(&v["access_token"]);
        assert_eq!((c["sub"].as_str(), c["aud"].as_str(), c["client_id"].as_str()), (Some("alice"), Some(MCP), Some("agent:apps/helper")));
        assert_eq!(c["act"], json!({ "sub": "agent:apps/helper" }));
        assert_eq!(c["scope"], "github.read github.write", "the user's scopes within maxScopes, without openid");
        assert_eq!(c["agent_tools"], json!(["github.*"]));
        let user_exp = claims_of(&json!(user))["exp"].as_u64().unwrap();
        assert!(c["exp"].as_u64().unwrap() <= user_exp);
        assert_eq!(userinfo_status(&h, &v["access_token"]).await, StatusCode::FORBIDDEN, "no openid: a delegated token is for the resource, not userinfo");

        let (status, v) = exchange_as(&h, "sa-helper", &user, "&scope=github.read").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(claims_of(&v["access_token"])["scope"], "github.read");
        let (status, v) = exchange_as(&h, "sa-helper", &user, "&scope=admin").await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_scope")), "beyond maxScopes");

        let (status, v) = exchange_as(&h, "sa-second", &user, "").await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("unauthorized_client")), "second may not act for users");
        let for_mcp = user_token(&h, MCP, "openid github.read", &["staff"]).await;
        let (status, v) = exchange_as(&h, "sa-helper", &for_mcp, "").await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "the user's token was not for this agent");
        let (status, own) = as_workload(&h, "sa-helper", "grant_type=client_credentials").await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = exchange_as(&h, "sa-helper", own["access_token"].as_str().unwrap(), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "an agent's own token is no user's");
        let (status, _, _) = post_form(&h, "/token", Some("notes.notes:s3cret"), &format!("grant_type={}&subject_token={user}&subject_token_type={}", form_encode(TOKEN_EXCHANGE), form_encode(ACCESS_TOKEN_TYPE))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "token exchange is for Agents");
    }

    #[tokio::test]
    async fn delegation_groups_and_revocation_are_honoured() {
        let mut helper = agent("helper", &[MCP], delegating(1));
        if let Some(d) = helper.delegation.as_mut() {
            d.groups = vec!["agents-ok".into()];
        }
        let h = agent_harness(vec![helper]).await;
        let staff = user_token(&h, "agent:apps/helper", "openid github.read", &["staff"]).await;
        let (status, v) = exchange_as(&h, "sa-helper", &staff, "").await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "{v}");
        let ok = user_token(&h, "agent:apps/helper", "openid github.read", &["agents-ok"]).await;
        let (status, v) = exchange_as(&h, "sa-helper", &ok, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(claims_of(&v["access_token"])["agent_tools"], json!([]), "no spec.tools: the delegated token may call no tool");
        let (status, _, _) = post_form(&h, "/revoke", Some("notes.notes:s3cret"), &format!("token={ok}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(exchange_as(&h, "sa-helper", &ok, "").await.0, StatusCode::BAD_REQUEST, "a revoked user token cannot be exchanged");
    }

    #[tokio::test]
    async fn a_delegated_token_for_another_agent_is_re_exchanged_up_to_max_depth() {
        let mut first = agent("helper", &[MCP, "agent:apps/second"], delegating(1));
        first.tools = vec!["github.*".into(), "jira.*".into()];
        let mut second = agent("second", &[MCP], delegating(2));
        second.tools = vec!["github.read*".into()];
        let h = agent_harness(vec![first.clone(), second.clone()]).await;
        let user = user_token(&h, "agent:apps/helper", "openid github.read", &[]).await;
        let (status, hop1) = exchange_as(&h, "sa-helper", &user, &format!("&resource={}", form_encode("agent:apps/second"))).await;
        assert_eq!(status, StatusCode::OK, "{hop1}");
        let (status, hop2) = exchange_as(&h, "sa-second", hop1["access_token"].as_str().unwrap(), "").await;
        assert_eq!(status, StatusCode::OK, "{hop2}");
        let c = claims_of(&hop2["access_token"]);
        assert_eq!(c["sub"], "alice");
        assert_eq!(c["act"], json!({ "sub": "agent:apps/second", "act": { "sub": "agent:apps/helper" } }));
        assert_eq!(c["agent_tools"], json!(["github.read*"]), "within every agent on the way");

        if let Some(d) = second.delegation.as_mut() {
            d.max_depth = 1;
        }
        let h = agent_harness(vec![first, second]).await;
        let user = user_token(&h, "agent:apps/helper", "openid github.read", &[]).await;
        let (_, hop1) = exchange_as(&h, "sa-helper", &user, &format!("&resource={}", form_encode("agent:apps/second"))).await;
        let (status, v) = exchange_as(&h, "sa-second", hop1["access_token"].as_str().unwrap(), "").await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "past maxDepth");
    }

    #[tokio::test]
    async fn an_agent_exchanges_user_tokens_for_the_url_it_serves_and_no_other() {
        const PEERS: &str = "https://peers.b.example.com";
        let serving = Delegation { subject_audiences: vec![MCP.into()], ..delegating(1).unwrap() };
        let h = agent_harness(vec![agent("helper", &[PEERS], Some(serving)), agent("second", &[PEERS], delegating(1))]).await;
        let why = |r: &(StatusCode, Value)| r.1["error_description"].as_str().unwrap_or_default().to_string();
        let for_mcp = user_token(&h, MCP, "openid github.read", &[]).await;

        let (status, v) = exchange_as(&h, "sa-helper", &for_mcp, "").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let c = claims_of(&v["access_token"]);
        assert_eq!((c["sub"].as_str(), c["aud"].as_str()), (Some("alice"), Some(PEERS)));
        assert_eq!(c["act"], json!({ "sub": "agent:apps/helper" }));

        let refused = exchange_as(&h, "sa-second", &for_mcp, "").await;
        assert_eq!((refused.0, refused.1["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "an Agent that does not claim the URL");
        let elsewhere = user_token(&h, "https://elsewhere.example.com/mcp", "openid", &[]).await;
        let refused = exchange_as(&h, "sa-helper", &elsewhere, "").await;
        assert_eq!(refused.0, StatusCode::BAD_REQUEST, "a URL the hub does not claim");
        assert!(why(&refused).contains("not agent:apps/helper or one of https://mcp.example.com/mcp"), "{}", why(&refused));
        let own = exchange_as(&h, "sa-helper", v["access_token"].as_str().unwrap(), "").await;
        assert_eq!(own.0, StatusCode::BAD_REQUEST, "its own delegated token is not for the URL");
    }

    #[tokio::test]
    async fn exchange_refusals_name_what_was_expected_what_was_found_and_the_setting() {
        let mut helper = agent("helper", &[MCP, "agent:apps/second"], delegating(1));
        if let Some(d) = helper.delegation.as_mut() {
            d.max_scopes = vec!["github.read".into()];
        }
        let mut grouped = agent("shared", &[MCP], delegating(1));
        if let Some(d) = grouped.delegation.as_mut() {
            d.groups = vec!["agents-ok".into()];
        }
        let h = Harness::new(move |p| {
            p.agents = vec![helper, agent("second", &[MCP], delegating(2)), agent("stranger", &[MCP], None), grouped];
            p.clients[0].exchange_agents = vec!["agent:apps/stranger".into()];
        })
        .await;
        let why = |r: (StatusCode, Value)| r.1["error_description"].as_str().unwrap_or_default().to_string();
        let user = user_token(&h, "agent:apps/helper", "openid github.read github.write", &["staff"]).await;
        let resource = |r: &str| format!("&resource={}", form_encode(r));

        // E-3: the first hop asked for the MCP server, not the next Agent.
        let (status, for_mcp) = exchange_as(&h, "sa-helper", &user, &resource(MCP)).await;
        assert_eq!(status, StatusCode::OK, "{for_mcp}");
        assert_eq!(
            why(exchange_as(&h, "sa-second", for_mcp["access_token"].as_str().unwrap(), "").await),
            "subject_token's aud is https://mcp.example.com/mcp, not agent:apps/second: the token passed to agent:apps/second must be requested with resource=agent:apps/second, which the Agent or client requesting it must list in its audiences, or with a resource in the Agent's delegation.subjectAudiences"
        );
        assert_eq!(why(exchange_as(&h, "sa-helper", &user, "").await), "resource is required: agent:apps/helper has several audiences (https://mcp.example.com/mcp, agent:apps/second); name one");
        assert_eq!(
            why(exchange_as(&h, "sa-helper", &user, &resource("https://other.example.com/mcp")).await),
            "resource https://other.example.com/mcp is not one of agent:apps/helper's audiences (https://mcp.example.com/mcp, agent:apps/second): request one of them, or add it to the Agent's spec.audiences"
        );
        assert_eq!(
            why(exchange_as(&h, "sa-helper", &user, &format!("{}&scope=github.write", resource(MCP))).await),
            "scope github.write is beyond what this token may carry: the subject token grants [openid, github.read, github.write] and the Agent's delegation.maxScopes allows [github.read]"
        );
        assert_eq!(why(exchange_as(&h, "sa-helper", &user, &format!("{}&scope=openid", resource(MCP))).await), "scope openid is for a user's own login, never a token acting for them");
        let for_stranger = user_token(&h, "agent:apps/stranger", "openid", &["staff"]).await;
        assert_eq!(
            why(exchange_as(&h, "sa-stranger", &for_stranger, "").await),
            "agent:apps/stranger may not act for users: set delegation.enabled on the Agent (its IdentityProvider's allowedDelegation must admit its namespace)"
        );
        let for_grouped = user_token(&h, "agent:apps/shared", "openid", &["staff", "eng"]).await;
        assert_eq!(why(exchange_as(&h, "sa-shared", &for_grouped, "").await), "agent:apps/shared may not act for this user: the user's groups (staff, eng) include none of the Agent's delegation.groups (agents-ok)");

        let own = user_token(&h, MCP, "openid", &["staff"]).await;
        let (_, _, body) = post_form(&h, "/token", Some("notes.notes:s3cret"), &format!("grant_type={}&subject_token={own}&subject_token_type={}{}", form_encode(TOKEN_EXCHANGE), form_encode(ACCESS_TOKEN_TYPE), resource("agent:apps/stranger"))).await;
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error_description"], "resource agent:apps/stranger is not an Agent this client may hand users to: it must be an enabled Agent with delegation.enabled, named in this OIDCClient's tokenExchange.agents");
        let (_, _, body) = post_form(&h, "/token", None, "grant_type=client_credentials&client_id=cli.public").await;
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error_description"], "client_credentials needs a Confidential client: this OIDCClient's clientType is Public");
    }

    async fn jag(h: &Harness, claims: Value) -> String {
        let resp = reqwest::Client::new().post(format!("{}/sign-jag", loopback(&h.upstream))).body(claims.to_string()).send().await.unwrap();
        resp.text().await.unwrap()
    }

    fn jag_claims(h: &Harness, client_id: &str, jti: &str) -> Value {
        json!({ "iss": h.upstream, "aud": ISSUER, "sub": "alice", "email": "alice@example.com", "groups": ["staff"], "client_id": client_id, "jti": jti, "exp": now() + 300, "iat": now(), "scope": "github.read github.write" })
    }

    #[tokio::test]
    async fn an_id_jag_from_the_upstream_gets_its_client_a_token_for_the_user_once() {
        let h = agent_harness(vec![agent("helper", &[MCP], delegating(1)), agent("second", &[MCP], None)]).await;
        let assertion = jag(&h, jag_claims(&h, "agent:apps/helper", "j1")).await;
        let body = format!("grant_type={}&assertion={assertion}&scope=github.read", form_encode(JWT_BEARER));
        let (status, v) = as_workload(&h, "sa-helper", &body).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let c = claims_of(&v["access_token"]);
        assert_eq!((c["sub"].as_str(), c["aud"].as_str(), c["scope"].as_str()), (Some("alice"), Some(MCP), Some("github.read")));
        assert_eq!(c["act"], json!({ "sub": "agent:apps/helper" }));
        let (status, v) = as_workload(&h, "sa-helper", &body).await;
        assert_eq!((status, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "replayed");

        let other = jag(&h, jag_claims(&h, "agent:apps/helper", "j2")).await;
        let (status, _) = as_workload(&h, "sa-second", &format!("grant_type={}&assertion={other}", form_encode(JWT_BEARER))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "issued to another client");
        let mut wrong_aud = jag_claims(&h, "agent:apps/helper", "j3");
        wrong_aud["aud"] = json!("https://other.example.com");
        let (status, _) = as_workload(&h, "sa-helper", &format!("grant_type={}&assertion={}", form_encode(JWT_BEARER), jag(&h, wrong_aud).await)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "for another authorization server");
        let (status, _) = as_workload(&h, "sa-helper", &format!("grant_type={}&assertion={}&scope=admin", form_encode(JWT_BEARER), jag(&h, jag_claims(&h, "agent:apps/helper", "j4")).await)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "beyond the assertion's scopes");

        let for_notes = jag(&h, jag_claims(&h, "notes.notes", "j5")).await;
        let (status, _, body) = post_form(&h, "/token", Some("notes.notes:s3cret"), &format!("grant_type={}&assertion={for_notes}", form_encode(JWT_BEARER))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let c = claims_of(&serde_json::from_str::<Value>(&body).unwrap()["access_token"]);
        assert_eq!((c["sub"].as_str(), c["aud"].as_str()), (Some("alice"), Some("notes.notes")));
        assert!(c.get("act").is_none(), "a client's own user token");
        let for_public = jag(&h, jag_claims(&h, "cli.public", "j6")).await;
        let (status, _, body) = post_form(&h, "/token", None, &format!("grant_type={}&client_id=cli.public&assertion={for_public}", form_encode(JWT_BEARER))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["error_description"], "an ID-JAG needs a Confidential client or an Agent: this OIDCClient's clientType is Public");
    }

    #[test]
    fn standard_claims_pass_through_and_groups_come_from_the_configured_claim() {
        let up: Map<String, Value> = serde_json::from_value(json!({ "sub": "u", "email": "e", "roles": "a, b", "groups": ["ignored"], "custom": 1 })).unwrap();
        let c = user_claims(&up, "roles");
        assert_eq!(Value::Object(c.clone()), json!({ "email": "e", "groups": ["a", "b"] }));
        assert_eq!(scoped_claims(&Value::Object(c.clone()), "openid"), Map::new());
        assert_eq!(Value::Object(scoped_claims(&Value::Object(c), "openid email")), json!({ "email": "e" }));
    }
}
