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
//!    access token (`at+jwt`) and an ID token.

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

use crate::config::{ProviderRt, Runtime};
use crate::jwt;
use crate::metrics::METRICS;
use crate::store::{Code, CodeUse, Grant, Pending, Session, Store};
use crate::upstream::{self, Upstreams};

/// Authorization codes live this long.
pub const CODE_TTL: u64 = 60;
/// An upstream login must come back within this long.
pub const LOGIN_TTL: u64 = 600;

pub struct App {
    pub runtime: ArcSwap<Runtime>,
    pub store: Store,
    pub upstreams: Upstreams,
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

/// The PKCE S256 challenge of a verifier.
pub fn s256(verifier: &str) -> String {
    b64url(&Sha256::digest(verifier.as_bytes()))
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
}

// ---- Responses ----

fn respond(status: StatusCode, content_type: &str, body: impl Into<Body>) -> Response {
    let mut r = Response::new(body.into());
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap_or(HeaderValue::from_static("text/plain")));
    r
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    let mut r = respond(status, "application/json", v.to_string());
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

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

fn token_error(status: StatusCode, error: &str, description: &str) -> Response {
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

fn groups(claims: &Value) -> Vec<&str> {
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
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "email", "address", "phone", "groups"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "azp", "name", "family_name", "given_name", "middle_name", "nickname",
            "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at", "email", "email_verified", "address",
            "phone_number", "phone_number_verified", "groups"],
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "authorization_response_iss_parameter_supported": true,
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
    let Some(client) = p.cfg.client(client_id) else { return error_page(StatusCode::BAD_REQUEST, "The client is not registered with this issuer.") };
    let Some(redirect_uri) = q.get("redirect_uri") else { return error_page(StatusCode::BAD_REQUEST, "The request names no redirect_uri.") };
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return error_page(StatusCode::BAD_REQUEST, "The redirect_uri is not registered for this client.");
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
        (None, None) if client.require_pkce => return fail("invalid_request", "this client must use PKCE (S256)"),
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
    let request = AuthRequest {
        client_id: client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        scope: q.get("scope").cloned().unwrap_or_default(),
        state: state.map(str::to_string),
        nonce: q.get("nonce").cloned(),
        code_challenge: challenge,
        resource: q.get("resource").cloned(),
    };

    let now = now();
    let session = match cookie(headers, &session_cookie_name(p)).map(|id| app.store.session(id, &p.cfg.key, now)) {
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
            Some(s) if !force => issue_code(app, p, &request, &s, Vec::new()),
            _ => fail("login_required", "no current login at the issuer"),
        };
    }
    match session {
        Some(s) if !force => issue_code(app, p, &request, &s, Vec::new()),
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
    if let Err(e) = app.store.put_pending(&state, &pending) {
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
    let pending = match q.get("state").map(|s| app.store.take_pending(s, now)) {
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
    };
    let sid = random_token();
    if let Err(e) = app.store.put_session(&sid, &session) {
        log::error!("{}: {e}", p.cfg.key);
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "server_error", "the session could not be saved", &[clear_binding]);
    }
    METRICS.logins.with_label_values(&["ok"]).inc();
    log::info!("{}: login sub={} for client {}", p.cfg.key, session.sub, req.client_id);
    let cookies = vec![clear_binding, set_cookie(p, &session_cookie_name(p), &sid, p.cfg.session_ttl_secs)];
    issue_code(app, p, req, &session, cookies)
}

fn issue_code(app: &App, p: &ProviderRt, req: &AuthRequest, session: &Session, cookies: Vec<String>) -> Response {
    let Some(client) = p.cfg.client(&req.client_id) else { return error_page(StatusCode::BAD_REQUEST, "The client is no longer registered.") };
    if !client.allowed_groups.is_empty() && !groups(&session.claims).iter().any(|g| client.allowed_groups.iter().any(|a| a == g)) {
        log::info!("{}: sub={} is in none of client {}'s allowedGroups", p.cfg.key, session.sub, client.client_id);
        return client_error(p, &req.redirect_uri, req.state.as_deref(), "access_denied", "you are not in a group allowed to use this application", &cookies);
    }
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
    };
    if let Err(e) = app.store.put_code(&code, &grant) {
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
fn authenticate(p: &ProviderRt, headers: &HeaderMap, form: &HashMap<String, String>) -> Result<String, Response> {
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
    let client = p.cfg.client(&id).ok_or_else(unauthorized)?;
    match (&client.secret_sha256, secret) {
        (Some(want), Some(got)) if bool::from(sha256_hex(&got).as_bytes().ct_eq(want.as_bytes())) => Ok(id),
        (None, None) => Ok(id),
        _ => Err(unauthorized()),
    }
}

fn token(app: &App, p: &ProviderRt, headers: &HeaderMap, body: &str) -> Response {
    let form = match params(body) {
        Ok(f) => f,
        Err(e) => return token_error(StatusCode::BAD_REQUEST, "invalid_request", &e),
    };
    let client_id = match authenticate(p, headers, &form) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return token_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "only authorization_code is supported");
    }
    let Some(code) = form.get("code") else { return token_error(StatusCode::BAD_REQUEST, "invalid_request", "code is required") };
    let now = now();
    let grant = match app.store.use_code(code, now) {
        Ok(CodeUse::Fresh(g)) => g,
        Ok(CodeUse::Reused(jtis)) => {
            METRICS.code_replays.inc();
            log::warn!("{}: authorization code replayed; revoking {} token(s) it produced", p.cfg.key, jtis.len());
            if let Err(e) = app.store.revoke(&jtis) {
                log::error!("{}: {e}", p.cfg.key);
            }
            return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code was already used");
        }
        Ok(CodeUse::Unknown) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code is unknown or expired"),
        Err(e) => {
            log::error!("{}: {e}", p.cfg.key);
            return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "try again");
        }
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
        (None, None) => client_id.clone(),
    };
    let jti = random_token();
    let access_exp = now + p.cfg.access_ttl_secs;
    let access_claims = json!({
        "iss": p.cfg.issuer, "sub": grant.sub, "aud": audience, "client_id": client_id, "scope": grant.scope,
        "iat": now, "exp": access_exp, "jti": jti, "auth_time": grant.auth_time,
    });
    let access = match jwt::sign(p, "at+jwt", &access_claims, now) {
        Ok(t) => t,
        Err(e) => {
            log::error!("{}: {e}", p.cfg.key);
            return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "tokens could not be signed");
        }
    };
    let mut response = json!({ "access_token": access, "token_type": "Bearer", "expires_in": p.cfg.access_ttl_secs, "scope": grant.scope });
    if grant.scope.split(' ').any(|s| s == "openid") {
        let mut id = scoped_claims(&grant.claims, &grant.scope);
        let digest = Sha256::digest(access.as_bytes());
        for (k, v) in [
            ("iss", json!(p.cfg.issuer)),
            ("sub", json!(grant.sub)),
            ("aud", json!(client_id)),
            ("azp", json!(client_id)),
            ("iat", json!(now)),
            ("exp", json!(now + p.cfg.id_ttl_secs)),
            ("auth_time", json!(grant.auth_time)),
            ("at_hash", json!(b64url(&digest[..16]))),
        ] {
            id.insert(k.into(), v);
        }
        if let Some(n) = &grant.nonce {
            id.insert("nonce".into(), json!(n));
        }
        match jwt::sign(p, "JWT", &Value::Object(id), now) {
            Ok(t) => response["id_token"] = json!(t),
            Err(e) => {
                log::error!("{}: {e}", p.cfg.key);
                return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "tokens could not be signed");
            }
        }
    }
    let stored = Grant { provider: p.cfg.key.clone(), scope: grant.scope.clone(), claims: with_sub(&grant.claims, &grant.sub), expires: access_exp };
    if let Err(e) = app.store.put_grant(&jti, &stored).and_then(|()| app.store.code_issued(code, std::slice::from_ref(&jti))) {
        log::error!("{}: {e}", p.cfg.key);
        return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "try again");
    }
    METRICS.tokens.inc();
    json_response(StatusCode::OK, &response)
}

fn with_sub(claims: &Value, sub: &str) -> Value {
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

fn userinfo(app: &App, p: &ProviderRt, headers: &HeaderMap, method: &Method, body: &str) -> Response {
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
    let Ok(claims) = jwt::verify(p, &token, "at+jwt") else { return bearer_error(StatusCode::UNAUTHORIZED, "invalid_token") };
    let Some(grant) = claims.get("jti").and_then(Value::as_str).and_then(|j| app.store.grant(j, now).ok().flatten()) else {
        return bearer_error(StatusCode::UNAUTHORIZED, "invalid_token");
    };
    if grant.provider != p.cfg.key {
        return bearer_error(StatusCode::UNAUTHORIZED, "invalid_token");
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
        ("/token", &Method::POST) => token(&app, &p, &headers, &form()),
        ("/userinfo", &Method::GET | &Method::POST) => userinfo(&app, &p, &headers, &method, &form()),
        ("/.well-known/openid-configuration" | "/.well-known/oauth-authorization-server" | "/keys" | "/authorize" | "/callback" | "/token" | "/userinfo", _) => {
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

    /// An upstream OpenID provider on a real port. Its "code" is the claims
    /// it should put in the ID token, base64url JSON, so a test can log in as
    /// anyone. Its token endpoint checks portus-idp's client credentials.
    async fn mock_upstream() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut signer_cfg = provider(&base, "unused");
        signer_cfg.key = "upstream".into();
        let signer = Arc::new(ProviderRt::build(&signer_cfg).unwrap());
        let disc = json!({
            "issuer": base, "authorization_endpoint": format!("{base}/auth"), "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/keys"), "userinfo_endpoint": format!("{base}/userinfo"),
        });
        let jwks = signer.jwks_json.clone();
        let (s2, b2) = (signer.clone(), base.clone());
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(move || { let d = disc.clone(); async move { axum::Json(d) } }))
            .route("/keys", get(move || { let j = jwks.clone(); async move { ([(header::CONTENT_TYPE, "application/json")], j) } }))
            .route("/userinfo", get(|| async { axum::Json(json!({ "sub": "alice", "phone_number": "+1 555 0100" })) }))
            .route(
                "/token",
                post(move |headers: HeaderMap, body: String| {
                    let (signer, base) = (s2.clone(), b2.clone());
                    async move {
                        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                        if auth != format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("up-client:up-secret")) {
                            return (StatusCode::UNAUTHORIZED, axum::Json(json!({ "error": "invalid_client" })));
                        }
                        let form = params(&body).unwrap();
                        assert!(form.contains_key("code_verifier"), "portus-idp uses PKCE upstream");
                        let mut claims: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&form["code"]).unwrap()).unwrap();
                        claims["iss"] = json!(base);
                        claims["aud"] = json!("up-client");
                        claims["exp"] = json!(now() + 300);
                        claims["iat"] = json!(now());
                        let id_token = jwt::sign(&signer, "JWT", &claims, now()).unwrap();
                        (StatusCode::OK, axum::Json(json!({ "id_token": id_token, "access_token": "up-at", "token_type": "Bearer" })))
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
    }

    impl Harness {
        async fn new(edit: impl FnOnce(&mut portus_types::idp::Provider)) -> Self {
            let upstream = mock_upstream().await;
            let mut p = provider(ISSUER, &upstream);
            p.clients.push(Client {
                client_id: "cli.public".into(),
                secret_sha256: None,
                redirect_uris: vec!["http://127.0.0.1:9999/cb".into()],
                allowed_groups: Vec::new(),
                require_pkce: true,
            });
            edit(&mut p);
            let app = Arc::new(App {
                runtime: ArcSwap::from_pointee(Runtime::build(&IdpConfig { providers: vec![p] })),
                store: Store::memory().unwrap(),
                upstreams: Upstreams::new(portus_types::jwks::client()),
            });
            let router = Router::new().fallback(handle).with_state(app.clone());
            Self { app, router, upstream }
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
        let id = jwt::verify(&p, tokens["id_token"].as_str().unwrap(), "JWT").unwrap();
        assert_eq!((id["sub"].as_str(), id["aud"].as_str(), id["nonce"].as_str()), (Some("alice"), Some("notes.notes"), Some("n-1")));
        assert_eq!(id["email"], "alice@example.com");
        assert_eq!(id["groups"], json!(["notes-users", "staff"]), "groups scope releases groups");
        assert!(id.get("secret_claim").is_none(), "only standard claims pass through");
        assert!(id.get("phone_number").is_none(), "no phone scope");
        let access = tokens["access_token"].as_str().unwrap();
        let at = jwt::verify(&p, access, "at+jwt").unwrap();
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
        let (_, _, keys) = h.get("/keys", "").await;
        assert!(portus_types::jwks::looks_like_jwks(&keys));
        let (status, _, _) = h.send(Method::POST, "/keys", &[], "").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let (status, _, _) = h.get("/nothing", "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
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
