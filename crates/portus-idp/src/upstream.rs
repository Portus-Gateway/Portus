//! The upstream OpenID provider logins are handed to (Okta, Keycloak, ...):
//! its discovery document and keys, the authorization request portus-idp
//! sends the browser to, the code exchange and ID-token check on return, and
//! the refresh that re-asks it whether a user may still log in.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use portus_types::idp::{Upstream, UpstreamLogout};
use portus_types::jwks::{JwksClient, MAX_BODY_BYTES};
use reqwest::Method;
use serde::Deserialize;
use serde_json::Value;

/// How long a discovery document and its JWKS are trusted before refetching.
const CACHE_FOR: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
}

struct Cached {
    discovery: Discovery,
    jwks: jsonwebtoken::jwk::JwkSet,
    at: Instant,
}

/// Discovery and keys per upstream issuer.
///
/// The upstream's discovery document names the other URLs fetched, so every
/// request is held to the rules for user-named URLs (`portus_types::jwks`):
/// https (http only to a `*.svc` Service), never a link-local or metadata
/// address, a bounded answer. Requests carrying credentials follow no redirect.
pub struct Upstreams {
    open: JwksClient,
    credentialed: JwksClient,
    cache: Mutex<HashMap<String, std::sync::Arc<Cached>>>,
}

/// A verified upstream login.
#[derive(Debug, Clone, PartialEq)]
pub struct Login {
    pub sub: String,
    /// The upstream's claims (ID token, then userinfo for what it lacked).
    pub claims: serde_json::Map<String, Value>,
    pub auth_time: Option<u64>,
    /// The upstream's refresh token, when it gave one.
    pub refresh_token: Option<String>,
    /// What ending the upstream's session at logout needs: its ID token
    /// (`EndSession`) or its session id (`Redirect`); None when the
    /// IdentityProvider does not end upstream sessions or the login gave
    /// nothing to end it with.
    pub logout_hint: Option<String>,
}

/// The upstream's answer to a refresh.
#[derive(Debug, Clone, PartialEq)]
pub struct Refreshed {
    /// Fresh claims, when the upstream sent an ID token or answered userinfo.
    pub claims: Option<serde_json::Map<String, Value>>,
    /// A new refresh token, when the upstream rotated it.
    pub refresh_token: Option<String>,
}

/// Why a refresh at the upstream did not succeed.
#[derive(Debug, Clone, PartialEq)]
pub enum RefreshError {
    /// The upstream said no (the user or grant is gone): stop the family.
    Refused(String),
    /// The upstream could not be asked: try again later.
    Unavailable(String),
}

impl Upstreams {
    /// `extra_ca`: PEM CA certificates upstreams' certificates may chain to,
    /// besides the public roots.
    pub fn new(extra_ca: Option<&[u8]>) -> Result<Self, String> {
        Ok(Self {
            open: JwksClient::trusting(extra_ca)?,
            credentialed: JwksClient::without_redirects_trusting(extra_ca)?,
            cache: Mutex::new(HashMap::new()),
        })
    }

    async fn get_json(&self, url: &str) -> Result<Value, String> {
        let (status, body) = self.open.execute(self.open.request(Method::GET, url), MAX_BODY_BYTES).await.map_err(|e| format!("GET {url}: {e}"))?;
        if !(200..300).contains(&status) {
            return Err(format!("GET {url}: HTTP {status}"));
        }
        serde_json::from_slice(&body).map_err(|e| format!("GET {url}: {e}"))
    }

    async fn load(&self, issuer: &str, force: bool) -> Result<std::sync::Arc<Cached>, String> {
        if !force
            && let Some(c) = self.cache.lock().ok().and_then(|m| m.get(issuer).cloned())
            && c.at.elapsed() < CACHE_FOR
        {
            return Ok(c);
        }
        let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
        let discovery: Discovery = serde_json::from_value(self.get_json(&url).await?).map_err(|e| format!("{url}: {e}"))?;
        if discovery.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
            return Err(format!("{url} names issuer {}, not {issuer}", discovery.issuer));
        }
        let jwks: jsonwebtoken::jwk::JwkSet = serde_json::from_value(self.get_json(&discovery.jwks_uri).await?).map_err(|e| format!("{}: {e}", discovery.jwks_uri))?;
        let cached = std::sync::Arc::new(Cached { discovery, jwks, at: Instant::now() });
        if let Ok(mut m) = self.cache.lock() {
            m.insert(issuer.to_string(), cached.clone());
        }
        Ok(cached)
    }

    pub async fn discovery(&self, up: &Upstream) -> Result<Discovery, String> {
        Ok(self.load(&up.issuer, false).await?.discovery.clone())
    }

    /// POST to the upstream's token endpoint as its client. Ok carries the
    /// HTTP status and the JSON body; Err means no usable answer.
    async fn token_request(&self, cached: &Cached, up: &Upstream, form: &[(&str, &str)]) -> Result<(reqwest::StatusCode, Value), String> {
        let request = self
            .credentialed
            .request(Method::POST, &cached.discovery.token_endpoint)
            .basic_auth(form_encode(&up.client_id), Some(form_encode(&up.client_secret)))
            .form(form);
        let (status, body) = self.credentialed.execute(request, MAX_BODY_BYTES).await.map_err(|e| format!("upstream token endpoint: {e}"))?;
        let status = reqwest::StatusCode::from_u16(status).map_err(|e| format!("upstream token endpoint: {e}"))?;
        let body = serde_json::from_slice(&body).map_err(|e| format!("upstream token response (HTTP {status}): {e}"))?;
        Ok((status, body))
    }

    /// Revoke an upstream refresh token at its revocation endpoint (RFC 7009)
    /// as the upstream's client.
    pub async fn revoke(&self, up: &Upstream, token: &str) -> Result<(), String> {
        let cached = self.load(&up.issuer, false).await?;
        let url = cached.discovery.revocation_endpoint.as_deref().ok_or("the upstream advertises no revocation_endpoint")?;
        let request = self
            .credentialed
            .request(Method::POST, url)
            .basic_auth(form_encode(&up.client_id), Some(form_encode(&up.client_secret)))
            .form(&[("token", token), ("token_type_hint", "refresh_token")]);
        match self.credentialed.execute(request, MAX_BODY_BYTES).await.map_err(|e| format!("upstream revocation endpoint: {e}"))? {
            (s, _) if (200..300).contains(&s) => Ok(()),
            (s, _) => Err(format!("upstream revocation endpoint answered HTTP {s}")),
        }
    }

    /// Verify an ID token, once more with refetched keys if they may have
    /// rotated since they were cached.
    async fn verified_id_token(&self, cached: &Cached, up: &Upstream, token: &str, nonce: Option<&str>, now: u64) -> Result<serde_json::Map<String, Value>, String> {
        let want = Want { what: "upstream ID token", typ: None, audience: &up.client_id, nonce };
        match check_jwt(cached, up, token, &want, now) {
            Ok(c) => Ok(c),
            Err(_) => {
                let fresh = self.load(&up.issuer, true).await?;
                check_jwt(&fresh, up, token, &want, now)
            }
        }
    }

    /// The claims `up.access_token_claims` names, from the upstream's
    /// access token. It came straight from the upstream's token endpoint, so
    /// its signature and issuer are checked, and its audience only when
    /// `access_token_audience` says what it is (WorkOS sets the environment's
    /// client id); it must be for the same `sub`.
    /// Best effort: a token that is not such a JWT gives nothing, so the
    /// user gets fewer claims, never more.
    async fn access_token_claims(&self, cached: &Cached, up: &Upstream, token: &str, sub: &str, now: u64) -> serde_json::Map<String, Value> {
        if up.access_token_claims.is_empty() {
            return serde_json::Map::new();
        }
        self.verified_access_token(cached, up, token, sub, now).await.into_iter().filter(|(k, _)| up.access_token_claims.iter().any(|n| n == k)).collect()
    }

    /// The upstream's access token's claims, checked as
    /// [`Self::access_token_claims`] describes; empty when it is not such a JWT.
    async fn verified_access_token(&self, cached: &Cached, up: &Upstream, token: &str, sub: &str, now: u64) -> serde_json::Map<String, Value> {
        let want = Want { what: "upstream access token", typ: None, audience: up.access_token_audience.as_deref().unwrap_or_default(), nonce: None };
        let checked = match check_jwt(cached, up, token, &want, now) {
            Ok(c) => Ok(c),
            Err(_) => match self.load(&up.issuer, true).await {
                Ok(fresh) => check_jwt(&fresh, up, token, &want, now),
                Err(e) => Err(e),
            },
        };
        match checked {
            Ok(c) if c.get("sub").and_then(Value::as_str) == Some(sub) => c,
            Ok(_) => {
                log::warn!("upstream {}: access token names another subject; its claims are ignored", up.issuer);
                serde_json::Map::new()
            }
            Err(e) => {
                log::warn!("upstream {}: no claims from the access token: {e}", up.issuer);
                serde_json::Map::new()
            }
        }
    }

    /// Verify an Identity Assertion JWT Authorization Grant the upstream
    /// issued for `audience` (this issuer): its claims, which carry `sub`,
    /// `client_id`, `jti` and `exp`.
    pub async fn verify_id_jag(&self, up: &Upstream, token: &str, audience: &str, now: u64) -> Result<serde_json::Map<String, Value>, String> {
        let want = Want { what: "ID-JAG", typ: Some("oauth-id-jag+jwt"), audience, nonce: None };
        let cached = self.load(&up.issuer, false).await?;
        let claims = match check_jwt(&cached, up, token, &want, now) {
            Ok(c) => c,
            Err(_) => check_jwt(&*self.load(&up.issuer, true).await?, up, token, &want, now)?,
        };
        for c in ["sub", "client_id", "jti"] {
            if !claims.get(c).and_then(Value::as_str).is_some_and(|v| !v.is_empty()) {
                return Err(format!("ID-JAG has no {c}"));
            }
        }
        Ok(claims)
    }

    /// userinfo for `access_token`, if it answers for `sub`; best effort.
    async fn userinfo(&self, cached: &Cached, access_token: &str, sub: &str) -> Option<serde_json::Map<String, Value>> {
        let url = cached.discovery.userinfo_endpoint.as_ref()?;
        let request = self.credentialed.request(Method::GET, url).bearer_auth(access_token);
        let (status, body) = self.credentialed.execute(request, MAX_BODY_BYTES).await.ok()?;
        if !(200..300).contains(&status) {
            return None;
        }
        match serde_json::from_slice::<Value>(&body).ok()? {
            Value::Object(info) if info.get("sub").and_then(Value::as_str) == Some(sub) => Some(info),
            _ => None,
        }
    }

    /// Exchange the upstream's code and verify its ID token.
    pub async fn finish(&self, up: &Upstream, code: &str, redirect_uri: &str, verifier: &str, nonce: &str, now: u64) -> Result<Login, String> {
        let cached = self.load(&up.issuer, false).await?;
        let form = [("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirect_uri), ("code_verifier", verifier)];
        let (status, body) = self.token_request(&cached, up, &form).await?;
        if !status.is_success() {
            return Err(format!("upstream token endpoint: HTTP {status}: {}", body.get("error").and_then(Value::as_str).unwrap_or("?")));
        }
        let id_token = body.get("id_token").and_then(Value::as_str).ok_or("upstream returned no id_token")?;
        let mut claims = self.verified_id_token(&cached, up, id_token, Some(nonce), now).await?;
        let sub = claims.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("upstream ID token has no sub")?.to_string();
        let (from_access, info) = match body.get("access_token").and_then(Value::as_str) {
            Some(at) => (self.access_token_claims(&cached, up, at, &sub, now).await, self.userinfo(&cached, at, &sub).await),
            None => (serde_json::Map::new(), None),
        };
        let logout_hint = up.logout.as_ref().map(|UpstreamLogout::EndSession| id_token.to_string());
        merge_sources(up, &mut claims, from_access, info);
        let auth_time = claims.get("auth_time").and_then(Value::as_u64);
        let refresh_token = body.get("refresh_token").and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string);
        Ok(Login { sub, claims, auth_time, refresh_token, logout_hint })
    }

    /// Ask the upstream again for `sub` with its refresh token. A refused
    /// refresh (`invalid_grant`, or the client no longer allowed) means the
    /// user may not log in any more.
    pub async fn refresh(&self, up: &Upstream, refresh_token: &str, sub: &str, now: u64) -> Result<Refreshed, RefreshError> {
        let cached = self.load(&up.issuer, false).await.map_err(RefreshError::Unavailable)?;
        let form = [("grant_type", "refresh_token"), ("refresh_token", refresh_token)];
        let (status, body) = self.token_request(&cached, up, &form).await.map_err(RefreshError::Unavailable)?;
        if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(RefreshError::Unavailable(format!("upstream token endpoint: HTTP {status}")));
        }
        if !status.is_success() {
            return Err(RefreshError::Refused(format!("upstream refused the refresh: HTTP {status}: {}", body.get("error").and_then(Value::as_str).unwrap_or("?"))));
        }
        let mut claims = match body.get("id_token").and_then(Value::as_str) {
            Some(t) => Some(self.verified_id_token(&cached, up, t, None, now).await.map_err(RefreshError::Refused)?),
            None => None,
        };
        if let Some(c) = &claims
            && c.get("sub").and_then(Value::as_str) != Some(sub)
        {
            return Err(RefreshError::Refused("upstream refresh named another subject".into()));
        }
        if let Some(at) = body.get("access_token").and_then(Value::as_str) {
            let from_access = self.access_token_claims(&cached, up, at, sub, now).await;
            let info = self.userinfo(&cached, at, sub).await;
            if claims.is_some() || !from_access.is_empty() || info.is_some() {
                let c = claims.get_or_insert_with(|| serde_json::Map::from_iter([("sub".to_string(), Value::String(sub.to_string()))]));
                merge_sources(up, c, from_access, info);
            }
        }
        let refresh_token = body.get("refresh_token").and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string);
        Ok(Refreshed { claims, refresh_token })
    }
}

/// Put each claim where its source says: one named for the access token or
/// userinfo comes only from there (absent there, absent here); the rest come
/// from the ID token, with userinfo filling in what it left out.
fn merge_sources(up: &Upstream, claims: &mut serde_json::Map<String, Value>, from_access: serde_json::Map<String, Value>, info: Option<serde_json::Map<String, Value>>) {
    for name in up.access_token_claims.iter().chain(&up.userinfo_claims) {
        claims.remove(name);
    }
    claims.extend(from_access);
    for (k, v) in info.into_iter().flatten() {
        if up.userinfo_claims.contains(&k) {
            claims.insert(k, v);
        } else if !up.access_token_claims.contains(&k) {
            claims.entry(k).or_insert(v);
        }
    }
}

/// What a JWT from the upstream must be.
struct Want<'a> {
    what: &'a str,
    /// The `typ` header it must carry, if any.
    typ: Option<&'a str>,
    audience: &'a str,
    /// The nonce we sent (a refresh and an ID-JAG carry none).
    nonce: Option<&'a str>,
}

/// Check a JWT the upstream signed: key, algorithm, issuer, audience, expiry
/// and what `want` adds.
fn check_jwt(cached: &Cached, up: &Upstream, token: &str, want: &Want, now: u64) -> Result<serde_json::Map<String, Value>, String> {
    let what = want.what;
    let header = jsonwebtoken::decode_header(token).map_err(|e| format!("{what}: {e}"))?;
    if let Some(typ) = want.typ
        && !header.typ.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(typ))
    {
        return Err(format!("{what} is not typ {typ}"));
    }
    let jwk = match &header.kid {
        Some(kid) => cached.jwks.find(kid),
        None => cached.jwks.keys.first(),
    }
    .ok_or(format!("{what} signed with an unknown key"))?;
    let key = jsonwebtoken::DecodingKey::from_jwk(jwk).map_err(|e| format!("upstream key: {e}"))?;
    if !matches!(header.alg, jsonwebtoken::Algorithm::RS256 | jsonwebtoken::Algorithm::RS384 | jsonwebtoken::Algorithm::RS512 | jsonwebtoken::Algorithm::PS256 | jsonwebtoken::Algorithm::ES256 | jsonwebtoken::Algorithm::ES384 | jsonwebtoken::Algorithm::EdDSA) {
        return Err(format!("{what} algorithm {:?} not accepted", header.alg));
    }
    let mut v = jsonwebtoken::Validation::new(header.alg);
    v.set_issuer(&[&up.issuer, &cached.discovery.issuer]);
    if want.audience.is_empty() {
        v.validate_aud = false;
    } else {
        v.set_audience(&[want.audience]);
    }
    v.leeway = 60;
    let claims = jsonwebtoken::decode::<serde_json::Map<String, Value>>(token, &key, &v).map_err(|e| format!("{what}: {e}"))?.claims;
    if let Some(nonce) = want.nonce
        && claims.get("nonce").and_then(Value::as_str) != Some(nonce)
    {
        return Err(format!("{what} nonce does not match"));
    }
    if claims.get("iat").and_then(Value::as_u64).is_some_and(|iat| iat > now + 300) {
        return Err(format!("{what} issued in the future"));
    }
    Ok(claims)
}

/// `application/x-www-form-urlencoded` for client_secret_basic (RFC 6749 §2.3.1).
pub fn form_encode(s: &str) -> String {
    serde_urlencoded::to_string([("", s)]).map(|e| e[1..].to_string()).unwrap_or_default()
}

/// Where to send the browser to end the upstream session, coming back to
/// `return_to`: None when the IdentityProvider does not end upstream
/// sessions, the upstream advertises no `end_session_endpoint`, or the
/// session holds no hint.
pub fn logout_url(d: &Discovery, up: &Upstream, hint: Option<&str>, return_to: &str) -> Option<String> {
    let hint = hint.filter(|h| !h.is_empty())?;
    let (base, params) = match up.logout.as_ref()? {
        UpstreamLogout::EndSession => (
            d.end_session_endpoint.as_deref()?,
            vec![("id_token_hint", hint), ("client_id", up.client_id.as_str()), ("post_logout_redirect_uri", return_to)],
        ),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    Some(format!("{base}{sep}{}", serde_urlencoded::to_string(params).ok()?))
}

/// The URL that starts the upstream login.
#[allow(clippy::too_many_arguments)]
pub fn authorize_url(d: &Discovery, up: &Upstream, redirect_uri: &str, state: &str, nonce: &str, challenge: &str, force_login: bool, max_age: Option<u64>, login_hint: Option<&str>) -> String {
    let scope = up.scopes.join(" ");
    let mut q: Vec<(&str, String)> = vec![
        ("response_type", "code".into()),
        ("client_id", up.client_id.clone()),
        ("redirect_uri", redirect_uri.into()),
        ("scope", scope),
        ("state", state.into()),
        ("nonce", nonce.into()),
        ("code_challenge", challenge.into()),
        ("code_challenge_method", "S256".into()),
    ];
    if force_login {
        q.push(("prompt", "login".into()));
    }
    if let Some(m) = max_age {
        q.push(("max_age", m.to_string()));
    }
    if let Some(h) = login_hint {
        q.push(("login_hint", h.into()));
    }
    let sep = if d.authorization_endpoint.contains('?') { '&' } else { '?' };
    format!("{}{sep}{}", d.authorization_endpoint, serde_urlencoded::to_string(&q).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The upstream's discovery document names the URLs fetched next, so a
    /// hostile or compromised upstream must not turn them inward or make
    /// portus-idp read without bound.
    #[tokio::test]
    async fn upstream_fetches_stay_within_the_rules_for_user_named_urls() {
        use axum::{routing::get, Router};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://upstream.test.svc:{port}");
        let jwks_uri = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let (b, uri) = (base.clone(), jwks_uri.clone());
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(move || {
                let doc = serde_json::json!({ "issuer": b, "authorization_endpoint": format!("{b}/auth"), "token_endpoint": format!("{b}/token"), "jwks_uri": *uri.lock().unwrap() });
                async move { axum::Json(doc) }
            }))
            .route("/keys", get(|| async { axum::Json(serde_json::json!({ "keys": [] })) }))
            .route("/big", get(|| async { "x".repeat(MAX_BODY_BYTES + 1) }));
        tokio::spawn(axum::serve(listener, router).into_future());
        let cases = [
            ("the upstream's own keys", format!("{base}/keys"), None),
            ("a metadata address", "https://169.254.169.254/latest/meta-data".to_string(), Some("refused")),
            ("a metadata address as a decimal", "https://2852039166/latest/meta-data".to_string(), Some("refused")),
            ("plain http outside the cluster", "http://keys.example.com/keys".to_string(), Some("refused")),
            ("plain http to an address", format!("http://127.0.0.1:{port}/keys"), Some("refused")),
            ("an answer over the bound", format!("{base}/big"), Some("larger than")),
        ];
        for (what, uri, refused) in cases {
            *jwks_uri.lock().unwrap() = uri;
            let got = Upstreams::new(None).unwrap().load(&base, true).await.map(|_| ()).map_err(|e| e.to_string());
            match refused {
                None => assert_eq!(got, Ok(()), "{what}"),
                Some(why) => assert!(got.as_ref().is_err_and(|e| e.contains(why)), "{what}: {got:?}"),
            }
        }
        let issuer = format!("http://127.0.0.1:{port}");
        let got = Upstreams::new(None).unwrap().load(&issuer, true).await.map(|_| ()).map_err(|e| e.to_string());
        assert!(got.as_ref().is_err_and(|e| e.contains("refused")), "an issuer at a plain http address: {got:?}");
    }

    #[test]
    fn the_upstream_logout_url_follows_the_configured_kind() {
        let mut d = Discovery {
            issuer: "https://up".into(),
            authorization_endpoint: "https://up/authorize".into(),
            token_endpoint: "https://up/token".into(),
            jwks_uri: "https://up/keys".into(),
            userinfo_endpoint: None,
            end_session_endpoint: None,
            revocation_endpoint: None,
        };
        let mut up = Upstream { issuer: "https://up".into(), client_id: "c id".into(), client_secret: "s".into(), revalidate: true, scopes: Vec::new(), access_token_claims: Vec::new(), userinfo_claims: Vec::new(), access_token_audience: None, logout: None };
        let back = "https://login.example.com/logout/callback";
        assert_eq!(logout_url(&d, &up, Some("h"), back), None, "not configured");
        up.logout = Some(UpstreamLogout::EndSession);
        assert_eq!(logout_url(&d, &up, Some("id.tok.en"), back), None, "the upstream advertises no end_session_endpoint");
        d.end_session_endpoint = Some("https://up/logout?tenant=a".into());
        assert_eq!(
            logout_url(&d, &up, Some("id.tok.en"), back).as_deref(),
            Some("https://up/logout?tenant=a&id_token_hint=id.tok.en&client_id=c+id&post_logout_redirect_uri=https%3A%2F%2Flogin.example.com%2Flogout%2Fcallback")
        );
        assert_eq!(logout_url(&d, &up, None, back), None, "a session with nothing to end it with");
        assert_eq!(logout_url(&d, &up, Some(""), back), None);
    }

    #[test]
    fn the_upstream_login_carries_state_nonce_pkce_and_forced_reauthentication() {
        let d = Discovery {
            issuer: "https://up".into(),
            authorization_endpoint: "https://up/authorize".into(),
            token_endpoint: "https://up/token".into(),
            jwks_uri: "https://up/keys".into(),
            userinfo_endpoint: None,
            end_session_endpoint: None,
            revocation_endpoint: None,
        };
        let up = Upstream { issuer: "https://up".into(), client_id: "c id".into(), client_secret: "s".into(), revalidate: true, scopes: vec!["openid".into(), "email".into()], access_token_claims: Vec::new(), userinfo_claims: Vec::new(), access_token_audience: None, logout: None };
        let url = authorize_url(&d, &up, "https://login/callback", "st", "no", "ch", true, Some(0), Some("a@b"));
        assert!(url.starts_with("https://up/authorize?response_type=code&client_id=c+id&redirect_uri=https%3A%2F%2Flogin%2Fcallback&scope=openid+email&state=st&nonce=no&code_challenge=ch&code_challenge_method=S256"), "{url}");
        assert!(url.ends_with("&prompt=login&max_age=0&login_hint=a%40b"), "{url}");
        assert!(!authorize_url(&d, &up, "r", "s", "n", "c", false, None, None).contains("prompt"));
    }

    #[test]
    fn basic_credentials_are_form_encoded_first() {
        assert_eq!(form_encode("a:b c"), "a%3Ab+c");
    }
}
