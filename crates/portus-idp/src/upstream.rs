//! The upstream OpenID provider logins are handed to (Okta, Keycloak, ...):
//! its discovery document and keys, the authorization request portus-idp
//! sends the browser to, and the code exchange and ID-token check on return.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use portus_types::idp::Upstream;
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
}

struct Cached {
    discovery: Discovery,
    jwks: jsonwebtoken::jwk::JwkSet,
    at: Instant,
}

/// Discovery and keys per upstream issuer.
pub struct Upstreams {
    http: reqwest::Client,
    cache: Mutex<HashMap<String, std::sync::Arc<Cached>>>,
}

/// A verified upstream login.
#[derive(Debug, Clone, PartialEq)]
pub struct Login {
    pub sub: String,
    /// The upstream's claims (ID token, then userinfo for what it lacked).
    pub claims: serde_json::Map<String, Value>,
    pub auth_time: Option<u64>,
}

impl Upstreams {
    pub fn new(http: reqwest::Client) -> Self {
        Self { http, cache: Mutex::new(HashMap::new()) }
    }

    async fn get_json(&self, url: &str) -> Result<Value, String> {
        let resp = self.http.get(url).send().await.map_err(|e| format!("GET {url}: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("GET {url}: HTTP {}", resp.status()));
        }
        serde_json::from_str(&resp.text().await.map_err(|e| format!("GET {url}: {e}"))?).map_err(|e| format!("GET {url}: {e}"))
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

    /// Exchange the upstream's code and verify its ID token.
    pub async fn finish(&self, up: &Upstream, code: &str, redirect_uri: &str, verifier: &str, nonce: &str, now: u64) -> Result<Login, String> {
        let cached = self.load(&up.issuer, false).await?;
        let form = [("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirect_uri), ("code_verifier", verifier)];
        let resp = self
            .http
            .post(&cached.discovery.token_endpoint)
            .basic_auth(form_encode(&up.client_id), Some(form_encode(&up.client_secret)))
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("upstream token endpoint: {e}"))?;
        let status = resp.status();
        let body: Value = serde_json::from_str(&resp.text().await.map_err(|e| e.to_string())?).map_err(|e| format!("upstream token response: {e}"))?;
        if !status.is_success() {
            return Err(format!("upstream token endpoint: HTTP {status}: {}", body.get("error").and_then(Value::as_str).unwrap_or("?")));
        }
        let id_token = body.get("id_token").and_then(Value::as_str).ok_or("upstream returned no id_token")?;
        let mut claims = match self.check_id_token(&cached, up, id_token, nonce, now) {
            Ok(c) => c,
            Err(_) => {
                // Keys may have rotated since they were cached: once more with fresh ones.
                let fresh = self.load(&up.issuer, true).await?;
                self.check_id_token(&fresh, up, id_token, nonce, now)?
            }
        };
        // userinfo fills in what the ID token left out; best effort.
        if let (Some(url), Some(at)) = (&cached.discovery.userinfo_endpoint, body.get("access_token").and_then(Value::as_str))
            && let Ok(resp) = self.http.get(url).bearer_auth(at).send().await
            && resp.status().is_success()
            && let Ok(text) = resp.text().await
            && let Ok(Value::Object(info)) = serde_json::from_str::<Value>(&text)
            && info.get("sub") == claims.get("sub")
        {
            for (k, v) in info {
                claims.entry(k).or_insert(v);
            }
        }
        let sub = claims.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("upstream ID token has no sub")?.to_string();
        let auth_time = claims.get("auth_time").and_then(Value::as_u64);
        Ok(Login { sub, claims, auth_time })
    }

    fn check_id_token(&self, cached: &Cached, up: &Upstream, token: &str, nonce: &str, now: u64) -> Result<serde_json::Map<String, Value>, String> {
        let header = jsonwebtoken::decode_header(token).map_err(|e| format!("upstream ID token: {e}"))?;
        let jwk = match &header.kid {
            Some(kid) => cached.jwks.find(kid),
            None => cached.jwks.keys.first(),
        }
        .ok_or("upstream ID token signed with an unknown key")?;
        let key = jsonwebtoken::DecodingKey::from_jwk(jwk).map_err(|e| format!("upstream key: {e}"))?;
        if !matches!(header.alg, jsonwebtoken::Algorithm::RS256 | jsonwebtoken::Algorithm::RS384 | jsonwebtoken::Algorithm::RS512 | jsonwebtoken::Algorithm::PS256 | jsonwebtoken::Algorithm::ES256 | jsonwebtoken::Algorithm::ES384 | jsonwebtoken::Algorithm::EdDSA) {
            return Err(format!("upstream ID token algorithm {:?} not accepted", header.alg));
        }
        let mut v = jsonwebtoken::Validation::new(header.alg);
        v.set_issuer(&[&up.issuer, &cached.discovery.issuer]);
        v.set_audience(&[&up.client_id]);
        v.leeway = 60;
        let claims = jsonwebtoken::decode::<serde_json::Map<String, Value>>(token, &key, &v).map_err(|e| format!("upstream ID token: {e}"))?.claims;
        if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
            return Err("upstream ID token nonce does not match".into());
        }
        if claims.get("iat").and_then(Value::as_u64).is_some_and(|iat| iat > now + 300) {
            return Err("upstream ID token issued in the future".into());
        }
        Ok(claims)
    }
}

/// `application/x-www-form-urlencoded` for client_secret_basic (RFC 6749 §2.3.1).
pub fn form_encode(s: &str) -> String {
    serde_urlencoded::to_string([("", s)]).map(|e| e[1..].to_string()).unwrap_or_default()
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

    #[test]
    fn the_upstream_login_carries_state_nonce_pkce_and_forced_reauthentication() {
        let d = Discovery {
            issuer: "https://up".into(),
            authorization_endpoint: "https://up/authorize".into(),
            token_endpoint: "https://up/token".into(),
            jwks_uri: "https://up/keys".into(),
            userinfo_endpoint: None,
        };
        let up = Upstream { issuer: "https://up".into(), client_id: "c id".into(), client_secret: "s".into(), scopes: vec!["openid".into(), "email".into()] };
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
