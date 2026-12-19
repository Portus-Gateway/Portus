//! Listener filters (Gateway API `Listener.filters.requests`, GEP-5224): the
//! pre-routing filters a listener runs on every request it accepts, in list
//! order, before route matching.
//!
//! Each filter sees the request as the filters before it left it. A filter
//! that answers the client (a denial) stops the chain, and route matching
//! does not run. The header changes the chain makes are kept as a
//! [`Mutated`] overlay: route matching reads the request through it, and the
//! forwarder applies the same changes to the upstream request. `Host` and
//! `:authority` are never changed (the controller refuses such a filter; the
//! chain also drops any such change it meets).

use std::net::IpAddr;
use std::sync::Arc;

use http::{HeaderName, HeaderValue};

use crate::ext_auth::{Decision, ExtAuth, Original};
use crate::jwt::{JwtAuth, JwtRefusal};
use crate::plan::{HeaderMutations, Reply};
use crate::router::{ProxySnapshot, RequestHeaders};

/// One entry of a listener's `filters.requests`.
#[derive(Debug)]
pub enum ListenerFilter {
    /// `ExternalAuth` (`protocol: HTTP`).
    ExtAuth(Arc<ExtAuth>),
    /// `ExtensionRef` to a `RequestFilter` with `jwt`: a bearer token must
    /// verify; its claims become headers.
    Jwt(Arc<JwtAuth>),
    /// `ExtensionRef` to a `RequestFilter` with `setRequestHeader`.
    SetHeader(HeaderName, HeaderValue),
    /// A filter whose reference did not resolve. The listener fails closed:
    /// every request is answered 500 rather than let through unfiltered.
    Unresolved,
}

/// What the chain needs to know about the request beyond its headers.
pub struct FilterContext<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub host: &'a str,
    pub path_and_query: &'a str,
    pub client_ip: Option<IpAddr>,
    /// Thumbprint of the TLS client certificate, if one was presented.
    pub client_cert: Option<&'a str>,
}

/// The header changes a filter chain made: names removed, then values set
/// (each name at most once; a later filter's value wins).
#[derive(Debug, Default, Clone)]
pub struct Changes {
    pub remove: Vec<HeaderName>,
    pub set: Vec<(HeaderName, HeaderValue)>,
}

impl Changes {
    fn set(&mut self, name: HeaderName, value: HeaderValue) {
        if is_protected(&name) {
            log::debug!("listener filter: ignoring a change to {name}");
            return;
        }
        self.set.retain(|(n, _)| *n != name);
        self.set.push((name, value));
    }

    fn remove(&mut self, name: HeaderName) {
        if is_protected(&name) {
            return;
        }
        self.set.retain(|(n, _)| *n != name);
        if !self.remove.contains(&name) {
            self.remove.push(name);
        }
    }

    /// The changes as mutations for the upstream request.
    pub fn into_mutations(self) -> HeaderMutations {
        HeaderMutations { add: Arc::new(Vec::new()), set: Arc::new(self.set), remove: Arc::new(self.remove) }
    }
}

/// `Host` and `:authority` choose the listener and must not change after it
/// was chosen (GEP-5224).
fn is_protected(name: &HeaderName) -> bool {
    name == http::header::HOST || name.as_str() == ":authority"
}

/// The request's headers as the filters left them.
pub struct Mutated<'a, H: RequestHeaders + ?Sized> {
    pub base: &'a H,
    pub changes: &'a Changes,
}

impl<H: RequestHeaders + ?Sized> RequestHeaders for Mutated<'_, H> {
    fn get(&self, name: &str) -> Option<&[u8]> {
        if let Some((_, v)) = self.changes.set.iter().find(|(n, _)| n.as_str().eq_ignore_ascii_case(name)) {
            return Some(v.as_bytes());
        }
        if self.changes.remove.iter().any(|n| n.as_str().eq_ignore_ascii_case(name)) {
            return None;
        }
        self.base.get(name)
    }

    fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) {
        let changed = |name: &str| {
            self.changes.set.iter().any(|(n, _)| n.as_str().eq_ignore_ascii_case(name))
                || self.changes.remove.iter().any(|n| n.as_str().eq_ignore_ascii_case(name))
        };
        self.base.for_each(&mut |name, value| {
            if !changed(name) {
                f(name, value);
            }
        });
        for (name, value) in &self.changes.set {
            f(name.as_str(), value.as_bytes());
        }
    }
}

/// Run `filters` in order over a request with `headers`. `Ok` carries the
/// header changes to route with and forward; `Err` the reply that ended the
/// chain.
pub async fn run<H: RequestHeaders + ?Sized>(
    filters: &[ListenerFilter],
    snap: &ProxySnapshot,
    request: &FilterContext<'_>,
    headers: &H,
    now_unix_secs: u64,
) -> Result<Changes, Reply> {
    let mut changes = Changes::default();
    for filter in filters {
        match filter {
            ListenerFilter::SetHeader(name, value) => changes.set(name.clone(), value.clone()),
            ListenerFilter::Jwt(jwt) => {
                let view = Mutated { base: headers, changes: &changes };
                match jwt.authenticate(view.get("authorization"), request.client_cert, &snap.jwks, now_unix_secs) {
                    Ok(claims) => {
                        for name in jwt.owned_headers.iter() {
                            changes.remove(name.clone());
                        }
                        for (name, value) in claims.iter() {
                            changes.set(name.clone(), value.clone());
                        }
                    }
                    Err(refusal) => {
                        let challenge = match refusal {
                            JwtRefusal::Missing => r#"Bearer realm="portus""#,
                            JwtRefusal::Invalid => r#"Bearer realm="portus", error="invalid_token""#,
                        };
                        return Err(Reply::empty(401).with_header(http::header::WWW_AUTHENTICATE, HeaderValue::from_static(challenge)));
                    }
                }
            }
            ListenerFilter::ExtAuth(ext) => {
                let view = Mutated { base: headers, changes: &changes };
                let pool = snap.lbs.get(&(Arc::clone(&ext.service_name), ext.port));
                let original = Original {
                    method: request.method,
                    scheme: request.scheme,
                    host: request.host,
                    path_and_query: request.path_and_query,
                    client_ip: request.client_ip,
                    headers: &view,
                };
                match ext.check(pool.map(Arc::as_ref), &original).await {
                    Decision::Allow(set) => {
                        // The listed headers come from the service only: a
                        // client's own copy is dropped even when the service
                        // does not send one, or a client could forge the
                        // identity routes match on.
                        for name in ext.response_headers.iter() {
                            changes.remove(name.clone());
                        }
                        for (name, value) in set.iter() {
                            changes.set(name.clone(), value.clone());
                        }
                    }
                    Decision::Deny(reply) => return Err(reply),
                }
            }
            ListenerFilter::Unresolved => return Err(Reply::text(500, "listener filter reference not resolved")),
        }
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;

    fn ctx() -> FilterContext<'static> {
        FilterContext { method: "GET", scheme: "http", host: "app.example.com", path_and_query: "/", client_ip: None, client_cert: None }
    }

    fn set(name: &'static str, value: &'static str) -> ListenerFilter {
        ListenerFilter::SetHeader(HeaderName::from_static(name), HeaderValue::from_static(value))
    }

    #[tokio::test]
    async fn filters_run_in_list_order_and_the_last_value_wins() {
        let snap = ProxySnapshot::default();
        let h = HeaderMap::new();
        let forward = run(&[set("x-env", "one"), set("x-env", "two")], &snap, &ctx(), &h, 0).await.unwrap();
        let view = Mutated { base: &h, changes: &forward };
        assert_eq!(view.get("x-env"), Some(&b"two"[..]));
        let reversed = run(&[set("x-env", "two"), set("x-env", "one")], &snap, &ctx(), &h, 0).await.unwrap();
        assert_eq!(Mutated { base: &h, changes: &reversed }.get("x-env"), Some(&b"one"[..]), "reversing the list reverses the outcome");
    }

    #[tokio::test]
    async fn host_and_authority_never_change() {
        let snap = ProxySnapshot::default();
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("app.example.com"));
        let changes = run(&[set("host", "evil.example.com")], &snap, &ctx(), &h, 0).await.unwrap();
        assert!(changes.set.is_empty());
        assert_eq!(Mutated { base: &h, changes: &changes }.get("host"), Some(&b"app.example.com"[..]));
    }

    #[tokio::test]
    async fn a_deny_stops_the_chain() {
        let snap = ProxySnapshot::default();
        let h = HeaderMap::new();
        let err = run(&[ListenerFilter::Unresolved, set("x-after", "1")], &snap, &ctx(), &h, 0).await.unwrap_err();
        assert_eq!(err.status, 500, "an unresolved reference fails closed");
    }

    /// A one-shot authorization service answering `reply`.
    async fn service(reply: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(reply.as_bytes()).await;
                });
            }
        });
        addr
    }

    fn ext_auth_snapshot(addr: std::net::SocketAddr) -> (ProxySnapshot, ListenerFilter) {
        let mut snap = ProxySnapshot::default();
        snap.lbs.insert((Arc::from("authz"), 9000), Arc::new(crate::pool::Pool::new([addr], None)));
        let ext = ExtAuth {
            service_name: Arc::from("authz"),
            port: 9000,
            path: String::new(),
            style: crate::ext_auth::CheckStyle::Gateway,
            timeout: std::time::Duration::from_secs(1),
            fail_open: false,
            request_headers: Some(Vec::new()),
            response_headers: Arc::new(vec![HeaderName::from_static("x-user")]),
        };
        (snap, ListenerFilter::ExtAuth(Arc::new(ext)))
    }

    #[tokio::test]
    async fn a_client_cannot_forge_a_header_the_auth_service_owns() {
        let mut h = HeaderMap::new();
        h.insert("x-user", HeaderValue::from_static("mallory"));
        let (snap, filter) = ext_auth_snapshot(service("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await);
        let changes = run(&[filter], &snap, &ctx(), &h, 0).await.unwrap();
        assert!(!Mutated { base: &h, changes: &changes }.contains("x-user"), "the service sent none, so there is none");

        let (snap, filter) = ext_auth_snapshot(service("HTTP/1.1 200 OK\r\nx-user: alice\r\ncontent-length: 0\r\n\r\n").await);
        let changes = run(&[filter], &snap, &ctx(), &h, 0).await.unwrap();
        assert_eq!(Mutated { base: &h, changes: &changes }.get("x-user"), Some(&b"alice"[..]));
        let mut upstream = h.clone();
        changes.into_mutations().apply(&mut upstream);
        assert_eq!(upstream.get_all("x-user").iter().collect::<Vec<_>>(), vec!["alice"]);
    }

    #[tokio::test]
    async fn an_auth_denial_is_the_answer_and_later_filters_do_not_run() {
        let h = HeaderMap::new();
        let (snap, filter) = ext_auth_snapshot(service("HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\nno").await);
        let err = run(&[filter, ListenerFilter::Unresolved], &snap, &ctx(), &h, 0).await.unwrap_err();
        assert_eq!(err.status, 403, "the service's answer, not the next filter's 500");
    }

    /// R-11: a listener JWT filter refuses a token without its audience,
    /// and a filter naming no audience refuses every token.
    #[tokio::test]
    async fn a_listener_jwt_filter_refuses_a_token_without_its_audience() {
        use crate::jwt::tests::{issuer_keys, now, token};
        let (key, jwks) = issuer_keys("k1");
        let snap = ProxySnapshot { jwks: Arc::new(crate::jwt::Jwks::from_entries([("https://dex.example.com", jwks.as_str())])), ..Default::default() };
        let filter = |audiences: Vec<String>| {
            let provider = crate::jwt::Provider { issuer: Arc::from("https://dex.example.com"), key_set: Arc::from("https://dex.example.com"), audiences, claim_headers: Vec::new() };
            ListenerFilter::Jwt(Arc::new(JwtAuth::new(vec![provider])))
        };
        let bearer = |claims: serde_json::Value| {
            let mut h = HeaderMap::new();
            h.insert(http::header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {}", token(&key, "k1", claims))).unwrap());
            h
        };
        let no_aud = bearer(serde_json::json!({"iss":"https://dex.example.com","sub":"alice","exp":now()+600}));
        let with_aud = bearer(serde_json::json!({"iss":"https://dex.example.com","sub":"alice","aud":"api","exp":now()+600}));
        assert_eq!(run(&[filter(vec!["api".into()])], &snap, &ctx(), &no_aud, now()).await.unwrap_err().status, 401, "the token names no audience");
        assert!(run(&[filter(vec!["api".into()])], &snap, &ctx(), &with_aud, now()).await.is_ok());
        assert_eq!(run(&[filter(Vec::new())], &snap, &ctx(), &with_aud, now()).await.unwrap_err().status, 401, "no audience configured: nothing passes");
    }

    #[test]
    fn the_view_hides_removed_headers_and_lists_set_ones_once() {
        let mut h = HeaderMap::new();
        h.insert("x-user", HeaderValue::from_static("forged"));
        h.insert("x-keep", HeaderValue::from_static("1"));
        h.insert("x-gone", HeaderValue::from_static("1"));
        let mut changes = Changes::default();
        changes.set(HeaderName::from_static("x-user"), HeaderValue::from_static("alice"));
        changes.remove(HeaderName::from_static("x-gone"));
        let view = Mutated { base: &h, changes: &changes };
        assert_eq!(view.get("X-User"), Some(&b"alice"[..]));
        assert!(!view.contains("x-gone"));
        let mut seen = Vec::new();
        view.for_each(&mut |n, v| seen.push(format!("{n}={}", String::from_utf8_lossy(v))));
        seen.sort();
        assert_eq!(seen, vec!["x-keep=1", "x-user=alice"]);
    }
}
