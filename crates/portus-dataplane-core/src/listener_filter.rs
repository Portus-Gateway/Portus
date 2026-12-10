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
                match jwt.authenticate(view.get("authorization"), &snap.jwks, now_unix_secs) {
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
        FilterContext { method: "GET", scheme: "http", host: "app.example.com", path_and_query: "/", client_ip: None }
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
