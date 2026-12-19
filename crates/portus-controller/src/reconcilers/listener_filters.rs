//! Listener filters (`Listener.filters.requests`, GEP-5224): resolve each
//! entry against the store and decide the listener conditions it causes.
//!
//! - A filter Portus cannot run (`protocol: GRPC`, `forwardBody`, an unknown
//!   type) rejects the listener: `Accepted=False`, `UnsupportedValue`. The
//!   GEP forbids skipping a filter.
//! - A filter that is malformed (a `setRequestHeader` on `Host`, a bad header
//!   name, filters on a non-HTTP listener) rejects it with
//!   `InvalidListenerFilter`.
//! - A reference that does not resolve (missing Service or RequestFilter,
//!   wrong group/kind) gives `ResolvedRefs=False`, `InvalidListenerFilterRef`;
//!   a cross-namespace Service without a ReferenceGrant `RefNotPermitted`. The
//!   filter compiles to [`ListenerFilterState::Unresolved`], which refuses
//!   every request: the listener fails closed, never open.
//!
//! Messages name the filter by index (`filters.requests[1]: ...`).

use crate::gateway_types::{HTTPExternalAuthFilter, Listener, LocalObjectReference};
use crate::reconcilers::is_reference_allowed_from;
use crate::reconcilers::policy_common::{is_header_name, is_uri_path};
use crate::store::{ConfigStore, ListenerFilterState, NamespacedName, RequestFilterState};

pub const REQUEST_FILTER_GROUP: &str = "portus-gateway.dev";
pub const REQUEST_FILTER_KIND: &str = "RequestFilter";

/// What a listener's filters resolved to.
#[derive(Debug, Default, PartialEq)]
pub struct Resolution {
    pub filters: Vec<ListenerFilterState>,
    /// `Accepted=False` with this (reason, message).
    pub rejected: Option<(&'static str, String)>,
    /// `ResolvedRefs=False` with this (reason, message).
    pub unresolved: Option<(&'static str, String)>,
}

impl Resolution {
    fn reject(&mut self, reason: &'static str, message: String) {
        self.rejected.get_or_insert((reason, message));
    }

    fn unresolved(&mut self, reason: &'static str, message: String) {
        self.unresolved.get_or_insert((reason, message));
        self.filters.push(ListenerFilterState::Unresolved);
    }
}

/// Resolve `listener`'s filters for a Gateway in `namespace`.
pub fn resolve(store: &ConfigStore, namespace: &str, listener: &Listener) -> Resolution {
    let mut out = Resolution::default();
    let Some(requests) = listener.filters.as_ref().map(|f| &f.requests).filter(|r| !r.is_empty()) else {
        return out;
    };
    if !matches!(listener.protocol.as_str(), "HTTP" | "HTTPS") {
        out.reject("InvalidListenerFilter", format!("filters are only valid on HTTP and HTTPS listeners, not {}", listener.protocol));
        return out;
    }
    for (i, f) in requests.iter().enumerate() {
        let at = format!("filters.requests[{i}]");
        match (f.type_.as_str(), &f.external_auth, &f.extension_ref) {
            ("ExternalAuth", Some(auth), None) => external_auth(store, namespace, &at, auth, &mut out),
            ("ExtensionRef", None, Some(r)) => extension_ref(store, namespace, &at, r, &mut out),
            ("ExternalAuth" | "ExtensionRef", _, _) => {
                out.reject("InvalidListenerFilter", format!("{at}: exactly the field matching type {} must be set", f.type_));
            }
            (other, _, _) => out.reject("UnsupportedValue", format!("{at}: filter type {other:?} is not supported")),
        }
    }
    out
}

fn external_auth(store: &ConfigStore, namespace: &str, at: &str, auth: &HTTPExternalAuthFilter, out: &mut Resolution) {
    if auth.protocol != "HTTP" {
        out.reject("UnsupportedValue", format!("{at}: ExternalAuth protocol {:?} is not supported (HTTP is)", auth.protocol));
        return;
    }
    if auth.forward_body.as_ref().is_some_and(|b| b.max_size > 0) {
        out.reject("UnsupportedValue", format!("{at}: ExternalAuth forwardBody is not supported"));
        return;
    }
    let http = auth.http.clone().unwrap_or_default();
    if !http.path.is_empty() && !is_uri_path(&http.path) {
        out.reject("InvalidListenerFilter", format!("{at}: ExternalAuth path {:?} must start with / and be a valid URI path", http.path));
        return;
    }
    if let Some(bad) = http.allowed_headers.iter().chain(&http.allowed_response_headers).find(|h| !is_header_name(h)) {
        out.reject("InvalidListenerFilter", format!("{at}: {bad:?} is not a valid header name"));
        return;
    }
    let r = &auth.backend_ref;
    let svc_ns = r.namespace.clone().unwrap_or_else(|| namespace.to_string());
    if !r.group.as_deref().unwrap_or("").is_empty() || r.kind.as_deref().unwrap_or("Service") != "Service" {
        out.unresolved("InvalidListenerFilterRef", format!("{at}: ExternalAuth.backendRef must name a core Service"));
        return;
    }
    let Some(port) = r.port else {
        out.unresolved("InvalidListenerFilterRef", format!("{at}: ExternalAuth.backendRef needs a port"));
        return;
    };
    if !is_reference_allowed_from(&store.reference_grants, "gateway.networking.k8s.io", namespace, "Gateway", &svc_ns, "Service", Some(&r.name)) {
        out.filters.push(ListenerFilterState::Unresolved);
        out.unresolved.get_or_insert((
            "RefNotPermitted",
            format!("{at}: ExternalAuth.backendRef to Service {svc_ns}/{} is not permitted by a ReferenceGrant", r.name),
        ));
        return;
    }
    if !service_exists(store, &svc_ns, &r.name) {
        out.unresolved("InvalidListenerFilterRef", format!("{at}: ExternalAuth.backendRef refers to Service {svc_ns}/{} which does not exist", r.name));
        return;
    }
    out.filters.push(ListenerFilterState::ExtAuth {
        service_namespace: svc_ns,
        service_name: r.name.clone(),
        port,
        path_prefix: http.path,
        allowed_headers: http.allowed_headers.iter().map(|h| h.to_ascii_lowercase()).collect(),
        allowed_response_headers: http.allowed_response_headers.iter().map(|h| h.to_ascii_lowercase()).collect(),
    });
}

fn extension_ref(store: &ConfigStore, namespace: &str, at: &str, r: &LocalObjectReference, out: &mut Resolution) {
    if r.group != REQUEST_FILTER_GROUP || r.kind != REQUEST_FILTER_KIND {
        out.unresolved(
            "InvalidListenerFilterRef",
            format!("{at}: ExtensionRef to {}/{} is not supported ({REQUEST_FILTER_GROUP}/{REQUEST_FILTER_KIND} is)", r.group, r.kind),
        );
        return;
    }
    let key = NamespacedName { namespace: namespace.to_string(), name: r.name.clone() };
    match store.policies.request_filters.get(&key).map(|e| e.value().clone()) {
        None => out.unresolved("InvalidListenerFilterRef", format!("{at}: ExtensionRef refers to RequestFilter {namespace}/{} which does not exist", r.name)),
        Some(RequestFilterState::Invalid(why)) => out.reject("InvalidListenerFilter", format!("{at}: RequestFilter {namespace}/{}: {why}", r.name)),
        Some(RequestFilterState::SetHeader { name, .. }) if is_protected(&name) => {
            out.reject("InvalidListenerFilter", format!("{at}: RequestFilter {namespace}/{} may not change {name}", r.name));
        }
        Some(RequestFilterState::Jwt(providers)) if providers.iter().flat_map(|p| &p.claim_to_headers).any(|(_, h)| is_protected(h)) => {
            out.reject("InvalidListenerFilter", format!("{at}: RequestFilter {namespace}/{} may not set Host from a claim", r.name));
        }
        Some(_) => out.filters.push(ListenerFilterState::RequestFilter(key)),
    }
}

/// `Host` and `:authority` pick the listener; filters may not change them.
fn is_protected(header: &str) -> bool {
    header.eq_ignore_ascii_case("host") || header.eq_ignore_ascii_case(":authority")
}

/// The Service reconciler or the EndpointSlice reconciler has seen it.
fn service_exists(store: &ConfigStore, namespace: &str, name: &str) -> bool {
    store.services.service_port_map.iter().any(|e| e.key().namespace == namespace && e.key().name == name)
        || store.services.endpoints.iter().any(|e| e.key().namespace == namespace && e.key().name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_types::{
        BackendObjectReference, ExternalAuthForwardBody, ExternalAuthHTTPConfig, ListenerFilter, ListenerFilters,
    };
    use crate::store::{ReferenceGrantFrom, ReferenceGrantState, ReferenceGrantTo, ServiceKey};

    fn listener(protocol: &str, filters: Vec<ListenerFilter>) -> Listener {
        Listener {
            name: "web".into(),
            port: 80,
            protocol: protocol.into(),
            filters: Some(ListenerFilters { requests: filters }),
            ..Default::default()
        }
    }

    fn ext_auth(namespace: Option<&str>, name: &str, protocol: &str) -> ListenerFilter {
        ListenerFilter {
            type_: "ExternalAuth".into(),
            external_auth: Some(HTTPExternalAuthFilter {
                protocol: protocol.into(),
                backend_ref: BackendObjectReference { name: name.into(), namespace: namespace.map(Into::into), port: Some(9000), ..Default::default() },
                http: Some(ExternalAuthHTTPConfig { path: "/authz".into(), allowed_headers: vec!["X-Tenant".into()], ..Default::default() }),
                ..Default::default()
            }),
            extension_ref: None,
        }
    }

    fn extension(kind: &str, name: &str) -> ListenerFilter {
        ListenerFilter {
            type_: "ExtensionRef".into(),
            external_auth: None,
            extension_ref: Some(LocalObjectReference { group: REQUEST_FILTER_GROUP.into(), kind: kind.into(), name: name.into() }),
        }
    }

    fn store_with_service(namespace: &str, name: &str) -> ConfigStore {
        let store = ConfigStore::new();
        store.services.service_port_map.insert(ServiceKey { namespace: namespace.into(), name: name.into(), port: 9000 }, 9000);
        store
    }

    #[test]
    fn a_listener_without_filters_reports_nothing() {
        let store = ConfigStore::new();
        assert_eq!(resolve(&store, "apps", &Listener { protocol: "HTTP".into(), ..Default::default() }), Resolution::default());
        assert_eq!(resolve(&store, "apps", &listener("HTTP", vec![])), Resolution::default());
    }

    #[test]
    fn an_http_external_auth_resolves_to_its_service() {
        let store = store_with_service("apps", "authz");
        let r = resolve(&store, "apps", &listener("HTTPS", vec![ext_auth(None, "authz", "HTTP")]));
        assert_eq!((r.rejected, r.unresolved), (None, None));
        assert_eq!(
            r.filters,
            vec![ListenerFilterState::ExtAuth {
                service_namespace: "apps".into(),
                service_name: "authz".into(),
                port: 9000,
                path_prefix: "/authz".into(),
                allowed_headers: vec!["x-tenant".into()],
                allowed_response_headers: vec![],
            }]
        );
    }

    #[test]
    fn an_external_auth_path_that_is_not_a_uri_path_rejects_the_listener() {
        let store = store_with_service("apps", "authz");
        for bad in ["/a b", "/a\"b", "/a#b", "authz"] {
            let mut f = ext_auth(None, "authz", "HTTP");
            f.external_auth.as_mut().unwrap().http.as_mut().unwrap().path = bad.into();
            let r = resolve(&store, "apps", &listener("HTTP", vec![f]));
            let (reason, message) = r.rejected.expect(bad);
            assert_eq!(reason, "InvalidListenerFilter", "{bad}");
            assert!(message.starts_with("filters.requests[0]: ExternalAuth path"), "{message}");
        }
        let mut f = ext_auth(None, "authz", "HTTP");
        f.external_auth.as_mut().unwrap().http.as_mut().unwrap().path = String::new();
        assert_eq!(resolve(&store, "apps", &listener("HTTP", vec![f])).rejected, None, "no prefix is fine");
    }

    #[test]
    fn what_portus_cannot_run_rejects_the_listener_naming_the_filter() {
        let store = store_with_service("apps", "authz");
        let r = resolve(&store, "apps", &listener("HTTP", vec![ext_auth(None, "authz", "HTTP"), ext_auth(None, "authz", "GRPC")]));
        let (reason, message) = r.rejected.expect("rejected");
        assert_eq!(reason, "UnsupportedValue");
        assert!(message.starts_with("filters.requests[1]: ExternalAuth protocol \"GRPC\""), "{message}");

        let mut body = ext_auth(None, "authz", "HTTP");
        body.external_auth.as_mut().unwrap().forward_body = Some(ExternalAuthForwardBody { max_size: 1024 });
        assert_eq!(resolve(&store, "apps", &listener("HTTP", vec![body])).rejected.unwrap().0, "UnsupportedValue");

        let mut zero = ext_auth(None, "authz", "HTTP");
        zero.external_auth.as_mut().unwrap().forward_body = Some(ExternalAuthForwardBody { max_size: 0 });
        assert!(resolve(&store, "apps", &listener("HTTP", vec![zero])).rejected.is_none(), "maxSize 0 forwards no body");

        let other = ListenerFilter { type_: "CORS".into(), ..Default::default() };
        assert_eq!(resolve(&store, "apps", &listener("HTTP", vec![other])).rejected.unwrap().0, "UnsupportedValue");
    }

    #[test]
    fn filters_on_a_tcp_listener_are_invalid() {
        let store = store_with_service("apps", "authz");
        assert_eq!(resolve(&store, "apps", &listener("TCP", vec![ext_auth(None, "authz", "HTTP")])).rejected.unwrap().0, "InvalidListenerFilter");
    }

    #[test]
    fn a_missing_service_fails_closed_with_invalid_listener_filter_ref() {
        let store = ConfigStore::new();
        let r = resolve(&store, "apps", &listener("HTTP", vec![ext_auth(None, "nope", "HTTP")]));
        assert!(r.rejected.is_none(), "an unresolved ref keeps the listener accepted");
        let (reason, message) = r.unresolved.unwrap();
        assert_eq!(reason, "InvalidListenerFilterRef");
        assert_eq!(message, "filters.requests[0]: ExternalAuth.backendRef refers to Service apps/nope which does not exist");
        assert_eq!(r.filters, vec![ListenerFilterState::Unresolved], "the filter still runs, refusing every request");
    }

    #[test]
    fn a_cross_namespace_service_needs_a_reference_grant() {
        let store = store_with_service("auth", "authz");
        let r = resolve(&store, "apps", &listener("HTTP", vec![ext_auth(Some("auth"), "authz", "HTTP")]));
        assert_eq!(r.unresolved.unwrap().0, "RefNotPermitted");
        assert_eq!(r.filters, vec![ListenerFilterState::Unresolved]);

        store.reference_grants.insert(
            NamespacedName { namespace: "auth".into(), name: "gateways".into() },
            ReferenceGrantState {
                namespace: "auth".into(),
                from: vec![ReferenceGrantFrom { group: "gateway.networking.k8s.io".into(), kind: "Gateway".into(), namespace: "apps".into() }],
                to: vec![ReferenceGrantTo { group: String::new(), kind: "Service".into(), name: None }],
            },
        );
        let r = resolve(&store, "apps", &listener("HTTP", vec![ext_auth(Some("auth"), "authz", "HTTP")]));
        assert_eq!(r.unresolved, None);
        assert!(matches!(&r.filters[..], [ListenerFilterState::ExtAuth { service_namespace, .. }] if service_namespace == "auth"));
    }

    #[test]
    fn an_extension_ref_must_name_an_existing_request_filter() {
        let store = ConfigStore::new();
        let r = resolve(&store, "apps", &listener("HTTP", vec![extension("JWTClaimToHeader", "x")]));
        assert_eq!(r.unresolved.unwrap().0, "InvalidListenerFilterRef", "an unknown kind is an unresolvable ref (GEP-5224)");
        let r = resolve(&store, "apps", &listener("HTTP", vec![extension(REQUEST_FILTER_KIND, "tenant")]));
        let (reason, message) = r.unresolved.unwrap();
        assert_eq!(reason, "InvalidListenerFilterRef");
        assert!(message.contains("RequestFilter apps/tenant which does not exist"), "{message}");

        let key = NamespacedName { namespace: "apps".into(), name: "tenant".into() };
        store.policies.request_filters.insert(key.clone(), RequestFilterState::SetHeader { name: "x-tenant".into(), value: "acme".into() });
        let r = resolve(&store, "apps", &listener("HTTP", vec![extension(REQUEST_FILTER_KIND, "tenant")]));
        assert_eq!((r.rejected, r.unresolved, r.filters), (None, None, vec![ListenerFilterState::RequestFilter(key)]));
    }

    #[test]
    fn a_request_filter_that_would_change_host_rejects_the_listener() {
        let store = ConfigStore::new();
        let key = NamespacedName { namespace: "apps".into(), name: "evil".into() };
        for header in ["Host", ":authority"] {
            store.policies.request_filters.insert(key.clone(), RequestFilterState::SetHeader { name: header.into(), value: "x".into() });
            let r = resolve(&store, "apps", &listener("HTTP", vec![extension(REQUEST_FILTER_KIND, "evil")]));
            assert_eq!(r.rejected.unwrap().0, "InvalidListenerFilter", "{header}");
        }
    }
}
