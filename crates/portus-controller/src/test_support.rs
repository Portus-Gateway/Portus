//! Builders shared by the controller's unit tests.

use crate::gateway_types::ParentReference;
use crate::store::{
    AllowedRoutesState, BackendRefState, ConfigStore, GatewayState, HTTPRouteMatchState, HTTPRouteRuleState, HTTPRouteState, ListenerState,
    NamespacedName, ParentKind, ParentRefState,
};
use std::sync::Arc;

pub fn empty_store() -> ConfigStore {
    ConfigStore::new()
}

pub fn make_store() -> Arc<ConfigStore> {
    Arc::new(ConfigStore::new())
}

pub fn nn(ns: &str, name: &str) -> NamespacedName {
    NamespacedName { namespace: ns.into(), name: name.into() }
}

/// An accepted listener admitting routes from `namespaces_from`.
pub fn listener(name: &str, protocol: &str, port: u16, hostname: Option<&str>, namespaces_from: &str) -> ListenerState {
    ListenerState {
        filters: Vec::new(),
        name: name.to_string(),
        port,
        protocol: protocol.to_string(),
        hostname: hostname.map(str::to_string),
        accepted: true,
        conflicted: false,
        resolved_refs: true,
        allowed_routes: AllowedRoutesState { namespaces_from: namespaces_from.to_string(), namespace_selector: None, kinds: None },
        tls_cert_refs: vec![],
        tls_mode: None,
    }
}

pub fn make_gateway(name: &str, ns: &str, listeners: Vec<ListenerState>) -> GatewayState {
    GatewayState {
        name: name.to_string(),
        namespace: ns.to_string(),
        listeners,
        generation: 1,
        allowed_listener_namespaces_from: None,
        allowed_listener_match_labels: Vec::new(),
    }
}

/// An accepted parentRef to Gateway `ns/gw`.
pub fn gateway_parent(ns: &str, gw: &str, section: Option<&str>) -> ParentRefState {
    ParentRefState {
        parent_kind: ParentKind::Gateway,
        gateway_namespace: ns.to_string(),
        gateway_name: gw.to_string(),
        section_name: section.map(str::to_string),
        port: None,
        accepted: true,
        resolved_refs: true,
        reject_reason: None,
    }
}

/// Stores Gateway `ns/name` with one accepted HTTP listener on port 80 (no
/// hostname, same-namespace routes) and returns a parentRef to it.
pub fn setup_gateway_no_hostname(store: &ConfigStore, ns: &str, name: &str) -> ParentRefState {
    store.gw.gateways.insert(nn(ns, name), make_gateway(name, ns, vec![listener("http", "HTTP", 80, None, "Same")]));
    gateway_parent(ns, name, None)
}

/// A route's `parentRefs` entry naming Gateway `name` (in the route's
/// namespace when `namespace` is None).
pub fn parent_reference(name: &str, namespace: Option<&str>, section: Option<&str>, port: Option<u16>) -> ParentReference {
    ParentReference {
        group: None,
        kind: None,
        name: name.to_string(),
        namespace: namespace.map(str::to_string),
        section_name: section.map(str::to_string),
        port,
    }
}

/// An HTTPRoute in `ns` with one Prefix `path` rule to `backend:8080`.
pub fn http_route(ns: &str, hostnames: Vec<&str>, parent_refs: Vec<ParentRefState>, path: &str, backend: &str) -> HTTPRouteState {
    HTTPRouteState {
        namespace: ns.to_string(),
        hostnames: hostnames.into_iter().map(str::to_string).collect(),
        parent_refs,
        rules: vec![HTTPRouteRuleState {
            matches: vec![HTTPRouteMatchState { path: Some((path.to_string(), "Prefix".to_string())), headers: vec![], method: None, query_params: vec![] }],
            filters: vec![],
            backend_refs: vec![BackendRefState { namespace: ns.to_string(), name: backend.to_string(), port: 8080, weight: 1, filters: vec![] }],
            request_timeout_ms: None,
            backend_request_timeout_ms: None,
            retry: None,
        }],
        generation: 1,
        creation_timestamp: None,
    }
}
