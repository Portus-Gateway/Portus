//! Builders shared by the controller's unit tests.

use crate::store::{AllowedRoutesState, ConfigStore, GatewayState, ListenerState, NamespacedName, ParentKind, ParentRefState};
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
