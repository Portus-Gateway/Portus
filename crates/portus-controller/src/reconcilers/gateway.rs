use crate::gateway_types::Gateway;
use crate::reconcilers::{ReconcileContext, ReconcileError};
use crate::status;
use crate::store::{
    Event,
    AllowedRoutesState, ClientValidationOutcome, ClientValidationRefs, ConfigStore, GatewayState,
    GatewayTlsState, ListenerState, NamespacedName,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// The dataplane template is read from the controller's environment once.
static TEMPLATE: std::sync::OnceLock<super::provisioner::DataplaneTemplate> = std::sync::OnceLock::new();

/// Read the dataplane template from the environment; the controller calls
/// this at start and refuses to run when it is wrong.
pub fn init_dataplane_template() -> Result<(), String> {
    let template = super::provisioner::DataplaneTemplate::from_env()?;
    TEMPLATE.set(template).map_err(|_| "the dataplane template was already read".to_string())
}

pub fn dataplane_template() -> &'static super::provisioner::DataplaneTemplate {
    TEMPLATE.get_or_init(|| {
        super::provisioner::DataplaneTemplate::from_env().unwrap_or_else(|e| {
            // main() reads the template before anything else runs, so this
            // only happens when it was not called (tests).
            log::error!("dataplane template: {e}");
            std::process::exit(1)
        })
    })
}

/// Whether `namespace/name` is the Secret with the gRPC CA, whose change
/// re-issues every dataplane certificate. main() reads the template before
/// any watch starts; without it (tests) nothing is the source.
pub fn is_grpc_tls_source(namespace: &str, name: &str) -> bool {
    TEMPLATE.get().is_some_and(|t| t.is_grpc_tls_source(namespace, name))
}

/// Detect hostname conflicts among listeners on the same port+protocol.
///
/// Gateway API v1.7: listeners sharing a protocol are distinct when their
/// port or hostname differs, so a conflict is an equal hostname (two unset
/// hostnames are equal). A wildcard and a name it covers are distinct: the
/// most specific listener takes the request.
///
/// Input: Vec of (name, port, protocol, hostname)
/// Returns map of listener_name -> conflicted (true = has conflict)
pub fn detect_listener_conflicts(
    listeners: &[(String, u16, String, Option<String>)],
) -> HashMap<String, bool> {
    let mut results: HashMap<String, bool> = HashMap::new();

    // Group by (port, protocol) → [(listener name, hostname)]
    type Groups<'a> = HashMap<(u16, &'a str), Vec<(&'a str, Option<&'a str>)>>;
    let mut groups: Groups<'_> = HashMap::new();
    for (name, port, protocol, hostname) in listeners {
        groups
            .entry((*port, protocol.as_str()))
            .or_default()
            .push((name.as_str(), hostname.as_deref()));
    }

    // Check each group for hostname conflicts
    for members in groups.values() {
        for (i, (name_a, host_a)) in members.iter().enumerate() {
            for (name_b, host_b) in members.iter().skip(i + 1) {
                if host_a == host_b {
                    results.insert(name_a.to_string(), true);
                    results.insert(name_b.to_string(), true);
                }
            }
        }
    }

    results
}

/// Listeners on a port shared by a TCP listener and an HTTP, HTTPS or TLS
/// listener. Gateway API v1.7: all of them are indistinct, none may be
/// accepted, and no one of them may win the port.
fn detect_protocol_conflicts(listeners: &[(String, u16, String, Option<String>)]) -> HashSet<String> {
    let on_port = |port: u16, wanted: fn(&str) -> bool| listeners.iter().any(|(_, p, proto, _)| *p == port && wanted(proto));
    let is_tcp = |p: &str| p == "TCP";
    let is_stream_over_tcp = |p: &str| matches!(p, "HTTP" | "HTTPS" | "TLS");
    listeners
        .iter()
        .filter(|(_, port, protocol, _)| match protocol.as_str() {
            "TCP" => on_port(*port, is_stream_over_tcp),
            "HTTP" | "HTTPS" | "TLS" => on_port(*port, is_tcp),
            _ => false,
        })
        .map(|(name, ..)| name.clone())
        .collect()
}

/// A listener's `attachedRoutes`: the routes of every kind with an accepted
/// parentRef that selects this listener of the parent (`parent_kind`
/// Gateway or ListenerSet, by sectionName and port) and that the listener
/// admits (protocol, hostname, `allowedRoutes` kinds and namespaces). Every
/// accepted route counts, including TCP/UDP conflict losers the compiler
/// drops: the spec counts attachment, not programming.
pub(crate) fn attached_routes(
    store: &ConfigStore,
    parent_kind: crate::store::ParentKind,
    parent_namespace: &str,
    parent_name: &str,
    listener: &ListenerState,
) -> i64 {
    let selects = |pr: &crate::store::ParentRefState| {
        pr.accepted
            && pr.parent_kind == parent_kind
            && pr.gateway_namespace == parent_namespace
            && pr.gateway_name == parent_name
            && pr.section_name.as_deref().is_none_or(|sn| sn == listener.name)
            && pr.port.is_none_or(|p| p == listener.port)
    };
    let admits = |kind: &str, route_namespace: &str| {
        let labels = store.namespace_labels.get(route_namespace).map(|v| v.value().clone()).unwrap_or_default();
        crate::reconcilers::http_route::allowed_routes_admit(&listener.allowed_routes, kind, route_namespace, parent_namespace, &labels)
    };
    let http_hosts = |hostnames: &[String]| crate::reconcilers::http_route::hostnames_compatible(&listener.hostname, hostnames);
    let tls_hosts = |hostnames: &[String]| {
        listener.hostname.as_deref().is_none_or(|lh| {
            hostnames.is_empty() || hostnames.iter().any(|rh| crate::reconcilers::tls_route::hostname_matches_pub(lh, rh))
        })
    };
    let l4 = |routes: &dashmap::DashMap<NamespacedName, crate::store::L4RouteState>, kind: &str| {
        routes.iter().filter(|e| e.parent_refs.iter().any(selects) && admits(kind, &e.namespace)).count()
    };
    let count = match listener.protocol.as_str() {
        "HTTP" | "HTTPS" => {
            store.routes.http.iter().filter(|e| e.parent_refs.iter().any(selects) && http_hosts(&e.hostnames) && admits("HTTPRoute", &e.namespace)).count()
                + store.routes.grpc.iter().filter(|e| e.parent_refs.iter().any(selects) && http_hosts(&e.hostnames) && admits("GRPCRoute", &e.namespace)).count()
        }
        "TLS" => store.routes.tls.iter().filter(|e| e.parent_refs.iter().any(selects) && tls_hosts(&e.hostnames) && admits("TLSRoute", &e.namespace)).count(),
        "TCP" => l4(&store.routes.tcp, "TCPRoute"),
        "UDP" => l4(&store.routes.udp, "UDPRoute"),
        _ => 0,
    };
    i64::try_from(count).unwrap_or(i64::MAX)
}

/// Evaluate a Gateway resource against its GatewayClass and listener rules.
///
/// Returns (GatewayState, per-listener conditions) for the store and status writes.
/// The Gateway-level `Accepted` condition: (status, reason, message).
///
/// Gateway API semantics: a `parametersRef` (the Gateway's or its class's)
/// that does not resolve is `InvalidParameters` (`parameters_error` says
/// why), an address type other than IPAddress and Hostname is
/// `UnsupportedAddress`; otherwise the Gateway is accepted iff at least one
/// listener is accepted, and the reason is `ListenersNotValid` whenever any
/// listener was rejected (even when the Gateway itself is still accepted).
/// What a reconcile does with a Gateway's data plane objects.
#[derive(Debug, PartialEq, Eq)]
enum DataPlaneAction {
    /// Write them (creating any that are missing) and report the address.
    Provision,
    /// Not accepted, but its class is ours and its parameters resolve: bring
    /// data plane objects that exist to the current template, create none,
    /// report no address. Without this a Gateway that loses its last valid
    /// listener keeps the image and pod spec of the release that last
    /// accepted it, through every upgrade (2026-12-23: a 0.11.0 data plane
    /// with no seccomp profile outlived the 0.11.1 rollout).
    RefreshExisting,
    /// Parameters stopped resolving: leave the objects as last written,
    /// still serving, so the address stays.
    Keep,
    /// The class is not accepted: no data plane.
    Nothing,
}

fn data_plane_action(gc_accepted: bool, params_ok: bool, gw_accepted: bool) -> DataPlaneAction {
    match (gc_accepted, params_ok, gw_accepted) {
        (_, _, true) => DataPlaneAction::Provision,
        (false, _, false) => DataPlaneAction::Nothing,
        (true, false, false) => DataPlaneAction::Keep,
        (true, true, false) => DataPlaneAction::RefreshExisting,
    }
}

/// The Gateway's Programmed condition (status, reason, message). A data
/// plane's ack alone is not enough: a Gateway that is not Accepted has
/// nothing ready to serve, and readers that check only Programmed must not
/// take it as healthy.
fn programmed_condition(gw_accepted: bool, gw_message: &str, data_plane_applied: bool) -> (bool, &'static str, String) {
    if !gw_accepted {
        (false, "Invalid", format!("The Gateway is not accepted: {gw_message}"))
    } else if data_plane_applied {
        (true, "Programmed", "Configuration applied by the data plane".into())
    } else {
        (false, "Pending", "Waiting for a data plane to apply the current configuration".into())
    }
}

fn gateway_accepted_condition(
    gc_accepted: bool,
    gc_reject_msg: &str,
    parameters_error: Option<&str>,
    addresses: &[crate::gateway_types::GatewayAddress],
    listener_count: usize,
    accepted_listeners: usize,
) -> (bool, &'static str, String) {
    if !gc_accepted {
        return (false, "InvalidGatewayClass", gc_reject_msg.to_string());
    }
    if let Some(why) = parameters_error {
        return (false, "InvalidParameters", why.to_string());
    }
    // Whether a supported address can be honoured is a Programmed matter
    // (`static_address`, `static_address_outcome`).
    if let Some(ty) = addresses.iter().map(|a| a.type_.as_deref().unwrap_or("IPAddress")).find(|t| !matches!(*t, "IPAddress" | "Hostname")) {
        return (
            false,
            "UnsupportedAddress",
            format!("address type '{}' is not supported (IPAddress, Hostname)", ty),
        );
    }
    if listener_count > 0 && accepted_listeners == 0 {
        return (false, "ListenersNotValid", "No listener is accepted".to_string());
    }
    if accepted_listeners < listener_count {
        return (
            true,
            "ListenersNotValid",
            format!("{} of {} listeners accepted", accepted_listeners, listener_count),
        );
    }
    (true, "Accepted", "Gateway accepted".to_string())
}

/// The static IP a Gateway's `spec.addresses` asks for, as the load balancer
/// IP of its Service. An empty value asks for an assigned address
/// (GatewayAddressEmpty) and is not static. A static Hostname, more than one
/// static IP, or a value that is not an IP cannot be honoured: `Err` is the
/// `AddressNotUsable` message.
fn static_address(addresses: &[crate::gateway_types::GatewayAddress]) -> Result<Option<String>, String> {
    let mut ip = None;
    for addr in addresses.iter().filter(|a| !a.value.is_empty()) {
        match addr.type_.as_deref().unwrap_or("IPAddress") {
            "IPAddress" => {}
            "Hostname" => return Err(format!("static Hostname '{}' cannot be assigned; only an IPAddress can", addr.value)),
            // Another type is `UnsupportedAddress` on Accepted.
            _ => continue,
        }
        if addr.value.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("'{}' is not an IP address", addr.value));
        }
        if ip.replace(addr.value.clone()).is_some() {
            return Err("only one static IPAddress per Gateway can be assigned".to_string());
        }
    }
    Ok(ip)
}

/// The load balancer IP to request for the Gateway's static address, and
/// the `Programmed: False` (reason, message) when it is not honoured:
/// `allowed` is the GatewayClass parameters' `allowStaticAddresses`.
fn honoured_static_address(
    addresses: &[crate::gateway_types::GatewayAddress],
    allowed: bool,
) -> (Option<String>, Option<(&'static str, String)>) {
    match static_address(addresses) {
        Ok(None) => (None, None),
        Ok(Some(ip)) if allowed => (Some(ip), None),
        Ok(Some(ip)) => (
            None,
            Some((
                "AddressNotUsable",
                format!("static address {ip} is not allowed: the GatewayClass's GatewayParameters must set allowStaticAddresses: true"),
            )),
        ),
        Err(why) => (None, Some(("AddressNotUsable", why))),
    }
}

/// The Accepted message, naming the `infrastructure.annotations` keys the
/// Service does not get (see `provisioner::gateway_service_annotations`).
fn with_dropped_annotations(message: String, gw: &Gateway, params: &crate::policy_types::GatewayParametersSpec) -> String {
    let infra = gw.spec.infrastructure.as_ref().and_then(|i| i.annotations.clone()).unwrap_or_default();
    let (_, dropped) = super::provisioner::gateway_service_annotations(&infra, params);
    if dropped.is_empty() {
        return message;
    }
    format!(
        "{message}; infrastructure.annotations not applied to the Service: {} (the GatewayClass's GatewayParameters must set allowGatewayExposureAnnotations: true)",
        dropped.join(", ")
    )
}

/// What the API server said about a failed write, without the client's
/// debug dump of its response.
fn provision_failure(e: &super::provisioner::ProvisionError) -> String {
    match e {
        super::provisioner::ProvisionError::Kube(kube::Error::Api(status)) => status.message.clone(),
        e => e.to_string(),
    }
}

/// The addresses the Gateway reports now, to keep them unchanged.
fn current_addresses(gw: &Gateway) -> Vec<serde_json::Value> {
    gw.status
        .iter()
        .flat_map(|s| s.addresses.iter())
        .map(|a| json!({"type": a.type_.as_deref().unwrap_or("IPAddress"), "value": a.value}))
        .collect()
}

/// Whether the Service holds the static IP `requested`: `Ok` once its load
/// balancer reports it, else the `Programmed: False` (reason, message).
fn static_address_outcome(requested: &str, svc: &k8s_openapi::api::core::v1::Service) -> Result<(), (&'static str, String)> {
    let service_type = svc.spec.as_ref().and_then(|s| s.type_.as_deref()).unwrap_or("ClusterIP");
    if service_type != "LoadBalancer" {
        return Err((
            "AddressNotUsable",
            format!("static address {requested} needs a LoadBalancer Service; this Gateway's is {service_type}"),
        ));
    }
    if super::provisioner::load_balancer_pending(svc) {
        return Err(("AddressNotAssigned", format!("waiting for the load balancer to assign {requested}")));
    }
    if super::provisioner::addresses_from_service(svc).iter().any(|a| a.value == requested) {
        Ok(())
    } else {
        Err(("AddressNotUsable", format!("the load balancer did not assign {requested}")))
    }
}

/// True when a ReferenceGrant in `to_ns` allows `from_kind` objects in
/// `from_ns` to reference the core `to_kind` named `to_name` (or any name).
fn reference_grant_allows(
    store: &ConfigStore,
    from_kind: &str,
    from_ns: &str,
    to_kind: &str,
    to_ns: &str,
    to_name: &str,
) -> bool {
    store.reference_grants.iter().any(|entry| {
        let rg = entry.value();
        rg.namespace == to_ns
            && rg.from.iter().any(|f| {
                f.group == "gateway.networking.k8s.io" && f.kind == from_kind && f.namespace == from_ns
            })
            && rg.to.iter().any(|t| {
                t.group.is_empty()
                    && t.kind == to_kind
                    && t.name.as_deref().is_none_or(|n| n == to_name)
            })
    })
}

/// Resolve one `FrontendTLSValidation` block (Gateway `spec.tls.frontend.*.validation`).
///
/// Every `caCertificateRef` must be a core ConfigMap in the Gateway's namespace
/// (or granted by a ReferenceGrant) whose `ca.crt` key parses as PEM
/// certificates. A reference that fails makes the listener `ResolvedRefs=False`
/// with the reason the spec prescribes; when no reference is usable the
/// listener is also not accepted (`NoValidCACertificate`).
pub(crate) fn resolve_frontend_validation(
    validation: &crate::gateway_types::FrontendTLSValidation,
    gateway_namespace: &str,
    store: &ConfigStore,
) -> ClientValidationOutcome {
    let mode = validation
        .mode
        .as_deref()
        .unwrap_or(crate::store::CLIENT_VALIDATION_ALLOW_VALID_ONLY);
    if mode != crate::store::CLIENT_VALIDATION_ALLOW_VALID_ONLY
        && mode != crate::store::CLIENT_VALIDATION_INSECURE_FALLBACK
    {
        return ClientValidationOutcome::Invalid {
            reason: "UnsupportedValue".to_string(),
            message: format!("frontend validation mode '{}' is not supported", mode),
        };
    }
    if validation.ca_certificate_refs.is_empty() {
        return ClientValidationOutcome::Invalid {
            reason: "InvalidCACertificateRef".to_string(),
            message: "frontend validation has no caCertificateRefs".to_string(),
        };
    }

    let mut ca_config_maps = Vec::new();
    let mut first_error: Option<(String, String)> = None;
    for ca_ref in &validation.ca_certificate_refs {
        let kind = if ca_ref.kind.is_empty() { "ConfigMap" } else { ca_ref.kind.as_str() };
        let outcome: Result<NamespacedName, (&str, String)> = if !ca_ref.group.is_empty() || kind != "ConfigMap" {
            Err((
                "InvalidCACertificateKind",
                format!(
                    "caCertificateRef {} has unsupported kind {}/{}; only core ConfigMaps are supported",
                    ca_ref.name, ca_ref.group, kind
                ),
            ))
        } else {
            let ns = ca_ref.namespace.as_deref().unwrap_or(gateway_namespace);
            if ns != gateway_namespace
                && !reference_grant_allows(store, "Gateway", gateway_namespace, "ConfigMap", ns, &ca_ref.name)
            {
                Err((
                    "RefNotPermitted",
                    format!(
                        "caCertificateRef {}/{} is in another namespace and no ReferenceGrant permits it",
                        ns, ca_ref.name
                    ),
                ))
            } else {
                let key = NamespacedName { namespace: ns.to_string(), name: ca_ref.name.clone() };
                match store.referenced.config_maps.get(&key) {
                    None => Err((
                        "InvalidCACertificateRef",
                        format!("ConfigMap {}/{} not found", ns, ca_ref.name),
                    )),
                    Some(cm) => {
                        let pem = cm.data.get("ca.crt").map(String::as_str).unwrap_or("");
                        let has_cert = CertificateDer::pem_slice_iter(pem.as_bytes())
                            .next()
                            .is_some_and(|c| c.is_ok());
                        if has_cert {
                            Ok(key)
                        } else {
                            Err((
                                "InvalidCACertificateRef",
                                format!(
                                    "ConfigMap {}/{} has no PEM certificate under key ca.crt",
                                    ns, ca_ref.name
                                ),
                            ))
                        }
                    }
                }
            }
        };
        match outcome {
            Ok(key) => ca_config_maps.push(key),
            Err((reason, message)) => {
                if first_error.is_none() {
                    first_error = Some((reason.to_string(), message));
                }
            }
        }
    }

    match (ca_config_maps.is_empty(), first_error) {
        (true, Some((reason, message))) => ClientValidationOutcome::Invalid { reason, message },
        (_, ref_error) => ClientValidationOutcome::Valid(ClientValidationRefs {
            ca_config_maps,
            mode: mode.to_string(),
            ref_error,
        }),
    }
}

/// Outcome of resolving `spec.tls.backend.clientCertificateRef`: the Secret key
/// when usable, otherwise the Gateway `ResolvedRefs` reason and message.
pub(crate) fn resolve_backend_client_cert(
    cert_ref: &crate::gateway_types::SecretObjectReference,
    gateway_namespace: &str,
    store: &ConfigStore,
) -> Result<NamespacedName, (&'static str, String)> {
    let group = cert_ref.group.as_deref().unwrap_or("");
    let kind = cert_ref.kind.as_deref().unwrap_or("Secret");
    if !group.is_empty() || kind != "Secret" {
        return Err((
            "InvalidClientCertificateRef",
            format!(
                "clientCertificateRef {} has unsupported kind {}/{}; only core Secrets are supported",
                cert_ref.name, group, kind
            ),
        ));
    }
    let ns = cert_ref.namespace.as_deref().unwrap_or(gateway_namespace);
    if ns != gateway_namespace
        && !reference_grant_allows(store, "Gateway", gateway_namespace, "Secret", ns, &cert_ref.name)
    {
        return Err((
            "RefNotPermitted",
            format!(
                "clientCertificateRef {}/{} is in another namespace and no ReferenceGrant permits it",
                ns, cert_ref.name
            ),
        ));
    }
    let key = NamespacedName { namespace: ns.to_string(), name: cert_ref.name.clone() };
    let Some(secret) = store.referenced.secrets.get(&key) else {
        return Err((
            "InvalidClientCertificateRef",
            format!("Secret {}/{} not found", ns, cert_ref.name),
        ));
    };
    let cert_pem = secret.data.get("tls.crt").map(String::as_str).unwrap_or("");
    let key_pem = secret.data.get("tls.key").map(String::as_str).unwrap_or("");
    let cert_valid = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .is_some_and(|c| c.is_ok());
    let key_valid = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).is_ok();
    if !cert_valid || !key_valid {
        return Err((
            "InvalidClientCertificateRef",
            format!(
                "Secret {}/{} must contain PEM data under tls.crt and tls.key",
                ns, cert_ref.name
            ),
        ));
    }
    Ok(key)
}

/// Resolve `Gateway.spec.tls` into the store's [`GatewayTlsState`] plus the
/// Gateway-level `ResolvedRefs` condition (only reported when a backend client
/// certificate is configured): `(status, reason, message)`.
pub(crate) fn resolve_gateway_tls(
    tls: Option<&crate::gateway_types::GatewayTLS>,
    gateway_namespace: &str,
    store: &ConfigStore,
) -> (GatewayTlsState, Option<(bool, &'static str, String)>) {
    let mut state = GatewayTlsState::default();
    let Some(tls) = tls else {
        return (state, None);
    };
    if let Some(frontend) = tls.frontend.as_ref() {
        state.frontend_default = frontend
            .default
            .validation
            .as_ref()
            .map(|v| resolve_frontend_validation(v, gateway_namespace, store));
        for pp in &frontend.per_port {
            if let Some(v) = pp.tls.validation.as_ref() {
                state
                    .frontend_per_port
                    .insert(pp.port, resolve_frontend_validation(v, gateway_namespace, store));
            }
        }
    }
    let backend_condition = tls
        .backend
        .as_ref()
        .and_then(|b| b.client_certificate_ref.as_ref())
        .map(|cert_ref| match resolve_backend_client_cert(cert_ref, gateway_namespace, store) {
            Ok(key) => {
                state.backend_client_cert_ref = Some(key);
                (true, "ResolvedRefs", "Backend client certificate resolved".to_string())
            }
            Err((reason, message)) => (false, reason, message),
        });
    (state, backend_condition)
}

/// Returns None if the GatewayClass is not accepted (Gateway should be rejected).
#[allow(clippy::too_many_arguments)] // mirrors the Gateway spec fields it evaluates
fn evaluate_gateway(
    name: &str,
    namespace: &str,
    generation: i64,
    gateway_class_name: &str,
    listeners: &[crate::gateway_types::Listener],
    gateway_tls: &GatewayTlsState,
    allowed_listener_namespaces_from: Option<String>,
    allowed_listener_match_labels: Vec<(String, String)>,
    store: &ConfigStore,
) -> (GatewayState, super::PerListenerConditions, bool) {

    // Check GatewayClass exists and is accepted
    let gc_accepted = store
        .gw.classes
        .get(gateway_class_name)
        .map(|gc| gc.accepted)
        .unwrap_or(false);

    // Extract listener info for conflict detection
    let listener_tuples: Vec<(String, u16, String, Option<String>)> = listeners
        .iter()
        .map(|l| {
            (
                l.name.clone(),
                l.port,
                l.protocol.clone(),
                l.hostname.clone(),
            )
        })
        .collect();

    let facts = GatewayFacts {
        namespace,
        generation,
        gateway_class_name,
        gc_accepted,
        gateway_tls,
        conflicts: detect_listener_conflicts(&listener_tuples),
        protocol_conflicts: detect_protocol_conflicts(&listener_tuples),
        // Programmed means a data plane serving this Gateway is actually running
        // its current compiled config: data planes report every applied config (by
        // content fingerprint) over ReportApplied, and the store compares against
        // the latest compile of this Gateway's slice (or the global config for a
        // shared data plane).
        is_programmed: store.is_programmed_for(&NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        }),
    };

    let mut listener_states = Vec::new();
    let mut per_listener_conditions = Vec::new();
    for l in listeners {
        let (state, conditions, supported_kinds) = evaluate_listener(l, &facts, store);
        listener_states.push(state);
        per_listener_conditions.push((l.name.clone(), conditions, supported_kinds));
    }

    let gateway_state = GatewayState {
        name: name.to_string(),
        namespace: namespace.to_string(),
        listeners: listener_states,
        generation,
        allowed_listener_namespaces_from,
        allowed_listener_match_labels,
    };

    (gateway_state, per_listener_conditions, gc_accepted)
}

/// A listener's `ResolvedRefs=False` (reason, message).
type RefsError = (&'static str, &'static str);

/// What every listener of one Gateway is evaluated against.
struct GatewayFacts<'a> {
    namespace: &'a str,
    generation: i64,
    gateway_class_name: &'a str,
    gc_accepted: bool,
    gateway_tls: &'a GatewayTlsState,
    /// Listener name → whether its hostname conflicts on its port.
    conflicts: HashMap<String, bool>,
    /// Listeners sharing a port with one of another protocol family.
    protocol_conflicts: HashSet<String>,
    /// A data plane runs this Gateway's current config.
    is_programmed: bool,
}

/// One listener's state, its status conditions and the route kinds it
/// supports.
fn evaluate_listener(
    l: &crate::gateway_types::Listener,
    facts: &GatewayFacts<'_>,
    store: &ConfigStore,
) -> (ListenerState, Vec<Condition>, Vec<(String, String)>) {
    let generation = facts.generation;
    let protocol_conflicted = facts.protocol_conflicts.contains(&l.name);
    let conflicted = protocol_conflicted || *facts.conflicts.get(&l.name).unwrap_or(&false);
    // Listener filters (GEP-5224): what Portus cannot run rejects the
    // listener; an unresolved reference fails ResolvedRefs (and the
    // filter fails closed in the data plane).
    let filter_resolution = crate::reconcilers::listener_filters::resolve(store, facts.namespace, l);
    let (mut accepted, mut conditions) = listener_acceptance(l, facts, protocol_conflicted, &filter_resolution);

    let mut resolved_refs = true;
    let mut resolved_refs_reason = "ResolvedRefs";
    let mut resolved_refs_message = "All references resolved";
    let (supported_kinds, kinds_error) = supported_route_kinds(l, accepted);
    if let Some((reason, message)) = kinds_error {
        resolved_refs = false;
        resolved_refs_reason = reason;
        resolved_refs_message = message;
    }

    // Validate certificateRefs for HTTPS/TLS listeners
    let mut tls_cert_refs: Vec<(String, String)> = Vec::new();
    if resolved_refs && matches!(l.protocol.as_str(), "HTTPS" | "TLS") {
        let (refs, error) = certificate_refs(l, facts.namespace, store);
        tls_cert_refs = refs;
        if let Some((reason, message)) = error {
            resolved_refs = false;
            resolved_refs_reason = reason;
            resolved_refs_message = message;
        }
    }

    // Frontend client certificate validation (spec.tls.frontend) applies to
    // HTTPS listeners: a per-port override or the default. An unusable CA
    // reference fails ResolvedRefs; no usable CA at all also rejects the
    // listener with NoValidCACertificate.
    let mut client_validation_message = String::new();
    if resolved_refs && l.protocol == "HTTPS" {
        match facts.gateway_tls.frontend_validation_for_port(l.port) {
            Some(ClientValidationOutcome::Invalid { reason, message }) => {
                resolved_refs = false;
                resolved_refs_reason = reason.as_str();
                client_validation_message = message.clone();
                accepted = false;
                if let Some(c) = conditions.iter_mut().find(|c| c.type_ == "Accepted") {
                    *c = status::build_condition(
                        "Accepted",
                        false,
                        "NoValidCACertificate",
                        "No valid CA certificate for frontend client certificate validation",
                        generation,
                    );
                }
            }
            Some(ClientValidationOutcome::Valid(v)) => {
                if let Some((reason, message)) = v.ref_error.as_ref() {
                    resolved_refs = false;
                    resolved_refs_reason = reason.as_str();
                    client_validation_message = message.clone();
                }
            }
            None => {}
        }
    }
    if !client_validation_message.is_empty() {
        resolved_refs_message = client_validation_message.as_str();
    }
    if resolved_refs && let Some((reason, message)) = &filter_resolution.unresolved {
        resolved_refs = false;
        resolved_refs_reason = reason;
        resolved_refs_message = message.as_str();
    }

    // A data plane running this Gateway's current config serves every
    // accepted listener with resolved refs; a refused one is never served.
    let programmed = accepted && facts.is_programmed && resolved_refs;
    push_programmed(&mut conditions, accepted, programmed, generation);
    push_conflicted(&mut conditions, protocol_conflicted, conflicted, generation);
    conditions.push(status::build_condition(
        "ResolvedRefs",
        resolved_refs,
        resolved_refs_reason,
        resolved_refs_message,
        generation,
    ));

    // Extract TLS mode for TLS protocol listeners
    let tls_mode = if l.protocol == "TLS" {
        Some(
            l.tls
                .as_ref()
                .and_then(|t| t.mode.as_deref())
                .unwrap_or("Terminate") // Gateway API default is Terminate
                .to_string(),
        )
    } else {
        None
    };

    let state = ListenerState {
        name: l.name.clone(),
        port: l.port,
        protocol: l.protocol.clone(),
        hostname: l.hostname.clone(),
        accepted,
        conflicted,
        resolved_refs,
        allowed_routes: allowed_routes_state(l, &supported_kinds),
        tls_cert_refs,
        tls_mode,
        filters: filter_resolution.filters,
    };
    (state, conditions, supported_kinds)
}

/// Whether the listener is accepted, with its `Accepted` condition (or
/// none, as for a listener rejected only later for its frontend CA).
fn listener_acceptance(
    l: &crate::gateway_types::Listener,
    facts: &GatewayFacts<'_>,
    protocol_conflicted: bool,
    filter_resolution: &crate::reconcilers::listener_filters::Resolution,
) -> (bool, Vec<Condition>) {
    let generation = facts.generation;
    let mut accepted = true;
    let mut conditions = Vec::new();
    if !facts.gc_accepted {
        // GatewayClass not accepted -- reject all listeners
        accepted = false;
        conditions.push(status::build_condition(
            "Accepted",
            false,
            "InvalidGatewayClass",
            &format!(
                "GatewayClass '{}' is not accepted by this controller",
                facts.gateway_class_name
            ),
            generation,
        ));
        return (accepted, conditions);
    }
    // Protocol check
    match l.protocol.as_str() {
        "HTTP" | "HTTPS" | "TLS" | "TCP" | "UDP" => {}
        _ => {
            accepted = false;
            conditions.push(status::build_condition(
                "Accepted",
                false,
                "UnsupportedProtocol",
                &format!("Protocol '{}' is not supported", l.protocol),
                generation,
            ));
        }
    }

    if accepted && super::provisioner::is_reserved_port(l.port) {
        accepted = false;
        conditions.push(status::build_condition(
            "Accepted",
            false,
            "PortUnavailable",
            &format!("Port {} is reserved for the dataplane's health and metrics servers; use another port", l.port),
            generation,
        ));
    }

    if accepted && protocol_conflicted {
        accepted = false;
        conditions.push(status::build_condition(
            "Accepted",
            false,
            "ProtocolConflict",
            &format!("Port {} has a TCP listener and an HTTP, HTTPS or TLS listener; none of them is accepted", l.port),
            generation,
        ));
    }

    // Equal hostnames on one port and protocol; a port shared with TCP
    // reports ProtocolConflict above, as the Conflicted condition does.
    if accepted && facts.conflicts.get(&l.name).copied().unwrap_or(false) {
        accepted = false;
        conditions.push(status::build_condition(
            "Accepted",
            false,
            "HostnameConflict",
            "Another listener on this port and protocol has the same hostname; none of them is accepted",
            generation,
        ));
    }

    if accepted && let Some((reason, message)) = &filter_resolution.rejected {
        accepted = false;
        conditions.push(status::build_condition("Accepted", false, reason, message, generation));
    }

    if accepted {
        conditions.push(status::build_condition(
            "Accepted",
            true,
            "Accepted",
            "Listener accepted",
            generation,
        ));
    }
    (accepted, conditions)
}

/// The route kinds the listener supports: its protocol's, narrowed to its
/// `allowedRoutes.kinds` when set, with the ResolvedRefs failure when some
/// of those are not supported. A rejected listener supports none.
fn supported_route_kinds(
    l: &crate::gateway_types::Listener,
    accepted: bool,
) -> (Vec<(String, String)>, Option<RefsError>) {
    let default_kinds: Vec<(&str, &str)> = if !accepted {
        vec![]
    } else {
        match l.protocol.as_str() {
            "HTTP" => vec![
                ("gateway.networking.k8s.io", "HTTPRoute"),
                ("gateway.networking.k8s.io", "GRPCRoute"),
            ],
            "HTTPS" => vec![
                ("gateway.networking.k8s.io", "HTTPRoute"),
                ("gateway.networking.k8s.io", "GRPCRoute"),
            ],
            "TLS" => vec![("gateway.networking.k8s.io", "TLSRoute")],
            "TCP" => vec![("gateway.networking.k8s.io", "TCPRoute")],
            "UDP" => vec![("gateway.networking.k8s.io", "UDPRoute")],
            _ => vec![],
        }
    };
    let all = || default_kinds.iter().map(|(g, k)| (g.to_string(), k.to_string())).collect();

    // If allowedRoutes.kinds is specified, filter to only supported kinds
    let Some(ar) = l.allowed_routes.as_ref().filter(|ar| !ar.kinds.is_empty()) else {
        return (all(), None);
    };
    let mut valid = Vec::new();
    let mut has_invalid = false;
    for rgk in &ar.kinds {
        let group = rgk.group.as_deref().unwrap_or("gateway.networking.k8s.io");
        let kind = rgk.kind.as_str();
        if default_kinds.iter().any(|(g, k)| *g == group && *k == kind) {
            valid.push((group.to_string(), kind.to_string()));
        } else {
            has_invalid = true;
        }
    }
    let error = if has_invalid && valid.is_empty() {
        // All specified kinds are invalid
        Some(("InvalidRouteKinds", "None of the specified route kinds are supported for this listener protocol"))
    } else if has_invalid {
        Some(("InvalidRouteKinds", "Some specified route kinds are not supported for this listener protocol"))
    } else {
        None
    };
    (valid, error)
}

/// The certificateRefs of an HTTPS or TLS Terminate listener that resolve
/// to well-formed TLS Secrets it may read, in order up to the first that
/// does not, with that one's ResolvedRefs (reason, message).
fn certificate_refs(
    l: &crate::gateway_types::Listener,
    namespace: &str,
    store: &ConfigStore,
) -> (Vec<(String, String)>, Option<RefsError>) {
    let mut tls_cert_refs = Vec::new();
    let Some(ref tls_config) = l.tls else {
        // HTTPS/TLS listener without TLS config
        return (tls_cert_refs, Some(("InvalidCertificateRef", "HTTPS/TLS listener requires TLS configuration")));
    };
    let mode = tls_config.mode.as_deref().unwrap_or("Terminate");
    if mode != "Terminate" {
        return (tls_cert_refs, None);
    }
    if tls_config.certificate_refs.is_empty() {
        return (tls_cert_refs, Some(("InvalidCertificateRef", "No certificateRefs specified for Terminate mode listener")));
    }
    for cert_ref in &tls_config.certificate_refs {
        let group = cert_ref.group.as_deref().unwrap_or("");
        let kind = cert_ref.kind.as_deref().unwrap_or("Secret");
        // Only core group Secrets are supported
        if !group.is_empty() || kind != "Secret" {
            return (tls_cert_refs, Some(("InvalidCertificateRef", "CertificateRef must reference a core Secret")));
        }
        // Check cross-namespace reference permission
        let cert_ns = cert_ref.namespace.as_deref().unwrap_or(namespace);
        if cert_ns != namespace {
            // Cross-namespace ref requires a ReferenceGrant in the target namespace
            let has_grant = store.reference_grants.iter().any(|entry| {
                let rg = entry.value();
                rg.namespace == cert_ns
                    && rg.from.iter().any(|f| {
                        f.group == "gateway.networking.k8s.io"
                            && f.kind == "Gateway"
                            && f.namespace == namespace
                    })
                    && rg.to.iter().any(|t| {
                        t.group.is_empty()
                            && t.kind == "Secret"
                            && t.name.as_deref().is_none_or(|n| n == cert_ref.name)
                    })
            });
            if !has_grant {
                return (tls_cert_refs, Some(("RefNotPermitted", "Cross-namespace certificate reference not permitted by ReferenceGrant")));
            }
        }
        // Check if the secret exists in the store
        let secret_key = NamespacedName {
            namespace: cert_ns.to_string(),
            name: cert_ref.name.clone(),
        };
        let Some(secret_data) = store.referenced.secrets.get(&secret_key) else {
            return (tls_cert_refs, Some(("InvalidCertificateRef", "Referenced Secret not found")));
        };
        // Validate that the PEM data in the Secret is well-formed
        let cert_pem = secret_data.data.get("tls.crt").map(|v| v.as_str()).unwrap_or("");
        let key_pem = secret_data.data.get("tls.key").map(|v| v.as_str()).unwrap_or("");
        let cert_valid = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .next()
            .is_some_and(|r| r.is_ok());
        let key_valid = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).is_ok();
        if !cert_valid || !key_valid {
            return (tls_cert_refs, Some(("InvalidCertificateRef", "Referenced Secret contains malformed TLS certificate or key data")));
        }
        tls_cert_refs.push((cert_ns.to_string(), cert_ref.name.clone()));
    }
    (tls_cert_refs, None)
}

/// The listener's `Programmed` condition.
fn push_programmed(conditions: &mut Vec<Condition>, accepted: bool, programmed: bool, generation: i64) {
    if !accepted {
        // The refusal's own reason and message, as on ListenerSet
        // listeners (conformance's listenerset-*-conflict tests check it there).
        let refusal = conditions.iter().find(|c| c.type_ == "Accepted");
        let condition = status::build_condition(
            "Programmed",
            false,
            refusal.map_or("Invalid", |c| c.reason.as_str()),
            refusal.map_or("Listener is not accepted, so it is not served", |c| c.message.as_str()),
            generation,
        );
        conditions.push(condition);
    } else if programmed {
        conditions.push(status::build_condition(
            "Programmed",
            true,
            "Programmed",
            "Configuration compiled and available to data plane",
            generation,
        ));
    } else {
        conditions.push(status::build_condition(
            "Programmed",
            false,
            "Pending",
            "Waiting for initial configuration compilation",
            generation,
        ));
    }
}

/// The listener's `Conflicted` condition.
fn push_conflicted(conditions: &mut Vec<Condition>, protocol_conflicted: bool, conflicted: bool, generation: i64) {
    let (status, reason, message) = if protocol_conflicted {
        (true, "ProtocolConflict", "A TCP listener shares this port with an HTTP, HTTPS or TLS listener")
    } else if conflicted {
        (true, "HostnameConflict", "Listener hostname conflicts with another listener on the same port and protocol")
    } else {
        (false, "NoConflicts", "No conflicts detected")
    };
    conditions.push(status::build_condition("Conflicted", status, reason, message, generation));
}

/// AllowedRoutes defaults. The selector (for `Selector` mode) and the kinds
/// the listener supports are kept so route binding checks both.
fn allowed_routes_state(l: &crate::gateway_types::Listener, supported_kinds: &[(String, String)]) -> AllowedRoutesState {
    l.allowed_routes
        .as_ref()
        .map(|ar| {
            let namespaces_from = ar
                .namespaces
                .as_ref()
                .and_then(|ns| ns.from.clone())
                .unwrap_or_else(|| "Same".to_string());
            let namespace_selector = ar
                .namespaces
                .as_ref()
                .and_then(|ns| ns.selector.clone());
            let kinds = (!ar.kinds.is_empty()).then(|| supported_kinds.iter().map(|(_, k)| k.clone()).collect());
            AllowedRoutesState {
                namespaces_from,
                namespace_selector,
                kinds,
            }
        })
        .unwrap_or(AllowedRoutesState {
            namespaces_from: "Same".to_string(),
            namespace_selector: None,
            kinds: None,
        })
}

/// How often a Gateway whose dataplane Service is not yet reachable re-probes
/// it. kube-proxy programming a new ClusterIP produces no Kubernetes event.
pub const ADDRESS_PROBE_INTERVAL: Duration = Duration::from_secs(1);

pub async fn reconcile_gateway(
    gw: Arc<Gateway>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let name = gw
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace = gw
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;

    // Skip reconciliation for objects being deleted
    if gw.metadata.deletion_timestamp.is_some() {
        log::info!("Gateway {}/{} is being deleted, skipping reconciliation", namespace, name);
        let key = NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        ctx.store.gw.tls.remove(&key);
        ctx.store.remove_and_notify(&ctx.store.gw.gateways, &key);
        return Ok(Action::await_change());
    }

    // Skip Gateways that don't use a GatewayClass we manage: writing status to
    // another controller's Gateway would have the two fight over it. Should the
    // class appear later (or be ours but not cached yet at startup), its
    // `Event::GatewayClass` re-runs this Gateway.
    let gateway_class_name = &gw.spec.gateway_class_name;
    if !ctx.store.gw.classes.contains_key(gateway_class_name.as_str()) {
        log::info!("Gateway {}/{} references GatewayClass '{}', which is not ours (yet)", namespace, name, gateway_class_name);
        return Ok(Action::await_change());
    }
    if let Some(wait) = super::gateway_parameters::wait_for_sync(&ctx.store) {
        return Ok(wait);
    }

    log::info!("reconciling Gateway {}/{} (class={}, gen={:?})", namespace, name, gateway_class_name, gw.metadata.generation);
    let (secret_refs, config_map_refs) = super::referenced::gateway_refs(&gw);
    super::referenced::ensure_all::<k8s_openapi::api::core::v1::Secret>(&ctx.client, &ctx.store, &secret_refs).await?;
    super::referenced::ensure_all::<k8s_openapi::api::core::v1::ConfigMap>(&ctx.client, &ctx.store, &config_map_refs).await?;

    let evaluated = evaluate_and_store(&gw, namespace, name, &ctx.store);
    let generation = evaluated.generation;
    let gateway_key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };
    let listener_statuses = listener_statuses(&ctx.store, &gateway_key, &evaluated.per_listener_conditions);

    let template = dataplane_template();
    let params = super::gateway_parameters::resolve(&ctx.store, &gw, template);
    let (gw_accepted, mut gateway_conditions) = gateway_conditions(&gw, &ctx.store, &evaluated, &params);

    // Gateway addresses: the provisioner owns a Deployment, Service and PDB
    // per Gateway and the Service's address is reported.
    let allow_static = params.as_ref().is_ok_and(|p| p.allow_static_addresses == Some(true));
    // Programmed: False with this (reason, message) when a static address
    // cannot be (or is not yet) honoured, or the dataplane objects could not
    // be written.
    let (load_balancer_ip, mut address_problem) = honoured_static_address(&gw.spec.addresses, allow_static);
    let provisioned = match data_plane_action(evaluated.gc_accepted, params.is_ok(), gw_accepted) {
        DataPlaneAction::Provision => provision(&ctx, &gw, &params, load_balancer_ip, template, true).await,
        DataPlaneAction::RefreshExisting => provision(&ctx, &gw, &params, None, template, false).await,
        DataPlaneAction::Keep => Provisioned { addresses: current_addresses(&gw), ..Default::default() },
        DataPlaneAction::Nothing => Provisioned::default(),
    };
    address_problem = provisioned.problem.or(address_problem);

    if let Some((reason, message)) = &address_problem
        && let Some(programmed) = gateway_conditions.iter_mut().find(|c| c.type_ == "Programmed")
    {
        *programmed = status::build_condition("Programmed", false, reason, message, generation);
    }

    write_gateway_status(&ctx, &gw, &evaluated, &gateway_conditions, &listener_statuses, &provisioned.addresses).await?;

    // Everything this status derives from re-runs the Gateway through the
    // store's events (its class, routes and ListenerSets, data plane acks,
    // Secrets/ConfigMaps/ReferenceGrants its TLS refs name, Namespace labels);
    // see `triggers::gateways_for`. The one thing with no event is kube-proxy
    // programming the ClusterIP: while the address is withheld pending the
    // reachability probe, poll for it.
    if let Some(e) = provisioned.error {
        Err(e.into())
    } else if provisioned.withheld {
        Ok(Action::requeue(ADDRESS_PROBE_INTERVAL))
    } else {
        Ok(Action::await_change())
    }
}

/// A Gateway as evaluated: what its status is built from.
struct Evaluated {
    generation: i64,
    gc_accepted: bool,
    gateway_tls: GatewayTlsState,
    /// spec.tls.backend.clientCertificateRef → Gateway ResolvedRefs.
    backend_resolved_refs: Option<(bool, &'static str, String)>,
    per_listener_conditions: super::PerListenerConditions,
}

/// Evaluate the Gateway and store it; wake the compiler and the dependents
/// (routes bound to it, its ListenerSets) only when something changed.
fn evaluate_and_store(gw: &Gateway, namespace: &str, name: &str, store: &ConfigStore) -> Evaluated {
    // Kubernetes sets metadata.generation ≥ 1 on creation, but the informer
    // cache may deliver 0 or None for CRDs. Clamp to minimum 1 to avoid writing
    // observedGeneration:0 which conformance tests flag as stale.
    let generation = gw.metadata.generation.unwrap_or(0).max(1);

    let allowed_listener_namespaces_from = gw
        .spec
        .allowed_listeners
        .as_ref()
        .and_then(|al| al.namespaces.as_ref())
        .and_then(|n| n.from.clone());

    let allowed_listener_match_labels: Vec<(String, String)> = gw
        .spec
        .allowed_listeners
        .as_ref()
        .and_then(|al| al.namespaces.as_ref())
        .and_then(|n| n.selector.as_ref())
        .and_then(|s| s.match_labels.as_ref())
        .map(|ml| ml.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();

    // spec.tls (mTLS): frontend validation per port and the backend client
    // certificate reference, resolved once; the listener evaluation consumes
    // the outcomes and the Gateway-level ResolvedRefs condition the result.
    let (gateway_tls, backend_resolved_refs) = resolve_gateway_tls(gw.spec.tls.as_ref(), namespace, store);
    let (state, per_listener_conditions, gc_accepted) = evaluate_gateway(
        name,
        namespace,
        generation,
        &gw.spec.gateway_class_name,
        &gw.spec.listeners,
        &gateway_tls,
        allowed_listener_namespaces_from,
        allowed_listener_match_labels,
        store,
    );

    let key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };
    let tls_changed = if gateway_tls == GatewayTlsState::default() {
        store.gw.tls.remove(&key).is_some()
    } else {
        store.gw.tls.insert(key.clone(), gateway_tls.clone()) != Some(gateway_tls.clone())
    };
    let state_changed = store.insert_and_notify(&store.gw.gateways, key.clone(), state);
    if tls_changed && !state_changed {
        store.notify_change();
    }
    if state_changed || tls_changed {
        store.publish(Event::Gateway(key));
    }
    Evaluated { generation, gc_accepted, gateway_tls, backend_resolved_refs, per_listener_conditions }
}

/// `status.listeners`: each listener's attached routes, supported kinds and
/// conditions.
fn listener_statuses(
    store: &ConfigStore,
    gateway_key: &NamespacedName,
    per_listener_conditions: &super::PerListenerConditions,
) -> Vec<serde_json::Value> {
    // Look up the gateway state we just inserted to get listener details
    let gateway_state_for_counting = store.gw.gateways.get(gateway_key).map(|g| g.clone());

    per_listener_conditions
        .iter()
        .map(|(listener_name, conditions, supported_kinds)| {
            // Find this listener's details (hostname, port, protocol, allowed_routes)
            let listener_info = gateway_state_for_counting.as_ref().and_then(|gs| {
                gs.listeners.iter().find(|l| l.name == *listener_name)
            });

            let attached = listener_info.map_or(0, |li| {
                attached_routes(store, crate::store::ParentKind::Gateway, &gateway_key.namespace, &gateway_key.name, li)
            });

            let kinds_json: Vec<serde_json::Value> = supported_kinds.iter()
                .map(|(g, k)| json!({"group": g, "kind": k}))
                .collect();

            json!({
                "name": listener_name,
                "attachedRoutes": attached,
                "supportedKinds": kinds_json,
                "conditions": conditions_json(conditions),
            })
        })
        .collect()
}

fn conditions_json(conditions: &[Condition]) -> Vec<serde_json::Value> {
    conditions
        .iter()
        .map(|c| {
            json!({
                "type": c.type_,
                "status": c.status,
                "reason": c.reason,
                "message": c.message,
                "observedGeneration": c.observed_generation,
                "lastTransitionTime": c.last_transition_time.0.to_string(),
            })
        })
        .collect()
}

/// Whether the Gateway is accepted, and its own conditions: Accepted,
/// Programmed, and when they apply ResolvedRefs (backend client
/// certificate) and InsecureFrontendValidationMode.
fn gateway_conditions(
    gw: &Gateway,
    store: &ConfigStore,
    evaluated: &Evaluated,
    params: &Result<crate::policy_types::GatewayParametersSpec, String>,
) -> (bool, Vec<Condition>) {
    let generation = evaluated.generation;
    let per_listener_conditions = &evaluated.per_listener_conditions;
    let is_programmed = store.is_programmed_for(&NamespacedName {
        namespace: gw.metadata.namespace.clone().unwrap_or_default(),
        name: gw.metadata.name.clone().unwrap_or_default(),
    });
    let accepted_listeners = per_listener_conditions
        .iter()
        .filter(|(_, conds, _)| conds.iter().any(|c| c.type_ == "Accepted" && c.status == "True"))
        .count();
    let gc_reject_msg = format!("GatewayClass '{}' is not accepted", gw.spec.gateway_class_name);
    let (gw_accepted, gw_reason, gw_message): (bool, &str, String) =
        gateway_accepted_condition(
            evaluated.gc_accepted,
            &gc_reject_msg,
            params.as_ref().err().map(String::as_str),
            &gw.spec.addresses,
            per_listener_conditions.len(),
            accepted_listeners,
        );
    let gw_message = match params {
        Ok(p) if gw_accepted => with_dropped_annotations(gw_message, gw, p),
        _ => gw_message,
    };
    let mut gateway_conditions = vec![status::build_condition(
            "Accepted",
            gw_accepted,
            gw_reason,
            &gw_message,
            generation,
        ),
        {
            let (programmed, reason, message) = programmed_condition(gw_accepted, &gw_message, is_programmed);
            status::build_condition("Programmed", programmed, reason, &message, generation)
        }];
    // spec.tls.backend.clientCertificateRef → Gateway ResolvedRefs.
    if let Some((ok, reason, message)) = evaluated.backend_resolved_refs.as_ref() {
        gateway_conditions.push(status::build_condition(
            "ResolvedRefs",
            *ok,
            reason,
            message,
            generation,
        ));
    }
    // Any AllowInsecureFallback frontend validation is surfaced on the Gateway;
    // the condition disappears (server-side apply) once every mode is strict.
    if evaluated.gateway_tls.has_insecure_fallback() {
        gateway_conditions.push(status::build_condition(
            "InsecureFrontendValidationMode",
            true,
            "ConfigurationChanged",
            "Frontend client certificate validation allows insecure fallback: connections without a valid client certificate are accepted",
            generation,
        ));
    }
    (gw_accepted, gateway_conditions)
}

/// What provisioning an accepted Gateway's dataplane gave its status.
#[derive(Default)]
struct Provisioned {
    addresses: Vec<serde_json::Value>,
    /// Programmed: False with this (reason, message).
    problem: Option<(&'static str, String)>,
    /// An apply error, returned (for a retry) once status says so.
    error: Option<super::provisioner::ProvisionError>,
    /// The address is held back until the dataplane is reachable; drives a
    /// fast requeue.
    withheld: bool,
}

/// Write the Gateway's dataplane objects and say which addresses its status
/// reports. `accepted: false` only refreshes objects that exist and reports
/// no address ([`DataPlaneAction::RefreshExisting`]).
async fn provision(
    ctx: &ReconcileContext,
    gw: &Gateway,
    params: &Result<crate::policy_types::GatewayParametersSpec, String>,
    load_balancer_ip: Option<String>,
    template: &super::provisioner::DataplaneTemplate,
    accepted: bool,
) -> Provisioned {
    use super::provisioner::{L4Protocol, ListenerPort};
    let namespace = gw.metadata.namespace.as_deref().unwrap_or_default();
    let name = gw.metadata.name.as_deref().unwrap_or_default();
    let mut ports: Vec<ListenerPort> = gw
        .spec
        .listeners
        .iter()
        .map(|l| ListenerPort { port: l.port, protocol: L4Protocol::of_listener(&l.protocol) })
        .collect();
    ports.extend(
        ctx.store
            .gw.listener_sets
            .iter()
            .filter(|e| {
                let ls = e.value();
                ls.accepted && ls.parent_gateway.namespace == namespace && ls.parent_gateway.name == name
            })
            .flat_map(|e| {
                e.value()
                    .listeners
                    .iter()
                    .map(|l| ListenerPort { port: l.port, protocol: L4Protocol::of_listener(&l.protocol) })
                    .collect::<Vec<_>>()
            }),
    );
    let params = params.clone().unwrap_or_default();
    let Some(gw_ref) = super::provisioner::gateway_ref(gw, ports, params, load_balancer_ip.clone()) else {
        return Provisioned::default();
    };
    let svc = match super::provisioner::apply(&ctx.client, &gw_ref, template, accepted).await {
        Ok(Some(svc)) if accepted => svc,
        Ok(_) => return Provisioned::default(),
        Err(e) => {
            log::error!("Gateway {}/{}: provisioning failed: {}", namespace, name, e);
            return Provisioned {
                addresses: current_addresses(gw),
                problem: Some(("Invalid", format!("writing the dataplane objects failed: {}", provision_failure(&e)))),
                error: Some(e),
                withheld: false,
            };
        }
    };
    if let Err(problem) = address_ready(&ctx.store, gw, &svc).await {
        return Provisioned { withheld: true, problem: Some(problem), ..Default::default() };
    }
    if let Some(ip) = &load_balancer_ip {
        return match static_address_outcome(ip, &svc) {
            Ok(()) => Provisioned { addresses: vec![json!({"type": "IPAddress", "value": ip})], ..Default::default() },
            Err(problem) => Provisioned { problem: Some(problem), ..Default::default() },
        };
    }
    if super::provisioner::load_balancer_pending(&svc) {
        log::info!(
            "Gateway {}/{}: LoadBalancer address pending; reporting ClusterIP meanwhile",
            namespace, name
        );
    }
    let addresses = super::provisioner::addresses_from_service(&svc)
        .into_iter()
        .map(|a| json!({"type": a.type_.unwrap_or_else(|| "IPAddress".into()), "value": a.value}))
        .collect();
    Provisioned { addresses, ..Default::default() }
}

/// Whether the Gateway's dataplane Service may be published; if not, the
/// `Programmed: False` (reason, message) while its address is withheld.
///
/// Publishing the ClusterIP before the node can route to it makes clients
/// that dial at once hang on a never-DNAT'd conntrack entry. A ready
/// endpoint is necessary (the EndpointSlice watch re-runs this reconcile)
/// but not sufficient: kube-proxy programs the Service later still, so the
/// controller also connects to the ClusterIP itself before it advertises it.
/// Only done while unpublished.
async fn address_ready(
    store: &ConfigStore,
    gw: &Gateway,
    svc: &k8s_openapi::api::core::v1::Service,
) -> Result<(), (&'static str, String)> {
    let namespace = gw.metadata.namespace.as_deref().unwrap_or_default();
    let name = gw.metadata.name.as_deref().unwrap_or_default();
    let already_published = gw.status.as_ref().is_some_and(|s| !s.addresses.is_empty());
    if !super::provisioner::service_has_ready_endpoints(store, svc) {
        log::info!(
            "Gateway {}/{}: dataplane Service has no ready endpoint yet; withholding status.addresses",
            namespace, name
        );
        return Err(("AddressNotAssigned", "waiting for a data plane pod to become ready".into()));
    }
    if already_published {
        return Ok(());
    }
    let Some(target) = super::provisioner::probe_target(svc) else {
        return Ok(());
    };
    if super::provisioner::tcp_reachable(target, Duration::from_millis(1500)).await {
        return Ok(());
    }
    log::info!(
        "Gateway {}/{}: dataplane Service {} not reachable yet; withholding status.addresses",
        namespace, name, target
    );
    Err(("AddressNotAssigned", format!("waiting for the data plane Service {target} to become reachable")))
}

/// Patch the Gateway's status when its conditions, attached routes or
/// ListenerSets, or addresses changed.
async fn write_gateway_status(
    ctx: &ReconcileContext,
    gw: &Gateway,
    evaluated: &Evaluated,
    gateway_conditions: &[Condition],
    listener_statuses: &[serde_json::Value],
    addresses: &[serde_json::Value],
) -> Result<(), ReconcileError> {
    let namespace = gw.metadata.namespace.as_deref().unwrap_or_default();
    let name = gw.metadata.name.as_deref().unwrap_or_default();
    let per_listener_conditions = &evaluated.per_listener_conditions;
    // Count accepted ListenerSets whose parent Gateway is this one. The
    // count is reported as `attachedListenerSets` in status per Gateway API
    // ListenerSet spec (used by conformance GatewayMustHaveAttachedListeners).
    let attached_listener_sets: i32 = ctx
        .store
        .gw.listener_sets
        .iter()
        .filter(|entry| {
            let st = entry.value();
            st.accepted
                && st.parent_gateway.namespace == namespace
                && st.parent_gateway.name == name
        })
        .count() as i32;

    let desired_status = json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {
            "name": name,
            "namespace": namespace,
        },
        "status": {
            "addresses": addresses,
            "conditions": conditions_json(gateway_conditions),
            "listeners": listener_statuses,
            "attachedListenerSets": attached_listener_sets,
        }
    });

    // Build a combined list of all conditions (gateway + listener) for diff check.
    // This ensures we detect changes in listener conditions (e.g., ResolvedRefs
    // transitioning from False to True) without causing a write storm.
    let all_desired_conditions: Vec<Condition> = gateway_conditions
        .iter()
        .cloned()
        .chain(per_listener_conditions.iter().flat_map(|(_, conds, _)| conds.iter().cloned()))
        .collect();

    // Collect all current conditions (gateway-level + listener-level)
    let mut all_current_conditions: Vec<Condition> = gw
        .status
        .as_ref()
        .map(|s| s.conditions.clone())
        .unwrap_or_default();
    if let Some(ref status) = gw.status {
        for ls in &status.listeners {
            all_current_conditions.extend(ls.conditions.clone());
        }
    }

    // Also check if attachedRoutes changed (not captured by conditions diff)
    let attached_routes_changed = gw.status.as_ref().is_none_or(|s| {
        s.listeners.iter().zip(listener_statuses.iter()).any(|(current, desired)| {
            let desired_count = desired.get("attachedRoutes").and_then(|v| v.as_i64()).unwrap_or(0);
            current.attached_routes != desired_count as i32
        }) || s.listeners.len() != listener_statuses.len()
            || s.attached_listener_sets.unwrap_or(0) != attached_listener_sets
    });

    let written_key = status::status_key::<Gateway>(name, &desired_status);
    let conditions_changed = !status::conditions_equal(&all_current_conditions, &all_desired_conditions)
        || status::written_differs(&written_key, &all_desired_conditions);
    // Addresses can change with no condition change (they appear once the
    // dataplane Service has a ready endpoint), so they need their own check.
    let desired_addresses: Vec<(String, String)> = addresses
        .iter()
        .map(|a| {
            (
                a.get("type").and_then(|v| v.as_str()).unwrap_or("IPAddress").to_string(),
                a.get("value").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
            )
        })
        .collect();
    let current_addresses: Vec<crate::gateway_types::GatewayAddress> =
        gw.status.as_ref().map(|s| s.addresses.clone()).unwrap_or_default();
    let addresses_changed = super::provisioner::addresses_changed(&current_addresses, &desired_addresses);
    log::info!(
        "Gateway {}/{}: gen={}, gc_accepted={}, listeners={}, attached_routes_changed={}, conditions_changed={}, addresses_changed={}, current_status={}",
        namespace, name, evaluated.generation, evaluated.gc_accepted,
        per_listener_conditions.len(), attached_routes_changed, conditions_changed, addresses_changed,
        if gw.status.is_some() { "present" } else { "none" }
    );

    let api: Api<Gateway> = Api::namespaced(ctx.client.clone(), namespace);
    if attached_routes_changed || addresses_changed {
        log::info!("Gateway {}/{}: patching status (attached_routes_changed={}, addresses_changed={})", namespace, name, attached_routes_changed, addresses_changed);
        let pp = kube::api::PatchParams::apply("portus-gateway").force();
        match status::with_write_timeout(
            "Gateway status patch",
            api.patch_status(name, &pp, &kube::api::Patch::Apply(desired_status)),
        )
        .await
        {
            Ok(_) => {
                status::record_written(written_key, &all_desired_conditions);
                log::info!("Gateway {}/{}: status patched successfully", namespace, name)
            }
            Err(e) => {
                log::error!("Gateway {}/{}: status patch FAILED: {}", namespace, name, e);
                return Err(e.into());
            }
        }
    } else if conditions_changed {
        log::info!("Gateway {}/{}: patching status (conditions_changed)", namespace, name);
        match status::patch_status_if_changed(
            &api,
            name,
            desired_status,
            &all_current_conditions,
            &all_desired_conditions,
        ).await {
            Ok(_) => log::info!("Gateway {}/{}: status patched successfully", namespace, name),
            Err(e) => {
                log::error!("Gateway {}/{}: status patch FAILED: {}", namespace, name, e);
                return Err(e.into());
            }
        }
    } else {
        log::debug!("Gateway {}/{}: status unchanged, skipping patch", namespace, name);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ConfigStore;
    use crate::store::GatewayClassState;

    #[test]
    fn data_plane_action_table() {
        use DataPlaneAction::*;
        // (class accepted, parameters resolve, Gateway accepted) → action
        let cases = [
            ((true, true, true), Provision),
            ((true, true, false), RefreshExisting), // e.g. no listener accepted: keep its data plane current
            ((true, false, false), Keep),
            ((false, true, false), Nothing),
            ((false, false, false), Nothing),
        ];
        for ((gc, params, gw), want) in cases {
            assert_eq!(data_plane_action(gc, params, gw), want, "class={gc} params={params} gateway={gw}");
        }
    }

    #[test]
    fn programmed_is_false_whenever_the_gateway_is_not_accepted() {
        // (accepted, data plane applied) → (status, reason)
        let cases = [
            ((true, true), (true, "Programmed")),
            ((true, false), (false, "Pending")),
            ((false, true), (false, "Invalid")), // dev-euw2 agentkit/peers on 0.11.1 said True here
            ((false, false), (false, "Invalid")),
        ];
        for ((accepted, applied), (status, reason)) in cases {
            let (s, r, m) = programmed_condition(accepted, "No listener is accepted", applied);
            assert_eq!((s, r), (status, reason), "accepted={accepted} applied={applied}");
            if !accepted {
                assert!(m.ends_with("No listener is accepted"), "{m}");
            }
        }
    }

    #[test]
    fn gateway_accepted_condition_matrix() {
        // gateway-invalid-listeners-unsupported-protocol: none accepted → False/ListenersNotValid
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &[], 1, 0);
        assert!(!ok);
        assert_eq!(reason, "ListenersNotValid");
        // one of two accepted → True but reason ListenersNotValid
        let (ok, reason, msg) = gateway_accepted_condition(true, "", None, &[], 2, 1);
        assert!(ok);
        assert_eq!(reason, "ListenersNotValid");
        assert!(msg.contains("1 of 2"));
        // all accepted → Accepted
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &[], 2, 2);
        assert!(ok);
        assert_eq!(reason, "Accepted");
        // gateway-invalid-parameters-ref: unknown parametersRef → False/InvalidParameters
        let (ok, reason, msg) = gateway_accepted_condition(true, "", Some("GatewayParameters infra/p not found"), &[], 1, 1);
        assert!(!ok);
        assert_eq!(reason, "InvalidParameters");
        assert_eq!(msg, "GatewayParameters infra/p not found");
        // GatewayClass rejection wins over everything
        let (ok, reason, _) = gateway_accepted_condition(false, "no class", Some("x"), &[], 1, 1);
        assert!(!ok);
        assert_eq!(reason, "InvalidGatewayClass");

        use crate::gateway_types::GatewayAddress;
        // gateway-optional-address-value: IPAddress with no value → assigned, Accepted
        let empty = [GatewayAddress { type_: Some("IPAddress".into()), value: String::new() }];
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &empty, 1, 1);
        assert!(ok);
        assert_eq!(reason, "Accepted");
        // type omitted defaults to IPAddress
        let untyped = [GatewayAddress { type_: None, value: String::new() }];
        assert!(gateway_accepted_condition(true, "", None, &untyped, 1, 1).0);
        // gateway-static-addresses: a made-up type → False/UnsupportedAddress
        let weird = [GatewayAddress { type_: Some("test/fake-invalid-type".into()), value: "x".into() }];
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &weird, 1, 1);
        assert!(!ok);
        assert_eq!(reason, "UnsupportedAddress");
        // a static value is accepted; whether it is usable is Programmed's call
        let fixed = [GatewayAddress { type_: Some("IPAddress".into()), value: "203.0.113.9".into() }];
        assert_eq!(gateway_accepted_condition(true, "", None, &fixed, 1, 1), (true, "Accepted", "Gateway accepted".to_string()));
    }

    #[test]
    fn static_addresses_become_the_load_balancer_ip_or_say_why_not() {
        use crate::gateway_types::GatewayAddress;
        let addr = |ty: Option<&str>, v: &str| GatewayAddress { type_: ty.map(Into::into), value: v.into() };
        type Want = Result<Option<&'static str>, &'static str>;
        let cases: [(&[GatewayAddress], Want); 8] = [
            (&[], Ok(None)),
            (&[addr(Some("IPAddress"), "")], Ok(None)),
            (&[addr(Some("IPAddress"), "203.0.113.9")], Ok(Some("203.0.113.9"))),
            (&[addr(None, "2001:db8::1"), addr(Some("Hostname"), "")], Ok(Some("2001:db8::1"))),
            (&[addr(Some("Hostname"), "gw.example.com")], Err("static Hostname")),
            (&[addr(Some("IPAddress"), "203.0.113.9"), addr(None, "203.0.113.10")], Err("only one static IPAddress")),
            (&[addr(Some("IPAddress"), "not-an-ip")], Err("not an IP address")),
            (&[addr(Some("example.com/fake"), "x"), addr(None, "203.0.113.9")], Ok(Some("203.0.113.9"))),
        ];
        for (addrs, want) in cases {
            match (static_address(addrs), want) {
                (Ok(got), Ok(want)) => assert_eq!(got.as_deref(), want, "{addrs:?}"),
                (Err(got), Err(want)) => assert!(got.contains(want), "{addrs:?}: {got}"),
                (got, want) => panic!("{addrs:?}: got {got:?}, want {want:?}"),
            }
        }
    }

    #[test]
    fn static_addresses_are_honoured_only_when_the_class_allows_them() {
        use crate::gateway_types::GatewayAddress;
        let fixed = [GatewayAddress { type_: Some("IPAddress".into()), value: "203.0.113.9".into() }];
        assert_eq!(honoured_static_address(&fixed, true), (Some("203.0.113.9".to_string()), None));
        let (ip, problem) = honoured_static_address(&fixed, false);
        assert_eq!(ip, None, "no loadBalancerIP is requested");
        let (reason, message) = problem.unwrap();
        assert_eq!(reason, "AddressNotUsable");
        assert!(message.contains("allowStaticAddresses"), "{message}");
        let assigned = [GatewayAddress { type_: Some("IPAddress".into()), value: String::new() }];
        assert_eq!(honoured_static_address(&assigned, false), (None, None), "an assigned address needs no permission");
    }

    #[test]
    fn a_failed_write_reports_the_api_message() {
        use super::super::provisioner::ProvisionError;
        let msg = "Service \"x\" is invalid: spec.loadBalancerClass: may not change once set";
        let e = ProvisionError::Kube(kube::Error::Api(Box::new(kube::core::Status::failure(msg, "Invalid"))));
        assert_eq!(provision_failure(&e), msg);
    }

    #[test]
    fn accepted_names_the_dropped_exposure_annotations() {
        use crate::gateway_types::{GatewayInfrastructure, GatewaySpec};
        use crate::policy_types::GatewayParametersSpec;
        let gw = Gateway::new(
            "gw",
            GatewaySpec {
                infrastructure: Some(GatewayInfrastructure {
                    annotations: Some([("metallb.universe.tf/loadBalancerIPs".to_string(), "10.0.0.9".to_string())].into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let msg = with_dropped_annotations("Gateway accepted".into(), &gw, &GatewayParametersSpec::default());
        assert!(msg.starts_with("Gateway accepted; "), "{msg}");
        assert!(msg.contains("not applied to the Service: metallb.universe.tf/loadBalancerIPs"), "{msg}");
        let allow = GatewayParametersSpec { allow_gateway_exposure_annotations: Some(true), ..Default::default() };
        assert_eq!(with_dropped_annotations("Gateway accepted".into(), &gw, &allow), "Gateway accepted");
    }

    #[test]
    fn current_addresses_are_kept_as_reported() {
        use crate::gateway_types::{GatewayAddress, GatewayStatus};
        let mut gw = Gateway::new("gw", Default::default());
        assert!(current_addresses(&gw).is_empty());
        gw.status = Some(GatewayStatus {
            addresses: vec![GatewayAddress { type_: None, value: "10.43.0.9".into() }],
            ..Default::default()
        });
        assert_eq!(current_addresses(&gw), vec![json!({"type": "IPAddress", "value": "10.43.0.9"})]);
    }

    #[test]
    fn a_static_address_is_programmed_only_once_the_load_balancer_reports_it() {
        use k8s_openapi::api::core::v1::{LoadBalancerIngress, LoadBalancerStatus, Service, ServiceSpec, ServiceStatus};
        let svc = |type_: &str, ingress: Option<&[&str]>| Service {
            spec: Some(ServiceSpec { type_: Some(type_.into()), cluster_ip: Some("10.43.0.9".into()), ..Default::default() }),
            status: ingress.map(|ips| ServiceStatus {
                load_balancer: Some(LoadBalancerStatus {
                    ingress: Some(ips.iter().map(|ip| LoadBalancerIngress { ip: Some(ip.to_string()), ..Default::default() }).collect()),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let reason = |svc: &Service| static_address_outcome("203.0.113.9", svc).err().map(|(r, _)| r);
        assert_eq!(reason(&svc("LoadBalancer", Some(&["203.0.113.9"]))), None);
        assert_eq!(reason(&svc("LoadBalancer", None)), Some("AddressNotAssigned"));
        assert_eq!(reason(&svc("LoadBalancer", Some(&["172.18.0.2"]))), Some("AddressNotUsable"));
        assert_eq!(reason(&svc("ClusterIP", None)), Some("AddressNotUsable"), "loadBalancerIP means nothing on a ClusterIP Service");
    }
    /// A Gateway whose address is held back is not Programmed: clients that
    /// wait for Programmed then read status.addresses (the README quickstart).
    #[tokio::test]
    async fn a_withheld_address_is_not_programmed() {
        use k8s_openapi::api::core::v1::{Service, ServiceSpec};
        let store = ConfigStore::new();
        let gw: Gateway = serde_json::from_value(json!({
            "metadata": {"name": "gw", "namespace": "infra"},
            "spec": {"gatewayClassName": "portus", "listeners": []}
        }))
        .unwrap();
        let svc = Service {
            metadata: kube::api::ObjectMeta { name: Some("portus-gw-abcdef12".into()), namespace: Some("infra".into()), ..Default::default() },
            spec: Some(ServiceSpec { cluster_ip: Some("10.43.0.9".into()), ..Default::default() }),
            ..Default::default()
        };
        let reason = address_ready(&store, &gw, &svc).await.err().map(|(r, _)| r);
        assert_eq!(reason, Some("AddressNotAssigned"), "no ready endpoint yet");
    }

    use std::sync::atomic::Ordering;

    /// Valid self-signed test certificate PEM for gateway reconciler tests.
    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUO6iOI0P6T4JEa3FQbF3xvHBRaaswDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjAzMTgxNDUwMTlaFw0yNzAzMTgxNDUw
MTlaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQC1ZLq3y+22Bhwkm9oK8LnsWVeGrKpoxILfB569DkJ7FITvTsRn18WZZh4P
Egl5crq/o87aYfM2Qx9Ow+iMt+HxOw9j/mpya7cLh2m8zXspv28xKYHbWEDYjjah
Jb1V4ucumfA6hEv+h99k+WzKnrgTg2m1rLv/gtOKu9VbR2Tjv5VA0yA8XLgdHpxr
tR26h14ezPa/9v4YczcD9sgtZCNFwZqYBY7prBR/GrtPBXxKpYq3Meo+vzxGqGlA
h6VxAIoY9BKZM1vdHCHjNnwU0kj3Lztquo88DTLHQyBmfGWrzQrs1vPzuAvD+Arf
XLCeld9H9UYUNYdWT3WfMyZJ07O1AgMBAAGjUzBRMB0GA1UdDgQWBBSPQb95r2Ly
25Qgqmb9qE3KZEODWjAfBgNVHSMEGDAWgBSPQb95r2Ly25Qgqmb9qE3KZEODWjAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQB8l2bP9UMApJdLrF1B
HXfrM941pdxYjtmNI/oJrQzT00umgOckh+oJC7cncJPYg0jdPg56MLI9MrcBcBaq
AsCstyeQ1rL6EuE/hQGqCR/PQl25ZX/rIRFnTGA30/q0zFeGBGOddTlFvK+uD5O3
EYsgsl7mnTSGpqEW83+tgklXbtwxnf+jOMbahymNvdMV7t1CHgkbx4nRRkEEkzms
fEN9hrnfkBWqXxcQsGe4v+TkTBA7Z28/DU+Op8+HJXJMKgbgKIVHFJhs4gxX2KyG
b7EKBEd98V2A0gT9iRJtX3yROCne72040GT/L58tqmK9AoFEdO63cyNQW7Q+SPX3
HkQ2
-----END CERTIFICATE-----
";

    /// Valid test private key PEM for gateway reconciler tests.
    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC1ZLq3y+22Bhwk
m9oK8LnsWVeGrKpoxILfB569DkJ7FITvTsRn18WZZh4PEgl5crq/o87aYfM2Qx9O
w+iMt+HxOw9j/mpya7cLh2m8zXspv28xKYHbWEDYjjahJb1V4ucumfA6hEv+h99k
+WzKnrgTg2m1rLv/gtOKu9VbR2Tjv5VA0yA8XLgdHpxrtR26h14ezPa/9v4YczcD
9sgtZCNFwZqYBY7prBR/GrtPBXxKpYq3Meo+vzxGqGlAh6VxAIoY9BKZM1vdHCHj
NnwU0kj3Lztquo88DTLHQyBmfGWrzQrs1vPzuAvD+ArfXLCeld9H9UYUNYdWT3Wf
MyZJ07O1AgMBAAECggEAAopkLaWRGfKPairCG1Me6PoVjDPLFiHW1q7aXdzH5zpR
5CWe6m0OyYqZynNWIbnJAotnQdSuSUjpY0Dw1BEu5TlruPH+1DlvohGdMWz0zGHk
S0BA8Ljm5idllQbz1jLAkCuHm2AHKwBKi4awQx6ctTn8a3/O2qNkipAU7ez+szUo
37rLbUKFMZzLAx6m032E/NvO35M8h7/mNxGuM5H1HlQVEoh2+2UxkWFyQA8cdZJW
iaK4HSjaXF07cL6L5QATmgjablwh1H+aX8/PCm9IQZdlb6LK/4JmGfx64GwVSPgV
rvbfiTO09lAsSuHR3Gd4OTvk3/f+oEGbY4aUe4M0BQKBgQDaP21QBmSMcaiYssp/
74a1GLlEFKnPslW9W9UaoqBF4TBlc6fJFd6yUOpuEc4iH2f+hNM06sAGV+ffTTiG
KfCGnxwGtkjMtHe/EaljBmDL1nZ0Bkxe9Lxeo/yg1PLs4owzqs+kxB154KvTkYRV
rm+7LNMQmV8J8rCdZzhzcx//6wKBgQDUxUyxy80lHeM3v3M9Ov8batCcGTtAevAT
cCDRBL/4mBTV5IbuTl2VFVZ2C4XbIdCFIVyfgbgzcCVgMuaWMBMQznnG46WEj/dH
UguUaYBHxHQwP2z45aSBEmemIktpIMyWg+uvnKJ1vUEYGmvPYKd5es/7DTfI80mn
C6TL9s/S3wKBgQCsL2hVv4VqjG1gc4Zx4w7bJ7Na9BZ5J5Cfgakih3V9TEm7cMDK
U/fLpS0fQ+rmXvLUCgT79c0j9AyazziuGL6L51HcNco/vo3O7+c8mhaaGwx/Q0zT
ibBn1mcEmJ1DqQTF6phBvPwoYMoPc/n9A09hU979dJNXrOIMfRg7dXOkmwKBgQDA
9PTqwPKYWJR5OCygOOKl0KbDCbbMcTFLz4JTTEV0gydSGt+rOnJwA1vXzfdklTPv
qCPBm/ia3Xdn2IF5bru7oCScFFNE9vLAQU2zGEJ301ezcbG3vzsCutg4uB0/h7lC
Pvz808YZlLp1y3A+L19yMchv2rreiJQg49ReDMTIbQKBgAVFIvfRHcJGFUBFgib5
stultj5NYwHr8G7RaufGxIjSFBBMCcM1q065B0rIJUAj6rva964eBw4TttbirWcw
pIUuKXreNfPmDYPLcXSYucPu5RcSjRaZkwzic97AN+hP2ouXLtwJAQWyT9qqOJVa
mlMFuOUI1YNH4Hyldg8G3cWE
-----END PRIVATE KEY-----
";

    /// Helper: create a valid TLS secret state with parseable PEM data.
    fn make_valid_tls_secret() -> crate::store::SecretState {
        crate::store::SecretState {
            data: std::collections::HashMap::from([
                ("tls.crt".to_string(), TEST_CERT_PEM.to_string()),
                ("tls.key".to_string(), TEST_KEY_PEM.to_string()),
            ]),
        }
    }

    // --- detect_listener_conflicts tests ---

    /// Gateway API v1.7: listeners sharing a protocol are distinct when port
    /// or hostname differ. A wildcard and a name it covers are distinct
    /// (most specific wins); two unset hostnames are not.
    #[test]
    fn test_listener_hostname_conflicts_are_equal_hostnames_on_one_port_and_protocol() {
        let l = |name: &str, port: u16, protocol: &str, host: Option<&str>| (name.to_string(), port, protocol.to_string(), host.map(str::to_string));
        let cases = [
            ("same hostname", vec![l("a", 80, "HTTP", Some("example.com")), l("b", 80, "HTTP", Some("example.com"))], true),
            ("both unset", vec![l("a", 80, "HTTP", None), l("b", 80, "HTTP", None)], true),
            ("wildcard covers name", vec![l("a", 80, "HTTP", Some("*.example.com")), l("b", 80, "HTTP", Some("foo.example.com"))], false),
            ("unset and a name", vec![l("a", 80, "HTTP", None), l("b", 80, "HTTP", Some("example.com"))], false),
            ("other port", vec![l("a", 80, "HTTP", Some("example.com")), l("b", 8080, "HTTP", Some("example.com"))], false),
            ("other protocol", vec![l("a", 443, "HTTPS", Some("example.com")), l("b", 443, "TLS", Some("example.com"))], false),
        ];
        for (name, listeners, want) in cases {
            let conflicts = detect_listener_conflicts(&listeners);
            for who in ["a", "b"] {
                assert_eq!(conflicts.get(who).copied().unwrap_or(false), want, "{name}: {who}");
            }
        }
    }

    // --- evaluate_gateway tests ---

    fn make_store_with_class() -> Arc<ConfigStore> {
        let store = Arc::new(ConfigStore::new());
        store.gw.classes.insert(
            "my-class".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,
                parameters: None,
            },
        );
        store
    }

    fn make_listener_spec(name: &str, port: u16, protocol: &str, hostname: Option<&str>) -> crate::gateway_types::Listener {
        crate::gateway_types::Listener {
            filters: None,
            name: name.to_string(),
            port,
            protocol: protocol.to_string(),
            hostname: hostname.map(|s| s.to_string()),
            tls: None,
            allowed_routes: None,
        }
    }

    #[test]
    fn test_gateway_accepted_with_valid_class() {
        let store = make_store_with_class();
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, gc_accepted) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(gc_accepted);
        assert_eq!(state.listeners.len(), 1);
        assert!(state.listeners[0].accepted);

        // Check per-listener conditions
        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.status, "True");
    }

    #[test]
    fn test_gateway_rejected_with_invalid_class() {
        let store = make_store_with_class();
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, gc_accepted) =
            evaluate_gateway("my-gw", "default", 1, "nonexistent-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(!gc_accepted);
        assert!(!state.listeners[0].accepted);

        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.status, "False");
        assert_eq!(accepted_cond.reason, "InvalidGatewayClass");
    }

    #[test]
    fn test_listener_not_programmed_when_no_compiled_config() {
        let store = make_store_with_class();
        // compiled_version is 0 (default) -- not yet programmed
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(state.listeners[0].accepted);

        let (_, conds, _) = &conditions[0];
        let prog_cond = conds.iter().find(|c| c.type_ == "Programmed").unwrap();
        assert_eq!(prog_cond.status, "False");
        assert_eq!(prog_cond.reason, "Pending");
    }

    #[test]
    fn test_listener_not_programmed_until_a_data_plane_applies_it() {
        let store = make_store_with_class();
        // Compiled, but no data plane has reported applying this content yet.
        store.compiled.version.store(1, Ordering::Release);
        store.compiled.fingerprint.store(0xf00d, Ordering::Release);
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(state.listeners[0].accepted);
        let (_, conds, _) = &conditions[0];
        let prog_cond = conds.iter().find(|c| c.type_ == "Programmed").unwrap();
        assert_eq!(prog_cond.status, "False");
        assert_eq!(prog_cond.reason, "Pending");

        // A data plane running *other* content does not count.
        store
            .record_applied("node-1", NamespacedName { namespace: "default".to_string(), name: "my-gw".to_string() }, 0xbad);
        let (_, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);
        let (_, conds, _) = &conditions[0];
        assert_eq!(conds.iter().find(|c| c.type_ == "Programmed").unwrap().status, "False");
    }

    #[test]
    fn test_listener_port_bound_and_programmed() {
        let store = make_store_with_class();
        store.compiled.version.store(5, Ordering::Release);
        store.compiled.fingerprint.store(0xf00d, Ordering::Release);
        store.compiled.gateway_fingerprints.insert(
            NamespacedName { namespace: "default".to_string(), name: "my-gw".to_string() },
            0xf00d,
        );
        store
            .record_applied("node-1", NamespacedName { namespace: "default".to_string(), name: "my-gw".to_string() }, 0xf00d);
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(state.listeners[0].accepted);

        let (_, conds, _) = &conditions[0];
        let prog_cond = conds.iter().find(|c| c.type_ == "Programmed").unwrap();
        assert_eq!(prog_cond.status, "True");
        assert_eq!(prog_cond.reason, "Programmed");
    }

    #[test]
    fn test_allowed_routes_defaults_to_same_namespace() {
        let store = make_store_with_class();

        // Listener with no allowedRoutes set
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, _, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);

        assert_eq!(state.listeners[0].allowed_routes.namespaces_from, "Same");
    }

    /// Gateway API v1.7: indistinct listeners are not accepted and no one of
    /// them wins; the distinct listener beside them is unaffected, and none
    /// of the conflicted listeners is compiled.
    #[test]
    fn test_hostname_conflicted_listeners_are_refused_and_not_compiled() {
        let store = make_store_with_class();
        let listeners = vec![
            make_listener_spec("l1", 80, "HTTP", Some("example.com")),
            make_listener_spec("l2", 80, "HTTP", Some("example.com")),
            make_listener_spec("other", 80, "HTTP", Some("other.example.com")),
        ];
        let (state, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);
        let cond = |i: usize, ty: &str| {
            let c = conditions[i].1.iter().find(|c| c.type_ == ty).unwrap();
            (c.status.clone(), c.reason.clone())
        };
        for i in [0, 1] {
            assert!(state.listeners[i].conflicted, "listener {i}");
            assert!(!state.listeners[i].accepted, "listener {i}");
            assert_eq!(cond(i, "Accepted"), ("False".into(), "HostnameConflict".into()), "listener {i}");
            assert_eq!(cond(i, "Programmed"), ("False".into(), "HostnameConflict".into()), "listener {i}");
            assert_eq!(cond(i, "Conflicted"), ("True".into(), "HostnameConflict".into()), "listener {i}");
        }
        assert!(state.listeners[2].accepted && !state.listeners[2].conflicted);
        let accepted = state.listeners.iter().filter(|l| l.accepted).count();
        assert_eq!(gateway_accepted_condition(true, "", None, &[], state.listeners.len(), accepted).1, "ListenersNotValid");

        store.gw.gateways.insert(NamespacedName { namespace: "default".into(), name: "my-gw".into() }, state);
        let config = crate::compiler::compile_config(&store);
        let compiled: Vec<&str> = config.listeners.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(compiled, ["other"]);
    }

    /// Gateway API v1.7: listeners that share a port with a TCP listener
    /// (HTTP, HTTPS or TLS) are indistinct, so all of them are refused with
    /// ProtocolConflict, none is compiled, and the Gateway reports
    /// ListenersNotValid. A UDP listener may share the port number.
    #[test]
    fn test_listeners_sharing_a_port_with_tcp_are_all_refused() {
        for (other, conflict) in [("TLS", true), ("HTTP", true), ("HTTPS", true), ("UDP", false)] {
            let store = make_store_with_class();
            let hostname = (other != "UDP").then_some("echo.example.com");
            let listeners = vec![
                make_listener_spec("tcp", 8443, "TCP", None),
                make_listener_spec("other", 8443, other, hostname),
                make_listener_spec("bystander", 9443, "TCP", None),
            ];
            let (state, conditions, _) =
                evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);
            let cond = |i: usize, ty: &str| {
                let c = conditions[i].1.iter().find(|c| c.type_ == ty).unwrap();
                (c.status.clone(), c.reason.clone())
            };
            for i in [0, 1] {
                assert_eq!(state.listeners[i].accepted, !conflict, "{other}: listener {i} accepted");
                if conflict {
                    assert_eq!(cond(i, "Accepted"), ("False".into(), "ProtocolConflict".into()), "{other}: listener {i}");
                    assert_eq!(cond(i, "Conflicted"), ("True".into(), "ProtocolConflict".into()), "{other}: listener {i}");
                    assert_eq!(cond(i, "Programmed"), ("False".into(), "ProtocolConflict".into()), "{other}: listener {i}");
                } else {
                    assert_eq!(cond(i, "Conflicted").0, "False", "{other}: listener {i}");
                }
            }
            assert!(state.listeners[2].accepted, "{other}: the listener on another port is unaffected");
            let accepted = state.listeners.iter().filter(|l| l.accepted).count();
            let (gw_accepted, reason, _) = gateway_accepted_condition(true, "", None, &[], state.listeners.len(), accepted);
            assert!(gw_accepted);
            assert_eq!(reason, if conflict { "ListenersNotValid" } else { "Accepted" }, "{other}");

            // Nothing on the conflicted port is compiled, not even a TCPRoute
            // that names it.
            store.gw.gateways.insert(NamespacedName { namespace: "default".into(), name: "my-gw".into() }, state);
            store.routes.tcp.insert(
                NamespacedName { namespace: "default".into(), name: "tcp".into() },
                crate::store::L4RouteState {
                    namespace: "default".into(),
                    parent_refs: vec![ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".into(),
                        gateway_name: "my-gw".into(),
                        section_name: None,
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    }],
                    backend_refs: vec![crate::store::BackendRefState {
                        namespace: "default".into(),
                        name: "tcp-echo".into(),
                        port: 3000,
                        weight: 1,
                        filters: vec![],
                    }],
                    generation: 1,
                    creation_timestamp: None,
                    resolved_refs_reason: None,
                },
            );
            let config = crate::compiler::compile_config(&store);
            let listener_ports: Vec<(String, u32)> = config.listeners.iter().map(|l| (l.name.clone(), l.port)).collect();
            let tcp_ports: Vec<u32> = config.tcp_proxy_routes.iter().map(|r| r.listener_port).collect();
            assert_eq!(listener_ports.iter().any(|(_, p)| *p == 8443), !conflict, "{other}: listeners {listener_ports:?}");
            assert_eq!(tcp_ports.contains(&8443), !conflict, "{other}: TCP routes {tcp_ports:?}");
            assert!(tcp_ports.contains(&9443), "{other}: TCP routes {tcp_ports:?}");
        }
    }

    /// `allowedRoutes.kinds` is kept on the listener for route binding: unset
    /// means the protocol's kinds, set means the supported ones it names
    /// (none when every kind is invalid). The selector keeps matchExpressions.
    #[test]
    fn test_listener_keeps_allowed_route_kinds_and_selector() {
        use crate::gateway_types::{AllowedRoutes, RouteGroupKind, RouteNamespaces};
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, LabelSelectorRequirement};
        let kinds = |ks: &[&str]| AllowedRoutes {
            namespaces: None,
            kinds: ks.iter().map(|k| RouteGroupKind { group: None, kind: k.to_string() }).collect(),
        };
        let cases = [
            ("unset", None, None),
            ("GRPCRoute only", Some(kinds(&["GRPCRoute"])), Some(vec!["GRPCRoute".to_string()])),
            ("one invalid", Some(kinds(&["HTTPRoute", "TLSRoute"])), Some(vec!["HTTPRoute".to_string()])),
            ("all invalid", Some(kinds(&["TCPRoute"])), Some(vec![])),
        ];
        let store = make_store_with_class();
        for (name, allowed, want) in cases {
            let mut spec = make_listener_spec("http", 80, "HTTP", None);
            spec.allowed_routes = allowed;
            let (state, _, _) =
                evaluate_gateway("my-gw", "default", 1, "my-class", &[spec], &GatewayTlsState::default(), None, Vec::new(), &store);
            assert_eq!(state.listeners[0].allowed_routes.kinds, want, "{name}");
        }

        // A selector with only matchExpressions must not become "every namespace".
        let mut spec = make_listener_spec("http", 80, "HTTP", None);
        spec.allowed_routes = Some(AllowedRoutes {
            namespaces: Some(RouteNamespaces {
                from: Some("Selector".into()),
                selector: Some(LabelSelector {
                    match_labels: None,
                    match_expressions: Some(vec![LabelSelectorRequirement {
                        key: "env".into(),
                        operator: "In".into(),
                        values: Some(vec!["prod".into()]),
                    }]),
                }),
            }),
            kinds: vec![],
        });
        let (state, _, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &[spec], &GatewayTlsState::default(), None, Vec::new(), &store);
        let allowed = &state.listeners[0].allowed_routes;
        let labels = |env: &str| [("env".to_string(), env.to_string())].into();
        assert!(crate::reconcilers::http_route::allowed_routes_admit(allowed, "HTTPRoute", "app", "default", &labels("prod")));
        assert!(!crate::reconcilers::http_route::allowed_routes_admit(allowed, "HTTPRoute", "app", "default", &labels("dev")));
    }

    #[test]
    fn test_non_conflicting_listeners() {
        let store = make_store_with_class();
        let listeners = vec![
            make_listener_spec("l1", 80, "HTTP", Some("foo.example.com")),
            make_listener_spec("l2", 80, "HTTP", Some("bar.other.com")),
        ];

        let (state, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(!state.listeners[0].conflicted);
        assert!(!state.listeners[1].conflicted);

        let (_, conds_l1, _) = &conditions[0];
        let conflict_cond = conds_l1.iter().find(|c| c.type_ == "Conflicted").unwrap();
        assert_eq!(conflict_cond.status, "False");
    }

    #[test]
    fn test_gateway_inserts_into_store() {
        let store = make_store_with_class();
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, _, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gw.gateways.insert(key.clone(), state);
        store.notify_change();

        assert!(store.gw.gateways.contains_key(&key));
        let entry = store.gw.gateways.get(&key).unwrap();
        assert_eq!(entry.listeners.len(), 1);
        assert_eq!(entry.generation, 1);
    }

    fn listener_with_filter(name: &str, filter: crate::gateway_types::ListenerFilter) -> crate::gateway_types::Listener {
        crate::gateway_types::Listener {
            filters: Some(crate::gateway_types::ListenerFilters { requests: vec![filter] }),
            ..make_listener_spec(name, 80, "HTTP", Some(&format!("{name}.example.com")))
        }
    }

    fn ext_auth_filter(service: &str, protocol: &str) -> crate::gateway_types::ListenerFilter {
        crate::gateway_types::ListenerFilter {
            type_: "ExternalAuth".to_string(),
            external_auth: Some(crate::gateway_types::HTTPExternalAuthFilter {
                protocol: protocol.to_string(),
                backend_ref: crate::gateway_types::BackendObjectReference { name: service.to_string(), port: Some(9000), ..Default::default() },
                ..Default::default()
            }),
            extension_ref: None,
        }
    }

    /// GEP-5224 status: an unresolved filter ref fails ResolvedRefs with the
    /// filter named and keeps the listener accepted (it fails closed); a
    /// filter Portus cannot run rejects the listener; neighbours are untouched.
    #[test]
    fn test_listener_filter_status_follows_gep_5224() {
        let store = make_store_with_class();
        store.services.port_map.insert(crate::store::ServiceKey { namespace: "default".into(), name: "authz".into(), port: 9000 }, 9000);
        let listeners = vec![
            listener_with_filter("good", ext_auth_filter("authz", "HTTP")),
            listener_with_filter("missing", ext_auth_filter("nope", "HTTP")),
            listener_with_filter("grpc", ext_auth_filter("authz", "GRPC")),
            make_listener_spec("plain", 80, "HTTP", Some("plain.example.com")),
        ];
        let (state, per_listener, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);
        let cond = |listener: &str, type_: &str| {
            let (_, conds, _) = per_listener.iter().find(|(n, _, _)| n == listener).unwrap();
            let c = conds.iter().find(|c| c.type_ == type_).unwrap();
            (c.status.clone(), c.reason.clone(), c.message.clone())
        };
        assert_eq!(cond("good", "Accepted").1, "Accepted");
        assert_eq!(cond("good", "ResolvedRefs").1, "ResolvedRefs");
        assert!(matches!(&state.listeners[0].filters[..], [crate::store::ListenerFilterState::ExtAuth { service_name, .. }] if service_name == "authz"));

        let (status, reason, message) = cond("missing", "ResolvedRefs");
        assert_eq!((status.as_str(), reason.as_str()), ("False", "InvalidListenerFilterRef"));
        assert!(message.starts_with("filters.requests[0]: "), "{message}");
        assert_eq!(cond("missing", "Accepted").0, "True");
        assert_eq!(state.listeners[1].filters, vec![crate::store::ListenerFilterState::Unresolved]);

        let (status, reason, _) = cond("grpc", "Accepted");
        assert_eq!((status.as_str(), reason.as_str()), ("False", "UnsupportedValue"));
        assert!(!state.listeners[2].accepted);

        assert_eq!(cond("plain", "Accepted").1, "Accepted");
        assert_eq!(cond("plain", "ResolvedRefs").1, "ResolvedRefs", "no filter reasons on a listener without filters");
    }

    #[test]
    fn test_unsupported_protocol_rejected() {
        let store = make_store_with_class();
        let listeners = vec![make_listener_spec("weird", 80, "SCTP", None)];

        let (state, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(!state.listeners[0].accepted);
        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.reason, "UnsupportedProtocol");
    }

    #[test]
    fn a_listener_on_a_reserved_dataplane_port_is_port_unavailable_and_not_programmed() {
        let store = make_store_with_class();
        // A data plane runs this Gateway's current config, so the Gateway is programmed.
        let gw = NamespacedName { namespace: "default".to_string(), name: "my-gw".to_string() };
        store.compiled.fingerprint.store(0xf00d, Ordering::Release);
        store.compiled.gateway_fingerprints.insert(gw.clone(), 0xf00d);
        store.compiled.data_plane_applied.insert((gw.clone(), "node-1".to_string()), crate::store::AppliedState { gateway: gw, fingerprint: 0xf00d });
        let listeners = vec![
            make_listener_spec("health", 8081, "HTTP", None),
            make_listener_spec("metrics", 9090, "UDP", None),
            make_listener_spec("weird", 8443, "SCTP", None),
            make_listener_spec("web", 8080, "HTTP", None),
        ];
        let (state, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &listeners, &GatewayTlsState::default(), None, Vec::new(), &store);
        for (i, (accepted, reason, programmed)) in
            [(false, "PortUnavailable", "False/PortUnavailable"), (false, "PortUnavailable", "False/PortUnavailable"), (false, "UnsupportedProtocol", "False/UnsupportedProtocol"), (true, "Accepted", "True/Programmed")]
                .into_iter()
                .enumerate()
        {
            let (name, conds, kinds) = &conditions[i];
            let c = |t: &str| conds.iter().find(|c| c.type_ == t).unwrap();
            assert_eq!((state.listeners[i].accepted, c("Accepted").reason.as_str()), (accepted, reason), "{name}");
            assert_eq!(format!("{}/{}", c("Programmed").status, c("Programmed").reason), programmed, "{name}");
            assert_eq!(kinds.is_empty(), !accepted, "{name}: a rejected listener supports no route kinds");
        }
    }

    #[test]
    fn test_tls_terminate_listener_accepted() {
        // TLS Terminate mode should be accepted (not rejected as UnsupportedValue).
        let store = make_store_with_class();
        let mut listener = make_listener_spec("tls-terminate", 8443, "TLS", Some("example.com"));
        listener.tls = Some(crate::gateway_types::GatewayTLSConfig {
            mode: Some("Terminate".to_string()),
            certificate_refs: vec![crate::gateway_types::SecretObjectReference {
                group: None,
                kind: None,
                name: "tls-secret".to_string(),
                namespace: None,
            }],
        });

        // Add the secret to the store so ResolvedRefs passes
        store.referenced.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-secret".to_string(),
            },
            make_valid_tls_secret(),
        );

        let (state, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &[listener], &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(
            state.listeners[0].accepted,
            "TLS Terminate listener should be accepted"
        );
        assert_eq!(
            state.listeners[0].tls_mode,
            Some("Terminate".to_string()),
            "tls_mode should be set to Terminate"
        );
        assert_eq!(
            state.listeners[0].tls_cert_refs,
            vec![("default".to_string(), "tls-secret".to_string())],
            "cert refs should be populated"
        );

        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.status, "True");
    }

    #[test]
    fn test_tls_passthrough_listener_accepted() {
        // TLS Passthrough mode should still be accepted.
        let store = make_store_with_class();
        let mut listener = make_listener_spec("tls-passthrough", 443, "TLS", Some("*.example.com"));
        listener.tls = Some(crate::gateway_types::GatewayTLSConfig {
            mode: Some("Passthrough".to_string()),
            certificate_refs: vec![],
        });

        let (state, conditions, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &[listener], &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(
            state.listeners[0].accepted,
            "TLS Passthrough listener should be accepted"
        );
        assert_eq!(
            state.listeners[0].tls_mode,
            Some("Passthrough".to_string()),
            "tls_mode should be set to Passthrough"
        );

        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.status, "True");
    }

    #[test]
    fn test_tls_default_mode_is_terminate() {
        // When no TLS mode is specified, Gateway API default is Terminate.
        let store = make_store_with_class();
        let mut listener = make_listener_spec("tls-default", 8443, "TLS", Some("example.com"));
        listener.tls = Some(crate::gateway_types::GatewayTLSConfig {
            mode: None, // Default
            certificate_refs: vec![crate::gateway_types::SecretObjectReference {
                group: None,
                kind: None,
                name: "tls-secret".to_string(),
                namespace: None,
            }],
        });

        store.referenced.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-secret".to_string(),
            },
            make_valid_tls_secret(),
        );

        let (state, _, _) =
            evaluate_gateway("my-gw", "default", 1, "my-class", &[listener], &GatewayTlsState::default(), None, Vec::new(), &store);

        assert!(state.listeners[0].accepted);
        assert_eq!(
            state.listeners[0].tls_mode,
            Some("Terminate".to_string()),
            "Default TLS mode should be Terminate"
        );
    }

    // --- Issue 2: attachedRoutes count per-listener ---

    #[allow(unused_imports)]
    use crate::store::{HTTPRouteState, ParentKind, ParentRefState};

    /// A Gateway listener's attachedRoutes, as its status reports it.
    fn count_attached_routes_for_listener(
        store: &ConfigStore,
        gateway_key: &NamespacedName,
        listener: &crate::store::ListenerState,
    ) -> i64 {
        attached_routes(store, ParentKind::Gateway, &gateway_key.namespace, &gateway_key.name, listener)
    }

    #[test]
    fn test_attached_routes_hostname_intersection() {
        // Mirrors the HostnameIntersection conformance test:
        // Gateway with 3 listeners, 5 routes. Expected counts: 2, 1, 1
        let store = Arc::new(ConfigStore::new());

        let gw_key = NamespacedName {
            namespace: "infra".to_string(),
            name: "gw".to_string(),
        };
        let listener1 = crate::store::ListenerState {
            filters: Vec::new(),
            name: "listener-1".to_string(),
            port: 80,
            protocol: "HTTP".to_string(),
            hostname: Some("very.specific.com".to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: None,
        };
        let listener2 = crate::store::ListenerState {
            name: "listener-2".to_string(),
            hostname: Some("*.wildcard.io".to_string()),
            ..listener1.clone()
        };
        let listener3 = crate::store::ListenerState {
            name: "listener-3".to_string(),
            hostname: Some("*.anotherwildcard.io".to_string()),
            ..listener1.clone()
        };
        store.gw.gateways.insert(
            gw_key.clone(),
            GatewayState {
                name: "gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![listener1.clone(), listener2.clone(), listener3.clone()],
                generation: 1,
                allowed_listener_namespaces_from: None,
            allowed_listener_match_labels: Vec::new(),
        },
        );

        let parent = ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "infra".to_string(),
            gateway_name: "gw".to_string(),
            section_name: None, // no sectionName — must match per-listener
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };

        // Route 1: hostnames include "very.specific.com" -> matches listener-1
        store.routes.http.insert(
            NamespacedName { namespace: "infra".to_string(), name: "route-specific".to_string() },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["non.matching.com".to_string(), "very.specific.com".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 2: hostnames include "foo.wildcard.io" -> matches listener-2
        store.routes.http.insert(
            NamespacedName { namespace: "infra".to_string(), name: "route-wildcard".to_string() },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["foo.wildcard.io".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 3: hostnames include "*.specific.com" -> matches listener-1 (wildcard match)
        store.routes.http.insert(
            NamespacedName { namespace: "infra".to_string(), name: "route-wildcard-specific".to_string() },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["*.specific.com".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 4: hostnames include "*.anotherwildcard.io" -> matches listener-3
        store.routes.http.insert(
            NamespacedName { namespace: "infra".to_string(), name: "route-another".to_string() },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["*.anotherwildcard.io".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 5: hostnames don't intersect with any listener -> NOT accepted
        let rejected_parent = ParentRefState {
            accepted: false,
            reject_reason: Some("NoMatchingListenerHostname".to_string()),
            ..parent.clone()
        };
        store.routes.http.insert(
            NamespacedName { namespace: "infra".to_string(), name: "route-no-match".to_string() },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["specific.but.wrong.com".to_string()],
                parent_refs: vec![rejected_parent],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // listener-1 (very.specific.com): route-specific + route-wildcard-specific = 2
        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener1),
            2,
            "listener-1 should have 2 attached routes"
        );
        // listener-2 (*.wildcard.io): route-wildcard = 1
        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener2),
            1,
            "listener-2 should have 1 attached route"
        );
        // listener-3 (*.anotherwildcard.io): route-another = 1
        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener3),
            1,
            "listener-3 should have 1 attached route"
        );
    }

    /// attachedRoutes counts a route on a listener only when its accepted
    /// parentRef selects that listener: the parent's kind (Gateway or
    /// ListenerSet), sectionName and port all agree, and the listener's
    /// allowedRoutes kinds admit it. ListenerSet listeners count TLSRoutes.
    #[test]
    fn test_attached_routes_honour_parent_kind_port_and_kinds() {
        let pref = |kind: ParentKind, name: &str, port: Option<u16>| ParentRefState {
            parent_kind: kind,
            gateway_namespace: "default".into(),
            gateway_name: name.into(),
            section_name: None,
            port,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };
        let tls_route = |parent: ParentRefState| crate::store::TLSRouteState {
            namespace: "default".into(),
            hostnames: vec!["echo.example.com".into()],
            parent_refs: vec![parent],
            backend_refs: vec![],
            generation: 1,
            resolved_reason: "ResolvedRefs".into(),
        };
        let http_route = |parent: ParentRefState| HTTPRouteState {
            namespace: "default".into(),
            hostnames: vec![],
            parent_refs: vec![parent],
            rules: vec![],
            generation: 1,
            creation_timestamp: None,
        };
        let tls = crate::store::ListenerState::accepted("tls", 8443, "TLS", Some("echo.example.com"));
        let http = crate::store::ListenerState::accepted("http", 80, "HTTP", None);
        let mut grpc_only = crate::store::ListenerState::accepted("grpc-only", 8080, "HTTP", None);
        grpc_only.allowed_routes.kinds = Some(vec!["GRPCRoute".into()]);
        let key = |n: &str| NamespacedName { namespace: "default".into(), name: n.into() };

        let cases = vec![
            ("TLS on its port", Some(pref(ParentKind::Gateway, "gw", Some(8443))), None, ParentKind::Gateway, "gw", &tls, 1),
            ("TLS on another port", Some(pref(ParentKind::Gateway, "gw", Some(9443))), None, ParentKind::Gateway, "gw", &tls, 0),
            ("TLS on a ListenerSet of the same name", Some(pref(ParentKind::ListenerSet, "gw", None)), None, ParentKind::Gateway, "gw", &tls, 0),
            ("TLS on a ListenerSet listener", Some(pref(ParentKind::ListenerSet, "ls", None)), None, ParentKind::ListenerSet, "ls", &tls, 1),
            ("HTTP on a ListenerSet of the same name", None, Some(pref(ParentKind::ListenerSet, "gw", None)), ParentKind::Gateway, "gw", &http, 0),
            ("HTTP on another port", None, Some(pref(ParentKind::Gateway, "gw", Some(81))), ParentKind::Gateway, "gw", &http, 0),
            ("HTTP", None, Some(pref(ParentKind::Gateway, "gw", None)), ParentKind::Gateway, "gw", &http, 1),
            ("HTTP where kinds allow only GRPCRoute", None, Some(pref(ParentKind::Gateway, "gw", None)), ParentKind::Gateway, "gw", &grpc_only, 0),
        ];
        for (name, tls_parent, http_parent, parent_kind, parent_name, listener, want) in cases {
            let store = ConfigStore::new();
            if let Some(p) = tls_parent {
                store.routes.tls.insert(key("r"), tls_route(p));
            }
            if let Some(p) = http_parent {
                store.routes.http.insert(key("r"), http_route(p));
            }
            assert_eq!(attached_routes(&store, parent_kind, "default", parent_name, listener), want, "{name}");
        }
    }

    #[test]
    fn test_attached_routes_rejected_route_not_counted() {
        // Conformance: InvalidCrossNamespaceParentRef
        // Route is rejected (accepted=false) -> should NOT be counted
        let store = Arc::new(ConfigStore::new());

        let gw_key = NamespacedName {
            namespace: "infra".to_string(),
            name: "gw".to_string(),
        };
        let listener = crate::store::ListenerState {
            filters: Vec::new(),
            name: "http".to_string(),
            port: 80,
            protocol: "HTTP".to_string(),
            hostname: None,
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: None,
        };
        store.gw.gateways.insert(
            gw_key.clone(),
            GatewayState {
                name: "gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![listener.clone()],
                generation: 1,
                allowed_listener_namespaces_from: None,
            allowed_listener_match_labels: Vec::new(),
        },
        );

        // Rejected route (cross-namespace, not allowed)
        store.routes.http.insert(
            NamespacedName { namespace: "other-ns".to_string(), name: "rejected-route".to_string() },
            HTTPRouteState {
                namespace: "other-ns".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: false,
                    resolved_refs: true,
                    reject_reason: Some("NotAllowedByListeners".to_string()),
                }],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener),
            0,
            "rejected route should not be counted in attachedRoutes"
        );
    }

    #[test]
    fn test_tls_attached_routes_mixed_termination_per_listener() {
        // Conformance: TLSRouteMixedTerminationSameNamespace
        // Two TLS listeners on same port with different hostnames.
        // Two TLS routes, each binding to one listener by hostname.
        // Each listener should report AttachedRoutes=1, not 2.
        let store = Arc::new(ConfigStore::new());

        let gw_key = NamespacedName {
            namespace: "infra".to_string(),
            name: "mixed-gw".to_string(),
        };

        let listener_terminate = crate::store::ListenerState {
            filters: Vec::new(),
            name: "tls-terminate".to_string(),
            port: 8883,
            protocol: "TLS".to_string(),
            hostname: Some("tls.example.com".to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: Some("Terminate".to_string()),
        };

        let listener_passthrough = crate::store::ListenerState {
            filters: Vec::new(),
            name: "tls-passthrough".to_string(),
            port: 8883,
            protocol: "TLS".to_string(),
            hostname: Some("abc.example.com".to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: Some("Passthrough".to_string()),
        };

        store.gw.gateways.insert(
            gw_key.clone(),
            GatewayState {
                name: "mixed-gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![listener_terminate.clone(), listener_passthrough.clone()],
                generation: 1,
                allowed_listener_namespaces_from: None,
            allowed_listener_match_labels: Vec::new(),
        },
        );

        // Route for Terminate listener: hostname tls.example.com
        store.routes.tls.insert(
            NamespacedName { namespace: "infra".to_string(), name: "terminate-route".to_string() },
            crate::store::TLSRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["tls.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "mixed-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Route for Passthrough listener: hostname abc.example.com
        store.routes.tls.insert(
            NamespacedName { namespace: "infra".to_string(), name: "passthrough-route".to_string() },
            crate::store::TLSRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "mixed-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Terminate listener should have 1 attached route (tls.example.com only)
        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener_terminate),
            1,
            "Terminate listener (tls.example.com) should have 1 attached route"
        );

        // Passthrough listener should have 1 attached route (abc.example.com only)
        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener_passthrough),
            1,
            "Passthrough listener (abc.example.com) should have 1 attached route"
        );
    }


    // --- Gateway spec.tls (mTLS) ---

    fn ca_config_map(store: &ConfigStore, ns: &str, name: &str, pem: &str) {
        store.referenced.config_maps.insert(
            NamespacedName { namespace: ns.to_string(), name: name.to_string() },
            crate::store::SecretState {
                data: std::collections::HashMap::from([("ca.crt".to_string(), pem.to_string())]),
            },
        );
    }

    fn ca_ref(name: &str) -> crate::gateway_types::ObjectReference {
        crate::gateway_types::ObjectReference {
            group: String::new(),
            kind: "ConfigMap".to_string(),
            name: name.to_string(),
            namespace: None,
        }
    }

    fn validation(refs: Vec<&str>, mode: Option<&str>) -> crate::gateway_types::FrontendTLSListenerConfig {
        crate::gateway_types::FrontendTLSListenerConfig {
            validation: Some(crate::gateway_types::FrontendTLSValidation {
                ca_certificate_refs: refs.into_iter().map(ca_ref).collect(),
                mode: mode.map(str::to_string),
            }),
        }
    }

    /// The Gateway of `gateway-with-clientcertificate-validation.yaml`: HTTPS on
    /// 443 (default validation) and 8443 (per-port validation), both serving the
    /// same certificate Secret.
    fn client_validation_listeners(store: &ConfigStore) -> Vec<crate::gateway_types::Listener> {
        store.referenced.secrets.insert(
            NamespacedName { namespace: "default".to_string(), name: "tls-validity-checks-certificate".to_string() },
            make_valid_tls_secret(),
        );
        let tls = |_: &str| crate::gateway_types::GatewayTLSConfig {
            mode: None,
            certificate_refs: vec![crate::gateway_types::SecretObjectReference {
                group: Some(String::new()),
                kind: Some("Secret".to_string()),
                name: "tls-validity-checks-certificate".to_string(),
                namespace: Some("default".to_string()),
            }],
        };
        let mut https = make_listener_spec("https", 443, "HTTPS", None);
        https.tls = Some(tls("https"));
        let mut per_port = make_listener_spec("https-with-hostname", 8443, "HTTPS", Some("second-example.org"));
        per_port.tls = Some(tls("per-port"));
        vec![https, per_port]
    }

    fn cond<'a>(conds: &'a [Condition], type_: &str) -> &'a Condition {
        conds.iter().find(|c| c.type_ == type_).unwrap_or_else(|| panic!("no {type_} condition"))
    }

    #[test]
    fn test_frontend_validation_default_and_per_port_resolve_to_their_config_maps() {
        let store = make_store_with_class();
        ca_config_map(&store, "default", "tls-validity-checks-ca-certificate", TEST_CERT_PEM);
        ca_config_map(&store, "default", "tls-validity-checks-per-port-ca-certificate", TEST_CERT_PEM);
        let listeners = client_validation_listeners(&store);
        let tls = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["tls-validity-checks-ca-certificate"], None),
                per_port: vec![crate::gateway_types::TLSPortConfig {
                    port: 8443,
                    tls: validation(vec!["tls-validity-checks-per-port-ca-certificate"], None),
                }],
            }),
        };

        let (gateway_tls, _) = resolve_gateway_tls(Some(&tls), "default", &store);
        let (state, conditions, _) =
            evaluate_gateway("client-validation-default", "default", 1, "my-class", &listeners, &gateway_tls, None, Vec::new(), &store);

        assert!(state.listeners.iter().all(|l| l.accepted && l.resolved_refs), "{:?}", state.listeners);
        for (_, conds, _) in &conditions {
            assert_eq!(cond(conds, "Accepted").status, "True");
            assert_eq!(cond(conds, "ResolvedRefs").status, "True");
        }
        let default_refs = match gateway_tls.frontend_validation_for_port(443) {
            Some(ClientValidationOutcome::Valid(v)) => v,
            other => panic!("port 443 should use the default validation, got {other:?}"),
        };
        assert_eq!(default_refs.ca_config_maps[0].name, "tls-validity-checks-ca-certificate");
        assert_eq!(default_refs.mode, crate::store::CLIENT_VALIDATION_ALLOW_VALID_ONLY);
        assert!(default_refs.ref_error.is_none());
        let per_port_refs = match gateway_tls.frontend_validation_for_port(8443) {
            Some(ClientValidationOutcome::Valid(v)) => v,
            other => panic!("port 8443 should use the per-port validation, got {other:?}"),
        };
        assert_eq!(per_port_refs.ca_config_maps[0].name, "tls-validity-checks-per-port-ca-certificate");
        assert!(!gateway_tls.has_insecure_fallback());
        // A port without listeners still resolves to the default (perPort is port-keyed).
        assert!(matches!(gateway_tls.frontend_validation_for_port(9443), Some(ClientValidationOutcome::Valid(_))));
    }

    #[test]
    fn test_frontend_validation_insecure_fallback_sets_gateway_flag() {
        let store = make_store_with_class();
        ca_config_map(&store, "default", "ca", TEST_CERT_PEM);
        ca_config_map(&store, "default", "per-port-ca", TEST_CERT_PEM);
        let listeners = client_validation_listeners(&store);
        let tls = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["ca"], Some("AllowInsecureFallback")),
                per_port: vec![crate::gateway_types::TLSPortConfig {
                    port: 8443,
                    tls: validation(vec!["per-port-ca"], Some("AllowInsecureFallback")),
                }],
            }),
        };
        let (gateway_tls, _) = resolve_gateway_tls(Some(&tls), "default", &store);
        let (state, _, _) =
            evaluate_gateway("gw", "default", 1, "my-class", &listeners, &gateway_tls, None, Vec::new(), &store);
        assert!(state.listeners.iter().all(|l| l.accepted && l.resolved_refs));
        assert!(gateway_tls.has_insecure_fallback());
        match gateway_tls.frontend_validation_for_port(443) {
            Some(ClientValidationOutcome::Valid(v)) => assert_eq!(v.mode, "AllowInsecureFallback"),
            other => panic!("{other:?}"),
        }

        // Strict everywhere → no flag.
        let strict = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["ca"], Some("AllowValidOnly")),
                per_port: vec![],
            }),
        };
        let (gateway_tls, _) = resolve_gateway_tls(Some(&strict), "default", &store);
        assert!(!gateway_tls.has_insecure_fallback());
    }

    /// `gateway-invalid-default-frontend-client-certificate-validation.yaml`: the
    /// default references a missing ConfigMap and perPort names port 80. Only the
    /// HTTPS listener is affected.
    #[test]
    fn test_frontend_validation_missing_config_map_rejects_only_https_listener() {
        let store = make_store_with_class();
        ca_config_map(&store, "default", "tls-validity-checks-per-port-ca-certificate", TEST_CERT_PEM);
        let mut listeners = client_validation_listeners(&store);
        listeners.truncate(1); // keep https:443
        listeners.push(make_listener_spec("http", 80, "HTTP", None));
        let tls = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["does-not-exist"], None),
                per_port: vec![crate::gateway_types::TLSPortConfig {
                    port: 80,
                    tls: validation(vec!["tls-validity-checks-per-port-ca-certificate"], None),
                }],
            }),
        };

        let (gateway_tls, _) = resolve_gateway_tls(Some(&tls), "default", &store);
        let (state, conditions, _) =
            evaluate_gateway("invalid-default-client-validation-config", "default", 1, "my-class", &listeners, &gateway_tls, None, Vec::new(), &store);

        let (_, https_conds, _) = &conditions[0];
        let resolved = cond(https_conds, "ResolvedRefs");
        assert_eq!(resolved.status, "False");
        assert_eq!(resolved.reason, "InvalidCACertificateRef");
        assert!(resolved.message.contains("does-not-exist"), "{}", resolved.message);
        let accepted = cond(https_conds, "Accepted");
        assert_eq!(accepted.status, "False");
        assert_eq!(accepted.reason, "NoValidCACertificate");
        assert_eq!(cond(https_conds, "Programmed").status, "False");
        assert!(!state.listeners[0].accepted);
        assert!(!state.listeners[0].resolved_refs);

        let (_, http_conds, _) = &conditions[1];
        assert_eq!(cond(http_conds, "Accepted").status, "True");
        assert_eq!(cond(http_conds, "ResolvedRefs").status, "True");
        assert!(state.listeners[1].accepted && state.listeners[1].resolved_refs);
    }

    #[test]
    fn test_frontend_validation_partially_invalid_refs_keep_listener_accepted_but_unresolved() {
        let store = make_store_with_class();
        ca_config_map(&store, "default", "good-ca", TEST_CERT_PEM);
        let listeners = client_validation_listeners(&store);
        let tls = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["good-ca", "missing-ca"], None),
                per_port: vec![],
            }),
        };
        let (gateway_tls, _) = resolve_gateway_tls(Some(&tls), "default", &store);
        let (state, conditions, _) =
            evaluate_gateway("gw", "default", 1, "my-class", &listeners, &gateway_tls, None, Vec::new(), &store);
        assert!(state.listeners[0].accepted, "usable CA remains → listener accepted");
        assert!(!state.listeners[0].resolved_refs);
        let (_, conds, _) = &conditions[0];
        assert_eq!(cond(conds, "Accepted").status, "True");
        assert_eq!(cond(conds, "ResolvedRefs").reason, "InvalidCACertificateRef");
        match gateway_tls.frontend_validation_for_port(443) {
            Some(ClientValidationOutcome::Valid(v)) => {
                assert_eq!(v.ca_config_maps.len(), 1);
                assert_eq!(v.ca_config_maps[0].name, "good-ca");
                assert!(v.ref_error.is_some());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn test_frontend_validation_rejects_unsupported_kind_and_empty_ca_crt() {
        let store = make_store_with_class();
        let mut secret_kind = validation(vec!["some-secret"], None);
        secret_kind.validation.as_mut().unwrap().ca_certificate_refs[0].kind = "Secret".to_string();
        match resolve_frontend_validation(secret_kind.validation.as_ref().unwrap(), "default", &store) {
            ClientValidationOutcome::Invalid { reason, .. } => assert_eq!(reason, "InvalidCACertificateKind"),
            other => panic!("{other:?}"),
        }

        ca_config_map(&store, "default", "empty", "");
        let empty = validation(vec!["empty"], None);
        match resolve_frontend_validation(empty.validation.as_ref().unwrap(), "default", &store) {
            ClientValidationOutcome::Invalid { reason, message } => {
                assert_eq!(reason, "InvalidCACertificateRef");
                assert!(message.contains("ca.crt"), "{message}");
            }
            other => panic!("{other:?}"),
        }

        // Cross-namespace without a ReferenceGrant.
        ca_config_map(&store, "other", "ca", TEST_CERT_PEM);
        let mut cross = validation(vec!["ca"], None);
        cross.validation.as_mut().unwrap().ca_certificate_refs[0].namespace = Some("other".to_string());
        match resolve_frontend_validation(cross.validation.as_ref().unwrap(), "default", &store) {
            ClientValidationOutcome::Invalid { reason, .. } => assert_eq!(reason, "RefNotPermitted"),
            other => panic!("{other:?}"),
        }
        store.reference_grants.insert(
            NamespacedName { namespace: "other".to_string(), name: "allow".to_string() },
            crate::store::ReferenceGrantState {
                namespace: "other".to_string(),
                from: vec![crate::store::ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "Gateway".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![crate::store::ReferenceGrantTo {
                    group: String::new(),
                    kind: "ConfigMap".to_string(),
                    name: None,
                }],
            },
        );
        assert!(matches!(
            resolve_frontend_validation(cross.validation.as_ref().unwrap(), "default", &store),
            ClientValidationOutcome::Valid(_)
        ));
    }

    /// `gateway-tls-backend-client-certificate.yaml`: the Gateway names a client
    /// certificate Secret; the Gateway reports ResolvedRefs for it.
    #[test]
    fn test_backend_client_certificate_ref_resolution() {
        let store = make_store_with_class();
        let cert_ref = crate::gateway_types::SecretObjectReference {
            group: Some(String::new()),
            kind: Some("Secret".to_string()),
            name: "tls-checks-client-certificate".to_string(),
            namespace: None,
        };
        let tls = crate::gateway_types::GatewayTLS {
            backend: Some(crate::gateway_types::GatewayBackendTLS { client_certificate_ref: Some(cert_ref.clone()) }),
            frontend: None,
        };

        // Missing Secret.
        let (state, cond) = resolve_gateway_tls(Some(&tls), "default", &store);
        assert!(state.backend_client_cert_ref.is_none());
        let (ok, reason, _) = cond.expect("a backend ref always yields a ResolvedRefs condition");
        assert!(!ok);
        assert_eq!(reason, "InvalidClientCertificateRef");

        // Present and well-formed.
        store.referenced.secrets.insert(
            NamespacedName { namespace: "default".to_string(), name: "tls-checks-client-certificate".to_string() },
            make_valid_tls_secret(),
        );
        let (state, cond) = resolve_gateway_tls(Some(&tls), "default", &store);
        assert_eq!(
            state.backend_client_cert_ref,
            Some(NamespacedName { namespace: "default".to_string(), name: "tls-checks-client-certificate".to_string() })
        );
        let (ok, reason, _) = cond.unwrap();
        assert!(ok);
        assert_eq!(reason, "ResolvedRefs");

        // Malformed key data.
        store.referenced.secrets.insert(
            NamespacedName { namespace: "default".to_string(), name: "tls-checks-client-certificate".to_string() },
            crate::store::SecretState {
                data: std::collections::HashMap::from([
                    ("tls.crt".to_string(), TEST_CERT_PEM.to_string()),
                    ("tls.key".to_string(), "not a key".to_string()),
                ]),
            },
        );
        let (_, cond) = resolve_gateway_tls(Some(&tls), "default", &store);
        assert_eq!(cond.unwrap().1, "InvalidClientCertificateRef");

        // Cross-namespace needs a ReferenceGrant.
        store.referenced.secrets.insert(
            NamespacedName { namespace: "certs".to_string(), name: "client".to_string() },
            make_valid_tls_secret(),
        );
        let mut cross = cert_ref;
        cross.name = "client".to_string();
        cross.namespace = Some("certs".to_string());
        assert_eq!(resolve_backend_client_cert(&cross, "default", &store).unwrap_err().0, "RefNotPermitted");

        // No spec.tls.backend → no Gateway ResolvedRefs condition at all.
        let (_, cond) = resolve_gateway_tls(None, "default", &store);
        assert!(cond.is_none());
    }

    #[test]
    fn test_gateway_tls_state_marks_client_cert_secret_as_referenced() {
        let store = ConfigStore::new();
        assert!(!store.is_secret_referenced("default", "client"));
        store.gw.tls.insert(
            NamespacedName { namespace: "default".to_string(), name: "gw".to_string() },
            GatewayTlsState {
                backend_client_cert_ref: Some(NamespacedName { namespace: "default".to_string(), name: "client".to_string() }),
                ..Default::default()
            },
        );
        assert!(store.is_secret_referenced("default", "client"));
        assert!(!store.is_secret_referenced("default", "other"));
    }
}
