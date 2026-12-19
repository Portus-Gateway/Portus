use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use log;

use portus_types::*;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

use crate::store::{
    ConfigStore, GatewayState, GRPCRouteState, HTTPFilterState, HTTPRouteRuleState, HTTPRouteState,
    NamespacedName, PolicyTargetKey, ServiceKey, L4RouteState, TLSRouteState,
};

/// Compile all ConfigStore state into a CompiledConfig proto message.
///
/// Reads all DashMaps (gateways, http_routes, grpc_routes, endpoints)
/// and produces a CompiledConfig with routes, backends, and listeners.
/// Tracks the source of each compiled RouteConfig for policy matching.
struct RouteSource {
    kind: String,
    namespace: String,
    name: String,
    /// The Gateway this config was compiled onto (a ListenerSet's parent
    /// Gateway for a ListenerSet), with the Gateway listener it is on; `None`
    /// for a ListenerSet's listener, which no Gateway `sectionName` names.
    gateway: (String, String, Option<String>),
}

/// The name a backend goes by in the compiled config and on the data plane:
/// `namespace/name`. Bare Service names let same-named Services in two
/// namespaces share one endpoint pool, so a Gateway could dial the other
/// namespace's pods. AIProvider backends' synthetic names
/// (`aiprovider/<ns>/<name>`) already carry their namespace.
pub(crate) fn backend_id(namespace: &str, name: &str) -> String {
    if name.contains('/') { name.to_string() } else { format!("{namespace}/{name}") }
}

/// The Service (namespace, name) a [`backend_id`] made from a Service names.
fn service_of(id: &str) -> Option<(&str, &str)> {
    if id.starts_with(crate::store::AI_PROVIDER_SERVICE_PREFIX) {
        return None;
    }
    id.split_once('/')
}

/// The Gateway a parentRef ultimately belongs to: the Gateway itself, or the
/// parent Gateway of a ListenerSet.
fn owner_gateway(
    parent_kind: &crate::store::ParentKind,
    parent_ns: &str,
    parent_name: &str,
    ls_map: &HashMap<NamespacedName, crate::store::ListenerSetState>,
) -> (String, String) {
    match parent_kind {
        crate::store::ParentKind::Gateway => (parent_ns.to_string(), parent_name.to_string()),
        crate::store::ParentKind::ListenerSet => ls_map
            .get(&NamespacedName {
                namespace: parent_ns.to_string(),
                name: parent_name.to_string(),
            })
            .map(|ls| (ls.parent_gateway.namespace.clone(), ls.parent_gateway.name.clone()))
            .unwrap_or_else(|| (parent_ns.to_string(), parent_name.to_string())),
    }
}

/// The slice of a compiled config that one Gateway's dedicated data plane
/// needs: its listeners, the routes bound to them, the backends those routes
/// reference, and the TLS passthrough hostnames of its own TLS listeners.
/// `version` is carried over; `fingerprint` is recomputed for the slice so it
/// only changes when this Gateway's content changes.
pub fn scope_config(config: &CompiledConfig, namespace: &str, name: &str) -> CompiledConfig {
    let owned = |ns: &str, n: &str| ns == namespace && n == name;
    let routes: Vec<RouteConfig> = config
        .routes
        .iter()
        .filter(|r| owned(&r.gateway_namespace, &r.gateway_name))
        .cloned()
        .collect();
    let listeners: Vec<Listener> = config
        .listeners
        .iter()
        .filter(|l| owned(&l.gateway_namespace, &l.gateway_name))
        .cloned()
        .collect();
    let tls_passthrough_routes: Vec<TlsPassthroughRoute> = config
        .tls_passthrough_routes
        .iter()
        .filter(|t| owned(&t.gateway_namespace, &t.gateway_name))
        .cloned()
        .collect();
    let tcp_proxy_routes: Vec<L4ProxyRoute> = config
        .tcp_proxy_routes
        .iter()
        .filter(|t| owned(&t.gateway_namespace, &t.gateway_name))
        .cloned()
        .collect();
    let udp_proxy_routes: Vec<L4ProxyRoute> = config
        .udp_proxy_routes
        .iter()
        .filter(|t| owned(&t.gateway_namespace, &t.gateway_name))
        .cloned()
        .collect();

    let mut wanted: std::collections::HashSet<(&str, u32)> = std::collections::HashSet::new();
    for r in &routes {
        if !r.service_name.is_empty() {
            wanted.insert((r.service_name.as_str(), r.port));
        }
        for w in &r.weighted_backends {
            wanted.insert((w.service_name.as_str(), w.port));
        }
        for m in &r.mirror_backends {
            wanted.insert((m.service_name.as_str(), m.port));
        }
        if let Some(ext) = &r.ext_auth {
            wanted.insert((ext.service_name.as_str(), ext.port));
        }
    }
    for ext in listeners.iter().flat_map(listener_ext_auths) {
        wanted.insert((ext.service_name.as_str(), ext.port));
    }
    for t in &tls_passthrough_routes {
        if !t.backend_service.is_empty() {
            wanted.insert((t.backend_service.as_str(), t.backend_port));
        }
    }
    for t in tcp_proxy_routes.iter().chain(&udp_proxy_routes) {
        if !t.backend_service.is_empty() {
            wanted.insert((t.backend_service.as_str(), t.backend_port));
        }
        for w in &t.backends {
            wanted.insert((w.service_name.as_str(), w.port));
        }
    }
    let backends: Vec<BackendGroup> = config
        .backends
        .iter()
        .filter(|b| wanted.contains(&(b.service_name.as_str(), b.port)))
        .cloned()
        .collect();

    let tls_passthrough_listeners: Vec<TlsListenerHostname> = listeners
        .iter()
        .filter(|l| l.protocol == "TLS" && !l.hostname.is_empty())
        .map(|l| TlsListenerHostname { hostname: l.hostname.clone(), port: l.port })
        .collect();
    let gateway_backend_tls: Vec<GatewayBackendTls> = config
        .gateway_backend_tls
        .iter()
        .filter(|g| owned(&g.gateway_namespace, &g.gateway_name))
        .cloned()
        .collect();

    // Federations the slice's routes fan out to.
    let wanted: std::collections::HashSet<&str> = routes.iter().map(|r| r.ai_federation.as_str()).filter(|f| !f.is_empty()).collect();
    let mcp_federations: Vec<portus_types::McpFederation> = config.mcp_federations.iter().filter(|f| wanted.contains(f.name.as_str())).cloned().collect();
    // The key sets the slice's routes and listener filters verify with.
    let wanted: std::collections::HashSet<&str> = key_sets_named(&routes, &listeners).map(|(set, _)| set).collect();
    let issuer_keys: Vec<IssuerKeys> = config.issuer_keys.iter().filter(|k| wanted.contains(k.key_set.as_str())).cloned().collect();
    let mut scoped = CompiledConfig {
        schema_version: config.schema_version.clone(),
        version: config.version,
        fingerprint: 0,
        routes,
        backends,
        listeners,
        tls_passthrough_routes,
        tcp_proxy_routes,
        udp_proxy_routes,
        tls_passthrough_listeners,
        gateway_backend_tls,
        mcp_federations,
        issuer_keys,
        ledger_grant: Vec::new(),
    };
    scoped.fingerprint = config_fingerprint(&scoped);
    scoped
}

/// The compiled frontend client validation for an HTTPS listener on `port` of
/// Gateway `gw_ns/gw_name`: the Gateway's per-port override or its default,
/// with every referenced ConfigMap's `ca.crt` inlined. `None` when the Gateway
/// configures no validation for that port (or the block is invalid, in which
/// case the listener was not accepted and is not compiled either).
fn client_validation_for_listener(
    store: &ConfigStore,
    gw_ns: &str,
    gw_name: &str,
    port: u16,
) -> Option<ClientValidation> {
    let key = NamespacedName { namespace: gw_ns.to_string(), name: gw_name.to_string() };
    let tls = store.gateway_tls.get(&key)?;
    let refs = match tls.frontend_validation_for_port(port)? {
        crate::store::ClientValidationOutcome::Valid(v) => v,
        crate::store::ClientValidationOutcome::Invalid { .. } => return None,
    };
    let ca_cert_pems: Vec<String> = refs
        .ca_config_maps
        .iter()
        .filter_map(|cm_key| {
            store
                .config_maps
                .get(cm_key)
                .and_then(|cm| cm.data.get("ca.crt").cloned())
                .filter(|pem| !pem.trim().is_empty())
        })
        .collect();
    if ca_cert_pems.is_empty() {
        return None;
    }
    Some(ClientValidation { ca_cert_pems, mode: refs.mode.clone() })
}

/// Backend client certificates (`spec.tls.backend.clientCertificateRef`), one
/// per Gateway whose referenced Secret is present with `tls.crt`/`tls.key`.
fn compile_gateway_backend_tls(store: &ConfigStore) -> Vec<GatewayBackendTls> {
    let mut out: Vec<GatewayBackendTls> = store
        .gateway_tls
        .iter()
        .filter_map(|entry| {
            let secret_key = entry.value().backend_client_cert_ref.as_ref()?;
            let secret = store.secrets.get(secret_key)?;
            let cert_pem = secret.data.get("tls.crt")?.clone();
            let key_pem = secret.data.get("tls.key")?.clone();
            Some(GatewayBackendTls {
                gateway_namespace: entry.key().namespace.clone(),
                gateway_name: entry.key().name.clone(),
                cert_pem,
                key_pem,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        (&a.gateway_namespace, &a.gateway_name).cmp(&(&b.gateway_namespace, &b.gateway_name))
    });
    out
}

pub fn compile_config(store: &ConfigStore) -> CompiledConfig {
    let version: u64 = 0; // Version is set by compilation_loop after fingerprinting
    let mut routes = Vec::new();
    let mut listeners = Vec::new();
    let mut backend_keys = std::collections::HashSet::new();
    let mut route_sources: Vec<RouteSource> = Vec::new();

    // Snapshot DashMaps into owned collections at the start of compilation.
    // This bounds shard lock hold time to O(n) copies instead of holding
    // read locks across the entire compilation duration.
    let gateways: Vec<(NamespacedName, GatewayState)> = store.gateways.iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    let gw_map: HashMap<NamespacedName, GatewayState> = gateways.iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    // Snapshot ListenerSets so the HTTP/gRPC compile paths can resolve
    // parentRefs with kind=ListenerSet alongside Gateway parents.
    let listener_sets: Vec<(NamespacedName, crate::store::ListenerSetState)> = store
        .listener_sets
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    let ls_map: HashMap<NamespacedName, crate::store::ListenerSetState> = listener_sets
        .iter()
        .cloned()
        .collect();
    let mut http_routes: Vec<(NamespacedName, HTTPRouteState)> = store.http_routes.iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    // AIRoutes are HTTPRoutes whose matches include body fields and whose
    // backends are provider hosts; they go through the same compile loop.
    http_routes.extend(ai_routes_as_http_routes(store));
    http_routes.sort_by(|(ka, a), (kb, b)| route_precedence((&a.creation_timestamp, ka), (&b.creation_timestamp, kb)));
    let mut grpc_routes: Vec<(NamespacedName, GRPCRouteState)> = store.grpc_routes.iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    grpc_routes.sort_by(|(ka, a), (kb, b)| route_precedence((&a.creation_timestamp, ka), (&b.creation_timestamp, kb)));
    let tls_routes: Vec<(NamespacedName, TLSRouteState)> = store.tls_routes.iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    let tcp_routes: Vec<(NamespacedName, L4RouteState)> = store.tcp_routes.iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    let udp_routes: Vec<(NamespacedName, L4RouteState)> = store.udp_routes.iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();

    // Compile Listeners from gateways AND attached ListenerSets. Both feed
    // into the dataplane's listener registry so that ports bound by
    // ListenerSet-contributed listeners are opened.
    // Every emitted listener is attributed to its owning Gateway (ListenerSet
    // listeners to their parent Gateway) so per-Gateway data planes can be
    // given exactly their slice of the config.
    let gateway_listener_iter = gateways.iter().flat_map(|(k, gw)| {
        let owner = (k.namespace.clone(), k.name.clone());
        gw.listeners.iter().map(move |l| (owner.clone(), l.clone()))
    });
    let listener_set_listener_iter = listener_sets.iter().filter_map(|(_k, ls)| {
        if ls.accepted {
            let owner = (ls.parent_gateway.namespace.clone(), ls.parent_gateway.name.clone());
            Some((owner, ls.listeners.clone()))
        } else {
            None
        }
    }).flat_map(|(owner, listeners)| {
        listeners.into_iter().map(move |l| (owner.clone(), l))
    });
    for ((gw_ns, gw_name), listener) in gateway_listener_iter.chain(listener_set_listener_iter) {
        {
            let listener = &listener;
            if listener.accepted {
                // For HTTPS/TLS Terminate listeners, resolve cert data from Secrets
                let tls_cert_ref = if matches!(listener.protocol.as_str(), "HTTPS" | "TLS")
                    && !listener.tls_cert_refs.is_empty()
                {
                    // Use the first certificate reference (primary cert)
                    let (ref ns, ref name) = listener.tls_cert_refs[0];
                    let secret_key = NamespacedName {
                        namespace: ns.clone(),
                        name: name.clone(),
                    };
                    store.secrets.get(&secret_key).and_then(|secret| {
                        let cert_pem = secret.data.get("tls.crt")?;
                        let key_pem = secret.data.get("tls.key")?;
                        Some(TlsCertRef {
                            cert_pem: cert_pem.clone(),
                            key_pem: key_pem.clone(),
                        })
                    })
                } else {
                    None
                };

                // Frontend client certificate validation (Gateway spec.tls.frontend)
                // for HTTPS listeners: per-port override, else the default. CA PEMs
                // are inlined from the referenced ConfigMaps' `ca.crt` keys.
                let client_validation = if listener.protocol == "HTTPS" {
                    client_validation_for_listener(store, &gw_ns, &gw_name, listener.port)
                } else {
                    None
                };

                listeners.push(Listener {
                    name: listener.name.clone(),
                    port: listener.port as u32,
                    protocol: listener.protocol.clone(),
                    hostname: listener.hostname.clone().unwrap_or_default(),
                    tls_cert_ref,
                    gateway_namespace: gw_ns.clone(),
                    gateway_name: gw_name.clone(),
                    client_validation,
                    request_filters: compile_listener_filters(store, &listener.filters),
                });
            }
        }
    }

    // Compile Routes from HTTP routes.
    //
    // We iterate per (accepted parent_ref, matching listener) so each compiled
    // RouteConfig is tagged with the exact listener_hostname it belongs to.
    // This is required for GatewayHTTPListenerIsolation: the dataplane scopes
    // route lookup to the single most-specific listener claiming the request
    // host, so a route's listener must be authoritatively known at compile time.
    //
    // NOTE: Routes with unresolved backend refs (resolved_refs=false) are still
    // compiled. The invalid backends are simply omitted from the BackendGroup
    // by resolve_backend_refs, so the data plane returns HTTP 500 naturally
    // when no endpoints exist.
    for (route_key, hr) in &http_routes {

        // Track backend keys and cross-namespace namespace mapping ONCE per
        // HTTPRoute, regardless of how many listeners it binds to. Otherwise
        // we would insert the same keys repeatedly.
        for rule in &hr.rules {
            for backend_ref in &rule.backend_refs {
                let is_cross_ns = backend_ref.namespace != hr.namespace;
                let grant_ok = !is_cross_ns
                    || crate::reconcilers::is_reference_allowed(
                        &store.reference_grants,
                        &hr.namespace,
                        "HTTPRoute",
                        &backend_ref.namespace,
                        "Service",
                        Some(&backend_ref.name),
                    );
                if grant_ok {
                    backend_keys.insert(ServiceKey {
                        namespace: backend_ref.namespace.clone(),
                        name: backend_ref.name.clone(),
                        port: backend_ref.port,
                    });
                }
            }
        }

        // Walk every (accepted parent_ref, matching HTTP/HTTPS listener) pair
        // and emit routes tagged with that listener's hostname. Both Gateway
        // and ListenerSet parents contribute listeners; resolution depends on
        // parent_kind.
        for parent_ref in hr.parent_refs.iter().filter(|pr| pr.accepted) {
            let parent_key = NamespacedName {
                namespace: parent_ref.gateway_namespace.clone(),
                name: parent_ref.gateway_name.clone(),
            };
            let parent_listeners: Vec<crate::store::ListenerState> = match parent_ref.parent_kind {
                crate::store::ParentKind::Gateway => match gw_map.get(&parent_key) {
                    Some(gw) => gw.listeners.clone(),
                    None => continue,
                },
                crate::store::ParentKind::ListenerSet => match ls_map.get(&parent_key) {
                    Some(ls) if ls.accepted => ls.listeners.clone(),
                    _ => continue,
                },
            };

            for listener in &parent_listeners {
                if !listener.accepted {
                    continue;
                }
                if !matches!(listener.protocol.as_str(), "HTTP" | "HTTPS") {
                    continue;
                }
                if let Some(ref sn) = parent_ref.section_name
                    && listener.name != *sn {
                        continue;
                    }
                if let Some(p) = parent_ref.port
                    && listener.port != p {
                        continue;
                    }

                // Per-listener namespace filter. A route bound to the parent
                // may only compile onto listeners whose allowedRoutes permit
                // the route's namespace. Without this, a Same/Selector
                // listener would serve cross-namespace routes that the route
                // reconciler accepted against a sibling All/Selector listener.
                // For a ListenerSet parent, `namespaces.from: Same` means the
                // ListenerSet's own namespace, not its Gateway's (matches the
                // route and ListenerSet reconcilers).
                let gateway_ns = match parent_ref.parent_kind {
                    crate::store::ParentKind::Gateway => parent_ref.gateway_namespace.as_str(),
                    crate::store::ParentKind::ListenerSet => ls_map
                        .get(&parent_key)
                        .map(|ls| ls.namespace.as_str())
                        .unwrap_or(parent_ref.gateway_namespace.as_str()),
                };
                let route_ns_labels = store
                    .namespace_labels
                    .get(&hr.namespace)
                    .map(|v| v.value().clone())
                    .unwrap_or_default();
                if !crate::reconcilers::http_route::allowed_routes_admit(
                    &listener.allowed_routes,
                    "HTTPRoute",
                    &hr.namespace,
                    gateway_ns,
                    &route_ns_labels,
                ) {
                    continue;
                }

                let listener_hostname_str =
                    listener.hostname.clone().unwrap_or_default();
                let listener_port = listener.port;
                let listener_name = parent_ref
                    .section_name
                    .clone()
                    .unwrap_or_else(|| listener.name.clone());
                let (owner_ns, owner_name) = owner_gateway(
                    &parent_ref.parent_kind,
                    &parent_ref.gateway_namespace,
                    &parent_ref.gateway_name,
                    &ls_map,
                );
                let policy_gateway = (
                    owner_ns.clone(),
                    owner_name.clone(),
                    matches!(parent_ref.parent_kind, crate::store::ParentKind::Gateway).then(|| listener.name.clone()),
                );

                // Effective hosts for THIS listener only (intersect route
                // hostnames with listener hostname, or default to listener
                // hostname when the route has no hostnames, or "*" when both
                // are unrestricted).
                let effective_hosts =
                    compute_effective_hostnames_inner(
                        std::slice::from_ref(&listener.hostname),
                        &hr.hostnames,
                    );
                if effective_hosts.is_empty() {
                    continue;
                }

                for rule in &hr.rules {
                    let placeholder = effective_hosts
                        .first()
                        .map(|s| s.as_str())
                        .unwrap_or("*");
                    let mut base_configs = compile_http_rule(
                        rule,
                        placeholder,
                        &listener_name,
                        listener_port,
                        &listener_hostname_str,
                    );
                    for rc in base_configs.iter_mut() {
                        rc.gateway_namespace = owner_ns.clone();
                        rc.gateway_name = owner_name.clone();
                    }

                    // Mirror backends may not have been declared as top-level
                    // backendRefs; track them too so their endpoints are
                    // resolved.
                    for rc in &base_configs {
                        for mb in &rc.mirror_backends {
                            if let Some((namespace, name)) = service_of(&mb.service_name) {
                                backend_keys.insert(ServiceKey {
                                    namespace: namespace.to_string(),
                                    name: name.to_string(),
                                    port: u16::try_from(mb.port).unwrap_or(0),
                                });
                            }
                        }
                    }

                    for host in &effective_hosts {
                        for rc in &base_configs {
                            let mut route = rc.clone();
                            route.host = host.clone();
                            log::debug!(
                                "compiled route host={} service={} listener_port={} listener_name={} listener_hostname={}",
                                host, route.service_name, listener_port, listener_name, listener_hostname_str
                            );

                            // Cross-namespace grant revocation check
                            let revoked = service_of(&route.service_name).is_some_and(|(backend_ns, backend_name)| {
                                backend_ns != hr.namespace
                                    && !crate::reconcilers::is_reference_allowed(
                                        &store.reference_grants,
                                        &hr.namespace,
                                        "HTTPRoute",
                                        backend_ns,
                                        "Service",
                                        Some(backend_name),
                                    )
                            });
                            if revoked {
                                route.service_name = String::new();
                                route.port = 0;
                            }
                            // AIRoutes travel through this loop under a
                            // marked key; their source is the AIRoute itself,
                            // so policies with targetRef kind AIRoute match.
                            let (kind, name) = match route_key.name.strip_prefix(AI_ROUTE_KEY_PREFIX) {
                                Some(ai_name) => ("AIRoute", ai_name.to_string()),
                                None => ("HTTPRoute", route_key.name.clone()),
                            };
                            route_sources.push(RouteSource {
                                kind: kind.to_string(),
                                namespace: route_key.namespace.clone(),
                                name,
                                gateway: policy_gateway.clone(),
                            });
                            routes.push(route);
                        }
                    }
                }
            }
        }
    }

    // Compile Routes from gRPC routes. Same per-(parent_ref, listener) model
    // as HTTP so each compiled RouteConfig carries its listener's hostname.
    for (route_key, gr) in &grpc_routes {

        // Track backend keys ONCE per GRPCRoute
        for rule in &gr.rules {
            for backend_ref in &rule.backend_refs {
                let is_cross_ns = backend_ref.namespace != gr.namespace;
                let grant_ok = !is_cross_ns
                    || crate::reconcilers::is_reference_allowed(
                        &store.reference_grants,
                        &gr.namespace,
                        "GRPCRoute",
                        &backend_ref.namespace,
                        "Service",
                        Some(&backend_ref.name),
                    );
                if grant_ok {
                    backend_keys.insert(ServiceKey {
                        namespace: backend_ref.namespace.clone(),
                        name: backend_ref.name.clone(),
                        port: backend_ref.port,
                    });
                }
            }
        }

        for parent_ref in gr.parent_refs.iter().filter(|pr| pr.accepted) {
            let parent_key = NamespacedName {
                namespace: parent_ref.gateway_namespace.clone(),
                name: parent_ref.gateway_name.clone(),
            };
            let parent_listeners: Vec<crate::store::ListenerState> = match parent_ref.parent_kind {
                crate::store::ParentKind::Gateway => match gw_map.get(&parent_key) {
                    Some(gw) => gw.listeners.clone(),
                    None => continue,
                },
                crate::store::ParentKind::ListenerSet => match ls_map.get(&parent_key) {
                    Some(ls) if ls.accepted => ls.listeners.clone(),
                    _ => continue,
                },
            };

            for listener in &parent_listeners {
                if !listener.accepted {
                    continue;
                }
                if !matches!(listener.protocol.as_str(), "HTTP" | "HTTPS") {
                    continue;
                }
                if let Some(ref sn) = parent_ref.section_name
                    && listener.name != *sn {
                        continue;
                    }
                if let Some(p) = parent_ref.port
                    && listener.port != p {
                        continue;
                    }

                // Per-listener namespace filter (same as HTTPRoute path).
                // For a ListenerSet parent, `namespaces.from: Same` means the
                // ListenerSet's own namespace, not its Gateway's (matches the
                // route and ListenerSet reconcilers).
                let gateway_ns = match parent_ref.parent_kind {
                    crate::store::ParentKind::Gateway => parent_ref.gateway_namespace.as_str(),
                    crate::store::ParentKind::ListenerSet => ls_map
                        .get(&parent_key)
                        .map(|ls| ls.namespace.as_str())
                        .unwrap_or(parent_ref.gateway_namespace.as_str()),
                };
                let route_ns_labels = store
                    .namespace_labels
                    .get(&gr.namespace)
                    .map(|v| v.value().clone())
                    .unwrap_or_default();
                if !crate::reconcilers::http_route::allowed_routes_admit(
                    &listener.allowed_routes,
                    "GRPCRoute",
                    &gr.namespace,
                    gateway_ns,
                    &route_ns_labels,
                ) {
                    continue;
                }

                let listener_hostname: String =
                    listener.hostname.clone().unwrap_or_default();
                let listener_port: u16 = listener.port;
                let listener_name = parent_ref
                    .section_name
                    .clone()
                    .unwrap_or_else(|| listener.name.clone());
                let (owner_ns, owner_name) = owner_gateway(
                    &parent_ref.parent_kind,
                    &parent_ref.gateway_namespace,
                    &parent_ref.gateway_name,
                    &ls_map,
                );
                let policy_gateway = (
                    owner_ns.clone(),
                    owner_name.clone(),
                    matches!(parent_ref.parent_kind, crate::store::ParentKind::Gateway).then(|| listener.name.clone()),
                );

                let effective_hosts = compute_effective_hostnames_inner(
                    std::slice::from_ref(&listener.hostname),
                    &gr.hostnames,
                );
                if effective_hosts.is_empty() {
                    continue;
                }

                for rule in &gr.rules {
                    // Build weighted backends list (same logic as HTTP)
                    let weighted_backends: Vec<WeightedBackend> = if rule.backend_refs.len() > 1
                        || rule.backend_refs.iter().any(|b| b.weight != 1)
                    {
                        rule.backend_refs
                            .iter()
                            .map(|b| WeightedBackend {
                                service_name: backend_id(&b.namespace, &b.name),
                                port: b.port as u32,
                                weight: b.weight,
                                request_headers: None,
                            })
                            .collect()
                    } else {
                        vec![]
                    };

                    // Gateway API OR semantics: each match entry produces its own RouteConfig.
                    // If there are no match entries, produce one RouteConfig with no match criteria.
                    let match_entries: Vec<_> = if rule.matches.is_empty() {
                        vec![None]
                    } else {
                        rule.matches.iter().map(Some).collect()
                    };

                    for match_entry in &match_entries {
                        let grpc_match = match_entry.map(|m| GrpcRouteMatch {
                            service: m.service.clone().unwrap_or_default(),
                            method: m.method.clone().unwrap_or_default(),
                            match_type: m.match_type.clone(),
                        });

                        let paths = if let Some(ref gm) = grpc_match {
                            let path = if !gm.service.is_empty() && !gm.method.is_empty() {
                                format!("/{}/{}", gm.service, gm.method)
                            } else if !gm.service.is_empty() {
                                format!("/{}", gm.service)
                            } else {
                                "/".to_string()
                            };
                            vec![PathRule {
                                path,
                                match_type: "Prefix".to_string(),
                            }]
                        } else {
                            vec![]
                        };

                        let header_matches: Vec<HeaderMatch> = match_entry
                            .map(|m| {
                                m.headers
                                    .iter()
                                    .map(|(name, value, match_type)| HeaderMatch {
                                        name: name.clone(),
                                        value: value.clone(),
                                        match_type: match_type.clone(),
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();

                        for host in &effective_hosts {
                    if !weighted_backends.is_empty() {
                        // Multiple weighted backends: single RouteConfig with weighted_backends
                        let primary = &rule.backend_refs[0];
                        routes.push(RouteConfig {
                            host: host.clone(),
                            paths: paths.clone(),
                            service_name: backend_id(&primary.namespace, &primary.name),
                            port: primary.port as u32,
                            protocol: "GRPC".to_string(),
                            grpc_match: grpc_match.clone(),
                            header_matches: header_matches.clone(),
                            listener_name: listener_name.clone(),
                            listener_port: listener_port as u32,
                            listener_hostname: listener_hostname.clone(),
                            gateway_namespace: owner_ns.clone(),
                            gateway_name: owner_name.clone(),
                            weighted_backends: weighted_backends.clone(),
                            ..Default::default()
                        });
                        route_sources.push(RouteSource {
                            kind: "GRPCRoute".to_string(),
                            namespace: route_key.namespace.clone(),
                            name: route_key.name.clone(),
                            gateway: policy_gateway.clone(),
                        });
                    } else if rule.backend_refs.is_empty() {
                        // No backends — emit route for matching only
                        routes.push(RouteConfig {
                            host: host.clone(),
                            paths: paths.clone(),
                            service_name: String::new(),
                            port: 0,
                            protocol: "GRPC".to_string(),
                            grpc_match: grpc_match.clone(),
                            header_matches: header_matches.clone(),
                            listener_name: listener_name.clone(),
                            listener_port: listener_port as u32,
                            listener_hostname: listener_hostname.clone(),
                            gateway_namespace: owner_ns.clone(),
                            gateway_name: owner_name.clone(),
                            ..Default::default()
                        });
                        route_sources.push(RouteSource {
                            kind: "GRPCRoute".to_string(),
                            namespace: route_key.namespace.clone(),
                            name: route_key.name.clone(),
                            gateway: policy_gateway.clone(),
                        });
                    } else {
                        // Single backend
                        let backend_ref = &rule.backend_refs[0];
                        // Check if cross-namespace grant was revoked
                        let (svc_name, svc_port) =
                            if backend_ref.namespace != gr.namespace
                                && !crate::reconcilers::is_reference_allowed(
                                    &store.reference_grants,
                                    &gr.namespace,
                                    "GRPCRoute",
                                    &backend_ref.namespace,
                                    "Service",
                                    Some(&backend_ref.name),
                                )
                            {
                                (String::new(), 0u32)
                            } else {
                                (backend_id(&backend_ref.namespace, &backend_ref.name), backend_ref.port as u32)
                            };
                        routes.push(RouteConfig {
                            host: host.clone(),
                            paths: paths.clone(),
                            service_name: svc_name,
                            port: svc_port,
                            protocol: "GRPC".to_string(),
                            grpc_match: grpc_match.clone(),
                            header_matches: header_matches.clone(),
                            listener_name: listener_name.clone(),
                            listener_port: listener_port as u32,
                            listener_hostname: listener_hostname.clone(),
                            gateway_namespace: owner_ns.clone(),
                            gateway_name: owner_name.clone(),
                            ..Default::default()
                        });
                        route_sources.push(RouteSource {
                            kind: "GRPCRoute".to_string(),
                            namespace: route_key.namespace.clone(),
                            name: route_key.name.clone(),
                            gateway: policy_gateway.clone(),
                        });
                    }
                        }
                    }
                }
            }
        }
    }

    // Apply policies to compiled routes
    apply_policies(store, &mut routes, &route_sources);
    // ExtAuthPolicy and listener ExternalAuth Services need endpoint pools like any backend.
    let listener_ext_auths = listeners.iter().flat_map(listener_ext_auths);
    for ext in routes.iter().filter_map(|r| r.ext_auth.as_ref()).chain(listener_ext_auths).filter(|e| !e.service_name.is_empty()) {
        let name = service_of(&ext.service_name).map_or(ext.service_name.as_str(), |(_, name)| name);
        backend_keys.insert(ServiceKey { namespace: ext.service_namespace.clone(), name: name.to_string(), port: ext.port as u16 });
    }

    // Override backend protocol based on Service appProtocol.
    // This handles kubernetes.io/h2c and kubernetes.io/ws from backendRefs.
    for route in &mut routes {
        if route.service_name.is_empty() || route.protocol == "GRPC" {
            continue;
        }
        if let Some((ns, name)) = service_of(&route.service_name).map(|(ns, name)| (ns.to_string(), name.to_string())) {
            let key = ServiceKey {
                namespace: ns,
                name: name.clone(),
                port: u16::try_from(route.port).unwrap_or(0),
            };
            if let Some(app_proto) = store.service_app_protocols.get(&key) {
                match app_proto.as_str() {
                    "kubernetes.io/h2c" => route.protocol = "H2C".to_string(),
                    "kubernetes.io/ws" => route.protocol = "WS".to_string(),
                    "HTTPS" => {
                        // Service declares HTTPS appProtocol — enable upstream TLS
                        // so the proxy attempts TLS even without BackendTLSPolicy.
                        // With verify_cert=true and no custom CA (system CAs only),
                        // the handshake fails → 502. With a valid BackendTLSPolicy,
                        // the dataplane uses the policy's custom CA certs instead.
                        route.upstream_tls = Some(UpstreamTlsConfig {
                            enabled: true,
                            verify_cert: true,
                            sni: name.clone(),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    // AI routes that accept Portus API keys: the synthesized routes are
    // recognised by their source name.
    let api_keys: std::collections::HashSet<(String, String)> = store
        .ai_routes
        .iter()
        .filter(|e| e.value().api_keys)
        .map(|e| (e.key().namespace.clone(), e.key().name.clone()))
        .collect();
    // AIUsagePolicy budgets: one accepted policy per AIRoute, attached to
    // every RouteConfig synthesized from it.
    let budgets: HashMap<(String, String), portus_types::AiBudget> = store
        .ai_usage_policies
        .iter()
        .filter(|e| e.value().accepted && e.value().target.kind == "AIRoute")
        .map(|e| {
            let p = e.value();
            (
                (p.target.namespace.clone(), p.target.name.clone()),
                portus_types::AiBudget {
                    policy: format!("{}/{}", e.key().namespace, e.key().name),
                    limit: p.limit,
                    unit: p.unit.clone(),
                    window: p.window.clone(),
                    per: p.per.clone(),
                    fail_open: p.fail_open,
                    fallback_model: p.fallback_model.clone(),
                    overflow_limit: p.overflow_limit,
                },
            )
        })
        .collect();
    let on_behalf_ofs: HashMap<(String, String), portus_types::AiOnBehalfOf> = store
        .ai_routes
        .iter()
        .filter_map(|e| {
            let o = e.value().on_behalf_of.as_ref()?;
            Some(((e.key().namespace.clone(), e.key().name.clone()), portus_types::AiOnBehalfOf { header: o.header.clone(), trusted_keys: o.trusted_keys.clone() }))
        })
        .collect();
    let jwts: HashMap<(String, String), portus_types::AiJwt> = store
        .ai_routes
        .iter()
        .filter_map(|e| {
            let j = e.value().jwt.as_ref()?;
            // An IdentityProvider that is gone names no issuer: every token is refused.
            let issuer = match &j.identity_provider {
                Some(idp) => store.identity_providers.get(idp).map(|s| s.issuer.clone()).unwrap_or_default(),
                None => j.issuer.clone(),
            };
            let key_set = match &j.identity_provider {
                _ if issuer.is_empty() => String::new(),
                // Named by reference: that IdentityProvider's keys, wherever the route lives.
                Some(idp) if store.idp_issuers.get(&issuer).is_some_and(|k| *k == *idp) => crate::reconcilers::jwt_auth_policy::idp_key_set(&issuer),
                _ => crate::reconcilers::jwt_auth_policy::key_set(store, &e.key().namespace, (&issuer, None)),
            };
            Some((
                (e.key().namespace.clone(), e.key().name.clone()),
                portus_types::AiJwt {
                    issuer,
                    key_set,
                    audience: j.audience.clone(),
                    tenant_claim: j.tenant_claim.clone(),
                    tools_claim: j.tools_claim.clone().unwrap_or_default(),
                    tools_any: j.tools_any,
                    scopes: j.scopes.clone(),
                    groups_claim: j.groups_claim.clone(),
                    tools_by_group: j.tools_by_group.iter().map(|(group, tools)| portus_types::AiGroupTools { group: group.clone(), tools: tools.clone() }).collect(),
                },
            ))
        })
        .collect();
    for (route, source) in routes.iter_mut().zip(route_sources.iter()) {
        if source.kind != "AIRoute" {
            continue;
        }
        let key = (source.namespace.clone(), source.name.clone());
        if api_keys.contains(&key) {
            route.ai_api_keys = true;
        }
        if let Some(j) = jwts.get(&key) {
            route.ai_jwt = Some(j.clone());
        }
        if let Some(o) = on_behalf_ofs.get(&key) {
            route.ai_on_behalf_of = Some(o.clone());
        }
        if let Some(b) = budgets.get(&key) {
            route.ai_budget = Some(b.clone());
        }
    }

    // AI providers: TLS to the provider host with its name as SNI. The route
    // carries the provider's synthetic Service name.
    for route in &mut routes {
        let Some(rest) = route.service_name.strip_prefix(crate::store::AI_PROVIDER_SERVICE_PREFIX) else {
            continue;
        };
        let Some((ns, name)) = rest.split_once('/') else {
            continue;
        };
        if let Some(provider) = store.ai_providers.get(&NamespacedName { namespace: ns.to_string(), name: name.to_string() }) {
            route.ai_dialect = match provider.r#type.as_str() {
                "anthropic" => "anthropic".to_string(),
                "mcp" | "mcp-federation" => "mcp".to_string(),
                _ => "openai".to_string(),
            };
            route.ai_provider = provider.name.clone();
            route.ai_session_affinity = provider.session_affinity;
            (route.ai_upstream_unavailable, route.ai_upstream_client) = provider_minted_credential(store, &provider);
            if provider.r#type == "mcp-federation" {
                route.ai_federation = format!("{}/{}", provider.namespace, provider.name);
            }
            if provider.tls {
                route.upstream_tls = Some(UpstreamTlsConfig { enabled: true, verify_cert: true, sni: provider.host.clone() });
            }
        }
    }

    // Compile TLS passthrough routes: one per (accepted parentRef, TLS
    // listener it selects), Gateway and ListenerSet parents alike.
    let mut tls_passthrough_routes = Vec::new();
    for (_key, tr) in &tls_routes {
        let backend = tr.backend_refs.first();
        if let Some(b) = backend {
            backend_keys.insert(ServiceKey { namespace: b.namespace.clone(), name: b.name.clone(), port: b.port });
        }
        // A listener reached through two parentRefs is bound once.
        let mut bound: std::collections::HashSet<(String, String, String)> = std::collections::HashSet::new();
        for parent_ref in tr.parent_refs.iter().filter(|pr| pr.accepted) {
            let parent_key = NamespacedName {
                namespace: parent_ref.gateway_namespace.clone(),
                name: parent_ref.gateway_name.clone(),
            };
            // The parent's listeners, the namespace `allowedRoutes: Same`
            // means for them, and the Gateway that serves them.
            let (parent_listeners, listeners_namespace, (gw_ns, gw_name)) = match parent_ref.parent_kind {
                crate::store::ParentKind::Gateway => match gw_map.get(&parent_key) {
                    Some(gw) => (&gw.listeners, gw.namespace.as_str(), (gw.namespace.clone(), gw.name.clone())),
                    None => continue,
                },
                crate::store::ParentKind::ListenerSet => match ls_map.get(&parent_key) {
                    Some(ls) if ls.accepted => (
                        &ls.listeners,
                        ls.namespace.as_str(),
                        (ls.parent_gateway.namespace.clone(), ls.parent_gateway.name.clone()),
                    ),
                    _ => continue,
                },
            };
            let route_ns_labels = store.namespace_labels.get(&tr.namespace).map(|v| v.value().clone()).unwrap_or_default();
            for listener in parent_listeners.iter().filter(|l| {
                l.accepted
                    && l.protocol == "TLS"
                    && parent_ref.section_name.as_deref().is_none_or(|sn| sn == l.name)
                    && parent_ref.port.is_none_or(|p| p == l.port)
                    && crate::reconcilers::http_route::allowed_routes_admit(
                        &l.allowed_routes,
                        "TLSRoute",
                        &tr.namespace,
                        listeners_namespace,
                        &route_ns_labels,
                    )
            }) {
                let effective_hostnames =
                    compute_effective_hostnames_inner(std::slice::from_ref(&listener.hostname), &tr.hostnames);
                if effective_hostnames.is_empty() {
                    continue;
                }
                if !bound.insert((parent_key.namespace.clone(), parent_key.name.clone(), listener.name.clone())) {
                    continue;
                }
                let tls_mode = listener.tls_mode.clone().unwrap_or_else(|| "Passthrough".to_string());
                // For Terminate mode, resolve cert data from the listener's certificateRef Secret
                let (cert_pem, key_pem) = if tls_mode == "Terminate" {
                    listener
                        .tls_cert_refs
                        .first()
                        .and_then(|(ns, name)| {
                            let secret = store.secrets.get(&NamespacedName { namespace: ns.clone(), name: name.clone() })?;
                            Some((secret.data.get("tls.crt")?.clone(), secret.data.get("tls.key")?.clone()))
                        })
                        .unwrap_or_default()
                } else {
                    (String::new(), String::new())
                };
                // No backend: the SNI is still registered, so the mux refuses
                // it instead of handing it to the HTTPS stack.
                tls_passthrough_routes.push(TlsPassthroughRoute {
                    sni_hostnames: effective_hostnames,
                    backend_service: backend.map(|b| backend_id(&b.namespace, &b.name)).unwrap_or_default(),
                    backend_port: backend.map_or(0, |b| b.port as u32),
                    listener_name: listener.name.clone(),
                    listener_hostname: listener.hostname.clone().unwrap_or_default(),
                    tls_mode,
                    cert_pem,
                    key_pem,
                    listener_port: listener.port as u32,
                    gateway_namespace: gw_ns.clone(),
                    gateway_name: gw_name.clone(),
                });
            }
        }
    }

    let tcp_proxy_routes = compile_l4_routes("TCP", &tcp_routes, &gw_map, &mut backend_keys);
    let udp_proxy_routes = compile_l4_routes("UDP", &udp_routes, &gw_map, &mut backend_keys);

    // MCP federations: every member's Service needs a pool even when no rule
    // names the member directly.
    let mcp_federations = compile_mcp_federations(store, &mut backend_keys);

    // Compile BackendGroups from endpoints.
    // Service ports (from HTTPRoute backendRefs) may differ from target ports
    // (from EndpointSlice). Use service_port_map to translate.
    let mut backends = Vec::new();
    for key in &backend_keys {
        // Translate service port → target port for endpoint lookup
        let target_port = store.target_port(key);
        let endpoint_key = ServiceKey {
            namespace: key.namespace.clone(),
            name: key.name.clone(),
            port: target_port,
        };
        let endpoints = store
            .endpoints
            .get(&endpoint_key)
            .map(|v| {
                v.value()
                    .iter()
                    .map(|ep| BackendEndpoint {
                        address: ep.address.clone(),
                        port: ep.port,
                    })
                    .collect()
            })
            .unwrap_or_default();

        // Look up HealthCheckPolicy targeting this Service
        let health_check = store.health_check_policies.iter().find_map(|entry| {
            let policy = entry.value();
            if policy.accepted
                && policy.target.kind == "Service"
                && policy.target.namespace == key.namespace
                && policy.target.name == key.name
            {
                Some(HealthCheckConfig {
                    path: policy.path.clone(),
                    interval_secs: policy.interval_secs,
                    timeout_secs: policy.timeout_secs,
                    healthy_threshold: policy.healthy_threshold,
                    unhealthy_threshold: policy.unhealthy_threshold,
                })
            } else {
                None
            }
        });

        // Look up BackendTLSPolicy targeting this Service.
        // Supports sectionName (targets a specific port name) and service-wide (no sectionName).
        // sectionName match takes precedence; within each scope, oldest policy wins (GEP-713).
        let port_name = store
            .service_port_names
            .get(key)
            .map(|v| v.value().clone());
        let ca_unresolved;
        let backend_tls = {
            let mut section_match: Option<&crate::store::BackendTLSPolicyState> = None;
            let mut service_wide: Option<&crate::store::BackendTLSPolicyState> = None;
            // We need to hold refs across iteration, so snapshot first
            let btls_snapshot: Vec<_> = store.backend_tls_policies.iter()
                .map(|e| e.value().clone())
                .collect();
            // A policy for this port that was rejected because its CA does not
            // resolve (it has no PEM; a conflict loser keeps its own).
            let mut rejected_for_ca = false;
            for policy in &btls_snapshot {
                if policy.target.kind != "Service"
                    || policy.target.namespace != key.namespace
                    || policy.target.name != key.name
                {
                    continue;
                }
                let applies = policy.target.section_name.as_deref().is_none_or(|section| port_name.as_deref() == Some(section));
                if !policy.accepted {
                    rejected_for_ca |= applies && policy.ca_cert_pem.is_empty();
                    continue;
                }
                if let Some(ref section) = policy.target.section_name {
                    // sectionName must match this port's name
                    if port_name.as_deref() == Some(section.as_str()) {
                        section_match = pick_oldest(section_match, Some(policy));
                    }
                } else {
                    // Service-wide policy (no sectionName)
                    service_wide = pick_oldest(service_wide, Some(policy));
                }
            }
            // sectionName match takes precedence over service-wide
            let winner = section_match.or(service_wide);
            // A backend whose policy has no usable CA (dropped from the cache,
            // or the policy rejected for it) is denied (no endpoints) rather
            // than reached in plaintext.
            ca_unresolved = winner.map_or(rejected_for_ca, |p| p.ca_cert_pem.is_empty());
            winner.map(|p| BackendTlsConfig {
                ca_cert_pem: p.ca_cert_pem.clone(),
                hostname: p.hostname.clone(),
                subject_alt_names: p.subject_alt_names.iter().map(|san| SubjectAltName {
                    r#type: san.san_type.clone(),
                    value: san.value.clone(),
                }).collect(),
            })
        };

        backends.push(BackendGroup {
            service_name: backend_id(&key.namespace, &key.name),
            port: key.port as u32,
            endpoints: if ca_unresolved { Vec::new() } else { endpoints },
            health_check,
            backend_tls,
        });
    }


    let issuer_keys = compile_issuer_keys(store, &routes, &listeners);
    CompiledConfig {
        schema_version: portus_types::SCHEMA_VERSION.to_string(),
        version,
        routes,
        backends,
        listeners,
        tls_passthrough_routes,
        tcp_proxy_routes,
        udp_proxy_routes,
        gateway_backend_tls: compile_gateway_backend_tls(store),
        mcp_federations,
        issuer_keys,
        ..Default::default()
    }
}

/// Oldest first; a route without a timestamp sorts last.
fn oldest_first(a: &Option<Time>, b: &Option<Time>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(x), Some(y)) => x.0.cmp(&y.0),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

/// Gateway API precedence across routes: of rules with identical matches,
/// the oldest route's wins, then the first by namespace/name. Routes compile
/// in this order and the dataplane's stable sort keeps it among equals.
fn route_precedence(
    (a_created, a): (&Option<Time>, &NamespacedName),
    (b_created, b): (&Option<Time>, &NamespacedName),
) -> std::cmp::Ordering {
    oldest_first(a_created, b_created).then_with(|| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)))
}

/// Every key set `routes` and `listeners` verify tokens with, each once,
/// sorted, with the keys the controller last fetched (empty when it has
/// none yet: those tokens are refused).
fn compile_issuer_keys(store: &ConfigStore, routes: &[RouteConfig], listeners: &[Listener]) -> Vec<IssuerKeys> {
    let sets: std::collections::BTreeMap<&str, &str> = key_sets_named(routes, listeners).collect();
    sets.into_iter()
        .map(|(key_set, issuer)| IssuerKeys {
            issuer: issuer.to_string(),
            key_set: key_set.to_string(),
            jwks_json: store.issuer_keys.get(key_set).and_then(|k| k.jwks_json.clone()).unwrap_or_default(),
            denied_subjects: denied_agents(store, issuer),
            revoked_before: revoked_agents(store, issuer),
        })
        .collect()
}

/// Agents of the IdentityProvider serving `issuer` that are disabled or no
/// longer allowed: data planes refuse their live tokens, sorted.
fn denied_agents(store: &ConfigStore, issuer: &str) -> Vec<String> {
    let mut denied: Vec<String> = store
        .agents
        .iter()
        .filter(|a| !a.enabled && store.identity_providers.get(&a.identity_provider).is_some_and(|i| i.issuer == issuer))
        .map(|a| a.agent.id.clone())
        .collect();
    denied.sort();
    denied
}

/// Enabled Agents of the IdentityProvider serving `issuer` with a revoked
/// workload certificate: data planes refuse their tokens issued before the
/// cut-off, sorted.
fn revoked_agents(store: &ConfigStore, issuer: &str) -> Vec<portus_types::SubjectCutoff> {
    let mut revoked: Vec<portus_types::SubjectCutoff> = store
        .agents
        .iter()
        .filter(|a| a.enabled && store.identity_providers.get(&a.identity_provider).is_some_and(|i| i.issuer == issuer))
        .filter_map(|a| a.agent.tokens_revoked_before().map(|issued_before| portus_types::SubjectCutoff { subject: a.agent.id.clone(), issued_before }))
        .collect();
    revoked.sort_by(|a, b| a.subject.cmp(&b.subject));
    revoked
}

/// A listener's `filters.requests` as the data plane runs them: ExternalAuth
/// in the Gateway API style, RequestFilters inlined (a RequestFilter that
/// went away since the Gateway's status was written fails closed).
fn compile_listener_filters(store: &ConfigStore, filters: &[crate::store::ListenerFilterState]) -> Vec<ListenerFilter> {
    use crate::store::{ListenerFilterState, RequestFilterState};
    use portus_types::listener_filter::Kind;
    let unresolved = Kind::Unresolved(true);
    filters
        .iter()
        .map(|f| {
            let kind = match f {
                ListenerFilterState::ExtAuth { service_namespace, service_name, port, path_prefix, allowed_headers, allowed_response_headers } => {
                    Kind::ExtAuth(ExtAuthConfig {
                        service_name: backend_id(service_namespace, service_name),
                        service_namespace: service_namespace.clone(),
                        port: u32::from(*port),
                        path: path_prefix.clone(),
                        request_headers: allowed_headers.clone(),
                        response_headers: allowed_response_headers.clone(),
                        gateway_style: true,
                        ..Default::default()
                    })
                }
                ListenerFilterState::RequestFilter(key) => match store.request_filters.get(key).map(|e| e.value().clone()) {
                    Some(RequestFilterState::SetHeader { name, value }) => Kind::SetHeader(SetRequestHeader { name, value }),
                    Some(RequestFilterState::Jwt(providers)) => Kind::Jwt(JwtAuthConfig { providers: providers.iter().map(|p| jwt_provider(store, &key.namespace, p)).collect() }),
                    Some(RequestFilterState::Invalid(_)) | None => unresolved.clone(),
                },
                ListenerFilterState::Unresolved => unresolved.clone(),
            };
            ListenerFilter { kind: Some(kind) }
        })
        .collect()
}

/// A provider of a `jwt` block in `namespace`, with the key set it verifies with.
fn jwt_provider(store: &ConfigStore, namespace: &str, p: &crate::store::JwtProviderState) -> JwtProvider {
    JwtProvider {
        issuer: p.issuer.clone(),
        audiences: p.audiences.clone(),
        claim_to_headers: p.claim_to_headers.iter().map(|(claim, header)| JwtClaimHeader { claim: claim.clone(), header: header.clone() }).collect(),
        key_set: crate::reconcilers::jwt_auth_policy::key_set(store, namespace, (&p.issuer, p.jwks_uri.as_deref())),
    }
}

/// The ExternalAuth services a listener's filters call.
fn listener_ext_auths(listener: &Listener) -> impl Iterator<Item = &ExtAuthConfig> {
    listener.request_filters.iter().filter_map(|f| match &f.kind {
        Some(listener_filter::Kind::ExtAuth(e)) => Some(e),
        _ => None,
    })
}

/// `(key set, issuer)` of every JWT provider on `routes` (JWTAuthPolicy,
/// AIRoute `auth.jwt`) and `listeners` (RequestFilter `jwt`).
fn key_sets_named<'a>(routes: &'a [RouteConfig], listeners: &'a [Listener]) -> impl Iterator<Item = (&'a str, &'a str)> {
    let policies = routes.iter().filter_map(|r| match r.auth.as_ref().and_then(|a| a.auth_type.as_ref()) {
        Some(auth_config::AuthType::Jwt(jwt)) => Some(jwt.providers.as_slice()),
        _ => None,
    });
    let filters = listeners.iter().flat_map(|l| &l.request_filters).filter_map(|f| match &f.kind {
        Some(listener_filter::Kind::Jwt(j)) => Some(j.providers.as_slice()),
        _ => None,
    });
    let ai = routes.iter().filter_map(|r| r.ai_jwt.as_ref()).map(|j| (j.key_set.as_str(), j.issuer.as_str()));
    policies.chain(filters).flatten().map(|p| (p.key_set.as_str(), p.issuer.as_str())).chain(ai).filter(|(set, _)| !set.is_empty())
}

/// TCPRoutes (`protocol` "TCP") or UDPRoutes ("UDP") into L4 proxy routes: one
/// entry per (accepted parentRef × matching listener of that protocol). A
/// parentRef with neither sectionName nor port attaches to every such listener
/// on the Gateway. When several routes bind the same listener only the oldest
/// (creationTimestamp, then name) is programmed — the Gateway API conflict
/// rule — but every backend of every route is still resolved so the winner
/// switches cleanly if the older route disappears.
fn compile_l4_routes(
    protocol: &str,
    routes: &[(NamespacedName, L4RouteState)],
    gw_map: &HashMap<NamespacedName, GatewayState>,
    backend_keys: &mut std::collections::HashSet<ServiceKey>,
) -> Vec<L4ProxyRoute> {
    struct Candidate<'a> {
        listener_key: (String, String, String),
        listener_port: u32,
        created: Option<Time>,
        route_name: String,
        route: &'a L4RouteState,
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    let route_kind = format!("{protocol}Route");
    for (key, tr) in routes {
        for backend in &tr.backend_refs {
            backend_keys.insert(ServiceKey {
                namespace: backend.namespace.clone(),
                name: backend.name.clone(),
                port: backend.port,
            });
        }
        for pr in tr.parent_refs.iter().filter(|pr| pr.accepted) {
            let gw_key = NamespacedName {
                namespace: pr.gateway_namespace.clone(),
                name: pr.gateway_name.clone(),
            };
            let Some(gw) = gw_map.get(&gw_key) else { continue };
            for l in gw.listeners.iter().filter(|l| {
                l.protocol == protocol
                    && l.accepted
                    && l.allowed_routes.admits_kind(&route_kind)
                    && pr.section_name.as_deref().is_none_or(|sn| sn == l.name)
                    && pr.port.is_none_or(|p| p == l.port)
            }) {
                candidates.push(Candidate {
                    listener_key: (gw.namespace.clone(), gw.name.clone(), l.name.clone()),
                    listener_port: l.port as u32,
                    created: tr.creation_timestamp.clone(),
                    route_name: key.name.clone(),
                    route: tr,
                });
            }
        }
    }
    candidates.sort_by(|a, b| {
        a.listener_key
            .cmp(&b.listener_key)
            .then_with(|| oldest_first(&a.created, &b.created))
            .then_with(|| a.route_name.cmp(&b.route_name))
    });
    candidates.dedup_by(|later, earlier| later.listener_key == earlier.listener_key);
    candidates
        .into_iter()
        .filter(|c| !c.route.backend_refs.is_empty())
        .map(|c| {
            let first = &c.route.backend_refs[0];
            L4ProxyRoute {
                backend_service: backend_id(&first.namespace, &first.name),
                backend_port: first.port as u32,
                listener_name: c.listener_key.2.clone(),
                listener_port: c.listener_port,
                backends: c
                    .route
                    .backend_refs
                    .iter()
                    .map(|b| WeightedBackend {
                        service_name: backend_id(&b.namespace, &b.name),
                        port: b.port as u32,
                        weight: b.weight,
                        request_headers: None,
                    })
                    .collect(),
                gateway_namespace: c.listener_key.0.clone(),
                gateway_name: c.listener_key.1.clone(),
            }
        })
        .collect()
}

/// Compute effective hostnames for an HTTPRoute by intersecting route hostnames
/// with the hostnames of each bound listener. This enforces listener hostname
/// isolation per the Gateway API spec.
///
/// Rules:
/// - Listener `*.example.com` + route `foo.example.com` → `foo.example.com`
/// - Listener `*.example.com` + route `*.sub.example.com` → `*.sub.example.com`
/// - Listener `foo.example.com` + route `*.example.com` → `foo.example.com`
/// - Listener unset + route hostname → route hostname
/// - Listener hostname + route unset → listener hostname
/// - Both unset → `*`
///
/// Shared helper: collect listener hostnames from parent refs, filtered by protocol.
#[cfg(test)]
fn collect_listener_hostnames(
    parent_refs: &[crate::store::ParentRefState],
    gw_map: &HashMap<NamespacedName, GatewayState>,
    protocol_filter: &[&str],
) -> Vec<Option<String>> {
    let mut listener_hostnames: Vec<Option<String>> = Vec::new();
    for pref in parent_refs {
        if !pref.accepted {
            continue;
        }
        let gw_key = NamespacedName {
            namespace: pref.gateway_namespace.clone(),
            name: pref.gateway_name.clone(),
        };
        if let Some(gw) = gw_map.get(&gw_key) {
            for listener in &gw.listeners {
                if !listener.accepted {
                    continue;
                }
                if let Some(ref sn) = pref.section_name
                    && listener.name != *sn {
                        continue;
                    }
                if let Some(requested_port) = pref.port
                    && listener.port != requested_port {
                        continue;
                    }
                if !protocol_filter.iter().any(|p| listener.protocol == *p) {
                    continue;
                }
                listener_hostnames.push(listener.hostname.clone());
            }
        }
    }
    listener_hostnames
}

/// Shared helper: compute effective hostnames by intersecting route hostnames
/// with listener hostnames. Uses case-insensitive, single-level wildcard
/// semantics per Gateway API spec.
fn compute_effective_hostnames_inner(
    listener_hostnames: &[Option<String>],
    route_hostnames: &[String],
) -> Vec<String> {
    use crate::reconcilers::intersect_hostnames;

    if listener_hostnames.is_empty() {
        return Vec::new();
    }

    // Ordered: this list is part of the compiled RouteConfig, and the config
    // fingerprint must not change when nothing did. A HashSet here made every
    // compile of a multi-hostname route look new, and the Programmed flip that
    // followed each "new" config re-ran the compile for ever.
    let mut effective = std::collections::BTreeSet::new();

    for listener_hostname in listener_hostnames {
        match listener_hostname {
            None => {
                if route_hostnames.is_empty() {
                    effective.insert("*".to_string());
                } else {
                    for rh in route_hostnames {
                        effective.insert(rh.to_ascii_lowercase());
                    }
                }
            }
            Some(lh) => {
                if route_hostnames.is_empty() {
                    effective.insert(lh.to_ascii_lowercase());
                } else {
                    for rh in route_hostnames {
                        if let Some(result) = intersect_hostnames(lh, rh) {
                            effective.insert(result);
                        }
                    }
                }
            }
        }
    }

    effective.into_iter().collect()
}

/// Effective hostnames for an HTTPRoute across all its accepted HTTP/HTTPS
/// parents. The compile path now works per (parent, listener) pair; this
/// aggregate form remains for the hostname-intersection unit tests.
#[cfg(test)]
fn compute_effective_hostnames(hr: &HTTPRouteState, gw_map: &HashMap<NamespacedName, GatewayState>) -> Vec<String> {
    let listener_hostnames = collect_listener_hostnames(
        &hr.parent_refs, gw_map, &["HTTP", "HTTPS"],
    );
    compute_effective_hostnames_inner(&listener_hostnames, &hr.hostnames)
}

/// Pick the oldest of two BackendTLSPolicy candidates by creation_timestamp.
/// If timestamps are equal or missing, the current winner is kept.
fn pick_oldest<'a>(
    current: Option<&'a crate::store::BackendTLSPolicyState>,
    candidate: Option<&'a crate::store::BackendTLSPolicyState>,
) -> Option<&'a crate::store::BackendTLSPolicyState> {
    match (current, candidate) {
        (None, c) => c,
        (c, None) => c,
        (Some(a), Some(b)) => {
            let a_ts = a.creation_timestamp.as_ref().map(|t| &t.0);
            let b_ts = b.creation_timestamp.as_ref().map(|t| &t.0);
            match (a_ts, b_ts) {
                (Some(at), Some(bt)) if bt < at => Some(b),
                _ => Some(a), // a is older or equal — keep a
            }
        }
    }
}

/// The auth policies Kubernetes has, by kind (the controllers' reflectors).
#[derive(Debug, Default)]
pub struct AuthPolicyKeys {
    pub basic: Vec<NamespacedName>,
    pub api_key: Vec<NamespacedName>,
    pub jwt: Vec<NamespacedName>,
    pub ext: Vec<NamespacedName>,
}

/// Whether every listed auth policy has a ConfigStore entry.
pub fn auth_policies_stored(store: &ConfigStore, listed: &AuthPolicyKeys) -> bool {
    listed.basic.iter().all(|k| store.basic_auth_policies.contains_key(k))
        && listed.api_key.iter().all(|k| store.api_key_auth_policies.contains_key(k))
        && listed.jwt.iter().all(|k| store.jwt_auth_policies.contains_key(k))
        && listed.ext.iter().all(|k| store.ext_auth_policies.contains_key(k))
}

/// Find the first policy (by index) that matches a route source.
/// Uses pre-built index for O(1) direct-target lookup, then falls back to
/// linear scan for gateway-targeted policies only.
fn find_matching_policy<T>(
    policies: &[T],
    route_index: &HashMap<(String, String, String), Vec<usize>>,
    gateway_policies: &[usize],
    source: &RouteSource,
    get_target: impl Fn(&T) -> &PolicyTargetKey,
) -> Option<usize> {
    // O(1) direct route match
    let key = (source.kind.clone(), source.namespace.clone(), source.name.clone());
    if let Some(indices) = route_index.get(&key)
        && let Some(&idx) = indices.first() {
            return Some(idx);
        }
    // Linear scan only over gateway-targeted policies (typically few). One
    // naming the route's listener beats one on the whole Gateway.
    let mut whole_gateway = None;
    for &idx in gateway_policies {
        let target = get_target(&policies[idx]);
        let (gw_ns, gw_name, listener) = &source.gateway;
        if target.namespace == *gw_ns && target.name == *gw_name {
            match target.section_name.as_deref() {
                Some(section) if listener.as_deref() == Some(section) => return Some(idx),
                Some(_) => {}
                None => {
                    whole_gateway.get_or_insert(idx);
                }
            }
        }
    }
    whole_gateway
}

/// (kind, namespace, name) of a policy's route target.
type RouteTargetKey = (String, String, String);
/// Route-targeted policies indexed by target, plus indices of Gateway-targeted ones.
type PolicyIndex = (HashMap<RouteTargetKey, Vec<usize>>, Vec<usize>);

/// Build index for a policy vec: (kind, ns, name) → indices for route-targeted,
/// plus a vec of indices for gateway-targeted policies.
fn index_policies<T>(
    policies: &[T],
    get_target: impl Fn(&T) -> &PolicyTargetKey,
) -> PolicyIndex {
    let mut route_index: HashMap<RouteTargetKey, Vec<usize>> = HashMap::new();
    let mut gateway_indices = Vec::new();
    for (i, policy) in policies.iter().enumerate() {
        let target = get_target(policy);
        if target.kind == "Gateway" {
            gateway_indices.push(i);
        } else {
            route_index
                .entry((target.kind.clone(), target.namespace.clone(), target.name.clone()))
                .or_default()
                .push(i);
        }
    }
    (route_index, gateway_indices)
}

/// Apply all accepted policies from the store to compiled routes.
/// Each route is matched against policy targets by kind+namespace+name or Gateway binding.
///
/// Policies are collected from DashMaps into Vecs once up front so that shard locks
/// are held only during the initial collect, not for the entire route loop.
/// Pre-built indexes provide O(1) direct-target lookups; only gateway-targeted
/// policies require a linear scan (typically few policies target Gateways).
fn apply_policies(
    store: &ConfigStore,
    routes: &mut [RouteConfig],
    route_sources: &[RouteSource],
) {
    // Collect accepted policies from DashMaps into Vecs (one scan each).
    // This avoids holding DashMap shard locks during the per-route iteration.
    // TrafficPolicy: the winner on each target, split by member so a route
    // takes each member from its own policy and falls back to its Gateway's.
    let mut rate_limits = Vec::new();
    let mut retries = Vec::new();
    let mut cors_policies = Vec::new();
    let mut timeouts = Vec::new();
    let mut winners: Vec<_> = store.traffic_policy_winners().into_iter().collect();
    winners.sort();
    for (target, key) in winners {
        let Some(policy) = store.traffic_policies.get(&key) else { continue };
        rate_limits.extend(policy.rate_limit.clone().map(|member| Targeted { target: target.clone(), member }));
        retries.extend(policy.retry.clone().map(|member| Targeted { target: target.clone(), member }));
        cors_policies.extend(policy.cors.clone().map(|member| Targeted { target: target.clone(), member }));
        timeouts.extend(policy.timeouts.clone().map(|member| Targeted { target: target.clone(), member }));
    }
    let circuit_breakers: Vec<_> = store.circuit_breaker_policies.iter()
        .filter(|e| e.value().accepted)
        .map(|e| e.value().clone())
        .collect();
    let connections: Vec<_> = store.connection_policies.iter()
        .filter(|e| e.value().accepted)
        .map(|e| e.value().clone())
        .collect();
    let basic_auths: Vec<_> = store.basic_auth_policies.iter()
        .filter(|e| e.value().accepted)
        .map(|e| e.value().clone())
        .collect();
    let api_key_auths: Vec<_> = store.api_key_auth_policies.iter()
        .filter(|e| e.value().accepted)
        .map(|e| e.value().clone())
        .collect();
    let jwt_auths: Vec<_> = store.jwt_auth_policies.iter()
        .filter(|e| e.value().accepted)
        .map(|e| e.value().clone())
        .collect();
    let ext_auths: Vec<_> = store.ext_auth_policies.iter()
        .filter(|e| e.value().accepted)
        .map(|e| e.value().clone())
        .collect();
    let ip_allowlists: Vec<_> = store.ip_allowlist_policies.iter()
        .filter(|e| e.value().accepted)
        .map(|e| e.value().clone())
        .collect();
    let body_size_limits: Vec<_> = store.request_body_size_limit_policies.iter()
        .filter(|e| e.value().accepted)
        .map(|e| e.value().clone())
        .collect();

    // Build O(1) indexes for each policy type — avoids O(routes×policies) scan.
    let (rl_ri, rl_gi) = index_policies(&rate_limits, |p| &p.target);
    let (cb_ri, cb_gi) = index_policies(&circuit_breakers, |p| &p.target);
    let (cn_ri, cn_gi) = index_policies(&connections, |p| &p.target);
    let (ba_ri, ba_gi) = index_policies(&basic_auths, |p| &p.target);
    let (ak_ri, ak_gi) = index_policies(&api_key_auths, |p| &p.target);
    let (jw_ri, jw_gi) = index_policies(&jwt_auths, |p| &p.target);
    let (ea_ri, ea_gi) = index_policies(&ext_auths, |p| &p.target);
    let (rt_ri, rt_gi) = index_policies(&retries, |p| &p.target);
    let (ip_ri, ip_gi) = index_policies(&ip_allowlists, |p| &p.target);
    let (bs_ri, bs_gi) = index_policies(&body_size_limits, |p| &p.target);
    let (co_ri, co_gi) = index_policies(&cors_policies, |p| &p.target);
    let (to_ri, to_gi) = index_policies(&timeouts, |p| &p.target);

    for (i, route) in routes.iter_mut().enumerate() {
        let source = &route_sources[i];

        // Rate limit policies
        if let Some(idx) = find_matching_policy(&rate_limits, &rl_ri, &rl_gi, source, |p| &p.target) {
            let policy = &rate_limits[idx].member;
            route.rate_limit = Some(RateLimitConfig {
                requests_per_second: policy.requests_per_second,
                per_client: policy.per_client,
            });
        }

        // Circuit breaker policies
        if let Some(idx) = find_matching_policy(&circuit_breakers, &cb_ri, &cb_gi, source, |p| &p.target) {
            let policy = &circuit_breakers[idx];
            route.circuit_breaker = Some(CircuitBreakerConfig {
                failure_threshold: policy.failure_threshold,
                success_threshold: policy.success_threshold,
                timeout_secs: policy.timeout_secs,
            });
        }

        // Connection policies
        if let Some(idx) = find_matching_policy(&connections, &cn_ri, &cn_gi, source, |p| &p.target) {
            route.max_connections = Some(connections[idx].max_connections);
        }

        // BasicAuth and APIKeyAuth: a Secret that is missing or not granted
        // compiles to no credentials, so the route refuses every request.
        let secret_of = |kind: &str, ns: &str, secret_ns: &str, secret_name: &str| {
            crate::reconcilers::policy_common::auth_secret(store, kind, ns, secret_ns, secret_name).unwrap_or_default()
        };
        if let Some(idx) = find_matching_policy(&basic_auths, &ba_ri, &ba_gi, source, |p| &p.target) {
            let p = &basic_auths[idx];
            route.auth = Some(AuthConfig {
                auth_type: Some(auth_config::AuthType::BasicAuth(BasicAuthConfig {
                    credentials: secret_of("BasicAuthPolicy", &p.target.namespace, &p.secret_namespace, &p.secret_name).into_iter().collect(),
                    realm: p.realm.clone(),
                })),
            });
        }

        if route.auth.is_none()
            && let Some(idx) = find_matching_policy(&api_key_auths, &ak_ri, &ak_gi, source, |p| &p.target)
        {
            let p = &api_key_auths[idx];
            route.auth = Some(AuthConfig {
                auth_type: Some(auth_config::AuthType::ApiKey(ApiKeyAuthConfig {
                    valid_keys: secret_of("APIKeyAuthPolicy", &p.target.namespace, &p.secret_namespace, &p.secret_name)
                        .into_values()
                        .filter(|key| !key.is_empty())
                        .collect(),
                    header_name: p.header_name.clone(),
                })),
            });
        }

        // JWTAuthPolicy: keys travel once per key set in `issuer_keys`.
        if route.auth.is_none()
            && let Some(idx) = find_matching_policy(&jwt_auths, &jw_ri, &jw_gi, source, |p| &p.target)
        {
            let policy = &jwt_auths[idx];
            route.auth = Some(AuthConfig {
                auth_type: Some(auth_config::AuthType::Jwt(JwtAuthConfig {
                    providers: policy.providers.iter().map(|p| jwt_provider(store, &policy.target.namespace, p)).collect(),
                })),
            });
        }

        // ExtAuthPolicy: runs after the route's own authentication. An invalid
        // policy (no Service) or a Service it may not reference compiles to an
        // empty name, which refuses every request rather than leaving the
        // route open.
        if let Some(idx) = find_matching_policy(&ext_auths, &ea_ri, &ea_gi, source, |p| &p.target) {
            let p = &ext_auths[idx];
            let permitted = !p.service_name.is_empty()
                && crate::reconcilers::ext_auth_policy::reference_permitted(store, &p.target.namespace, p);
            route.ext_auth = Some(ExtAuthConfig {
                service_name: if permitted { backend_id(&p.service_namespace, &p.service_name) } else { String::new() },
                service_namespace: p.service_namespace.clone(),
                port: u32::from(p.port),
                path: p.path.clone(),
                timeout_ms: p.timeout_ms,
                fail_open: p.fail_open,
                request_headers: p.request_headers.clone(),
                response_headers: p.response_headers.clone(),
                gateway_style: false,
            });
        }

        // TrafficPolicy retry: the rule's own `retry` wins over a policy.
        if route.max_retries == 0
            && route.retry_codes.is_empty()
            && let Some(idx) = find_matching_policy(&retries, &rt_ri, &rt_gi, source, |p| &p.target)
        {
            route.max_retries = retries[idx].member.attempts;
            route.retry_codes = retries[idx].member.codes.clone();
        }

        // IPAllowlistPolicy
        if let Some(idx) = find_matching_policy(&ip_allowlists, &ip_ri, &ip_gi, source, |p| &p.target) {
            route.ip_allowlist = Some(IpAllowlistConfig {
                allow_cidrs: ip_allowlists[idx].allow_cidrs.clone(),
                deny_cidrs: ip_allowlists[idx].deny_cidrs.clone(),
                trusted_proxy_cidrs: ip_allowlists[idx].trusted_proxy_cidrs.clone(),
            });
        }

        // RequestBodySizeLimitPolicy
        if let Some(idx) = find_matching_policy(&body_size_limits, &bs_ri, &bs_gi, source, |p| &p.target) {
            route.max_request_body_bytes = body_size_limits[idx].max_bytes;
        }

        // TrafficPolicy cors: the rule's own CORS filter wins over a policy.
        if route.cors.is_none()
            && let Some(idx) = find_matching_policy(&cors_policies, &co_ri, &co_gi, source, |p| &p.target) {
                let policy = &cors_policies[idx].member;
                route.cors = Some(CorsConfig {
                    allow_origins: policy.allow_origins.clone(),
                    allow_methods: policy.allow_methods.clone(),
                    allow_headers: policy.allow_headers.clone(),
                    expose_headers: policy.expose_headers.clone(),
                    allow_credentials: policy.allow_credentials,
                    max_age: policy.max_age,
                });
            }

        // TrafficPolicy timeouts: fill in only what the rule's own `timeouts` leave unset.
        if let Some(idx) = find_matching_policy(&timeouts, &to_ri, &to_gi, source, |p| &p.target) {
            let policy = &timeouts[idx].member;
            if route.request_timeout_ms == 0 {
                route.request_timeout_ms = policy.request_ms;
            }
            if route.backend_request_timeout_ms == 0 {
                route.backend_request_timeout_ms = policy.backend_request_ms;
            }
            if policy.connect_ms > 0 {
                route.timeouts.get_or_insert_with(TimeoutConfig::default).connect_timeout_ms = policy.connect_ms;
            }
        }
    }
}

/// A TrafficPolicy member, with the target its policy won.
struct Targeted<T> {
    target: PolicyTargetKey,
    member: T,
}

/// Every accepted AIRoute as the HTTPRouteState the HTTP compile loop
/// consumes: body-field matches are already `portus-body-*` header matches;
/// each rule sets the provider's Host and credential header and points at
/// the provider's synthetic Service. Rules whose provider is gone compile
/// with no backend and answer 500, like an HTTPRoute with a missing Service.
/// Marks an AIRoute's synthesized HTTPRouteState in the compile loop; the
/// prefix contains a slash so no real HTTPRoute name can collide with it.
const AI_ROUTE_KEY_PREFIX: &str = "airoute/";

/// The fixed headers a request to `provider` carries: its Host and, when it
/// has a credential, the credential header (from the Secret, or the token the
/// controller minted).
fn provider_request_headers(store: &ConfigStore, provider: &crate::store::AIProviderState) -> Vec<(String, String)> {
    let mut set: Vec<(String, String)> = vec![("host".to_string(), provider.host.clone())];
    let Some(cred) = &provider.credential else { return set };
    match &cred.source {
        crate::store::AICredentialSource::Secret { name, key } => {
            let secret_key = NamespacedName { namespace: provider.namespace.clone(), name: name.clone() };
            match store.secrets.get(&secret_key).and_then(|s| s.data.get(key).cloned()) {
                Some(value) => set.push((cred.header.clone(), format!("{}{}", cred.prefix, value.trim()))),
                None => log::warn!(
                    "AIProvider {}/{}: Secret {name} has no key {key:?}; requests go out without a credential",
                    provider.namespace, provider.name
                ),
            }
        }
        // No token: the route answers 503 (`provider_unavailable`), so no header.
        crate::store::AICredentialSource::OAuth2(_) => {
            if let Some(token) = store.ai_provider_tokens.get(&provider_key(provider)) {
                set.push((cred.header.clone(), format!("{}{}", cred.prefix, token.value)));
            }
        }
    }
    set
}

fn provider_key(provider: &crate::store::AIProviderState) -> NamespacedName {
    NamespacedName { namespace: provider.namespace.clone(), name: provider.name.clone() }
}

/// For a provider whose credential is minted: why requests cannot go out
/// (no valid token held), and the OAuth client the token belongs to.
/// Both empty for any other provider.
fn provider_minted_credential(store: &ConfigStore, provider: &crate::store::AIProviderState) -> (String, String) {
    match provider.credential.as_ref().map(|c| &c.source) {
        Some(crate::store::AICredentialSource::OAuth2(_)) => match store.ai_provider_tokens.get(&provider_key(provider)) {
            Some(token) => (String::new(), token.client_id.clone()),
            None => {
                let why = store
                    .ai_credential_status
                    .get(&provider_key(provider))
                    .and_then(|s| s.last_error.clone())
                    .unwrap_or_else(|| "not minted yet".to_string());
                (format!("AIProvider {}/{} has no valid upstream credential: {why}", provider.namespace, provider.name), String::new())
            }
        },
        _ => (String::new(), String::new()),
    }
}

/// Every `mcp-federation` provider with its members resolved to the pool
/// key, TLS parameters and fixed headers the data plane needs to call them.
/// Members whose provider is missing are left out (the route reconciler
/// reports them); the member Services join `backend_keys` so they get pools.
fn compile_mcp_federations(store: &ConfigStore, backend_keys: &mut std::collections::HashSet<ServiceKey>) -> Vec<portus_types::McpFederation> {
    let mut out: Vec<portus_types::McpFederation> = store
        .ai_providers
        .iter()
        .filter(|e| e.value().r#type == "mcp-federation")
        .map(|e| {
            let fed = e.value();
            let members = fed
                .members
                .iter()
                .filter_map(|m| {
                    let p = store.ai_providers.get(&NamespacedName { namespace: fed.namespace.clone(), name: m.provider.clone() })?;
                    backend_keys.insert(ServiceKey { namespace: p.namespace.clone(), name: p.service_name(), port: p.port });
                    Some(portus_types::McpMember {
                        name: m.name.clone(),
                        service_name: p.service_name(),
                        port: u32::from(p.port),
                        tls: p.tls,
                        sni: p.host.clone(),
                        host: p.host.clone(),
                        headers: provider_request_headers(store, &p).into_iter().collect(),
                        path: m.path.clone(),
                        unavailable: provider_minted_credential(store, &p).0,
                    })
                })
                .collect();
            portus_types::McpFederation { name: format!("{}/{}", fed.namespace, fed.name), members }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn ai_routes_as_http_routes(store: &ConfigStore) -> Vec<(NamespacedName, HTTPRouteState)> {
    let ai_routes: Vec<(NamespacedName, crate::store::AIRouteState)> =
        store.ai_routes.iter().map(|e| (e.key().clone(), e.value().clone())).collect();
    ai_routes
        .into_iter()
        .map(|(key, ar)| {
            let rules = ar
                .rules
                .iter()
                .map(|rule| {
                    // A federation has no host of its own: the gateway sets
                    // each member's headers when it fans out.
                    let set: Vec<(String, String)> = match store.ai_providers.get(&rule.provider) {
                        Some(provider) if provider.r#type != "mcp-federation" => provider_request_headers(store, &provider),
                        _ => Vec::new(),
                    };
                    // The provider is resolved here, at compile time, so a
                    // provider that appeared after the route reconciled still
                    // gets traffic; the reconcile-time refs only drive status.
                    let backend_refs = store
                        .ai_providers
                        .get(&rule.provider)
                        .map(|p| {
                            vec![crate::store::BackendRefState {
                                namespace: p.namespace.clone(),
                                name: p.service_name(),
                                port: p.port,
                                weight: 1,
                                filters: Vec::new(),
                            }]
                        })
                        .unwrap_or_default();
                    let mut filters = rule.filters.clone();
                    if !set.is_empty() {
                        filters.push(HTTPFilterState::RequestHeaderModifier { add: Vec::new(), set, remove: Vec::new() });
                    }
                    HTTPRouteRuleState {
                        matches: rule.matches.clone(),
                        filters,
                        backend_refs,
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    }
                })
                .collect();
            (
                NamespacedName { namespace: key.namespace, name: format!("{AI_ROUTE_KEY_PREFIX}{}", key.name) },
                HTTPRouteState {
                    namespace: ar.namespace,
                    hostnames: ar.hostnames,
                    parent_refs: ar.parent_refs,
                    rules,
                    generation: ar.generation,
                    creation_timestamp: None,
                },
            )
        })
        .collect()
}

/// Compile a single HTTPRoute rule into RouteConfig entries.
///
/// Convert a RequestHeaderModifier filter state into a HeaderMutation proto.
fn filters_to_request_header_mutation(filters: &[HTTPFilterState]) -> Option<HeaderMutation> {
    for filter in filters {
        if let HTTPFilterState::RequestHeaderModifier { add, set, remove } = filter {
            return Some(HeaderMutation {
                add: add.iter().cloned().collect(),
                set: set.iter().cloned().collect(),
                remove: remove.clone(),
            });
        }
    }
    None
}

/// Lower one HTTPRoute rule (`portus_types::lower`, shared with standalone
/// mode). Gateway API spec: multiple match entries within a rule's `matches`
/// array are OR'd — each match entry produces its own RouteConfig. Multiple
/// fields within a single match entry (path + headers + method + query
/// params) are AND'd within that RouteConfig.
fn compile_http_rule(
    rule: &HTTPRouteRuleState,
    default_host: &str,
    listener_name: &str,
    listener_port: u16,
    listener_hostname: &str,
) -> Vec<RouteConfig> {
    let mut lowered = portus_types::lower::Rule {
        matches: rule
            .matches
            .iter()
            .map(|m| portus_types::lower::Match {
                paths: m
                    .path
                    .iter()
                    .map(|(path, match_type)| PathRule { path: path.clone(), match_type: match_type.clone() })
                    .collect(),
                headers: m
                    .headers
                    .iter()
                    .map(|(name, value, match_type)| HeaderMatch { name: name.clone(), value: value.clone(), match_type: match_type.clone() })
                    .collect(),
                method: m.method.clone().unwrap_or_default(),
                query_params: m
                    .query_params
                    .iter()
                    .map(|(name, value, match_type)| QueryParamMatch { name: name.clone(), value: value.clone(), match_type: match_type.clone() })
                    .collect(),
            })
            .collect(),
        backends: rule
            .backend_refs
            .iter()
            .map(|b| WeightedBackend {
                service_name: backend_id(&b.namespace, &b.name),
                port: b.port as u32,
                weight: b.weight,
                request_headers: filters_to_request_header_mutation(&b.filters),
            })
            .collect(),
        request_timeout_ms: rule.request_timeout_ms.unwrap_or(0),
        backend_request_timeout_ms: rule.backend_request_timeout_ms.unwrap_or(0),
        // Rule-level retry (`HTTPRouteRetryCodes`): attempts bound the retries,
        // codes say which upstream statuses trigger one. A RetryPolicy on the
        // route is applied later only when the rule has no retry of its own.
        max_retries: rule.retry.as_ref().map_or(0, |r| r.attempts),
        retry_codes: rule.retry.as_ref().map(|r| r.codes.iter().map(|c| u32::from(*c)).collect()).unwrap_or_default(),
        ..Default::default()
    };
    for filter in &rule.filters {
        match filter {
            HTTPFilterState::RequestHeaderModifier { add, set, remove } => {
                lowered.request_headers = Some(HeaderMutation { add: add.iter().cloned().collect(), set: set.iter().cloned().collect(), remove: remove.clone() });
            }
            HTTPFilterState::ResponseHeaderModifier { add, set, remove } => {
                lowered.response_headers = Some(HeaderMutation { add: add.iter().cloned().collect(), set: set.iter().cloned().collect(), remove: remove.clone() });
            }
            HTTPFilterState::RequestRedirect { scheme, hostname, port, path, path_type, status_code } => {
                lowered.redirect = Some(RedirectFilter {
                    scheme: scheme.clone().unwrap_or_default(),
                    hostname: hostname.clone().unwrap_or_default(),
                    port: port.unwrap_or(0) as u32,
                    path: path.clone().unwrap_or_default(),
                    path_type: path_type.clone().unwrap_or_default(),
                    status_code: *status_code as u32,
                });
            }
            HTTPFilterState::URLRewrite { hostname, path, path_type } => {
                lowered.url_rewrite = Some(UrlRewriteFilter {
                    hostname: hostname.clone().unwrap_or_default(),
                    path: path.clone().unwrap_or_default(),
                    path_type: path_type.clone().unwrap_or_default(),
                });
            }
            HTTPFilterState::RequestMirror { backend_namespace, backend_name, backend_port, percent } => {
                lowered.mirrors.push(MirrorBackend {
                    service_name: backend_id(backend_namespace, backend_name),
                    port: *backend_port as u32,
                    percent: *percent,
                });
            }
            HTTPFilterState::CORS { allow_origins, allow_methods, allow_headers, expose_headers, allow_credentials, max_age } => {
                lowered.cors = Some(CorsConfig {
                    allow_origins: allow_origins.clone(),
                    allow_methods: allow_methods.clone(),
                    allow_headers: allow_headers.clone(),
                    expose_headers: expose_headers.clone(),
                    allow_credentials: *allow_credentials,
                    max_age: max_age.unwrap_or(0),
                });
            }
        }
    }
    let listener = portus_types::lower::Listener { name: listener_name, port: listener_port as u32, hostname: listener_hostname };
    portus_types::lower::lower_rule(&lowered, default_host, listener)
}

/// Compute an order-independent fingerprint for a CompiledConfig.
/// Uses wrapping-add of per-element proto-encoded hashes so DashMap iteration
/// order doesn't matter. Each hash is seeded by its field's proto number, so the
/// same element in two fields of one type (a TCP and a UDP route) differs.
/// The destructuring lists every field: one added to the proto without being
/// fingerprinted here fails to compile, and a missed field is a config change
/// the data planes never receive.
pub(crate) fn config_fingerprint(config: &CompiledConfig) -> u64 {
    use prost::Message;
    use std::hash::{Hash, Hasher};
    use std::collections::hash_map::DefaultHasher;

    fn hash_bytes(field: u32, bytes: &[u8]) -> u64 {
        let mut h = DefaultHasher::new();
        field.hash(&mut h);
        bytes.hash(&mut h);
        h.finish()
    }

    fn sum<M: Message>(field: u32, items: &[M]) -> u64 {
        items.iter().fold(0u64, |fp, m| fp.wrapping_add(hash_bytes(field, &m.encode_to_vec())))
    }

    let CompiledConfig {
        schema_version,
        version: _,
        fingerprint: _,
        routes,
        backends,
        listeners,
        tls_passthrough_routes,
        tcp_proxy_routes,
        udp_proxy_routes,
        tls_passthrough_listeners,
        gateway_backend_tls,
        mcp_federations,
        issuer_keys,
        // Signed per stream when a slice is sent (`grpc_server`), after the
        // fingerprint: it never changes the content.
        ledger_grant: _,
    } = config;
    // Order-independent: wrapping add of individual hashes.
    [
        hash_bytes(1, schema_version.as_bytes()),
        sum(3, routes),
        sum(4, backends),
        sum(5, listeners),
        sum(7, tls_passthrough_routes),
        sum(8, tcp_proxy_routes),
        sum(12, udp_proxy_routes),
        sum(16, tls_passthrough_listeners),
        sum(11, gateway_backend_tls),
        sum(13, mcp_federations),
        sum(14, issuer_keys),
    ]
    .into_iter()
    .fold(0u64, u64::wrapping_add)
}

/// Quiet period: after a write the loop waits this long for more writes before
/// compiling, so a burst arriving a few milliseconds apart compiles once while a
/// single change still propagates in about this time.
pub const COMPILE_QUIET: Duration = Duration::from_millis(2);
/// Cap on how long writes can keep extending the quiet period: under
/// continuous churn the loop compiles at least this often.
pub const COMPILE_DEBOUNCE: Duration = Duration::from_millis(100);

/// Compilation loop: wakes on `change_notify`, waits until writes have been
/// quiet for `COMPILE_QUIET` (at most `COMPILE_DEBOUNCE` after the first
/// one), compiles once. `Notify::notify_one` stores a permit when no waiter is
/// parked, so a notification sent between two iterations is never lost; there
/// is no timer. A panic inside compile_config is logged and counted in
/// [`COMPILE_PANICS`]; the data planes keep the last config and the loop goes on.
///
/// Nothing compiles before `health` says every watched kind has listed (a
/// partial cache would compile a partial config), nor before `first_compile`
/// resolves: after a restart a route compiled before its auth policy is in
/// the store would be served open. Each cycle is reported to `health` for
/// the liveness probe.
pub async fn compilation_loop(
    store: Arc<ConfigStore>,
    health: Arc<crate::health::Health>,
    first_compile: impl std::future::Future<Output = ()>,
) {
    health.wait_synced().await;
    first_compile.await;
    run_compilation_loop(store, health, compile_config).await
}

/// Compilations that panicked since the controller started.
pub static COMPILE_PANICS: AtomicU64 = AtomicU64::new(0);

/// Compilations run since the controller started.
pub static COMPILES: AtomicU64 = AtomicU64::new(0);

/// Prometheus text for the compiler's own counters.
pub fn render_metrics() -> String {
    format!(
        "# TYPE portus_controller_compile_panics_total counter\nportus_controller_compile_panics_total {}\n# TYPE portus_controller_compiles_total counter\nportus_controller_compiles_total {}\n",
        COMPILE_PANICS.load(Ordering::Relaxed),
        COMPILES.load(Ordering::Relaxed)
    )
}

/// The Services a compiled config has backends for.
fn compiled_services(config: &CompiledConfig) -> std::collections::HashSet<NamespacedName> {
    config
        .backends
        .iter()
        .filter_map(|b| service_of(&b.service_name))
        .map(|(namespace, name)| NamespacedName { namespace: namespace.to_string(), name: name.to_string() })
        .collect()
}

async fn run_compilation_loop(
    store: Arc<ConfigStore>,
    health: Arc<crate::health::Health>,
    compile: impl Fn(&ConfigStore) -> CompiledConfig,
) {
    let mut version: u64 = 0;
    let mut last_fingerprint: u64 = 0;
    let mut iterations: u64 = 0;
    loop {
        // Every `continue` below lands here: the previous cycle is over.
        health.cycle_done();
        store.change_notify.notified().await;
        health.cycle_started();
        // tokio's clock, the same one the quiet-period timeout runs on.
        let deadline = tokio::time::Instant::now() + COMPILE_DEBOUNCE;
        while let Ok(()) = tokio::time::timeout(COMPILE_QUIET, store.change_notify.notified()).await {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }
        // Raised before the store is read, so an endpoint write racing this
        // compile wakes the next one (`ConfigStore::endpoints_matter`).
        store.compiling.store(true, std::sync::atomic::Ordering::SeqCst);
        // Clear the dirty flag *before* compiling so writes that race with this
        // compilation are picked up by the next wake.
        if !store.take_dirty() {
            store.compiling.store(false, std::sync::atomic::Ordering::SeqCst);
            continue;
        }
        iterations += 1;
        COMPILES.fetch_add(1, Ordering::Relaxed);

        let compiled = portus_types::panic::catch(|| compile(&store));
        if let Ok(config) = &compiled {
            *store.compiled_services.write().unwrap_or_else(std::sync::PoisonError::into_inner) = compiled_services(config);
        }
        store.compiling.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut config = match compiled {
            Ok(config) => config,
            Err(e) => {
                COMPILE_PANICS.fetch_add(1, Ordering::Relaxed);
                log::error!(
                    "PANIC in compile_config (iteration {}): {} — loop continues with last good config",
                    iterations,
                    portus_types::panic::message(&*e)
                );
                continue;
            }
        };

        // Order-independent fingerprint for change detection. No clone needed —
        // wrapping-add of per-element hashes is immune to DashMap iteration order.
        let fp = config_fingerprint(&config);
        let changed = fp != last_fingerprint || version == 0;
        if changed {
            version += 1;
            last_fingerprint = fp;
            log::info!(
                "compiled config v{}: {} routes, {} backends, {} listeners, {} tls_passthrough",
                version,
                config.routes.len(),
                config.backends.len(),
                config.listeners.len(),
                config.tls_passthrough_routes.len(),
            );
            // Published BEFORE any slice is sent so that when a data plane
            // applies it and reports back, is_programmed() already compares
            // against it.
            store.compiled_version.store(version, Ordering::Release);
            store.compiled_fingerprint.store(fp, Ordering::Release);
        }
        config.version = version;
        config.fingerprint = fp;

        // Each Gateway's slice, computed once per compile. Its fingerprint is
        // refreshed on every compile, not only when the global config changed:
        // a Gateway that contributes nothing to the compiled config (all
        // listeners invalid, or its content identical to what a departing
        // Gateway contributed) would otherwise never get an entry, and
        // `is_programmed_for` would report it unprogrammed for ever. The store
        // publishes `Programmed` only when a Gateway's answer moves; a data
        // plane still on the previous slice keeps it Programmed for
        // `PROGRAMMED_GRACE`, after which the scheduled check reports a data
        // plane that never caught up. A slice reaches the Gateway's data planes
        // only when its own fingerprint changed.
        {
            let live: std::collections::HashSet<NamespacedName> = store.gateways.iter().map(|e| e.key().clone()).collect();
            let departed: Vec<NamespacedName> = store
                .compiled_gateway_fingerprints
                .iter()
                .map(|e| e.key().clone())
                .filter(|k| !live.contains(k))
                .collect();
            for key in &departed {
                store.remove_compiled_slice(key);
            }
            for key in &live {
                let slice = scope_config(&config, &key.namespace, &key.name);
                if store.set_compiled_slice(key, slice.fingerprint) {
                    let store = Arc::clone(&store);
                    let key = key.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(crate::store::PROGRAMMED_GRACE).await;
                        store.expire_programmed_grace(&key);
                    });
                }
                store.publish_slice(key, slice);
            }
            // Data planes of a departed Gateway still connected get its empty slice.
            let listened: Vec<NamespacedName> =
                store.gateway_slices.iter().map(|e| e.key().clone()).filter(|k| !live.contains(k)).collect();
            for key in listened {
                store.publish_slice(&key, scope_config(&config, &key.namespace, &key.name));
            }
            store.retire_slices(&live);
        }
        health.set_compiled();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcilers::intersect_hostnames;
    use crate::store::*;

    fn empty_store() -> ConfigStore {
        ConfigStore::new()
    }

    /// Build a gateway map from the store (for compute_effective_hostnames tests)
    fn gw_map_from_store(store: &ConfigStore) -> HashMap<NamespacedName, GatewayState> {
        store.gateways.iter().map(|e| (e.key().clone(), e.value().clone())).collect()
    }

    /// Add a default gateway with an accepted HTTP listener (no hostname restriction)
    /// and return the ParentRefState to use in HTTPRoutes.
    fn setup_default_gateway(store: &ConfigStore) -> ParentRefState {
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-gw".to_string(),
        };
        store.gateways.insert(
            key,
            GatewayState {
                name: "test-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None, // no hostname restriction
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
        ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "default".to_string(),
            gateway_name: "test-gw".to_string(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        }
    }

    #[test]
    fn test_compile_empty_store() {
        let store = empty_store();
        let config = compile_config(&store);
        assert_eq!(config.schema_version, portus_types::SCHEMA_VERSION);
        assert_eq!(config.version, 0); // version is set by compilation_loop, not compile_config
        assert!(config.routes.is_empty());
        assert!(config.backends.is_empty());
        assert!(config.listeners.is_empty());
    }

    #[test]
    fn test_compile_one_http_route() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/v1".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.host, "api.example.com");
        assert_eq!(route.paths.len(), 1);
        assert_eq!(route.paths[0].path, "/v1");
        assert_eq!(route.paths[0].match_type, "Prefix");
        assert_eq!(route.service_name, "default/backend-svc");
        assert_eq!(route.port, 8080);
        assert_eq!(route.protocol, "HTTP");
    }

    #[test]
    fn an_ai_route_trusting_an_identity_provider_gets_its_issuer_and_keys_from_the_controller() {
        use crate::store::{AIJwtState, AIProviderState, AIRouteRuleState, AIRouteState, IdentityProviderState};
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let provider = AIProviderState {
            namespace: "default".into(),
            name: "mcp".into(),
            r#type: "MCP".into(),
            host: "mcp.internal.example.com".into(),
            port: 443,
            tls: true,
            credential: None,
            session_affinity: false,
            members: Vec::new(),
            generation: 1,
        };
        store.endpoints.insert(provider.service_key(), vec![BackendEndpoint { address: "10.0.0.9".into(), port: 443 }]);
        store.ai_providers.insert(NamespacedName { namespace: "default".into(), name: "mcp".into() }, provider);
        let idp = NamespacedName { namespace: "portus".into(), name: "login".into() };
        store.ai_routes.insert(
            NamespacedName { namespace: "default".into(), name: "tools".into() },
            AIRouteState {
                namespace: "default".into(),
                hostnames: vec!["mcp.example.com".into()],
                parent_refs: vec![parent],
                rules: vec![AIRouteRuleState { matches: vec![], backend_refs: vec![], provider: NamespacedName { namespace: "default".into(), name: "mcp".into() }, filters: vec![] }],
                api_keys: true,
                jwt: Some(AIJwtState { issuer: String::new(), identity_provider: Some(idp.clone()), audience: "https://mcp.example.com/mcp".into(), tenant_claim: "groups".into(), tools_claim: Some("scope".into()), tools_any: false, scopes: "openid mcp".into(), groups_claim: "groups".into(), tools_by_group: vec![] }),
                on_behalf_of: None,
                generation: 1,
            },
        );
        let issuer = |c: &CompiledConfig| c.routes.iter().find(|r| r.host == "mcp.example.com").and_then(|r| r.ai_jwt.as_ref()).map(|j| j.issuer.clone());
        let config = compile_config(&store);
        assert_eq!(issuer(&config).as_deref(), Some(""), "an IdentityProvider that does not exist names no issuer, so every token is refused");
        assert!(config.issuer_keys.is_empty());

        store.identity_providers.insert(idp.clone(), IdentityProviderState { issuer: "https://login.example.com".into(), ..Default::default() });
        store.idp_issuers.insert("https://login.example.com".into(), idp);
        keys_in(&store, &crate::reconcilers::jwt_auth_policy::idp_key_set("https://login.example.com"), "https://login.example.com", Some(r#"{"keys":[]}"#));
        let config = compile_config(&store);
        assert_eq!(issuer(&config).as_deref(), Some("https://login.example.com"));
        assert_eq!(config.issuer_keys.iter().map(|k| (k.issuer.as_str(), k.jwks_json.as_str())).collect::<Vec<_>>(), vec![("https://login.example.com", r#"{"keys":[]}"#)]);
        let slice = scope_config(&config, "default", "test-gw");
        assert_eq!(slice.issuer_keys.len(), 1, "the Gateway's data planes get the keys of the issuers its routes trust");
    }

    #[test]
    fn a_disabled_agent_of_a_trusted_identity_provider_is_denied_to_the_data_planes() {
        use crate::store::{AgentState, IdentityProviderState};
        let store = empty_store();
        let idp = NamespacedName { namespace: "portus".into(), name: "corp".into() };
        store.identity_providers.insert(idp.clone(), IdentityProviderState { issuer: "https://login.example.com".into(), ..Default::default() });
        let agent = |name: &str, enabled: bool| AgentState {
            identity_provider: idp.clone(),
            agent: portus_types::idp::Agent { id: format!("agent:apps/{name}"), ..Default::default() },
            enabled,
        };
        store.agents.insert(NamespacedName { namespace: "apps".into(), name: "on".into() }, agent("on", true));
        store.agents.insert(NamespacedName { namespace: "apps".into(), name: "off".into() }, agent("off", false));
        let other = NamespacedName { namespace: "portus".into(), name: "other".into() };
        store.identity_providers.insert(other.clone(), IdentityProviderState { issuer: "https://other.example.com".into(), ..Default::default() });
        store.agents.insert(NamespacedName { namespace: "apps".into(), name: "x".into() }, AgentState { identity_provider: other, ..agent("x", false) });
        assert_eq!(denied_agents(&store, "https://login.example.com"), vec!["agent:apps/off".to_string()]);
        assert!(denied_agents(&store, "https://elsewhere.example.com").is_empty());
    }

    #[test]
    fn an_agent_with_a_revoked_workload_certificate_carries_its_cut_off_to_the_data_planes() {
        use crate::store::{AgentState, IdentityProviderState};
        let store = empty_store();
        let idp = NamespacedName { namespace: "portus".into(), name: "corp".into() };
        store.identity_providers.insert(idp.clone(), IdentityProviderState { issuer: "https://login.example.com".into(), ..Default::default() });
        let agent = |name: &str, enabled: bool, cutoffs: &[(&str, u64)]| AgentState {
            identity_provider: idp.clone(),
            agent: portus_types::idp::Agent {
                id: format!("agent:apps/{name}"),
                revoked_before: cutoffs.iter().map(|(id, t)| (id.to_string(), *t)).collect(),
                ..Default::default()
            },
            enabled,
        };
        store.agents.insert(NamespacedName { namespace: "apps".into(), name: "expert".into() }, agent("expert", true, &[("spiffe://td/ns/apps/sa/a", 100), ("spiffe://td/ns/apps/sa/b", 200)]));
        store.agents.insert(NamespacedName { namespace: "apps".into(), name: "clean".into() }, agent("clean", true, &[]));
        store.agents.insert(NamespacedName { namespace: "apps".into(), name: "off".into() }, agent("off", false, &[("spiffe://td/ns/apps/sa/c", 300)]));
        let cut = revoked_agents(&store, "https://login.example.com");
        assert_eq!(cut.iter().map(|c| (c.subject.as_str(), c.issued_before)).collect::<Vec<_>>(), vec![("agent:apps/expert", 200)], "the latest cut-off; a disabled Agent is denied outright instead");
        assert!(revoked_agents(&store, "https://other.example.com").is_empty());
    }

    #[test]
    fn an_ai_route_compiles_to_the_credentials_its_auth_names() {
        use crate::store::AIProviderState;
        let store = empty_store();
        setup_default_gateway(&store);
        let provider = AIProviderState { namespace: "default".into(), name: "tools".into(), r#type: "mcp".into(), tls: false, host: "tools.default".into(), port: 8080, credential: None, session_affinity: false, members: Vec::new(), generation: 1 };
        store.endpoints.insert(provider.service_key(), vec![BackendEndpoint { address: "10.0.0.7".into(), port: 8080 }]);
        store.ai_providers.insert(NamespacedName { namespace: "default".into(), name: "tools".into() }, provider);
        let compiled = |auth: &str| {
            let yaml = format!("metadata: {{name: tools, namespace: default, generation: 1}}\nspec:\n  parentRefs: [{{name: test-gw}}]\n  hostnames: [mcp.example.com]\n  auth: {auth}\n  rules: [{{providerRefs: [{{name: tools}}]}}]\n");
            let route: crate::ai_types::AIRoute = serde_saphyr::from_str(&yaml).expect("parses as an AIRoute");
            let (state, _) = crate::reconcilers::ai_route::reconcile_inner(&route, &store).unwrap();
            store.ai_routes.insert(NamespacedName { namespace: "default".into(), name: "tools".into() }, state);
            let config = compile_config(&store);
            let r = config.routes.iter().find(|r| r.host == "mcp.example.com").expect("compiled").clone();
            (r.ai_api_keys, r.ai_jwt.map(|j| (j.tools_claim, j.tools_any)))
        };
        // auth.jwt alone: the route is authenticated by its JWT and accepts no key.
        assert_eq!(compiled("{jwt: {issuer: 'https://login.example.com', audience: mcp, toolsClaim: scope}}"), (false, Some(("scope".to_string(), false))));
        assert_eq!(compiled("{jwt: {issuer: 'https://login.example.com', audience: mcp, tools: Any}}"), (false, Some((String::new(), true))));
        assert_eq!(compiled("{apiKeys: {}}"), (true, None), "Portus keys only");
        assert_eq!(compiled("{apiKeys: {}, jwt: {issuer: 'https://login.example.com', audience: mcp}}"), (true, Some((String::new(), false))), "either credential; no tools claim unless named");
        assert_eq!(compiled("{none: {}}"), (false, None), "says none: open");
        // An auth.jwt that fails validation is not served open: it compiles to
        // a policy with no issuer (every token refused) and drops the keys.
        let config = |auth: &str| {
            compiled(auth);
            let c = compile_config(&store);
            c.routes.iter().find(|r| r.host == "mcp.example.com").map(|r| (r.ai_api_keys, r.ai_jwt.as_ref().map(|j| j.issuer.clone())))
        };
        for invalid in ["{jwt: {issuer: 'https://login.example.com', tools: Any, toolsClaim: scope}}", "{apiKeys: {}, jwt: {issuer: 'https://login.example.com', tools: Some}}"] {
            assert_eq!(config(invalid), Some((false, Some(String::new()))), "{invalid}");
        }
    }

    #[test]
    fn ai_routes_compile_to_body_field_header_matches_with_provider_tls_and_credential() {
        use crate::store::{AICredentialState, AIProviderState, AIRouteRuleState, AIRouteState, SecretState, ServiceKey};
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        store.secrets.insert(
            NamespacedName { namespace: "default".into(), name: "anthropic-key".into() },
            SecretState { data: [("api-key".to_string(), "sk-ant-test\n".to_string())].into_iter().collect() },
        );
        let provider = AIProviderState {
            namespace: "default".into(),
            name: "anthropic".into(),
            r#type: "anthropic".into(),
            tls: true,
            host: "api.anthropic.com".into(),
            port: 443,
            credential: Some(AICredentialState {
                source: crate::store::AICredentialSource::Secret { name: "anthropic-key".into(), key: "api-key".into() },
                header: "x-api-key".into(),
                prefix: String::new(),
            }),
            session_affinity: false,
            members: Vec::new(),
            generation: 1,
        };
        store.endpoints.insert(
            provider.service_key(),
            vec![BackendEndpoint { address: "160.79.104.10".into(), port: 443 }],
        );
        store.ai_providers.insert(NamespacedName { namespace: "default".into(), name: "anthropic".into() }, provider.clone());
        store.ai_routes.insert(
            NamespacedName { namespace: "default".into(), name: "claude".into() },
            AIRouteState {
                namespace: "default".into(),
                hostnames: vec!["llm.example.com".into()],
                parent_refs: vec![parent.clone()],
                rules: vec![AIRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/v1/messages".into(), "PathPrefix".into())),
                        headers: vec![("portus-body-model".into(), "^claude\\-".into(), "RegularExpression".into())],
                        method: None,
                        query_params: vec![],
                    }],
                    // Empty on purpose: the route reconciled before its
                    // provider existed; the compiler must still find it.
                    backend_refs: vec![],
                    provider: NamespacedName { namespace: "default".into(), name: "anthropic".into() },
                    filters: vec![crate::store::HTTPFilterState::URLRewrite { hostname: None, path: Some("/mcp".into()), path_type: Some("ReplaceFullPath".into()) }],
                }],
                api_keys: true,
                jwt: Some(crate::store::AIJwtState { issuer: "https://dex.example.com".into(), identity_provider: None, audience: "portus".into(), tenant_claim: "groups".into(), tools_claim: Some("scope".into()), tools_any: false, scopes: "openid profile email groups".into(), groups_claim: "groups".into(), tools_by_group: vec![("eng".into(), vec!["github.*".into()])] }),
                on_behalf_of: Some(crate::store::AIOnBehalfOfState { header: "x-portus-on-behalf-of".into(), trusted_keys: vec!["default/hub".into()] }),
                generation: 1,
            },
        );

        store.ai_usage_policies.insert(
            NamespacedName { namespace: "default".into(), name: "cap".into() },
            crate::store::AIUsagePolicyState {
                target: crate::store::PolicyTargetKey { group: "portus-gateway.dev".into(), kind: "AIRoute".into(), namespace: "default".into(), name: "claude".into(), section_name: None },
                limit: 1_000_000,
                unit: "TOKENS".into(),
                window: "DAILY".into(),
                per: "KEY".into(),
                fail_open: false,
                fallback_model: "claude-haiku-4-5".into(),
                overflow_limit: 100_000,
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        // A federation of two MCP servers behind one route.
        let member = |name: &str, host: &str| AIProviderState {
            namespace: "default".into(),
            name: name.into(),
            r#type: "mcp".into(),
            tls: false,
            host: host.into(),
            port: 3001,
            credential: None,
            session_affinity: true,
            members: Vec::new(),
            generation: 1,
        };
        for (name, host) in [("github", "github-mcp.tools"), ("wiki", "wiki.tools")] {
            let p = member(name, host);
            store.endpoints.insert(p.service_key(), vec![BackendEndpoint { address: "10.0.0.7".into(), port: 3001 }]);
            store.ai_providers.insert(NamespacedName { namespace: "default".into(), name: name.into() }, p);
        }
        store.ai_providers.insert(
            NamespacedName { namespace: "default".into(), name: "fed".into() },
            AIProviderState {
                r#type: "mcp-federation".into(),
                host: String::new(),
                port: 0,
                members: vec![
                    crate::store::AIFederationMember { name: "gh".into(), provider: "github".into(), path: "/mcp".into() },
                    crate::store::AIFederationMember { name: "wiki".into(), provider: "wiki".into(), path: "/".into() },
                    crate::store::AIFederationMember { name: "gone".into(), provider: "missing".into(), path: "/mcp".into() },
                ],
                ..member("fed", "")
            },
        );
        store.ai_routes.insert(
            NamespacedName { namespace: "default".into(), name: "tools".into() },
            AIRouteState {
                namespace: "default".into(),
                hostnames: vec!["mcp.example.com".into()],
                parent_refs: vec![parent.clone()],
                rules: vec![AIRouteRuleState {
                    matches: vec![HTTPRouteMatchState { path: Some(("/".into(), "Prefix".into())), headers: vec![], method: None, query_params: vec![] }],
                    backend_refs: vec![],
                    provider: NamespacedName { namespace: "default".into(), name: "fed".into() },
                    filters: vec![],
                }],
                api_keys: true,
                jwt: None,
                on_behalf_of: None,
                generation: 1,
            },
        );

        // Ordinary policies target the AIRoute by its own kind and name.
        use crate::store::{PolicyTargetKey, TrafficPolicyState, TrafficRateLimitState, TrafficTimeoutsState};
        store.traffic_policies.insert(
            NamespacedName { namespace: "default".into(), name: "slow-llm".into() },
            TrafficPolicyState {
                timeouts: Some(TrafficTimeoutsState { request_ms: 600_000, ..Default::default() }),
                rate_limit: Some(TrafficRateLimitState { requests_per_second: 5, per_client: true }),
                ..TrafficPolicyState::on(vec![PolicyTargetKey::of("AIRoute", "default", "claude")], 100)
            },
        );
        // An HTTPRoute policy with the same name must not leak onto the AIRoute.
        store.traffic_policies.insert(
            NamespacedName { namespace: "default".into(), name: "other".into() },
            TrafficPolicyState {
                rate_limit: Some(TrafficRateLimitState { requests_per_second: 99, per_client: false }),
                ..TrafficPolicyState::on(vec![PolicyTargetKey::of("HTTPRoute", "default", "claude")], 100)
            },
        );

        let config = compile_config(&store);
        // The provider route carries a header map (host, credential): two
        // compiles of the same store must give one fingerprint, or every
        // unrelated recompile re-sends and re-applies the config.
        let fingerprint = config_fingerprint(&config);
        for _ in 0..20 {
            assert_eq!(config_fingerprint(&compile_config(&store)), fingerprint, "compiling the same store again changed the fingerprint");
        }
        assert_eq!(config.routes.len(), 2, "the LLM route and the federation route");
        let route = config.routes.iter().find(|r| r.host == "llm.example.com").expect("llm route");
        assert!(route.ai_api_keys);
        assert_eq!(route.ai_jwt.as_ref().map(|j| (j.issuer.as_str(), j.audience.as_str(), j.tenant_claim.as_str(), j.tools_claim.as_str())), Some(("https://dex.example.com", "portus", "groups", "scope")));
        assert_eq!(route.ai_jwt.as_ref().map(|j| (j.groups_claim.as_str(), j.tools_by_group.iter().map(|g| (g.group.as_str(), g.tools.clone())).collect::<Vec<_>>())), Some(("groups", vec![("eng", vec!["github.*".to_string()])])));
        assert_eq!(
            config.issuer_keys.iter().map(|k| (k.key_set.as_str(), k.jwks_json.as_str())).collect::<Vec<_>>(),
            vec![("default https://dex.example.com ", "")],
            "the controller brings the issuer's keys, held for the route's namespace (none fetched here)"
        );
        assert_eq!(route.ai_jwt.as_ref().unwrap().key_set, "default https://dex.example.com ");
        assert_eq!(route.request_timeout_ms, 600_000, "a TrafficPolicy targeting the AIRoute applies");
        assert_eq!(route.rate_limit.as_ref().map(|r| (r.requests_per_second, r.per_client)), Some((5, true)), "its rate limit applies, the HTTPRoute policy's does not");
        let budget = route.ai_budget.as_ref().expect("budget attached");
        assert_eq!((budget.fallback_model.as_str(), budget.overflow_limit), ("claude-haiku-4-5", 100_000), "the fallback reaches the route");
        assert_eq!((budget.policy.as_str(), budget.limit, budget.unit.as_str(), budget.window.as_str(), budget.per.as_str(), budget.fail_open), ("default/cap", 1_000_000, "TOKENS", "DAILY", "KEY", false));
        assert_eq!(route.host, "llm.example.com");
        assert_eq!(route.service_name, "aiprovider/default/anthropic");
        assert_eq!(route.port, 443);
        assert_eq!(route.header_matches.len(), 1);
        assert_eq!((route.header_matches[0].name.as_str(), route.header_matches[0].match_type.as_str()), ("portus-body-model", "RegularExpression"));
        let set = &route.request_headers.as_ref().unwrap().set;
        assert_eq!(set.get("host").map(String::as_str), Some("api.anthropic.com"));
        assert_eq!(set.get("x-api-key").map(String::as_str), Some("sk-ant-test"), "credential trimmed, no prefix for anthropic");
        let tls = route.upstream_tls.as_ref().unwrap();
        assert!(tls.enabled && tls.verify_cert);
        assert_eq!(tls.sni, "api.anthropic.com");
        assert_eq!((route.ai_dialect.as_str(), route.ai_provider.as_str()), ("anthropic", "anthropic"));
        assert_eq!(route.ai_on_behalf_of.as_ref().map(|o| (o.header.as_str(), o.trusted_keys.clone())), Some(("x-portus-on-behalf-of", vec!["default/hub".to_string()])));
        assert_eq!(route.ai_federation, "", "a plain provider is no federation");

        // The federation: one entry, the resolved members only, member Services pooled.
        assert_eq!(config.mcp_federations.len(), 1);
        let fed = &config.mcp_federations[0];
        assert_eq!(fed.name, "default/fed");
        assert_eq!(fed.members.iter().map(|m| (m.name.as_str(), m.service_name.as_str(), m.port, m.tls, m.host.as_str(), m.path.as_str())).collect::<Vec<_>>(), vec![
            ("gh", "aiprovider/default/github", 3001, false, "github-mcp.tools", "/mcp"),
            ("wiki", "aiprovider/default/wiki", 3001, false, "wiki.tools", "/"),
        ]);
        assert_eq!(fed.members[0].headers.get("host").map(String::as_str), Some("github-mcp.tools"));
        assert!(config.backends.iter().any(|b| b.service_name == "aiprovider/default/github" && b.port == 3001 && !b.endpoints.is_empty()), "member Services get pools");
        let fed_route = config.routes.iter().find(|r| r.host == "mcp.example.com").expect("federation route");
        assert_eq!((fed_route.ai_dialect.as_str(), fed_route.ai_provider.as_str(), fed_route.ai_federation.as_str()), ("mcp", "fed", "default/fed"));
        assert!(fed_route.request_headers.as_ref().is_none_or(|h| !h.set.contains_key("host")), "a federation sets no Host of its own");
        assert_eq!(route.url_rewrite.as_ref().map(|r| (r.path.as_str(), r.path_type.as_str())), Some(("/mcp", "ReplaceFullPath")), "the rule's urlRewrite reaches the RouteConfig");
        let group = config.backends.iter().find(|b| b.service_name == "aiprovider/default/anthropic").expect("provider backend group");
        assert_eq!(group.port, 443);
        assert_eq!(group.endpoints.len(), 1);
        assert_eq!(group.endpoints[0].address, "160.79.104.10");
        let _ = ServiceKey { namespace: String::new(), name: String::new(), port: 0 };
    }

    #[test]
    fn a_minted_credential_sets_the_header_when_held_and_fails_closed_when_not() {
        use crate::store::{AICredentialSource, AICredentialState, AIFederationMember, AIProviderState, AIRouteRuleState, AIRouteState, MintedToken, OAuth2Settings};
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let settings = OAuth2Settings {
            token_url: Some("https://dex.example.com/token".into()),
            issuer: None,
            secret_name: "tools-client".into(),
            id_key: "client_id".into(),
            secret_key: "client_secret".into(),
            post: false,
            scopes: Vec::new(),
            audience: None,
            resource: None,
        };
        let tools = AIProviderState {
            namespace: "default".into(),
            name: "tools".into(),
            r#type: "mcp".into(),
            tls: true,
            host: "tools.example.com".into(),
            port: 443,
            credential: Some(AICredentialState { source: AICredentialSource::OAuth2(settings), header: "authorization".into(), prefix: "Bearer ".into() }),
            session_affinity: true,
            members: Vec::new(),
            generation: 1,
        };
        store.endpoints.insert(tools.service_key(), vec![BackendEndpoint { address: "10.0.0.9".into(), port: 443 }]);
        let key = NamespacedName { namespace: "default".into(), name: "tools".into() };
        store.ai_providers.insert(key.clone(), tools.clone());
        store.ai_providers.insert(
            NamespacedName { namespace: "default".into(), name: "fed".into() },
            AIProviderState {
                name: "fed".into(),
                r#type: "mcp-federation".into(),
                host: String::new(),
                port: 0,
                credential: None,
                members: vec![AIFederationMember { name: "q".into(), provider: "tools".into(), path: "/mcp/".into() }],
                ..tools.clone()
            },
        );
        for (name, host, provider) in [("direct", "tools.mcp.example.com", "tools"), ("tools", "tools.example.com", "fed")] {
            store.ai_routes.insert(
                NamespacedName { namespace: "default".into(), name: name.into() },
                AIRouteState {
                    namespace: "default".into(),
                    hostnames: vec![host.into()],
                    parent_refs: vec![parent.clone()],
                    rules: vec![AIRouteRuleState {
                        matches: vec![HTTPRouteMatchState { path: Some(("/".into(), "Prefix".into())), headers: vec![], method: None, query_params: vec![] }],
                        backend_refs: vec![],
                        provider: NamespacedName { namespace: "default".into(), name: provider.into() },
                        filters: vec![],
                    }],
                    api_keys: false,
                    jwt: None,
                    on_behalf_of: None,
                    generation: 1,
                },
            );
        }

        // No token yet: no credential header, and the route and member say why.
        store.ai_credential_status.insert(key.clone(), crate::ai_types::AICredentialStatus { last_error: Some("invalid_client (HTTP 401)".into()), ..Default::default() });
        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.host == "tools.mcp.example.com").expect("direct route");
        let set = &route.request_headers.as_ref().unwrap().set;
        assert_eq!(set.get("authorization"), None, "never a stale or empty credential");
        assert_eq!(set.get("host").map(String::as_str), Some("tools.example.com"));
        assert_eq!(route.ai_upstream_unavailable, "AIProvider default/tools has no valid upstream credential: invalid_client (HTTP 401)");
        assert_eq!(route.ai_upstream_client, "");
        let member = &config.mcp_federations[0].members[0];
        assert_eq!((member.headers.get("authorization"), member.unavailable.as_str()), (None, route.ai_upstream_unavailable.as_str()));
        let fed_route = config.routes.iter().find(|r| r.host == "tools.example.com").expect("federation route");
        assert_eq!(fed_route.ai_upstream_unavailable, "", "the federation itself stays up; its member fails");

        // Minted: the header carries the token, the route names the client.
        store.ai_provider_tokens.insert(key.clone(), MintedToken { value: "eyJ.tok.sig".into(), client_id: "svc-tools".into(), expires_at: u64::MAX });
        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.host == "tools.mcp.example.com").unwrap();
        assert_eq!(route.request_headers.as_ref().unwrap().set.get("authorization").map(String::as_str), Some("Bearer eyJ.tok.sig"));
        assert_eq!((route.ai_upstream_unavailable.as_str(), route.ai_upstream_client.as_str()), ("", "svc-tools"));
        let member = &config.mcp_federations[0].members[0];
        assert_eq!((member.headers.get("authorization").map(String::as_str), member.unavailable.as_str()), (Some("Bearer eyJ.tok.sig"), ""));

        // A new token is a new config.
        store.ai_provider_tokens.insert(key, MintedToken { value: "eyJ.tok2.sig".into(), client_id: "svc-tools".into(), expires_at: u64::MAX });
        let again = compile_config(&store);
        assert_ne!(config_fingerprint(&config), config_fingerprint(&again), "a refreshed token changes the fingerprint, so it is pushed");
    }

    #[test]
    fn test_compile_http_route_with_header_matches() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "header-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![("X-Version".to_string(), "v2".to_string(), "Exact".to_string())],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "v2-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.header_matches.len(), 1);
        assert_eq!(route.header_matches[0].name, "X-Version");
        assert_eq!(route.header_matches[0].value, "v2");
        assert_eq!(route.header_matches[0].match_type, "Exact");
    }

    #[test]
    fn test_compile_http_route_with_redirect() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "redirect-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["old.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: Some("https".to_string()),
                        hostname: Some("new.example.com".to_string()),
                        port: Some(443),
                        path: None,
                        path_type: None,
                        status_code: 301,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "placeholder".to_string(),
                        port: 80,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        let redir = route.redirect.as_ref().unwrap();
        assert_eq!(redir.scheme, "https");
        assert_eq!(redir.hostname, "new.example.com");
        assert_eq!(redir.port, 443);
        assert_eq!(redir.status_code, 301);
    }

    #[test]
    fn test_compile_http_route_with_url_rewrite() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "rewrite-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/old".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::URLRewrite {
                        hostname: Some("internal.svc".to_string()),
                        path: Some("/new".to_string()),
                        path_type: Some("ReplaceFullPath".to_string()),
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        let rewrite = route.url_rewrite.as_ref().unwrap();
        assert_eq!(rewrite.hostname, "internal.svc");
        assert_eq!(rewrite.path, "/new");
        assert_eq!(rewrite.path_type, "ReplaceFullPath");
    }

    #[test]
    fn test_compile_http_route_with_request_header_modifier() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "header-mod-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestHeaderModifier {
                        add: vec![("X-Added".to_string(), "yes".to_string())],
                        set: vec![("X-Set".to_string(), "val".to_string())],
                        remove: vec!["X-Remove".to_string()],
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        let req_headers = route.request_headers.as_ref().unwrap();
        assert!(req_headers.add.contains_key("X-Added"));
        assert!(req_headers.set.contains_key("X-Set"));
        assert!(req_headers.remove.contains(&"X-Remove".to_string()));
    }

    #[test]
    fn test_compile_grpc_route() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-route".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["grpc.example.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some("mypackage.MyService".to_string()),
                        method: Some("DoThing".to_string()),
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-backend".to_string(),
                        port: 50051,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.protocol, "GRPC");
        assert_eq!(route.host, "grpc.example.com");
        assert_eq!(route.service_name, "default/grpc-backend");
        assert_eq!(route.port, 50051);
        let gm = route.grpc_match.as_ref().unwrap();
        assert_eq!(gm.service, "mypackage.MyService");
        assert_eq!(gm.method, "DoThing");
        assert_eq!(gm.match_type, "Exact");
        // Path derived from gRPC service/method
        assert_eq!(route.paths[0].path, "/mypackage.MyService/DoThing");
    }

    #[test]
    fn test_compile_listeners_from_gateways() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            key,
            GatewayState {
                name: "my-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![
                    ListenerState {
                        filters: Vec::new(),
                        name: "http".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("example.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                    },
                    ListenerState {
                        filters: Vec::new(),
                        name: "https".to_string(),
                        port: 443,
                        protocol: "HTTPS".to_string(),
                        hostname: None,
                        accepted: false, // not accepted - should be excluded
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.listeners.len(), 1);
        assert_eq!(config.listeners[0].name, "http");
        assert_eq!(config.listeners[0].port, 80);
        assert_eq!(config.listeners[0].protocol, "HTTP");
        assert_eq!(config.listeners[0].hostname, "example.com");
    }

    #[test]
    fn test_compile_backend_groups_from_endpoints() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "ep-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "my-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Add endpoints for the backend
        let svc_key = ServiceKey {
            namespace: "default".to_string(),
            name: "my-svc".to_string(),
            port: 8080,
        };
        store.endpoints.insert(
            svc_key,
            vec![
                BackendEndpoint {
                    address: "10.0.0.1".to_string(),
                    port: 8080,
                },
                BackendEndpoint {
                    address: "10.0.0.2".to_string(),
                    port: 8080,
                },
            ],
        );

        let config = compile_config(&store);
        assert_eq!(config.backends.len(), 1);
        assert_eq!(config.backends[0].service_name, "default/my-svc");
        assert_eq!(config.backends[0].port, 8080);
        assert_eq!(config.backends[0].endpoints.len(), 2);
    }

    // --- Phase 8: Mirror backend tests ---

    #[test]
    #[allow(deprecated)]
    fn test_compile_http_route_with_mirror_backend() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "mirror-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestMirror {
                        backend_namespace: "default".to_string(),
                        backend_name: "mirror-svc".to_string(),
                        backend_port: 9090,
                        percent: 0,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "primary-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        // Backward compat: mirror_backend (singular) is populated from first mirror
        let mb = route.mirror_backend.as_ref().expect("should have mirror_backend");
        assert_eq!(mb.service_name, "default/mirror-svc");
        assert_eq!(mb.port, 9090);
        // New field: mirror_backends (plural) contains all mirrors
        assert_eq!(route.mirror_backends.len(), 1);
        assert_eq!(route.mirror_backends[0].service_name, "default/mirror-svc");
        assert_eq!(route.mirror_backends[0].port, 9090);
        assert_eq!(route.mirror_backends[0].percent, 0);
    }

    #[test]
    fn test_compile_http_route_with_multiple_mirrors() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "multi-mirror-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/multi-mirror".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![
                        HTTPFilterState::RequestMirror {
                            backend_namespace: "default".to_string(),
                            backend_name: "mirror-svc-v2".to_string(),
                            backend_port: 8080,
                            percent: 0,
                        },
                        HTTPFilterState::RequestMirror {
                            backend_namespace: "default".to_string(),
                            backend_name: "mirror-svc-v3".to_string(),
                            backend_port: 8080,
                            percent: 0,
                        },
                    ],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "primary-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.mirror_backends.len(), 2);
        assert_eq!(route.mirror_backends[0].service_name, "default/mirror-svc-v2");
        assert_eq!(route.mirror_backends[1].service_name, "default/mirror-svc-v3");
    }

    #[test]
    fn test_compile_http_route_with_percentage_mirror() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "pct-mirror-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/percent-mirror".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestMirror {
                        backend_namespace: "default".to_string(),
                        backend_name: "mirror-svc".to_string(),
                        backend_port: 8080,
                        percent: 20,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "primary-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.mirror_backends.len(), 1);
        assert_eq!(route.mirror_backends[0].service_name, "default/mirror-svc");
        assert_eq!(route.mirror_backends[0].percent, 20);
    }

    // --- Phase 8: Weighted backends tests ---

    #[test]
    fn test_compile_http_route_with_weighted_backends() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "weighted-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "svc-a".to_string(),
                            port: 8080,
                            weight: 80,
                            filters: vec![],
                        },
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "svc-b".to_string(),
                            port: 8080,
                            weight: 20,
                            filters: vec![],
                        },
                    ],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        // Multiple weighted backends should produce a single RouteConfig
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.service_name, "default/svc-a"); // primary backend
        assert_eq!(route.weighted_backends.len(), 2);
        assert_eq!(route.weighted_backends[0].service_name, "default/svc-a");
        assert_eq!(route.weighted_backends[0].weight, 80);
        assert_eq!(route.weighted_backends[1].service_name, "default/svc-b");
        assert_eq!(route.weighted_backends[1].weight, 20);
    }

    // --- Phase 8: Timeout tests ---

    #[test]
    fn test_compile_http_route_with_request_timeout() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "timeout-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: Some(5000),
                    backend_request_timeout_ms: Some(3000),
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.request_timeout_ms, 5000);
        assert_eq!(route.backend_request_timeout_ms, 3000);
    }

    // --- Phase 8: RegularExpression header match tests ---

    #[test]
    fn test_compile_http_route_with_regex_header_match() {
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "regex-header-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![(
                            "X-Version".to_string(),
                            "v[0-9]+".to_string(),
                            "RegularExpression".to_string(),
                        )],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.header_matches.len(), 1);
        assert_eq!(route.header_matches[0].name, "X-Version");
        assert_eq!(route.header_matches[0].value, "v[0-9]+");
        assert_eq!(route.header_matches[0].match_type, "RegularExpression");
    }

    // --- Phase 8: TLS passthrough route tests ---

    /// Helper: add a TLS Passthrough gateway with a single listener
    fn setup_tls_gateway(store: &ConfigStore, ns: &str, name: &str, listener_name: &str, hostname: Option<&str>) {
        setup_gateway_with_listeners(store, ns, name, vec![ListenerState {
            filters: Vec::new(),
            name: listener_name.to_string(),
            port: 443,
            protocol: "TLS".to_string(),
            hostname: hostname.map(|s| s.to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: Some("Passthrough".to_string()),
        }]);
    }

    #[test]
    fn test_compile_tls_passthrough_route() {
        let store = empty_store();
        setup_tls_gateway(&store, "default", "my-gw", "tls-listener", None);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["secure.example.com".to_string(), "api.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "my-gw".to_string(),
                    section_name: Some("tls-listener".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tls-backend".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        let mut hostnames = tls.sni_hostnames.clone();
        hostnames.sort();
        assert_eq!(hostnames, vec!["api.example.com", "secure.example.com"]);
        assert_eq!(tls.backend_service, "default/tls-backend");
        assert_eq!(tls.backend_port, 8443);
        assert_eq!(tls.listener_name, "tls-listener");
        // Backend should be in backend groups
        assert!(config.backends.iter().any(|b| b.service_name == "default/tls-backend" && b.port == 8443));
    }

    /// Gateway API v1.7 BackendTLSPolicyTLSRouteTerminate: a BackendTLSPolicy
    /// (sectionName = the Service port name) on a backend that only a TLSRoute
    /// references reaches that backend's BackendGroup; the dataplane decides
    /// from the route's mode whether to re-encrypt.
    #[test]
    fn test_compile_backend_tls_policy_on_a_tls_route_backend() {
        let store = empty_store();
        setup_tls_gateway(&store, "default", "my-gw", "tls-listener", None);
        store.tls_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "tls-route".to_string() },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["tls.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "my-gw".to_string(),
                    section_name: Some("tls-listener".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "btls-backend".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );
        store.service_port_names.insert(
            ServiceKey { namespace: "default".to_string(), name: "btls-backend".to_string(), port: 8443 },
            "btls".to_string(),
        );
        let policy = |section: &str| crate::store::BackendTLSPolicyState {
            target: PolicyTargetKey {
                group: String::new(),
                kind: "Service".to_string(),
                namespace: "default".to_string(),
                name: "btls-backend".to_string(),
                section_name: Some(section.to_string()),
            },
            ca_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----".to_string(),
            ca_refs: vec![],
            hostname: "abc.example.com".to_string(),
            subject_alt_names: vec![],
            generation: 1,
            creation_timestamp: None,
            accepted: true,
        };
        store.backend_tls_policies.insert(NamespacedName { namespace: "default".to_string(), name: "btls".to_string() }, policy("btls"));

        let config = compile_config(&store);
        let group = config.backends.iter().find(|b| b.service_name == "default/btls-backend" && b.port == 8443).expect("backend group");
        assert_eq!(group.backend_tls.as_ref().map(|t| t.hostname.as_str()), Some("abc.example.com"));

        // A policy for another port name does not apply.
        store.backend_tls_policies.insert(NamespacedName { namespace: "default".to_string(), name: "btls".to_string() }, policy("other"));
        let config = compile_config(&store);
        let group = config.backends.iter().find(|b| b.service_name == "default/btls-backend").expect("backend group");
        assert!(group.backend_tls.is_none());
    }

    fn route_to_svc(store: &ConfigStore) {
        let parent = setup_default_gateway(store);
        store.http_routes.insert(
            NamespacedName { namespace: "default".into(), name: "r".into() },
            make_http_route("default", vec!["a.example.com"], vec![parent], "/", "svc"),
        );
    }

    fn svc_endpoints(config: &CompiledConfig) -> Option<Vec<u32>> {
        config.backends.iter().find(|b| b.service_name == "default/svc").map(|b| b.endpoints.iter().map(|e| e.port).collect())
    }

    /// (b) A BackendTLSPolicy whose CA data was dropped (empty PEM) denies its
    /// backend instead of reaching it without the CA.
    #[test]
    fn a_backend_tls_policy_without_its_ca_denies_the_backend() {
        let store = empty_store();
        route_to_svc(&store);
        store.endpoints.insert(
            ServiceKey { namespace: "default".into(), name: "svc".into(), port: 8080 },
            vec![BackendEndpoint { address: "10.0.0.1".into(), port: 8080 }],
        );
        let policy = |pem: &str| crate::store::BackendTLSPolicyState {
            target: PolicyTargetKey { group: String::new(), kind: "Service".into(), namespace: "default".into(), name: "svc".into(), section_name: None },
            ca_cert_pem: pem.into(),
            ca_refs: vec!["ca".into()],
            hostname: "svc".into(),
            subject_alt_names: vec![],
            generation: 1,
            creation_timestamp: None,
            accepted: true,
        };
        let name = NamespacedName { namespace: "default".into(), name: "btls".into() };
        store.backend_tls_policies.insert(name.clone(), policy("PEM"));
        assert_eq!(svc_endpoints(&compile_config(&store)), Some(vec![8080]));
        store.backend_tls_policies.insert(name, policy(""));
        assert_eq!(svc_endpoints(&compile_config(&store)), Some(vec![]), "denied until the CA is fetched again");
    }

    /// A BackendTLSPolicy that is not accepted because its CA does not
    /// resolve (deleted, wrong kind) denies the backend: no plaintext to a
    /// backend that asked for TLS. A conflict loser (a valid CA) does not.
    #[test]
    fn a_backend_tls_policy_rejected_for_its_ca_denies_the_backend() {
        let store = empty_store();
        route_to_svc(&store);
        store.endpoints.insert(
            ServiceKey { namespace: "default".into(), name: "svc".into(), port: 8080 },
            vec![BackendEndpoint { address: "10.0.0.1".into(), port: 8080 }],
        );
        let policy = |pem: &str, accepted: bool, section: Option<&str>| crate::store::BackendTLSPolicyState {
            target: PolicyTargetKey { group: String::new(), kind: "Service".into(), namespace: "default".into(), name: "svc".into(), section_name: section.map(Into::into) },
            ca_cert_pem: pem.into(),
            ca_refs: vec!["ca".into()],
            hostname: "svc".into(),
            subject_alt_names: vec![],
            generation: 1,
            creation_timestamp: None,
            accepted,
        };
        let cases = [
            ("CA unresolved, not accepted", policy("", false, None), Some(vec![])),
            ("conflict loser with a valid CA", policy("PEM", false, None), Some(vec![8080])),
            ("unresolved, for another port name", policy("", false, Some("other")), Some(vec![8080])),
        ];
        for (case, state, expected) in cases {
            store.backend_tls_policies.clear();
            store.backend_tls_policies.insert(NamespacedName { namespace: "default".into(), name: "btls".into() }, state);
            assert_eq!(svc_endpoints(&compile_config(&store)), expected, "{case}");
        }
    }

    /// A route that names a Service before the Service exists compiles once
    /// it appears: the compiled config already has the backend, so the
    /// Service and its endpoints wake the compiler.
    #[test]
    fn a_route_naming_a_service_before_it_exists_compiles_once_it_appears() {
        use k8s_openapi::api::core::v1::{Service, ServicePort, ServiceSpec};
        use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
        let store = empty_store();
        route_to_svc(&store);
        let config = compile_config(&store);
        assert_eq!(svc_endpoints(&config), Some(vec![]), "no Service yet");
        *store.compiled_services.write().expect("lock") = compiled_services(&config);
        store.take_dirty();

        let service = Service {
            metadata: kube::api::ObjectMeta { name: Some("svc".into()), namespace: Some("default".into()), ..Default::default() },
            spec: Some(ServiceSpec {
                ports: Some(vec![ServicePort { port: 8080, target_port: Some(IntOrString::Int(9090)), ..Default::default() }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        crate::reconcilers::service::reconcile_service_inner(&service, &store).expect("reconcile");
        assert!(store.take_dirty(), "the Service's arrival compiles");
        assert!(store.endpoints_matter(&NamespacedName { namespace: "default".into(), name: "svc".into() }), "its endpoints will too");
        store.endpoints.insert(
            ServiceKey { namespace: "default".into(), name: "svc".into(), port: 9090 },
            vec![BackendEndpoint { address: "10.0.0.1".into(), port: 9090 }],
        );
        assert_eq!(svc_endpoints(&compile_config(&store)), Some(vec![9090]));
    }

    #[test]
    fn test_compile_tls_passthrough_route_no_backends_still_registers_sni() {
        // When a TLSRoute is accepted but has no valid backends (e.g., InvalidKind,
        // BackendNotFound), the SNI hostnames should still be registered in the
        // passthrough map so the SNI mux rejects the connection instead of
        // forwarding to the HTTPS service (which would complete a TLS handshake).
        let store = empty_store();
        setup_tls_gateway(&store, "default", "my-gw", "tls-listener", None);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-no-backend".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "my-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: false,
                    reject_reason: None,
                }],
                backend_refs: vec![], // No valid backends
                generation: 1,
                resolved_reason: "InvalidKind".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(
            config.tls_passthrough_routes.len(),
            1,
            "accepted route with no backends should still register SNI"
        );
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(tls.sni_hostnames, vec!["example.com"]);
        assert!(tls.backend_service.is_empty(), "backend_service should be empty");
        assert_eq!(tls.backend_port, 0);
    }

    #[test]
    fn test_compile_tls_passthrough_route_not_accepted_not_registered() {
        // When a TLSRoute is NOT accepted, it should NOT register SNI hostnames.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-rejected".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["rejected.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "my-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: false,
                    resolved_refs: false,
                    reject_reason: Some("NotAllowedByListeners".to_string()),
                }],
                backend_refs: vec![],
                generation: 1,
                resolved_reason: "BackendNotFound".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(
            config.tls_passthrough_routes.len(),
            0,
            "rejected route should NOT register SNI"
        );
    }

    #[test]
    fn test_compile_tcp_proxy_route() {
        let store = empty_store();

        // Need a gateway for listener port lookup
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "my-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "tcp-db".to_string(),
                    port: 5432,
                    protocol: "TCP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "All".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tcp-route".to_string(),
        };
        store.tcp_routes.insert(
            key,
            L4RouteState {
                namespace: "default".to_string(),
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "my-gw".to_string(),
                    section_name: Some("tcp-db".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "postgres-svc".to_string(),
                    port: 5432,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_refs_reason: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tcp_proxy_routes.len(), 1);
        let tcp = &config.tcp_proxy_routes[0];
        assert_eq!(tcp.backend_service, "default/postgres-svc");
        assert_eq!(tcp.backend_port, 5432);
        assert_eq!(tcp.listener_name, "tcp-db");
        assert_eq!(tcp.listener_port, 5432);
        assert_eq!(tcp.backends.len(), 1);
        assert_eq!(tcp.backends[0].weight, 1);
        // Backend should be in backend groups
        assert!(config.backends.iter().any(|b| b.service_name == "default/postgres-svc" && b.port == 5432));
    }

    /// Helper for the TCP conformance-shaped tests below.
    fn tcp_gateway(store: &ConfigStore, name: &str, listeners: &[(&str, u16)]) {
        l4_gateway(store, name, "TCP", listeners);
    }

    /// A Gateway whose listeners all speak `protocol` ("TCP" or "UDP").
    fn l4_gateway(store: &ConfigStore, name: &str, protocol: &str, listeners: &[(&str, u16)]) {
        store.gateways.insert(
            NamespacedName { namespace: "default".into(), name: name.into() },
            GatewayState {
                name: name.into(),
                namespace: "default".into(),
                listeners: listeners
                    .iter()
                    .map(|(ln, port)| ListenerState {
                        filters: Vec::new(),
                        name: (*ln).into(),
                        port: *port,
                        protocol: protocol.into(),
                        hostname: None,
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState { namespaces_from: "Same".into(), namespace_selector: None, kinds: None },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                    })
                    .collect(),
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
    }

    fn tcp_route(
        store: &ConfigStore,
        name: &str,
        gw: &str,
        section: Option<&str>,
        port: Option<u16>,
        backends: &[(&str, u16, u32)],
        created_secs: Option<i64>,
    ) {
        l4_route(&store.tcp_routes, name, gw, section, port, backends, created_secs);
    }

    fn l4_route(
        routes: &dashmap::DashMap<NamespacedName, L4RouteState>,
        name: &str,
        gw: &str,
        section: Option<&str>,
        port: Option<u16>,
        backends: &[(&str, u16, u32)],
        created_secs: Option<i64>,
    ) {
        routes.insert(
            NamespacedName { namespace: "default".into(), name: name.into() },
            L4RouteState {
                namespace: "default".into(),
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".into(),
                    gateway_name: gw.into(),
                    section_name: section.map(Into::into),
                    port,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: backends
                    .iter()
                    .map(|(svc, p, w)| BackendRefState {
                        namespace: "default".into(),
                        name: (*svc).into(),
                        port: *p,
                        weight: *w,
                        filters: vec![],
                    })
                    .collect(),
                generation: 1,
                creation_timestamp: created_secs.map(|s| {
                    Time(k8s_openapi::jiff::Timestamp::from_second(s).expect("valid timestamp"))
                }),
                resolved_refs_reason: None,
            },
        );
    }

    #[test]
    fn test_compile_tcp_weighted_backends_all_emitted() {
        // tcproute-weighted-routing: 70 / 30 / 0
        let store = empty_store();
        tcp_gateway(&store, "tcp-weighted-gateway", &[("tcp", 9300)]);
        tcp_route(&store, "tcp-weighted-route", "tcp-weighted-gateway", Some("tcp"), None,
            &[("tcp-backend-v1", 3000, 70), ("tcp-backend-v2", 3000, 30), ("tcp-backend-v3", 3000, 0)], Some(1));
        let config = compile_config(&store);
        assert_eq!(config.tcp_proxy_routes.len(), 1);
        let r = &config.tcp_proxy_routes[0];
        assert_eq!(r.listener_port, 9300);
        let weights: Vec<(String, u32)> = r.backends.iter().map(|b| (b.service_name.clone(), b.weight)).collect();
        assert_eq!(weights, vec![("default/tcp-backend-v1".into(), 70), ("default/tcp-backend-v2".into(), 30), ("default/tcp-backend-v3".into(), 0)]);
        for svc in ["default/tcp-backend-v1", "default/tcp-backend-v2", "default/tcp-backend-v3"] {
            assert!(config.backends.iter().any(|b| b.service_name == svc && b.port == 3000), "{svc} backend group missing");
        }
    }

    #[test]
    fn test_compile_tcp_parentref_by_port_section_and_both() {
        // tcproute-parentref-port-and-section-name
        let store = empty_store();
        tcp_gateway(&store, "gw", &[("one", 9300), ("two", 9301), ("three", 9302)]);
        tcp_route(&store, "by-port", "gw", None, Some(9300), &[("tcp-echo-one", 3000, 1)], Some(1));
        tcp_route(&store, "by-section", "gw", Some("two"), None, &[("tcp-echo-two", 3000, 1)], Some(2));
        tcp_route(&store, "by-both", "gw", Some("three"), Some(9302), &[("tcp-echo-three", 3000, 1)], Some(3));
        let config = compile_config(&store);
        let mut got: Vec<(u32, String, String)> = config.tcp_proxy_routes.iter()
            .map(|r| (r.listener_port, r.listener_name.clone(), r.backend_service.clone())).collect();
        got.sort();
        assert_eq!(got, vec![
            (9300, "one".into(), "default/tcp-echo-one".into()),
            (9301, "two".into(), "default/tcp-echo-two".into()),
            (9302, "three".into(), "default/tcp-echo-three".into()),
        ]);
    }

    #[test]
    fn test_compile_tcp_bare_parentref_attaches_to_every_tcp_listener() {
        // tcproute-parentref-attach-all: four TCP listeners, one route, no section/port
        let store = empty_store();
        tcp_gateway(&store, "gw", &[("one", 9310), ("two", 9311), ("three", 9312), ("four", 9313)]);
        tcp_route(&store, "attach-all", "gw", None, None, &[("tcp-echo-attach-all", 3000, 1)], Some(1));
        let config = compile_config(&store);
        let mut ports: Vec<u32> = config.tcp_proxy_routes.iter().map(|r| r.listener_port).collect();
        ports.sort();
        assert_eq!(ports, vec![9310, 9311, 9312, 9313]);
        assert!(config.tcp_proxy_routes.iter().all(|r| r.backend_service == "default/tcp-echo-attach-all"));
    }

    #[test]
    fn test_compile_tcp_conflict_oldest_route_wins() {
        // tcproute-multiple-routes-attachment: both Accepted, only the oldest programmed
        let store = empty_store();
        tcp_gateway(&store, "gw", &[("tcp", 9310)]);
        tcp_route(&store, "tcproute-attach-newer", "gw", Some("tcp"), None, &[("tcp-attach-backend-2", 3000, 1)], Some(200));
        tcp_route(&store, "tcproute-attach-older", "gw", Some("tcp"), None, &[("tcp-attach-backend-1", 3000, 1)], Some(100));
        let config = compile_config(&store);
        assert_eq!(config.tcp_proxy_routes.len(), 1, "one programmed route per listener");
        assert_eq!(config.tcp_proxy_routes[0].backend_service, "default/tcp-attach-backend-1");
        // Both backends are still resolved into backend groups.
        assert!(config.backends.iter().any(|b| b.service_name == "default/tcp-attach-backend-2"));
    }

    #[test]
    fn test_compile_tcp_conflict_tie_breaks_by_name_and_missing_timestamp_loses() {
        let store = empty_store();
        tcp_gateway(&store, "gw", &[("tcp", 9310)]);
        tcp_route(&store, "b-route", "gw", Some("tcp"), None, &[("svc-b", 3000, 1)], Some(100));
        tcp_route(&store, "a-route", "gw", Some("tcp"), None, &[("svc-a", 3000, 1)], Some(100));
        tcp_route(&store, "no-ts", "gw", Some("tcp"), None, &[("svc-none", 3000, 1)], None);
        let config = compile_config(&store);
        assert_eq!(config.tcp_proxy_routes.len(), 1);
        assert_eq!(config.tcp_proxy_routes[0].backend_service, "default/svc-a");
    }

    #[test]
    fn test_compile_empty_tls_tcp_routes() {
        let store = empty_store();
        let config = compile_config(&store);
        assert!(config.tls_passthrough_routes.is_empty());
        assert!(config.tcp_proxy_routes.is_empty());
        assert!(config.udp_proxy_routes.is_empty());
    }

    // --- UDPRoute: the same L4 compile keyed on UDP listeners ---

    #[test]
    fn test_compile_udp_route_targets_udp_listeners_only() {
        // udproute-simple: listener coredns/UDP/5300 -> coredns:53. A TCP
        // listener on the same Gateway is never a UDPRoute parent, and a
        // TCPRoute never binds a UDP listener.
        let store = empty_store();
        store.gateways.insert(
            NamespacedName { namespace: "default".into(), name: "udp-gateway".into() },
            GatewayState {
                name: "udp-gateway".into(),
                namespace: "default".into(),
                listeners: vec![
                    ListenerState {
                        filters: Vec::new(),
                        name: "coredns".into(), port: 5300, protocol: "UDP".into(), hostname: None,
                        accepted: true, conflicted: false, resolved_refs: true,
                        allowed_routes: AllowedRoutesState { namespaces_from: "Same".into(), namespace_selector: None, kinds: None },
                        tls_cert_refs: vec![], tls_mode: None,
                    },
                    ListenerState {
                        filters: Vec::new(),
                        name: "tcp".into(), port: 5300, protocol: "TCP".into(), hostname: None,
                        accepted: true, conflicted: false, resolved_refs: true,
                        allowed_routes: AllowedRoutesState { namespaces_from: "Same".into(), namespace_selector: None, kinds: None },
                        tls_cert_refs: vec![], tls_mode: None,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
        l4_route(&store.udp_routes, "udp-coredns", "udp-gateway", None, None, &[("coredns", 53, 1)], Some(1));
        l4_route(&store.tcp_routes, "tcp-echo", "udp-gateway", None, None, &[("tcp-echo", 3000, 1)], Some(1));
        let config = compile_config(&store);

        assert_eq!(config.udp_proxy_routes.len(), 1);
        let udp = &config.udp_proxy_routes[0];
        assert_eq!((udp.listener_name.as_str(), udp.listener_port), ("coredns", 5300));
        assert_eq!((udp.backend_service.as_str(), udp.backend_port), ("default/coredns", 53));
        assert_eq!((udp.gateway_namespace.as_str(), udp.gateway_name.as_str()), ("default", "udp-gateway"));
        assert_eq!(config.tcp_proxy_routes.len(), 1);
        assert_eq!(config.tcp_proxy_routes[0].listener_name, "tcp");
        assert!(config.backends.iter().any(|b| b.service_name == "default/coredns" && b.port == 53), "UDP backends get backend groups");
    }

    #[test]
    fn test_compile_udp_weighted_and_conflict_rules_match_tcp() {
        // udproute-weighted-routing (70/30/0) and udproute-multiple-routes-attachment (oldest wins).
        let store = empty_store();
        l4_gateway(&store, "udp-weighted-gateway", "UDP", &[("udp", 5300)]);
        l4_route(&store.udp_routes, "newer", "udp-weighted-gateway", Some("udp"), None, &[("udp-attach-backend-2", 8080, 1)], Some(200));
        l4_route(&store.udp_routes, "older", "udp-weighted-gateway", Some("udp"), None,
            &[("udp-backend-v1", 8080, 70), ("udp-backend-v2", 8080, 30), ("udp-backend-v3", 8080, 0)], Some(100));
        let config = compile_config(&store);
        assert_eq!(config.udp_proxy_routes.len(), 1, "one programmed route per UDP listener");
        let weights: Vec<(String, u32)> = config.udp_proxy_routes[0].backends.iter().map(|b| (b.service_name.clone(), b.weight)).collect();
        assert_eq!(weights, vec![("default/udp-backend-v1".into(), 70), ("default/udp-backend-v2".into(), 30), ("default/udp-backend-v3".into(), 0)]);
        assert!(config.backends.iter().any(|b| b.service_name == "default/udp-attach-backend-2"), "the loser's backend stays resolved");
    }

    #[test]
    fn test_compile_udp_bare_parentref_and_port_section_binding() {
        // udproute-parentref-attach-all-listeners + udproute-parentref-port-and-section-name
        let store = empty_store();
        l4_gateway(&store, "gw", "UDP", &[("udp-1", 5310), ("udp-2", 5311), ("udp-3", 5312)]);
        l4_route(&store.udp_routes, "attach-all", "gw", None, None, &[("udp-echo-attach-all", 8080, 1)], Some(1));
        let config = compile_config(&store);
        let mut ports: Vec<u32> = config.udp_proxy_routes.iter().map(|r| r.listener_port).collect();
        ports.sort();
        assert_eq!(ports, vec![5310, 5311, 5312]);

        let store = empty_store();
        l4_gateway(&store, "gw", "UDP", &[("by-port", 5300), ("by-section", 5301), ("by-section-and-port", 5302)]);
        l4_route(&store.udp_routes, "by-port", "gw", None, Some(5300), &[("udp-echo-by-port", 8080, 1)], Some(1));
        l4_route(&store.udp_routes, "by-section", "gw", Some("by-section"), None, &[("udp-echo-by-section", 8080, 1)], Some(1));
        l4_route(&store.udp_routes, "both", "gw", Some("by-section-and-port"), Some(5302), &[("udp-echo-both", 8080, 1)], Some(1));
        let config = compile_config(&store);
        let mut got: Vec<(u32, String)> = config.udp_proxy_routes.iter().map(|r| (r.listener_port, r.backend_service.clone())).collect();
        got.sort();
        assert_eq!(got, vec![(5300, "default/udp-echo-by-port".into()), (5301, "default/udp-echo-by-section".into()), (5302, "default/udp-echo-both".into())]);
    }

    #[test]
    fn test_scope_and_fingerprint_include_udp_routes() {
        let store = empty_store();
        l4_gateway(&store, "a", "UDP", &[("udp", 5300)]);
        l4_gateway(&store, "b", "UDP", &[("udp", 5301)]);
        l4_route(&store.udp_routes, "ra", "a", None, None, &[("svc-a", 53, 1)], Some(1));
        l4_route(&store.udp_routes, "rb", "b", None, None, &[("svc-b", 53, 1)], Some(1));
        let config = compile_config(&store);
        let a = scope_config(&config, "default", "a");
        assert_eq!(a.udp_proxy_routes.len(), 1);
        assert_eq!(a.udp_proxy_routes[0].backend_service, "default/svc-a");
        assert!(a.backends.iter().any(|b| b.service_name == "default/svc-a"));
        assert!(!a.backends.iter().any(|b| b.service_name == "default/svc-b"), "only the scoped Gateway's UDP backends");
        let b = scope_config(&config, "default", "b");
        assert_ne!(a.fingerprint, b.fingerprint);

        let mut without = config.clone();
        without.udp_proxy_routes.clear();
        assert_ne!(config_fingerprint(&config), config_fingerprint(&without), "UDP routes are part of the fingerprint");
    }

    #[test]
    fn test_compile_tls_tcp_backends_in_backend_keys() {
        let store = empty_store();
        setup_tls_gateway(&store, "default", "gw", "tls", None);

        // Add TLS route with endpoint data
        let tls_key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        store.tls_routes.insert(
            tls_key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["tls.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "gw".to_string(),
                    section_name: Some("tls".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tls-svc".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Add endpoints for the TLS backend
        let svc_key = ServiceKey {
            namespace: "default".to_string(),
            name: "tls-svc".to_string(),
            port: 443,
        };
        store.endpoints.insert(
            svc_key,
            vec![BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 443,
            }],
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        // Backend should have endpoints compiled
        let backend = config.backends.iter().find(|b| b.service_name == "default/tls-svc").unwrap();
        assert_eq!(backend.endpoints.len(), 1);
        assert_eq!(backend.endpoints[0].address, "10.0.0.1");
    }

    #[tokio::test]
    async fn test_compilation_loop_debounce_and_broadcast() {
        let store = Arc::new(ConfigStore::new());
        let gw = NamespacedName { namespace: "default".into(), name: "gw".into() };
        store.gateways.insert(gw.clone(), bench_gateway(&[80]));
        let mut rx = store.subscribe_slice(&gw);
        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), crate::health::Health::synced(), std::future::ready(())));

        // Signal a change
        store.notify_change();

        // Should receive compiled config after ~100ms debounce
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout waiting for compiled config")
            .expect("watch closed");
        let config = rx.borrow_and_update().clone();

        assert_eq!(config.version, 1);
        assert_eq!(config.schema_version, portus_types::SCHEMA_VERSION);
        assert_eq!(
            store
                .compiled_version
                .load(std::sync::atomic::Ordering::Acquire),
            1
        );

        handle.abort();
    }

    #[tokio::test]
    async fn compilation_loop_waits_for_every_cache_to_list_before_its_first_compile() {
        let store = Arc::new(ConfigStore::new());
        let health = Arc::new(crate::health::Health::default());
        health.set_label_cleared();
        health.set_leader();
        let gw_key = NamespacedName { namespace: "default".into(), name: "gw".into() };
        let mut rx = store.subscribe_slice(&gw_key);
        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), Arc::clone(&health), std::future::ready(())));
        store.insert_and_notify(&store.gateways, gw_key, bench_gateway(&[80]));
        assert!(tokio::time::timeout(COMPILE_DEBOUNCE * 3, rx.changed()).await.is_err(), "compiled before the caches listed");
        assert!(!health.ready());

        health.mark_synced(&store);
        tokio::time::timeout(Duration::from_secs(2), rx.changed()).await.expect("first compile").unwrap();
        assert_eq!(rx.borrow_and_update().listeners.len(), 1);
        assert!(health.ready());
        handle.abort();

        // An empty cluster still gets its first compile, and so readiness.
        let store = Arc::new(ConfigStore::new());
        let health = Arc::new(crate::health::Health::default());
        health.set_label_cleared();
        health.set_leader();
        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), Arc::clone(&health), std::future::ready(())));
        health.mark_synced(&store);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !health.ready() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("first compile of an empty cluster");
        assert_eq!(store.compiled_version.load(Ordering::Acquire), 1);
        handle.abort();
    }

    fn bench_gateway(ports: &[u16]) -> GatewayState {
        GatewayState {
            name: "gw".into(),
            namespace: "default".into(),
            listeners: ports
                .iter()
                .map(|port| ListenerState {
                    filters: Vec::new(),
                    name: format!("l{port}"),
                    port: *port,
                    protocol: "HTTP".into(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState { namespaces_from: "Same".into(), namespace_selector: None, kinds: None },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                })
                .collect(),
            ..Default::default()
        }
    }

    /// Nothing is sent before the first-compile gate opens (auth policies
    /// stored), and the writes made meanwhile compile as soon as it does.
    #[tokio::test]
    async fn compilation_loop_sends_nothing_before_its_gate_opens() {
        let store = Arc::new(ConfigStore::new());
        let gw_key = NamespacedName { namespace: "default".into(), name: "gw".into() };
        let mut rx = store.subscribe_slice(&gw_key);
        let (open, gate) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), crate::health::Health::synced(), async move { gate.await.unwrap() }));
        store.insert_and_notify(&store.gateways, gw_key, bench_gateway(&[80]));
        assert!(tokio::time::timeout(COMPILE_DEBOUNCE * 2, rx.changed()).await.is_err(), "compiled before the gate opened");
        open.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), rx.changed()).await.expect("compiles once open").unwrap();
        assert_eq!(rx.borrow().listeners.len(), 1);
        handle.abort();
    }

    #[tokio::test]
    async fn compilation_loop_compiles_after_a_short_quiet_period_and_batches_a_burst() {
        // PERF-CP-2: a single write compiles after COMPILE_QUIET, not after the
        // full window; writes closer together than that coalesce into one
        // compile; back-to-back single writes each propagate quickly.
        let store = Arc::new(ConfigStore::new());
        let gw_key = NamespacedName { namespace: "default".into(), name: "gw".into() };
        let mut rx = store.subscribe_slice(&gw_key);
        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), crate::health::Health::synced(), std::future::ready(())));
        tokio::time::sleep(COMPILE_QUIET * 2).await;

        let started = std::time::Instant::now();
        store.insert_and_notify(&store.gateways, gw_key.clone(), bench_gateway(&[80]));
        tokio::time::timeout(Duration::from_secs(2), rx.changed()).await.expect("first compile").unwrap();
        let first = started.elapsed();
        assert!(first < COMPILE_DEBOUNCE / 2, "a lone write must not wait out the debounce cap: took {first:?}");
        assert_eq!(rx.borrow_and_update().listeners.len(), 1);

        // Sequential changes, each after the previous one landed: each is quick.
        let started = std::time::Instant::now();
        store.insert_and_notify(&store.gateways, gw_key.clone(), bench_gateway(&[80, 81]));
        tokio::time::timeout(Duration::from_secs(2), rx.changed()).await.expect("second compile").unwrap();
        let second = started.elapsed();
        assert!(second < COMPILE_DEBOUNCE / 2, "a write right after a compile must not be rate limited: took {second:?}");
        assert_eq!(rx.borrow_and_update().version, 2);

        // A burst inside the quiet period: exactly one more compile.
        for ports in [&[80, 81, 82][..], &[80, 81, 82, 83], &[80, 81, 82, 83, 84]] {
            store.insert_and_notify(&store.gateways, gw_key.clone(), bench_gateway(ports));
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::timeout(Duration::from_secs(2), rx.changed()).await.expect("burst compile").unwrap();
        assert_eq!(rx.borrow_and_update().listeners.len(), 5, "the burst compiled as one");
        assert_eq!(rx.borrow().version, 3);
        assert!(tokio::time::timeout(COMPILE_DEBOUNCE * 2, rx.changed()).await.is_err(), "no fourth compile");
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn compilation_loop_still_compiles_under_continuous_churn() {
        // Writes that never go quiet must not starve the loop: the quiet
        // period is capped at COMPILE_DEBOUNCE. Paused time keeps the writes
        // exactly 1 ms apart: on Linux a real `sleep(1ms)` lasts ~2 ms, which
        // stretched the churn past the receive timeout and made this flaky.
        let store = Arc::new(ConfigStore::new());
        let gw_key = NamespacedName { namespace: "default".into(), name: "gw".into() };
        let mut rx = store.subscribe_slice(&gw_key);
        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), crate::health::Health::synced(), std::future::ready(())));
        tokio::time::sleep(COMPILE_QUIET * 2).await;
        let churn = tokio::spawn({
            let store = Arc::clone(&store);
            let gw_key = gw_key.clone();
            async move {
                // Writes closer together than COMPILE_QUIET, for ~360 ms.
                for i in 0u16..360 {
                    let ports: Vec<u16> = (0..=i % 7).map(|p| 80 + p).collect();
                    store.insert_and_notify(&store.gateways, gw_key.clone(), bench_gateway(&ports));
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        });
        let mut compiles = 0;
        while tokio::time::timeout(COMPILE_DEBOUNCE * 3, rx.changed()).await.is_ok() {
            rx.borrow_and_update();
            compiles += 1;
        }
        churn.await.unwrap();
        // 360 ms of writes 1 ms apart: one compile per 100 ms cap window, then
        // one when the writes stop (at ~100, ~200, ~300 and ~362 ms).
        assert!(compiles >= 3, "loop starved under churn: {compiles} compiles");
        assert!(compiles <= 5, "quiet period not coalescing: {compiles} compiles");
        handle.abort();
    }

    #[tokio::test]
    async fn test_compilation_loop_route_deletion_pushes_update() {
        // Verify the full lifecycle: add route → compile → delete route → compile
        // The dataplane must receive a config with 0 routes after deletion.
        let store = Arc::new(ConfigStore::new());

        // Set up a gateway so routes compile
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-gw".to_string(),
        };
        let mut rx = store.subscribe_slice(&gw_key);
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "test-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), crate::health::Health::synced(), std::future::ready(())));

        // Step 1: Add an HTTPRoute
        let route_key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-route".to_string(),
        };
        store.http_routes.insert(
            route_key.clone(),
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["test.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "test-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/test".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );
        store.notify_change();

        // Should receive config with 1 route
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout waiting for config after add")
            .expect("watch closed");
        let config = rx.borrow_and_update().clone();
        assert_eq!(config.routes.len(), 1, "should have 1 route after add");
        assert_eq!(config.version, 1);

        // Step 2: Delete the HTTPRoute (simulating what reconciler does on deletion)
        store.http_routes.remove(&route_key);
        store.notify_change();

        // Should receive config with 0 routes
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout waiting for config after delete")
            .expect("watch closed");
        let config2 = rx.borrow_and_update().clone();
        assert_eq!(config2.routes.len(), 0, "should have 0 routes after deletion");
        assert!(config2.version > 1, "version should increment");

        handle.abort();
    }

    #[tokio::test]
    async fn test_compilation_loop_unchanged_config_not_broadcast() {
        // Verify that notify_change without actual store changes doesn't
        // send a new config (prevents unnecessary dataplane churn).
        let store = Arc::new(ConfigStore::new());
        let gw = NamespacedName { namespace: "default".into(), name: "gw".into() };
        store.gateways.insert(gw.clone(), bench_gateway(&[80]));
        let mut rx = store.subscribe_slice(&gw);
        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), crate::health::Health::synced(), std::future::ready(())));

        // First notify: one Gateway → version 1
        store.notify_change();
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout")
            .expect("watch closed");
        let config = rx.borrow_and_update().clone();
        assert_eq!(config.version, 1);

        // Second notify: store hasn't changed → should NOT send
        store.notify_change();
        let result = tokio::time::timeout(Duration::from_millis(300), rx.changed()).await;
        assert!(result.is_err(), "should NOT receive update when config unchanged");

        handle.abort();
    }

    // --- OR match semantics tests (Gateway API conformance) ---

    #[test]
    fn test_compile_or_match_produces_multiple_routes() {
        // Gateway API spec: multiple match entries within a rule are OR'd.
        // A rule with 2 match entries (different headers, no paths) should
        // produce 2 RouteConfigs per backend.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "or-match-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![
                        HTTPRouteMatchState {
                            path: None,
                            headers: vec![("color".to_string(), "blue".to_string(), "Exact".to_string())],
                            method: None,
                            query_params: vec![],
                        },
                        HTTPRouteMatchState {
                            path: None,
                            headers: vec![("color".to_string(), "green".to_string(), "Exact".to_string())],
                            method: None,
                            query_params: vec![],
                        },
                    ],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        // Should produce 2 routes (one per match entry), not 1 flattened route
        assert_eq!(config.routes.len(), 2, "expected 2 routes for OR match semantics");
        // First route: color=blue
        let r0 = &config.routes[0];
        assert_eq!(r0.header_matches.len(), 1);
        assert_eq!(r0.header_matches[0].name, "color");
        assert_eq!(r0.header_matches[0].value, "blue");
        // Second route: color=green
        let r1 = &config.routes[1];
        assert_eq!(r1.header_matches.len(), 1);
        assert_eq!(r1.header_matches[0].name, "color");
        assert_eq!(r1.header_matches[0].value, "green");
        // Both should point to same backend
        assert_eq!(r0.service_name, "default/backend-svc");
        assert_eq!(r1.service_name, "default/backend-svc");
    }

    #[test]
    fn test_compile_and_match_within_single_entry() {
        // Multiple headers within a single match entry are AND'd.
        // Should produce 1 RouteConfig with both headers.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "and-match-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: None,
                        headers: vec![
                            ("color".to_string(), "blue".to_string(), "Exact".to_string()),
                            ("animal".to_string(), "cat".to_string(), "Exact".to_string()),
                        ],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "single match entry -> 1 route");
        let route = &config.routes[0];
        assert_eq!(route.header_matches.len(), 2, "both headers should be in the same route");
        let names: Vec<&str> = route.header_matches.iter().map(|h| h.name.as_str()).collect();
        assert!(names.contains(&"color"));
        assert!(names.contains(&"animal"));
    }

    #[test]
    fn test_compile_match_with_path_and_headers() {
        // A match entry with both path AND header should produce 1 RouteConfig with both.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "path-header-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/api".to_string(), "Prefix".to_string())),
                        headers: vec![("version".to_string(), "v2".to_string(), "Exact".to_string())],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.paths.len(), 1);
        assert_eq!(route.paths[0].path, "/api");
        assert_eq!(route.header_matches.len(), 1);
        assert_eq!(route.header_matches[0].name, "version");
    }

    #[test]
    fn test_compile_multiple_matches_different_paths() {
        // 2 match entries with different paths -> 2 RouteConfigs with different paths
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "multi-path-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![
                        HTTPRouteMatchState {
                            path: Some(("/foo".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                        HTTPRouteMatchState {
                            path: Some(("/bar".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                    ],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 2, "2 match entries -> 2 routes");
        let paths: Vec<&str> = config.routes.iter().flat_map(|r| r.paths.iter().map(|p| p.path.as_str())).collect();
        assert!(paths.contains(&"/foo"));
        assert!(paths.contains(&"/bar"));
        // Each route should have exactly 1 path
        assert_eq!(config.routes[0].paths.len(), 1);
        assert_eq!(config.routes[1].paths.len(), 1);
    }

    #[test]
    fn test_compile_or_match_with_methods() {
        // 2 match entries with different methods -> 2 RouteConfigs
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "method-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![
                        HTTPRouteMatchState {
                            path: Some(("/api".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: Some("GET".to_string()),
                            query_params: vec![],
                        },
                        HTTPRouteMatchState {
                            path: Some(("/api".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: Some("POST".to_string()),
                            query_params: vec![],
                        },
                    ],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 2, "2 match entries with different methods -> 2 routes");
        let methods: Vec<&str> = config.routes.iter().map(|r| r.method_match.as_str()).collect();
        assert!(methods.contains(&"GET"));
        assert!(methods.contains(&"POST"));
    }

    // -----------------------------------------------------------------------
    // intersect_hostnames unit tests (Issue 3)
    // -----------------------------------------------------------------------

    #[test]
    fn test_intersect_hostnames_wildcard_with_multi_level_subdomain() {
        // *.bar.com + multiple.prefixes.bar.com → MATCH (intersection allows multi-level)
        // Gateway API intersection semantics: a wildcard intersects with any hostname
        // under that domain, including multi-level subdomains.
        let result = intersect_hostnames("*.bar.com", "multiple.prefixes.bar.com");
        assert_eq!(
            result,
            Some("multiple.prefixes.bar.com".to_string()),
            "wildcard *.bar.com should intersect with multi-level multiple.prefixes.bar.com"
        );
    }

    #[test]
    fn test_intersect_hostnames_wildcard_with_apex_no_match() {
        // *.bar.com + bar.com → should NOT match (apex doesn't match wildcard)
        let result = intersect_hostnames("*.bar.com", "bar.com");
        assert_eq!(
            result, None,
            "wildcard *.bar.com should NOT match apex bar.com"
        );
    }

    #[test]
    fn test_intersect_hostnames_exact_match() {
        // bar.com + bar.com → exact match
        let result = intersect_hostnames("bar.com", "bar.com");
        assert_eq!(result, Some("bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_exact_mismatch() {
        // foo.com + bar.com → no match
        let result = intersect_hostnames("foo.com", "bar.com");
        assert_eq!(result, None);
    }

    #[test]
    fn test_intersect_hostnames_both_wildcards_same_domain() {
        // *.bar.com + *.bar.com → match
        let result = intersect_hostnames("*.bar.com", "*.bar.com");
        assert_eq!(result, Some("*.bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_both_wildcards_more_specific() {
        // *.bar.com + *.sub.bar.com → *.sub.bar.com (more specific)
        let result = intersect_hostnames("*.bar.com", "*.sub.bar.com");
        assert_eq!(
            result,
            Some("*.sub.bar.com".to_string()),
            "more specific wildcard should win"
        );
    }

    #[test]
    fn test_intersect_hostnames_both_wildcards_reversed() {
        // *.sub.bar.com + *.bar.com → *.sub.bar.com (listener is more specific)
        let result = intersect_hostnames("*.sub.bar.com", "*.bar.com");
        assert_eq!(
            result,
            Some("*.sub.bar.com".to_string()),
            "more specific wildcard should win regardless of order"
        );
    }

    #[test]
    fn test_intersect_hostnames_wildcard_listener_exact_route() {
        // *.bar.com + foo.bar.com → foo.bar.com (route is more specific)
        let result = intersect_hostnames("*.bar.com", "foo.bar.com");
        assert_eq!(result, Some("foo.bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_exact_listener_wildcard_route() {
        // foo.bar.com + *.bar.com → foo.bar.com (listener is more specific)
        let result = intersect_hostnames("foo.bar.com", "*.bar.com");
        assert_eq!(result, Some("foo.bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_case_insensitive_exact() {
        // Bar.Com + bar.com → match (case insensitive, result is lowercase)
        let result = intersect_hostnames("Bar.Com", "bar.com");
        assert_eq!(result, Some("bar.com".to_string()));
    }

    #[test]
    fn test_intersect_hostnames_disjoint_wildcards() {
        // *.foo.com + *.bar.com → no match (different domains)
        let result = intersect_hostnames("*.foo.com", "*.bar.com");
        assert_eq!(result, None);
    }

    // -----------------------------------------------------------------------
    // Redirect-only rules (no backendRefs) — Gateway API conformance
    // -----------------------------------------------------------------------

    #[test]
    fn test_compile_redirect_only_rule_no_backend() {
        // A rule with a redirect filter and NO backendRefs should still produce a RouteConfig.
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "redirect-only".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/hostname-redirect".to_string(), "Exact".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: None,
                        hostname: Some("example.org".to_string()),
                        port: None,
                        path: None,
                        path_type: None,
                        status_code: 302,
                    }],
                    backend_refs: vec![], // NO backends — redirect only
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "redirect-only rule must produce a RouteConfig");
        let route = &config.routes[0];
        let redir = route.redirect.as_ref().expect("route must have redirect filter");
        assert_eq!(redir.hostname, "example.org");
        assert_eq!(redir.status_code, 302);
        assert!(route.service_name.is_empty(), "redirect route should have empty service_name");
    }

    #[test]
    fn test_compile_redirect_with_path_replacement() {
        // A redirect-only rule with ReplacePrefixMatch path replacement
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "redirect-path".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/original-prefix".to_string(), "PathPrefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: None,
                        hostname: None,
                        port: None,
                        path: Some("/replacement-prefix".to_string()),
                        path_type: Some("ReplacePrefixMatch".to_string()),
                        status_code: 302,
                    }],
                    backend_refs: vec![], // NO backends
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "redirect-only rule with path must produce a RouteConfig");
        let route = &config.routes[0];
        let redir = route.redirect.as_ref().expect("route must have redirect filter");
        assert_eq!(redir.path, "/replacement-prefix");
        assert_eq!(redir.path_type, "ReplacePrefixMatch");
        assert_eq!(redir.status_code, 302);
    }

    #[test]
    fn test_compile_redirect_multiple_matches_no_backend() {
        // Multiple match entries in a redirect-only rule should each produce a RouteConfig
        let store = empty_store();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "multi-redirect".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![setup_default_gateway(&store)],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![
                        HTTPRouteMatchState {
                            path: Some(("/a".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                        HTTPRouteMatchState {
                            path: Some(("/b".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                    ],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: Some("https".to_string()),
                        hostname: None,
                        port: None,
                        path: None,
                        path_type: None,
                        status_code: 301,
                    }],
                    backend_refs: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 2, "each match entry must produce its own RouteConfig");
        for route in &config.routes {
            let redir = route.redirect.as_ref().expect("must have redirect");
            assert_eq!(redir.scheme, "https");
            assert_eq!(redir.status_code, 301);
        }
    }

    // -----------------------------------------------------------------------
    // HTTPRouteHostnameIntersection conformance tests
    // (mirrors sigs.k8s.io/gateway-api/conformance/tests/httproute-hostname-intersection)
    // -----------------------------------------------------------------------

    /// Helper: create a gateway with the given listeners and insert into store.
    fn setup_gateway_with_listeners(
        store: &ConfigStore,
        ns: &str,
        name: &str,
        listeners: Vec<ListenerState>,
    ) {
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: name.to_string(),
        };
        store.gateways.insert(
            key,
            GatewayState {
                name: name.to_string(),
                namespace: ns.to_string(),
                listeners,
                generation: 1,
                allowed_listener_namespaces_from: None,
            allowed_listener_match_labels: Vec::new(),
        },
        );
    }

    fn make_listener(name: &str, hostname: Option<&str>) -> ListenerState {
        ListenerState {
            filters: Vec::new(),
            name: name.to_string(),
            port: 80,
            protocol: "HTTP".to_string(),
            hostname: hostname.map(|s| s.to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: None,
        }
    }

    fn make_listener_on_port(name: &str, hostname: Option<&str>, port: u16) -> ListenerState {
        ListenerState {
            port,
            ..make_listener(name, hostname)
        }
    }

    fn make_parent_ref(ns: &str, gw_name: &str, section: Option<&str>) -> ParentRefState {
        ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: ns.to_string(),
            gateway_name: gw_name.to_string(),
            section_name: section.map(|s| s.to_string()),
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        }
    }

    fn make_parent_ref_with_port(
        ns: &str,
        gw_name: &str,
        section: Option<&str>,
        port: u16,
    ) -> ParentRefState {
        ParentRefState {
            port: Some(port),
            ..make_parent_ref(ns, gw_name, section)
        }
    }

    fn make_http_route(
        ns: &str,
        hostnames: Vec<&str>,
        parent_refs: Vec<ParentRefState>,
        path: &str,
        backend: &str,
    ) -> HTTPRouteState {
        HTTPRouteState {
            namespace: ns.to_string(),
            hostnames: hostnames.into_iter().map(|s| s.to_string()).collect(),
            parent_refs,
            rules: vec![HTTPRouteRuleState {
                matches: vec![HTTPRouteMatchState {
                    path: Some((path.to_string(), "Prefix".to_string())),
                    headers: vec![],
                    method: None,
                    query_params: vec![],
                }],
                filters: vec![],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: backend.to_string(),
                    port: 8080,
                    weight: 1,
                    filters: vec![],
                }],
                request_timeout_ms: None,
                backend_request_timeout_ms: None,
                retry: None,
            }],
            generation: 1,
            creation_timestamp: None,
        }
    }

    #[test]
    fn compile_is_deterministic_for_multi_hostname_routes() {
        // The fingerprint is how "nothing changed" is decided all the way to the
        // data plane. Effective hostnames used to come out of a HashSet, so a
        // route with several hostnames produced a different fingerprint on every
        // compile; each "new" config flipped Programmed, the Gateway reconcile
        // woke the compiler again, and the controller spun at 30 reconciles/s.
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        for i in 0..4 {
            store.http_routes.insert(
                NamespacedName { namespace: "default".into(), name: format!("r{i}") },
                make_http_route(
                    "default",
                    vec!["a.example.com", "b.example.com", "c.example.com", "d.example.com"],
                    vec![parent.clone()],
                    &format!("/p{i}"),
                    "svc",
                ),
            );
        }
        store.endpoints.insert(
            ServiceKey { namespace: "default".into(), name: "svc".into(), port: 8080 },
            vec![
                BackendEndpoint { address: "10.0.0.1".into(), port: 8080 },
                BackendEndpoint { address: "10.0.0.2".into(), port: 8080 },
            ],
        );
        let first = config_fingerprint(&compile_config(&store));
        for _ in 0..50 {
            assert_eq!(config_fingerprint(&compile_config(&store)), first, "same store, same fingerprint");
        }
    }

    // --- Unit tests for compute_effective_hostnames ---

    #[test]
    fn test_hostname_intersection_specific_route_matches_specific_listener() {
        // Route hostnames ["non.matching.com", "*.nonmatchingwildcard.io", "very.specific.com"]
        // Listener hostname: "very.specific.com"
        // Expected effective: ["very.specific.com"]
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![make_listener("listener-1", Some("very.specific.com"))],
        );

        let hr = make_http_route(
            "default",
            vec!["non.matching.com", "*.nonmatchingwildcard.io", "very.specific.com"],
            vec![make_parent_ref("default", "gw", None)],
            "/s1",
            "backend-v1",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(effective.len(), 1);
        assert!(effective.contains(&"very.specific.com".to_string()));
    }

    #[test]
    fn test_hostname_intersection_specific_routes_match_wildcard_listener() {
        // Route hostnames: ["non.matching.com", "wildcard.io", "foo.wildcard.io", "bar.wildcard.io", "foo.bar.wildcard.io"]
        // Listener hostname: "*.wildcard.io"
        // Expected: foo.wildcard.io, bar.wildcard.io, foo.bar.wildcard.io (multi-level allowed in intersection)
        // NOT wildcard.io (apex) or non.matching.com
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![make_listener("listener-2", Some("*.wildcard.io"))],
        );

        let hr = make_http_route(
            "default",
            vec!["non.matching.com", "wildcard.io", "foo.wildcard.io", "bar.wildcard.io", "foo.bar.wildcard.io"],
            vec![make_parent_ref("default", "gw", None)],
            "/s2",
            "backend-v2",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(effective.len(), 3, "expected 3 matching hosts (multi-level allowed in intersection), got: {:?}", effective);
        assert!(effective.contains(&"foo.wildcard.io".to_string()));
        assert!(effective.contains(&"bar.wildcard.io".to_string()));
        assert!(effective.contains(&"foo.bar.wildcard.io".to_string()));
        // Must NOT contain apex or non-matching
        assert!(!effective.contains(&"wildcard.io".to_string()));
        assert!(!effective.contains(&"non.matching.com".to_string()));
    }

    #[test]
    fn test_hostname_intersection_wildcard_route_matches_specific_listener() {
        // Route hostnames: ["non.matching.com", "*.specific.com"]
        // Listener hostname: "very.specific.com"
        // Expected: ["very.specific.com"] (wildcard intersected with exact → exact)
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![make_listener("listener-1", Some("very.specific.com"))],
        );

        let hr = make_http_route(
            "default",
            vec!["non.matching.com", "*.specific.com"],
            vec![make_parent_ref("default", "gw", None)],
            "/s3",
            "backend-v3",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(effective.len(), 1, "expected 1 matching host, got: {:?}", effective);
        assert!(effective.contains(&"very.specific.com".to_string()));
        // *.specific.com ∩ very.specific.com = very.specific.com ONLY
        // foo.specific.com must NOT be in the output
    }

    #[test]
    fn test_hostname_intersection_wildcard_route_matches_wildcard_listener() {
        // Route hostnames: ["*.anotherwildcard.io"]
        // Listener hostname: "*.anotherwildcard.io"
        // Expected: ["*.anotherwildcard.io"]
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![make_listener("listener-3", Some("*.anotherwildcard.io"))],
        );

        let hr = make_http_route(
            "default",
            vec!["*.anotherwildcard.io"],
            vec![make_parent_ref("default", "gw", None)],
            "/s4",
            "backend-v1",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(effective.len(), 1, "expected 1 matching host, got: {:?}", effective);
        assert!(effective.contains(&"*.anotherwildcard.io".to_string()));
    }

    #[test]
    fn test_hostname_intersection_no_intersection() {
        // Route hostnames: ["specific.but.wrong.com", "wildcard.io"]
        // Gateway listeners: "very.specific.com", "*.wildcard.io", "*.anotherwildcard.io"
        // Expected: empty (no intersection)
        // "wildcard.io" does NOT match "*.wildcard.io" (apex doesn't match wildcard)
        // "specific.but.wrong.com" doesn't match any listener
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw",
            vec![
                make_listener("listener-1", Some("very.specific.com")),
                make_listener("listener-2", Some("*.wildcard.io")),
                make_listener("listener-3", Some("*.anotherwildcard.io")),
            ],
        );

        let hr = make_http_route(
            "default",
            vec!["specific.but.wrong.com", "wildcard.io"],
            vec![make_parent_ref("default", "gw", None)],
            "/s5",
            "backend-v2",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert!(effective.is_empty(), "expected no intersection, got: {:?}", effective);
    }

    #[test]
    fn test_hostname_intersection_no_hostname_listener_uses_route_hostnames() {
        // Listener has no hostname restriction.
        // Route hostnames: ["first.com", "sub.first.com", "second.com", "sub.second.com"]
        // Expected: all route hostnames
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "gw-all",
            vec![make_listener("listener-1", None)],
        );

        let hr = make_http_route(
            "default",
            vec!["first.com", "sub.first.com", "second.com", "sub.second.com"],
            vec![make_parent_ref("default", "gw-all", None)],
            "/",
            "backend-v2",
        );

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));
        assert_eq!(effective.len(), 4, "expected all 4 route hostnames, got: {:?}", effective);
        assert!(effective.contains(&"first.com".to_string()));
        assert!(effective.contains(&"sub.first.com".to_string()));
        assert!(effective.contains(&"second.com".to_string()));
        assert!(effective.contains(&"sub.second.com".to_string()));
    }

    // --- Full end-to-end compile_config test for hostname intersection ---

    #[test]
    fn test_compile_hostname_intersection_full_scenario() {
        // Mirrors the full httproute-hostname-intersection.yaml conformance test.
        // Sets up gateways and routes exactly as in the YAML and verifies the
        // compiled output has the correct host assignments.
        let store = empty_store();
        let ns = "gateway-conformance-infra";

        // Gateway: httproute-hostname-intersection with 3 listeners
        setup_gateway_with_listeners(
            &store,
            ns,
            "httproute-hostname-intersection",
            vec![
                make_listener("listener-1", Some("very.specific.com")),
                make_listener("listener-2", Some("*.wildcard.io")),
                make_listener("listener-3", Some("*.anotherwildcard.io")),
            ],
        );

        // Gateway: httproute-hostname-intersection-all with 1 listener (no hostname)
        setup_gateway_with_listeners(
            &store,
            ns,
            "httproute-hostname-intersection-all",
            vec![make_listener("listener-1", None)],
        );

        // Route 1: specific-host-matches-listener-specific-host
        store.http_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "specific-host-matches-listener-specific-host".to_string() },
            make_http_route(
                ns,
                vec!["non.matching.com", "*.nonmatchingwildcard.io", "very.specific.com"],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s1",
                "infra-backend-v1",
            ),
        );

        // Route 2: specific-host-matches-listener-wildcard-host
        store.http_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "specific-host-matches-listener-wildcard-host".to_string() },
            make_http_route(
                ns,
                vec!["non.matching.com", "wildcard.io", "foo.wildcard.io", "bar.wildcard.io", "foo.bar.wildcard.io"],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s2",
                "infra-backend-v2",
            ),
        );

        // Route 3: wildcard-host-matches-listener-specific-host
        store.http_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "wildcard-host-matches-listener-specific-host".to_string() },
            make_http_route(
                ns,
                vec!["non.matching.com", "*.specific.com"],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s3",
                "infra-backend-v3",
            ),
        );

        // Route 4: wildcard-host-matches-listener-wildcard-host
        store.http_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "wildcard-host-matches-listener-wildcard-host".to_string() },
            make_http_route(
                ns,
                vec!["*.anotherwildcard.io"],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s4",
                "infra-backend-v1",
            ),
        );

        // Route 5: no-intersecting-hosts (should produce NO routes)
        store.http_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "no-intersecting-hosts".to_string() },
            make_http_route(
                ns,
                vec!["specific.but.wrong.com", "wildcard.io"],
                vec![make_parent_ref(ns, "httproute-hostname-intersection", None)],
                "/s5",
                "infra-backend-v2",
            ),
        );

        // Route 6: httproute-hostname-intersection-all (no-hostname listener)
        store.http_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "httproute-hostname-intersection-all".to_string() },
            make_http_route(
                ns,
                vec!["first.com", "sub.first.com", "second.com", "sub.second.com"],
                vec![make_parent_ref(ns, "httproute-hostname-intersection-all", None)],
                "/",
                "infra-backend-v2",
            ),
        );

        let config = compile_config(&store);

        // Collect routes by (host, path) → service_name for easy assertion
        let route_map: std::collections::HashMap<(String, String), String> = config
            .routes
            .iter()
            .map(|r| ((r.host.clone(), r.paths[0].path.clone()), r.service_name.clone()))
            .collect();

        // Route 1: very.specific.com/s1 → infra-backend-v1
        assert_eq!(
            route_map.get(&("very.specific.com".to_string(), "/s1".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v1".to_string()),
            "very.specific.com/s1 should route to infra-backend-v1"
        );

        // Route 2: foo.wildcard.io/s2, bar.wildcard.io/s2, foo.bar.wildcard.io/s2 → infra-backend-v2
        // (intersection allows multi-level: *.wildcard.io intersects foo.bar.wildcard.io)
        assert_eq!(
            route_map.get(&("foo.wildcard.io".to_string(), "/s2".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("bar.wildcard.io".to_string(), "/s2".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("foo.bar.wildcard.io".to_string(), "/s2".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v2".to_string()),
        );

        // Route 2 MUST NOT have apex or non-matching
        assert!(
            !route_map.contains_key(&("non.matching.com".to_string(), "/s2".to_string())),
            "non.matching.com/s2 must not exist"
        );
        assert!(
            !route_map.contains_key(&("wildcard.io".to_string(), "/s2".to_string())),
            "wildcard.io/s2 must not exist (apex doesn't match *.wildcard.io)"
        );

        // Route 3: very.specific.com/s3 → infra-backend-v3
        // (wildcard *.specific.com ∩ exact very.specific.com = very.specific.com)
        assert_eq!(
            route_map.get(&("very.specific.com".to_string(), "/s3".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v3".to_string()),
        );
        // foo.specific.com/s3 must NOT exist
        assert!(
            !route_map.contains_key(&("foo.specific.com".to_string(), "/s3".to_string())),
            "foo.specific.com/s3 must not exist"
        );

        // Route 4: *.anotherwildcard.io/s4 → infra-backend-v1
        assert_eq!(
            route_map.get(&("*.anotherwildcard.io".to_string(), "/s4".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v1".to_string()),
        );

        // Route 5: no routes should exist for /s5
        assert!(
            !route_map.contains_key(&("specific.but.wrong.com".to_string(), "/s5".to_string())),
            "no-intersecting-hosts route must not produce any compiled routes"
        );
        assert!(
            !route_map.contains_key(&("wildcard.io".to_string(), "/s5".to_string())),
            "wildcard.io/s5 must not exist"
        );

        // Route 6 (no-hostname listener): all route hostnames should be present
        assert_eq!(
            route_map.get(&("first.com".to_string(), "/".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("sub.first.com".to_string(), "/".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("second.com".to_string(), "/".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v2".to_string()),
        );
        assert_eq!(
            route_map.get(&("sub.second.com".to_string(), "/".to_string())),
            Some(&"gateway-conformance-infra/infra-backend-v2".to_string()),
        );

        // "third.com" must NOT have a route (not in route hostnames)
        assert!(
            !route_map.contains_key(&("third.com".to_string(), "/".to_string())),
            "third.com must not match — not in route hostnames even with no-hostname listener"
        );

        // non.matching.com/s1 must NOT exist (not in intersection)
        assert!(
            !route_map.contains_key(&("non.matching.com".to_string(), "/s1".to_string())),
            "non.matching.com/s1 must not exist"
        );

        // anotherwildcard.io/s4 apex must NOT be routable
        // (the compiled route uses *.anotherwildcard.io, NOT the apex)
        assert!(
            !route_map.contains_key(&("anotherwildcard.io".to_string(), "/s4".to_string())),
            "anotherwildcard.io/s4 must not exist (apex doesn't match wildcard)"
        );
    }

    // --- Unit tests for intersect_hostnames helper ---

    #[test]
    fn test_intersect_hostnames_both_exact_match() {
        assert_eq!(
            intersect_hostnames("very.specific.com", "very.specific.com"),
            Some("very.specific.com".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_both_exact_no_match() {
        assert_eq!(
            intersect_hostnames("very.specific.com", "non.matching.com"),
            None,
        );
    }

    #[test]
    fn test_intersect_hostnames_listener_wildcard_route_exact_match() {
        assert_eq!(
            intersect_hostnames("*.wildcard.io", "foo.wildcard.io"),
            Some("foo.wildcard.io".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_listener_wildcard_route_exact_multi_level() {
        // Gateway API intersection allows multi-level: *.wildcard.io intersects foo.bar.wildcard.io
        assert_eq!(
            intersect_hostnames("*.wildcard.io", "foo.bar.wildcard.io"),
            Some("foo.bar.wildcard.io".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_listener_wildcard_route_apex_no_match() {
        // Apex domain "wildcard.io" does NOT match "*.wildcard.io"
        assert_eq!(
            intersect_hostnames("*.wildcard.io", "wildcard.io"),
            None,
        );
    }

    #[test]
    fn test_intersect_hostnames_listener_exact_route_wildcard_match() {
        // *.specific.com ∩ very.specific.com = very.specific.com
        assert_eq!(
            intersect_hostnames("very.specific.com", "*.specific.com"),
            Some("very.specific.com".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_listener_exact_route_wildcard_no_match() {
        assert_eq!(
            intersect_hostnames("very.specific.com", "*.nonmatchingwildcard.io"),
            None,
        );
    }

    #[test]
    fn test_intersect_hostnames_both_wildcard_same_domain() {
        assert_eq!(
            intersect_hostnames("*.anotherwildcard.io", "*.anotherwildcard.io"),
            Some("*.anotherwildcard.io".to_string()),
        );
    }

    #[test]
    fn test_intersect_hostnames_both_wildcard_different_domains() {
        assert_eq!(
            intersect_hostnames("*.wildcard.io", "*.anotherwildcard.io"),
            None,
        );
    }

    #[test]
    fn test_intersect_hostnames_both_wildcard_more_specific() {
        // *.example.com ∩ *.sub.example.com = *.sub.example.com (more specific)
        assert_eq!(
            intersect_hostnames("*.example.com", "*.sub.example.com"),
            Some("*.sub.example.com".to_string()),
        );
        assert_eq!(
            intersect_hostnames("*.sub.example.com", "*.example.com"),
            Some("*.sub.example.com".to_string()),
        );
    }

    // --- Issue 3: Routes with unresolved refs should not be compiled ---

    #[test]
    fn test_compile_includes_routes_with_unresolved_refs() {
        // Conformance: HTTPRouteInvalidReferenceGrant
        // A route with accepted=true but resolved_refs=false should still compile.
        // The invalid backends are omitted from the BackendGroup (empty backend_refs),
        // so the data plane returns HTTP 500 naturally. The status shows ResolvedRefs=False.
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        // Route with unresolved refs (RefNotPermitted)
        let mut unresolved_parent = parent.clone();
        unresolved_parent.resolved_refs = false;

        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "ref-not-permitted".to_string() },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![unresolved_parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![], // empty because cross-ns ref was rejected
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Route should still be compiled (with empty service_name / no backend)
        assert_eq!(
            config.routes.len(),
            1,
            "routes with unresolved refs should still be compiled, got {} routes",
            config.routes.len()
        );
        // The route has no backend — data plane will return 500
        assert!(
            config.routes[0].service_name.is_empty(),
            "route with unresolved refs should have empty service_name"
        );
    }

    #[test]
    fn test_compile_includes_routes_with_resolved_refs() {
        // Control test: routes with resolved refs should still compile normally
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "good-route".to_string() },
            make_http_route("default", vec![], vec![parent], "/", "my-svc"),
        );
        // Populate endpoint so backend lookup succeeds
        store.endpoints.insert(
            ServiceKey { namespace: "default".to_string(), name: "my-svc".to_string(), port: 8080 },
            vec![portus_types::BackendEndpoint { address: "10.0.0.1".to_string(), port: 8080 }],
        );

        let config = compile_config(&store);

        assert!(
            !config.routes.is_empty(),
            "routes with resolved refs should be compiled"
        );
    }

    // --- ReferenceGrant revocation at compile time ---

    #[test]
    fn test_compile_cross_ns_backend_with_grant_has_service_name() {
        // Cross-namespace backend WITH a valid ReferenceGrant should compile
        // with the backend's service_name intact.
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        // Add a ReferenceGrant in the backend's namespace
        store.reference_grants.insert(
            NamespacedName { namespace: "backend-ns".to_string(), name: "allow-it".to_string() },
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: None,
                }],
            },
        );

        // Add endpoints in the backend namespace
        store.endpoints.insert(
            ServiceKey { namespace: "backend-ns".to_string(), name: "cross-svc".to_string(), port: 8080 },
            vec![portus_types::BackendEndpoint { address: "10.0.0.1".to_string(), port: 8080 }],
        );

        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "cross-ns-route".to_string() },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![], method: None, query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "backend-ns".to_string(),
                        name: "cross-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.routes[0].service_name, "backend-ns/cross-svc", "grant exists → service_name intact");
        assert_eq!(config.backends.len(), 1, "backend should be compiled");
        assert!(!config.backends[0].endpoints.is_empty(), "backend should have endpoints");
    }

    #[test]
    fn test_compile_cross_ns_backend_without_grant_clears_service_name() {
        // Cross-namespace backend WITHOUT a ReferenceGrant should compile
        // but with service_name cleared → dataplane returns 500.
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        // NO ReferenceGrant — cross-namespace ref is not permitted

        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "no-grant-route".to_string() },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![], method: None, query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "other-ns".to_string(),
                        name: "forbidden-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "route should still compile");
        assert!(config.routes[0].service_name.is_empty(), "service_name must be cleared when grant missing");
        assert_eq!(config.routes[0].port, 0, "port must be cleared when grant missing");
    }

    #[test]
    fn test_compile_grant_revocation_clears_backend() {
        // Simulates the HTTPRouteReferenceGrant conformance test:
        // 1. Compile with grant → backend has service_name
        // 2. Remove grant from store → recompile → service_name cleared
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        let grant_key = NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "temp-grant".to_string(),
        };
        store.reference_grants.insert(
            grant_key.clone(),
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: Some("web-backend".to_string()),
                }],
            },
        );
        store.endpoints.insert(
            ServiceKey { namespace: "backend-ns".to_string(), name: "web-backend".to_string(), port: 8080 },
            vec![portus_types::BackendEndpoint { address: "10.0.0.1".to_string(), port: 8080 }],
        );

        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "ref-grant-route".to_string() },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![], method: None, query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "backend-ns".to_string(),
                        name: "web-backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Step 1: compile with grant → backend present
        let config1 = compile_config(&store);
        assert_eq!(config1.routes[0].service_name, "backend-ns/web-backend", "with grant: backend intact");
        assert!(!config1.backends.is_empty(), "with grant: backend compiled");

        // Step 2: revoke grant → recompile → backend cleared
        store.reference_grants.remove(&grant_key);
        let config2 = compile_config(&store);
        assert!(config2.routes[0].service_name.is_empty(), "after revocation: service_name cleared");
        assert_eq!(config2.routes[0].port, 0, "after revocation: port cleared");
    }

    // --- HTTPS listener TLS cert compilation tests ---

    #[test]
    fn test_compile_https_listener_includes_tls_cert() {
        // When a gateway has an HTTPS listener with tls_cert_refs pointing to a Secret
        // in the store, the compiled Listener should have tls_cert_ref populated with
        // the actual cert/key PEM from the Secret.
        let store = empty_store();

        // Insert a TLS secret with cert and key data
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "my-tls-secret".to_string(),
            },
            SecretState {
                data: {
                    let mut m = std::collections::HashMap::new();
                    m.insert("tls.crt".to_string(), "-----BEGIN CERTIFICATE-----\nFAKECERT\n-----END CERTIFICATE-----\n".to_string());
                    m.insert("tls.key".to_string(), "-----BEGIN PRIVATE KEY-----\nFAKEKEY\n-----END PRIVATE KEY-----\n".to_string());
                    m
                },
            },
        );

        // Create a gateway with an HTTPS listener referencing the secret
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "https-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "https-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "https".to_string(),
                    port: 443,
                    protocol: "HTTPS".to_string(),
                    hostname: Some("example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![("default".to_string(), "my-tls-secret".to_string())],
                    tls_mode: None,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        let config = compile_config(&store);

        assert_eq!(config.listeners.len(), 1, "should have one HTTPS listener");
        let listener = &config.listeners[0];
        assert_eq!(listener.name, "https");
        assert_eq!(listener.protocol, "HTTPS");

        let tls_ref = listener.tls_cert_ref.as_ref().expect("tls_cert_ref should be populated");
        assert!(tls_ref.cert_pem.contains("FAKECERT"), "cert_pem should contain the certificate");
        assert!(tls_ref.key_pem.contains("FAKEKEY"), "key_pem should contain the private key");
    }

    #[test]
    fn test_compile_https_listener_without_secret_has_no_tls_cert() {
        // When the referenced secret is missing from the store, tls_cert_ref should be None.
        let store = empty_store();

        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "https-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "https-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "https".to_string(),
                    port: 443,
                    protocol: "HTTPS".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    // Reference to a secret that doesn't exist in the store
                    tls_cert_refs: vec![("default".to_string(), "missing-secret".to_string())],
                    tls_mode: None,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        let config = compile_config(&store);

        assert_eq!(config.listeners.len(), 1);
        assert!(
            config.listeners[0].tls_cert_ref.is_none(),
            "tls_cert_ref should be None when secret is missing"
        );
    }

    #[test]
    fn test_compile_http_listener_has_no_tls_cert() {
        // HTTP listeners should never have tls_cert_ref regardless of tls_cert_refs field.
        let store = empty_store();
        setup_default_gateway(&store);

        let config = compile_config(&store);

        for listener in &config.listeners {
            if listener.protocol == "HTTP" {
                assert!(
                    listener.tls_cert_ref.is_none(),
                    "HTTP listener should not have tls_cert_ref"
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // Listener port matching tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_compile_listener_port_matching_separate_routes() {
        // 3 routes on ports 80/8080/8090 with same hostname foo.com.
        // Each compiled RouteConfig must have correct listener_port and host.
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "port-gw",
            vec![
                make_listener_on_port("listener-1", Some("foo.com"), 80),
                make_listener_on_port("listener-2", Some("foo.com"), 8080),
                make_listener_on_port("listener-3", Some("foo.com"), 8090),
            ],
        );

        // Route 1: port 80 → v1
        let key1 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-port-80".to_string(),
        };
        store.http_routes.insert(
            key1,
            make_http_route(
                "default",
                vec!["foo.com"],
                vec![make_parent_ref_with_port(
                    "default",
                    "port-gw",
                    Some("listener-1"),
                    80,
                )],
                "/",
                "infra-backend-v1",
            ),
        );

        // Route 2: port 8080 → v2
        let key2 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-port-8080".to_string(),
        };
        store.http_routes.insert(
            key2,
            make_http_route(
                "default",
                vec!["foo.com"],
                vec![make_parent_ref_with_port(
                    "default",
                    "port-gw",
                    Some("listener-2"),
                    8080,
                )],
                "/",
                "infra-backend-v2",
            ),
        );

        // Route 3: port 8090 → v3
        let key3 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-port-8090".to_string(),
        };
        store.http_routes.insert(
            key3,
            make_http_route(
                "default",
                vec!["foo.com"],
                vec![make_parent_ref_with_port(
                    "default",
                    "port-gw",
                    Some("listener-3"),
                    8090,
                )],
                "/",
                "infra-backend-v3",
            ),
        );

        let config = compile_config(&store);

        // Should have 3 routes, each with foo.com and different listener_port
        assert!(
            config.routes.len() >= 3,
            "expected at least 3 routes, got {}",
            config.routes.len()
        );

        let v1_routes: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "default/infra-backend-v1")
            .collect();
        let v2_routes: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "default/infra-backend-v2")
            .collect();
        let v3_routes: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "default/infra-backend-v3")
            .collect();

        assert!(!v1_routes.is_empty(), "v1 route missing");
        assert!(!v2_routes.is_empty(), "v2 route missing");
        assert!(!v3_routes.is_empty(), "v3 route missing");

        assert_eq!(v1_routes[0].host, "foo.com");
        assert_eq!(v1_routes[0].listener_port, 80);

        assert_eq!(v2_routes[0].host, "foo.com");
        assert_eq!(v2_routes[0].listener_port, 8080);

        assert_eq!(v3_routes[0].host, "foo.com");
        assert_eq!(v3_routes[0].listener_port, 8090);
    }

    #[test]
    fn test_compute_effective_hostnames_filters_by_port() {
        // Gateway with 5 listeners on different ports/hostnames.
        // Route with parentRef port=8080 should only get hostnames from port-8080 listeners.
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "multi-gw",
            vec![
                make_listener_on_port("listener-1", Some("foo.com"), 80),
                make_listener_on_port("listener-2", Some("bar.com"), 80),
                make_listener_on_port("listener-3", Some("foo.com"), 8080),
                make_listener_on_port("listener-4", Some("bar.com"), 8080),
                make_listener_on_port("listener-5", Some("baz.com"), 8090),
            ],
        );

        // Route bound to port 8080 only
        let hr = HTTPRouteState {
            namespace: "default".to_string(),
            hostnames: vec![], // no hostname restriction on route
            parent_refs: vec![ParentRefState {
                parent_kind: ParentKind::Gateway,
                gateway_namespace: "default".to_string(),
                gateway_name: "multi-gw".to_string(),
                section_name: None,
                port: Some(8080),
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            }],
            rules: vec![],
            generation: 1,
            creation_timestamp: None,
        };

        let effective = compute_effective_hostnames(&hr, &gw_map_from_store(&store));

        // Should only include foo.com and bar.com (from port 8080 listeners)
        assert_eq!(effective.len(), 2, "expected 2 hostnames, got {:?}", effective);
        assert!(effective.contains(&"foo.com".to_string()));
        assert!(effective.contains(&"bar.com".to_string()));
        // Should NOT include baz.com (port 8090)
        assert!(!effective.contains(&"baz.com".to_string()));
    }

    #[test]
    fn test_scope_config_gives_each_gateway_its_own_root_route() {
        // HTTPRouteMultipleGateways: two Gateways with an HTTP listener on :80
        // and a dedicated `/` route each. Shared, both compile into one config
        // and conflict; per-Gateway slices must each carry exactly their own
        // route and only the backends it references.
        let store = empty_store();
        setup_gateway_with_listeners(&store, "infra", "same-namespace", vec![make_listener("http", None)]);
        setup_gateway_with_listeners(&store, "infra", "all-namespaces", vec![make_listener("http", None)]);
        store.http_routes.insert(
            NamespacedName { namespace: "infra".into(), name: "same-dedicated".into() },
            make_http_route("infra", vec![], vec![make_parent_ref("infra", "same-namespace", None)], "/", "infra-backend-v2"),
        );
        store.http_routes.insert(
            NamespacedName { namespace: "infra".into(), name: "all-dedicated".into() },
            make_http_route("infra", vec![], vec![make_parent_ref("infra", "all-namespaces", None)], "/", "infra-backend-v3"),
        );
        store.http_routes.insert(
            NamespacedName { namespace: "infra".into(), name: "shared".into() },
            make_http_route(
                "infra",
                vec![],
                vec![
                    make_parent_ref("infra", "same-namespace", None),
                    make_parent_ref("infra", "all-namespaces", None),
                ],
                "/shared",
                "infra-backend-v1",
            ),
        );

        let config = compile_config(&store);
        // Every emitted item is attributed to a Gateway.
        assert!(config.routes.iter().all(|r| !r.gateway_name.is_empty()));
        assert!(config.listeners.iter().all(|l| !l.gateway_name.is_empty()));
        assert_eq!(config.routes.len(), 4, "2 dedicated + shared on 2 parents");

        let same = scope_config(&config, "infra", "same-namespace");
        let all = scope_config(&config, "infra", "all-namespaces");

        let root = |c: &CompiledConfig| -> Vec<String> {
            c.routes
                .iter()
                .filter(|r| r.paths.iter().any(|p| p.path == "/"))
                .map(|r| r.service_name.clone())
                .collect()
        };
        assert_eq!(root(&same), vec!["infra/infra-backend-v2".to_string()]);
        assert_eq!(root(&all), vec!["infra/infra-backend-v3".to_string()]);
        assert_eq!(same.listeners.len(), 1);
        assert_eq!(all.listeners.len(), 1);
        assert!(same.routes.iter().any(|r| r.service_name == "infra/infra-backend-v1"), "shared route present");
        assert!(all.routes.iter().any(|r| r.service_name == "infra/infra-backend-v1"));

        // Backends are pruned to what each slice references.
        let backend_names = |c: &CompiledConfig| -> std::collections::BTreeSet<String> {
            c.backends.iter().map(|b| b.service_name.clone()).collect()
        };
        assert!(!backend_names(&same).contains("infra-backend-v3"));
        assert!(!backend_names(&all).contains("infra-backend-v2"));

        // Slice fingerprints are their own and differ from each other and the
        // global one; a Gateway nobody owns scopes to nothing.
        assert_ne!(same.fingerprint, 0);
        assert_ne!(same.fingerprint, all.fingerprint);
        assert_ne!(same.fingerprint, config_fingerprint(&config));
        let none = scope_config(&config, "infra", "missing");
        assert!(none.routes.is_empty() && none.listeners.is_empty() && none.backends.is_empty());

        // Recompiling identical content yields identical slice fingerprints.
        let again = compile_config(&store);
        assert_eq!(scope_config(&again, "infra", "same-namespace").fingerprint, same.fingerprint);
    }

    #[test]
    fn test_compile_listener_port_matching_no_cross_contamination() {
        // Route bound to port 8090 with sectionName=listener-4 should only get
        // foo.com, NOT bar.com (which is on a different listener at same port).
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "cross-gw",
            vec![
                make_listener_on_port("listener-3", Some("bar.com"), 8080),
                make_listener_on_port("listener-4", Some("foo.com"), 8090),
                make_listener_on_port("listener-5", Some("bar.com"), 8090),
            ],
        );

        // Route bound specifically to listener-4 on port 8090
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "route-listener-4".to_string(),
        };
        store.http_routes.insert(
            key,
            make_http_route(
                "default",
                vec!["foo.com"],
                vec![make_parent_ref_with_port(
                    "default",
                    "cross-gw",
                    Some("listener-4"),
                    8090,
                )],
                "/",
                "infra-backend-v3",
            ),
        );

        let config = compile_config(&store);

        let v3_routes: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "default/infra-backend-v3")
            .collect();

        assert_eq!(v3_routes.len(), 1, "expected exactly 1 route for v3");
        assert_eq!(v3_routes[0].host, "foo.com");
        assert_eq!(v3_routes[0].listener_port, 8090);

        // No route should have bar.com with v3 backend
        let bar_v3: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.service_name == "default/infra-backend-v3" && r.host == "bar.com")
            .collect();
        assert!(bar_v3.is_empty(), "v3 should not have bar.com route");
    }

    // -----------------------------------------------------------------------
    // GRPC route compiler tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_compile_grpc_route_listener_port() {
        // GRPC route with sectionName should resolve the correct listener_port
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "grpc-gw",
            vec![make_listener_on_port("grpc-listener", None, 8080)],
        );
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-route".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "grpc-gw".to_string(),
                    section_name: Some("grpc-listener".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some("pkg.Svc".to_string()),
                        method: Some("Call".to_string()),
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-backend".to_string(),
                        port: 50051,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.routes[0].listener_port, 8080);
        assert_eq!(config.routes[0].listener_name, "grpc-listener");
    }

    #[test]
    fn test_compile_grpc_route_header_matching() {
        // GRPC route with headers produces RouteConfig with header_matches
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-headers".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some("pkg.Svc".to_string()),
                        method: None,
                        match_type: "Exact".to_string(),
                        headers: vec![
                            ("version".to_string(), "one".to_string(), "Exact".to_string()),
                        ],
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-backend-v1".to_string(),
                        port: 50051,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.routes[0].header_matches.len(), 1);
        assert_eq!(config.routes[0].header_matches[0].name, "version");
        assert_eq!(config.routes[0].header_matches[0].value, "one");
        assert_eq!(config.routes[0].header_matches[0].match_type, "Exact");
    }

    #[test]
    fn test_compile_grpc_route_or_semantics() {
        // GRPC rule with 2 match entries produces 2 RouteConfigs (OR semantics)
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-or".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![
                        GRPCRouteMatchState {
                            service: Some("pkg.Svc".to_string()),
                            method: Some("Echo".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        },
                        GRPCRouteMatchState {
                            service: Some("pkg.Svc".to_string()),
                            method: Some("EchoTwo".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        },
                    ],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-backend".to_string(),
                        port: 50051,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 2, "2 match entries should produce 2 routes");
        // Both routes should point to the same backend
        assert!(config.routes.iter().all(|r| r.service_name == "default/grpc-backend"));
        // Paths should be different
        let paths: Vec<String> = config.routes.iter().map(|r| r.paths[0].path.clone()).collect();
        assert!(paths.contains(&"/pkg.Svc/Echo".to_string()));
        assert!(paths.contains(&"/pkg.Svc/EchoTwo".to_string()));
    }

    #[test]
    fn test_compile_grpc_route_weighted_backends() {
        // GRPC rule with 3 backends produces 1 RouteConfig with weighted_backends
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-weighted".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some("pkg.Svc".to_string()),
                        method: None,
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    backend_refs: vec![
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-v1".to_string(),
                            port: 50051,
                            weight: 70,
                            filters: vec![],
                        },
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-v2".to_string(),
                            port: 50051,
                            weight: 30,
                            filters: vec![],
                        },
                        BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-v3".to_string(),
                            port: 50051,
                            weight: 0,
                            filters: vec![],
                        },
                    ],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        // Should produce 1 route with weighted_backends (not 3 separate routes)
        assert_eq!(config.routes.len(), 1, "weighted backends should produce 1 route");
        let route = &config.routes[0];
        assert_eq!(route.service_name, "default/grpc-v1"); // primary backend
        assert_eq!(route.weighted_backends.len(), 3);
        assert_eq!(route.weighted_backends[0].service_name, "default/grpc-v1");
        assert_eq!(route.weighted_backends[0].weight, 70);
        assert_eq!(route.weighted_backends[1].service_name, "default/grpc-v2");
        assert_eq!(route.weighted_backends[1].weight, 30);
        assert_eq!(route.weighted_backends[2].service_name, "default/grpc-v3");
        assert_eq!(route.weighted_backends[2].weight, 0);
    }

    #[test]
    fn test_compile_tls_effective_hostnames() {
        // Route hostname `*.com` on listener hostname `*.example.com`
        // → effective hostname should be `*.example.com` (more specific wildcard wins)
        let store = empty_store();

        // Set up gateway with TLS Passthrough listener with hostname `*.example.com`
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "tls-pass".to_string(),
                    port: 443,
                    protocol: "TLS".to_string(),
                    hostname: Some("*.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        // TLS route with wildcard hostname `*.com` attached to that listener
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["*.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-pass".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tls-backend".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        // The effective hostname should be the intersection: *.example.com (more specific)
        assert_eq!(
            tls.sni_hostnames,
            vec!["*.example.com"],
            "expected effective hostname *.example.com from intersection of *.com and *.example.com"
        );
    }

    #[test]
    fn test_compile_tls_effective_hostname_exact_intersection() {
        // Route hostname `abc.example.com` on listener hostname `*.example.com`
        // → effective hostname should be `abc.example.com`
        let store = empty_store();

        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "tls-pass".to_string(),
                    port: 443,
                    protocol: "TLS".to_string(),
                    hostname: Some("*.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        store.tls_routes.insert(
            key,
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-pass".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tls-backend".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(
            tls.sni_hostnames,
            vec!["abc.example.com"],
            "expected effective hostname abc.example.com from intersection of *.example.com and abc.example.com"
        );
    }

    // --- TLS Terminate mode tests ---

    #[test]
    fn test_compile_tls_terminate_route_with_cert() {
        // When a TLSRoute is bound to a Terminate-mode listener with a cert,
        // the compiled route should include tls_mode="Terminate", cert_pem,
        // key_pem, and listener_port.
        let store = empty_store();

        // Add a Secret for the cert
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-secret".to_string(),
            },
            crate::store::SecretState {
                data: std::collections::HashMap::from([
                    ("tls.crt".to_string(), "CERT-PEM-DATA".to_string()),
                    ("tls.key".to_string(), "KEY-PEM-DATA".to_string()),
                ]),
            },
        );

        // Add a gateway with a TLS Terminate listener on port 8443
        store.gateways.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-gw".to_string(),
            },
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "tls-terminate".to_string(),
                    port: 8443,
                    protocol: "TLS".to_string(),
                    hostname: Some("terminate.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![("default".to_string(), "tls-secret".to_string())],
                    tls_mode: Some("Terminate".to_string()),
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        // Add a TLSRoute bound to the Terminate listener
        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-terminate-route".to_string(),
            },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["terminate.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-terminate".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "backend-svc".to_string(),
                    port: 9443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(tls.tls_mode, "Terminate");
        assert_eq!(tls.cert_pem, "CERT-PEM-DATA");
        assert_eq!(tls.key_pem, "KEY-PEM-DATA");
        assert_eq!(tls.listener_port, 8443);
        assert_eq!(tls.backend_service, "default/backend-svc");
        assert_eq!(tls.backend_port, 9443);
        assert_eq!(tls.sni_hostnames, vec!["terminate.example.com"]);
    }

    #[test]
    fn test_compile_tls_passthrough_route_has_passthrough_mode() {
        // Passthrough routes should have tls_mode="Passthrough" and no cert data.
        let store = empty_store();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-gw".to_string(),
            },
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "tls-passthrough".to_string(),
                    port: 443,
                    protocol: "TLS".to_string(),
                    hostname: Some("*.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: Some("Passthrough".to_string()),
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-pt-route".to_string(),
            },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["app.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-passthrough".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "pt-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.tls_passthrough_routes.len(), 1);
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(tls.tls_mode, "Passthrough");
        assert!(tls.cert_pem.is_empty());
        assert!(tls.key_pem.is_empty());
        assert_eq!(tls.listener_port, 443);
    }

    /// R-63: a TLS listener's hostname goes out in the Gateway's slice with
    /// the listener's port, with or without a TLSRoute.
    #[test]
    fn test_compile_tls_listener_hostname_carries_its_port() {
        let store = empty_store();
        store.gateways.insert(
            NamespacedName { namespace: "s1".to_string(), name: "web".to_string() },
            GatewayState {
                name: "web".to_string(),
                namespace: "s1".to_string(),
                listeners: vec![
                    ListenerState::accepted("http", 80, "HTTP", None),
                    ListenerState::accepted("tls", 8443, "TLS", Some("echo.example.com")),
                    ListenerState::accepted("tls-any", 9443, "TLS", None),
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
        let want = vec![TlsListenerHostname { hostname: "echo.example.com".to_string(), port: 8443 }];
        let config = compile_config(&store);
        assert_eq!(scope_config(&config, "s1", "web").tls_passthrough_listeners, want);
        assert!(scope_config(&config, "s1", "other").tls_passthrough_listeners.is_empty());
    }

    /// A TLSRoute binds to every TLS listener its parentRefs select: each
    /// matching listener of a Gateway, a ListenerSet's listeners, and only the
    /// listener on `parentRef.port` when one is given.
    #[test]
    fn test_compile_tls_route_binds_every_matching_listener() {
        let store = empty_store();
        store.gateways.insert(
            NamespacedName { namespace: "s1".to_string(), name: "web".to_string() },
            GatewayState {
                name: "web".to_string(),
                namespace: "s1".to_string(),
                listeners: vec![
                    ListenerState::accepted("tls-a", 8443, "TLS", Some("echo.example.com")),
                    ListenerState::accepted("tls-b", 9443, "TLS", Some("echo.example.com")),
                    ListenerState::accepted("tls-other", 7443, "TLS", Some("other.example.com")),
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
        store.listener_sets.insert(
            NamespacedName { namespace: "s1".to_string(), name: "extra".to_string() },
            crate::store::ListenerSetState {
                name: "extra".to_string(),
                namespace: "s1".to_string(),
                parent_gateway: NamespacedName { namespace: "s1".to_string(), name: "web".to_string() },
                listeners: vec![ListenerState::accepted("tls-c", 10443, "TLS", Some("echo.example.com"))],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        let parent = |kind: ParentKind, name: &str, port: Option<u16>| ParentRefState {
            parent_kind: kind,
            gateway_namespace: "s1".to_string(),
            gateway_name: name.to_string(),
            section_name: None,
            port,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };
        let route = |parent_refs: Vec<ParentRefState>, backend: &str| TLSRouteState {
            namespace: "s1".to_string(),
            hostnames: vec!["echo.example.com".to_string()],
            parent_refs,
            backend_refs: vec![BackendRefState { namespace: "s1".to_string(), name: backend.to_string(), port: 443, weight: 1, filters: vec![] }],
            generation: 1,
            resolved_reason: "ResolvedRefs".to_string(),
        };
        let cases: [(&str, Vec<ParentRefState>, Vec<u32>); 3] = [
            ("gateway and listenerset", vec![parent(ParentKind::Gateway, "web", None), parent(ParentKind::ListenerSet, "extra", None)], vec![8443, 9443, 10443]),
            ("parentRef port", vec![parent(ParentKind::Gateway, "web", Some(9443))], vec![9443]),
            ("listenerset only", vec![parent(ParentKind::ListenerSet, "extra", None)], vec![10443]),
        ];
        for (name, parent_refs, want) in cases {
            store.tls_routes.clear();
            store.tls_routes.insert(NamespacedName { namespace: "s1".to_string(), name: "echo".to_string() }, route(parent_refs, "echo"));
            let slice = scope_config(&compile_config(&store), "s1", "web");
            let mut got: Vec<u32> = slice.tls_passthrough_routes.iter().map(|t| t.listener_port).collect();
            got.sort();
            assert_eq!(got, want, "{name}");
            assert!(slice.tls_passthrough_routes.iter().all(|t| t.sni_hostnames == ["echo.example.com"] && t.backend_service == "s1/echo"), "{name}");
        }
    }

    /// The compiler checks `allowedRoutes.kinds` as the binders do: a route
    /// whose parentRef reads accepted (stale status) compiles onto no listener
    /// whose kinds exclude it.
    #[test]
    fn test_compile_honours_allowed_route_kinds() {
        for (kinds, want) in [(None, (1, 1, 1)), (Some(vec!["UDPRoute".to_string()]), (0, 0, 0))] {
            let store = empty_store();
            let listeners = [
                ListenerState::accepted("http", 80, "HTTP", None),
                ListenerState::accepted("tls", 8443, "TLS", Some("echo.example.com")),
                ListenerState::accepted("tcp", 9300, "TCP", None),
            ]
            .map(|mut l| {
                l.allowed_routes.kinds = kinds.clone();
                l
            });
            setup_gateway_with_listeners(&store, "default", "gw", listeners.to_vec());
            let key = |n: &str| NamespacedName { namespace: "default".to_string(), name: n.to_string() };
            store.http_routes.insert(key("http"), make_http_route("default", vec![], vec![make_parent_ref("default", "gw", None)], "/", "web"));
            store.tls_routes.insert(
                key("tls"),
                TLSRouteState {
                    namespace: "default".to_string(),
                    hostnames: vec!["echo.example.com".to_string()],
                    parent_refs: vec![make_parent_ref("default", "gw", None)],
                    backend_refs: vec![BackendRefState { namespace: "default".to_string(), name: "echo".to_string(), port: 443, weight: 1, filters: vec![] }],
                    generation: 1,
                    resolved_reason: "ResolvedRefs".to_string(),
                },
            );
            tcp_route(&store, "tcp", "gw", None, None, &[("tcp-echo", 3000, 1)], Some(1));
            let config = compile_config(&store);
            let got = (config.routes.len(), config.tls_passthrough_routes.len(), config.tcp_proxy_routes.len());
            assert_eq!(got, want, "kinds {kinds:?}");
        }
    }

    /// Conformance: TLSRouteMixedTerminationSameNamespace
    /// Gateway with 2 TLS listeners (Terminate + Passthrough) on port 8883.
    /// 2 TLS routes with no sectionName, binding by hostname.
    /// Verifies compiled config produces 2 TlsPassthroughRoute entries with
    /// correct tls_mode, cert data, listener_port, and effective hostnames.
    #[test]
    fn test_compile_tls_mixed_termination_routes() {
        let store = empty_store();

        // Add a Secret for the Terminate listener's cert
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-terminate-checks-certificate".to_string(),
            },
            crate::store::SecretState {
                data: std::collections::HashMap::from([
                    ("tls.crt".to_string(), "TERMINATE-CERT-PEM".to_string()),
                    ("tls.key".to_string(), "TERMINATE-KEY-PEM".to_string()),
                ]),
            },
        );

        // Gateway with 2 TLS listeners on port 8883
        store.gateways.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "gateway-tlsroute-mixed-termination".to_string(),
            },
            GatewayState {
                name: "gateway-tlsroute-mixed-termination".to_string(),
                namespace: "default".to_string(),
                listeners: vec![
                    ListenerState {
                        filters: Vec::new(),
                        name: "tls-terminate".to_string(),
                        port: 8883,
                        protocol: "TLS".to_string(),
                        hostname: Some("tls.example.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![("default".to_string(), "tls-terminate-checks-certificate".to_string())],
                        tls_mode: Some("Terminate".to_string()),
                    },
                    ListenerState {
                        filters: Vec::new(),
                        name: "tls-passthrough".to_string(),
                        port: 8883,
                        protocol: "TLS".to_string(),
                        hostname: Some("abc.example.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: Some("Passthrough".to_string()),
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        // TLSRoute for Terminate: tls.example.com → tcp-backend:3000
        // No sectionName — binds by hostname match
        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "gateway-conformance-mixed-terminateroute".to_string(),
            },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["tls.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "gateway-tlsroute-mixed-termination".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tcp-backend".to_string(),
                    port: 3000,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLSRoute for Passthrough: abc.example.com → tcp-backend:8443
        // No sectionName — binds by hostname match
        store.tls_routes.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "gateway-conformance-mixed-passthroughroute".to_string(),
            },
            TLSRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "gateway-tlsroute-mixed-termination".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "default".to_string(),
                    name: "tcp-backend".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let config = compile_config(&store);

        // Should produce exactly 2 TLS passthrough route entries
        assert_eq!(
            config.tls_passthrough_routes.len(),
            2,
            "expected 2 TLS routes, got {}",
            config.tls_passthrough_routes.len()
        );

        // Find the Terminate route (tls.example.com)
        let terminate_route = config
            .tls_passthrough_routes
            .iter()
            .find(|r| r.sni_hostnames.contains(&"tls.example.com".to_string()));
        assert!(
            terminate_route.is_some(),
            "should have a route with sni_hostname tls.example.com"
        );
        let terminate_route = terminate_route.unwrap();
        assert_eq!(terminate_route.tls_mode, "Terminate");
        assert_eq!(terminate_route.cert_pem, "TERMINATE-CERT-PEM");
        assert_eq!(terminate_route.key_pem, "TERMINATE-KEY-PEM");
        assert_eq!(terminate_route.listener_port, 8883);
        assert_eq!(terminate_route.backend_service, "default/tcp-backend");
        assert_eq!(terminate_route.backend_port, 3000);
        assert_eq!(
            terminate_route.listener_hostname, "tls.example.com",
            "terminate route should have listener_hostname=tls.example.com"
        );

        // Find the Passthrough route (abc.example.com)
        let passthrough_route = config
            .tls_passthrough_routes
            .iter()
            .find(|r| r.sni_hostnames.contains(&"abc.example.com".to_string()));
        assert!(
            passthrough_route.is_some(),
            "should have a route with sni_hostname abc.example.com"
        );
        let passthrough_route = passthrough_route.unwrap();
        assert_eq!(passthrough_route.tls_mode, "Passthrough");
        assert!(
            passthrough_route.cert_pem.is_empty(),
            "passthrough route should have no cert_pem"
        );
        assert!(
            passthrough_route.key_pem.is_empty(),
            "passthrough route should have no key_pem"
        );
        assert_eq!(passthrough_route.listener_port, 8883);
        assert_eq!(passthrough_route.backend_service, "default/tcp-backend");
        assert_eq!(passthrough_route.backend_port, 8443);
        assert_eq!(
            passthrough_route.listener_hostname, "abc.example.com",
            "passthrough route should have listener_hostname=abc.example.com"
        );
    }

    /// Reproduce the TLSRouteHostnameIntersection conformance test scenario.
    /// 4 gateways on port 443, 7 TLS routes — verifies compilation produces
    /// all passthrough routes with correct effective hostnames.
    #[test]
    fn test_compile_tls_hostname_intersection_conformance() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";

        // Helper to make a TLS Passthrough listener on port 443
        fn make_tls_listener(name: &str, hostname: Option<&str>) -> ListenerState {
            ListenerState {
                filters: Vec::new(),
                name: name.to_string(),
                port: 443,
                protocol: "TLS".to_string(),
                hostname: hostname.map(|s| s.to_string()),
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: vec![],
                tls_mode: Some("Passthrough".to_string()),
            }
        }

        // Gateway 1: exact hostname "abc.example.com"
        setup_gateway_with_listeners(
            &store, ns, "gw-tlsroute-exact-hostname-x-1",
            vec![make_tls_listener("listener-exact-hostname", Some("abc.example.com"))],
        );
        // Gateway 2: wildcard "*.example.com"
        setup_gateway_with_listeners(
            &store, ns, "gw-tlsroute-more-specific-wc-hostname-x-2",
            vec![make_tls_listener("listener-more-specific-wc-hostname", Some("*.example.com"))],
        );
        // Gateway 3: wildcard "*.com"
        setup_gateway_with_listeners(
            &store, ns, "gw-tlsroute-less-specific-wc-hostname-x-3",
            vec![make_tls_listener("listener-less-specific-wc-hostname", Some("*.com"))],
        );
        // Gateway 4: no hostname (matches all)
        setup_gateway_with_listeners(
            &store, ns, "gw-tlsroute-empty-hostname-x-4",
            vec![make_tls_listener("listener-empty-hostname", None)],
        );

        // TLS Route 1: *.example.com → gw1 (exact "abc.example.com")
        // Intersection: abc.example.com (exact wins over wildcard)
        store.tls_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "tlsroute-more-specific-wc-hostname-x-1".to_string() },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["*.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-exact-hostname-x-1".to_string(),
                    section_name: Some("listener-exact-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 2: abc.example.com → gw2 (wildcard "*.example.com")
        // Intersection: abc.example.com
        store.tls_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "tlsroute-exact-hostname-x-2".to_string() },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-more-specific-wc-hostname-x-2".to_string(),
                    section_name: Some("listener-more-specific-wc-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 3: *.com → gw2 (wildcard "*.example.com")
        // Intersection: *.example.com (more specific wildcard)
        store.tls_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "tlsroute-less-specific-wc-hostname-x-2".to_string() },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["*.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-more-specific-wc-hostname-x-2".to_string(),
                    section_name: Some("listener-more-specific-wc-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend-2".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 4: abc.example.com → gw3 (wildcard "*.com")
        // Intersection: abc.example.com
        store.tls_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "tlsroute-exact-hostname-x-3".to_string() },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-less-specific-wc-hostname-x-3".to_string(),
                    section_name: Some("listener-less-specific-wc-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 5: *.example.com → gw3 (wildcard "*.com")
        // Intersection: *.example.com
        store.tls_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "tlsroute-more-specific-wc-hostname-x-3".to_string() },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["*.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-less-specific-wc-hostname-x-3".to_string(),
                    section_name: Some("listener-less-specific-wc-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend-2".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 6: abc.example.com → gw4 (no hostname)
        // Intersection: abc.example.com
        store.tls_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "tlsroute-exact-hostname-x-4".to_string() },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-empty-hostname-x-4".to_string(),
                    section_name: Some("listener-empty-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // TLS Route 7: *.com → gw4 (no hostname)
        // Intersection: *.com (route hostname preserved)
        store.tls_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "tlsroute-less-specific-wc-hostname-x-4".to_string() },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["*.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "gw-tlsroute-empty-hostname-x-4".to_string(),
                    section_name: Some("listener-empty-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend-2".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Add endpoints for both backends
        store.endpoints.insert(
            ServiceKey { namespace: ns.to_string(), name: "tls-backend".to_string(), port: 443 },
            vec![BackendEndpoint { address: "10.0.0.1".to_string(), port: 443 }],
        );
        store.endpoints.insert(
            ServiceKey { namespace: ns.to_string(), name: "tls-backend-2".to_string(), port: 443 },
            vec![BackendEndpoint { address: "10.0.0.2".to_string(), port: 443 }],
        );

        let config = compile_config(&store);

        // Should produce 7 TLS passthrough routes
        assert_eq!(
            config.tls_passthrough_routes.len(), 7,
            "expected 7 TLS passthrough routes, got {}. Routes: {:?}",
            config.tls_passthrough_routes.len(),
            config.tls_passthrough_routes.iter().map(|r| (&r.sni_hostnames, &r.listener_name)).collect::<Vec<_>>()
        );

        // Verify key intersection results by checking effective hostnames
        // Route 1: *.example.com on exact "abc.example.com" → intersection = abc.example.com
        let r1 = config.tls_passthrough_routes.iter()
            .find(|r| r.listener_name == "listener-exact-hostname" && r.backend_service == "gateway-conformance-infra/tls-backend")
            .expect("route 1 should exist");
        assert!(
            r1.sni_hostnames.contains(&"abc.example.com".to_string()),
            "route 1 should intersect to abc.example.com, got {:?}", r1.sni_hostnames
        );

        // All routes should be Passthrough mode on port 443
        for r in &config.tls_passthrough_routes {
            assert_eq!(r.tls_mode, "Passthrough", "all routes should be Passthrough");
            assert_eq!(r.listener_port, 443, "all routes should be on port 443");
        }
    }

    /// Verify the full compilation loop pipeline delivers TLS passthrough routes
    /// through the watch channel. This tests the exact path that was failing in
    /// production: store update → notify_change → compilation_loop → watch → receiver.
    #[tokio::test]
    async fn test_compilation_loop_tls_passthrough_through_watch() {
        let store = Arc::new(ConfigStore::new());
        let gw = NamespacedName { namespace: "default".into(), name: "tls-gw".into() };
        let mut rx = store.subscribe_slice(&gw);
        let handle = tokio::spawn(compilation_loop(Arc::clone(&store), crate::health::Health::synced(), std::future::ready(())));

        // Simulate what reconcilers do: add gateway + TLS route + endpoints
        let ns = "default";
        store.gateways.insert(
            NamespacedName { namespace: ns.to_string(), name: "tls-gw".to_string() },
            GatewayState {
                name: "tls-gw".to_string(),
                namespace: ns.to_string(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "tls-listener".to_string(),
                    port: 443,
                    protocol: "TLS".to_string(),
                    hostname: Some("secure.example.com".to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: Some("Passthrough".to_string()),
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
        store.tls_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "tls-route".to_string() },
            TLSRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["secure.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "tls-gw".to_string(),
                    section_name: Some("tls-listener".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: ns.to_string(),
                    name: "tls-backend".to_string(),
                    port: 443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );
        store.endpoints.insert(
            ServiceKey { namespace: ns.to_string(), name: "tls-backend".to_string(), port: 443 },
            vec![BackendEndpoint { address: "10.0.0.1".to_string(), port: 443 }],
        );

        // Trigger compilation
        store.notify_change();

        // Wait for compiled config through watch channel
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .expect("timeout waiting for compiled config")
            .expect("watch closed");
        let config = rx.borrow_and_update().clone();

        assert_eq!(config.version, 1);
        assert_eq!(
            config.tls_passthrough_routes.len(), 1,
            "should have 1 TLS passthrough route, got {}", config.tls_passthrough_routes.len()
        );
        let tls = &config.tls_passthrough_routes[0];
        assert_eq!(tls.sni_hostnames, vec!["secure.example.com"]);
        assert_eq!(tls.backend_service, "default/tls-backend");
        assert_eq!(tls.tls_mode, "Passthrough");
        assert_eq!(tls.listener_port, 443);

        // A data plane connecting now (a new subscriber) starts from the latest slice.
        let latest = store.subscribe_slice(&gw).borrow().clone();
        assert_eq!(latest.version, 1, "a new subscriber gets the latest slice");
        assert_eq!(latest.tls_passthrough_routes.len(), 1);

        handle.abort();
    }

    /// Reproduce HTTPRouteHTTPSListener conformance test:
    /// Gateway with multiple HTTPS listeners (port 443), one with hostname restriction.
    /// HTTPRoute with no hostname attaches to hostname-specific listener via sectionName.
    /// The route should inherit the listener's hostname and compile with listener_port=443.
    #[test]
    fn test_compile_httproute_https_listener_hostname_inheritance() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";

        // Gateway: same-namespace-with-https-listener
        // 2 HTTPS listeners on port 443
        setup_gateway_with_listeners(&store, ns, "same-namespace-with-https-listener", vec![
            ListenerState {
                filters: Vec::new(),
                name: "https".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                hostname: None, // matches all
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: vec![],
                tls_mode: Some("Terminate".to_string()),
            },
            ListenerState {
                filters: Vec::new(),
                name: "https-with-hostname".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                hostname: Some("second-example.org".to_string()),
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: vec![],
                tls_mode: Some("Terminate".to_string()),
            },
        ]);

        // HTTPRoute 1: hostname "example.org" on "https" listener
        store.http_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "httproute-https-test".to_string() },
            HTTPRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["example.org".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "same-namespace-with-https-listener".to_string(),
                    section_name: Some("https".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.to_string(),
                        name: "infra-backend-v1".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // HTTPRoute 2: NO hostname, attaches to "https-with-hostname" listener
        // Should inherit listener's hostname "second-example.org"
        store.http_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: "httproute-https-test-no-hostname".to_string() },
            HTTPRouteState {
                namespace: ns.to_string(),
                hostnames: vec![], // no hostname — inherits from listener
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: ns.to_string(),
                    gateway_name: "same-namespace-with-https-listener".to_string(),
                    section_name: Some("https-with-hostname".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.to_string(),
                        name: "infra-backend-v2".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Should have routes for both hostnames
        let v1_route = config.routes.iter().find(|r| r.service_name == "gateway-conformance-infra/infra-backend-v1");
        let v2_route = config.routes.iter().find(|r| r.service_name == "gateway-conformance-infra/infra-backend-v2");

        assert!(v1_route.is_some(), "should have route for infra-backend-v1");
        assert!(v2_route.is_some(), "should have route for infra-backend-v2, routes: {:?}",
            config.routes.iter().map(|r| (&r.host, &r.service_name, r.listener_port)).collect::<Vec<_>>());

        let v1 = v1_route.unwrap();
        assert_eq!(v1.host, "example.org");
        assert_eq!(v1.listener_port, 443, "HTTPS listener route should have listener_port=443");

        let v2 = v2_route.unwrap();
        assert_eq!(v2.host, "second-example.org", "route with no hostname should inherit listener hostname");
        assert_eq!(v2.listener_port, 443, "HTTPS listener route should have listener_port=443");
    }

    // ========================================================================
    // Policy compiler tests
    // ========================================================================

    /// Helper: insert an HTTPRoute named `route_name` in namespace `ns` with a
    /// single backend named `backend`, attached to the default gateway.
    fn setup_route_with_backend(
        store: &ConfigStore,
        ns: &str,
        route_name: &str,
        backend: &str,
    ) {
        let parent = setup_default_gateway(store);
        store.http_routes.insert(
            NamespacedName { namespace: ns.to_string(), name: route_name.to_string() },
            make_http_route(ns, vec!["example.com"], vec![parent], "/", backend),
        );
    }

    /// Helper: build a PolicyTargetKey targeting an HTTPRoute.
    fn route_target(ns: &str, name: &str) -> PolicyTargetKey {
        PolicyTargetKey {
            group: "gateway.networking.k8s.io".to_string(),
            kind: "HTTPRoute".to_string(),
            namespace: ns.to_string(),
            name: name.to_string(),
            section_name: None,
        }
    }

    /// Helper: build a PolicyTargetKey targeting a Service.
    fn service_target(ns: &str, name: &str) -> PolicyTargetKey {
        PolicyTargetKey {
            group: String::new(),
            kind: "Service".to_string(),
            namespace: ns.to_string(),
            name: name.to_string(),
            section_name: None,
        }
    }

    /// Helper: store a TrafficPolicy `name` in "default" on `targets`, created
    /// at `created` (older wins), with the members `set` gives it.
    fn put_traffic(
        store: &ConfigStore,
        name: &str,
        created: i64,
        targets: Vec<PolicyTargetKey>,
        set: impl FnOnce(&mut crate::store::TrafficPolicyState),
    ) {
        let mut policy = crate::store::TrafficPolicyState::on(targets, created);
        set(&mut policy);
        store.traffic_policies.insert(NamespacedName { namespace: "default".to_string(), name: name.to_string() }, policy);
    }

    fn retry(attempts: u32, codes: &[u32]) -> Option<crate::store::TrafficRetryState> {
        Some(crate::store::TrafficRetryState { attempts, codes: codes.to_vec() })
    }

    // ---- TrafficPolicy retry -----------------------------------------------

    #[test]
    fn test_traffic_policy_retry_applies_to_matching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        put_traffic(&store, "retry-pol", 100, vec![route_target("default", "my-route")], |p| p.retry = retry(3, &[502, 503]));

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.max_retries, 3);
        assert_eq!(route.retry_codes, vec![502, 503]);
        assert!(route.retry_on.is_empty(), "connection failures are retried while attempts remain");
    }

    #[test]
    fn test_httproute_rule_retry_compiles_to_max_retries_and_codes_and_beats_traffic_policy() {
        // httproute-retry.yaml, plus a TrafficPolicy retry on the same route that must lose.
        let store = empty_store();
        setup_route_with_backend(&store, "default", "retries", "infra-backend-v3");
        {
            let key = NamespacedName { namespace: "default".into(), name: "retries".into() };
            let mut route = store.http_routes.get(&key).unwrap().clone();
            route.rules[0].retry = Some(crate::store::RouteRetryState { codes: vec![500, 502, 503, 504], attempts: 2 });
            store.http_routes.insert(key, route);
        }
        put_traffic(&store, "retry-pol", 100, vec![route_target("default", "retries")], |p| p.retry = retry(7, &[429]));
        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/infra-backend-v3").unwrap();
        assert_eq!(route.max_retries, 2, "rule attempts, not the policy's 7");
        assert_eq!(route.retry_codes, vec![500, 502, 503, 504], "rule codes, not the policy's");

        // Without a rule-level retry the policy applies.
        let store = empty_store();
        setup_route_with_backend(&store, "default", "plain", "backend-v1");
        put_traffic(&store, "retry-pol", 100, vec![route_target("default", "plain")], |p| p.retry = retry(7, &[]));
        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.max_retries, 7);
        assert!(route.retry_codes.is_empty());
    }

    #[test]
    fn test_traffic_policy_retry_does_not_apply_to_nonmatching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        put_traffic(&store, "retry-pol", 100, vec![route_target("default", "other-route")], |p| p.retry = retry(5, &[503]));

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.max_retries, 0);
        assert!(route.retry_codes.is_empty());
    }

    #[test]
    fn test_traffic_policy_conflict_on_a_route_applies_only_the_oldest() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        put_traffic(&store, "newer", 200, vec![route_target("default", "my-route")], |p| {
            p.retry = retry(9, &[]);
            p.rate_limit = Some(crate::store::TrafficRateLimitState { requests_per_second: 1, per_client: false });
        });
        put_traffic(&store, "older", 100, vec![route_target("default", "my-route")], |p| p.retry = retry(2, &[]));

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.max_retries, 2, "the older policy wins the target");
        assert!(route.rate_limit.is_none(), "the losing policy contributes nothing, not even members the winner lacks");
    }

    #[test]
    fn test_traffic_policy_with_several_targets_applies_to_each_it_wins() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "a", "backend-a");
        setup_route_with_backend(&store, "default", "b", "backend-b");
        put_traffic(&store, "both", 200, vec![route_target("default", "a"), route_target("default", "b")], |p| p.retry = retry(4, &[]));
        put_traffic(&store, "only-b", 100, vec![route_target("default", "b")], |p| p.retry = retry(1, &[]));

        let config = compile_config(&store);
        let on = |svc: &str| config.routes.iter().find(|r| r.service_name == format!("default/{svc}")).unwrap().max_retries;
        assert_eq!(on("backend-a"), 4, "uncontested on a");
        assert_eq!(on("backend-b"), 1, "the older single-target policy wins b");
    }

    // ---- IPAllowlistPolicy -------------------------------------------------

    #[test]
    fn test_ip_allowlist_policy_applies_to_matching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        store.ip_allowlist_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "ip-pol".to_string() },
            IPAllowlistPolicyState {
                target: route_target("default", "my-route"),
                allow_cidrs: vec!["10.0.0.0/8".to_string()],
                deny_cidrs: vec!["10.0.1.0/24".to_string()],
                trusted_proxy_cidrs: vec![],
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        let ip_cfg = route.ip_allowlist.as_ref().expect("ip_allowlist should be set");
        assert_eq!(ip_cfg.allow_cidrs, vec!["10.0.0.0/8".to_string()]);
        assert_eq!(ip_cfg.deny_cidrs, vec!["10.0.1.0/24".to_string()]);
    }

    #[test]
    fn test_ip_allowlist_policy_does_not_apply_to_nonmatching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        store.ip_allowlist_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "ip-pol".to_string() },
            IPAllowlistPolicyState {
                target: route_target("default", "other-route"),
                allow_cidrs: vec!["10.0.0.0/8".to_string()],
                deny_cidrs: vec![],
                trusted_proxy_cidrs: vec![],
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert!(route.ip_allowlist.is_none(), "ip_allowlist should not be set for non-matching route");
    }

    #[test]
    fn test_ip_allowlist_policy_not_accepted_does_not_apply() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        store.ip_allowlist_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "ip-pol".to_string() },
            IPAllowlistPolicyState {
                target: route_target("default", "my-route"),
                allow_cidrs: vec!["10.0.0.0/8".to_string()],
                deny_cidrs: vec![],
                trusted_proxy_cidrs: vec![],
                generation: 1,
                creation_timestamp: None,
                accepted: false,
            },
        );

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert!(route.ip_allowlist.is_none(), "ip_allowlist should not be set for non-accepted policy");
    }

    // ---- RequestBodySizeLimitPolicy ----------------------------------------

    #[test]
    fn test_body_size_limit_policy_applies_to_matching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        store.request_body_size_limit_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "bsl-pol".to_string() },
            RequestBodySizeLimitPolicyState {
                target: route_target("default", "my-route"),
                max_bytes: 1_048_576,
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.max_request_body_bytes, 1_048_576);
    }

    #[test]
    fn test_body_size_limit_policy_does_not_apply_to_nonmatching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        store.request_body_size_limit_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "bsl-pol".to_string() },
            RequestBodySizeLimitPolicyState {
                target: route_target("default", "other-route"),
                max_bytes: 1_048_576,
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.max_request_body_bytes, 0, "default should be 0 when no policy matches");
    }

    #[test]
    fn test_body_size_limit_policy_not_accepted_does_not_apply() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        store.request_body_size_limit_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "bsl-pol".to_string() },
            RequestBodySizeLimitPolicyState {
                target: route_target("default", "my-route"),
                max_bytes: 1_048_576,
                generation: 1,
                creation_timestamp: None,
                accepted: false,
            },
        );

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.max_request_body_bytes, 0, "non-accepted policy should not set body size limit");
    }

    // ---- HealthCheckPolicy -------------------------------------------------

    #[test]
    fn test_health_check_policy_applies_to_matching_service() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        // Add endpoints so the backend appears in compiled config
        store.endpoints.insert(
            ServiceKey { namespace: "default".to_string(), name: "backend-v1".to_string(), port: 8080 },
            vec![BackendEndpoint { address: "10.0.0.1".to_string(), port: 8080 }],
        );

        store.health_check_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "hc-pol".to_string() },
            HealthCheckPolicyState {
                target: service_target("default", "backend-v1"),
                path: "/healthz".to_string(),
                interval_secs: 10,
                timeout_secs: 5,
                healthy_threshold: 3,
                unhealthy_threshold: 2,
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        let config = compile_config(&store);
        let bg = config.backends.iter()
            .find(|b| b.service_name == "default/backend-v1")
            .expect("backend-v1 should exist");
        let hc = bg.health_check.as_ref().expect("health_check should be set on BackendGroup");
        assert_eq!(hc.path, "/healthz");
        assert_eq!(hc.interval_secs, 10);
        assert_eq!(hc.timeout_secs, 5);
        assert_eq!(hc.healthy_threshold, 3);
        assert_eq!(hc.unhealthy_threshold, 2);
    }

    #[test]
    fn test_health_check_policy_does_not_apply_to_nonmatching_service() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        store.endpoints.insert(
            ServiceKey { namespace: "default".to_string(), name: "backend-v1".to_string(), port: 8080 },
            vec![BackendEndpoint { address: "10.0.0.1".to_string(), port: 8080 }],
        );

        store.health_check_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "hc-pol".to_string() },
            HealthCheckPolicyState {
                target: service_target("default", "other-service"),
                path: "/healthz".to_string(),
                interval_secs: 10,
                timeout_secs: 5,
                healthy_threshold: 3,
                unhealthy_threshold: 2,
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        let config = compile_config(&store);
        let bg = config.backends.iter()
            .find(|b| b.service_name == "default/backend-v1")
            .expect("backend-v1 should exist");
        assert!(bg.health_check.is_none(), "health_check should not be set for non-matching service");
    }

    #[test]
    fn test_health_check_policy_not_accepted_does_not_apply() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        store.endpoints.insert(
            ServiceKey { namespace: "default".to_string(), name: "backend-v1".to_string(), port: 8080 },
            vec![BackendEndpoint { address: "10.0.0.1".to_string(), port: 8080 }],
        );

        store.health_check_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "hc-pol".to_string() },
            HealthCheckPolicyState {
                target: service_target("default", "backend-v1"),
                path: "/healthz".to_string(),
                interval_secs: 10,
                timeout_secs: 5,
                healthy_threshold: 3,
                unhealthy_threshold: 2,
                generation: 1,
                creation_timestamp: None,
                accepted: false,
            },
        );

        let config = compile_config(&store);
        let bg = config.backends.iter()
            .find(|b| b.service_name == "default/backend-v1")
            .expect("backend-v1 should exist");
        assert!(bg.health_check.is_none(), "non-accepted health check policy should not apply");
    }

    #[test]
    fn test_health_check_policy_on_backend_group_not_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");

        store.endpoints.insert(
            ServiceKey { namespace: "default".to_string(), name: "backend-v1".to_string(), port: 8080 },
            vec![BackendEndpoint { address: "10.0.0.1".to_string(), port: 8080 }],
        );

        store.health_check_policies.insert(
            NamespacedName { namespace: "default".to_string(), name: "hc-pol".to_string() },
            HealthCheckPolicyState {
                target: service_target("default", "backend-v1"),
                path: "/healthz".to_string(),
                interval_secs: 10,
                timeout_secs: 5,
                healthy_threshold: 3,
                unhealthy_threshold: 2,
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        let config = compile_config(&store);
        // HealthCheck is on BackendGroup, not on RouteConfig
        let bg = config.backends.iter()
            .find(|b| b.service_name == "default/backend-v1")
            .expect("backend-v1 should exist");
        assert!(bg.health_check.is_some(), "health_check should be on BackendGroup");

        // RouteConfig should NOT have a health_check field (it doesn't exist on RouteConfig proto)
        // This is verified structurally: HealthCheckConfig only appears on BackendGroup.
    }

    fn cors_from(origin: &str, credentials: bool, max_age: u32) -> Option<crate::store::TrafficCorsState> {
        Some(crate::store::TrafficCorsState {
            allow_origins: vec![origin.to_string()],
            allow_methods: vec!["GET".to_string(), "POST".to_string()],
            allow_headers: vec!["Content-Type".to_string()],
            expose_headers: vec!["X-Custom".to_string()],
            allow_credentials: credentials,
            max_age,
        })
    }

    // ---- TrafficPolicy cors ------------------------------------------------

    #[test]
    fn test_traffic_policy_cors_applies_to_matching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        put_traffic(&store, "cors-pol", 100, vec![route_target("default", "my-route")], |p| {
            p.cors = cors_from("https://example.com", true, 3600)
        });

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        let cors = route.cors.as_ref().expect("cors should be set");
        assert_eq!(cors.allow_origins, vec!["https://example.com".to_string()]);
        assert_eq!(cors.allow_methods, vec!["GET".to_string(), "POST".to_string()]);
        assert_eq!(cors.allow_headers, vec!["Content-Type".to_string()]);
        assert_eq!(cors.expose_headers, vec!["X-Custom".to_string()]);
        assert!(cors.allow_credentials);
        assert_eq!(cors.max_age, 3600);
    }

    #[test]
    fn test_traffic_policy_cors_does_not_apply_to_nonmatching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        put_traffic(&store, "cors-pol", 100, vec![route_target("default", "other-route")], |p| {
            p.cors = cors_from("https://example.com", false, 0)
        });

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert!(route.cors.is_none(), "cors should not be set for non-matching route");
    }

    #[test]
    fn test_cors_filter_takes_precedence_over_traffic_policy_cors() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);

        // Create a route WITH a CORS filter on the rule
        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "my-route".to_string() },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["example.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::CORS {
                        allow_origins: vec!["https://filter-origin.com".to_string()],
                        allow_methods: vec!["DELETE".to_string()],
                        allow_headers: vec!["Authorization".to_string()],
                        expose_headers: vec![],
                        allow_credentials: false,
                        max_age: Some(600),
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-v1".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Also add a TrafficPolicy cors targeting the same route
        put_traffic(&store, "cors-pol", 100, vec![route_target("default", "my-route")], |p| {
            p.cors = cors_from("https://policy-origin.com", true, 3600)
        });

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        let cors = route.cors.as_ref().expect("cors should be set from filter");
        // Filter CORS should win over policy CORS
        assert_eq!(cors.allow_origins, vec!["https://filter-origin.com".to_string()],
            "filter-level CORS should take precedence over the policy");
        assert_eq!(cors.allow_methods, vec!["DELETE".to_string()]);
        assert!(!cors.allow_credentials, "filter credentials=false should win over policy credentials=true");
    }

    fn timeouts(request_ms: u64, backend_request_ms: u64, connect_ms: u64) -> Option<crate::store::TrafficTimeoutsState> {
        Some(crate::store::TrafficTimeoutsState { request_ms, backend_request_ms, connect_ms })
    }

    // ---- TrafficPolicy timeouts --------------------------------------------

    #[test]
    fn test_traffic_policy_timeouts_apply_to_matching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        put_traffic(&store, "timeout-pol", 100, vec![route_target("default", "my-route")], |p| p.timeouts = timeouts(5000, 3000, 1000));

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.request_timeout_ms, 5000);
        assert_eq!(route.backend_request_timeout_ms, 3000);
        let t = route.timeouts.as_ref().expect("timeouts should be set");
        assert_eq!(t.connect_timeout_ms, 1000);
    }

    #[test]
    fn test_traffic_policy_timeouts_do_not_apply_to_nonmatching_route() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        put_traffic(&store, "timeout-pol", 100, vec![route_target("default", "other-route")], |p| p.timeouts = timeouts(5000, 3000, 1000));

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.request_timeout_ms, 0);
        assert_eq!(route.backend_request_timeout_ms, 0);
        assert!(route.timeouts.is_none(), "timeouts should not be set for non-matching route");
    }

    #[test]
    fn test_traffic_policy_unset_timeouts_leave_the_route_alone() {
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        // Only connect is set; request and backendRequest are not.
        put_traffic(&store, "timeout-pol", 100, vec![route_target("default", "my-route")], |p| p.timeouts = timeouts(0, 0, 2000));

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.request_timeout_ms, 0);
        assert_eq!(route.backend_request_timeout_ms, 0);
        let t = route.timeouts.as_ref().expect("timeouts should be set for connect");
        assert_eq!(t.connect_timeout_ms, 2000);
    }

    #[test]
    fn test_httproute_rule_timeouts_beat_traffic_policy_timeouts_field_by_field() {
        // docs/policies.md: a rule's own `timeouts` take precedence over the
        // policy; the policy fills in what the rule leaves unset.
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        {
            let key = NamespacedName { namespace: "default".into(), name: "my-route".into() };
            let mut route = store.http_routes.get(&key).unwrap().clone();
            route.rules[0].request_timeout_ms = Some(10_000);
            store.http_routes.insert(key, route);
        }
        put_traffic(&store, "timeout-pol", 100, vec![route_target("default", "my-route")], |p| p.timeouts = timeouts(60_000, 4_000, 1_500));

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.request_timeout_ms, 10_000, "the rule's request timeout, not the policy's");
        assert_eq!(route.backend_request_timeout_ms, 4_000, "the rule sets none, so the policy's applies");
        assert_eq!(route.timeouts.as_ref().map(|t| t.connect_timeout_ms), Some(1_500), "rules have no connect timeout");
    }

    #[test]
    fn test_route_traffic_policy_members_fall_back_to_the_gateways_policy() {
        // Old behaviour kept: a route with a TimeoutPolicy and a Gateway with a
        // RetryPolicy got both. Now: the route's TrafficPolicy sets timeouts,
        // the Gateway's sets retry and timeouts; the route takes its own
        // timeouts and the Gateway's retry.
        let store = empty_store();
        setup_route_with_backend(&store, "default", "my-route", "backend-v1");
        let gw = PolicyTargetKey::of("Gateway", "default", "test-gw");
        put_traffic(&store, "gw-defaults", 100, vec![gw], |p| {
            p.timeouts = timeouts(30_000, 0, 0);
            p.retry = retry(2, &[503]);
        });
        put_traffic(&store, "route-own", 200, vec![route_target("default", "my-route")], |p| p.timeouts = timeouts(5_000, 0, 0));

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.service_name == "default/backend-v1").unwrap();
        assert_eq!(route.request_timeout_ms, 5_000, "the route's own policy");
        assert_eq!((route.max_retries, route.retry_codes.clone()), (2, vec![503]), "the Gateway's retry fills in");
    }

    #[test]
    fn test_api_key_policy_uses_secret_values_not_keys() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        let route_key = NamespacedName {
            namespace: "default".to_string(),
            name: "protected-route".to_string(),
        };
        store.http_routes.insert(
            route_key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Secret with key "my-label" and value "sk-secret-token-123"
        let mut secret_data = std::collections::HashMap::new();
        secret_data.insert("my-label".to_string(), "sk-secret-token-123".to_string());
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "api-secret".to_string(),
            },
            SecretState { data: secret_data },
        );

        // APIKeyAuthPolicy targeting the route
        store.api_key_auth_policies.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "ak-policy".to_string(),
            },
            ApiKeyAuthPolicyState {
                target: PolicyTargetKey {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                    name: "protected-route".to_string(),
                    section_name: None,
                },
                secret_namespace: "default".to_string(),
                secret_name: "api-secret".to_string(),
                header_name: "X-API-Key".to_string(),
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        let config = compile_config(&store);
        let route = &config.routes[0];
        let auth = route.auth.as_ref().expect("route should have auth");
        match auth.auth_type.as_ref().unwrap() {
            auth_config::AuthType::ApiKey(ak) => {
                assert!(
                    ak.valid_keys.contains(&"sk-secret-token-123".to_string()),
                    "valid_keys should contain the secret VALUE, got: {:?}",
                    ak.valid_keys
                );
                assert!(
                    !ak.valid_keys.contains(&"my-label".to_string()),
                    "valid_keys should NOT contain the secret KEY name"
                );
            }
            other => panic!("expected ApiKey auth, got {:?}", other),
        }
    }

    /// How many credentials (Basic users, API keys or JWT issuers) a route
    /// accepts, or for ExtAuth 1 when it may call its service and 0 when it
    /// refuses everything; `None` when it has no auth at all.
    fn accepted_credentials(route: &RouteConfig) -> Option<usize> {
        if let Some(ext) = &route.ext_auth {
            return Some(usize::from(!ext.service_name.is_empty()));
        }
        Some(match route.auth.as_ref()?.auth_type.as_ref()? {
            auth_config::AuthType::BasicAuth(b) => b.credentials.len(),
            auth_config::AuthType::ApiKey(k) => k.valid_keys.len(),
            auth_config::AuthType::Jwt(j) => j.providers.len(),
        })
    }

    /// R-4, R-5: an auth policy whose Secret is missing, whose cross-namespace
    /// Secret has no ReferenceGrant, or whose spec is invalid stays on its
    /// route and accepts no credential (every request gets 401). Runs the
    /// real reconcilers into the store, then compiles.
    #[test]
    fn test_unresolved_auth_policy_keeps_its_route_closed() {
        use crate::policy_types::*;
        use crate::store::{ReferenceGrantFrom, ReferenceGrantState, ReferenceGrantTo};
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta};

        let target = PolicyTargetRef { group: "gateway.networking.k8s.io".into(), kind: "HTTPRoute".into(), name: "api".into(), section_name: None };
        let meta = || ObjectMeta { name: Some("auth".into()), namespace: Some("default".into()), generation: Some(1), ..Default::default() };
        let secret_ref = |ns: Option<&str>| SecretRef { name: "creds".into(), namespace: ns.map(str::to_string) };
        let basic = |ns: Option<&str>| {
            let p = BasicAuthPolicy { metadata: meta(), spec: BasicAuthPolicySpec { target_ref: target.clone(), basic_auth: BasicAuthSpec { secret_ref: secret_ref(ns), realm: None } }, status: None };
            move |s: &ConfigStore| crate::reconcilers::basic_auth_policy::reconcile_inner(&p, s).unwrap()
        };
        let api_key = |ns: Option<&str>| {
            let p = APIKeyAuthPolicy { metadata: meta(), spec: APIKeyAuthPolicySpec { target_ref: target.clone(), api_key: ApiKeySpec { secret_ref: secret_ref(ns), header_name: None } }, status: None };
            move |s: &ConfigStore| crate::reconcilers::api_key_auth_policy::reconcile_inner(&p, s).unwrap()
        };
        let secret = |s: &ConfigStore, ns: &str| {
            let data = HashMap::from([("alice".to_string(), "value".to_string())]);
            s.secrets.insert(NamespacedName { namespace: ns.into(), name: "creds".into() }, SecretState { data });
        };
        let grant = |s: &ConfigStore, kind: &str| {
            s.reference_grants.insert(
                NamespacedName { namespace: "vault".into(), name: "allow".into() },
                ReferenceGrantState {
                    namespace: "vault".into(),
                    from: vec![ReferenceGrantFrom { group: "portus-gateway.dev".into(), kind: kind.into(), namespace: "default".into() }],
                    to: vec![ReferenceGrantTo { group: String::new(), kind: "Secret".into(), name: None }],
                },
            );
        };
        let jwt_target = target.clone();
        let ext_target = target.clone();
        let ext = move |ns: Option<&str>, path: &str| {
            let backend_ref = ServiceBackendRef { name: "oauth2-proxy".into(), namespace: ns.map(str::to_string), port: 4180 };
            let spec = ExtAuthPolicySpec { target_ref: ext_target.clone(), ext_auth: ExtAuthSpec { backend_ref, path: Some(path.into()), ..Default::default() } };
            let p = ExtAuthPolicy { metadata: meta(), spec, status: None };
            move |s: &ConfigStore| crate::reconcilers::ext_auth_policy::reconcile_inner(&p, s).unwrap()
        };
        let service_grant = |s: &ConfigStore| {
            s.reference_grants.insert(
                NamespacedName { namespace: "vault".into(), name: "allow".into() },
                ReferenceGrantState {
                    namespace: "vault".into(),
                    from: vec![ReferenceGrantFrom { group: "portus-gateway.dev".into(), kind: "ExtAuthPolicy".into(), namespace: "default".into() }],
                    to: vec![ReferenceGrantTo { group: String::new(), kind: "Service".into(), name: None }],
                },
            );
        };
        let no_grant = |s: &ConfigStore| {
            s.reference_grants.clear();
        };
        type Step = Box<dyn Fn(&ConfigStore)>;
        type Reconcile = Box<dyn Fn(&ConfigStore) -> Vec<Condition>>;
        // (case, store before reconcile, reconcile, store after reconcile, credentials compiled, condition reported)
        type Case = (&'static str, Step, Reconcile, Step, usize, (&'static str, &'static str, &'static str));
        let cases: Vec<Case> = vec![
            ("basic: Secret missing", Box::new(|_| {}), Box::new(basic(None)), Box::new(|_| {}), 0, ("ResolvedRefs", "False", "InvalidSecret")),
            ("basic: Secret created after the policy", Box::new(|_| {}), Box::new(basic(None)), Box::new(move |s| secret(s, "default")), 1, ("ResolvedRefs", "False", "InvalidSecret")),
            ("basic: no ReferenceGrant", Box::new(move |s| secret(s, "vault")), Box::new(basic(Some("vault"))), Box::new(|_| {}), 0, ("ResolvedRefs", "False", "RefNotPermitted")),
            ("basic: granted", Box::new(move |s| { secret(s, "vault"); grant(s, "BasicAuthPolicy") }), Box::new(basic(Some("vault"))), Box::new(|_| {}), 1, ("ResolvedRefs", "True", "ResolvedRefs")),
            ("basic: grant deleted", Box::new(move |s| { secret(s, "vault"); grant(s, "BasicAuthPolicy") }), Box::new(basic(Some("vault"))), Box::new(no_grant), 0, ("ResolvedRefs", "True", "ResolvedRefs")),
            ("api key: Secret missing", Box::new(|_| {}), Box::new(api_key(None)), Box::new(|_| {}), 0, ("ResolvedRefs", "False", "InvalidSecret")),
            ("api key: no ReferenceGrant", Box::new(move |s| secret(s, "vault")), Box::new(api_key(Some("vault"))), Box::new(|_| {}), 0, ("ResolvedRefs", "False", "RefNotPermitted")),
            ("api key: granted", Box::new(move |s| { secret(s, "vault"); grant(s, "APIKeyAuthPolicy") }), Box::new(api_key(Some("vault"))), Box::new(|_| {}), 1, ("ResolvedRefs", "True", "ResolvedRefs")),
            ("api key: grant deleted", Box::new(move |s| { secret(s, "vault"); grant(s, "APIKeyAuthPolicy") }), Box::new(api_key(Some("vault"))), Box::new(no_grant), 0, ("ResolvedRefs", "True", "ResolvedRefs")),
            ("ext auth: invalid spec", Box::new(|_| {}), Box::new(ext(None, "check")), Box::new(|_| {}), 0, ("Accepted", "False", "Invalid")),
            ("ext auth: no ReferenceGrant", Box::new(|_| {}), Box::new(ext(Some("vault"), "/check")), Box::new(|_| {}), 0, ("ResolvedRefs", "False", "RefNotPermitted")),
            ("ext auth: granted", Box::new(service_grant), Box::new(ext(Some("vault"), "/check")), Box::new(|_| {}), 1, ("ResolvedRefs", "True", "ResolvedRefs")),
            ("ext auth: grant deleted", Box::new(service_grant), Box::new(ext(Some("vault"), "/check")), Box::new(no_grant), 0, ("ResolvedRefs", "True", "ResolvedRefs")),
            (
                "jwt: invalid spec",
                Box::new(|_| {}),
                Box::new(move |s| {
                    let spec = JWTAuthPolicySpec { target_ref: jwt_target.clone(), jwt: JwtSpec { providers: vec![JwtProviderSpec { issuer: "not a url".into(), ..Default::default() }] } };
                    crate::reconcilers::jwt_auth_policy::reconcile_inner(&JWTAuthPolicy { metadata: meta(), spec, status: None }, s).unwrap()
                }),
                Box::new(|_| {}),
                0,
                ("Accepted", "False", "Invalid"),
            ),
        ];
        for (case, before, reconcile, after, credentials, (type_, status, reason)) in cases {
            let store = empty_store();
            let parent = setup_default_gateway(&store);
            insert_prefix_route(&store, &parent, "api", "api.example.com");
            before(&store);
            let conditions = reconcile(&store);
            after(&store);
            let c = conditions.iter().find(|c| c.type_ == type_).unwrap_or_else(|| panic!("{case}: no {type_} in {conditions:?}"));
            assert_eq!((c.status.as_str(), c.reason.as_str()), (status, reason), "{case}: {}", c.message);
            let config = compile_config(&store);
            assert_eq!(accepted_credentials(&config.routes[0]), Some(credentials), "{case}");
        }
    }

    fn basic_auth_on(store: &ConfigStore, name: &str, kind: &str, target: &str, section: Option<&str>) {
        store.secrets.insert(NamespacedName { namespace: "default".into(), name: "creds".into() }, SecretState { data: HashMap::from([("alice".into(), "hash".into())]) });
        store.basic_auth_policies.insert(
            NamespacedName { namespace: "default".into(), name: name.into() },
            BasicAuthPolicyState {
                target: PolicyTargetKey { group: "gateway.networking.k8s.io".into(), kind: kind.into(), namespace: "default".into(), name: target.into(), section_name: section.map(str::to_string) },
                secret_namespace: "default".into(),
                secret_name: "creds".into(),
                realm: "Restricted".into(),
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );
    }

    /// The first compile waits until every auth policy Kubernetes has is in
    /// the store, so no route compiles before the policy that protects it.
    #[test]
    fn test_auth_policies_stored_needs_every_listed_policy() {
        let store = empty_store();
        let key = |name: &str| NamespacedName { namespace: "default".into(), name: name.into() };
        let listed = AuthPolicyKeys { basic: vec![key("basic")], api_key: vec![], jwt: vec![key("jwt")], ext: vec![] };
        assert!(auth_policies_stored(&store, &AuthPolicyKeys::default()), "nothing listed, nothing to wait for");
        assert!(!auth_policies_stored(&store, &listed));
        basic_auth_on(&store, "basic", "HTTPRoute", "api", None);
        assert!(!auth_policies_stored(&store, &listed), "the JWTAuthPolicy is not stored yet");
        store.jwt_auth_policies.insert(key("jwt"), jwt_policy("HTTPRoute", "api", &["https://dex.example.com"]));
        assert!(auth_policies_stored(&store, &listed));
        let listed = AuthPolicyKeys { ext: vec![key("ext")], ..listed };
        assert!(!auth_policies_stored(&store, &listed), "each kind is checked in its own map");
    }

    /// A route has one authentication policy (Basic, then API key, then
    /// JWT). One left out because another kind on the same target takes
    /// precedence says so, even when the winner refuses everything.
    #[test]
    fn test_a_shadowed_auth_policy_says_which_policy_wins() {
        use crate::policy_types::*;
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta};
        let target = PolicyTargetRef { group: "gateway.networking.k8s.io".into(), kind: "HTTPRoute".into(), name: "api".into(), section_name: None };
        let meta = |name: &str| ObjectMeta { name: Some(name.into()), namespace: Some("default".into()), generation: Some(1), ..Default::default() };
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        insert_prefix_route(&store, &parent, "api", "api.example.com");
        let api_key = APIKeyAuthPolicy {
            metadata: meta("keys"),
            spec: APIKeyAuthPolicySpec { target_ref: target.clone(), api_key: ApiKeySpec { secret_ref: SecretRef { name: "keys".into(), namespace: None }, header_name: None } },
            status: None,
        };
        let jwt = JWTAuthPolicy {
            metadata: meta("jwt"),
            spec: JWTAuthPolicySpec { target_ref: target.clone(), jwt: JwtSpec { providers: vec![JwtProviderSpec { issuer: "https://dex.example.com".into(), audiences: vec!["portus".into()], ..Default::default() }] } },
            status: None,
        };
        let accepted = |c: Vec<Condition>| {
            let a = c.into_iter().find(|c| c.type_ == "Accepted").unwrap();
            (a.status, a.reason, a.message)
        };
        let (status, _, _) = accepted(crate::reconcilers::jwt_auth_policy::reconcile_inner(&jwt, &store).unwrap());
        assert_eq!(status, "True", "alone on its target");

        crate::reconcilers::api_key_auth_policy::reconcile_inner(&api_key, &store).unwrap();
        let (status, reason, message) = accepted(crate::reconcilers::jwt_auth_policy::reconcile_inner(&jwt, &store).unwrap());
        assert_eq!((status.as_str(), reason.as_str()), ("False", "Conflicted"));
        assert!(message.contains("APIKeyAuthPolicy default/keys"), "{message}");

        // An unresolved BasicAuthPolicy (no Secret) still wins: the route stays closed.
        let basic = BasicAuthPolicy {
            metadata: meta("basic"),
            spec: BasicAuthPolicySpec { target_ref: target.clone(), basic_auth: BasicAuthSpec { secret_ref: SecretRef { name: "missing".into(), namespace: None }, realm: None } },
            status: None,
        };
        crate::reconcilers::basic_auth_policy::reconcile_inner(&basic, &store).unwrap();
        let (status, reason, message) = accepted(crate::reconcilers::api_key_auth_policy::reconcile_inner(&api_key, &store).unwrap());
        assert_eq!((status.as_str(), reason.as_str()), ("False", "Conflicted"));
        assert!(message.contains("BasicAuthPolicy default/basic"), "{message}");
        assert!(matches!(compile_config(&store).routes[0].auth.as_ref().and_then(|a| a.auth_type.as_ref()), Some(auth_config::AuthType::BasicAuth(b)) if b.credentials.is_empty()));
    }

    /// A Gateway-level BasicAuthPolicy beats a route-level JWTAuthPolicy on
    /// the routes it covers (Basic is applied first): the route policy says so.
    #[test]
    fn test_a_gateway_auth_policy_shadowing_a_route_policy_is_reported() {
        use crate::policy_types::*;
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
        let jwt = JWTAuthPolicy {
            metadata: ObjectMeta { name: Some("jwt".into()), namespace: Some("default".into()), generation: Some(1), ..Default::default() },
            spec: JWTAuthPolicySpec {
                target_ref: PolicyTargetRef { group: "gateway.networking.k8s.io".into(), kind: "HTTPRoute".into(), name: "api".into(), section_name: None },
                jwt: JwtSpec { providers: vec![JwtProviderSpec { issuer: "https://dex.example.com".into(), audiences: vec!["portus".into()], ..Default::default() }] },
            },
            status: None,
        };
        // (Gateway policy's sectionName, shadowed?): the route is served on listener "http".
        for (section, shadowed) in [(None, true), (Some("http"), true), (Some("admin"), false)] {
            let store = empty_store();
            let parent = setup_default_gateway(&store);
            insert_prefix_route(&store, &parent, "api", "api.example.com");
            basic_auth_on(&store, "gw-basic", "Gateway", "test-gw", section);
            let conditions = crate::reconcilers::jwt_auth_policy::reconcile_inner(&jwt, &store).unwrap();
            let accepted = conditions.iter().find(|c| c.type_ == "Accepted").unwrap();
            let route_auth = compile_config(&store).routes[0].auth.clone().and_then(|a| a.auth_type);
            if shadowed {
                assert_eq!((accepted.status.as_str(), accepted.reason.as_str()), ("False", "Conflicted"), "section {section:?}");
                assert!(accepted.message.contains("BasicAuthPolicy default/gw-basic"), "{}", accepted.message);
                assert!(matches!(route_auth, Some(auth_config::AuthType::BasicAuth(_))), "section {section:?}");
            } else {
                assert_eq!(accepted.status, "True", "section {section:?}: {}", accepted.message);
                assert!(matches!(route_auth, Some(auth_config::AuthType::Jwt(_))), "section {section:?}");
            }
        }
    }

    /// An empty value in an API key Secret is never a key; the policy's
    /// status names the skipped entry by its data key, never its value.
    #[test]
    fn test_empty_api_key_values_are_skipped_and_reported() {
        use crate::policy_types::{APIKeyAuthPolicy, APIKeyAuthPolicySpec, ApiKeySpec, PolicyTargetRef, SecretRef};
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        insert_prefix_route(&store, &parent, "api", "api.example.com");
        let data = HashMap::from([("alice".to_string(), "sk-alice".to_string()), ("blank".to_string(), String::new())]);
        store.secrets.insert(NamespacedName { namespace: "default".into(), name: "keys".into() }, SecretState { data });
        let policy = APIKeyAuthPolicy {
            metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta { name: Some("ak".into()), namespace: Some("default".into()), generation: Some(1), ..Default::default() },
            spec: APIKeyAuthPolicySpec {
                target_ref: PolicyTargetRef { group: "gateway.networking.k8s.io".into(), kind: "HTTPRoute".into(), name: "api".into(), section_name: None },
                api_key: ApiKeySpec { secret_ref: SecretRef { name: "keys".into(), namespace: None }, header_name: None },
            },
            status: None,
        };
        let conditions = crate::reconcilers::api_key_auth_policy::reconcile_inner(&policy, &store).unwrap();
        let refs = conditions.iter().find(|c| c.type_ == "ResolvedRefs").unwrap();
        assert_eq!(refs.status, "True");
        assert!(refs.message.contains("blank"), "names the skipped entry: {}", refs.message);
        assert!(!refs.message.contains("sk-alice"), "never a key value: {}", refs.message);

        let config = compile_config(&store);
        match config.routes[0].auth.as_ref().and_then(|a| a.auth_type.as_ref()) {
            Some(auth_config::AuthType::ApiKey(ak)) => assert_eq!(ak.valid_keys, vec!["sk-alice".to_string()]),
            other => panic!("expected API key auth, got {other:?}"),
        }
    }

    /// A Gateway policy naming a listener covers a route attached to the
    /// whole Gateway on that listener, and only there.
    #[test]
    fn test_gateway_policy_with_section_covers_routes_attached_without_one() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        store.gateways.alter(&NamespacedName { namespace: "default".into(), name: "test-gw".into() }, |_, mut gw| {
            let mut admin = gw.listeners[0].clone();
            admin.name = "admin".into();
            admin.port = 8080;
            gw.listeners.push(admin);
            gw
        });
        insert_prefix_route(&store, &parent, "api", "api.example.com");
        basic_auth_on(&store, "admin-auth", "Gateway", "test-gw", Some("admin"));

        let config = compile_config(&store);
        let on = |listener: &str| config.routes.iter().find(|r| r.listener_name == listener).unwrap_or_else(|| panic!("no route on {listener}"));
        assert!(on("admin").auth.is_some(), "the admin listener is protected");
        assert!(on("http").auth.is_none(), "the policy names only the admin listener");
    }

    /// A Gateway policy covers routes attached through a ListenerSet of that
    /// Gateway.
    #[test]
    fn test_gateway_policy_covers_routes_attached_through_a_listener_set() {
        let store = empty_store();
        let gw_parent = setup_default_gateway(&store);
        let mut listener = store.gateways.iter().next().unwrap().listeners[0].clone();
        listener.name = "extra".into();
        listener.port = 8081;
        store.listener_sets.insert(
            NamespacedName { namespace: "default".into(), name: "ls".into() },
            ListenerSetState {
                name: "ls".into(),
                namespace: "default".into(),
                parent_gateway: NamespacedName { namespace: "default".into(), name: "test-gw".into() },
                listeners: vec![listener],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        let ls_parent = ParentRefState { parent_kind: ParentKind::ListenerSet, gateway_name: "ls".into(), ..gw_parent };
        insert_prefix_route(&store, &ls_parent, "api", "api.example.com");
        basic_auth_on(&store, "gw-auth", "Gateway", "test-gw", None);

        let config = compile_config(&store);
        let route = config.routes.iter().find(|r| r.listener_name == "extra").expect("route on the ListenerSet's listener");
        assert!(route.auth.is_some(), "the Gateway's policy covers its ListenerSet's routes");
    }

    // ---- JWTAuthPolicy -------------------------------------------------------

    fn insert_prefix_route(store: &ConfigStore, parent: &ParentRefState, name: &str, host: &str) {
        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: name.to_string() },
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![host.to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState { path: Some(("/".to_string(), "Prefix".to_string())), headers: vec![], method: None, query_params: vec![] }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState { namespace: "default".to_string(), name: "backend-svc".to_string(), port: 8080, weight: 1, filters: vec![] }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );
    }

    fn jwt_policy(kind: &str, target: &str, issuers: &[&str]) -> crate::store::JwtAuthPolicyState {
        crate::store::JwtAuthPolicyState {
            target: PolicyTargetKey {
                group: "gateway.networking.k8s.io".to_string(),
                kind: kind.to_string(),
                namespace: "default".to_string(),
                name: target.to_string(),
                section_name: None,
            },
            providers: issuers
                .iter()
                .map(|i| crate::store::JwtProviderState {
                    issuer: i.to_string(),
                    audiences: vec!["api".to_string()],
                    jwks_uri: None,
                    claim_to_headers: vec![("sub".to_string(), "x-user".to_string())],
                })
                .collect(),
            generation: 1,
            creation_timestamp: None,
            accepted: true,
        }
    }

    /// Keys fetched for `issuer` named in namespace `default` by discovery.
    fn keys(store: &ConfigStore, issuer: &str, json: Option<&str>) {
        keys_in(store, &format!("default {issuer} "), issuer, json);
    }

    fn keys_in(store: &ConfigStore, key_set: &str, issuer: &str, json: Option<&str>) {
        store.issuer_keys.insert(
            key_set.to_string(),
            crate::store::IssuerKeysState { issuer: issuer.to_string(), jwks_json: json.map(str::to_string), error: None, fetched_at: std::time::Instant::now(), failures: 0 },
        );
    }

    fn jwt_of(route: &RouteConfig) -> Option<&JwtAuthConfig> {
        match route.auth.as_ref()?.auth_type.as_ref()? {
            auth_config::AuthType::Jwt(j) => Some(j),
            _ => None,
        }
    }

    #[test]
    fn test_jwt_policy_compiles_onto_its_route_with_issuer_keys_once() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        insert_prefix_route(&store, &parent, "api", "api.example.com");
        insert_prefix_route(&store, &parent, "web", "web.example.com");
        insert_prefix_route(&store, &parent, "open", "open.example.com");
        let nn = |n: &str| NamespacedName { namespace: "default".to_string(), name: n.to_string() };
        store.jwt_auth_policies.insert(nn("api-jwt"), jwt_policy("HTTPRoute", "api", &["https://dex.example.com", "https://down.example.com"]));
        store.jwt_auth_policies.insert(nn("web-jwt"), jwt_policy("HTTPRoute", "web", &["https://dex.example.com"]));
        let mut rejected = jwt_policy("HTTPRoute", "open", &["https://other.example.com"]);
        rejected.accepted = false;
        store.jwt_auth_policies.insert(nn("open-jwt"), rejected);
        keys(&store, "https://dex.example.com", Some(r#"{"keys":[1]}"#));
        keys(&store, "https://down.example.com", None);
        keys(&store, "https://unused.example.com", Some(r#"{"keys":[2]}"#));

        let config = compile_config(&store);
        let route = |host: &str| config.routes.iter().find(|r| r.host == host).unwrap();
        let api = jwt_of(route("api.example.com")).expect("api is protected");
        assert_eq!(api.providers.len(), 2);
        assert_eq!(api.providers[0].audiences, vec!["api".to_string()]);
        assert_eq!(api.providers[0].claim_to_headers, vec![JwtClaimHeader { claim: "sub".to_string(), header: "x-user".to_string() }]);
        assert!(jwt_of(route("web.example.com")).is_some());
        assert!(route("open.example.com").auth.is_none(), "a policy that is not accepted applies nothing");

        let issuers: Vec<(&str, &str)> = config.issuer_keys.iter().map(|k| (k.issuer.as_str(), k.jwks_json.as_str())).collect();
        assert_eq!(
            issuers,
            vec![("https://dex.example.com", r#"{"keys":[1]}"#), ("https://down.example.com", "")],
            "once per key set, only sets a route uses, empty when unfetched"
        );
        assert_eq!(api.providers[0].key_set, "default https://dex.example.com ", "the provider names its key set");

        // Key rotation is a config change.
        let before = config_fingerprint(&config);
        keys(&store, "https://dex.example.com", Some(r#"{"keys":[3]}"#));
        assert_ne!(config_fingerprint(&compile_config(&store)), before);
    }

    #[test]
    fn test_jwt_policy_on_a_gateway_covers_its_routes_and_route_auth_wins() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        insert_prefix_route(&store, &parent, "api", "api.example.com");
        insert_prefix_route(&store, &parent, "basic", "basic.example.com");
        let nn = |n: &str| NamespacedName { namespace: "default".to_string(), name: n.to_string() };
        store.jwt_auth_policies.insert(nn("gw-jwt"), jwt_policy("Gateway", "test-gw", &["https://dex.example.com"]));
        store.basic_auth_policies.insert(
            nn("basic-auth"),
            BasicAuthPolicyState {
                target: PolicyTargetKey {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                    name: "basic".to_string(),
                    section_name: None,
                },
                secret_namespace: "default".to_string(),
                secret_name: "creds".to_string(),
                realm: "Restricted".to_string(),
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );
        let config = compile_config(&store);
        let route = |host: &str| config.routes.iter().find(|r| r.host == host).unwrap();
        assert!(jwt_of(route("api.example.com")).is_some(), "the Gateway policy covers the route");
        assert!(
            matches!(route("basic.example.com").auth.as_ref().unwrap().auth_type, Some(auth_config::AuthType::BasicAuth(_))),
            "one auth policy per route: BasicAuth before JWT"
        );
    }

    /// R-6: a JWTAuthPolicy in `default` and a RequestFilter in `team-b`
    /// naming the same issuer with different JWKS URIs verify with separate
    /// key sets, each shipped with its own keys.
    #[test]
    fn test_one_issuer_named_in_two_namespaces_compiles_to_two_key_sets() {
        use crate::store::{JwtProviderState, ListenerFilterState, RequestFilterState};
        use portus_types::listener_filter::Kind;
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        insert_prefix_route(&store, &parent, "api", "api.example.com");
        let nn = |ns: &str, n: &str| NamespacedName { namespace: ns.to_string(), name: n.to_string() };
        let mut policy = jwt_policy("HTTPRoute", "api", &["https://dex.example.com"]);
        policy.providers[0].jwks_uri = Some("https://a.example.com/keys".into());
        store.jwt_auth_policies.insert(nn("default", "api-jwt"), policy);
        let provider = JwtProviderState { issuer: "https://dex.example.com".into(), audiences: vec!["api".into()], jwks_uri: Some("https://b.example.com/keys".into()), claim_to_headers: vec![] };
        store.request_filters.insert(nn("team-b", "jwt"), RequestFilterState::Jwt(vec![provider]));
        store.gateways.get_mut(&nn("default", "test-gw")).unwrap().listeners[0].filters = vec![ListenerFilterState::RequestFilter(nn("team-b", "jwt"))];
        keys_in(&store, "default https://dex.example.com https://a.example.com/keys", "https://dex.example.com", Some(r#"{"keys":["a"]}"#));
        keys_in(&store, "team-b https://dex.example.com https://b.example.com/keys", "https://dex.example.com", Some(r#"{"keys":["b"]}"#));

        let config = compile_config(&store);
        let route_set = &jwt_of(config.routes.iter().find(|r| r.host == "api.example.com").unwrap()).unwrap().providers[0].key_set;
        let Some(Kind::Jwt(filter)) = config.listeners.iter().find(|l| l.name == "http").unwrap().request_filters[0].kind.as_ref() else { panic!("a jwt filter") };
        assert_eq!(route_set, "default https://dex.example.com https://a.example.com/keys");
        assert_eq!(filter.providers[0].key_set, "team-b https://dex.example.com https://b.example.com/keys");
        let sets: Vec<(&str, &str)> = config.issuer_keys.iter().map(|k| (k.key_set.as_str(), k.jwks_json.as_str())).collect();
        assert_eq!(sets, vec![("default https://dex.example.com https://a.example.com/keys", r#"{"keys":["a"]}"#), ("team-b https://dex.example.com https://b.example.com/keys", r#"{"keys":["b"]}"#)]);
    }

    #[test]
    fn test_scope_config_keeps_only_the_slice_issuers() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        insert_prefix_route(&store, &parent, "api", "api.example.com");
        let nn = |n: &str| NamespacedName { namespace: "default".to_string(), name: n.to_string() };
        store.jwt_auth_policies.insert(nn("api-jwt"), jwt_policy("HTTPRoute", "api", &["https://dex.example.com"]));
        keys(&store, "https://dex.example.com", Some(r#"{"keys":[1]}"#));
        let mut config = compile_config(&store);
        config.issuer_keys.push(IssuerKeys { issuer: "https://elsewhere.example.com".to_string(), key_set: "default https://elsewhere.example.com ".to_string(), jwks_json: "{}".to_string(), ..Default::default() });
        let mine = scope_config(&config, "default", "test-gw");
        assert_eq!(mine.issuer_keys.iter().map(|k| k.issuer.as_str()).collect::<Vec<_>>(), vec!["https://dex.example.com"]);
        assert!(scope_config(&config, "default", "other-gw").issuer_keys.is_empty());
    }

    // ---- ExtAuthPolicy -------------------------------------------------------

    fn ext_auth_policy(target: &str, service_ns: &str) -> crate::store::ExtAuthPolicyState {
        crate::store::ExtAuthPolicyState {
            target: PolicyTargetKey {
                group: "gateway.networking.k8s.io".to_string(),
                kind: "HTTPRoute".to_string(),
                namespace: "default".to_string(),
                name: target.to_string(),
                section_name: None,
            },
            service_namespace: service_ns.to_string(),
            service_name: "oauth2-proxy".to_string(),
            port: 4180,
            path: "/oauth2/auth".to_string(),
            timeout_ms: 500,
            fail_open: false,
            request_headers: vec![],
            response_headers: vec!["x-auth-request-user".to_string()],
            generation: 1,
            creation_timestamp: None,
            accepted: true,
        }
    }

    /// Listener filters (GEP-5224) compile onto the proto listener in order:
    /// ExternalAuth in the Gateway API style with a pool for its Service, a
    /// RequestFilter inlined, a jwt RequestFilter with its issuer's keys; a
    /// RequestFilter gone since status was written fails closed. The Gateway's
    /// slice carries all of it.
    #[test]
    fn test_listener_filters_compile_in_order_with_their_services_and_keys() {
        use crate::store::{JwtProviderState, ListenerFilterState, RequestFilterState};
        use portus_types::listener_filter::Kind;
        let store = empty_store();
        setup_default_gateway(&store);
        let key = NamespacedName { namespace: "default".to_string(), name: "test-gw".to_string() };
        let rf = |name: &str| NamespacedName { namespace: "default".to_string(), name: name.to_string() };
        store.gateways.get_mut(&key).unwrap().listeners[0].filters = vec![
            ListenerFilterState::ExtAuth {
                service_namespace: "auth".into(),
                service_name: "authz".into(),
                port: 9000,
                path_prefix: "/check".into(),
                allowed_headers: vec!["x-tenant".into()],
                allowed_response_headers: vec![],
            },
            ListenerFilterState::RequestFilter(rf("env")),
            ListenerFilterState::RequestFilter(rf("tenant")),
            ListenerFilterState::RequestFilter(rf("gone")),
        ];
        store.request_filters.insert(rf("env"), RequestFilterState::SetHeader { name: "x-env".into(), value: "canary".into() });
        store.request_filters.insert(
            rf("tenant"),
            RequestFilterState::Jwt(vec![JwtProviderState {
                issuer: "https://dex.example.com".into(),
                audiences: vec!["api".into()],
                jwks_uri: None,
                claim_to_headers: vec![("tenant".into(), "x-tenant".into())],
            }]),
        );
        keys(&store, "https://dex.example.com", Some("{\"keys\":[]}"));
        store.endpoints.insert(
            ServiceKey { namespace: "auth".to_string(), name: "authz".to_string(), port: 9000 },
            vec![BackendEndpoint { address: "10.1.0.9".to_string(), port: 9000 }],
        );

        let config = compile_config(&store);
        let listener = config.listeners.iter().find(|l| l.name == "http").unwrap();
        let kinds: Vec<&Kind> = listener.request_filters.iter().map(|f| f.kind.as_ref().unwrap()).collect();
        assert!(matches!(kinds[0], Kind::ExtAuth(e) if e.gateway_style && e.service_name == "auth/authz" && e.path == "/check" && e.request_headers == vec!["x-tenant".to_string()]));
        assert!(matches!(kinds[1], Kind::SetHeader(h) if h.name == "x-env" && h.value == "canary"));
        assert!(matches!(kinds[2], Kind::Jwt(j) if j.providers[0].issuer == "https://dex.example.com"));
        assert!(matches!(kinds[3], Kind::Unresolved(true)), "a RequestFilter that went away fails closed");
        assert!(config.backends.iter().any(|b| b.service_name == "auth/authz"), "the auth Service gets a pool");
        assert!(config.issuer_keys.iter().any(|k| k.issuer == "https://dex.example.com"));

        let slice = scope_config(&config, "default", "test-gw");
        assert_eq!(slice.listeners[0].request_filters.len(), 4);
        assert!(slice.backends.iter().any(|b| b.service_name == "auth/authz"));
        assert!(slice.issuer_keys.iter().any(|k| k.issuer == "https://dex.example.com"));

        // A changed filter changes the fingerprint, so data planes get it.
        store.request_filters.insert(rf("env"), RequestFilterState::SetHeader { name: "x-env".into(), value: "stable".into() });
        assert_ne!(config_fingerprint(&compile_config(&store)), config_fingerprint(&config));
    }

    #[test]
    fn test_ext_auth_policy_compiles_with_a_pool_for_its_service() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        insert_prefix_route(&store, &parent, "web", "web.example.com");
        insert_prefix_route(&store, &parent, "open", "open.example.com");
        store.endpoints.insert(
            ServiceKey { namespace: "default".to_string(), name: "oauth2-proxy".to_string(), port: 4180 },
            vec![BackendEndpoint { address: "10.1.0.7".to_string(), port: 4180 }],
        );
        store.ext_auth_policies.insert(NamespacedName { namespace: "default".to_string(), name: "web-auth".to_string() }, ext_auth_policy("web", "default"));

        let config = compile_config(&store);
        let route = |host: &str| config.routes.iter().find(|r| r.host == host).unwrap();
        let ext = route("web.example.com").ext_auth.as_ref().expect("web asks the service");
        assert_eq!((ext.service_name.as_str(), ext.port, ext.path.as_str(), ext.timeout_ms), ("default/oauth2-proxy", 4180, "/oauth2/auth", 500));
        assert_eq!(ext.response_headers, vec!["x-auth-request-user".to_string()]);
        assert!(route("open.example.com").ext_auth.is_none());
        let pool = config.backends.iter().find(|b| b.service_name == "default/oauth2-proxy").expect("the auth Service has a backend group");
        assert_eq!(pool.endpoints.len(), 1);

        let slice = scope_config(&config, "default", "test-gw");
        assert!(slice.backends.iter().any(|b| b.service_name == "default/oauth2-proxy"), "the Gateway's slice carries the auth Service's endpoints");
    }

    #[test]
    fn test_ext_auth_policy_without_a_reference_grant_refuses_rather_than_opens() {
        let store = empty_store();
        let parent = setup_default_gateway(&store);
        insert_prefix_route(&store, &parent, "web", "web.example.com");
        store.ext_auth_policies.insert(NamespacedName { namespace: "default".to_string(), name: "web-auth".to_string() }, ext_auth_policy("web", "auth"));
        let config = compile_config(&store);
        let ext = config.routes[0].ext_auth.as_ref().expect("the route keeps its policy");
        assert!(ext.service_name.is_empty(), "no grant: no service, every request refused");
        assert!(!config.backends.iter().any(|b| b.service_name == "auth/oauth2-proxy"));

        store.reference_grants.insert(
            NamespacedName { namespace: "auth".to_string(), name: "allow".to_string() },
            crate::store::ReferenceGrantState {
                namespace: "auth".to_string(),
                from: vec![crate::store::ReferenceGrantFrom { group: "portus-gateway.dev".to_string(), kind: "ExtAuthPolicy".to_string(), namespace: "default".to_string() }],
                to: vec![crate::store::ReferenceGrantTo { group: String::new(), kind: "Service".to_string(), name: Some("oauth2-proxy".to_string()) }],
            },
        );
        let config = compile_config(&store);
        assert_eq!(config.routes[0].ext_auth.as_ref().unwrap().service_name, "auth/oauth2-proxy", "the grant is checked at compile time");
    }

    // ---- Policy sectionName targeting tests --------------------------------

    #[test]
    fn test_policy_section_name_matches_correct_listener() {
        // Gateway with two listeners: "http" (port 80) and "https" (port 443).
        // Policy targets Gateway with sectionName: "http".
        // Route bound to "http" listener -> policy matches (gets rate limit).
        // Route bound to "https" listener -> policy does NOT match (no rate limit).
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "multi-gw",
            vec![
                make_listener_on_port("http", None, 80),
                make_listener_on_port("https", None, 443),
            ],
        );

        // Route on "http" listener
        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "http-route".to_string() },
            make_http_route(
                "default",
                vec!["example.com"],
                vec![make_parent_ref("default", "multi-gw", Some("http"))],
                "/",
                "backend-http",
            ),
        );

        // Route on "https" listener
        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "https-route".to_string() },
            make_http_route(
                "default",
                vec!["example.com"],
                vec![make_parent_ref("default", "multi-gw", Some("https"))],
                "/",
                "backend-https",
            ),
        );

        // A TrafficPolicy rate limit targets Gateway "multi-gw" with sectionName "http"
        put_traffic(&store, "rl-http-only", 100, vec![PolicyTargetKey::of("Gateway", "default", "multi-gw").section("http")], |p| {
            p.rate_limit = Some(crate::store::TrafficRateLimitState { requests_per_second: 100, per_client: false })
        });

        let config = compile_config(&store);

        let http_route = config.routes.iter().find(|r| r.service_name == "default/backend-http")
            .expect("should have http route");
        let https_route = config.routes.iter().find(|r| r.service_name == "default/backend-https")
            .expect("should have https route");

        assert!(
            http_route.rate_limit.is_some(),
            "Route on 'http' listener should get rate limit from Gateway policy with sectionName 'http'"
        );
        assert_eq!(http_route.rate_limit.as_ref().unwrap().requests_per_second, 100);

        assert!(
            https_route.rate_limit.is_none(),
            "Route on 'https' listener should NOT get rate limit from Gateway policy with sectionName 'http'"
        );
    }

    #[test]
    fn test_policy_no_section_name_matches_all_listeners() {
        // Gateway with two listeners: "http" (port 80) and "https" (port 443).
        // Policy targets Gateway with NO sectionName.
        // Both routes should get the policy applied.
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "multi-gw",
            vec![
                make_listener_on_port("http", None, 80),
                make_listener_on_port("https", None, 443),
            ],
        );

        // Route on "http" listener
        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "http-route".to_string() },
            make_http_route(
                "default",
                vec!["example.com"],
                vec![make_parent_ref("default", "multi-gw", Some("http"))],
                "/",
                "backend-http",
            ),
        );

        // Route on "https" listener
        store.http_routes.insert(
            NamespacedName { namespace: "default".to_string(), name: "https-route".to_string() },
            make_http_route(
                "default",
                vec!["example.com"],
                vec![make_parent_ref("default", "multi-gw", Some("https"))],
                "/",
                "backend-https",
            ),
        );

        // A TrafficPolicy rate limit targets Gateway "multi-gw" with NO sectionName
        put_traffic(&store, "rl-all", 100, vec![PolicyTargetKey::of("Gateway", "default", "multi-gw")], |p| {
            p.rate_limit = Some(crate::store::TrafficRateLimitState { requests_per_second: 50, per_client: false })
        });

        let config = compile_config(&store);

        let http_route = config.routes.iter().find(|r| r.service_name == "default/backend-http")
            .expect("should have http route");
        let https_route = config.routes.iter().find(|r| r.service_name == "default/backend-https")
            .expect("should have https route");

        assert!(
            http_route.rate_limit.is_some(),
            "Route on 'http' listener should get rate limit from Gateway policy with no sectionName"
        );
        assert!(
            https_route.rate_limit.is_some(),
            "Route on 'https' listener should get rate limit from Gateway policy with no sectionName"
        );
    }


    #[test]
    fn test_policy_on_a_listener_beats_one_on_the_whole_gateway_whatever_their_order() {
        for (listener_created, gateway_created) in [(100, 200), (200, 100)] {
            let store = empty_store();
            setup_gateway_with_listeners(
                &store,
                "default",
                "multi-gw",
                vec![make_listener_on_port("http", None, 80), make_listener_on_port("https", None, 443)],
            );
            for (route, listener, backend) in [("http-route", "http", "backend-http"), ("https-route", "https", "backend-https")] {
                store.http_routes.insert(
                    NamespacedName { namespace: "default".to_string(), name: route.to_string() },
                    make_http_route("default", vec!["example.com"], vec![make_parent_ref("default", "multi-gw", Some(listener))], "/", backend),
                );
            }
            put_traffic(&store, "on-http", listener_created, vec![PolicyTargetKey::of("Gateway", "default", "multi-gw").section("http")], |p| {
                p.rate_limit = Some(crate::store::TrafficRateLimitState { requests_per_second: 10, per_client: false })
            });
            put_traffic(&store, "on-gateway", gateway_created, vec![PolicyTargetKey::of("Gateway", "default", "multi-gw")], |p| {
                p.rate_limit = Some(crate::store::TrafficRateLimitState { requests_per_second: 99, per_client: false })
            });

            let config = compile_config(&store);
            let rps = |svc: &str| config.routes.iter().find(|r| r.service_name == format!("default/{svc}")).unwrap().rate_limit.as_ref().map(|r| r.requests_per_second);
            assert_eq!(rps("backend-http"), Some(10), "the listener's policy is more specific");
            assert_eq!(rps("backend-https"), Some(99), "the other listener takes the Gateway's");
        }
    }

    // --- Gateway spec.tls: frontend client validation / backend client cert ---

    fn tls_gateway_store() -> ConfigStore {
        let store = empty_store();
        setup_gateway_with_listeners(
            &store,
            "default",
            "mtls-gw",
            vec![
                ListenerState { protocol: "HTTPS".to_string(), ..make_listener_on_port("https", None, 443) },
                ListenerState {
                    protocol: "HTTPS".to_string(),
                    ..make_listener_on_port("https-with-hostname", Some("second-example.org"), 8443)
                },
                make_listener_on_port("http", None, 80),
            ],
        );
        store.config_maps.insert(
            NamespacedName { namespace: "default".to_string(), name: "default-ca".to_string() },
            crate::store::SecretState {
                data: HashMap::from([("ca.crt".to_string(), "DEFAULT-CA-PEM".to_string())]),
            },
        );
        store.config_maps.insert(
            NamespacedName { namespace: "default".to_string(), name: "per-port-ca".to_string() },
            crate::store::SecretState {
                data: HashMap::from([("ca.crt".to_string(), "PER-PORT-CA-PEM".to_string())]),
            },
        );
        store
    }

    fn valid_refs(cm: &str, mode: &str) -> crate::store::ClientValidationOutcome {
        crate::store::ClientValidationOutcome::Valid(crate::store::ClientValidationRefs {
            ca_config_maps: vec![NamespacedName { namespace: "default".to_string(), name: cm.to_string() }],
            mode: mode.to_string(),
            ref_error: None,
        })
    }

    #[test]
    fn test_compile_listener_client_validation_default_and_per_port() {
        let store = tls_gateway_store();
        store.gateway_tls.insert(
            NamespacedName { namespace: "default".to_string(), name: "mtls-gw".to_string() },
            crate::store::GatewayTlsState {
                frontend_default: Some(valid_refs("default-ca", "AllowValidOnly")),
                frontend_per_port: HashMap::from([(8443u16, valid_refs("per-port-ca", "AllowInsecureFallback"))]),
                backend_client_cert_ref: None,
            },
        );

        let config = compile_config(&store);
        let by_name = |n: &str| config.listeners.iter().find(|l| l.name == n).unwrap();

        let https = by_name("https").client_validation.as_ref().expect("443 gets the default validation");
        assert_eq!(https.ca_cert_pems, vec!["DEFAULT-CA-PEM".to_string()]);
        assert_eq!(https.mode, "AllowValidOnly");

        let per_port = by_name("https-with-hostname").client_validation.as_ref().expect("8443 gets the override");
        assert_eq!(per_port.ca_cert_pems, vec!["PER-PORT-CA-PEM".to_string()]);
        assert_eq!(per_port.mode, "AllowInsecureFallback");

        assert!(by_name("http").client_validation.is_none(), "HTTP listeners never ask for client certs");
    }

    #[test]
    fn test_compile_listener_client_validation_absent_without_gateway_tls() {
        let store = tls_gateway_store();
        let config = compile_config(&store);
        assert!(config.listeners.iter().all(|l| l.client_validation.is_none()));
        assert!(config.gateway_backend_tls.is_empty());
    }

    #[test]
    fn test_compile_listener_client_validation_skips_missing_config_map_and_invalid_outcome() {
        let store = tls_gateway_store();
        store.gateway_tls.insert(
            NamespacedName { namespace: "default".to_string(), name: "mtls-gw".to_string() },
            crate::store::GatewayTlsState {
                frontend_default: Some(crate::store::ClientValidationOutcome::Valid(crate::store::ClientValidationRefs {
                    ca_config_maps: vec![
                        NamespacedName { namespace: "default".to_string(), name: "default-ca".to_string() },
                        NamespacedName { namespace: "default".to_string(), name: "gone".to_string() },
                    ],
                    mode: "AllowValidOnly".to_string(),
                    ref_error: None,
                })),
                frontend_per_port: HashMap::from([(
                    8443u16,
                    crate::store::ClientValidationOutcome::Invalid {
                        reason: "InvalidCACertificateRef".to_string(),
                        message: "gone".to_string(),
                    },
                )]),
                backend_client_cert_ref: None,
            },
        );
        let config = compile_config(&store);
        let https = config.listeners.iter().find(|l| l.name == "https").unwrap();
        assert_eq!(https.client_validation.as_ref().unwrap().ca_cert_pems, vec!["DEFAULT-CA-PEM".to_string()]);
        let per_port = config.listeners.iter().find(|l| l.name == "https-with-hostname").unwrap();
        assert!(per_port.client_validation.is_none(), "an invalid block compiles to no validation");
    }

    #[test]
    fn test_compile_gateway_backend_tls_and_scope() {
        let store = tls_gateway_store();
        setup_gateway_with_listeners(&store, "other", "plain-gw", vec![make_listener_on_port("http", None, 80)]);
        store.secrets.insert(
            NamespacedName { namespace: "default".to_string(), name: "client-cert".to_string() },
            crate::store::SecretState {
                data: HashMap::from([
                    ("tls.crt".to_string(), "CLIENT-CERT".to_string()),
                    ("tls.key".to_string(), "CLIENT-KEY".to_string()),
                ]),
            },
        );
        store.gateway_tls.insert(
            NamespacedName { namespace: "default".to_string(), name: "mtls-gw".to_string() },
            crate::store::GatewayTlsState {
                backend_client_cert_ref: Some(NamespacedName { namespace: "default".to_string(), name: "client-cert".to_string() }),
                ..Default::default()
            },
        );
        // A Gateway whose Secret is gone contributes nothing.
        store.gateway_tls.insert(
            NamespacedName { namespace: "other".to_string(), name: "plain-gw".to_string() },
            crate::store::GatewayTlsState {
                backend_client_cert_ref: Some(NamespacedName { namespace: "other".to_string(), name: "missing".to_string() }),
                ..Default::default()
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.gateway_backend_tls.len(), 1);
        let entry = &config.gateway_backend_tls[0];
        assert_eq!((entry.gateway_namespace.as_str(), entry.gateway_name.as_str()), ("default", "mtls-gw"));
        assert_eq!(entry.cert_pem, "CLIENT-CERT");
        assert_eq!(entry.key_pem, "CLIENT-KEY");

        let own = scope_config(&config, "default", "mtls-gw");
        assert_eq!(own.gateway_backend_tls.len(), 1);
        let other = scope_config(&config, "other", "plain-gw");
        assert!(other.gateway_backend_tls.is_empty());
        assert_ne!(own.fingerprint, other.fingerprint);

        // The fingerprint follows the client certificate content.
        store.secrets.insert(
            NamespacedName { namespace: "default".to_string(), name: "client-cert".to_string() },
            crate::store::SecretState {
                data: HashMap::from([
                    ("tls.crt".to_string(), "CLIENT-CERT-ROTATED".to_string()),
                    ("tls.key".to_string(), "CLIENT-KEY-ROTATED".to_string()),
                ]),
            },
        );
        let rotated = compile_config(&store);
        assert_ne!(config_fingerprint(&config), config_fingerprint(&rotated));
        assert_ne!(own.fingerprint, scope_config(&rotated, "default", "mtls-gw").fingerprint);
    }

    // Paused clock: the loop's quiet-period timers and the waits below advance
    // only once every task is idle, so each wait ends after the loop has acted.
    #[tokio::test(start_paused = true)]
    async fn a_panic_in_compile_keeps_the_last_config_counts_and_the_loop_goes_on() {
        let store = Arc::new(empty_store());
        let gw = NamespacedName { namespace: "default".into(), name: "gw".into() };
        store.gateways.insert(gw.clone(), bench_gateway(&[80]));
        let mut rx = store.subscribe_slice(&gw);
        let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counted = Arc::clone(&calls);
        // Each call compiles a different config; the second one panics.
        tokio::spawn(run_compilation_loop(Arc::clone(&store), crate::health::Health::synced(), move |_| {
            let n = counted.fetch_add(1, Ordering::Relaxed);
            assert_ne!(n, 1, "injected compile panic");
            let listener = Listener { port: 1000 + n, gateway_namespace: "default".into(), gateway_name: "gw".into(), ..Default::default() };
            CompiledConfig { listeners: vec![listener], ..Default::default() }
        }));
        let wait = Duration::from_secs(5);
        let before = COMPILE_PANICS.load(Ordering::Relaxed);

        store.notify_change();
        tokio::time::timeout(wait, rx.changed()).await.expect("first compile in time").expect("loop alive");
        assert_eq!(rx.borrow_and_update().listeners[0].port, 1000);

        store.notify_change();
        tokio::time::sleep(COMPILE_DEBOUNCE * 2).await;
        assert_eq!(calls.load(Ordering::Relaxed), 2, "the panicking compile ran");
        assert!(!rx.has_changed().expect("loop alive"), "a panicking compile published a config");
        assert_eq!(rx.borrow().listeners[0].port, 1000, "the last config stays");
        assert_eq!(COMPILE_PANICS.load(Ordering::Relaxed), before + 1);
        assert!(render_metrics().contains(&format!("portus_controller_compile_panics_total {}", before + 1)));

        store.notify_change();
        tokio::time::timeout(wait, rx.changed()).await.expect("the loop compiles again after a panic").expect("loop alive");
        assert_eq!(rx.borrow().listeners[0].port, 1002);
    }

    /// R-24: every `CompiledConfig` field moves the fingerprint, and the same
    /// element in two fields of one type (TCP vs UDP routes) does not collide.
    /// A field added to the proto without fingerprinting fails to compile in
    /// `config_fingerprint`'s exhaustive destructuring.
    #[test]
    fn test_fingerprint_covers_every_field_seeded_by_field() {
        let l4 = L4ProxyRoute { listener_port: 53, backend_service: "ns/svc".into(), ..Default::default() };
        let base = CompiledConfig::default();
        let variants: Vec<(&str, CompiledConfig)> = vec![
            ("schema_version", CompiledConfig { schema_version: "1.0.0".into(), ..Default::default() }),
            ("routes", CompiledConfig { routes: vec![RouteConfig::default()], ..Default::default() }),
            ("backends", CompiledConfig { backends: vec![BackendGroup::default()], ..Default::default() }),
            ("listeners", CompiledConfig { listeners: vec![Listener::default()], ..Default::default() }),
            ("tls_passthrough_routes", CompiledConfig { tls_passthrough_routes: vec![TlsPassthroughRoute::default()], ..Default::default() }),
            ("tcp_proxy_routes", CompiledConfig { tcp_proxy_routes: vec![l4.clone()], ..Default::default() }),
            ("udp_proxy_routes", CompiledConfig { udp_proxy_routes: vec![l4], ..Default::default() }),
            ("tls_passthrough_listeners", CompiledConfig { tls_passthrough_listeners: vec![portus_types::TlsListenerHostname::default()], ..Default::default() }),
            ("gateway_backend_tls", CompiledConfig { gateway_backend_tls: vec![GatewayBackendTls::default()], ..Default::default() }),
            ("mcp_federations", CompiledConfig { mcp_federations: vec![McpFederation::default()], ..Default::default() }),
            ("issuer_keys", CompiledConfig { issuer_keys: vec![IssuerKeys::default()], ..Default::default() }),
        ];
        let mut seen = std::collections::HashMap::new();
        seen.insert(config_fingerprint(&base), "empty");
        for (field, config) in &variants {
            let fp = config_fingerprint(config);
            if let Some(other) = seen.insert(fp, field) {
                panic!("{field} fingerprints the same as {other}");
            }
        }
        let informational = CompiledConfig { version: 9, fingerprint: 9, ..Default::default() };
        assert_eq!(config_fingerprint(&informational), config_fingerprint(&base), "version and fingerprint are not content");
    }

    /// R-22: each Gateway's slice is computed by the compile loop and reaches
    /// its data planes only when the slice's fingerprint changed: a route
    /// change on Gateway A sends nothing to Gateway B.
    #[tokio::test(start_paused = true)]
    async fn a_change_on_one_gateway_sends_nothing_to_another() {
        let store = Arc::new(empty_store());
        for gw in ["a", "b"] {
            store.gateways.insert(
                NamespacedName { namespace: "ns".into(), name: gw.into() },
                GatewayState { name: gw.into(), namespace: "ns".into(), listeners: vec![], generation: 1, allowed_listener_namespaces_from: None, allowed_listener_match_labels: Vec::new() },
            );
        }
        let a = NamespacedName { namespace: "ns".into(), name: "a".into() };
        let b = NamespacedName { namespace: "ns".into(), name: "b".into() };
        let mut rx_a = store.subscribe_slice(&a);
        let mut rx_b = store.subscribe_slice(&b);
        assert_eq!(rx_a.borrow_and_update().version, 0, "placeholder before the first compile");
        rx_b.borrow_and_update();

        let a_service = Arc::new(std::sync::Mutex::new("svc-1"));
        let current = Arc::clone(&a_service);
        tokio::spawn(run_compilation_loop(Arc::clone(&store), crate::health::Health::synced(), move |_| {
            let route = |gw: &str, svc: &str| RouteConfig { service_name: svc.into(), gateway_namespace: "ns".into(), gateway_name: gw.into(), ..Default::default() };
            CompiledConfig { routes: vec![route("a", *current.lock().unwrap()), route("b", "svc-b")], ..Default::default() }
        }));
        let wait = Duration::from_secs(5);
        let sends = |gw: &NamespacedName| store.gateway_slices.get(gw).unwrap().sends.load(Ordering::Relaxed);

        store.notify_change();
        tokio::time::timeout(wait, rx_a.changed()).await.expect("A's first slice").expect("alive");
        tokio::time::timeout(wait, rx_b.changed()).await.expect("B's first slice").expect("alive");
        assert_eq!(rx_a.borrow_and_update().routes[0].service_name, "svc-1");
        assert_eq!(rx_b.borrow_and_update().routes[0].service_name, "svc-b");
        assert_eq!((sends(&a), sends(&b)), (1, 1));

        *a_service.lock().unwrap() = "svc-2";
        store.notify_change();
        tokio::time::timeout(wait, rx_a.changed()).await.expect("A's new slice").expect("alive");
        assert_eq!(rx_a.borrow_and_update().routes[0].service_name, "svc-2");
        assert!(!rx_b.has_changed().expect("alive"), "B's slice was not resent");
        assert_eq!((sends(&a), sends(&b)), (2, 1));
        assert!(store.render_slice_metrics().contains("portus_controller_slice_sends_total{gateway=\"ns/b\"} 1\n"));

        store.notify_change();
        tokio::time::sleep(COMPILE_DEBOUNCE * 2).await;
        assert!(!rx_a.has_changed().expect("alive"), "an identical recompile sends nothing");
    }

    /// R-65: rules with identical matches in different routes go to the
    /// oldest route, then the first by namespace/name. Names run against age
    /// and the newest is inserted first, so neither insertion nor name order
    /// passes.
    #[test]
    fn identical_matches_across_routes_compile_oldest_route_first() {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
        let created = |s: Option<i64>| s.map(|s| Time(k8s_openapi::jiff::Timestamp::from_second(s).unwrap()));
        // (name, created), newest first; expected order is oldest first, a
        // tie by name, an untimed route last.
        let routes = [("a-newest", Some(3_000)), ("b-middle", Some(2_000)), ("e-untimed", None), ("d-tie", Some(1_000)), ("c-oldest", Some(1_000))];
        let expected = ["c-oldest", "d-tie", "b-middle", "a-newest", "e-untimed"];
        let backend = |name: &str| BackendRefState { namespace: "default".into(), name: name.into(), port: 80, weight: 1, filters: vec![] };

        let store = empty_store();
        let parent = setup_default_gateway(&store);
        for (name, ts) in routes {
            store.http_routes.insert(
                NamespacedName { namespace: "default".into(), name: name.into() },
                HTTPRouteState {
                    namespace: "default".into(),
                    hostnames: vec!["same.example.com".into()],
                    parent_refs: vec![parent.clone()],
                    rules: vec![HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState { path: Some(("/".into(), "Prefix".into())), headers: vec![], method: None, query_params: vec![] }],
                        filters: vec![],
                        backend_refs: vec![backend(name)],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    }],
                    generation: 1,
                    creation_timestamp: created(ts),
                },
            );
            store.grpc_routes.insert(
                NamespacedName { namespace: "default".into(), name: name.into() },
                GRPCRouteState {
                    namespace: "default".into(),
                    hostnames: vec!["grpc.example.com".into()],
                    parent_refs: vec![parent.clone()],
                    rules: vec![GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState { service: Some("svc.Echo".into()), method: None, match_type: "Exact".into(), headers: vec![] }],
                        backend_refs: vec![backend(name)],
                    }],
                    generation: 1,
                    creation_timestamp: created(ts),
                },
            );
        }

        let config = compile_config(&store);
        for host in ["same.example.com", "grpc.example.com"] {
            let order: Vec<&str> = config
                .routes
                .iter()
                .filter(|r| r.host == host)
                .map(|r| r.service_name.strip_prefix("default/").unwrap())
                .collect();
            assert_eq!(order, expected, "{host}");
        }
    }

    /// R-44: standalone mode and the controller lower a rule the same way.
    /// Each case is a standalone YAML route; the controller gets the HTTPRoute
    /// that says the same thing. Both compile, and the routes must be equal
    /// once front-end names are replaced by what they lead to (a backend's
    /// endpoints) or dropped (listener and Gateway names).
    #[test]
    #[allow(deprecated)] // mirror_backend (field 21) is still compared
    fn standalone_and_controller_lower_a_rule_the_same_way() {
        use portus_dataplane_core::standalone::{to_compiled_config, StandaloneConfig, YamlRoute};

        let cases: &[(&str, &str)] = &[
            ("prefix to one backend", "paths: [{path: /api, type: Prefix}]\nbackends: [{address: '10.0.0.1:8080'}]"),
            (
                "exact path, headers, method and query",
                "paths: [{path: /exact, type: Exact}]\nmethod: POST\nheaders: [{name: x-env, value: canary}]\nquery_params: [{name: v, value: '2'}]\nbackends: [{address: '10.0.0.1:8080'}]",
            ),
            ("weighted split", "paths: [{path: /, type: Prefix}]\nbackends: [{address: '10.0.0.1:8080', weight: 80}, {address: '10.0.0.2:8080', weight: 20}]"),
            ("redirect with no backend", "hosts: [old.example.com]\npaths: [{path: /, type: Prefix}]\nredirect: {scheme: https, hostname: new.example.com, status_code: 301}"),
            (
                "rewrite and header modifiers",
                "paths: [{path: /v1, type: Prefix}]\nrewrite: {path: /v2, path_type: ReplacePrefixMatch}\nrequest_headers: {set: {x-a: '1'}, remove: [x-b]}\nresponse_headers: {add: {x-c: '3'}}\nbackends: [{address: '10.0.0.1:8080'}]",
            ),
            ("mirror", "paths: [{path: /, type: Prefix}]\nmirrors: [{address: '10.0.0.9:9000', percent: 50}]\nbackends: [{address: '10.0.0.1:8080'}]"),
            ("retries", "paths: [{path: /, type: Prefix}]\nretries: {max: 3, codes: [502, 503]}\nbackends: [{address: '10.0.0.1:8080'}]"),
            (
                "cors",
                "paths: [{path: /, type: Prefix}]\ncors: {allow_origins: ['https://a.example.com'], allow_methods: [GET], allow_credentials: true, max_age: 60}\nbackends: [{address: '10.0.0.1:8080'}]",
            ),
        ];

        // Service names differ by front end; the endpoints they reach do not.
        fn normalized(mut config: CompiledConfig) -> Vec<RouteConfig> {
            let reach = |service: &str, port: u32| -> String {
                config
                    .backends
                    .iter()
                    .find(|b| b.service_name == service && b.port == port)
                    .map(|b| b.endpoints.iter().map(|e| format!("{}:{}", e.address, e.port)).collect::<Vec<_>>().join(","))
                    .unwrap_or_default()
            };
            let mut routes = std::mem::take(&mut config.routes);
            for r in &mut routes {
                r.service_name = reach(&r.service_name, r.port);
                for w in &mut r.weighted_backends {
                    w.service_name = reach(&w.service_name, w.port);
                }
                for m in r.mirror_backends.iter_mut().chain(r.mirror_backend.as_mut()) {
                    m.service_name = reach(&m.service_name, m.port);
                }
                r.listener_name.clear();
                r.gateway_namespace.clear();
                r.gateway_name.clear();
            }
            routes
        }

        // The HTTPRoute saying what `route` says; a backend `a.b.c.d:port` is
        // Service `svc-a-b-c-d` with that address as its one endpoint.
        fn http_route(store: &ConfigStore, parent: ParentRefState, route: &YamlRoute) -> HTTPRouteState {
            let service = |address: &str| {
                let (ip, port) = address.split_once(':').unwrap();
                let port: u16 = port.parse().unwrap();
                let name = format!("svc-{}", ip.replace('.', "-"));
                store.endpoints.insert(
                    ServiceKey { namespace: "default".into(), name: name.clone(), port },
                    vec![BackendEndpoint { address: ip.into(), port: port.into() }],
                );
                (name, port)
            };
            let mut filters = Vec::new();
            if let Some(r) = &route.redirect {
                filters.push(HTTPFilterState::RequestRedirect {
                    scheme: r.scheme.clone(),
                    hostname: r.hostname.clone(),
                    port: r.port.map(|p| p as u16),
                    path: r.path.clone(),
                    path_type: r.path_type.clone(),
                    status_code: r.status_code as u16,
                });
            }
            if let Some(r) = &route.rewrite {
                filters.push(HTTPFilterState::URLRewrite { hostname: r.hostname.clone(), path: r.path.clone(), path_type: r.path_type.clone() });
            }
            let sorted = |m: &std::collections::HashMap<String, String>| {
                let mut v: Vec<(String, String)> = m.clone().into_iter().collect();
                v.sort();
                v
            };
            if let Some(h) = &route.request_headers {
                filters.push(HTTPFilterState::RequestHeaderModifier { add: sorted(&h.add), set: sorted(&h.set), remove: h.remove.clone() });
            }
            if let Some(h) = &route.response_headers {
                filters.push(HTTPFilterState::ResponseHeaderModifier { add: sorted(&h.add), set: sorted(&h.set), remove: h.remove.clone() });
            }
            for m in &route.mirrors {
                let (name, port) = service(&m.address);
                filters.push(HTTPFilterState::RequestMirror { backend_namespace: "default".into(), backend_name: name, backend_port: port, percent: m.percent });
            }
            if let Some(c) = &route.cors {
                filters.push(HTTPFilterState::CORS {
                    allow_origins: c.allow_origins.clone(),
                    allow_methods: c.allow_methods.clone(),
                    allow_headers: c.allow_headers.clone(),
                    expose_headers: c.expose_headers.clone(),
                    allow_credentials: c.allow_credentials,
                    max_age: Some(c.max_age),
                });
            }
            let triple = |(n, v, t): (&String, &String, &String)| (n.clone(), v.clone(), t.clone());
            HTTPRouteState {
                namespace: "default".into(),
                hostnames: route.hosts.clone(),
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: route.paths.first().map(|p| (p.path.clone(), p.match_type.clone())),
                        headers: route.headers.iter().map(|h| triple((&h.name, &h.value, &h.match_type))).collect(),
                        method: route.method.clone(),
                        query_params: route.query_params.iter().map(|q| triple((&q.name, &q.value, &q.match_type))).collect(),
                    }],
                    filters,
                    backend_refs: route
                        .backends
                        .iter()
                        .map(|b| {
                            let (name, port) = service(&b.address);
                            BackendRefState { namespace: "default".into(), name, port, weight: b.weight, filters: vec![] }
                        })
                        .collect(),
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: route.retries.as_ref().map(|r| RouteRetryState { attempts: r.max.unwrap_or(0), codes: r.codes.clone() }),
                }],
                generation: 1,
                creation_timestamp: None,
            }
        }

        for (name, route_yaml) in cases {
            let indented: String = route_yaml.lines().map(|l| format!("      {l}\n")).collect();
            let yaml = format!("listeners:\n  - port: 80\n    routes:\n    - {}", indented.trim_start());
            let standalone: StandaloneConfig = serde_saphyr::from_str(&yaml).unwrap_or_else(|e| panic!("{name}: {e}\n{yaml}"));
            let from_standalone = to_compiled_config(&standalone, &Default::default()).expect(name).config;

            let store = empty_store();
            let parent = setup_default_gateway(&store);
            let route = http_route(&store, parent, &standalone.listeners[0].routes[0]);
            store.http_routes.insert(NamespacedName { namespace: "default".into(), name: "r".into() }, route);
            let from_controller = compile_config(&store);

            assert_eq!(normalized(from_controller), normalized(from_standalone), "{name}");
        }
    }
}
