//! Dependency triggers: which objects re-reconcile when the store changes.
//!
//! A reconciler derives an object's status from other objects' state in the
//! [`ConfigStore`] (a route from its parent Gateway, a Gateway from the routes
//! attached to it, a policy from its siblings on the same target). The
//! reconciler that owns that other state publishes an [`Event`] right after
//! writing it, and the functions here turn the event into the list of objects
//! whose reconcile must run. Because the event follows the write, the dependent
//! reconcile always reads the new state; because publishers emit only on an
//! actual change, two controllers cannot keep re-triggering each other. This is
//! what replaced the timed requeues.
//!
//! The mapping functions are pure (event + the controller's reflector contents
//! → object refs) so they are unit-tested here; [`on_events`] adapts one of
//! them to the stream `Controller::reconcile_on` wants.

use std::sync::Arc;

use futures::{Stream, StreamExt};
use kube::runtime::reflector::{ObjectRef, Store};
use kube::Resource;
use tokio::sync::broadcast;

use crate::gateway_types::{
    BackendTLSPolicy, GRPCRoute, Gateway, HTTPRoute, ListenerSet, ParentReference, TCPRoute, TLSRoute, UDPRoute,
};
use crate::policy_types::PolicyTargetRef;
use crate::store::{ConfigStore, Event, NamespacedName, ParentKind, PolicyTargetKey, RouteKind};

/// Subscribe a controller to the store's events. `map` names the objects an
/// event affects (given the controller's own reflector, so no API calls); a
/// subscriber that lagged behind the bus re-reconciles everything it owns.
pub fn on_events<K, F>(
    store: &ConfigStore,
    reader: Store<K>,
    map: F,
) -> impl Stream<Item = ObjectRef<K>> + Send + 'static
where
    K: Resource<DynamicType = ()> + Clone + Send + Sync + 'static,
    F: Fn(&Event, &Store<K>) -> Vec<ObjectRef<K>> + Send + Sync + 'static,
{
    let rx = store.events.subscribe();
    futures::stream::unfold((rx, reader, map), |(mut rx, reader, map)| async move {
        loop {
            let refs = match rx.recv().await {
                Ok(event) => map(&event, &reader),
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    log::warn!(
                        "{}: {n} store events missed; re-reconciling every object",
                        std::any::type_name::<K>().rsplit("::").next().unwrap_or("controller")
                    );
                    reader.state().iter().map(|o| ObjectRef::from_obj(o.as_ref())).collect()
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            };
            if !refs.is_empty() {
                return Some((futures::stream::iter(refs), (rx, reader, map)));
            }
        }
    })
    .flatten()
}

fn key_of<K: Resource<DynamicType = ()>>(obj: &K) -> NamespacedName {
    NamespacedName {
        namespace: obj.meta().namespace.clone().unwrap_or_default(),
        name: obj.meta().name.clone().unwrap_or_default(),
    }
}

/// The parent a `parentRef` names, in store terms.
pub fn parent_key(pr: &ParentReference, route_namespace: &str) -> (ParentKind, NamespacedName) {
    let kind = if pr.kind.as_deref() == Some("ListenerSet") { ParentKind::ListenerSet } else { ParentKind::Gateway };
    (
        kind,
        NamespacedName {
            namespace: pr.namespace.clone().unwrap_or_else(|| route_namespace.to_string()),
            name: pr.name.clone(),
        },
    )
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// What every route kind exposes for trigger mapping.
pub trait RouteRefs: Resource<DynamicType = ()> + Clone + Send + Sync + 'static {
    fn parent_refs(&self) -> &[ParentReference];
    /// Services the rules reference; a ref without a namespace is in the route's.
    fn backend_services(&self) -> Vec<NamespacedName>;
    /// IdentityProviders the route trusts; its `ResolvedRefs` follows them.
    fn identity_providers(&self) -> Vec<NamespacedName> {
        Vec::new()
    }

    fn parents(&self) -> Vec<(ParentKind, NamespacedName)> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.parent_refs().iter().map(|pr| parent_key(pr, &ns)).collect()
    }
}

fn service_key(namespace: Option<&str>, name: &str, route_namespace: &str) -> NamespacedName {
    NamespacedName {
        namespace: namespace.unwrap_or(route_namespace).to_string(),
        name: name.to_string(),
    }
}

impl RouteRefs for HTTPRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns))
            .collect()
    }
}

impl PolicyRefs for crate::ai_types::AIUsagePolicy {
    const KIND: &'static str = "AIUsagePolicy";
    fn target_ref(&self) -> &PolicyTargetRef {
        &self.spec.target_ref
    }
    fn ancestors(&self) -> &[crate::gateway_types::PolicyAncestorStatus] {
        self.status.as_ref().map_or(&[], |s| &s.ancestors)
    }
}

impl RouteRefs for crate::ai_types::AIRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        // Providers are not Services; nothing to follow here.
        Vec::new()
    }
    fn identity_providers(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        let r = self.spec.auth.as_ref().and_then(|a| a.jwt.as_ref()).and_then(|j| j.identity_provider_ref.as_ref());
        r.map(|r| service_key(r.namespace.as_deref(), &r.name, &ns)).into_iter().collect()
    }
}

impl RouteRefs for GRPCRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns))
            .collect()
    }
}

impl RouteRefs for TLSRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns))
            .collect()
    }
}

impl RouteRefs for TCPRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns))
            .collect()
    }
}

impl RouteRefs for UDPRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns))
            .collect()
    }
}

/// Routes whose status depends on the changed object: their parents (binding
/// and `parent_known`), the Services their rules name (`BackendNotFound`), the
/// ReferenceGrants in a namespace they reach into (`RefNotPermitted`) and their
/// own Namespace's labels (`allowedRoutes` selectors).
pub fn routes_for<K: RouteRefs>(event: &Event, routes: &[Arc<K>]) -> Vec<ObjectRef<K>> {
    let affected = |route: &K| -> bool {
        let ns = route.meta().namespace.clone().unwrap_or_default();
        match event {
            Event::Gateway(gw) => route.parents().iter().any(|(k, p)| *k == ParentKind::Gateway && p == gw),
            Event::ListenerSet { key, .. } => {
                route.parents().iter().any(|(k, p)| *k == ParentKind::ListenerSet && p == key)
            }
            Event::Service(svc) => route.backend_services().contains(svc),
            Event::ReferenceGrant { namespace } => {
                route.backend_services().iter().any(|s| s.namespace != ns && s.namespace == *namespace)
            }
            Event::Namespace(name) => ns == *name,
            Event::IdentityProvider(idp) => route.identity_providers().contains(idp),
            Event::GatewayClass(_) | Event::Route { .. } | Event::Policy { .. } | Event::Programmed(_) | Event::RequestFilter(_) | Event::GatewayParameters(_) | Event::AIProviderCredential(_) | Event::Secret(_) => false,
        }
    };
    routes.iter().filter(|r| affected(r)).map(|r| ObjectRef::from_obj(r.as_ref())).collect()
}

// ---------------------------------------------------------------------------
// Gateways and ListenerSets
// ---------------------------------------------------------------------------

fn gateway_references_namespace(gw: &Gateway, namespace: &str) -> bool {
    let in_ns = |n: &Option<String>| n.as_deref() == Some(namespace);
    let listener_refs = gw
        .spec
        .listeners
        .iter()
        .flat_map(|l| l.tls.iter())
        .flat_map(|t| t.certificate_refs.iter())
        .any(|r| in_ns(&r.namespace));
    let tls = gw.spec.tls.as_ref();
    let backend_ref = tls
        .and_then(|t| t.backend.as_ref())
        .and_then(|b| b.client_certificate_ref.as_ref())
        .is_some_and(|r| in_ns(&r.namespace));
    let frontend_refs = tls
        .and_then(|t| t.frontend.as_ref())
        .into_iter()
        .flat_map(|f| std::iter::once(&f.default).chain(f.per_port.iter().map(|p| &p.tls)))
        .flat_map(|c| c.validation.iter())
        .flat_map(|v| v.ca_certificate_refs.iter())
        .any(|r| in_ns(&r.namespace));
    let filter_refs = listener_filters(gw)
        .filter_map(|f| f.external_auth.as_ref())
        .any(|a| in_ns(&a.backend_ref.namespace));
    listener_refs || backend_ref || frontend_refs || filter_refs
}

/// Every `filters.requests` entry on the Gateway's listeners.
fn listener_filters(gw: &Gateway) -> impl Iterator<Item = &crate::gateway_types::ListenerFilter> {
    gw.spec.listeners.iter().flat_map(|l| l.filters.iter()).flat_map(|f| f.requests.iter())
}

/// The Gateway has a listener filter whose ExternalAuth names `svc`.
fn gateway_filters_use_service(gw: &Gateway, svc: &NamespacedName) -> bool {
    let ns = gw.meta().namespace.clone().unwrap_or_default();
    listener_filters(gw).filter_map(|f| f.external_auth.as_ref()).any(|a| {
        a.backend_ref.name == svc.name && a.backend_ref.namespace.as_deref().unwrap_or(&ns) == svc.namespace
    })
}

/// The Gateway has a listener filter whose ExtensionRef names `filter`.
fn gateway_filters_use_request_filter(gw: &Gateway, filter: &NamespacedName) -> bool {
    gw.meta().namespace.as_deref() == Some(filter.namespace.as_str())
        && listener_filters(gw).filter_map(|f| f.extension_ref.as_ref()).any(|r| r.kind == "RequestFilter" && r.name == filter.name)
}

fn gateway_uses_selectors(gw: &Gateway) -> bool {
    let listeners = gw.spec.listeners.iter().any(|l| {
        l.allowed_routes
            .as_ref()
            .and_then(|a| a.namespaces.as_ref())
            .and_then(|n| n.from.as_deref())
            == Some("Selector")
    });
    let listener_sets = gw
        .spec
        .allowed_listeners
        .as_ref()
        .and_then(|a| a.namespaces.as_ref())
        .and_then(|n| n.from.as_deref())
        == Some("Selector");
    listeners || listener_sets
}

/// Gateways whose status depends on the changed object: their class, the
/// routes and ListenerSets attached to them (`attachedRoutes`, ports), a data
/// plane ack (`Programmed`), ReferenceGrants in a namespace their TLS refs
/// reach into, and Namespace labels when a listener selects by label.
/// ListenerSet parents in a route event are resolved through `store`.
pub fn gateways_for(event: &Event, gateways: &[Arc<Gateway>], store: &ConfigStore) -> Vec<ObjectRef<Gateway>> {
    let by_key = |keys: Vec<NamespacedName>| -> Vec<ObjectRef<Gateway>> {
        keys.into_iter().map(|k| ObjectRef::<Gateway>::new(&k.name).within(&k.namespace)).collect()
    };
    match event {
        Event::GatewayClass(class) => gateways
            .iter()
            .filter(|gw| gw.spec.gateway_class_name == *class)
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Programmed(gw) => by_key(vec![gw.clone()]),
        Event::ListenerSet { parent, .. } => by_key(vec![parent.clone()]),
        Event::Route { parents, .. } => {
            let mut keys: Vec<NamespacedName> = parents
                .iter()
                .filter_map(|(kind, key)| match kind {
                    ParentKind::Gateway => Some(key.clone()),
                    ParentKind::ListenerSet => store.listener_sets.get(key).map(|ls| ls.parent_gateway.clone()),
                })
                .collect();
            keys.sort();
            keys.dedup();
            by_key(keys)
        }
        Event::ReferenceGrant { namespace } => gateways
            .iter()
            .filter(|gw| gateway_references_namespace(gw, namespace))
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Namespace(_) => gateways
            .iter()
            .filter(|gw| gateway_uses_selectors(gw))
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Service(svc) => gateways
            .iter()
            .filter(|gw| gateway_filters_use_service(gw, svc))
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::RequestFilter(key) => gateways
            .iter()
            .filter(|gw| gateway_filters_use_request_filter(gw, key))
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Secret(key) => {
            // The gRPC TLS material is copied into every Gateway's namespace,
            // so rotating it re-provisions them all.
            let tls_source = crate::reconcilers::gateway::dataplane_template().is_grpc_tls_source(&key.namespace, &key.name);
            gateways
                .iter()
                .filter(|gw| tls_source || gateway_references_client_cert_secret(gw, &key.namespace, &key.name))
                .map(|gw| ObjectRef::from_obj(gw.as_ref()))
                .collect()
        }
        Event::GatewayParameters(key) => gateways
            .iter()
            .filter(|gw| crate::reconcilers::gateway_parameters::gateway_uses(store, gw, key))
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Gateway(_) | Event::Policy { .. } | Event::IdentityProvider(_) | Event::AIProviderCredential(_) => Vec::new(),
    }
}

/// True when `gw.spec.tls.backend.clientCertificateRef` names Secret `ns/name`.
fn gateway_references_client_cert_secret(gw: &Gateway, ns: &str, name: &str) -> bool {
    let Some(r) = gw
        .spec
        .tls
        .as_ref()
        .and_then(|t| t.backend.as_ref())
        .and_then(|b| b.client_certificate_ref.as_ref())
    else {
        return false;
    };
    let gw_ns = gw.metadata.namespace.as_deref().unwrap_or("default");
    r.name == name
        && r.group.as_deref().unwrap_or("").is_empty()
        && r.kind.as_deref().unwrap_or("Secret") == "Secret"
        && r.namespace.as_deref().unwrap_or(gw_ns) == ns
}

fn listener_set_parent(ls: &ListenerSet) -> NamespacedName {
    NamespacedName {
        namespace: ls
            .spec
            .parent_ref
            .namespace
            .clone()
            .or_else(|| ls.meta().namespace.clone())
            .unwrap_or_default(),
        name: ls.spec.parent_ref.name.clone(),
    }
}

/// ListenerSets whose status depends on the changed object: their parent
/// Gateway (acceptance, `Programmed`), siblings on the same parent (listener
/// precedence), routes attached to them and Namespace labels (selectors).
pub fn listener_sets_for(event: &Event, sets: &[Arc<ListenerSet>]) -> Vec<ObjectRef<ListenerSet>> {
    let affected = |ls: &ListenerSet| -> bool {
        match event {
            Event::Gateway(gw) | Event::Programmed(gw) => listener_set_parent(ls) == *gw,
            Event::ListenerSet { key, parent } => listener_set_parent(ls) == *parent && key_of(ls) != *key,
            Event::Route { parents, .. } => {
                let me = key_of(ls);
                parents.iter().any(|(k, p)| *k == ParentKind::ListenerSet && *p == me)
            }
            Event::Namespace(_) => true,
            Event::GatewayClass(_) | Event::ReferenceGrant { .. } | Event::Service(_) | Event::Policy { .. } | Event::RequestFilter(_) | Event::IdentityProvider(_) | Event::GatewayParameters(_) | Event::AIProviderCredential(_) | Event::Secret(_) => false,
        }
    };
    sets.iter().filter(|ls| affected(ls)).map(|ls| ObjectRef::from_obj(ls.as_ref())).collect()
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

/// What a policy with a single `targetRef` exposes for trigger mapping.
pub trait PolicyRefs: Resource<DynamicType = ()> + Clone + Send + Sync + 'static {
    const KIND: &'static str;
    fn target_ref(&self) -> &PolicyTargetRef;
    /// `status.ancestors` as last written, by every controller.
    fn ancestors(&self) -> &[crate::gateway_types::PolicyAncestorStatus];
    /// The object the policy reads, as (kind, key): its status follows that
    /// object and the ReferenceGrants in its namespace.
    fn referenced(&self) -> Option<(&'static str, NamespacedName)> {
        None
    }

    fn target(&self) -> PolicyTargetKey {
        let t = self.target_ref();
        PolicyTargetKey {
            group: t.group.clone(),
            kind: t.kind.clone(),
            namespace: self.meta().namespace.clone().unwrap_or_default(),
            name: t.name.clone(),
            section_name: t.section_name.clone(),
        }
    }
}

macro_rules! policy_refs {
    ($($ty:ident $(=> |$p:ident| $referenced:expr)?),* $(,)?) => {$(
        impl PolicyRefs for crate::policy_types::$ty {
            const KIND: &'static str = stringify!($ty);
            fn target_ref(&self) -> &PolicyTargetRef {
                &self.spec.target_ref
            }
            fn ancestors(&self) -> &[crate::gateway_types::PolicyAncestorStatus] {
                self.status.as_ref().map_or(&[], |s| &s.ancestors)
            }
            $(fn referenced(&self) -> Option<(&'static str, NamespacedName)> {
                let $p = self;
                $referenced
            })?
        }
    )*};
}

/// `(kind, key)` of a reference that defaults to the policy's namespace.
fn reference(kind: &'static str, policy: &impl Resource, namespace: Option<&String>, name: &str) -> Option<(&'static str, NamespacedName)> {
    let namespace = namespace.cloned().or_else(|| policy.meta().namespace.clone())?;
    Some((kind, NamespacedName { namespace, name: name.to_string() }))
}

policy_refs!(
    CircuitBreakerPolicy,
    ConnectionPolicy,
    BasicAuthPolicy => |p| reference("Secret", p, p.spec.basic_auth.secret_ref.namespace.as_ref(), &p.spec.basic_auth.secret_ref.name),
    APIKeyAuthPolicy => |p| reference("Secret", p, p.spec.api_key.secret_ref.namespace.as_ref(), &p.spec.api_key.secret_ref.name),
    JWTAuthPolicy,
    ExtAuthPolicy => |p| reference("Service", p, p.spec.ext_auth.backend_ref.namespace.as_ref(), &p.spec.ext_auth.backend_ref.name),
    IPAllowlistPolicy,
    RequestBodySizeLimitPolicy,
    HealthCheckPolicy,
);

/// Policies whose status depends on the changed object: every policy when a
/// data plane acks (`Programmed` per Gateway), the siblings of a policy of the
/// same kind on the same target (oldest wins; the others report `Conflicted`)
/// and lower-precedence authentication kinds there (shadowed, `Conflicted`),
/// those whose target changed (its ancestors, `TargetNotFound`), and those
/// whose Secret changed or that reference into a namespace whose
/// ReferenceGrants changed (`ResolvedRefs`). The publishing policy itself is
/// excluded so a reconcile can never re-trigger itself.
pub fn policies_for<K: PolicyRefs>(event: &Event, policies: &[Arc<K>]) -> Vec<ObjectRef<K>> {
    let affected = |p: &K| -> bool {
        match event {
            Event::Programmed(_) => true,
            Event::Policy { kind, key, target } => {
                let outranked = crate::reconcilers::policy_common::outranks(kind, K::KIND);
                // A higher kind on a Gateway may shadow a lower kind on any
                // route served there; which routes those are needs the store,
                // so every lower-kind policy re-runs (auth policies are few).
                (outranked && target.kind == "Gateway")
                    || (p.target() == *target && ((*kind == K::KIND && key_of(p) != *key) || outranked))
            }
            Event::Secret(key) => p.referenced().is_some_and(|(kind, r)| kind == "Secret" && r == *key),
            Event::ReferenceGrant { namespace } => p.referenced().is_some_and(|(_, r)| r.namespace == *namespace),
            _ => touches_target(event, &p.target()),
        }
    };
    policies.iter().filter(|p| affected(p)).map(|p| ObjectRef::from_obj(p.as_ref())).collect()
}

/// Whether `event` says `target` appeared, changed or went away: its Gateway,
/// its route (a route's parents are where the policy takes effect), or for a
/// Service, the Service itself or a route sending to it.
pub fn touches_target(event: &Event, target: &PolicyTargetKey) -> bool {
    let named = |k: &NamespacedName| k.namespace == target.namespace && k.name == target.name;
    match event {
        Event::Gateway(gw) => target.kind == "Gateway" && named(gw),
        Event::Route { kind, key, backends, .. } => {
            (route_kind_name(*kind) == target.kind && named(key)) || (target.kind == "Service" && backends.iter().any(named))
        }
        Event::Service(svc) => target.kind == "Service" && named(svc),
        _ => false,
    }
}

fn route_kind_name(kind: RouteKind) -> &'static str {
    match kind {
        RouteKind::Http => "HTTPRoute",
        RouteKind::Grpc => "GRPCRoute",
        RouteKind::Tls => "TLSRoute",
        RouteKind::Tcp => "TCPRoute",
        RouteKind::Udp => "UDPRoute",
        RouteKind::Ai => "AIRoute",
    }
}

/// TrafficPolicies whose status depends on the changed object: every one on a
/// data plane ack, the others sharing a target with a changed TrafficPolicy
/// (oldest wins per target), and those whose target changed.
pub fn traffic_policies_for(event: &Event, policies: &[Arc<crate::policy_types::TrafficPolicy>]) -> Vec<ObjectRef<crate::policy_types::TrafficPolicy>> {
    let affected = |p: &crate::policy_types::TrafficPolicy| -> bool {
        let ns = p.meta().namespace.clone().unwrap_or_default();
        let targets = p.spec.target_refs.iter().map(|t| PolicyTargetKey {
            group: t.group.clone(),
            kind: t.kind.clone(),
            namespace: ns.clone(),
            name: t.name.clone(),
            section_name: t.section_name.clone(),
        });
        match event {
            Event::Programmed(_) => true,
            Event::Policy { kind, key, target } => {
                *kind == crate::reconcilers::traffic_policy::KIND && key_of(p) != *key && targets.into_iter().any(|t| t == *target)
            }
            _ => targets.into_iter().any(|t| touches_target(event, &t)),
        }
    };
    policies.iter().filter(|p| affected(p)).map(|p| ObjectRef::from_obj(p.as_ref())).collect()
}

/// AIProviders report Programmed from data plane acks, so every one is
/// looked at again when an ack moves it; a minted credential's change wakes
/// only its own provider.
pub fn ai_providers_for(event: &Event, providers: &[Arc<crate::ai_types::AIProvider>]) -> Vec<ObjectRef<crate::ai_types::AIProvider>> {
    match event {
        Event::Programmed(_) => providers.iter().map(|p| ObjectRef::from_obj(p.as_ref())).collect(),
        Event::AIProviderCredential(key) => vec![ObjectRef::new(&key.name).within(&key.namespace)],
        _ => Vec::new(),
    }
}

/// BackendTLSPolicy targets Services and reports ancestors from the routes that
/// use them, so it also follows route changes naming one of its targets.
pub fn backend_tls_policies_for(event: &Event, policies: &[Arc<BackendTLSPolicy>]) -> Vec<ObjectRef<BackendTLSPolicy>> {
    let targets = |p: &BackendTLSPolicy| -> Vec<NamespacedName> {
        let ns = p.meta().namespace.clone().unwrap_or_default();
        p.spec
            .target_refs
            .iter()
            .map(|t| NamespacedName { namespace: ns.clone(), name: t.name.clone() })
            .collect()
    };
    let affected = |p: &BackendTLSPolicy| -> bool {
        match event {
            Event::Programmed(_) => true,
            Event::Policy { kind, key, target } => {
                *kind == "BackendTLSPolicy"
                    && key_of(p) != *key
                    && targets(p).iter().any(|t| t.namespace == target.namespace && t.name == target.name)
            }
            Event::Route { backends, .. } => targets(p).iter().any(|t| backends.contains(t)),
            _ => false,
        }
    };
    policies.iter().filter(|p| affected(p)).map(|p| ObjectRef::from_obj(p.as_ref())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_types::{
        GatewayBackendTLS, GatewaySpec, GatewayTLS, GatewayTLSConfig, HTTPBackendRef, HTTPRouteRule, HTTPRouteSpec,
        Listener, ListenerSetSpec, ParentGatewayReference, SecretObjectReference,
    };
    use crate::policy_types::{RequestBodySizeLimitPolicy, RequestBodySizeLimitPolicySpec, TrafficPolicy, TrafficPolicySpec};
    use crate::store::{ListenerSetState, RouteKind};
    use kube::api::ObjectMeta;

    fn nn(ns: &str, name: &str) -> NamespacedName {
        NamespacedName { namespace: ns.into(), name: name.into() }
    }

    fn meta(ns: &str, name: &str) -> ObjectMeta {
        ObjectMeta { namespace: Some(ns.into()), name: Some(name.into()), ..Default::default() }
    }

    fn route(ns: &str, name: &str, parents: Vec<ParentReference>, backends: Vec<HTTPBackendRef>) -> Arc<HTTPRoute> {
        Arc::new(HTTPRoute {
            metadata: meta(ns, name),
            spec: HTTPRouteSpec {
                parent_refs: parents,
                rules: vec![HTTPRouteRule { backend_refs: backends, ..Default::default() }],
                ..Default::default()
            },
            status: None,
        })
    }

    fn parent(name: &str, ns: Option<&str>, kind: Option<&str>) -> ParentReference {
        ParentReference {
            name: name.into(),
            namespace: ns.map(String::from),
            kind: kind.map(String::from),
            ..Default::default()
        }
    }

    fn backend(name: &str, ns: Option<&str>) -> HTTPBackendRef {
        HTTPBackendRef { name: name.into(), namespace: ns.map(String::from), ..Default::default() }
    }

    fn names<K: Resource<DynamicType = ()>>(refs: Vec<ObjectRef<K>>) -> Vec<String> {
        let mut v: Vec<String> = refs.into_iter().map(|r| format!("{}/{}", r.namespace.unwrap_or_default(), r.name)).collect();
        v.sort();
        v
    }

    #[test]
    fn ai_providers_wake_on_every_data_plane_ack_and_on_their_own_credential() {
        let provider = |ns: &str, name: &str| {
            Arc::new(crate::ai_types::AIProvider { metadata: meta(ns, name), spec: Default::default(), status: None })
        };
        let providers = vec![provider("apps", "deepwiki"), provider("tools", "docs")];
        assert_eq!(names(ai_providers_for(&Event::Programmed(nn("infra", "gw")), &providers)), vec!["apps/deepwiki", "tools/docs"], "an ack can move any provider's Programmed");
        assert_eq!(names(ai_providers_for(&Event::AIProviderCredential(nn("tools", "docs")), &providers)), vec!["tools/docs"]);
        assert!(ai_providers_for(&Event::IdentityProvider(nn("portus", "login")), &providers).is_empty());
    }

    #[test]
    fn parent_key_defaults_to_gateway_in_the_route_namespace() {
        assert_eq!(parent_key(&parent("gw", None, None), "apps"), (ParentKind::Gateway, nn("apps", "gw")));
        assert_eq!(
            parent_key(&parent("ls", Some("infra"), Some("ListenerSet")), "apps"),
            (ParentKind::ListenerSet, nn("infra", "ls"))
        );
    }

    #[test]
    fn routes_follow_their_parents_only() {
        let routes = vec![
            route("apps", "a", vec![parent("gw", Some("infra"), None)], vec![]),
            route("apps", "b", vec![parent("other", Some("infra"), None)], vec![]),
            route("apps", "c", vec![parent("ls", Some("infra"), Some("ListenerSet"))], vec![]),
            route("infra", "d", vec![parent("gw", None, None)], vec![]),
        ];
        assert_eq!(names(routes_for(&Event::Gateway(nn("infra", "gw")), &routes)), vec!["apps/a", "infra/d"]);
        assert_eq!(
            names(routes_for(&Event::ListenerSet { key: nn("infra", "ls"), parent: nn("infra", "gw") }, &routes)),
            vec!["apps/c"]
        );
        // A route naming a ListenerSet does not follow a Gateway of the same name.
        assert!(routes_for(&Event::Gateway(nn("infra", "ls")), &routes).is_empty());
    }

    #[test]
    fn routes_follow_backend_services_grants_and_their_namespace() {
        let routes = vec![
            route("apps", "same-ns", vec![], vec![backend("svc", None)]),
            route("apps", "cross-ns", vec![], vec![backend("svc", Some("backends"))]),
            route("other", "unrelated", vec![], vec![backend("svc", None)]),
        ];
        assert_eq!(names(routes_for(&Event::Service(nn("apps", "svc")), &routes)), vec!["apps/same-ns"]);
        assert_eq!(names(routes_for(&Event::Service(nn("backends", "svc")), &routes)), vec!["apps/cross-ns"]);
        // Only a route reaching *into* the grant's namespace cares about it.
        assert_eq!(
            names(routes_for(&Event::ReferenceGrant { namespace: "backends".into() }, &routes)),
            vec!["apps/cross-ns"]
        );
        assert!(routes_for(&Event::ReferenceGrant { namespace: "apps".into() }, &routes).is_empty());
        assert_eq!(names(routes_for(&Event::Namespace("other".into()), &routes)), vec!["other/unrelated"]);
        // Events routes never depend on.
        assert!(routes_for(&Event::Programmed(nn("infra", "gw")), &routes).is_empty());
        assert!(routes_for(&Event::GatewayClass("portus".into()), &routes).is_empty());
    }

    #[test]
    fn an_ai_route_follows_the_identity_provider_it_trusts() {
        use crate::ai_types::{AIJwtSpec, AIRoute, AIRouteAuth, AIRouteSpec};
        use crate::idp_types::IdentityProviderRef;
        let ai = |name: &str, idp: Option<IdentityProviderRef>| {
            Arc::new(AIRoute {
                metadata: meta("apps", name),
                spec: AIRouteSpec { auth: Some(AIRouteAuth { jwt: Some(AIJwtSpec { identity_provider_ref: idp, ..Default::default() }), ..Default::default() }), ..Default::default() },
                status: None,
            })
        };
        let routes = vec![
            ai("cross-ns", Some(IdentityProviderRef { name: "corp".into(), namespace: Some("portus".into()) })),
            ai("same-ns", Some(IdentityProviderRef { name: "corp".into(), namespace: None })),
            ai("by-issuer", None),
        ];
        assert_eq!(names(routes_for(&Event::IdentityProvider(nn("portus", "corp")), &routes)), vec!["apps/cross-ns"]);
        assert_eq!(names(routes_for(&Event::IdentityProvider(nn("apps", "corp")), &routes)), vec!["apps/same-ns"]);
    }

    fn gateway(ns: &str, name: &str, class: &str) -> Gateway {
        Gateway {
            metadata: meta(ns, name),
            spec: GatewaySpec { gateway_class_name: class.into(), ..Default::default() },
            status: None,
        }
    }

    #[test]
    fn gateways_follow_the_services_grants_and_request_filters_their_listener_filters_name() {
        use crate::gateway_types::{BackendObjectReference, HTTPExternalAuthFilter, Listener, ListenerFilter, ListenerFilters, LocalObjectReference};
        let store = ConfigStore::new();
        let mut gw = gateway("infra", "gw", "portus");
        gw.spec.listeners = vec![Listener {
            name: "http".into(),
            protocol: "HTTP".into(),
            port: 80,
            filters: Some(ListenerFilters {
                requests: vec![
                    ListenerFilter {
                        type_: "ExternalAuth".into(),
                        external_auth: Some(HTTPExternalAuthFilter {
                            protocol: "HTTP".into(),
                            backend_ref: BackendObjectReference { name: "authz".into(), namespace: Some("auth".into()), port: Some(9000), ..Default::default() },
                            ..Default::default()
                        }),
                        extension_ref: None,
                    },
                    ListenerFilter {
                        type_: "ExtensionRef".into(),
                        external_auth: None,
                        extension_ref: Some(LocalObjectReference { group: "portus-gateway.dev".into(), kind: "RequestFilter".into(), name: "tenant".into() }),
                    },
                ],
            }),
            ..Default::default()
        }];
        let plain = gateway("infra", "plain", "portus");
        let gws = vec![Arc::new(gw), Arc::new(plain)];
        assert_eq!(names(gateways_for(&Event::Service(nn("auth", "authz")), &gws, &store)), vec!["infra/gw"]);
        assert!(gateways_for(&Event::Service(nn("infra", "authz")), &gws, &store).is_empty());
        assert_eq!(names(gateways_for(&Event::ReferenceGrant { namespace: "auth".into() }, &gws, &store)), vec!["infra/gw"]);
        assert_eq!(names(gateways_for(&Event::RequestFilter(nn("infra", "tenant")), &gws, &store)), vec!["infra/gw"]);
        assert!(gateways_for(&Event::RequestFilter(nn("other", "tenant")), &gws, &store).is_empty(), "an extensionRef is local");
    }

    #[test]
    fn gateways_follow_class_acks_listener_sets_and_routes() {
        let store = ConfigStore::new();
        store.listener_sets.insert(
            nn("infra", "ls"),
            ListenerSetState {
                name: "ls".into(),
                namespace: "infra".into(),
                parent_gateway: nn("infra", "gw"),
                listeners: vec![],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        let gws = vec![Arc::new(gateway("infra", "gw", "portus")), Arc::new(gateway("infra", "foreign", "other"))];
        assert_eq!(names(gateways_for(&Event::GatewayClass("portus".into()), &gws, &store)), vec!["infra/gw"]);
        assert_eq!(names(gateways_for(&Event::Programmed(nn("infra", "gw")), &gws, &store)), vec!["infra/gw"]);
        assert_eq!(
            names(gateways_for(&Event::ListenerSet { key: nn("infra", "ls"), parent: nn("infra", "gw") }, &gws, &store)),
            vec!["infra/gw"]
        );
        // Route parents: Gateways directly, ListenerSets through their parent; deduplicated.
        let ev = Event::Route {
            kind: RouteKind::Http,
            key: nn("apps", "r"),
            parents: vec![(ParentKind::Gateway, nn("infra", "gw")), (ParentKind::ListenerSet, nn("infra", "ls"))],
            backends: vec![],
        };
        assert_eq!(names(gateways_for(&ev, &gws, &store)), vec!["infra/gw"]);
        // A Gateway's own state change is its own reconcile, not a trigger.
        assert!(gateways_for(&Event::Gateway(nn("infra", "gw")), &gws, &store).is_empty());
    }

    #[test]
    fn gateways_follow_grants_in_namespaces_their_tls_refs_reach() {
        let mut gw = gateway("infra", "gw", "portus");
        gw.spec.listeners = vec![Listener {
            name: "https".into(),
            port: 443,
            protocol: "HTTPS".into(),
            tls: Some(GatewayTLSConfig {
                mode: None,
                certificate_refs: vec![SecretObjectReference {
                    group: None,
                    kind: None,
                    name: "cert".into(),
                    namespace: Some("certs".into()),
                }],
            }),
            ..Default::default()
        }];
        let mut mtls = gateway("infra", "mtls", "portus");
        mtls.spec.tls = Some(GatewayTLS {
            backend: Some(GatewayBackendTLS {
                client_certificate_ref: Some(SecretObjectReference {
                    group: None,
                    kind: None,
                    name: "client".into(),
                    namespace: Some("clients".into()),
                }),
            }),
            frontend: None,
        });
        let plain = gateway("infra", "plain", "portus");
        let gws = vec![Arc::new(gw), Arc::new(mtls), Arc::new(plain)];
        let store = ConfigStore::new();
        assert_eq!(
            names(gateways_for(&Event::ReferenceGrant { namespace: "certs".into() }, &gws, &store)),
            vec!["infra/gw"]
        );
        assert_eq!(
            names(gateways_for(&Event::ReferenceGrant { namespace: "clients".into() }, &gws, &store)),
            vec!["infra/mtls"]
        );
        assert!(gateways_for(&Event::ReferenceGrant { namespace: "infra".into() }, &gws, &store).is_empty());
        // The Secret controller is the only writer of Secrets; a Gateway
        // follows its backend client certificate through its event.
        assert_eq!(names(gateways_for(&Event::Secret(nn("clients", "client")), &gws, &store)), vec!["infra/mtls"]);
        assert!(gateways_for(&Event::Secret(nn("clients", "other")), &gws, &store).is_empty());
    }

    #[test]
    fn gateways_follow_namespace_labels_only_when_they_select_by_label() {
        use crate::gateway_types::{AllowedRoutes, RouteNamespaces};
        let mut selecting = gateway("infra", "sel", "portus");
        selecting.spec.listeners = vec![Listener {
            name: "http".into(),
            port: 80,
            protocol: "HTTP".into(),
            allowed_routes: Some(AllowedRoutes {
                namespaces: Some(RouteNamespaces { from: Some("Selector".into()), selector: None }),
                kinds: vec![],
            }),
            ..Default::default()
        }];
        let gws = vec![Arc::new(selecting), Arc::new(gateway("infra", "plain", "portus"))];
        let store = ConfigStore::new();
        assert_eq!(names(gateways_for(&Event::Namespace("apps".into()), &gws, &store)), vec!["infra/sel"]);
    }

    fn listener_set(ns: &str, name: &str, parent_ns: Option<&str>, parent: &str) -> Arc<ListenerSet> {
        Arc::new(ListenerSet {
            metadata: meta(ns, name),
            spec: ListenerSetSpec {
                parent_ref: ParentGatewayReference {
                    group: None,
                    kind: None,
                    name: parent.into(),
                    namespace: parent_ns.map(String::from),
                },
                ..Default::default()
            },
            status: None,
        })
    }

    #[test]
    fn listener_sets_follow_parent_siblings_and_routes() {
        let sets = vec![
            listener_set("infra", "a", None, "gw"),
            listener_set("apps", "b", Some("infra"), "gw"),
            listener_set("infra", "c", None, "other"),
        ];
        assert_eq!(names(listener_sets_for(&Event::Gateway(nn("infra", "gw")), &sets)), vec!["apps/b", "infra/a"]);
        assert_eq!(names(listener_sets_for(&Event::Programmed(nn("infra", "gw")), &sets)), vec!["apps/b", "infra/a"]);
        // A sibling's change re-evaluates the others on the same parent, never the publisher.
        assert_eq!(
            names(listener_sets_for(&Event::ListenerSet { key: nn("infra", "a"), parent: nn("infra", "gw") }, &sets)),
            vec!["apps/b"]
        );
        let ev = Event::Route {
            kind: RouteKind::Http,
            key: nn("apps", "r"),
            parents: vec![(ParentKind::ListenerSet, nn("apps", "b")), (ParentKind::Gateway, nn("infra", "a"))],
            backends: vec![],
        };
        assert_eq!(names(listener_sets_for(&ev, &sets)), vec!["apps/b"]);
    }

    fn route_ref(target: &str) -> PolicyTargetRef {
        PolicyTargetRef { group: "gateway.networking.k8s.io".into(), kind: "HTTPRoute".into(), name: target.into(), section_name: None }
    }

    fn body_limit(ns: &str, name: &str, target: &str) -> Arc<RequestBodySizeLimitPolicy> {
        Arc::new(RequestBodySizeLimitPolicy {
            metadata: meta(ns, name),
            spec: RequestBodySizeLimitPolicySpec { target_ref: route_ref(target), max_bytes: 1024 },
            status: None,
        })
    }

    fn route_event(ns: &str, name: &str) -> Event {
        Event::Route { kind: RouteKind::Http, key: nn(ns, name), parents: vec![], backends: vec![] }
    }

    #[test]
    fn policies_follow_acks_same_kind_siblings_and_their_target() {
        let policies = vec![
            body_limit("apps", "older", "route"),
            body_limit("apps", "newer", "route"),
            body_limit("apps", "elsewhere", "other-route"),
        ];
        assert_eq!(names(policies_for(&Event::Programmed(nn("infra", "gw")), &policies)).len(), 3);
        let target = policies[0].target();
        let ev = Event::Policy { kind: "RequestBodySizeLimitPolicy", key: nn("apps", "older"), target: target.clone() };
        assert_eq!(names(policies_for(&ev, &policies)), vec!["apps/newer"]);
        // Another kind on the same target is a different conflict set.
        let ev = Event::Policy { kind: "IPAllowlistPolicy", key: nn("apps", "x"), target };
        assert!(policies_for(&ev, &policies).is_empty());
        assert!(policies_for(&Event::Gateway(nn("infra", "gw")), &policies).is_empty());
        // The target appearing, changing or going away moves its ancestors.
        assert_eq!(names(policies_for(&route_event("apps", "route"), &policies)), vec!["apps/newer", "apps/older"]);
        assert!(policies_for(&route_event("other", "route"), &policies).is_empty(), "same name, other namespace");
    }

    /// R-4: an auth policy's `ResolvedRefs` follows its Secret and the
    /// ReferenceGrants in the namespace of what it references.
    #[test]
    fn auth_policies_follow_their_secret_and_grants_where_it_lives() {
        use crate::policy_types::{BasicAuthPolicy, BasicAuthPolicySpec, BasicAuthSpec, ExtAuthPolicy, ExtAuthPolicySpec, ExtAuthSpec, SecretRef, ServiceBackendRef};
        let basic = |name: &str, secret_ns: Option<&str>| {
            Arc::new(BasicAuthPolicy {
                metadata: meta("apps", name),
                spec: BasicAuthPolicySpec {
                    target_ref: route_ref("route"),
                    basic_auth: BasicAuthSpec { secret_ref: SecretRef { name: "creds".into(), namespace: secret_ns.map(String::from) }, realm: None },
                },
                status: None,
            })
        };
        let policies = vec![basic("local", None), basic("cross", Some("vault"))];
        assert_eq!(names(policies_for(&Event::Secret(nn("apps", "creds")), &policies)), vec!["apps/local"]);
        assert_eq!(names(policies_for(&Event::Secret(nn("vault", "creds")), &policies)), vec!["apps/cross"]);
        assert!(policies_for(&Event::Secret(nn("vault", "other")), &policies).is_empty());
        assert_eq!(names(policies_for(&Event::ReferenceGrant { namespace: "vault".into() }, &policies)), vec!["apps/cross"]);
        assert!(policies_for(&Event::ReferenceGrant { namespace: "elsewhere".into() }, &policies).is_empty());

        let ext = Arc::new(ExtAuthPolicy {
            metadata: meta("apps", "ext"),
            spec: ExtAuthPolicySpec {
                target_ref: route_ref("route"),
                ext_auth: ExtAuthSpec { backend_ref: ServiceBackendRef { name: "oauth2-proxy".into(), namespace: Some("auth".into()), port: 4180 }, ..Default::default() },
            },
            status: None,
        });
        let ext = vec![ext];
        assert_eq!(names(policies_for(&Event::ReferenceGrant { namespace: "auth".into() }, &ext)), vec!["apps/ext"]);
        assert!(policies_for(&Event::Secret(nn("auth", "oauth2-proxy")), &ext).is_empty(), "it references a Service, not a Secret");
        assert!(policies_for(&Event::Secret(nn("apps", "creds")), &[body_limit("apps", "b", "route")]).is_empty());

        // A route takes one authentication policy (Basic, then API key, then
        // JWT): a change to a higher kind on the target re-runs the lower ones.
        let target = policies[0].target();
        let basic_changed = Event::Policy { kind: "BasicAuthPolicy", key: nn("apps", "x"), target: target.clone() };
        let jwt = Arc::new(crate::policy_types::JWTAuthPolicy {
            metadata: meta("apps", "jwt"),
            spec: crate::policy_types::JWTAuthPolicySpec { target_ref: route_ref("route"), ..Default::default() },
            status: None,
        });
        assert_eq!(names(policies_for(&basic_changed, std::slice::from_ref(&jwt))), vec!["apps/jwt"]);
        let jwt_changed = Event::Policy { kind: "JWTAuthPolicy", key: nn("apps", "y"), target };
        assert!(policies_for(&jwt_changed, &policies).is_empty(), "a lower kind never shadows a higher one");
        let gateway = PolicyTargetKey { group: "gateway.networking.k8s.io".into(), kind: "Gateway".into(), namespace: "infra".into(), name: "gw".into(), section_name: None };
        let gateway_basic = Event::Policy { kind: "BasicAuthPolicy", key: nn("infra", "x"), target: gateway };
        assert_eq!(names(policies_for(&gateway_basic, std::slice::from_ref(&jwt))), vec!["apps/jwt"], "a Gateway-level higher kind re-runs route-level lower kinds");
    }

    #[test]
    fn traffic_policies_follow_acks_siblings_on_any_of_their_targets_and_the_targets_themselves() {
        let traffic = |name: &str, targets: Vec<PolicyTargetRef>| {
            Arc::new(TrafficPolicy { metadata: meta("apps", name), spec: TrafficPolicySpec { target_refs: targets, ..Default::default() }, status: None })
        };
        let gateway = PolicyTargetRef { group: "gateway.networking.k8s.io".into(), kind: "Gateway".into(), name: "gw".into(), section_name: None };
        let policies = vec![
            traffic("both", vec![route_ref("a"), route_ref("b")]),
            traffic("on-b", vec![route_ref("b")]),
            traffic("on-gw", vec![gateway]),
        ];
        assert_eq!(traffic_policies_for(&Event::Programmed(nn("infra", "gw")), &policies).len(), 3);
        let b = PolicyTargetKey { group: "gateway.networking.k8s.io".into(), kind: "HTTPRoute".into(), namespace: "apps".into(), name: "b".into(), section_name: None };
        let ev = Event::Policy { kind: "TrafficPolicy", key: nn("apps", "on-b"), target: b.clone() };
        assert_eq!(names(traffic_policies_for(&ev, &policies)), vec!["apps/both"], "the publisher is left out");
        let ev = Event::Policy { kind: "RequestBodySizeLimitPolicy", key: nn("apps", "x"), target: b };
        assert!(traffic_policies_for(&ev, &policies).is_empty());
        assert_eq!(names(traffic_policies_for(&route_event("apps", "a"), &policies)), vec!["apps/both"]);
        assert_eq!(names(traffic_policies_for(&Event::Gateway(nn("apps", "gw")), &policies)), vec!["apps/on-gw"]);
    }

    #[test]
    fn a_service_target_follows_the_service_and_routes_sending_to_it() {
        let svc = PolicyTargetKey { group: String::new(), kind: "Service".into(), namespace: "apps".into(), name: "api".into(), section_name: None };
        assert!(touches_target(&Event::Service(nn("apps", "api")), &svc));
        assert!(!touches_target(&Event::Service(nn("apps", "web")), &svc));
        let sending = Event::Route { kind: RouteKind::Grpc, key: nn("apps", "r"), parents: vec![], backends: vec![nn("apps", "api")] };
        assert!(touches_target(&sending, &svc));
        assert!(!touches_target(&route_event("apps", "api"), &svc), "a route that happens to share the Service's name");
    }

    #[test]
    fn backend_tls_policies_follow_routes_that_use_their_target() {
        use crate::gateway_types::{BackendTLSPolicySpec, BackendTLSPolicyTargetRef, BackendTLSPolicyValidation};
        let policy = Arc::new(BackendTLSPolicy {
            metadata: meta("apps", "tls"),
            spec: BackendTLSPolicySpec {
                target_refs: vec![BackendTLSPolicyTargetRef {
                    group: String::new(),
                    kind: "Service".into(),
                    name: "svc".into(),
                    section_name: None,
                }],
                validation: BackendTLSPolicyValidation::default(),
            },
            status: None,
        });
        let policies = vec![policy];
        let uses = Event::Route {
            kind: RouteKind::Http,
            key: nn("apps", "r"),
            parents: vec![],
            backends: vec![nn("apps", "svc")],
        };
        assert_eq!(names(backend_tls_policies_for(&uses, &policies)), vec!["apps/tls"]);
        let other = Event::Route {
            kind: RouteKind::Http,
            key: nn("apps", "r"),
            parents: vec![],
            backends: vec![nn("other", "svc")],
        };
        assert!(backend_tls_policies_for(&other, &policies).is_empty());
    }

    #[tokio::test]
    async fn on_events_maps_events_and_skips_empty_results() {
        use kube::runtime::reflector::store;
        let store_ = Arc::new(ConfigStore::new());
        let (reader, _writer) = store::store::<HTTPRoute>();
        let stream = on_events(&store_, reader, |event, _| match event {
            Event::Gateway(gw) => vec![ObjectRef::<HTTPRoute>::new("r").within(&gw.namespace)],
            _ => Vec::new(),
        });
        let mut stream = Box::pin(stream);
        store_.publish(Event::Namespace("ignored".into()));
        store_.publish(Event::Gateway(nn("infra", "gw")));
        let got = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .expect("an event must arrive")
            .expect("stream open");
        assert_eq!(got.name, "r");
        assert_eq!(got.namespace.as_deref(), Some("infra"));
    }
}
