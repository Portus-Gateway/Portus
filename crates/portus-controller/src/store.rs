use dashmap::DashMap;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Notify};

use portus_types::{BackendEndpoint, CompiledConfig};

/// Central shared state for all reconcilers. Each reconciler writes validated
/// state into the appropriate DashMap. The compilation task reads all maps to
/// build CompiledConfig. `change_notify` wakes compilation; `events` carries
/// dependency changes to the controllers that need them.
pub struct ConfigStore {
    pub gw: GatewayMaps,
    pub routes: RouteMaps,
    pub services: ServiceMaps,
    pub policies: PolicyMaps,
    pub idp: IdpMaps,
    pub ai: AiMaps,
    pub referenced: ReferencedData,
    pub compiled: CompiledState,
    pub reference_grants: DashMap<NamespacedName, ReferenceGrantState>,
    /// Cache of Namespace labels keyed by namespace name. Populated lazily by
    /// route + listener-set reconcilers (they already fetch ns labels for
    /// `allowedRoutes.namespaces.Selector` matching). Read by the Gateway
    /// reconciler's attached-routes counter so per-listener counts stay in
    /// sync with what the route reconciler actually bound.
    pub namespace_labels: DashMap<String, std::collections::BTreeMap<String, String>>,
    /// Signaled when any reconciler writes new state (triggers compilation).
    pub change_notify: Notify,
    /// Set by `notify_change`, cleared by the compilation loop right before it
    /// compiles. Lets the loop's periodic safety tick skip a full recompile when
    /// nothing has changed since the last one. Starts `true` so the first tick
    /// always produces a config.
    pub dirty: AtomicBool,
    /// Dependency events: published by a reconciler right after it has written
    /// the store, consumed by the controllers whose objects derive status from
    /// that state (see `triggers`). Publishing after the write is what makes a
    /// dependent reconcile see the new state; there are no timed requeues.
    pub events: broadcast::Sender<Event>,
}

/// GatewayClasses, Gateways, ListenerSets and what configures them.
pub struct GatewayMaps {
    pub gateway_classes: DashMap<String, GatewayClassState>,
    pub gateways: DashMap<NamespacedName, GatewayState>,
    pub listener_sets: DashMap<NamespacedName, ListenerSetState>,
    /// Gateway-wide TLS settings (`spec.tls`), keyed by Gateway. Written by the
    /// Gateway reconciler next to `gateways`; absent = no mTLS on that Gateway.
    pub gateway_tls: DashMap<NamespacedName, GatewayTlsState>,
    /// GatewayParameters: a spec that passed validation, or why it did not.
    pub gateway_parameters: DashMap<NamespacedName, Result<crate::policy_types::GatewayParametersSpec, String>>,
    /// Whether the GatewayParameters cache has listed every object: see
    /// `reconcilers::gateway_parameters::SyncState`.
    pub gateway_parameters_sync: std::sync::atomic::AtomicU8,
}

impl Default for GatewayMaps {
    fn default() -> Self {
        Self {
            gateway_classes: DashMap::new(),
            gateways: DashMap::new(),
            listener_sets: DashMap::new(),
            gateway_tls: DashMap::new(),
            gateway_parameters: DashMap::new(),
            gateway_parameters_sync: std::sync::atomic::AtomicU8::new(0),
        }
    }
}

/// Routes of every kind.
pub struct RouteMaps {
    pub http_routes: DashMap<NamespacedName, HTTPRouteState>,
    pub grpc_routes: DashMap<NamespacedName, GRPCRouteState>,
    pub tls_routes: DashMap<NamespacedName, TLSRouteState>,
    pub tcp_routes: DashMap<NamespacedName, L4RouteState>,
    pub udp_routes: DashMap<NamespacedName, L4RouteState>,
}

impl Default for RouteMaps {
    fn default() -> Self {
        Self {
            http_routes: DashMap::new(),
            grpc_routes: DashMap::new(),
            tls_routes: DashMap::new(),
            tcp_routes: DashMap::new(),
            udp_routes: DashMap::new(),
        }
    }
}

/// Services and their endpoints.
pub struct ServiceMaps {
    /// Ready endpoints per Service port, merged across the Service's
    /// EndpointSlices (see `endpoint_slices`).
    pub endpoints: DashMap<ServiceKey, Vec<BackendEndpoint>>,
    /// Service → slice name → that slice's ready endpoints per port. A Service
    /// has several slices (over 100 pods, or pods exposing different port
    /// sets mid-rollout) and each can carry the same port, so `endpoints` is
    /// the union of these, never one slice's view.
    pub endpoint_slices: DashMap<NamespacedName, std::collections::BTreeMap<String, SlicePorts>>,
    /// Maps (namespace, service_name, service_port) → target_port.
    /// Populated by the Service reconciler. Used by the compiler to translate
    /// service ports (referenced in HTTPRoute backendRefs) to endpoint ports
    /// (stored by EndpointSlice reconciler).
    pub service_port_map: DashMap<ServiceKey, u16>,
    /// Maps (namespace, service_name, service_port) → appProtocol string.
    /// Populated by the Service reconciler. Used by the compiler to set the
    /// backend protocol (e.g., "kubernetes.io/h2c" → H2C, "kubernetes.io/ws" → WebSocket).
    pub service_app_protocols: DashMap<ServiceKey, String>,
    /// Maps (namespace, service_name, service_port) → port name (e.g., "https", "btls").
    /// Populated by the Service reconciler. Used by the compiler to match
    /// BackendTLSPolicy sectionName to a specific service port.
    pub service_port_names: DashMap<ServiceKey, String>,
    /// (Service, port name) → the port its endpoints listen on, from the
    /// EndpointSlices (whose ports carry the Service port's name, `""` for a
    /// Service's one unnamed port). It resolves a named `targetPort`, which
    /// only the pods know.
    pub endpoint_port_names: DashMap<(NamespacedName, String), u16>,
}

impl Default for ServiceMaps {
    fn default() -> Self {
        Self {
            endpoints: DashMap::new(),
            endpoint_slices: DashMap::new(),
            service_port_map: DashMap::new(),
            service_app_protocols: DashMap::new(),
            service_port_names: DashMap::new(),
            endpoint_port_names: DashMap::new(),
        }
    }
}

/// Policies and filters that passed validation, and the JWT key sets they use.
pub struct PolicyMaps {
    /// TrafficPolicies that passed validation; conflicts are resolved per
    /// target by [`ConfigStore::traffic_policy_winners`].
    pub traffic_policies: DashMap<NamespacedName, TrafficPolicyState>,
    pub circuit_breaker_policies: DashMap<NamespacedName, CircuitBreakerPolicyState>,
    pub connection_policies: DashMap<NamespacedName, ConnectionPolicyState>,
    pub basic_auth_policies: DashMap<NamespacedName, BasicAuthPolicyState>,
    pub api_key_auth_policies: DashMap<NamespacedName, ApiKeyAuthPolicyState>,
    pub jwt_auth_policies: DashMap<NamespacedName, JwtAuthPolicyState>,
    pub ext_auth_policies: DashMap<NamespacedName, ExtAuthPolicyState>,
    /// RequestFilters: the targets of listener filters' `extensionRef`.
    pub request_filters: DashMap<NamespacedName, RequestFilterState>,
    /// JWT key sets, by key set id (`reconcilers::jwt_auth_policy::key_set`):
    /// fetched per (namespace, issuer, JWKS URI), or an IdentityProvider's.
    /// At most `MAX_KEY_SETS` fetched ones.
    pub issuer_keys: DashMap<String, IssuerKeysState>,
    pub ip_allowlist_policies: DashMap<NamespacedName, IPAllowlistPolicyState>,
    pub request_body_size_limit_policies: DashMap<NamespacedName, RequestBodySizeLimitPolicyState>,
    pub health_check_policies: DashMap<NamespacedName, HealthCheckPolicyState>,
    pub backend_tls_policies: DashMap<NamespacedName, BackendTLSPolicyState>,
}

impl Default for PolicyMaps {
    fn default() -> Self {
        Self {
            traffic_policies: DashMap::new(),
            circuit_breaker_policies: DashMap::new(),
            connection_policies: DashMap::new(),
            basic_auth_policies: DashMap::new(),
            api_key_auth_policies: DashMap::new(),
            jwt_auth_policies: DashMap::new(),
            ext_auth_policies: DashMap::new(),
            request_filters: DashMap::new(),
            issuer_keys: DashMap::new(),
            ip_allowlist_policies: DashMap::new(),
            request_body_size_limit_policies: DashMap::new(),
            health_check_policies: DashMap::new(),
            backend_tls_policies: DashMap::new(),
        }
    }
}

/// What portus-idp serves: IdentityProviders, OIDCClients and Agents.
pub struct IdpMaps {
    /// IdentityProviders, as portus-idp is to serve them.
    pub identity_providers: DashMap<NamespacedName, IdentityProviderState>,
    /// OIDCClients that are registered with an IdentityProvider.
    pub oidc_clients: DashMap<NamespacedName, OidcClientState>,
    /// Agents, enabled or not.
    pub agents: DashMap<NamespacedName, AgentState>,
    /// Issuer URL -> the IdentityProvider serving it. These issuers' keys
    /// come from the IdentityProvider, never from a fetch.
    pub idp_issuers: DashMap<String, NamespacedName>,
    /// Held while an IdentityProvider claims or releases an issuer, so two
    /// reconciles cannot both serve one.
    pub idp_claims: std::sync::Mutex<()>,
    /// Signalled when what portus-idp serves changed (providers or clients).
    pub idp_changed: Notify,
}

impl Default for IdpMaps {
    fn default() -> Self {
        Self {
            identity_providers: DashMap::new(),
            oidc_clients: DashMap::new(),
            agents: DashMap::new(),
            idp_issuers: DashMap::new(),
            idp_claims: std::sync::Mutex::new(()),
            idp_changed: Notify::new(),
        }
    }
}

/// AI gateway: LLM providers, the routes that pick between them, and their credentials.
pub struct AiMaps {
    /// AI gateway: LLM providers and the routes that pick between them.
    pub ai_providers: DashMap<NamespacedName, AIProviderState>,
    pub ai_routes: DashMap<NamespacedName, AIRouteState>,
    pub ai_usage_policies: DashMap<NamespacedName, AIUsagePolicyState>,
    /// Tokens minted for providers with `credential.oauth2`; the compiler
    /// sets them as the provider's credential header. A provider with no
    /// entry here has no valid token and its routes answer 503.
    pub ai_provider_tokens: DashMap<NamespacedName, MintedToken>,
    /// What AIProvider status reports about each minted credential.
    pub ai_credential_status: DashMap<NamespacedName, crate::ai_types::AICredentialStatus>,
    /// The minting state behind `ai_provider_tokens` (refresh tokens, backoff).
    pub ai_minters: crate::reconcilers::ai_credential::Minters,
}

impl Default for AiMaps {
    fn default() -> Self {
        Self {
            ai_providers: DashMap::new(),
            ai_routes: DashMap::new(),
            ai_usage_policies: DashMap::new(),
            ai_provider_tokens: DashMap::new(),
            ai_credential_status: DashMap::new(),
            ai_minters: Default::default(),
        }
    }
}

/// Secrets and ConfigMaps something references, and their fetches.
pub struct ReferencedData {
    /// Data of the Secrets something references (`reconcilers::referenced`).
    pub secrets: DashMap<NamespacedName, SecretState>,
    /// Data of the ConfigMaps something references: BackendTLSPolicy and
    /// Gateway frontend validation CA bundles.
    pub config_maps: DashMap<NamespacedName, SecretState>,
    /// Secrets and ConfigMaps (by kind) a reconcile asked for with
    /// `referenced::ensure`: their watch events fetch data even before the
    /// referencing state is stored.
    pub wanted_data: DashMap<(&'static str, NamespacedName), Wanted>,
    /// Secrets and ConfigMaps (by kind) whose last fetch failed: their kind's
    /// watch fetches them again when `due`.
    pub fetch_retries: DashMap<(&'static str, NamespacedName), FetchRetry>,
    /// Signalled when a reconcile's `ensure` schedules a retry, so the watch
    /// recomputes when it next has one due.
    pub fetch_retry_added: tokio::sync::watch::Sender<()>,
}

impl Default for ReferencedData {
    fn default() -> Self {
        Self {
            secrets: DashMap::new(),
            config_maps: DashMap::new(),
            wanted_data: DashMap::new(),
            fetch_retries: DashMap::new(),
            fetch_retry_added: tokio::sync::watch::channel(()).0,
        }
    }
}

/// The last compiled config and what data planes run.
pub struct CompiledState {
    /// Generation counter of the last compiled config (restarts with the
    /// controller; informational, used for /readyz and logs).
    pub compiled_version: AtomicU64,
    /// Content fingerprint of the last compiled config. Stable across
    /// controller restarts and instances: identical content => identical value.
    pub compiled_fingerprint: AtomicU64,
    /// Fingerprint of each Gateway's slice of the last compiled config
    /// (`compiler::scope_config`), for per-Gateway Programmed decisions.
    pub compiled_gateway_fingerprints: DashMap<NamespacedName, u64>,
    /// Fingerprints a Gateway's slice had before its current one, with the
    /// moment each was superseded. A data plane still running one of these
    /// keeps the Gateway Programmed for [`PROGRAMMED_GRACE`] while it picks up
    /// the new slice; entries older than that are pruned as they are seen.
    pub superseded_slices: DashMap<NamespacedName, Vec<(u64, Instant)>>,
    /// (Gateway its certificate names, node_id) -> what that data plane runs.
    /// node_id is chosen by the client, so it only names a node within its
    /// own Gateway: one Gateway cannot overwrite or crowd out another's.
    pub data_plane_applied: DashMap<(NamespacedName, String), AppliedState>,
    /// Each Gateway's slice of the compiled config, as its data planes receive
    /// it (see [`Self::subscribe_slice`]).
    pub gateway_slices: DashMap<NamespacedName, GatewaySlice>,
    /// Services the last compiled config has backends for; see
    /// [`Self::endpoints_matter`].
    pub compiled_services: RwLock<HashSet<NamespacedName>>,
    /// True from just before the compile loop reads the store until it has
    /// replaced `compiled_services`.
    pub compiling: AtomicBool,
}

impl Default for CompiledState {
    fn default() -> Self {
        Self {
            compiled_version: AtomicU64::new(0),
            compiled_fingerprint: AtomicU64::new(0),
            compiled_gateway_fingerprints: DashMap::new(),
            superseded_slices: DashMap::new(),
            data_plane_applied: DashMap::new(),
            gateway_slices: DashMap::new(),
            compiled_services: RwLock::new(HashSet::new()),
            compiling: AtomicBool::new(false),
        }
    }
}

/// How many events a slow subscriber may fall behind before it is told it
/// lagged (and re-reconciles everything it owns).
pub const EVENT_CAPACITY: usize = 8192;

/// A store write another controller may need to react to. Every variant names
/// the object that changed; the receiver maps it to the objects whose status
/// depends on it. Publishers emit only when the stored state actually changed,
/// which is what keeps two controllers from re-triggering each other for ever.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A GatewayClass we manage appeared, changed or went away.
    GatewayClass(String),
    /// A Gateway's store state (listeners, TLS) changed or the Gateway was removed.
    Gateway(NamespacedName),
    /// A ListenerSet's state changed or it was removed; `parent` is its Gateway.
    ListenerSet { key: NamespacedName, parent: NamespacedName },
    /// A route's state changed or it was removed. `parents` are the Gateway and
    /// ListenerSet keys it names; `backends` the Services its rules reference.
    Route { kind: RouteKind, key: NamespacedName, parents: Vec<(ParentKind, NamespacedName)>, backends: Vec<NamespacedName> },
    /// A ReferenceGrant in `namespace` changed or was removed.
    ReferenceGrant { namespace: String },
    /// A stored Secret appeared, changed or was removed. Carries only the key.
    Secret(NamespacedName),
    /// A Service's ports changed or the Service was removed.
    Service(NamespacedName),
    /// A RequestFilter changed or was removed.
    RequestFilter(NamespacedName),
    /// A GatewayParameters changed or was removed; the Gateways using it re-run.
    GatewayParameters(NamespacedName),
    /// An IdentityProvider changed or was removed; its OIDCClients re-run.
    IdentityProvider(NamespacedName),
    /// A Namespace's labels changed or the Namespace was removed.
    Namespace(String),
    /// A policy's state changed or it was removed; siblings on the same target
    /// re-evaluate their conflict status. `kind` is the policy kind name.
    Policy { kind: &'static str, key: NamespacedName, target: PolicyTargetKey },
    /// An AIProvider's minted credential changed (fetched, failed, expired):
    /// its status is written again.
    AIProviderCredential(NamespacedName),
    /// Whether `gateway` runs its current config slice may have changed: a
    /// data plane acked or disconnected, or the slice was recompiled.
    Programmed(NamespacedName),
}

/// How long a Gateway stays Programmed after its slice was recompiled while
/// its data planes still run the previous slice. Long enough for a stream
/// round trip under load, short enough that a data plane that never applies
/// the new slice is reported.
pub const PROGRAMMED_GRACE: Duration = Duration::from_secs(10);

/// Route kinds the store tracks, for [`Event::Route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    Http,
    Grpc,
    Tls,
    Tcp,
    Udp,
    Ai,
}

/// One EndpointSlice's ready endpoints, per endpoint port.
pub type SlicePorts = Vec<(u16, Vec<BackendEndpoint>)>;

/// What one data plane node reported it is running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedState {
    /// Gateway this data plane serves.
    pub gateway: NamespacedName,
    /// Fingerprint of the Gateway's config slice it applied.
    pub fingerprint: u64,
}

impl Default for ConfigStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigStore {
    /// The port a Service port's endpoints listen on: the EndpointSlice port
    /// of the same name (this resolves a named `targetPort`), else the
    /// Service's numeric `targetPort`, else the port itself.
    pub fn target_port(&self, key: &ServiceKey) -> u16 {
        let Some(mapped) = self.services.service_port_map.get(key).map(|p| *p) else {
            return key.port;
        };
        let name = self.services.service_port_names.get(key).map(|n| n.clone()).unwrap_or_default();
        let service = NamespacedName { namespace: key.namespace.clone(), name: key.name.clone() };
        self.services.endpoint_port_names.get(&(service, name)).map_or(mapped, |p| *p)
    }

    pub fn new() -> Self {
        Self {
            gw: GatewayMaps::default(),
            routes: RouteMaps::default(),
            services: ServiceMaps::default(),
            policies: PolicyMaps::default(),
            idp: IdpMaps::default(),
            ai: AiMaps::default(),
            referenced: ReferencedData::default(),
            compiled: CompiledState::default(),
            reference_grants: DashMap::new(),
            namespace_labels: DashMap::new(),
            change_notify: Notify::new(),
            dirty: AtomicBool::new(true),
            events: broadcast::channel(EVENT_CAPACITY).0,
        }
    }

    /// Signal the compilation task that something changed.
    pub fn notify_change(&self) {
        self.dirty.store(true, Ordering::Release);
        self.change_notify.notify_one();
    }

    /// Clear the dirty flag, returning whether it was set. Called by the
    /// compilation loop immediately before compiling, so any write that lands
    /// during compilation re-marks the store dirty.
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    /// Publish an [`Event`] to every dependent controller. A send with no
    /// subscriber (unit tests, startup) is not an error.
    pub fn publish(&self, event: Event) {
        let _ = self.events.send(event);
    }

    /// `gateway`'s Programmed state may have moved: a data plane acked or
    /// left, or the compiled slice changed.
    pub fn notify_programmed(&self, gateway: &NamespacedName) {
        self.publish(Event::Programmed(gateway.clone()));
    }

    /// Insert a value and automatically notify the compilation loop.
    /// Use this instead of directly accessing DashMap fields + manual notify_change()
    /// to prevent silent config propagation delays from missed notifications.
    /// Insert `value` and wake the compiler only if it differs from what the
    /// map held. Returns whether it did: callers publish their dependency
    /// event on `true`, so an unchanged reconcile never fans out.
    pub fn insert_and_notify<K: std::hash::Hash + Eq, V: PartialEq>(
        &self,
        map: &DashMap<K, V>,
        key: K,
        value: V,
    ) -> bool {
        let changed = map.get(&key).is_none_or(|existing| *existing != value);
        if changed {
            map.insert(key, value);
            self.notify_change();
        }
        changed
    }

    /// Remove a value and automatically notify the compilation loop.
    pub fn remove_and_notify<K: std::hash::Hash + Eq, V>(
        &self,
        map: &DashMap<K, V>,
        key: &K,
    ) -> Option<(K, V)> {
        let removed = map.remove(key);
        if removed.is_some() {
            self.notify_change();
        }
        removed
    }

    /// Upper bound on the data plane node ids tracked per Gateway, so a flood
    /// of fake node ids cannot grow the map without bound. Far above any
    /// replica count a Gateway runs.
    pub const MAX_NODES_PER_GATEWAY: usize = 256;

    /// Whether `fingerprint` is `gateway`'s current slice, or one it had within
    /// the last [`PROGRAMMED_GRACE`]: a data plane on the previous slice while
    /// a new one streams to it is not a Gateway that stopped working.
    fn slice_is_current_or_in_grace(&self, gateway: &NamespacedName, fingerprint: u64) -> bool {
        if self.compiled.compiled_gateway_fingerprints.get(gateway).is_some_and(|fp| *fp == fingerprint) {
            return true;
        }
        self.compiled.superseded_slices.get(gateway).is_some_and(|old| {
            old.iter().any(|(fp, superseded_at)| *fp == fingerprint && superseded_at.elapsed() < PROGRAMMED_GRACE)
        })
    }

    /// True when at least one data plane runs its Gateway's current slice (or
    /// the previous one, within the grace window). False before the first
    /// compile. Policies use this aggregate; Gateways use
    /// [`Self::is_programmed_for`].
    pub fn is_programmed(&self) -> bool {
        if self.compiled.compiled_fingerprint.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.compiled.data_plane_applied.iter().any(|entry| {
            let applied = entry.value();
            self.compiled.compiled_gateway_fingerprints.contains_key(&applied.gateway)
                && self.slice_is_current_or_in_grace(&applied.gateway, applied.fingerprint)
        })
    }

    /// True when `gateway` is served by a data plane running the current
    /// fingerprint of its config slice, or the previous one within the grace
    /// window.
    pub fn is_programmed_for(&self, gateway: &NamespacedName) -> bool {
        if self.compiled.compiled_fingerprint.load(Ordering::Acquire) == 0
            || !self.compiled.compiled_gateway_fingerprints.contains_key(gateway)
        {
            return false;
        }
        self.compiled.data_plane_applied.iter().any(|entry| {
            entry.value().gateway == *gateway && self.slice_is_current_or_in_grace(gateway, entry.value().fingerprint)
        })
    }

    /// For every target a TrafficPolicy names, the TrafficPolicy that applies
    /// there: the oldest, ties broken by namespace/name (GEP-713). A policy
    /// with several targets can win on one and lose on another.
    pub fn traffic_policy_winners(&self) -> HashMap<PolicyTargetKey, NamespacedName> {
        let mut winners: HashMap<PolicyTargetKey, (NamespacedName, Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>)> =
            HashMap::new();
        for entry in self.policies.traffic_policies.iter() {
            let (key, policy) = (entry.key(), entry.value());
            for target in &policy.targets {
                let beats = |(held, held_ts): &(NamespacedName, _)| {
                    !crate::policy_types::is_policy_winner(held_ts, held, &policy.creation_timestamp, key)
                };
                if winners.get(target).is_none_or(beats) {
                    winners.insert(target.clone(), (key.clone(), policy.creation_timestamp.clone()));
                }
            }
        }
        winners.into_iter().map(|(target, (key, _))| (target, key)).collect()
    }

    /// Run `change` and publish [`Event::Programmed`] for `gateway` only if its
    /// Programmed answer moved. Every reconciler that listens derives the same
    /// value, so an unchanged answer is not worth a wake.
    fn with_programmed_change<R>(&self, gateway: &NamespacedName, change: impl FnOnce() -> R) -> R {
        let before = self.is_programmed_for(gateway);
        let result = change();
        if self.is_programmed_for(gateway) != before {
            self.notify_programmed(gateway);
        }
        result
    }

    /// Record the fingerprint of `gateway`'s freshly compiled slice. The one it
    /// replaces is kept for [`PROGRAMMED_GRACE`]. Returns whether it changed.
    pub fn set_compiled_slice(&self, gateway: &NamespacedName, fingerprint: u64) -> bool {
        self.with_programmed_change(gateway, || {
            let previous = self.compiled.compiled_gateway_fingerprints.insert(gateway.clone(), fingerprint);
            match previous {
                Some(prev) if prev == fingerprint => false,
                Some(prev) => {
                    let mut old = self.compiled.superseded_slices.entry(gateway.clone()).or_default();
                    old.retain(|(_, at)| at.elapsed() < PROGRAMMED_GRACE);
                    old.push((prev, Instant::now()));
                    true
                }
                None => true,
            }
        })
    }

    /// Forget a departed Gateway's slice.
    pub fn remove_compiled_slice(&self, gateway: &NamespacedName) {
        self.with_programmed_change(gateway, || {
            self.compiled.compiled_gateway_fingerprints.remove(gateway);
            self.compiled.superseded_slices.remove(gateway);
        });
    }

    /// The grace window of a superseded slice ran out: prune it and, if the
    /// Gateway is no longer Programmed, say so. The compile loop schedules this
    /// [`PROGRAMMED_GRACE`] after every slice change, since nothing else would
    /// wake the Gateway's reconciler for a data plane that never caught up.
    pub fn expire_programmed_grace(&self, gateway: &NamespacedName) {
        let had_grace = self
            .compiled.superseded_slices
            .get_mut(gateway)
            .map(|mut old| {
                let before = old.len();
                old.retain(|(_, at)| at.elapsed() < PROGRAMMED_GRACE);
                before > old.len()
            })
            .unwrap_or(false);
        if had_grace && !self.is_programmed_for(gateway) {
            self.notify_programmed(gateway);
        }
    }

    /// Forget a data plane that disconnected: drop its applied fingerprint and
    /// wake the Programmed trigger if its Gateway lost its only current data
    /// plane. Without this, pod churn (one dataplane Deployment per Gateway,
    /// hundreds of Gateways per conformance run) fills the node cap with dead
    /// entries and new pods' ACKs are rejected, leaving Gateways
    /// `Programmed=False/Pending`.
    pub fn forget_data_plane(&self, gateway: &NamespacedName, node_id: &str) {
        self.with_programmed_change(gateway, || {
            self.compiled.data_plane_applied.remove(&(gateway.clone(), node_id.to_string()));
        });
    }

    /// Whether `gateway`'s `node_id` may be (or already is) tracked under the
    /// per-Gateway cap.
    pub fn accepts_data_plane(&self, gateway: &NamespacedName, node_id: &str) -> bool {
        self.compiled.data_plane_applied.contains_key(&(gateway.clone(), node_id.to_string()))
            || self.compiled.data_plane_applied.iter().filter(|e| e.key().0 == *gateway).count() < Self::MAX_NODES_PER_GATEWAY
    }

    /// Record that `gateway`'s data plane `node_id` has applied `fingerprint`,
    /// waking the Programmed trigger if the Gateway's answer moved. Returns
    /// false if the node was rejected by the cap.
    pub fn record_applied(&self, node_id: &str, gateway: NamespacedName, fingerprint: u64) -> bool {
        if fingerprint == 0 || !self.accepts_data_plane(&gateway, node_id) {
            return false;
        }
        self.with_programmed_change(&gateway.clone(), || {
            self.compiled.data_plane_applied.insert((gateway.clone(), node_id.to_string()), AppliedState { gateway, fingerprint });
        });
        true
    }

    /// The Secrets the stored state references: listener certificates
    /// (Gateways and ListenerSets), Gateway backend client certificates,
    /// BasicAuth and APIKeyAuth credentials, AIProvider credentials.
    pub fn referenced_secrets(&self) -> HashSet<NamespacedName> {
        let key = |namespace: &str, name: &str| NamespacedName { namespace: namespace.to_string(), name: name.to_string() };
        let mut refs = HashSet::new();
        let listener_certs = |listeners: &[ListenerState], refs: &mut HashSet<NamespacedName>| {
            refs.extend(listeners.iter().flat_map(|l| &l.tls_cert_refs).map(|(ns, name)| key(ns, name)));
        };
        for gw in self.gw.gateways.iter() {
            listener_certs(&gw.listeners, &mut refs);
        }
        for ls in self.gw.listener_sets.iter() {
            listener_certs(&ls.listeners, &mut refs);
        }
        refs.extend(self.gw.gateway_tls.iter().filter_map(|t| t.backend_client_cert_ref.clone()));
        refs.extend(self.policies.basic_auth_policies.iter().map(|p| key(&p.secret_namespace, &p.secret_name)));
        refs.extend(self.policies.api_key_auth_policies.iter().map(|p| key(&p.secret_namespace, &p.secret_name)));
        refs.extend(self.ai.ai_providers.iter().filter_map(|p| {
            let name = match &p.credential.as_ref()?.source {
                AICredentialSource::Secret { name, .. } => name,
                AICredentialSource::OAuth2(settings) => &settings.secret_name,
            };
            Some(key(&p.namespace, name))
        }));
        refs
    }

    /// Whether the stored state references Secret `namespace/name`
    /// ([`Self::referenced_secrets`]).
    pub fn is_secret_referenced(&self, namespace: &str, name: &str) -> bool {
        self.referenced_secrets().contains(&NamespacedName { namespace: namespace.to_string(), name: name.to_string() })
    }

    /// Whether a change to `service`'s endpoints can change the compiled
    /// config: the last compile has backends for it, or a compile is reading
    /// the store right now (it may be the one adding the first route to it).
    /// The EndpointSlice reconciler wakes the compiler only then; any later
    /// compile reads the endpoints it wrote.
    pub fn endpoints_matter(&self, service: &NamespacedName) -> bool {
        self.compiled.compiling.load(Ordering::SeqCst)
            || self.compiled.compiled_services.read().unwrap_or_else(PoisonError::into_inner).contains(service)
    }

    /// The config stream for `gateway`'s data planes: its current slice at
    /// once (a version-0 placeholder before its first compile), then every
    /// slice whose fingerprint differs from the last one sent.
    pub fn subscribe_slice(&self, gateway: &NamespacedName) -> tokio::sync::watch::Receiver<Arc<CompiledConfig>> {
        self.compiled.gateway_slices.entry(gateway.clone()).or_default().tx.subscribe()
    }

    /// Send `slice` to `gateway`'s data planes if its fingerprint differs from
    /// the slice they have. Returns whether it was sent.
    pub fn publish_slice(&self, gateway: &NamespacedName, slice: CompiledConfig) -> bool {
        let entry = self.compiled.gateway_slices.entry(gateway.clone()).or_default();
        let sent = entry.tx.send_if_modified(|current| {
            if current.fingerprint == slice.fingerprint {
                return false;
            }
            *current = Arc::new(slice);
            true
        });
        if sent {
            entry.sends.fetch_add(1, Ordering::Relaxed);
        }
        sent
    }

    /// Drop the streams of Gateways that are gone and that no data plane
    /// listens to any more, so departed Gateways do not accumulate.
    pub fn retire_slices(&self, live: &HashSet<NamespacedName>) {
        self.compiled.gateway_slices.retain(|gateway, slice| live.contains(gateway) || slice.tx.receiver_count() > 0);
    }

    /// Prometheus text: slices sent per Gateway.
    pub fn render_slice_metrics(&self) -> String {
        let mut rows: Vec<(String, u64)> =
            self.compiled.gateway_slices.iter().map(|e| (e.key().to_string(), e.sends.load(Ordering::Relaxed))).collect();
        rows.sort();
        let mut out = String::from("# TYPE portus_controller_slice_sends_total counter\n");
        for (gateway, sends) in rows {
            out.push_str(&format!("portus_controller_slice_sends_total{{gateway=\"{gateway}\"}} {sends}\n"));
        }
        out
    }
}

/// A reconcile's request for an object's data (`referenced::ensure`).
#[derive(Debug, Clone, Copy)]
pub struct Wanted {
    /// When a reconcile last asked.
    pub asked: Instant,
    /// When the watch last wrote or removed the object's data: a GET that
    /// started before then returned a copy at least as old.
    pub watch_wrote: Option<Instant>,
}

/// A Secret's or ConfigMap's fetch that failed: how many times in a row,
/// and when the next one is due.
#[derive(Debug, Clone, Copy)]
pub struct FetchRetry {
    pub attempt: u32,
    pub due: tokio::time::Instant,
}

/// One Gateway's config stream: the slice its data planes run and how many
/// slices were sent.
pub struct GatewaySlice {
    tx: tokio::sync::watch::Sender<Arc<CompiledConfig>>,
    pub sends: AtomicU64,
}

impl Default for GatewaySlice {
    fn default() -> Self {
        let placeholder = CompiledConfig { schema_version: portus_types::SCHEMA_VERSION.to_string(), ..Default::default() };
        Self { tx: tokio::sync::watch::channel(Arc::new(placeholder)).0, sends: AtomicU64::new(0) }
    }
}

// -- State types --

/// What every stored route kind exposes for dependency events.
pub trait RouteState {
    fn parent_refs(&self) -> &[ParentRefState];
    fn backend_refs(&self) -> Vec<&BackendRefState>;

    fn parents(&self) -> Vec<(ParentKind, NamespacedName)> {
        self.parent_refs()
            .iter()
            .map(|p| {
                (p.parent_kind, NamespacedName { namespace: p.gateway_namespace.clone(), name: p.gateway_name.clone() })
            })
            .collect()
    }
    fn backends(&self) -> Vec<NamespacedName> {
        let mut v: Vec<NamespacedName> = self
            .backend_refs()
            .into_iter()
            .map(|b| NamespacedName { namespace: b.namespace.clone(), name: b.name.clone() })
            .collect();
        v.sort();
        v.dedup();
        v
    }
}

impl RouteState for HTTPRouteState {
    fn parent_refs(&self) -> &[ParentRefState] {
        &self.parent_refs
    }
    fn backend_refs(&self) -> Vec<&BackendRefState> {
        self.rules.iter().flat_map(|r| r.backend_refs.iter()).collect()
    }
}

impl RouteState for AIRouteState {
    fn parent_refs(&self) -> &[ParentRefState] {
        &self.parent_refs
    }
    fn backend_refs(&self) -> Vec<&BackendRefState> {
        self.rules.iter().flat_map(|r| r.backend_refs.iter()).collect()
    }
}

/// An `AIProvider`: where an LLM API lives and how to authenticate to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AIProviderState {
    pub namespace: String,
    pub name: String,
    /// `spec.type`: `anthropic`, `openai`, `openai-compatible`, `mcp` or `mcp-federation`.
    pub r#type: String,
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub credential: Option<AICredentialState>,
    /// MCP: pin sessions to the endpoint that created them.
    pub session_affinity: bool,
    /// `mcp-federation`: the servers behind this one endpoint.
    pub members: Vec<AIFederationMember>,
    pub generation: i64,
}

/// One server in an MCP federation: its tool-name prefix, the AIProvider it
/// is (same namespace) and where that provider serves MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AIFederationMember {
    pub name: String,
    pub provider: String,
    pub path: String,
}

impl AIProviderState {
    /// The synthetic Service name the provider's routes and endpoints share.
    /// Contains a slash, which no Kubernetes Service name can.
    pub fn service_name(&self) -> String {
        ai_provider_service_name(&self.namespace, &self.name)
    }

    pub fn service_key(&self) -> ServiceKey {
        ServiceKey { namespace: self.namespace.clone(), name: self.service_name(), port: self.port }
    }
}

pub fn ai_provider_service_name(namespace: &str, name: &str) -> String {
    format!("{AI_PROVIDER_SERVICE_PREFIX}{namespace}/{name}")
}

/// Prefix of the synthetic Service names AI providers are compiled as.
pub const AI_PROVIDER_SERVICE_PREFIX: &str = "aiprovider/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AICredentialState {
    pub source: AICredentialSource,
    pub header: String,
    pub prefix: String,
}

/// Where a provider's credential comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AICredentialSource {
    /// A static key: `key` in Secret `name` of the provider's namespace.
    Secret { name: String, key: String },
    /// A token the controller mints (client credentials grant) and refreshes.
    OAuth2(OAuth2Settings),
}

/// `credential.oauth2`, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuth2Settings {
    /// Exactly one of `token_url` and `issuer` is set.
    pub token_url: Option<String>,
    pub issuer: Option<String>,
    pub secret_name: String,
    pub id_key: String,
    pub secret_key: String,
    /// `client_secret_post` instead of HTTP Basic.
    pub post: bool,
    pub scopes: Vec<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,
}

/// A token the controller minted for a provider. The token itself never
/// appears in Debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct MintedToken {
    pub value: String,
    pub client_id: String,
    /// Unix seconds.
    pub expires_at: u64,
}

impl std::fmt::Debug for MintedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedToken").field("value", &"[REDACTED]").field("client_id", &self.client_id).field("expires_at", &self.expires_at).finish()
    }
}

/// An `AIRoute`, already shaped like an HTTPRoute: body-field matches are
/// header matches on `portus-body-*` names and each rule's provider is a
/// backend ref to the provider's synthetic Service.
#[derive(Debug, Clone, PartialEq)]
pub struct AIRouteState {
    pub namespace: String,
    pub hostnames: Vec<String>,
    pub parent_refs: Vec<ParentRefState>,
    pub rules: Vec<AIRouteRuleState>,
    /// `auth.apiKeys`: Portus API keys are accepted.
    pub api_keys: bool,
    /// `auth.jwt`, normalised (claims defaulted).
    pub jwt: Option<AIJwtState>,
    /// `auth.onBehalfOf`: header (lower-case) and the keys believed.
    pub on_behalf_of: Option<AIOnBehalfOfState>,
    pub generation: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AIOnBehalfOfState {
    pub header: String,
    pub trusted_keys: Vec<String>,
}

/// An AIRoute's OAuth acceptance as the compiler needs it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AIJwtState {
    /// Empty when `identity_provider` names the issuer.
    pub issuer: String,
    /// The IdentityProvider whose issuer this is, resolved at compile time.
    pub identity_provider: Option<NamespacedName>,
    /// Required; empty only on an invalid `auth.jwt`, which refuses every token.
    pub audience: String,
    pub tenant_claim: String,
    /// None: no claim grants tools.
    pub tools_claim: Option<String>,
    /// `tools: Any`: every subject may call every tool.
    pub tools_any: bool,
    /// Space-separated.
    pub scopes: String,
    pub groups_claim: String,
    /// Sorted by group.
    pub tools_by_group: Vec<(String, Vec<String>)>,
}

/// An `AIUsagePolicy`: a token budget on an AIRoute.
#[derive(Debug, Clone, PartialEq)]
pub struct AIUsagePolicyState {
    pub target: PolicyTargetKey,
    /// Units per window.
    pub limit: u64,
    /// TOKENS | CALLS
    pub unit: String,
    /// HOURLY | DAILY | MONTHLY
    pub window: String,
    /// KEY | SUBJECT | TENANT | ROUTE
    pub per: String,
    pub fail_open: bool,
    /// `onExhausted.fallbackModel`; empty: refuse.
    pub fallback_model: String,
    /// The fallback's overflow allowance per window.
    pub overflow_limit: u64,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AIRouteRuleState {
    pub matches: Vec<HTTPRouteMatchState>,
    /// Exactly one backend ref (the rule's provider) when it resolved.
    pub backend_refs: Vec<BackendRefState>,
    /// The provider named by the rule, resolved or not.
    pub provider: NamespacedName,
    /// `urlRewrite`, as the HTTPRoute filter the compiler already handles.
    pub filters: Vec<HTTPFilterState>,
}

impl RouteState for GRPCRouteState {
    fn parent_refs(&self) -> &[ParentRefState] {
        &self.parent_refs
    }
    fn backend_refs(&self) -> Vec<&BackendRefState> {
        self.rules.iter().flat_map(|r| r.backend_refs.iter()).collect()
    }
}

impl RouteState for TLSRouteState {
    fn parent_refs(&self) -> &[ParentRefState] {
        &self.parent_refs
    }
    fn backend_refs(&self) -> Vec<&BackendRefState> {
        self.backend_refs.iter().collect()
    }
}

impl RouteState for L4RouteState {
    fn parent_refs(&self) -> &[ParentRefState] {
        &self.parent_refs
    }
    fn backend_refs(&self) -> Vec<&BackendRefState> {
        self.backend_refs.iter().collect()
    }
}

#[derive(Debug, Clone, Hash, Eq, PartialEq, PartialOrd, Ord)]
pub struct NamespacedName {
    pub namespace: String,
    pub name: String,
}

impl fmt::Display for NamespacedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct GatewayClassState {
    pub accepted: bool,
    pub generation: i64,
    /// The GatewayParameters `parametersRef` names, or why it names none we
    /// can use. None without a `parametersRef`.
    pub parameters: Option<Result<NamespacedName, String>>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GatewayState {
    pub name: String,
    pub namespace: String,
    pub listeners: Vec<ListenerState>,
    pub generation: i64,
    /// ListenerSet attachment policy. None = ListenerSets not allowed (default per spec).
    pub allowed_listener_namespaces_from: Option<String>,
    /// `matchLabels` from the Gateway's allowedListeners selector (only used
    /// when `allowed_listener_namespaces_from == Some("Selector")`). Each
    /// entry is (label_key, label_value). All must match on the ListenerSet's
    /// namespace for acceptance.
    pub allowed_listener_match_labels: Vec<(String, String)>,
}

/// Validated ListenerSet state. Mirrors the subset of ListenerSetSpec + status
/// the compiler + reconcilers need. Acceptance requires the parent Gateway to
/// exist and its `allowedListeners` to permit this ListenerSet's namespace.
#[derive(Debug, Clone, PartialEq)]
pub struct ListenerSetState {
    pub name: String,
    pub namespace: String,
    pub parent_gateway: NamespacedName,
    pub listeners: Vec<ListenerState>,
    /// True when parent Gateway exists and allows this ListenerSet. False
    /// otherwise (routes targeting this set are rejected).
    pub accepted: bool,
    pub generation: i64,
    /// Reason string for Accepted=False conditions, e.g., "NotAllowed",
    /// "ParentNotAccepted", "Invalid".
    pub not_accepted_reason: Option<String>,
    /// Creation timestamp (unix seconds) for listener precedence ordering.
    /// Older ListenerSets win hostname/protocol conflicts.
    pub creation_timestamp: i64,
}

/// Gateway-wide TLS state derived from `Gateway.spec.tls` (mTLS).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayTlsState {
    /// `spec.tls.frontend.default.validation`, when present.
    pub frontend_default: Option<ClientValidationOutcome>,
    /// `spec.tls.frontend.perPort[]`, keyed by port. Overrides the default for
    /// HTTPS listeners on that port.
    pub frontend_per_port: HashMap<u16, ClientValidationOutcome>,
    /// `spec.tls.backend.clientCertificateRef`, resolved to a Secret key when
    /// the reference is valid. The compiler inlines the Secret's PEM data.
    pub backend_client_cert_ref: Option<NamespacedName>,
}

impl GatewayTlsState {
    /// The client validation that applies to an HTTPS listener on `port`:
    /// the per-port override when there is one, otherwise the default.
    pub fn frontend_validation_for_port(&self, port: u16) -> Option<&ClientValidationOutcome> {
        self.frontend_per_port
            .get(&port)
            .or(self.frontend_default.as_ref())
    }

    /// True when any frontend validation runs in `AllowInsecureFallback` mode
    /// (drives the Gateway `InsecureFrontendValidationMode` condition).
    pub fn has_insecure_fallback(&self) -> bool {
        self.frontend_default
            .iter()
            .chain(self.frontend_per_port.values())
            .any(|o| matches!(o, ClientValidationOutcome::Valid(v) if v.mode == CLIENT_VALIDATION_INSECURE_FALLBACK))
    }
}

pub const CLIENT_VALIDATION_ALLOW_VALID_ONLY: &str = "AllowValidOnly";
pub const CLIENT_VALIDATION_INSECURE_FALLBACK: &str = "AllowInsecureFallback";

/// Result of resolving one `FrontendTLSValidation` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientValidationOutcome {
    Valid(ClientValidationRefs),
    /// Listener `ResolvedRefs=False` with this reason/message and
    /// `Accepted=False/NoValidCACertificate`.
    Invalid { reason: String, message: String },
}

/// A valid frontend validation block: CA ConfigMap references (inlined by the
/// compiler from `store.config_maps`, key `ca.crt`) and the enforcement mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientValidationRefs {
    pub ca_config_maps: Vec<NamespacedName>,
    /// `AllowValidOnly` or `AllowInsecureFallback`.
    pub mode: String,
    /// Set when some (not all) caCertificateRefs failed to resolve: the
    /// listener stays accepted with the usable CAs but reports
    /// `ResolvedRefs=False` with this `(reason, message)`.
    pub ref_error: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ListenerState {
    pub name: String,
    pub port: u16,
    pub protocol: String,
    pub hostname: Option<String>,
    pub accepted: bool,
    pub conflicted: bool,
    pub resolved_refs: bool,
    pub allowed_routes: AllowedRoutesState,
    /// TLS certificate references for HTTPS/TLS Terminate listeners.
    /// Each entry is (secret_namespace, secret_name).
    pub tls_cert_refs: Vec<(String, String)>,
    /// TLS mode for TLS protocol listeners: "Passthrough" or "Terminate".
    /// None for non-TLS listeners.
    pub tls_mode: Option<String>,
    /// `filters.requests`, resolved, in order (HTTP and HTTPS listeners).
    pub filters: Vec<ListenerFilterState>,
}

/// One resolved entry of a listener's `filters.requests`.
#[derive(Debug, Clone, PartialEq)]
pub enum ListenerFilterState {
    /// `ExternalAuth` with `protocol: HTTP`.
    ExtAuth {
        service_namespace: String,
        service_name: String,
        port: u16,
        /// `http.path`: prefix put before the client's path.
        path_prefix: String,
        allowed_headers: Vec<String>,
        allowed_response_headers: Vec<String>,
    },
    /// `ExtensionRef` to a RequestFilter; its content is read at compile time.
    RequestFilter(NamespacedName),
    /// The reference did not resolve: the data plane refuses every request.
    Unresolved,
}

/// A RequestFilter (`portus-gateway.dev/v1alpha1`).
#[derive(Debug, Clone, PartialEq)]
pub enum RequestFilterState {
    SetHeader { name: String, value: String },
    Jwt(Vec<JwtProviderState>),
    /// Neither or both of `setRequestHeader` and `jwt`, or a bad header
    /// name: the message says which.
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct AllowedRoutesState {
    pub namespaces_from: String,
    /// The selector for `namespaces.from: Selector`, `matchLabels` and
    /// `matchExpressions` both. `None` means no selector was configured (no
    /// namespace matches); an empty selector matches every namespace (K8s
    /// LabelSelector semantics).
    pub namespace_selector: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector>,
    /// `allowedRoutes.kinds` the listener supports, by kind name. `None`: the
    /// field was not set and the protocol's default kinds apply. `Some` with
    /// an empty list (every kind given was invalid) admits no route.
    pub kinds: Option<Vec<String>>,
}

impl AllowedRoutesState {
    /// Whether `allowedRoutes.kinds` admits a route of `kind`.
    pub fn admits_kind(&self, kind: &str) -> bool {
        self.kinds.as_ref().is_none_or(|kinds| kinds.iter().any(|k| k == kind))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HTTPRouteState {
    pub namespace: String,
    pub hostnames: Vec<String>,
    pub parent_refs: Vec<ParentRefState>,
    pub rules: Vec<HTTPRouteRuleState>,
    pub generation: i64,
    /// Rules with identical matches in two routes go to the older one
    /// (Gateway API); ties are broken by namespace/name.
    pub creation_timestamp: Option<Time>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParentRefState {
    /// Parent resource kind. "Gateway" (default) or "ListenerSet". Kept as a
    /// String for forward-compat with new parent kinds.
    pub parent_kind: ParentKind,
    /// When parent_kind = Gateway: the Gateway's namespace.
    /// When parent_kind = ListenerSet: the parent ListenerSet's namespace.
    /// (Renamed historically from gateway_namespace — still named gateway_* in
    /// existing code for backward compat.)
    pub gateway_namespace: String,
    pub gateway_name: String,
    pub section_name: Option<String>,
    pub port: Option<u16>,
    pub accepted: bool,
    pub resolved_refs: bool,
    pub reject_reason: Option<String>,
}

/// Parent resource kind for a route's parentRef. Only HTTP-class parents are
/// modeled at the state level; TCP/TLS still go through their own paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ParentKind {
    #[default]
    Gateway,
    ListenerSet,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HTTPRouteRuleState {
    pub matches: Vec<HTTPRouteMatchState>,
    pub filters: Vec<HTTPFilterState>,
    pub backend_refs: Vec<BackendRefState>,
    pub request_timeout_ms: Option<u64>,
    pub backend_request_timeout_ms: Option<u64>,
    /// `rules[].retry`: retry these upstream statuses, `attempts` more times.
    pub retry: Option<RouteRetryState>,
}

/// HTTPRoute rule-level retry (`HTTPRouteRetryCodes`). Takes precedence over a
/// RetryPolicy attached to the route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRetryState {
    pub codes: Vec<u16>,
    pub attempts: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HTTPRouteMatchState {
    /// (path_value, match_type) e.g. ("/foo", "Prefix")
    pub path: Option<(String, String)>,
    /// (header_name, header_value, match_type) e.g. ("X-Foo", "bar", "Exact")
    pub headers: Vec<(String, String, String)>,
    pub method: Option<String>,
    /// (param_name, param_value, match_type) e.g. ("version", "v2", "Exact")
    pub query_params: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum HTTPFilterState {
    RequestHeaderModifier {
        add: Vec<(String, String)>,
        set: Vec<(String, String)>,
        remove: Vec<String>,
    },
    ResponseHeaderModifier {
        add: Vec<(String, String)>,
        set: Vec<(String, String)>,
        remove: Vec<String>,
    },
    RequestRedirect {
        scheme: Option<String>,
        hostname: Option<String>,
        port: Option<u16>,
        path: Option<String>,
        path_type: Option<String>,
        status_code: u16,
    },
    URLRewrite {
        hostname: Option<String>,
        path: Option<String>,
        path_type: Option<String>,
    },
    RequestMirror {
        backend_namespace: String,
        backend_name: String,
        backend_port: u16,
        /// Effective mirror percentage (0 = mirror all, 1-100 = percentage).
        percent: u32,
    },
    CORS {
        allow_origins: Vec<String>,
        allow_methods: Vec<String>,
        allow_headers: Vec<String>,
        expose_headers: Vec<String>,
        allow_credentials: bool,
        max_age: Option<u32>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct BackendRefState {
    pub namespace: String,
    pub name: String,
    pub port: u16,
    pub weight: u32,
    /// Per-backend filters (e.g., RequestHeaderModifier at the backendRef level).
    pub filters: Vec<HTTPFilterState>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GRPCRouteState {
    pub namespace: String,
    pub hostnames: Vec<String>,
    pub parent_refs: Vec<ParentRefState>,
    pub rules: Vec<GRPCRouteRuleState>,
    pub generation: i64,
    /// As for [`HTTPRouteState::creation_timestamp`].
    pub creation_timestamp: Option<Time>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GRPCRouteRuleState {
    pub matches: Vec<GRPCRouteMatchState>,
    pub backend_refs: Vec<BackendRefState>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GRPCRouteMatchState {
    pub service: Option<String>,
    pub method: Option<String>,
    pub match_type: String,
    /// (header_name, header_value, match_type) e.g. ("x-version", "one", "Exact")
    pub headers: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TLSRouteState {
    pub namespace: String,
    pub hostnames: Vec<String>,
    pub parent_refs: Vec<ParentRefState>,
    pub backend_refs: Vec<BackendRefState>,
    pub generation: i64,
    /// Reason for ResolvedRefs condition when not resolved (e.g. "InvalidKind", "BackendNotFound", "RefNotPermitted")
    pub resolved_reason: String,
}

/// A TCPRoute or UDPRoute: parentRefs plus the backendRefs of its single rule.
#[derive(Debug, Clone, PartialEq)]
pub struct L4RouteState {
    pub namespace: String,
    pub parent_refs: Vec<ParentRefState>,
    pub backend_refs: Vec<BackendRefState>,
    pub generation: i64,
    /// When several routes bind the same listener, the oldest one is
    /// programmed (Gateway API conflict resolution); ties broken by name.
    pub creation_timestamp: Option<Time>,
    /// Reason for `ResolvedRefs=False`: "BackendNotFound" or "RefNotPermitted".
    pub resolved_refs_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PolicyTargetKey {
    pub group: String,
    pub kind: String,
    pub namespace: String,
    pub name: String,
    pub section_name: Option<String>,
}

/// A TrafficPolicy as the compiler applies it: durations in milliseconds,
/// only the members the policy sets.
#[derive(Debug, Clone, PartialEq)]
pub struct TrafficPolicyState {
    pub targets: Vec<PolicyTargetKey>,
    pub timeouts: Option<TrafficTimeoutsState>,
    pub retry: Option<TrafficRetryState>,
    pub cors: Option<TrafficCorsState>,
    pub rate_limit: Option<TrafficRateLimitState>,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
}

#[cfg(test)]
impl TrafficPolicyState {
    /// A policy on `targets` that sets nothing yet, created at `created`
    /// (unix seconds; older wins a conflict).
    pub fn on(targets: Vec<PolicyTargetKey>, created: i64) -> Self {
        Self {
            targets,
            timeouts: None,
            retry: None,
            cors: None,
            rate_limit: None,
            generation: 1,
            creation_timestamp: Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::from_second(created).expect("valid unix time"),
            )),
        }
    }
}

#[cfg(test)]
impl ListenerState {
    /// An accepted listener that allows routes from its own namespace; a TLS
    /// listener is Passthrough.
    pub fn accepted(name: &str, port: u16, protocol: &str, hostname: Option<&str>) -> Self {
        Self {
            name: name.into(),
            port,
            protocol: protocol.into(),
            hostname: hostname.map(str::to_string),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState { namespaces_from: "Same".into(), namespace_selector: None, kinds: None },
            tls_cert_refs: Vec::new(),
            tls_mode: (protocol == "TLS").then(|| "Passthrough".into()),
            filters: Vec::new(),
        }
    }
}

#[cfg(test)]
impl PolicyTargetKey {
    /// A target of `kind` in its own API group.
    pub fn of(kind: &str, namespace: &str, name: &str) -> Self {
        let group = match kind {
            "AIRoute" => "portus-gateway.dev",
            "Service" => "",
            _ => "gateway.networking.k8s.io",
        };
        Self { group: group.into(), kind: kind.into(), namespace: namespace.into(), name: name.into(), section_name: None }
    }

    pub fn section(mut self, section: &str) -> Self {
        self.section_name = Some(section.into());
        self
    }
}

/// Each deadline in milliseconds; 0 when the policy does not set it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrafficTimeoutsState {
    pub request_ms: u64,
    pub backend_request_ms: u64,
    pub connect_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrafficRetryState {
    pub attempts: u32,
    pub codes: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrafficCorsState {
    pub allow_origins: Vec<String>,
    pub allow_methods: Vec<String>,
    pub allow_headers: Vec<String>,
    pub expose_headers: Vec<String>,
    pub allow_credentials: bool,
    pub max_age: u32,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrafficRateLimitState {
    pub requests_per_second: u32,
    pub per_client: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CircuitBreakerPolicyState {
    pub target: PolicyTargetKey,
    pub failure_threshold: u32,
    pub success_threshold: u32,
    pub timeout_secs: u32,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionPolicyState {
    pub target: PolicyTargetKey,
    pub max_connections: u32,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BasicAuthPolicyState {
    pub target: PolicyTargetKey,
    pub secret_namespace: String,
    pub secret_name: String,
    pub realm: String,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JwtAuthPolicyState {
    pub target: PolicyTargetKey,
    pub providers: Vec<JwtProviderState>,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JwtProviderState {
    pub issuer: String,
    pub audiences: Vec<String>,
    pub jwks_uri: Option<String>,
    /// (claim, lowercase header name)
    pub claim_to_headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExtAuthPolicyState {
    pub target: PolicyTargetKey,
    pub service_namespace: String,
    pub service_name: String,
    pub port: u16,
    pub path: String,
    pub timeout_ms: u32,
    pub fail_open: bool,
    /// Lowercase; empty sends every client header.
    pub request_headers: Vec<String>,
    /// Lowercase.
    pub response_headers: Vec<String>,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

/// An IdentityProvider as the store keeps it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IdentityProviderState {
    pub issuer: String,
    /// Decides which of two IdentityProviders naming one issuer serves it.
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    /// What portus-idp serves for it, without clients; None while it cannot
    /// serve (upstream secret missing), so it fails closed.
    pub provider: Option<portus_types::idp::Provider>,
    pub allowed_clients: AllowedClientsState,
    pub allowed_agents: AllowedClientsState,
    pub allowed_delegation: AllowedClientsState,
    /// `(namespace, prefix)`: SPIFFE ids outside `/ns/` that Agents in that
    /// namespace may claim. Each prefix ends in `/`.
    pub spiffe_id_prefixes: Vec<(String, String)>,
}

/// An Agent the controller knows. A disabled or no-longer-allowed one stays
/// here so data planes refuse its live tokens.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentState {
    pub identity_provider: NamespacedName,
    pub agent: portus_types::idp::Agent,
    pub enabled: bool,
}

/// Which namespaces may register OIDCClients (or Agents) with an
/// IdentityProvider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AllowedClientsState {
    #[default]
    None,
    Same,
    All,
    Selector(std::collections::BTreeMap<String, String>),
}

/// A registered OIDCClient.
#[derive(Debug, Clone, PartialEq)]
pub struct OidcClientState {
    pub identity_provider: NamespacedName,
    pub client: portus_types::idp::Client,
}

/// One key set as the controller last fetched it (or an IdentityProvider
/// published it).
#[derive(Debug, Clone)]
pub struct IssuerKeysState {
    pub issuer: String,
    /// The last JWKS document fetched; kept when a later fetch fails.
    pub jwks_json: Option<String>,
    /// Why the last fetch failed, if it did: the failure's class only.
    pub error: Option<String>,
    pub fetched_at: std::time::Instant,
    /// Fetches failed in a row; sets the retry backoff.
    pub failures: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApiKeyAuthPolicyState {
    pub target: PolicyTargetKey,
    pub secret_namespace: String,
    pub secret_name: String,
    pub header_name: String,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IPAllowlistPolicyState {
    pub target: PolicyTargetKey,
    pub allow_cidrs: Vec<String>,
    pub deny_cidrs: Vec<String>,
    pub trusted_proxy_cidrs: Vec<String>,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RequestBodySizeLimitPolicyState {
    pub target: PolicyTargetKey,
    pub max_bytes: u64,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HealthCheckPolicyState {
    pub target: PolicyTargetKey,
    pub path: String,
    pub interval_secs: u32,
    pub timeout_secs: u32,
    pub healthy_threshold: u32,
    pub unhealthy_threshold: u32,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BackendTLSPolicyState {
    pub target: PolicyTargetKey,
    /// The resolved CA bundle; empty once a CA ConfigMap's data is dropped
    /// (the compile then denies the backend until the policy fetches it again).
    pub ca_cert_pem: String,
    /// The CA ConfigMaps (in the policy's namespace) the PEM came from.
    pub ca_refs: Vec<String>,
    pub hostname: String,
    pub subject_alt_names: Vec<SubjectAltNameState>,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubjectAltNameState {
    pub san_type: String, // "Hostname" or "URI"
    pub value: String,
}

// ---- PolicyState trait implementations ----

use crate::reconcilers::policy_common::PolicyState;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

macro_rules! impl_policy_state {
    ($ty:ty) => {
        impl PolicyState for $ty {
            fn target(&self) -> &PolicyTargetKey {
                &self.target
            }
            fn creation_timestamp(&self) -> &Option<Time> {
                &self.creation_timestamp
            }
            fn accepted(&self) -> bool {
                self.accepted
            }
            fn set_accepted(&mut self, v: bool) {
                self.accepted = v;
            }
        }
    };
}

impl_policy_state!(CircuitBreakerPolicyState);
impl_policy_state!(ConnectionPolicyState);
impl_policy_state!(BasicAuthPolicyState);
impl_policy_state!(ApiKeyAuthPolicyState);
impl_policy_state!(JwtAuthPolicyState);
impl_policy_state!(ExtAuthPolicyState);
impl_policy_state!(IPAllowlistPolicyState);
impl_policy_state!(RequestBodySizeLimitPolicyState);
impl_policy_state!(HealthCheckPolicyState);
impl_policy_state!(BackendTLSPolicyState);
impl_policy_state!(AIUsagePolicyState);

#[derive(Debug, Clone, PartialEq)]
pub struct SecretState {
    /// Key-value data from the Secret (keys are data field names, values are decoded strings)
    pub data: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceGrantState {
    pub namespace: String,
    pub from: Vec<ReferenceGrantFrom>,
    pub to: Vec<ReferenceGrantTo>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceGrantFrom {
    pub group: String,
    pub kind: String,
    pub namespace: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceGrantTo {
    pub group: String,
    pub kind: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub struct ServiceKey {
    pub namespace: String,
    pub name: String,
    pub port: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_notify_only_marks_dirty_on_a_change() {
        let store = ConfigStore::new();
        assert!(store.take_dirty(), "starts dirty so the first compile happens");
        let key = NamespacedName { namespace: "ns".into(), name: "gc".into() };
        let state = GatewayClassState { accepted: true, generation: 1, parameters: None };
        assert!(store.insert_and_notify(&store.gw.gateway_classes, key.name.clone(), state.clone()));
        assert!(store.take_dirty());
        // Same value again: nothing written, compiler left alone.
        assert!(!store.insert_and_notify(&store.gw.gateway_classes, key.name.clone(), state.clone()));
        assert!(!store.take_dirty());
        // A different value is a change.
        assert!(store.insert_and_notify(&store.gw.gateway_classes, key.name, GatewayClassState { accepted: true, generation: 2, parameters: None }));
        assert!(store.take_dirty());
    }

    #[test]
    fn publish_reaches_every_subscriber_and_needs_none() {
        let store = ConfigStore::new();
        // No subscriber yet: not an error.
        store.publish(Event::Namespace("a".into()));
        let mut one = store.events.subscribe();
        let mut two = store.events.subscribe();
        let gw = NamespacedName { namespace: "ns".into(), name: "gw".into() };
        store.notify_programmed(&gw);
        assert_eq!(one.try_recv().unwrap(), Event::Programmed(gw.clone()));
        assert_eq!(two.try_recv().unwrap(), Event::Programmed(gw));
    }

    /// node_ids are the client's to choose: the same one under another
    /// Gateway is another node, and cannot touch this Gateway's state.
    #[test]
    fn a_node_id_is_scoped_to_its_gateway() {
        let store = ConfigStore::new();
        store.compiled.compiled_fingerprint.store(1, Ordering::Release);
        let a = NamespacedName { namespace: "ns".into(), name: "a".into() };
        let b = NamespacedName { namespace: "ns".into(), name: "b".into() };
        store.set_compiled_slice(&a, 1);
        store.set_compiled_slice(&b, 1);
        let mut rx = store.events.subscribe();
        assert!(store.record_applied("node", a.clone(), 1));
        assert_eq!(rx.try_recv().unwrap(), Event::Programmed(a.clone()));
        // Same content again: silence.
        assert!(store.record_applied("node", a.clone(), 1));
        assert!(rx.try_recv().is_err());
        // B's data plane reusing the id with stale content leaves A programmed.
        assert!(store.record_applied("node", b.clone(), 0xbad));
        assert!(store.is_programmed_for(&a));
        store.forget_data_plane(&b, "node");
        assert!(store.is_programmed_for(&a), "B forgetting its node does not forget A's");
        store.forget_data_plane(&a, "node");
        assert_eq!(rx.try_recv().unwrap(), Event::Programmed(a));
    }

    #[test]
    fn test_new_creates_empty_store() {
        let store = ConfigStore::new();
        assert!(store.gw.gateway_classes.is_empty());
        assert!(store.gw.gateways.is_empty());
        assert!(store.routes.http_routes.is_empty());
        assert!(store.routes.grpc_routes.is_empty());
        assert!(store.routes.tls_routes.is_empty());
        assert!(store.routes.tcp_routes.is_empty());
        assert!(store.routes.udp_routes.is_empty());
        assert!(store.reference_grants.is_empty());
        assert!(store.services.endpoints.is_empty());
        assert!(store.policies.traffic_policies.is_empty());
        assert!(store.policies.circuit_breaker_policies.is_empty());
        assert!(store.policies.connection_policies.is_empty());
        assert!(store.policies.basic_auth_policies.is_empty());
        assert!(store.policies.api_key_auth_policies.is_empty());
        assert!(store.policies.ip_allowlist_policies.is_empty());
        assert!(store.policies.request_body_size_limit_policies.is_empty());
        assert!(store.policies.health_check_policies.is_empty());
        assert!(store.policies.backend_tls_policies.is_empty());
        assert!(store.referenced.secrets.is_empty());
        assert!(store.referenced.config_maps.is_empty());
        assert!(store.services.service_port_map.is_empty());
        assert!(store.services.service_app_protocols.is_empty());
        assert!(store.services.service_port_names.is_empty());
        assert_eq!(store.compiled.compiled_version.load(Ordering::Relaxed), 0);
        assert_eq!(store.compiled.compiled_fingerprint.load(Ordering::Relaxed), 0);
        assert!(store.compiled.data_plane_applied.is_empty());
    }

    #[tokio::test]
    async fn test_notify_change_wakes_waiting_task() {
        let store = std::sync::Arc::new(ConfigStore::new());
        let store2 = store.clone();

        let handle = tokio::spawn(async move {
            store2.change_notify.notified().await;
            true
        });

        // Small yield to let the spawned task register its waiter
        tokio::task::yield_now().await;
        store.notify_change();

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            handle,
        )
        .await
        .expect("timeout")
        .expect("join");
        assert!(result);
    }

    #[test]
    fn test_dashmap_insert_remove() {
        let store = ConfigStore::new();
        store.gw.gateway_classes.insert(
            "test".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,
                parameters: None,
            },
        );
        assert_eq!(store.gw.gateway_classes.len(), 1);
        assert!(store.gw.gateway_classes.get("test").unwrap().accepted);

        store.gw.gateway_classes.remove("test");
        assert!(store.gw.gateway_classes.is_empty());
    }

    #[tokio::test]
    async fn test_insert_and_notify_triggers_change() {
        let store = std::sync::Arc::new(ConfigStore::new());
        let store2 = store.clone();

        let handle = tokio::spawn(async move {
            store2.change_notify.notified().await;
            true
        });

        tokio::task::yield_now().await;
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-secret".to_string(),
        };
        store.insert_and_notify(&store.referenced.secrets, key, SecretState {
            data: std::collections::HashMap::new(),
        });
        assert_eq!(store.referenced.secrets.len(), 1);

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            handle,
        )
        .await
        .expect("timeout")
        .expect("join");
        assert!(result, "insert_and_notify should wake the change listener");
    }

    #[tokio::test]
    async fn test_remove_and_notify_triggers_change() {
        let store = std::sync::Arc::new(ConfigStore::new());
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-secret".to_string(),
        };
        store.referenced.secrets.insert(key.clone(), SecretState {
            data: std::collections::HashMap::new(),
        });

        let store2 = store.clone();
        let handle = tokio::spawn(async move {
            store2.change_notify.notified().await;
            true
        });

        tokio::task::yield_now().await;
        let removed = store.remove_and_notify(&store.referenced.secrets, &key);
        assert!(removed.is_some());
        assert!(store.referenced.secrets.is_empty());

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            handle,
        )
        .await
        .expect("timeout")
        .expect("join");
        assert!(result, "remove_and_notify should wake the change listener");
    }

    #[test]
    fn test_remove_and_notify_no_notify_on_missing_key() {
        let store = ConfigStore::new();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "nonexistent".to_string(),
        };
        // Should return None and NOT notify (no change)
        let removed = store.remove_and_notify(&store.referenced.secrets, &key);
        assert!(removed.is_none());
    }

    #[test]
    fn test_is_programmed_false_with_no_data_planes() {
        let store = ConfigStore::new();
        store.compiled.compiled_fingerprint.store(0xabc, Ordering::Release);
        assert!(!store.is_programmed());
    }

    fn dedicated(ns: &str, name: &str, fp: u64) -> AppliedState {
        AppliedState {
            gateway: NamespacedName { namespace: ns.into(), name: name.into() },
            fingerprint: fp,
        }
    }
    fn gw(ns: &str, name: &str) -> NamespacedName {
        NamespacedName { namespace: ns.into(), name: name.into() }
    }

    #[test]
    fn test_is_programmed_false_before_first_compile() {
        let store = ConfigStore::new();
        store.compiled.data_plane_applied.insert((gw("ns", "gw"), "node-1".into()), dedicated("ns", "gw", 0xabc));
        assert!(!store.is_programmed());
        assert!(!store.is_programmed_for(&gw("ns", "gw")));
    }

    #[test]
    fn test_is_programmed_true_when_a_data_plane_runs_its_current_slice() {
        let store = ConfigStore::new();
        store.compiled.compiled_fingerprint.store(0xabc, Ordering::Release);
        store.compiled.compiled_gateway_fingerprints.insert(gw("ns", "gw"), 0x111);
        store.compiled.data_plane_applied.insert((gw("ns", "gw"), "node-1".into()), dedicated("ns", "gw", 0x111));
        assert!(store.is_programmed());
        assert!(store.is_programmed_for(&gw("ns", "gw")));
        assert!(!store.is_programmed_for(&gw("ns", "other")), "a Gateway with no data plane");
    }

    #[test]
    fn test_is_programmed_false_when_every_data_plane_runs_other_content() {
        // Fingerprints are content hashes, not ordered: "newer" has no meaning,
        // only equality with the compiled slice counts.
        let store = ConfigStore::new();
        store.compiled.compiled_fingerprint.store(0xabc, Ordering::Release);
        store.compiled.compiled_gateway_fingerprints.insert(gw("ns", "gw"), 0x111);
        store.compiled.data_plane_applied.insert((gw("ns", "gw"), "node-1".into()), dedicated("ns", "gw", 0xdef));
        store.compiled.data_plane_applied.insert((gw("ns", "gw"), "node-2".into()), dedicated("ns", "gw", 0x123));
        assert!(!store.is_programmed());
    }

    #[test]
    fn test_is_programmed_for_uses_the_gateway_slice_fingerprint() {
        let store = ConfigStore::new();
        store.compiled.compiled_fingerprint.store(0xabc, Ordering::Release);
        store.compiled.compiled_gateway_fingerprints.insert(gw("ns", "a"), 0xa);
        store.compiled.compiled_gateway_fingerprints.insert(gw("ns", "b"), 0xb);
        // Dedicated data plane for `a` on the current slice.
        store.compiled.data_plane_applied.insert((gw("ns", "a"), "dp-a".into()), dedicated("ns", "a", 0xa));
        assert!(store.is_programmed_for(&gw("ns", "a")));
        // `b` has no data plane yet.
        assert!(!store.is_programmed_for(&gw("ns", "b")));
        // A dedicated data plane on a stale slice does not count.
        store.compiled.data_plane_applied.insert((gw("ns", "b"), "dp-b".into()), dedicated("ns", "b", 0xbad));
        assert!(!store.is_programmed_for(&gw("ns", "b")));
        // The aggregate is true because at least one node is current.
        assert!(store.is_programmed());
        // A data plane dedicated to `a` never programs `b`.
        store.compiled.data_plane_applied.insert((gw("ns", "a"), "dp-a2".into()), dedicated("ns", "a", 0xb));
        assert!(!store.is_programmed_for(&gw("ns", "b")));
    }

    #[test]
    fn programmed_survives_a_slice_change_while_the_data_plane_catches_up() {
        // A Gateway whose data plane runs the previous slice stays Programmed
        // while the new slice is in flight (PERF-CP-3); the old behaviour
        // flipped it to False on every recompile.
        let store = ConfigStore::new();
        store.compiled.compiled_fingerprint.store(1, Ordering::Release);
        assert!(store.set_compiled_slice(&gw("ns", "gw"), 0xa));
        assert!(store.record_applied("dp", gw("ns", "gw"), 0xa));
        assert!(store.is_programmed_for(&gw("ns", "gw")));

        assert!(store.set_compiled_slice(&gw("ns", "gw"), 0xb), "changed");
        assert!(store.is_programmed_for(&gw("ns", "gw")), "previous slice within the grace window");
        assert!(store.is_programmed(), "the aggregate follows the same rule");
        assert!(!store.set_compiled_slice(&gw("ns", "gw"), 0xb), "unchanged");

        // The data plane catches up: programmed, no grace needed.
        assert!(store.record_applied("dp", gw("ns", "gw"), 0xb));
        assert!(store.is_programmed_for(&gw("ns", "gw")));
        // A slice the data plane never ran does not count, grace or not.
        assert!(store.set_compiled_slice(&gw("ns", "gw"), 0xc));
        assert!(store.set_compiled_slice(&gw("ns", "gw"), 0xd));
        assert!(store.is_programmed_for(&gw("ns", "gw")), "0xb superseded twice but still inside the window");
        store.compiled.data_plane_applied.insert((gw("ns", "gw"), "dp".into()), dedicated("ns", "gw", 0x999));
        assert!(!store.is_programmed_for(&gw("ns", "gw")));
    }

    #[test]
    fn programmed_lapses_when_the_grace_window_passes() {
        let store = ConfigStore::new();
        store.compiled.compiled_fingerprint.store(1, Ordering::Release);
        store.set_compiled_slice(&gw("ns", "gw"), 0xa);
        store.record_applied("dp", gw("ns", "gw"), 0xa);
        store.set_compiled_slice(&gw("ns", "gw"), 0xb);
        // Age the superseded slice past the window.
        let long_ago = std::time::Instant::now().checked_sub(PROGRAMMED_GRACE * 2).expect("clock");
        for entry in store.compiled.superseded_slices.get_mut(&gw("ns", "gw")).expect("recorded").iter_mut() {
            entry.1 = long_ago;
        }
        assert!(!store.is_programmed_for(&gw("ns", "gw")));
        assert!(!store.is_programmed());
        let mut rx = store.events.subscribe();
        store.expire_programmed_grace(&gw("ns", "gw"));
        assert_eq!(rx.try_recv().unwrap(), Event::Programmed(gw("ns", "gw")), "the lapse is announced");
        assert!(store.compiled.superseded_slices.get(&gw("ns", "gw")).is_none_or(|v| v.is_empty()), "pruned");
        store.expire_programmed_grace(&gw("ns", "gw"));
        assert!(rx.try_recv().is_err(), "nothing left to announce");
    }

    #[test]
    fn programmed_events_fire_only_when_the_answer_moves() {
        let store = ConfigStore::new();
        store.compiled.compiled_fingerprint.store(1, Ordering::Release);
        let mut rx = store.events.subscribe();
        // First slice: no data plane yet, still not programmed -> silence.
        store.set_compiled_slice(&gw("ns", "gw"), 0xa);
        assert!(rx.try_recv().is_err());
        // Data plane runs it: False -> True.
        store.record_applied("dp", gw("ns", "gw"), 0xa);
        assert_eq!(rx.try_recv().unwrap(), Event::Programmed(gw("ns", "gw")));
        // Recompile: still True through the grace window -> silence.
        store.set_compiled_slice(&gw("ns", "gw"), 0xb);
        assert!(rx.try_recv().is_err());
        // Ack of the new slice: still True -> silence.
        store.record_applied("dp", gw("ns", "gw"), 0xb);
        assert!(rx.try_recv().is_err());
        // Only data plane leaves: True -> False.
        store.forget_data_plane(&gw("ns", "gw"), "dp");
        assert_eq!(rx.try_recv().unwrap(), Event::Programmed(gw("ns", "gw")));
        // Slice removed for a departed Gateway that was not programmed -> silence.
        store.remove_compiled_slice(&gw("ns", "gw"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn test_forget_data_plane_frees_the_cap_and_may_unprogram() {
        let store = ConfigStore::new();
        store.compiled.compiled_fingerprint.store(9, Ordering::Release);
        store.compiled.compiled_gateway_fingerprints.insert(gw("ns", "gw"), 9);
        assert!(store.record_applied("dp-1", gw("ns", "gw"), 9));
        assert!(store.is_programmed());

        store.forget_data_plane(&gw("ns", "gw"), "dp-1");
        assert!(!store.is_programmed(), "the only current data plane is gone");
        assert!(store.compiled.data_plane_applied.is_empty());
        // Forgetting an unknown node is a no-op.
        store.forget_data_plane(&gw("ns", "gw"), "never-seen");
    }

    #[test]
    fn test_record_applied_ignores_zero_and_enforces_the_cap_per_gateway() {
        let store = ConfigStore::new();
        assert!(!store.record_applied("node-1", gw("ns", "gw"), 0));
        for i in 0..ConfigStore::MAX_NODES_PER_GATEWAY {
            assert!(store.record_applied(&format!("node-{i}"), gw("ns", "gw"), 1));
        }
        assert!(!store.record_applied("one-too-many", gw("ns", "gw"), 1));
        // A known node is still accepted at the cap.
        assert!(store.record_applied("node-0", gw("ns", "gw"), 2));
        // A full Gateway does not use up another's room.
        assert!(store.record_applied("node-0", gw("ns", "other"), 1));
    }

    #[tokio::test]
    async fn test_record_applied_wakes_programmed_waiters_on_catch_up() {
        let store = std::sync::Arc::new(ConfigStore::new());
        store.compiled.compiled_fingerprint.store(7, Ordering::Release);
        let mut events = store.events.subscribe();
        let waiter = tokio::spawn(async move {
            matches!(events.recv().await, Ok(Event::Programmed(g)) if g == gw("ns", "gw"))
        });
        store.compiled.compiled_gateway_fingerprints.insert(gw("ns", "gw"), 7);
        tokio::task::yield_now().await;
        // Stale fingerprint: recorded, not programmed, nothing to announce.
        assert!(store.record_applied("node-1", gw("ns", "gw"), 6));
        assert!(!store.is_programmed());
        // Current fingerprint: programmed flips and waiters wake.
        assert!(store.record_applied("node-1", gw("ns", "gw"), 7));
        assert!(store.is_programmed());
        let woke = tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("waiter must be woken")
            .unwrap();
        assert!(woke);
    }

    #[test]
    fn test_namespaced_name_display() {
        let nn = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gateway".to_string(),
        };
        assert_eq!(nn.to_string(), "default/my-gateway");
    }

    #[test]
    fn test_is_secret_referenced_false_when_empty() {
        let store = ConfigStore::new();
        assert!(!store.is_secret_referenced("default", "my-secret"));
    }

    #[test]
    fn test_is_secret_referenced_by_gateway_tls_cert() {
        let store = ConfigStore::new();
        store.gw.gateways.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "gw".to_string(),
            },
            GatewayState {
                name: "gw".to_string(),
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
                    tls_cert_refs: vec![("default".to_string(), "tls-cert".to_string())],
                    tls_mode: Some("Terminate".to_string()),
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        assert!(store.is_secret_referenced("default", "tls-cert"));
        assert!(!store.is_secret_referenced("default", "other-secret"));
        assert!(!store.is_secret_referenced("other-ns", "tls-cert"));
    }

    #[test]
    fn test_is_secret_referenced_by_basic_auth_policy() {
        let store = ConfigStore::new();
        store.policies.basic_auth_policies.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "ba-pol".to_string(),
            },
            BasicAuthPolicyState {
                target: PolicyTargetKey {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                    name: "route".to_string(),
                    section_name: None,
                },
                secret_namespace: "default".to_string(),
                secret_name: "auth-creds".to_string(),
                realm: "Restricted".to_string(),
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        assert!(store.is_secret_referenced("default", "auth-creds"));
        assert!(!store.is_secret_referenced("default", "other-secret"));
    }

    #[test]
    fn test_is_secret_referenced_by_api_key_auth_policy() {
        let store = ConfigStore::new();
        store.policies.api_key_auth_policies.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "ak-pol".to_string(),
            },
            ApiKeyAuthPolicyState {
                target: PolicyTargetKey {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                    name: "route".to_string(),
                    section_name: None,
                },
                secret_namespace: "default".to_string(),
                secret_name: "api-keys".to_string(),
                header_name: "X-API-Key".to_string(),
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        assert!(store.is_secret_referenced("default", "api-keys"));
        assert!(!store.is_secret_referenced("default", "other-secret"));
    }
}
