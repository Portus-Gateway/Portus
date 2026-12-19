//! GatewayParameters: per-Gateway dataplane sizing and exposure (D-12).
//!
//! The reconciler validates each object into the store and wakes the Gateways
//! that use it ([`Event::GatewayParameters`]). A Gateway's effective
//! parameters are its own `infrastructure.parametersRef` laid over its
//! GatewayClass's `parametersRef`; the provisioner lays the result over the
//! chart's values. A reference that does not resolve leaves the Gateway
//! `Accepted: False`, reason `InvalidParameters` (and its GatewayClass too,
//! when the class's own reference is the one that fails); the Gateway keeps
//! its last provisioned objects and addresses meanwhile.

use std::sync::Arc;

use kube::runtime::controller::Action;

use super::{ReconcileContext, ReconcileError};
use super::provisioner::DataplaneTemplate;
use crate::gateway_types::{Gateway, ParametersReference};
use crate::policy_types::{GatewayParameters, GatewayParametersSpec, GatewayServiceParameters};
use crate::store::{ConfigStore, Event, NamespacedName};

const GROUP: &str = "portus-gateway.dev";
const KIND: &str = "GatewayParameters";
/// Upper bound on `replicas` and `autoscaling.maxReplicas`, as in the CRD.
const MAX_REPLICAS: i32 = 100;

/// The spec as the store keeps it, or why it cannot be used.
pub fn validate(spec: &GatewayParametersSpec) -> Result<GatewayParametersSpec, String> {
    if spec.replicas.is_some() && spec.autoscaling.is_some() {
        return Err("set replicas or autoscaling, not both".into());
    }
    if spec.replicas.is_some_and(|r| !(1..=MAX_REPLICAS).contains(&r)) {
        return Err(format!("replicas must be 1 to {MAX_REPLICAS}"));
    }
    if let Some(a) = &spec.autoscaling {
        if a.min_replicas < 1 || a.max_replicas < a.min_replicas || a.max_replicas > MAX_REPLICAS {
            return Err(format!(
                "autoscaling needs 1 <= minReplicas <= maxReplicas <= {MAX_REPLICAS}, got {}..{}",
                a.min_replicas, a.max_replicas
            ));
        }
        if a.target_cpu_utilization_percentage < 1 {
            return Err("autoscaling.targetCPUUtilizationPercentage must be at least 1".into());
        }
    }
    if let Some(svc) = &spec.service {
        if let Some(t) = svc.type_.as_deref().filter(|t| !matches!(*t, "ClusterIP" | "NodePort" | "LoadBalancer")) {
            return Err(format!("service.type {t:?} is not ClusterIP, NodePort or LoadBalancer"));
        }
        if let Some(p) = svc.external_traffic_policy.as_deref().filter(|p| !matches!(*p, "Cluster" | "Local")) {
            return Err(format!("service.externalTrafficPolicy {p:?} is not Cluster or Local"));
        }
    }
    Ok(spec.clone())
}

/// The fields only GatewayClass parameters may set, among those `spec` sets:
/// where the pods run and how the Service is exposed are the operator's
/// call, not a Gateway owner's.
fn class_only_fields(spec: &GatewayParametersSpec) -> Vec<&'static str> {
    let svc = spec.service.as_ref();
    [
        ("nodeSelector", spec.node_selector.is_some()),
        ("tolerations", spec.tolerations.is_some()),
        ("service.annotations", svc.is_some_and(|s| s.annotations.is_some())),
        ("service.loadBalancerClass", svc.is_some_and(|s| s.load_balancer_class.is_some())),
        ("service.externalTrafficPolicy", svc.is_some_and(|s| s.external_traffic_policy.is_some())),
        ("allowStaticAddresses", spec.allow_static_addresses.is_some()),
        ("allowGatewayExposureAnnotations", spec.allow_gateway_exposure_annotations.is_some()),
    ]
    .into_iter()
    .filter_map(|(field, set)| set.then_some(field))
    .collect()
}

/// `upper` over `lower`, field by field. Replicas and autoscaling are one
/// choice: the level that sets either decides both. An upper Service type
/// drops the lower level's fields that type cannot carry.
pub fn merge(lower: GatewayParametersSpec, upper: &GatewayParametersSpec) -> GatewayParametersSpec {
    let upper_scales = upper.replicas.is_some() || upper.autoscaling.is_some();
    let service = match (lower.service, &upper.service) {
        (lower, None) => lower,
        (None, Some(u)) => Some(u.clone()),
        (Some(l), Some(u)) => {
            let new_type = u.type_.as_deref().filter(|t| l.type_.as_deref() != Some(*t));
            let keep_lb_class = new_type.is_none_or(|t| t == "LoadBalancer");
            let keep_etp = new_type.is_none_or(|t| t != "ClusterIP");
            Some(GatewayServiceParameters {
                type_: u.type_.clone().or(l.type_),
                annotations: u.annotations.clone().or(l.annotations),
                load_balancer_class: u.load_balancer_class.clone().or(l.load_balancer_class.filter(|_| keep_lb_class)),
                external_traffic_policy: u.external_traffic_policy.clone().or(l.external_traffic_policy.filter(|_| keep_etp)),
            })
        }
    };
    GatewayParametersSpec {
        replicas: if upper_scales { upper.replicas } else { lower.replicas },
        autoscaling: if upper_scales { upper.autoscaling.clone() } else { lower.autoscaling },
        resources: upper.resources.clone().or(lower.resources),
        service,
        node_selector: upper.node_selector.clone().or(lower.node_selector),
        tolerations: upper.tolerations.clone().or(lower.tolerations),
        allow_static_addresses: upper.allow_static_addresses.or(lower.allow_static_addresses),
        allow_gateway_exposure_annotations: upper
            .allow_gateway_exposure_annotations
            .or(lower.allow_gateway_exposure_annotations),
    }
}

fn reference(group: &str, kind: &str, name: &str, namespace: Option<&str>) -> Result<NamespacedName, String> {
    if group != GROUP || kind != KIND {
        return Err(format!(
            "parametersRef {group}/{kind} '{name}' is not a supported parameters kind ({GROUP}/{KIND})"
        ));
    }
    let namespace = namespace.filter(|ns| !ns.is_empty()).ok_or_else(|| {
        format!("parametersRef {KIND} '{name}' has no namespace; {KIND} is namespaced")
    })?;
    Ok(NamespacedName { namespace: namespace.to_string(), name: name.to_string() })
}

/// What a GatewayClass `parametersRef` names, for its store state.
pub fn class_reference(pr: Option<&ParametersReference>) -> Option<Result<NamespacedName, String>> {
    pr.map(|r| reference(&r.group, &r.kind, &r.name, r.namespace.as_deref()))
}

/// The Gateway's own `infrastructure.parametersRef`: local to its namespace.
fn gateway_reference(gw: &Gateway) -> Option<Result<NamespacedName, String>> {
    let r = gw.spec.infrastructure.as_ref()?.parameters_ref.as_ref()?;
    Some(reference(&r.group, &r.kind, &r.name, gw.metadata.namespace.as_deref()))
}

fn lookup(store: &ConfigStore, key: &NamespacedName) -> Result<GatewayParametersSpec, String> {
    match store.gateway_parameters.get(key).map(|e| e.value().clone()) {
        Some(Ok(spec)) => Ok(spec),
        Some(Err(why)) => Err(format!("{KIND} {key} is invalid: {why}")),
        None if sync_state(store) == SyncState::Unlisted => Err(format!(
            "{KIND} {key} cannot be read: the controller cannot list {KIND} (is the gatewayparameters.portus-gateway.dev CRD installed, and may the controller list it?)"
        )),
        None => Err(format!("{KIND} {key} not found")),
    }
}

/// Why a GatewayClass's own `parametersRef` cannot be used, if it cannot.
pub fn class_parameters_error(store: &ConfigStore, parameters: &Option<Result<NamespacedName, String>>) -> Option<String> {
    match parameters.as_ref()? {
        Err(why) => Some(why.clone()),
        Ok(key) => lookup(store, key).err(),
    }
}

/// The GatewayClasses whose `parametersRef` names `key`.
pub fn class_uses(class: &crate::gateway_types::GatewayClass, key: &NamespacedName) -> bool {
    class_reference(class.spec.parameters_ref.as_ref()).is_some_and(|r| r.as_ref() == Ok(key))
}

/// The Gateway's effective parameters (class, then Gateway), or why they
/// cannot be used. The chart's values in `tpl` fill what no level sets.
pub fn resolve(store: &ConfigStore, gw: &Gateway, tpl: &DataplaneTemplate) -> Result<GatewayParametersSpec, String> {
    let class = store
        .gateway_classes
        .get(&gw.spec.gateway_class_name)
        .and_then(|c| c.parameters.clone());
    let mut params = GatewayParametersSpec::default();
    if let Some(key) = class {
        params = merge(params, &lookup(store, &key?)?);
    }
    if let Some(key) = gateway_reference(gw) {
        let key = key?;
        let own = lookup(store, &key)?;
        if let Some(field) = class_only_fields(&own).first() {
            return Err(format!("{KIND} {key} sets {field}, which only the GatewayClass's parameters may set"));
        }
        let class_type = params.service.as_ref().and_then(|s| s.type_.clone()).unwrap_or_else(|| tpl.service_type.clone());
        if let Some(own_type) = own.service.as_ref().and_then(|s| s.type_.as_deref())
            && exposure_rank(own_type) > exposure_rank(&class_type)
        {
            return Err(format!(
                "{KIND} {key} sets service.type {own_type}, wider than the GatewayClass's {class_type}; a Gateway may only narrow it (LoadBalancer, NodePort, ClusterIP)"
            ));
        }
        params = merge(params, &own);
    }
    let svc = params.service.clone().unwrap_or_default();
    let service_type = svc.type_.as_deref().unwrap_or(&tpl.service_type);
    if svc.load_balancer_class.is_some() && service_type != "LoadBalancer" {
        return Err(format!("service.loadBalancerClass needs a LoadBalancer Service, not {service_type}"));
    }
    if svc.external_traffic_policy.is_some() && service_type == "ClusterIP" {
        return Err("service.externalTrafficPolicy needs a NodePort or LoadBalancer Service, not ClusterIP".into());
    }
    let cpu_request = match &params.resources {
        Some(r) => r.requests.as_ref().is_some_and(|q| q.contains_key("cpu")),
        None => !tpl.cpu_request.trim().is_empty(),
    };
    if params.autoscaling.is_some() && !cpu_request {
        return Err("autoscaling needs resources.requests.cpu: the HPA's target is a share of it".into());
    }
    Ok(params)
}

/// How widely a Service type exposes the Gateway: ClusterIP < NodePort <
/// LoadBalancer. An unknown type ranks widest, so it is never a narrowing.
fn exposure_rank(service_type: &str) -> u8 {
    match service_type {
        "ClusterIP" => 0,
        "NodePort" => 1,
        _ => 2,
    }
}

/// Whether the Gateway's parameters (its own or its class's) come from `key`.
pub fn gateway_uses(store: &ConfigStore, gw: &Gateway, key: &NamespacedName) -> bool {
    let names = |r: Option<Result<NamespacedName, String>>| r.is_some_and(|r| r.as_ref() == Ok(key));
    names(gateway_reference(gw))
        || names(store.gateway_classes.get(&gw.spec.gateway_class_name).and_then(|c| c.parameters.clone()))
}

/// Store the object; tell its Gateways when it changed.
pub fn reconcile_inner(obj: &GatewayParameters, store: &ConfigStore) -> Result<(), ReconcileError> {
    let name = obj.metadata.name.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.name".into()))?;
    let namespace =
        obj.metadata.namespace.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.namespace".into()))?;
    let key = NamespacedName { namespace: namespace.to_string(), name: name.to_string() };
    let state = validate(&obj.spec);
    if let Err(why) = &state {
        log::warn!("{KIND} {key} is invalid: {why}");
    }
    if store.insert_and_notify(&store.gateway_parameters, key.clone(), state) {
        store.publish(Event::GatewayParameters(key));
    }
    Ok(())
}

/// Eviction hook: drop the object and tell its Gateways.
pub fn forget(store: &ConfigStore, namespace: &str, name: &str) -> bool {
    let key = NamespacedName { namespace: namespace.to_string(), name: name.to_string() };
    let gone = store.remove_and_notify(&store.gateway_parameters, &key).is_some();
    if gone {
        store.publish(Event::GatewayParameters(key));
    }
    gone
}

/// How long Gateway status waits for the first GatewayParameters list
/// before going ahead without it.
pub const SYNC_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SyncState {
    /// No full list yet: a missing object may only be unlisted.
    Waiting = 0,
    Synced = 1,
    /// No full list within [`SYNC_DEADLINE`] (CRD missing, RBAC): a
    /// reference cannot resolve, Gateways without one go ahead.
    Unlisted = 2,
}

pub fn sync_state(store: &ConfigStore) -> SyncState {
    match store.gateway_parameters_sync.load(std::sync::atomic::Ordering::Acquire) {
        0 => SyncState::Waiting,
        1 => SyncState::Synced,
        _ => SyncState::Unlisted,
    }
}

fn set_sync_state(store: &ConfigStore, state: SyncState) {
    store.gateway_parameters_sync.store(state as u8, std::sync::atomic::Ordering::Release);
}

/// Until the GatewayParameters cache has its first full list, a missing
/// object may only be unlisted yet: Gateway and GatewayClass status that
/// depends on it waits, so a controller restart cannot flip them all to
/// `InvalidParameters`.
pub fn wait_for_sync(store: &ConfigStore) -> Option<Action> {
    (sync_state(store) == SyncState::Waiting).then(|| Action::requeue(std::time::Duration::from_secs(1)))
}

/// Load every listed GatewayParameters into the store once the cache has
/// its first full list, then let [`wait_for_sync`] callers through. Past
/// `deadline` without one, they go ahead as [`SyncState::Unlisted`] until
/// the list arrives.
pub async fn mark_synced(
    store: Arc<ConfigStore>,
    reader: kube::runtime::reflector::Store<GatewayParameters>,
    deadline: std::time::Duration,
) {
    let ready = match tokio::time::timeout(deadline, reader.wait_until_ready()).await {
        Ok(ready) => ready,
        Err(_) => {
            log::error!(
                "GatewayParameters not listed after {deadline:?}: check that the gatewayparameters.portus-gateway.dev CRD is installed and that the controller's ClusterRole may list and watch gatewayparameters. Gateways without a parametersRef go ahead; those with one are InvalidParameters until it can be listed"
            );
            // Waiting Gateways requeue every second, so they see this.
            set_sync_state(&store, SyncState::Unlisted);
            reader.wait_until_ready().await
        }
    };
    if let Err(e) = ready {
        log::error!("GatewayParameters cache stopped before its first list: {e}");
        return;
    }
    for obj in reader.state() {
        if let Err(e) = reconcile_inner(&obj, &store) {
            log::error!("GatewayParameters {:?}: {e}", obj.metadata.name);
        }
    }
    set_sync_state(&store, SyncState::Synced);
    log::info!("GatewayParameters cache synced");
}

pub async fn reconcile_gateway_parameters(
    obj: Arc<GatewayParameters>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    reconcile_inner(&obj, &ctx.store)?;
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_types::{GatewayInfrastructure, GatewaySpec, LocalParametersReference};
    use crate::policy_types::GatewayAutoscaling;
    use crate::store::GatewayClassState;

    fn nn(ns: &str, name: &str) -> NamespacedName {
        NamespacedName { namespace: ns.into(), name: name.into() }
    }

    fn gateway(infra_ref: Option<(&str, &str, &str)>) -> Gateway {
        let mut gw = Gateway::new(
            "gw",
            GatewaySpec {
                gateway_class_name: "portus".into(),
                infrastructure: infra_ref.map(|(group, kind, name)| GatewayInfrastructure {
                    parameters_ref: Some(LocalParametersReference { group: group.into(), kind: kind.into(), name: name.into() }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        gw.metadata.namespace = Some("infra".into());
        gw
    }

    fn store_with_class(class_ref: Option<Result<NamespacedName, String>>) -> ConfigStore {
        let store = ConfigStore::new();
        store.gateway_classes.insert("portus".into(), GatewayClassState { accepted: true, generation: 1, parameters: class_ref });
        store
    }

    fn chart(service_type: &str) -> DataplaneTemplate {
        DataplaneTemplate { service_type: service_type.into(), ..crate::reconcilers::provisioner::tests::tpl() }
    }

    fn service(type_: Option<&str>, lb_class: Option<&str>) -> Option<GatewayServiceParameters> {
        Some(GatewayServiceParameters {
            type_: type_.map(Into::into),
            load_balancer_class: lb_class.map(Into::into),
            ..Default::default()
        })
    }

    /// Chart < class < Gateway, field by field; replicas and autoscaling
    /// are one choice taken from the highest level that makes it.
    #[test]
    fn gateway_parameters_override_class_parameters_field_by_field() {
        let store = store_with_class(Some(Ok(nn("defaults", "class"))));
        let class = GatewayParametersSpec {
            autoscaling: Some(GatewayAutoscaling { min_replicas: 2, max_replicas: 5, target_cpu_utilization_percentage: 70 }),
            node_selector: Some([("pool".to_string(), "edge".to_string())].into()),
            service: service(Some("LoadBalancer"), Some("class-lb")),
            ..Default::default()
        };
        let own = GatewayParametersSpec { replicas: Some(3), ..Default::default() };
        store.gateway_parameters.insert(nn("defaults", "class"), Ok(class));
        store.gateway_parameters.insert(nn("infra", "own"), Ok(own));

        let only_class = resolve(&store, &gateway(None), &chart("ClusterIP")).unwrap();
        assert_eq!(only_class.autoscaling.as_ref().map(|a| a.max_replicas), Some(5));
        assert_eq!(only_class.replicas, None);

        let both = resolve(&store, &gateway(Some((GROUP, KIND, "own"))), &chart("ClusterIP")).unwrap();
        assert_eq!(both.replicas, Some(3), "the Gateway's replicas win");
        assert_eq!(both.autoscaling, None, "and switch off the class's autoscaling");
        let svc = both.service.unwrap();
        assert_eq!(svc.load_balancer_class.as_deref(), Some("class-lb"));
        assert_eq!(svc.type_.as_deref(), Some("LoadBalancer"), "a field the Gateway leaves out comes from the class");
        assert_eq!(both.node_selector.unwrap()["pool"], "edge");

        let none = resolve(&store_with_class(None), &gateway(None), &chart("LoadBalancer")).unwrap();
        assert_eq!(none, GatewayParametersSpec::default(), "no reference: the chart's values apply");
    }

    #[test]
    fn unresolved_references_say_why() {
        let store = store_with_class(None);
        store.gateway_parameters.insert(nn("other", "elsewhere"), Ok(GatewayParametersSpec::default()));
        store.gateway_parameters.insert(nn("infra", "broken"), Err("replicas must be 1 to 100".into()));
        let cases = [
            (Some(("invalid.io", "InvalidParameters", "x")), "invalid.io/InvalidParameters 'x' is not a supported parameters kind"),
            (Some((GROUP, "ConfigMap", "x")), "portus-gateway.dev/ConfigMap 'x' is not a supported parameters kind"),
            (Some((GROUP, KIND, "missing")), "GatewayParameters infra/missing not found"),
            (Some((GROUP, KIND, "elsewhere")), "GatewayParameters infra/elsewhere not found"),
            (Some((GROUP, KIND, "broken")), "GatewayParameters infra/broken is invalid: replicas must be 1 to 100"),
        ];
        for (r, want) in cases {
            let err = resolve(&store, &gateway(r), &chart("LoadBalancer")).unwrap_err();
            assert!(err.contains(want), "{r:?}: {err}");
        }
        let class_missing = store_with_class(Some(Ok(nn("defaults", "gone"))));
        assert!(resolve(&class_missing, &gateway(None), &chart("LoadBalancer")).unwrap_err().contains("defaults/gone not found"));
        let no_ns = ParametersReference { group: GROUP.into(), kind: KIND.into(), name: "p".into(), namespace: None };
        assert!(class_reference(Some(&no_ns)).unwrap().unwrap_err().contains("has no namespace"));
    }

    #[test]
    fn invalid_specs_are_refused() {
        let auto = |min, max, cpu| GatewayAutoscaling { min_replicas: min, max_replicas: max, target_cpu_utilization_percentage: cpu };
        let cases = [
            (GatewayParametersSpec { replicas: Some(0), ..Default::default() }, "replicas must be 1 to 100"),
            (GatewayParametersSpec { replicas: Some(101), ..Default::default() }, "replicas must be 1 to 100"),
            (GatewayParametersSpec { autoscaling: Some(auto(1, 101, 80)), ..Default::default() }, "maxReplicas <= 100"),
            (GatewayParametersSpec { replicas: Some(2), autoscaling: Some(auto(1, 3, 80)), ..Default::default() }, "not both"),
            (GatewayParametersSpec { autoscaling: Some(auto(3, 2, 80)), ..Default::default() }, "minReplicas <= maxReplicas"),
            (GatewayParametersSpec { autoscaling: Some(auto(0, 2, 80)), ..Default::default() }, "minReplicas <= maxReplicas"),
            (GatewayParametersSpec { autoscaling: Some(auto(1, 2, 0)), ..Default::default() }, "targetCPUUtilizationPercentage"),
            (GatewayParametersSpec { service: service(Some("ExternalName"), None), ..Default::default() }, "service.type"),
            (
                GatewayParametersSpec {
                    service: Some(GatewayServiceParameters { external_traffic_policy: Some("Nearest".into()), ..Default::default() }),
                    ..Default::default()
                },
                "externalTrafficPolicy",
            ),
        ];
        for (spec, want) in cases {
            let err = validate(&spec).unwrap_err();
            assert!(err.contains(want), "{spec:?}: {err}");
        }
        assert!(validate(&GatewayParametersSpec { autoscaling: Some(auto(1, 1, 80)), ..Default::default() }).is_ok());
    }

    #[test]
    fn load_balancer_fields_need_a_service_that_has_one() {
        let store = store_with_class(Some(Ok(nn("defaults", "class"))));
        store.gateway_parameters.insert(nn("defaults", "class"), Ok(GatewayParametersSpec { service: service(None, Some("lb")), ..Default::default() }));
        let gw = gateway(None);
        assert!(resolve(&store, &gw, &chart("ClusterIP")).unwrap_err().contains("loadBalancerClass needs a LoadBalancer"));
        assert!(resolve(&store, &gw, &chart("LoadBalancer")).is_ok(), "the chart's type counts when no level sets one");
    }

    /// A Gateway that changes the Service type drops the class's fields the
    /// new type cannot carry, instead of failing on them.
    #[test]
    fn a_gateway_level_type_change_clears_the_class_load_balancer_fields() {
        let store = store_with_class(Some(Ok(nn("defaults", "class"))));
        let class = Some(GatewayServiceParameters {
            type_: Some("LoadBalancer".into()),
            load_balancer_class: Some("lb".into()),
            external_traffic_policy: Some("Local".into()),
            ..Default::default()
        });
        store.gateway_parameters.insert(nn("defaults", "class"), Ok(GatewayParametersSpec { service: class, ..Default::default() }));
        for (own_type, lb_class, etp) in [
            ("ClusterIP", None, None),
            ("NodePort", None, Some("Local")),
            ("LoadBalancer", Some("lb"), Some("Local")),
        ] {
            store.gateway_parameters.insert(nn("infra", "own"), Ok(GatewayParametersSpec { service: service(Some(own_type), None), ..Default::default() }));
            let svc = resolve(&store, &gateway(Some((GROUP, KIND, "own"))), &chart("LoadBalancer")).unwrap().service.unwrap();
            assert_eq!((svc.load_balancer_class.as_deref(), svc.external_traffic_policy.as_deref()), (lb_class, etp), "{own_type}");
        }
    }

    /// A Gateway may narrow the class's (or the chart's) Service type, never
    /// widen it.
    #[test]
    fn a_gateway_may_only_narrow_the_service_type() {
        let cases = [
            (Some("ClusterIP"), "LoadBalancer", "NodePort", false),
            (Some("ClusterIP"), "LoadBalancer", "LoadBalancer", false),
            (Some("NodePort"), "LoadBalancer", "LoadBalancer", false),
            (None, "ClusterIP", "NodePort", false),
            (Some("LoadBalancer"), "ClusterIP", "NodePort", true),
            (Some("NodePort"), "LoadBalancer", "ClusterIP", true),
            (Some("ClusterIP"), "LoadBalancer", "ClusterIP", true),
            (None, "LoadBalancer", "ClusterIP", true),
        ];
        for (class_type, chart_type, own_type, ok) in cases {
            let store = store_with_class(Some(Ok(nn("defaults", "class"))));
            store.gateway_parameters.insert(nn("defaults", "class"), Ok(GatewayParametersSpec { service: service(class_type, None), ..Default::default() }));
            store.gateway_parameters.insert(nn("infra", "own"), Ok(GatewayParametersSpec { service: service(Some(own_type), None), ..Default::default() }));
            let got = resolve(&store, &gateway(Some((GROUP, KIND, "own"))), &chart(chart_type));
            assert_eq!(got.is_ok(), ok, "class {class_type:?} chart {chart_type} own {own_type}: {got:?}");
            if let Err(e) = got {
                assert!(e.contains("may only narrow"), "{e}");
            }
        }
    }

    /// Placement and exposure are the operator's: a Gateway's own
    /// parameters setting them are refused, naming the field.
    #[test]
    fn only_class_parameters_may_set_placement_and_exposure() {
        let store = store_with_class(None);
        let svc = |f: fn(&mut GatewayServiceParameters)| {
            let mut s = GatewayServiceParameters::default();
            f(&mut s);
            Some(s)
        };
        let cases = [
            (GatewayParametersSpec { node_selector: Some([("a".to_string(), "b".to_string())].into()), ..Default::default() }, "nodeSelector"),
            (GatewayParametersSpec { tolerations: Some(vec![Default::default()]), ..Default::default() }, "tolerations"),
            (GatewayParametersSpec { service: svc(|s| s.annotations = Some(Default::default())), ..Default::default() }, "service.annotations"),
            (GatewayParametersSpec { service: svc(|s| s.load_balancer_class = Some("x".into())), ..Default::default() }, "service.loadBalancerClass"),
            (GatewayParametersSpec { service: svc(|s| s.external_traffic_policy = Some("Local".into())), ..Default::default() }, "service.externalTrafficPolicy"),
            (GatewayParametersSpec { allow_static_addresses: Some(true), ..Default::default() }, "allowStaticAddresses"),
            (GatewayParametersSpec { allow_gateway_exposure_annotations: Some(true), ..Default::default() }, "allowGatewayExposureAnnotations"),
        ];
        let gw = gateway(Some((GROUP, KIND, "own")));
        for (spec, field) in cases {
            store.gateway_parameters.insert(nn("infra", "own"), Ok(spec.clone()));
            let err = resolve(&store, &gw, &chart("LoadBalancer")).unwrap_err();
            assert!(err.contains(&format!("sets {field}, which only the GatewayClass")), "{field}: {err}");
            let class_store = store_with_class(Some(Ok(nn("defaults", "class"))));
            class_store.gateway_parameters.insert(nn("defaults", "class"), Ok(spec));
            assert!(resolve(&class_store, &gateway(None), &chart("LoadBalancer")).is_ok(), "{field} from the class");
        }
    }

    #[test]
    fn autoscaling_needs_a_cpu_request() {
        use k8s_openapi::api::core::v1::ResourceRequirements;
        use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
        let store = store_with_class(None);
        let gw = gateway(Some((GROUP, KIND, "own")));
        let auto = Some(GatewayAutoscaling { min_replicas: 1, max_replicas: 3, target_cpu_utilization_percentage: 80 });
        let memory_only = ResourceRequirements {
            requests: Some([("memory".to_string(), Quantity("1Gi".into()))].into()),
            ..Default::default()
        };
        store.gateway_parameters.insert(nn("infra", "own"), Ok(GatewayParametersSpec { autoscaling: auto.clone(), resources: Some(memory_only), ..Default::default() }));
        assert!(resolve(&store, &gw, &chart("LoadBalancer")).unwrap_err().contains("autoscaling needs resources.requests.cpu"));
        store.gateway_parameters.insert(nn("infra", "own"), Ok(GatewayParametersSpec { autoscaling: auto, ..Default::default() }));
        assert!(resolve(&store, &gw, &chart("LoadBalancer")).is_ok(), "the chart's CPU request counts");
        let no_chart_cpu = DataplaneTemplate { cpu_request: String::new(), ..chart("LoadBalancer") };
        assert!(resolve(&store, &gw, &no_chart_cpu).is_err());
    }

    #[test]
    fn a_class_reports_its_own_unresolved_reference() {
        let store = store_with_class(None);
        store.gateway_parameters.insert(nn("defaults", "ok"), Ok(GatewayParametersSpec::default()));
        assert_eq!(class_parameters_error(&store, &None), None);
        assert_eq!(class_parameters_error(&store, &Some(Ok(nn("defaults", "ok")))), None);
        assert_eq!(class_parameters_error(&store, &Some(Ok(nn("defaults", "gone")))).as_deref(), Some("GatewayParameters defaults/gone not found"));
        assert_eq!(class_parameters_error(&store, &Some(Err("bad kind".into()))).as_deref(), Some("bad kind"));
    }

    #[test]
    fn status_waits_for_the_first_full_list() {
        let store = store_with_class(None);
        assert!(wait_for_sync(&store).is_some());
        set_sync_state(&store, SyncState::Synced);
        assert!(wait_for_sync(&store).is_none());
    }

    /// A list that never completes (CRD missing, RBAC) stops holding
    /// Gateways back at the deadline: one without a reference resolves,
    /// one with a reference says the kind cannot be listed.
    #[tokio::test]
    async fn an_unlistable_kind_stops_blocking_at_the_deadline() {
        let store = Arc::new(store_with_class(None));
        let (reader, _writer) = kube::runtime::reflector::store::<GatewayParameters>();
        let task = tokio::spawn(mark_synced(store.clone(), reader, std::time::Duration::from_millis(20)));
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(sync_state(&store), SyncState::Unlisted);
        assert!(wait_for_sync(&store).is_none());
        assert!(resolve(&store, &gateway(None), &chart("LoadBalancer")).is_ok());
        let err = resolve(&store, &gateway(Some((GROUP, KIND, "p"))), &chart("LoadBalancer")).unwrap_err();
        assert!(err.contains("cannot list GatewayParameters"), "{err}");
        task.abort();
    }

    #[test]
    fn a_gateway_uses_its_own_and_its_class_parameters() {
        let store = store_with_class(Some(Ok(nn("defaults", "class"))));
        let gw = gateway(Some((GROUP, KIND, "own")));
        assert!(gateway_uses(&store, &gw, &nn("infra", "own")));
        assert!(gateway_uses(&store, &gw, &nn("defaults", "class")));
        assert!(!gateway_uses(&store, &gw, &nn("other", "own")), "the Gateway's own reference is local");
    }
}
