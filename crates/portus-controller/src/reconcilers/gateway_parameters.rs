//! GatewayParameters: per-Gateway dataplane sizing and exposure (D-12).
//!
//! The reconciler validates each object into the store and wakes the Gateways
//! that use it ([`Event::GatewayParameters`]). A Gateway's effective
//! parameters are its own `infrastructure.parametersRef` laid over its
//! GatewayClass's `parametersRef`; the provisioner lays the result over the
//! chart's values. A reference that does not resolve leaves the Gateway
//! `Accepted: False`, reason `InvalidParameters`.

use std::sync::Arc;

use kube::runtime::controller::Action;

use super::{ReconcileContext, ReconcileError};
use crate::gateway_types::{Gateway, ParametersReference};
use crate::policy_types::{GatewayParameters, GatewayParametersSpec, GatewayServiceParameters};
use crate::store::{ConfigStore, Event, NamespacedName};

const GROUP: &str = "portus-gateway.dev";
const KIND: &str = "GatewayParameters";

/// The spec as the store keeps it, or why it cannot be used.
pub fn validate(spec: &GatewayParametersSpec) -> Result<GatewayParametersSpec, String> {
    if spec.replicas.is_some() && spec.autoscaling.is_some() {
        return Err("set replicas or autoscaling, not both".into());
    }
    if spec.replicas.is_some_and(|r| r < 1) {
        return Err("replicas must be at least 1".into());
    }
    if let Some(a) = &spec.autoscaling {
        if a.min_replicas < 1 || a.max_replicas < a.min_replicas {
            return Err(format!(
                "autoscaling needs 1 <= minReplicas <= maxReplicas, got {}..{}",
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

/// `upper` over `lower`, field by field. Replicas and autoscaling are one
/// choice: the level that sets either decides both.
pub fn merge(lower: GatewayParametersSpec, upper: &GatewayParametersSpec) -> GatewayParametersSpec {
    let upper_scales = upper.replicas.is_some() || upper.autoscaling.is_some();
    let service = match (lower.service, &upper.service) {
        (lower, None) => lower,
        (None, Some(u)) => Some(u.clone()),
        (Some(l), Some(u)) => Some(GatewayServiceParameters {
            type_: u.type_.clone().or(l.type_),
            annotations: u.annotations.clone().or(l.annotations),
            load_balancer_class: u.load_balancer_class.clone().or(l.load_balancer_class),
            external_traffic_policy: u.external_traffic_policy.clone().or(l.external_traffic_policy),
        }),
    };
    GatewayParametersSpec {
        replicas: if upper_scales { upper.replicas } else { lower.replicas },
        autoscaling: if upper_scales { upper.autoscaling.clone() } else { lower.autoscaling },
        resources: upper.resources.clone().or(lower.resources),
        service,
        node_selector: upper.node_selector.clone().or(lower.node_selector),
        tolerations: upper.tolerations.clone().or(lower.tolerations),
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

fn lookup(store: &ConfigStore, key: Result<NamespacedName, String>) -> Result<GatewayParametersSpec, String> {
    let key = key?;
    match store.gateway_parameters.get(&key).map(|e| e.value().clone()) {
        Some(Ok(spec)) => Ok(spec),
        Some(Err(why)) => Err(format!("{KIND} {key} is invalid: {why}")),
        None => Err(format!("{KIND} {key} not found")),
    }
}

/// The Gateway's effective parameters (class, then Gateway), or why a
/// reference does not resolve. `chart_service_type` is the type the chart
/// gives when no level sets one, to check the fields that need a load
/// balancer.
pub fn resolve(store: &ConfigStore, gw: &Gateway, chart_service_type: &str) -> Result<GatewayParametersSpec, String> {
    let class = store
        .gateway_classes
        .get(&gw.spec.gateway_class_name)
        .and_then(|c| c.parameters.clone());
    let mut params = GatewayParametersSpec::default();
    if let Some(key) = class {
        params = merge(params, &lookup(store, key)?);
    }
    if let Some(key) = gateway_reference(gw) {
        params = merge(params, &lookup(store, key)?);
    }
    let svc = params.service.clone().unwrap_or_default();
    let service_type = svc.type_.as_deref().unwrap_or(chart_service_type);
    if svc.load_balancer_class.is_some() && service_type != "LoadBalancer" {
        return Err(format!("service.loadBalancerClass needs a LoadBalancer Service, not {service_type}"));
    }
    if svc.external_traffic_policy.is_some() && service_type == "ClusterIP" {
        return Err("service.externalTrafficPolicy needs a NodePort or LoadBalancer Service, not ClusterIP".into());
    }
    Ok(params)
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
        let own = GatewayParametersSpec { replicas: Some(3), service: service(None, Some("own-lb")), ..Default::default() };
        store.gateway_parameters.insert(nn("defaults", "class"), Ok(class));
        store.gateway_parameters.insert(nn("infra", "own"), Ok(own));

        let only_class = resolve(&store, &gateway(None), "ClusterIP").unwrap();
        assert_eq!(only_class.autoscaling.as_ref().map(|a| a.max_replicas), Some(5));
        assert_eq!(only_class.replicas, None);

        let both = resolve(&store, &gateway(Some((GROUP, KIND, "own"))), "ClusterIP").unwrap();
        assert_eq!(both.replicas, Some(3), "the Gateway's replicas win");
        assert_eq!(both.autoscaling, None, "and switch off the class's autoscaling");
        let svc = both.service.unwrap();
        assert_eq!(svc.load_balancer_class.as_deref(), Some("own-lb"));
        assert_eq!(svc.type_.as_deref(), Some("LoadBalancer"), "a field the Gateway leaves out comes from the class");
        assert_eq!(both.node_selector.unwrap()["pool"], "edge");

        let none = resolve(&store_with_class(None), &gateway(None), "LoadBalancer").unwrap();
        assert_eq!(none, GatewayParametersSpec::default(), "no reference: the chart's values apply");
    }

    #[test]
    fn unresolved_references_say_why() {
        let store = store_with_class(None);
        store.gateway_parameters.insert(nn("other", "elsewhere"), Ok(GatewayParametersSpec::default()));
        store.gateway_parameters.insert(nn("infra", "broken"), Err("replicas must be at least 1".into()));
        let cases = [
            (Some(("invalid.io", "InvalidParameters", "x")), "invalid.io/InvalidParameters 'x' is not a supported parameters kind"),
            (Some((GROUP, "ConfigMap", "x")), "portus-gateway.dev/ConfigMap 'x' is not a supported parameters kind"),
            (Some((GROUP, KIND, "missing")), "GatewayParameters infra/missing not found"),
            (Some((GROUP, KIND, "elsewhere")), "GatewayParameters infra/elsewhere not found"),
            (Some((GROUP, KIND, "broken")), "GatewayParameters infra/broken is invalid: replicas must be at least 1"),
        ];
        for (r, want) in cases {
            let err = resolve(&store, &gateway(r), "LoadBalancer").unwrap_err();
            assert!(err.contains(want), "{r:?}: {err}");
        }
        let class_missing = store_with_class(Some(Ok(nn("defaults", "gone"))));
        assert!(resolve(&class_missing, &gateway(None), "LoadBalancer").unwrap_err().contains("defaults/gone not found"));
        let no_ns = ParametersReference { group: GROUP.into(), kind: KIND.into(), name: "p".into(), namespace: None };
        assert!(class_reference(Some(&no_ns)).unwrap().unwrap_err().contains("has no namespace"));
    }

    #[test]
    fn invalid_specs_are_refused() {
        let auto = |min, max, cpu| GatewayAutoscaling { min_replicas: min, max_replicas: max, target_cpu_utilization_percentage: cpu };
        let cases = [
            (GatewayParametersSpec { replicas: Some(0), ..Default::default() }, "replicas must be at least 1"),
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
        let store = store_with_class(None);
        store.gateway_parameters.insert(nn("infra", "p"), Ok(GatewayParametersSpec { service: service(None, Some("lb")), ..Default::default() }));
        let gw = gateway(Some((GROUP, KIND, "p")));
        assert!(resolve(&store, &gw, "ClusterIP").unwrap_err().contains("loadBalancerClass needs a LoadBalancer"));
        assert!(resolve(&store, &gw, "LoadBalancer").is_ok(), "the chart's type counts when no level sets one");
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
