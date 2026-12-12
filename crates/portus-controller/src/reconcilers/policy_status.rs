//! GEP-713 policy status: the Gateways a policy's targets reach, and the
//! `status.ancestors` entries this controller writes for them.
//!
//! A policy reports one entry per Gateway it takes effect on. A target that
//! does not exist is reported under the target itself with `Accepted: False,
//! TargetNotFound`; one that exists but reaches no Gateway yet, under the
//! target itself with `Programmed: False`.

use super::CONTROLLER_NAME;
use crate::gateway_types::{ParentReference, PolicyAncestorStatus};
use crate::status;
use crate::store::{ConfigStore, NamespacedName, ParentKind, ParentRefState, PolicyTargetKey, RouteState};
use dashmap::DashMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::{Api, Patch, PatchParams};
use kube::Resource;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Debug;

/// Gateway API `PolicyStatus.ancestors` `MaxItems`.
pub const MAX_POLICY_ANCESTORS: usize = 16;

const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";

/// The controller name policy status was written under before it used
/// `CONTROLLER_NAME`. Entries carrying it are ours: they are replaced, not kept
/// as another controller's.
pub(crate) const LEGACY_CONTROLLER_NAME: &str = "portus-gateway.dev/controller";

fn is_ours(controller_name: &str) -> bool {
    controller_name == CONTROLLER_NAME || controller_name == LEGACY_CONTROLLER_NAME
}

/// A policy's conditions on one target, before `Programmed` is added per
/// Gateway: `Accepted` first, then any condition of its own kind
/// (`ResolvedRefs`).
#[derive(Debug, Clone)]
pub struct TargetStatus {
    pub target: PolicyTargetKey,
    pub conditions: Vec<Condition>,
}

/// The Gateways `target` takes effect on, sorted: the Gateway itself; a
/// route's accepted parents (a ListenerSet's own Gateway); for a Service, the
/// accepted parents of every route that sends to it. `None` when the target
/// does not exist.
pub fn target_gateways(store: &ConfigStore, target: &PolicyTargetKey) -> Option<Vec<NamespacedName>> {
    let key = NamespacedName { namespace: target.namespace.clone(), name: target.name.clone() };
    let mut gateways = match target.kind.as_str() {
        "Gateway" => store.gateways.contains_key(&key).then(|| vec![key.clone()])?,
        "HTTPRoute" => accepted_gateways(store, store.http_routes.get(&key)?.parent_refs()),
        "GRPCRoute" => accepted_gateways(store, store.grpc_routes.get(&key)?.parent_refs()),
        "AIRoute" => accepted_gateways(store, store.ai_routes.get(&key)?.parent_refs()),
        "Service" => {
            let exists = store.service_port_map.iter().any(|e| e.key().namespace == key.namespace && e.key().name == key.name);
            if !exists {
                return None;
            }
            let mut gateways = Vec::new();
            sending_to(store, &store.http_routes, &key, &mut gateways);
            sending_to(store, &store.grpc_routes, &key, &mut gateways);
            sending_to(store, &store.ai_routes, &key, &mut gateways);
            gateways
        }
        _ => return None,
    };
    gateways.sort();
    gateways.dedup();
    Some(gateways)
}

fn accepted_gateways(store: &ConfigStore, parents: &[ParentRefState]) -> Vec<NamespacedName> {
    parents
        .iter()
        .filter(|p| p.accepted)
        .map(|p| {
            let parent = NamespacedName { namespace: p.gateway_namespace.clone(), name: p.gateway_name.clone() };
            match p.parent_kind {
                ParentKind::Gateway => parent,
                ParentKind::ListenerSet => store.listener_sets.get(&parent).map_or(parent, |ls| ls.parent_gateway.clone()),
            }
        })
        .collect()
}

fn sending_to<S: RouteState>(
    store: &ConfigStore,
    routes: &DashMap<NamespacedName, S>,
    service: &NamespacedName,
    out: &mut Vec<NamespacedName>,
) {
    for route in routes.iter() {
        if route.value().backends().contains(service) {
            out.extend(accepted_gateways(store, route.value().parent_refs()));
        }
    }
}

/// Why a target has no store entry: it does not exist, or it is not one this
/// controller serves (another class's Gateway, a route on no Gateway of ours).
fn not_found(target: &PolicyTargetKey) -> String {
    let what = format!("{} {}/{}", target.kind, target.namespace, target.name);
    match target.kind.as_str() {
        "Gateway" => format!("{what} not found, or not of a GatewayClass this controller manages"),
        "Service" => format!("{what} not found"),
        _ => format!("{what} not found, or attached to no Gateway this controller manages"),
    }
}

fn gateway_ref(gateway: &NamespacedName) -> ParentReference {
    ParentReference {
        group: Some(GATEWAY_GROUP.into()),
        kind: Some("Gateway".into()),
        namespace: Some(gateway.namespace.clone()),
        name: gateway.name.clone(),
        ..Default::default()
    }
}

fn target_ref(target: &PolicyTargetKey) -> ParentReference {
    ParentReference {
        group: Some(target.group.clone()),
        kind: Some(target.kind.clone()),
        namespace: Some(target.namespace.clone()),
        name: target.name.clone(),
        ..Default::default()
    }
}

fn is_accepted(conditions: &[Condition]) -> bool {
    conditions.iter().any(|c| c.type_ == "Accepted" && c.status == "True")
}

/// This controller's `status.ancestors` for a policy whose per-target
/// conditions are `targets`. An ancestor two targets share reports the
/// target that is not accepted, if either is not. Sorted, at most
/// [`MAX_POLICY_ANCESTORS`].
pub fn ancestors(store: &ConfigStore, targets: &[TargetStatus], generation: i64) -> Vec<PolicyAncestorStatus> {
    let mut out: BTreeMap<(String, String, String, String), PolicyAncestorStatus> = BTreeMap::new();
    let mut put = |ancestor_ref: ParentReference, conditions: Vec<Condition>| {
        let key = (
            ancestor_ref.group.clone().unwrap_or_default(),
            ancestor_ref.kind.clone().unwrap_or_default(),
            ancestor_ref.namespace.clone().unwrap_or_default(),
            ancestor_ref.name.clone(),
        );
        let worse = out.get(&key).is_none_or(|held| is_accepted(&held.conditions) && !is_accepted(&conditions));
        if worse {
            out.insert(key, PolicyAncestorStatus { ancestor_ref, controller_name: CONTROLLER_NAME.into(), conditions });
        }
    };
    for t in targets {
        let accepted = is_accepted(&t.conditions);
        match target_gateways(store, &t.target) {
            None => {
                let what = not_found(&t.target);
                put(target_ref(&t.target), vec![status::build_condition("Accepted", false, "TargetNotFound", &what, generation)]);
            }
            Some(gateways) if gateways.is_empty() => {
                let what = format!("{} {}/{} is not attached to any Gateway", t.target.kind, t.target.namespace, t.target.name);
                let mut conditions = t.conditions.clone();
                conditions.push(status::build_condition("Programmed", false, "NotProgrammed", &what, generation));
                put(target_ref(&t.target), conditions);
            }
            Some(gateways) => {
                for gateway in gateways {
                    let mut conditions = t.conditions.clone();
                    conditions.push(programmed(store, &gateway, accepted, generation));
                    put(gateway_ref(&gateway), conditions);
                }
            }
        }
    }
    out.into_values().take(MAX_POLICY_ANCESTORS).collect()
}

fn programmed(store: &ConfigStore, gateway: &NamespacedName, accepted: bool, generation: i64) -> Condition {
    if !accepted {
        status::build_condition("Programmed", false, "NotProgrammed", "The policy is not accepted", generation)
    } else if store.is_programmed_for(gateway) {
        status::build_condition("Programmed", true, "Programmed", "Configuration programmed in data plane", generation)
    } else {
        status::build_condition("Programmed", false, "NotProgrammed", "Waiting for data plane to apply configuration", generation)
    }
}

/// `status.ancestors` entries belong to whichever controller wrote them: keep
/// every other controller's entries as they are and replace ours. Foreign
/// entries count against the 16-entry cap and are never evicted for ours.
pub fn merge_policy_ancestors(existing: &[PolicyAncestorStatus], ours: Vec<serde_json::Value>) -> Vec<serde_json::Value> {
    let foreign: Vec<_> = existing
        .iter()
        .filter(|a| !is_ours(&a.controller_name))
        .filter_map(|a| serde_json::to_value(a).ok())
        .collect();
    let room = MAX_POLICY_ANCESTORS.saturating_sub(foreign.len());
    foreign.into_iter().chain(ours.into_iter().take(room)).collect()
}

/// The conditions this controller last wrote, for the diff-before-write.
pub fn own_ancestor_conditions(existing: &[PolicyAncestorStatus]) -> Vec<Condition> {
    existing.iter().filter(|a| a.controller_name == CONTROLLER_NAME).flat_map(|a| a.conditions.iter().cloned()).collect()
}

/// Whether `ours` says what this controller last wrote: the same ancestors
/// with the same conditions, transition times aside.
fn unchanged(existing: &[PolicyAncestorStatus], ours: &[PolicyAncestorStatus]) -> bool {
    let mine: Vec<_> = existing.iter().filter(|a| a.controller_name == CONTROLLER_NAME).collect();
    mine.len() == ours.len()
        && mine.iter().zip(ours).all(|(a, b)| {
            serde_json::to_value(&a.ancestor_ref).ok() == serde_json::to_value(&b.ancestor_ref).ok()
                && status::conditions_equal(&a.conditions, &b.conditions)
        })
}

/// A condition whose status did not move keeps the time it last moved.
fn keep_transition_times(existing: &[PolicyAncestorStatus], ours: &mut [PolicyAncestorStatus]) {
    for a in ours.iter_mut() {
        let before = existing.iter().find(|e| {
            e.controller_name == CONTROLLER_NAME
                && serde_json::to_value(&e.ancestor_ref).ok() == serde_json::to_value(&a.ancestor_ref).ok()
        });
        let Some(before) = before else { continue };
        for c in a.conditions.iter_mut() {
            if let Some(old) = before.conditions.iter().find(|o| o.type_ == c.type_ && o.status == c.status) {
                c.last_transition_time = old.last_transition_time.clone();
            }
        }
    }
}

/// Write `ours` as this controller's `status.ancestors` on the policy `name`,
/// keeping other controllers' entries; nothing is written when it is
/// unchanged.
pub async fn write<K>(
    api: &Api<K>,
    name: &str,
    existing: &[PolicyAncestorStatus],
    mut ours: Vec<PolicyAncestorStatus>,
) -> Result<(), kube::Error>
where
    K: Resource<DynamicType = ()> + Serialize + DeserializeOwned + Clone + Debug,
{
    if unchanged(existing, &ours) {
        return Ok(());
    }
    keep_transition_times(existing, &mut ours);
    let ours: Vec<_> = ours.iter().filter_map(|a| serde_json::to_value(a).ok()).collect();
    let desired = serde_json::json!({
        "apiVersion": K::api_version(&()),
        "kind": K::kind(&()),
        "metadata": { "name": name },
        "status": { "ancestors": merge_policy_ancestors(existing, ours) },
    });
    let pp = PatchParams::apply("portus-gateway").force();
    status::with_write_timeout("status patch", api.patch_status(name, &pp, &Patch::Apply(desired))).await?;
    Ok(())
}

/// Status for a policy with one `targetRef`: `conditions` (`Accepted`, and
/// any of its kind's own) under each Gateway its target reaches.
pub async fn write_single<K>(store: &ConfigStore, api: &Api<K>, policy: &K, conditions: Vec<Condition>) -> Result<(), kube::Error>
where
    K: crate::triggers::PolicyRefs + Serialize + DeserializeOwned + Debug,
{
    let generation = policy.meta().generation.unwrap_or(0);
    let name = policy.meta().name.clone().unwrap_or_default();
    let ours = ancestors(store, &[TargetStatus { target: policy.target(), conditions }], generation);
    write(api, &name, policy.ancestors(), ours).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{GatewayState, HTTPRouteState, ListenerSetState, ServiceKey};

    fn nn(ns: &str, name: &str) -> NamespacedName {
        NamespacedName { namespace: ns.into(), name: name.into() }
    }

    fn target(kind: &str, ns: &str, name: &str) -> PolicyTargetKey {
        let group = if kind == "Service" { "" } else { GATEWAY_GROUP };
        PolicyTargetKey { group: group.into(), kind: kind.into(), namespace: ns.into(), name: name.into(), section_name: None }
    }

    fn parent(kind: ParentKind, ns: &str, name: &str, accepted: bool) -> ParentRefState {
        ParentRefState {
            parent_kind: kind,
            gateway_namespace: ns.into(),
            gateway_name: name.into(),
            section_name: None,
            port: None,
            accepted,
            resolved_refs: true,
            reject_reason: None,
        }
    }

    fn accepted(t: PolicyTargetKey) -> TargetStatus {
        TargetStatus { target: t, conditions: vec![status::build_condition("Accepted", true, "Accepted", "Policy accepted", 1)] }
    }

    fn condition<'a>(a: &'a PolicyAncestorStatus, type_: &str) -> &'a Condition {
        a.conditions.iter().find(|c| c.type_ == type_).unwrap_or_else(|| panic!("no {type_} in {a:?}"))
    }

    fn store_with_route_on(parents: Vec<ParentRefState>) -> ConfigStore {
        let store = ConfigStore::new();
        store.gateways.insert(nn("infra", "gw"), GatewayState { namespace: "infra".into(), name: "gw".into(), ..Default::default() });
        store.http_routes.insert(
            nn("apps", "web"),
            HTTPRouteState { namespace: "apps".into(), hostnames: vec![], parent_refs: parents, rules: vec![], generation: 1 },
        );
        store
    }

    #[test]
    fn a_route_target_reports_under_each_gateway_it_is_accepted_on() {
        let store = store_with_route_on(vec![
            parent(ParentKind::Gateway, "infra", "gw", true),
            parent(ParentKind::Gateway, "infra", "other", false),
        ]);
        let out = ancestors(&store, &[accepted(target("HTTPRoute", "apps", "web"))], 1);
        assert_eq!(out.len(), 1, "only the Gateway that accepted the route: {out:?}");
        assert_eq!(out[0].ancestor_ref.kind.as_deref(), Some("Gateway"));
        assert_eq!((out[0].ancestor_ref.namespace.as_deref(), out[0].ancestor_ref.name.as_str()), (Some("infra"), "gw"));
        assert_eq!(out[0].controller_name, CONTROLLER_NAME);
        assert_eq!(condition(&out[0], "Accepted").status, "True");
        assert_eq!(condition(&out[0], "Programmed").status, "False", "no data plane has acked");
    }

    #[test]
    fn a_route_on_a_listener_set_reports_under_the_listener_sets_gateway() {
        let store = store_with_route_on(vec![parent(ParentKind::ListenerSet, "apps", "extra", true)]);
        store.listener_sets.insert(
            nn("apps", "extra"),
            ListenerSetState {
                namespace: "apps".into(),
                name: "extra".into(),
                parent_gateway: nn("infra", "gw"),
                listeners: vec![],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        let out = ancestors(&store, &[accepted(target("HTTPRoute", "apps", "web"))], 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ancestor_ref.name, "gw");
    }

    #[test]
    fn a_missing_target_is_reported_as_target_not_found_under_the_target() {
        let store = ConfigStore::new();
        let out = ancestors(&store, &[accepted(target("HTTPRoute", "apps", "gone"))], 3);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ancestor_ref.kind.as_deref(), Some("HTTPRoute"));
        assert_eq!(out[0].ancestor_ref.name, "gone");
        let a = condition(&out[0], "Accepted");
        assert_eq!((a.status.as_str(), a.reason.as_str()), ("False", "TargetNotFound"));
        assert_eq!(a.observed_generation, Some(3));
        assert_eq!(a.message, "HTTPRoute apps/gone not found, or attached to no Gateway this controller manages");
        assert!(out[0].conditions.iter().all(|c| c.type_ != "Programmed"));
    }

    #[test]
    fn a_target_on_no_gateway_is_reported_under_itself_not_programmed() {
        let store = store_with_route_on(vec![parent(ParentKind::Gateway, "infra", "gw", false)]);
        let out = ancestors(&store, &[accepted(target("HTTPRoute", "apps", "web"))], 1);
        assert_eq!(out[0].ancestor_ref.kind.as_deref(), Some("HTTPRoute"));
        assert_eq!(condition(&out[0], "Accepted").status, "True");
        let p = condition(&out[0], "Programmed");
        assert_eq!(p.status, "False");
        assert!(p.message.contains("not attached to any Gateway"), "{}", p.message);
    }

    #[test]
    fn a_gateway_target_reports_under_itself_and_a_missing_gateway_is_not_found() {
        let store = store_with_route_on(Vec::new());
        let out = ancestors(&store, &[accepted(target("Gateway", "infra", "gw")), accepted(target("Gateway", "infra", "nope"))], 1);
        assert_eq!(out.len(), 2);
        let found = out.iter().find(|a| a.ancestor_ref.name == "gw").unwrap();
        assert_eq!(condition(found, "Accepted").status, "True");
        let missing = out.iter().find(|a| a.ancestor_ref.name == "nope").unwrap();
        assert_eq!(condition(missing, "Accepted").reason, "TargetNotFound");
    }

    #[test]
    fn a_service_target_reports_under_the_gateways_of_the_routes_sending_to_it() {
        let store = store_with_route_on(vec![parent(ParentKind::Gateway, "infra", "gw", true)]);
        store.http_routes.alter(&nn("apps", "web"), |_, mut r| {
            r.rules = vec![crate::store::HTTPRouteRuleState {
                matches: vec![],
                filters: vec![],
                backend_refs: vec![crate::store::BackendRefState {
                    namespace: "apps".into(),
                    name: "api".into(),
                    port: 80,
                    weight: 1,
                    filters: vec![],
                }],
                request_timeout_ms: None,
                backend_request_timeout_ms: None,
                retry: None,
            }];
            r
        });
        assert_eq!(target_gateways(&store, &target("Service", "apps", "api")), None, "no such Service yet");
        store.service_port_map.insert(ServiceKey { namespace: "apps".into(), name: "api".into(), port: 80 }, 8080);
        assert_eq!(target_gateways(&store, &target("Service", "apps", "api")), Some(vec![nn("infra", "gw")]));
        store.service_port_map.insert(ServiceKey { namespace: "apps".into(), name: "idle".into(), port: 80 }, 8080);
        assert_eq!(target_gateways(&store, &target("Service", "apps", "idle")), Some(Vec::new()), "exists, no route uses it");
    }

    #[test]
    fn two_targets_on_one_gateway_report_the_one_that_is_not_accepted() {
        let store = store_with_route_on(vec![parent(ParentKind::Gateway, "infra", "gw", true)]);
        let conflicted = TargetStatus {
            target: target("Gateway", "infra", "gw"),
            conditions: vec![status::build_condition("Accepted", false, "Conflicted", "older wins", 1)],
        };
        for order in [vec![accepted(target("HTTPRoute", "apps", "web")), conflicted.clone()], vec![conflicted.clone(), accepted(target("HTTPRoute", "apps", "web"))]] {
            let out = ancestors(&store, &order, 1);
            assert_eq!(out.len(), 1, "one entry per Gateway");
            assert_eq!(condition(&out[0], "Accepted").reason, "Conflicted");
            assert_eq!(condition(&out[0], "Programmed").status, "False");
        }
    }

    #[test]
    fn programmed_follows_the_ancestor_gateways_own_data_planes() {
        let store = store_with_route_on(vec![parent(ParentKind::Gateway, "infra", "gw", true)]);
        store.gateways.insert(nn("infra", "b"), GatewayState { namespace: "infra".into(), name: "b".into(), ..Default::default() });
        store.compiled_fingerprint.store(7, std::sync::atomic::Ordering::Release);
        store.compiled_gateway_fingerprints.insert(nn("infra", "gw"), 11);
        store.compiled_gateway_fingerprints.insert(nn("infra", "b"), 12);
        store.data_plane_applied.insert("pod-a".into(), crate::store::AppliedState { gateway: nn("infra", "gw"), fingerprint: 11 });
        let out = ancestors(&store, &[accepted(target("Gateway", "infra", "gw")), accepted(target("Gateway", "infra", "b"))], 1);
        let by = |n: &str| condition(out.iter().find(|a| a.ancestor_ref.name == n).unwrap(), "Programmed").status.clone();
        assert_eq!(by("gw"), "True", "its data plane acked its slice");
        assert_eq!(by("b"), "False", "no data plane serves this Gateway yet");
    }

    #[test]
    fn ancestors_are_capped_at_sixteen_in_a_stable_order() {
        let store = ConfigStore::new();
        let targets: Vec<_> = (0..20).map(|i| accepted(target("Gateway", "infra", &format!("gw-{i:02}")))).collect();
        let out = ancestors(&store, &targets, 1);
        assert_eq!(out.len(), MAX_POLICY_ANCESTORS);
        assert_eq!(out[0].ancestor_ref.name, "gw-00");
        assert_eq!(out[15].ancestor_ref.name, "gw-15");
    }

    #[test]
    fn an_unchanged_status_is_not_rewritten_and_keeps_its_transition_times() {
        let store = store_with_route_on(vec![parent(ParentKind::Gateway, "infra", "gw", true)]);
        let mut first = ancestors(&store, &[accepted(target("HTTPRoute", "apps", "web"))], 1);
        let old_time = k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(k8s_openapi::jiff::Timestamp::from_second(1_700_000_000).unwrap());
        first[0].conditions[0].last_transition_time = old_time.clone();
        let again = ancestors(&store, &[accepted(target("HTTPRoute", "apps", "web"))], 1);
        assert!(unchanged(&first, &again));
        let mut moved = ancestors(&store, &[accepted(target("HTTPRoute", "apps", "web"))], 2);
        assert!(!unchanged(&first, &moved), "a new generation is written");
        keep_transition_times(&first, &mut moved);
        assert_eq!(moved[0].conditions[0].last_transition_time, old_time, "Accepted stayed True");
    }
}
