//! EndpointSlice watcher that populates store.endpoints with backend addresses.
//!
//! Watches EndpointSlice resources (k8s-openapi native type) and extracts ready
//! endpoint addresses keyed by ServiceKey{namespace, name, port}. Without this,
//! all BackendGroups would have zero endpoints and traffic cannot be proxied.
//!
//! Uses the `kubernetes.io/service-name` label to identify the owning Service.

use super::{ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, NamespacedName, ServiceKey, SlicePorts};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::runtime::controller::Action;
use portus_types::BackendEndpoint;
use std::sync::Arc;

/// Label key used by Kubernetes to link EndpointSlice to its owning Service.
const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// Core reconciliation logic for EndpointSlice resources.
/// Separated from the async function for unit testability without a kube Client.
pub fn reconcile_endpointslice_inner(
    eps: &EndpointSlice,
    store: &ConfigStore,
) -> Result<(), ReconcileError> {
    let namespace = eps
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;

    // Extract owning service name from label
    let service_name = match eps
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(SERVICE_NAME_LABEL))
    {
        Some(name) => name.clone(),
        None => return Ok(()), // Not service-backed, skip
    };

    let slice_name = eps
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let service = NamespacedName { namespace: namespace.to_string(), name: service_name.clone() };

    let mut changed = false;
    let mut ports = Vec::new();
    for ep_port in eps.ports.as_deref().unwrap_or(&[]) {
        let Some(port_number) = ep_port.port.map(|p| p as u16) else { continue };
        let named = (service.clone(), ep_port.name.clone().unwrap_or_default());
        if store.services.endpoint_port_names.get(&named).is_none_or(|p| *p != port_number) {
            store.services.endpoint_port_names.insert(named, port_number);
            changed = true;
        }

        // Ready if conditions.ready is true or absent.
        let endpoints = eps
            .endpoints
            .iter()
            .flatten()
            .filter(|e| e.conditions.as_ref().and_then(|c| c.ready).unwrap_or(true))
            .flat_map(|e| &e.addresses)
            .map(|address| BackendEndpoint { address: address.clone(), port: u32::from(port_number) })
            .collect();
        ports.push((port_number, endpoints));
    }
    changed |= set_slice(store, &service, slice_name, Some(ports));

    if changed && store.endpoints_matter(&service) {
        store.notify_change();
    }
    // AI providers fronting this Service follow its pods.
    super::ai_provider::refresh_for_service(store, namespace, &service_name);
    Ok(())
}

/// Replace (`Some`) or drop (`None`) one slice's ready endpoints and rewrite
/// `store.endpoints` for every port it had or has, as the union over all the
/// Service's slices. Returns whether `store.endpoints` changed.
fn set_slice(store: &ConfigStore, service: &NamespacedName, slice: &str, ports: Option<SlicePorts>) -> bool {
    let mut slices = store.services.endpoint_slices.entry(service.clone()).or_default();
    let old = match ports {
        Some(p) => slices.insert(slice.to_string(), p),
        None => slices.remove(slice),
    };
    let mut touched: Vec<u16> = old.iter().chain(slices.get(slice)).flatten().map(|(p, _)| *p).collect();
    touched.sort_unstable();
    touched.dedup();

    // Written while the Service's entry is held: two slices of one Service
    // reconciled at once must not land their merged views out of order.
    let mut changed = false;
    for port in touched {
        let mut merged: Vec<BackendEndpoint> =
            slices.values().flatten().filter(|(p, _)| *p == port).flat_map(|(_, e)| e.iter().cloned()).collect();
        merged.sort_by(|a, b| (&a.address, a.port).cmp(&(&b.address, b.port)));
        merged.dedup();
        let key = ServiceKey { namespace: service.namespace.clone(), name: service.name.clone(), port };
        // Only a change wakes the compiler: pod churn re-lists slices whose
        // ready set is the same, and each wake is a full recompile.
        if merged.is_empty() {
            changed |= store.services.endpoints.remove(&key).is_some();
        } else if store.services.endpoints.get(&key).is_none_or(|existing| *existing != merged) {
            store.services.endpoints.insert(key, merged);
            changed = true;
        }
    }
    let empty = slices.is_empty();
    drop(slices);
    if empty {
        store.services.endpoint_slices.remove_if(service, |_, s| s.is_empty());
    }
    changed
}

/// Drop a deleted slice's endpoints (the [`crate::registry::Gone`] hook: it
/// knows only the slice's name, so the Service is found by scanning the
/// namespace's Services).
pub fn forget(store: &ConfigStore, namespace: &str, slice: &str) -> bool {
    let services: Vec<NamespacedName> = store
        .services.endpoint_slices
        .iter()
        .filter(|e| e.key().namespace == namespace && e.value().contains_key(slice))
        .map(|e| e.key().clone())
        .collect();
    let mut wake = false;
    for service in &services {
        wake |= set_slice(store, service, slice, None) && store.endpoints_matter(service);
    }
    if wake {
        store.notify_change();
    }
    for service in &services {
        super::ai_provider::refresh_for_service(store, namespace, &service.name);
    }
    !services.is_empty()
}

/// Main reconcile function for EndpointSlice resources.
pub async fn reconcile_endpointslice(
    eps: Arc<EndpointSlice>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    reconcile_endpointslice_inner(&eps, &ctx.store)?;
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::discovery::v1::{
        Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
    };
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use std::collections::BTreeMap;

    use crate::test_support::make_store;

    fn make_endpoint_slice(
        name: &str,
        namespace: &str,
        service_name: &str,
        ports: Vec<EndpointPort>,
        endpoints: Vec<Endpoint>,
    ) -> EndpointSlice {
        let mut labels = BTreeMap::new();
        labels.insert(SERVICE_NAME_LABEL.to_string(), service_name.to_string());

        EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(namespace.to_string()),
                labels: Some(labels),
                ..Default::default()
            },
            address_type: "IPv4".to_string(),
            ports: Some(ports),
            endpoints: Some(endpoints),
        }
    }

    fn service(name: &str, ports: Vec<(Option<&str>, u16, k8s_openapi::apimachinery::pkg::util::intstr::IntOrString)>) -> k8s_openapi::api::core::v1::Service {
        use k8s_openapi::api::core::v1::{Service, ServicePort, ServiceSpec};
        Service {
            metadata: ObjectMeta { name: Some(name.into()), namespace: Some("apps".into()), ..Default::default() },
            spec: Some(ServiceSpec {
                ports: Some(
                    ports
                        .into_iter()
                        .map(|(n, port, target)| ServicePort { name: n.map(String::from), port: i32::from(port), target_port: Some(target), ..Default::default() })
                        .collect(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn named_port(name: Option<&str>, port: i32) -> EndpointPort {
        EndpointPort { name: name.map(String::from), port: Some(port), ..Default::default() }
    }

    /// Issue #6: `port: 80, targetPort: http` (container port 9292) dialled
    /// port 80: a named targetPort fell back to the Service port. The slice's
    /// port of the same name as the Service port carries the resolved number.
    #[test]
    fn a_named_target_port_resolves_through_the_slice_port_of_the_same_name() {
        use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
        let store = make_store();
        super::super::service::reconcile_service_inner(
            &service("app", vec![(Some("http"), 80, IntOrString::String("http".into())), (Some("admin"), 81, IntOrString::String("admin".into()))]),
            &store,
        )
        .unwrap();
        let slice = make_endpoint_slice("app-x1", "apps", "app", vec![named_port(Some("http"), 9292), named_port(Some("admin"), 9393)], vec![make_ready_endpoint(vec!["10.0.0.7"])]);
        reconcile_endpointslice_inner(&slice, &store).unwrap();
        let key = |port| ServiceKey { namespace: "apps".into(), name: "app".into(), port };
        assert_eq!(store.target_port(&key(80)), 9292);
        assert_eq!(store.target_port(&key(81)), 9393);
        assert_eq!(store.services.endpoints.get(&key(9292)).unwrap()[0].port, 9292);
    }

    #[test]
    fn an_unnamed_single_port_with_a_named_target_resolves_too() {
        use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
        let store = make_store();
        super::super::service::reconcile_service_inner(&service("app", vec![(None, 80, IntOrString::String("http".into()))]), &store).unwrap();
        let slice = make_endpoint_slice("app-x1", "apps", "app", vec![named_port(None, 9292)], vec![make_ready_endpoint(vec!["10.0.0.7"])]);
        reconcile_endpointslice_inner(&slice, &store).unwrap();
        assert_eq!(store.target_port(&ServiceKey { namespace: "apps".into(), name: "app".into(), port: 80 }), 9292);
    }

    #[test]
    fn numeric_target_ports_and_unknown_services_keep_their_mapping() {
        use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
        let store = make_store();
        super::super::service::reconcile_service_inner(&service("api", vec![(Some("http"), 8080, IntOrString::Int(3000))]), &store).unwrap();
        let key = |name: &str, port| ServiceKey { namespace: "apps".into(), name: name.into(), port };
        assert_eq!(store.target_port(&key("api", 8080)), 3000, "before any slice");
        reconcile_endpointslice_inner(&make_endpoint_slice("api-x1", "apps", "api", vec![named_port(Some("http"), 3000)], vec![make_ready_endpoint(vec!["10.0.0.8"])]), &store).unwrap();
        assert_eq!(store.target_port(&key("api", 8080)), 3000);
        assert_eq!(store.target_port(&key("nothing", 5000)), 5000, "no Service: the port as given");
    }

    /// agentkit-hub on dev-euw2, 2026-12-18: a Service port added mid-rollout
    /// whose named targetPort only the new pods expose splits the pods into two
    /// slices by port set, both carrying `http: 8080`. Each slice's reconcile
    /// replaced the one `(svc, 8080)` entry with its own pods, and the old
    /// slice draining removed it: every route got an empty 500 for ~75 s.
    #[test]
    fn slices_sharing_a_port_are_merged_not_replaced() {
        let store = make_store();
        let key = |port| ServiceKey { namespace: "apps".into(), name: "hub".into(), port };
        let addrs = |port| store.services.endpoints.get(&key(port)).map(|e| e.iter().map(|e| e.address.clone()).collect::<Vec<_>>());
        let old_ports = || vec![named_port(Some("http"), 8080), named_port(Some("mtls"), 8443)];
        let new_ports = vec![named_port(Some("http"), 8080), named_port(Some("mtls"), 8443), named_port(Some("gateway-tls"), 8444)];
        let old = |ready| make_endpoint_slice("hub-l5vxr", "apps", "hub", old_ports(), vec![if ready { make_ready_endpoint(vec!["10.0.0.1"]) } else { make_not_ready_endpoint(vec!["10.0.0.1"]) }]);
        let new = make_endpoint_slice("hub-684rp", "apps", "hub", new_ports, vec![make_ready_endpoint(vec!["10.0.0.2"])]);

        reconcile_endpointslice_inner(&old(true), &store).unwrap();
        reconcile_endpointslice_inner(&new, &store).unwrap();
        assert_eq!(addrs(8080), Some(vec!["10.0.0.1".into(), "10.0.0.2".into()]), "both slices' pods");
        assert_eq!(addrs(8444), Some(vec!["10.0.0.2".into()]), "a port only one slice has");

        reconcile_endpointslice_inner(&old(false), &store).unwrap();
        assert_eq!(addrs(8080), Some(vec!["10.0.0.2".into()]), "the old slice draining keeps the new pod");

        reconcile_endpointslice_inner(&old(true), &store).unwrap();
        assert!(forget(&store, "apps", "hub-l5vxr"), "the deleted slice was known");
        assert_eq!(addrs(8080), Some(vec!["10.0.0.2".into()]), "deleting the old slice drops only its pod");
        assert!(!forget(&store, "apps", "hub-l5vxr"), "a second delete is a no-op");

        assert!(forget(&store, "apps", "hub-684rp"));
        assert_eq!((addrs(8080), addrs(8444)), (None, None), "no slices, no endpoints");
        assert!(store.services.endpoint_slices.is_empty(), "no empty Service entry left behind");
    }

    fn make_ready_endpoint(addresses: Vec<&str>) -> Endpoint {
        Endpoint {
            addresses: addresses.into_iter().map(String::from).collect(),
            conditions: Some(EndpointConditions {
                ready: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn make_not_ready_endpoint(addresses: Vec<&str>) -> Endpoint {
        Endpoint {
            addresses: addresses.into_iter().map(String::from).collect(),
            conditions: Some(EndpointConditions {
                ready: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn an_unchanged_slice_does_not_wake_the_compiler() {
        let store = make_store();
        store.compiled.compiled_services.write().unwrap().insert(NamespacedName { namespace: "default".into(), name: "svc".into() });
        store.take_dirty();
        let slice = make_endpoint_slice(
            "svc-abc",
            "default",
            "svc",
            vec![EndpointPort { port: Some(8080), ..Default::default() }],
            vec![make_ready_endpoint(vec!["10.0.0.2"]), make_ready_endpoint(vec!["10.0.0.1"])],
        );
        reconcile_endpointslice_inner(&slice, &store).unwrap();
        assert!(store.take_dirty(), "first sight of the endpoints compiles");
        // The informer re-delivers the slice (resync, unrelated field change):
        // same ready set, no compile.
        reconcile_endpointslice_inner(&slice, &store).unwrap();
        assert!(!store.take_dirty());
        // Same addresses in another order are the same set.
        let reordered = make_endpoint_slice(
            "svc-abc",
            "default",
            "svc",
            vec![EndpointPort { port: Some(8080), ..Default::default() }],
            vec![make_ready_endpoint(vec!["10.0.0.1"]), make_ready_endpoint(vec!["10.0.0.2"])],
        );
        reconcile_endpointslice_inner(&reordered, &store).unwrap();
        assert!(!store.take_dirty());
        // One pod goes not-ready: that is a change.
        let one_down = make_endpoint_slice(
            "svc-abc",
            "default",
            "svc",
            vec![EndpointPort { port: Some(8080), ..Default::default() }],
            vec![make_ready_endpoint(vec!["10.0.0.1"]), make_not_ready_endpoint(vec!["10.0.0.2"])],
        );
        reconcile_endpointslice_inner(&one_down, &store).unwrap();
        assert!(store.take_dirty());
    }

    fn make_no_conditions_endpoint(addresses: Vec<&str>) -> Endpoint {
        Endpoint {
            addresses: addresses.into_iter().map(String::from).collect(),
            conditions: None,
            ..Default::default()
        }
    }

    #[test]
    fn test_ready_endpoints_populate_store() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "backend-svc-abc",
            "default",
            "backend-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![
                make_ready_endpoint(vec!["10.0.0.1"]),
                make_ready_endpoint(vec!["10.0.0.2"]),
            ],
        );

        let result = reconcile_endpointslice_inner(&eps, &store);
        assert!(result.is_ok());

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend-svc".to_string(),
            port: 8080,
        };
        let entry = store.services.endpoints.get(&key).expect("endpoints should be stored");
        assert_eq!(entry.len(), 2);
        assert_eq!(entry[0].address, "10.0.0.1");
        assert_eq!(entry[0].port, 8080);
        assert_eq!(entry[1].address, "10.0.0.2");
        assert_eq!(entry[1].port, 8080);
    }

    #[test]
    fn test_service_key_correct_for_port() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "backend-svc-abc",
            "default",
            "backend-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![make_ready_endpoint(vec!["10.0.0.1"])],
        );

        reconcile_endpointslice_inner(&eps, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend-svc".to_string(),
            port: 8080,
        };
        assert!(store.services.endpoints.get(&key).is_some());
    }

    #[test]
    fn test_multiple_ports_create_separate_entries() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "multi-port-svc-abc",
            "default",
            "multi-port-svc",
            vec![
                EndpointPort {
                    port: Some(8080),
                    name: Some("http".to_string()),
                    ..Default::default()
                },
                EndpointPort {
                    port: Some(9090),
                    name: Some("grpc".to_string()),
                    ..Default::default()
                },
            ],
            vec![make_ready_endpoint(vec!["10.0.0.1"])],
        );

        reconcile_endpointslice_inner(&eps, &store).unwrap();

        let key_http = ServiceKey {
            namespace: "default".to_string(),
            name: "multi-port-svc".to_string(),
            port: 8080,
        };
        let key_grpc = ServiceKey {
            namespace: "default".to_string(),
            name: "multi-port-svc".to_string(),
            port: 9090,
        };
        assert!(store.services.endpoints.get(&key_http).is_some());
        assert!(store.services.endpoints.get(&key_grpc).is_some());

        let http_eps = store.services.endpoints.get(&key_http).unwrap();
        assert_eq!(http_eps[0].port, 8080);

        let grpc_eps = store.services.endpoints.get(&key_grpc).unwrap();
        assert_eq!(grpc_eps[0].port, 9090);
    }

    #[test]
    fn test_no_ready_endpoints_removes_entry() {
        let store = make_store();

        // First, populate with a ready endpoint
        let eps_ready = make_endpoint_slice(
            "backend-svc-abc",
            "default",
            "backend-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![make_ready_endpoint(vec!["10.0.0.1"])],
        );
        reconcile_endpointslice_inner(&eps_ready, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend-svc".to_string(),
            port: 8080,
        };
        assert!(store.services.endpoints.get(&key).is_some());

        // Now reconcile with only not-ready endpoints
        let eps_not_ready = make_endpoint_slice(
            "backend-svc-abc",
            "default",
            "backend-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![make_not_ready_endpoint(vec!["10.0.0.1"])],
        );
        reconcile_endpointslice_inner(&eps_not_ready, &store).unwrap();

        assert!(
            store.services.endpoints.get(&key).is_none(),
            "entry should be removed when no ready endpoints"
        );
    }

    #[test]
    fn test_only_ready_endpoints_included() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "mixed-svc-abc",
            "default",
            "mixed-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![
                make_ready_endpoint(vec!["10.0.0.1"]),
                make_not_ready_endpoint(vec!["10.0.0.2"]),
                make_ready_endpoint(vec!["10.0.0.3"]),
            ],
        );

        reconcile_endpointslice_inner(&eps, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "mixed-svc".to_string(),
            port: 8080,
        };
        let entry = store.services.endpoints.get(&key).unwrap();
        assert_eq!(entry.len(), 2);
        let addrs: Vec<&str> = entry.iter().map(|e| e.address.as_str()).collect();
        assert!(addrs.contains(&"10.0.0.1"));
        assert!(addrs.contains(&"10.0.0.3"));
        assert!(!addrs.contains(&"10.0.0.2"));
    }

    #[test]
    fn test_conditions_absent_means_ready() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "no-cond-svc-abc",
            "default",
            "no-cond-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![make_no_conditions_endpoint(vec!["10.0.0.5"])],
        );

        reconcile_endpointslice_inner(&eps, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "no-cond-svc".to_string(),
            port: 8080,
        };
        let entry = store.services.endpoints.get(&key).expect("absent conditions = ready");
        assert_eq!(entry.len(), 1);
        assert_eq!(entry[0].address, "10.0.0.5");
    }

    #[test]
    fn test_no_service_label_skips() {
        let store = make_store();
        let eps = EndpointSlice {
            metadata: ObjectMeta {
                name: Some("orphan-slice".to_string()),
                namespace: Some("default".to_string()),
                labels: None, // no labels at all
                ..Default::default()
            },
            address_type: "IPv4".to_string(),
            ports: Some(vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }]),
            endpoints: Some(vec![make_ready_endpoint(vec!["10.0.0.1"])]),
        };

        let result = reconcile_endpointslice_inner(&eps, &store);
        assert!(result.is_ok());
        assert!(store.services.endpoints.is_empty(), "no service label = skip");
    }

    /// R-21: a pod change behind a Service the compiled config does not use
    /// writes the store but wakes no compile; behind a compiled backend, or
    /// while a compile is reading the store, it does. Deleting a slice too.
    #[test]
    fn endpoint_changes_wake_the_compiler_only_when_they_can_change_the_config() {
        let svc = NamespacedName { namespace: "default".into(), name: "svc".into() };
        let cases = [("unused Service", false, false, false), ("compiled backend", true, false, true), ("compile in flight", false, true, true)];
        for (case, compiled, compiling, wakes) in cases {
            let store = make_store();
            if compiled {
                store.compiled.compiled_services.write().unwrap().insert(svc.clone());
            }
            store.compiled.compiling.store(compiling, std::sync::atomic::Ordering::SeqCst);
            store.take_dirty();
            let eps = make_endpoint_slice("svc-1", "default", "svc", vec![named_port(Some("http"), 8080)], vec![make_ready_endpoint(vec!["10.0.0.1"])]);
            reconcile_endpointslice_inner(&eps, &store).unwrap();
            assert_eq!(store.services.endpoints.len(), 1, "{case}: endpoints always cached");
            assert_eq!(store.take_dirty(), wakes, "{case}: compile on add");
            forget(&store, "default", "svc-1");
            assert!(store.services.endpoints.is_empty(), "{case}: removed");
            assert_eq!(store.take_dirty(), wakes, "{case}: compile on delete");
        }
    }
}
