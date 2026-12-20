use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use std::hint::black_box;

use portus_controller::compiler::compile_config;
use portus_controller::store::*;
use portus_dataplane_core::config_receiver::build_listener_buckets_from_proto;
use portus_dataplane_core::plan::{lookup_routes, RouteLookup};
use portus_dataplane_core::router::{PathRoute, ProxySnapshot};
use portus_types::*;

// ---------------------------------------------------------------------------
// Helpers (mirror conformance_tests.rs)
// ---------------------------------------------------------------------------

fn empty_store() -> ConfigStore {
    ConfigStore::new()
}

fn setup_gateway_with_hostname(
    store: &ConfigStore,
    ns: &str,
    name: &str,
    hostname: &str,
) -> ParentRefState {
    let key = NamespacedName {
        namespace: ns.to_string(),
        name: name.to_string(),
    };
    store.gw.gateways.insert(
        key,
        GatewayState {
            name: name.to_string(),
            namespace: ns.to_string(),
            listeners: vec![ListenerState {
                filters: Vec::new(),
                name: "http".to_string(),
                port: 80,
                protocol: "HTTP".to_string(),
                hostname: Some(hostname.to_string()),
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
        gateway_namespace: ns.to_string(),
        gateway_name: name.to_string(),
        section_name: None,
        port: None,
        accepted: true,
        resolved_refs: true,
        reject_reason: None,
    }
}

fn add_endpoints(store: &ConfigStore, ns: &str, svc: &str, port: u16, addrs: &[&str]) {
    let key = ServiceKey {
        namespace: ns.to_string(),
        name: svc.to_string(),
        port,
    };
    store.services.endpoints.insert(
        key,
        addrs
            .iter()
            .map(|a| BackendEndpoint {
                address: a.to_string(),
                port: port as u32,
            })
            .collect(),
    );
}

fn add_http_route(
    store: &ConfigStore,
    ns: &str,
    name: &str,
    hostnames: Vec<&str>,
    parent: &ParentRefState,
    rules: Vec<HTTPRouteRuleState>,
) {
    let key = NamespacedName {
        namespace: ns.to_string(),
        name: name.to_string(),
    };
    store.routes.http.insert(
        key,
        HTTPRouteState {
            namespace: ns.to_string(),
            hostnames: hostnames.into_iter().map(|s| s.to_string()).collect(),
            parent_refs: vec![parent.clone()],
            rules,
            generation: 1,
            creation_timestamp: None,
        },
    );
}

fn make_rule(path: &str, match_type: &str, svc: &str, port: u16) -> HTTPRouteRuleState {
    HTTPRouteRuleState {
        matches: vec![HTTPRouteMatchState {
            path: Some((path.to_string(), match_type.to_string())),
            headers: vec![],
            method: None,
            query_params: vec![],
        }],
        filters: vec![],
        backend_refs: vec![BackendRefState {
            namespace: "default".to_string(),
            name: svc.to_string(),
            port,
            weight: 1,
            filters: vec![],
        }],
        request_timeout_ms: None,
        backend_request_timeout_ms: None,
        retry: None,
    }
}

// ---------------------------------------------------------------------------
// The dataplane's router
// ---------------------------------------------------------------------------

fn snapshot(config: &CompiledConfig) -> ProxySnapshot {
    let (listeners_by_port, any_port_listeners) =
        build_listener_buckets_from_proto(&config.routes, &Default::default(), &[], &Default::default(), &Default::default());
    ProxySnapshot { listeners_by_port, any_port_listeners, ..Default::default() }
}

/// The route a plain-HTTP GET on port 80 matches, as the planner finds it.
fn route<'a>(snap: &'a ProxySnapshot, host: &str, path: &str, headers: &http::HeaderMap) -> Option<&'a PathRoute> {
    match lookup_routes(snap, host, 80, false, None) {
        RouteLookup::Found { host_routes: Some(hr), .. } => hr.match_request(path, "GET", headers, None),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Store population helpers for different scale levels
// ---------------------------------------------------------------------------

/// Create a store with N routes across M hosts.
fn populate_store(num_hosts: usize, routes_per_host: usize) -> (ConfigStore, Vec<String>) {
    let store = empty_store();
    let mut hosts = Vec::new();

    for h in 0..num_hosts {
        let hostname = format!("host-{}.example.com", h);
        let parent = setup_gateway_with_hostname(&store, "default", &format!("gw-{}", h), &hostname);

        for r in 0..routes_per_host {
            let path = format!("/api/v1/resource-{}/items", r);
            let svc = format!("svc-{}-{}", h, r);
            add_endpoints(&store, "default", &svc, 8080, &["10.0.0.1", "10.0.0.2"]);
            add_http_route(
                &store,
                "default",
                &format!("route-{}-{}", h, r),
                vec![&hostname],
                &parent,
                vec![make_rule(&path, "Prefix", &svc, 8080)],
            );
        }
        hosts.push(hostname);
    }
    (store, hosts)
}

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

fn bench_compile_config(c: &mut Criterion) {
    let mut group = c.benchmark_group("compile_config");

    for &(hosts, routes) in &[(1, 10), (10, 10), (10, 100), (50, 100)] {
        let (store, _) = populate_store(hosts, routes);
        let total = hosts * routes;
        group.bench_with_input(
            BenchmarkId::new("routes", total),
            &store,
            |b, store| {
                b.iter(|| {
                    black_box(compile_config(store));
                });
            },
        );
    }
    group.finish();
}

fn bench_match_request(c: &mut Criterion) {
    let mut group = c.benchmark_group("match_request");
    let headers = http::HeaderMap::new();

    for &(hosts, routes) in &[(1, 10), (10, 10), (10, 100), (50, 100)] {
        let (store, host_list) = populate_store(hosts, routes);
        let snap = snapshot(&compile_config(&store));
        let total = hosts * routes;

        let host = &host_list[0];
        let mid = routes / 2;
        let path = format!("/api/v1/resource-{}/items/123", mid);
        assert!(route(&snap, host, &path, &headers).is_some(), "the benchmarked request matches");

        group.bench_with_input(
            BenchmarkId::new("routes", total),
            &(&snap, host.as_str(), path.as_str()),
            |b, &(snap, host, path)| {
                b.iter(|| {
                    black_box(route(snap, host, path, &headers));
                });
            },
        );
    }
    group.finish();
}

fn bench_build_listener_buckets(c: &mut Criterion) {
    let mut group = c.benchmark_group("build_listener_buckets");

    for &(hosts, routes) in &[(1, 10), (10, 10), (10, 100), (50, 100)] {
        let (store, _) = populate_store(hosts, routes);
        let config = compile_config(&store);
        let total = hosts * routes;

        group.bench_with_input(
            BenchmarkId::new("routes", total),
            &config,
            |b, config| {
                b.iter(|| {
                    black_box(snapshot(config));
                });
            },
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_compile_config,
    bench_match_request,
    bench_build_listener_buckets,
);
criterion_main!(benches);
