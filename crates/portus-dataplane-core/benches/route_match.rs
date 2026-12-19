//! Matching one request on a host with 10, 1,000 and 10,000 prefix (or
//! regex) rules, built as the config receiver builds them. The request
//! matches the shortest rule, which sorts last: the worst case for a scan.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use hashbrown::HashMap;
use portus_dataplane_core::config_receiver::build_listener_buckets_from_proto;
use portus_types::{PathRule, RouteConfig};

fn host_with(rules: usize, match_type: &str) -> portus_dataplane_core::router::HostRoutes {
    let paths = (0..rules)
        .map(|i| {
            // Rule 0 is the shortest; every other rule is a longer path the request does not take.
            let path = if i == 0 { "/svc".to_string() } else { format!("/svc{i:05}/api/v1") };
            let path = if match_type == "RegularExpression" { format!("^{path}(/.*)?$") } else { path };
            PathRule { path, match_type: match_type.into() }
        })
        .collect();
    let route = RouteConfig { host: "bench.test".into(), paths, service_name: "app".into(), port: 80, ..Default::default() };
    let (_, mut any_port) = build_listener_buckets_from_proto(&[route], &HashMap::new(), &[], &HashMap::new(), &HashMap::new());
    any_port.remove(0).exact.remove("bench.test").expect("the host's routes")
}

fn match_one(c: &mut Criterion) {
    let headers = http::HeaderMap::new();
    for match_type in ["Prefix", "RegularExpression"] {
        let mut group = c.benchmark_group(format!("match_{match_type}"));
        for rules in [10, 1_000, 10_000] {
            let host = host_with(rules, match_type);
            assert_eq!(host.match_request("/svc/items/42", "GET", &headers, None).map(|r| r.path.as_ref().len()), Some(if match_type == "Prefix" { 4 } else { 12 }));
            group.bench_with_input(BenchmarkId::from_parameter(rules), &host, |b, host| {
                b.iter(|| host.match_request(black_box("/svc/items/42"), "GET", &headers, None).is_some())
            });
        }
        group.finish();
    }
}

criterion_group!(benches, match_one);
criterion_main!(benches);
