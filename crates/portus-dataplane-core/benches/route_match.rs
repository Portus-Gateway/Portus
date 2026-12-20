//! Matching one request on a host with 4 to 10,000 prefix or regex rules,
//! built as the config receiver builds them. The request matches the
//! shortest rule, which sorts last: the worst case for a scan. Regexes
//! anchored with `^` are indexed; unanchored ones are matched in order.
//! `slashes` is a 64 KiB path of `/`, a segment boundary at every byte.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use hashbrown::HashMap;
use portus_dataplane_core::config_receiver::build_listener_buckets_from_proto;
use portus_types::{PathRule, RouteConfig};

const SIZES: [usize; 7] = [4, 8, 16, 32, 64, 1_000, 10_000];

fn host_with(rules: usize, kind: &str) -> portus_dataplane_core::router::HostRoutes {
    let paths = (0..rules)
        .map(|i| {
            // Rule 0 is the shortest; every other rule is a longer path the request does not take.
            let path = if i == 0 { "/svc".to_string() } else { format!("/svc{i:05}/api/v1") };
            match kind {
                "Prefix" => PathRule { path, match_type: "Prefix".into() },
                "Regex" => PathRule { path: format!("^{path}(/.*)?$"), match_type: "RegularExpression".into() },
                _ => PathRule { path: format!("{path}(/.*)?$"), match_type: "RegularExpression".into() },
            }
        })
        .collect();
    let route = RouteConfig { host: "bench.test".into(), paths, service_name: "app".into(), port: 80, ..Default::default() };
    let (_, mut any_port) = build_listener_buckets_from_proto(&[route], &HashMap::new(), &[], &HashMap::new(), &HashMap::new());
    any_port.remove(0).exact.remove("bench.test").expect("the host's routes")
}

fn match_one(c: &mut Criterion) {
    let headers = http::HeaderMap::new();
    for kind in ["Prefix", "Regex", "UnanchoredRegex"] {
        let mut group = c.benchmark_group(format!("match_{kind}"));
        for rules in SIZES {
            if kind == "UnanchoredRegex" && rules > 1_000 {
                continue; // a scan of 10,000 regexes: on record at 1,000
            }
            let host = host_with(rules, kind);
            assert!(host.match_request("/svc/items/42", "GET", &headers, None).is_some());
            group.bench_with_input(BenchmarkId::from_parameter(rules), &host, |b, host| {
                b.iter(|| host.match_request(black_box("/svc/items/42"), "GET", &headers, None).is_some())
            });
        }
        group.finish();
    }
    let slashes = "/".repeat(64 * 1024);
    let mut group = c.benchmark_group("slashes_Prefix");
    for rules in [16, 10_000] {
        let host = host_with(rules, "Prefix");
        assert!(host.match_request(&slashes, "GET", &headers, None).is_none());
        group.bench_with_input(BenchmarkId::from_parameter(rules), &host, |b, host| {
            b.iter(|| host.match_request(black_box(&slashes), "GET", &headers, None).is_some())
        });
    }
    group.finish();
}

criterion_group!(benches, match_one);
criterion_main!(benches);
