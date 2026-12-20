//! Matching a request on an indexed host allocates nothing. Its own test
//! binary, because it counts allocations with a global allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use hashbrown::HashMap;
use portus_dataplane_core::config_receiver::build_listener_buckets_from_proto;
use portus_types::{PathRule, RouteConfig};

struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[test]
fn matching_on_an_indexed_host_allocates_nothing() {
    let paths = (0..64)
        .flat_map(|i| {
            [
                PathRule { path: format!("/svc{i:02}"), match_type: "Prefix".into() },
                PathRule { path: format!("^/re{i:02}/[0-9]+$"), match_type: "RegularExpression".into() },
            ]
        })
        .chain([PathRule { path: "/svc".into(), match_type: "Prefix".into() }])
        .collect();
    let route = RouteConfig { host: "alloc.test".into(), paths, service_name: "app".into(), port: 80, ..Default::default() };
    let (_, mut any_port) = build_listener_buckets_from_proto(&[route], &HashMap::new(), &[], &HashMap::new(), &HashMap::new());
    let host = any_port.remove(0).exact.remove("alloc.test").expect("the host's routes");
    let headers = http::HeaderMap::new();
    for path in ["/svc07/items", "/re07/42", "/svc/x", "/nothing"] {
        host.match_request(path, "GET", &headers, None); // warm the regex caches
        let before = ALLOCATIONS.with(Cell::get);
        let hit = host.match_request(path, "GET", &headers, None).is_some();
        let after = ALLOCATIONS.with(Cell::get);
        assert_eq!(hit, path != "/nothing", "{path}");
        assert_eq!(after - before, 0, "matching {path} allocated");
    }
}
