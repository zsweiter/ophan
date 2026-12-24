//! Deterministic micro-benchmark used to compare router changes.
//!
//! Run in release mode:
//!   cargo run --release -p ophan-router --example perf_validation

use std::hint::black_box;
use std::time::{Duration, Instant};

use ophan_net::http::{HttpMethod, HttpMethodSet};
use ophan_router::Router;

fn measure(mut f: impl FnMut() -> usize, ops_per_run: usize) -> f64 {
    // Warm up.
    black_box(f());

    let mut best = Duration::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        let checksum = f();
        let elapsed = start.elapsed();
        black_box(checksum);
        best = best.min(elapsed);
    }

    best.as_nanos() as f64 / ops_per_run as f64
}

fn report(name: &str, ns_per_op: f64) {
    println!("{name:40} {ns_per_op:12.2} ns/op");
}

fn main() {
    // Static routes: 10k exact routes, iterate all of them.
    let mut router = Router::<u32>::new();
    for i in 0..10_000 {
        router.add_route(&format!("/route/{i}"), HttpMethodSet::all(), vec![], i).unwrap();
    }
    let paths: Vec<String> = (0..10_000).map(|i| format!("/route/{i}")).collect();

    report(
        "match_static_10k_hit_no_catchall",
        measure(
            || {
                let mut sum = 0u64;
                for path in &paths {
                    let m = router.match_route(None, &http::Method::GET, path).unwrap();
                    sum += *m.value as u64;
                }
                sum as usize
            },
            paths.len(),
        ),
    );

    let mut router_catch = Router::<u32>::new();
    for i in 0..10_000 {
        router_catch.add_route(&format!("/route/{i}"), HttpMethodSet::all(), vec![], i).unwrap();
    }
    router_catch.add_route("/*", HttpMethodSet::all(), vec![], 9_999_999).unwrap();

    report(
        "match_static_10k_hit_with_catchall",
        measure(
            || {
                let mut sum = 0u64;
                for path in &paths {
                    let m = router_catch.match_route(None, &http::Method::GET, path).unwrap();
                    sum += *m.value as u64;
                }
                sum as usize
            },
            paths.len(),
        ),
    );

    report(
        "match_static_10k_miss_no_catchall",
        measure(
            || {
                let mut hits = 0usize;
                for _ in 0..10_000 {
                    hits += router.match_route(None, &http::Method::GET, "/nonexistent/path").is_ok() as usize;
                }
                hits
            },
            10_000,
        ),
    );

    let mut param_router = Router::<u32>::new();
    for i in 0..1_000 {
        param_router.add_route(&format!("/users/{i}/posts/{i}"), HttpMethodSet::all(), vec![], i).unwrap();
    }
    param_router.add_route("/users/:uid/posts/:pid", HttpMethodSet::all(), vec![], 999).unwrap();

    report(
        "match_param_2_params",
        measure(
            || {
                let mut sum = 0usize;
                for _ in 0..10_000 {
                    let m = param_router.match_route(None, &http::Method::GET, "/users/42/posts/99").unwrap();
                    sum += *m.value as usize;
                    sum += m.params.get("uid").map_or(0, str::len);
                    sum += m.params.get("pid").map_or(0, str::len);
                }
                sum
            },
            10_000,
        ),
    );

    let mut five_params = Router::<u32>::new();
    five_params.add_route("/{a}/{b}/{c}/{d}/{e}", HttpMethodSet::all(), vec![], 1).unwrap();

    report(
        "match_param_5_params",
        measure(
            || {
                let mut sum = 0usize;
                for _ in 0..10_000 {
                    let m = five_params.match_route(None, &http::Method::GET, "/p1/p2/p3/p4/p5").unwrap();
                    sum += *m.value as usize;
                    sum += m.params.get("a").map_or(0, str::len);
                    sum += m.params.get("e").map_or(0, str::len);
                }
                sum
            },
            10_000,
        ),
    );

    let mut host_default = Router::<u32>::new();
    for i in 0..10_000 {
        host_default.add_route(&format!("/route/{i}"), HttpMethodSet::all(), vec![], i).unwrap();
    }

    report(
        "match_host_some_default_only",
        measure(
            || {
                let mut sum = 0u64;
                for path in &paths {
                    let m = host_default.match_route(Some("host4242.example.com"), &http::Method::GET, path).unwrap();
                    sum += *m.value as u64;
                }
                sum as usize
            },
            paths.len(),
        ),
    );

    let mut host_router = Router::<u32>::new();
    let mut host_names = Vec::with_capacity(5_000);
    for i in 0..5_000 {
        let host = format!("host{i}.example.com");
        host_router.add_route("/", HttpMethodSet::all(), vec![&host], i).unwrap();
        host_names.push(host);
    }
    host_router.add_route("/", HttpMethodSet::all(), vec!["*.wild.com"], 999).unwrap();

    report(
        "match_host_exact_5k",
        measure(
            || {
                let mut sum = 0usize;
                for _ in 0..10_000 {
                    let m = host_router.match_route(Some("host4242.example.com"), &http::Method::GET, "/").unwrap();
                    sum += *m.value as usize;
                }
                sum
            },
            10_000,
        ),
    );

    report(
        "match_host_wildcard",
        measure(
            || {
                let mut sum = 0usize;
                for _ in 0..10_000 {
                    let m = host_router.match_route(Some("foo.wild.com"), &http::Method::GET, "/").unwrap();
                    sum += *m.value as usize;
                }
                sum
            },
            10_000,
        ),
    );

    report(
        "insert_10k_static",
        measure(
            || {
                let mut r = Router::<u32>::new();
                for (i, path) in paths.iter().enumerate() {
                    r.add_route(path, HttpMethodSet::all(), vec![], i as u32).unwrap();
                }
                *r.match_route(None, &http::Method::GET, "/route/9999").unwrap().value as usize
            },
            10_000,
        ),
    );

    let short_paths: Vec<String> = (0..1_000).map(|i| format!("/route/{i}")).collect();

    report(
        "insert_2_methods_same_path_1k",
        measure(
            || {
                let mut r = Router::<u32>::new();
                for (i, path) in short_paths.iter().enumerate() {
                    r.add_route(path, HttpMethodSet::new(HttpMethod::GET), vec![], i as u32).unwrap();
                    r.add_route(path, HttpMethodSet::new(HttpMethod::POST), vec![], i as u32).unwrap();
                }
                *r.match_route(None, &http::Method::GET, "/route/999").unwrap().value as usize
            },
            2_000,
        ),
    );
}
