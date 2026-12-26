use std::hint::black_box;
use std::time::Instant;

use http::{HeaderMap, Method, Uri};
use qora_core::config::{HostList, MatchKind, RouteRules, RouteSpec};
use qora_core::middleware::MiddlewareRegistry;
use qora_core::route::{compile, CompileOptions, EntryPoint, Router};
use serde_json::json;

const HOST: &str = "router.example.test";
const PATH_COUNTS: [usize; 5] = [1, 10, 100, 1_000, 10_000];
const BATCH: usize = 20_000;
const REPEATS: usize = 7;

fn bench_lookup(router: &Router, requests: &[Uri]) -> f64 {
    let headers = HeaderMap::new();
    let start = Instant::now();
    for uri in requests {
        drop(black_box(router.resolve_request(
            black_box(Some(HOST)),
            black_box(uri),
            &Method::GET,
            &headers,
            EntryPoint::Http,
            None,
        )));
    }
    start.elapsed().as_secs_f64() * 1e9 / requests.len() as f64
}

fn wildcard_sample(count: usize, registry: &MiddlewareRegistry) -> serde_json::Value {
    let specs: Vec<_> = (0..count)
        .map(|i| RouteSpec {
            id: Some(format!("route-{i}")),
            host: HostList::One(format!("*.h{i:05}.test")),
            path: Some("/".into()),
            upstream: Some("http://127.0.0.1:9000".into()),
            ..Default::default()
        })
        .collect();
    let compiled = compile(&specs, registry, CompileOptions::default());
    assert_eq!(compiled.route_count, count);
    let hosts = |prefix| {
        (0..BATCH)
            .map(|step| format!("api.{prefix}{:05}.test", step * 7919 % count))
            .collect::<Vec<_>>()
    };
    let hits = hosts("h");
    let misses = hosts("x");
    let uri = Uri::from_static("/");
    let headers = HeaderMap::new();
    let lookup = |host: &str| {
        compiled.router.resolve_request(
            Some(host),
            &uri,
            &Method::GET,
            &headers,
            EntryPoint::Http,
            None,
        )
    };
    assert_eq!(&*lookup(&hits[0]).unwrap().id, "route-0");
    assert!(lookup(&misses[0]).is_none());
    let measure = |names: &[String]| {
        let start = Instant::now();
        for host in names {
            drop(black_box(lookup(black_box(host))));
        }
        start.elapsed().as_secs_f64() * 1e9 / names.len() as f64
    };
    let mut hit_ns = Vec::new();
    let mut miss_ns = Vec::new();
    for _ in 0..REPEATS {
        hit_ns.push(measure(&hits));
        miss_ns.push(measure(&misses));
    }
    json!({"hosts": count, "hit_ns": hit_ns, "miss_ns": miss_ns})
}

fn main() {
    let registry = MiddlewareRegistry::default();
    let mut samples = Vec::new();
    for (profile, kind, conditional) in [
        ("exact", MatchKind::Exact, false),
        ("prefix", MatchKind::Prefix, false),
        ("conditional", MatchKind::Exact, true),
    ] {
        let suffix = if kind == MatchKind::Prefix {
            "/item"
        } else {
            ""
        };
        for count in PATH_COUNTS {
            let specs: Vec<_> = (0..count)
                .map(|index| RouteSpec {
                    id: Some(format!("route-{index}")),
                    host: HostList::One(HOST.into()),
                    path: Some(format!("/p/{index:05}")),
                    match_kind: kind,
                    upstream: Some("http://127.0.0.1:9000".into()),
                    rules: conditional.then(|| RouteRules {
                        methods: vec!["GET".into()],
                        ..RouteRules::default()
                    }),
                    ..RouteSpec::default()
                })
                .collect();
            let compiled = compile(&specs, &registry, CompileOptions::default());
            assert!(compiled.errors.is_empty(), "{:?}", compiled.errors);
            assert_eq!(compiled.route_count, count);
            let router = compiled.router;

            let queries = |directory: &str| {
                (0..BATCH)
                    .map(|step| {
                        // The stride is coprime with each tested table size.
                        let index = (step * 7919) % count;
                        format!("/{directory}/{index:05}{suffix}")
                            .parse::<Uri>()
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            };
            let hits = queries("p");
            let misses = queries("none");
            let check = |uri: &Uri| {
                router.resolve_request(
                    Some(HOST),
                    uri,
                    &Method::GET,
                    &HeaderMap::new(),
                    EntryPoint::Http,
                    None,
                )
            };
            assert_eq!(check(&hits[0]).unwrap().id.as_ref(), "route-0");
            let last_index = ((count - 1) * 7919) % count;
            assert_eq!(
                check(&hits[count - 1]).unwrap().id.as_ref(),
                format!("route-{last_index}")
            );
            assert!(check(&misses[0]).is_none());

            bench_lookup(&router, &hits);
            bench_lookup(&router, &misses);
            let mut hit_ns = Vec::with_capacity(REPEATS);
            let mut miss_ns = Vec::with_capacity(REPEATS);
            let mut compile_ns = Vec::with_capacity(REPEATS);
            for _ in 0..REPEATS {
                hit_ns.push(bench_lookup(&router, &hits));
                miss_ns.push(bench_lookup(&router, &misses));
            }
            for _ in 0..REPEATS {
                let start = Instant::now();
                let snapshot = compile(&specs, &registry, CompileOptions::default());
                compile_ns.push(start.elapsed().as_nanos());
                assert_eq!(snapshot.route_count, count);
            }
            samples.push(json!({
                "profile": profile, "paths": count, "hit_ns": hit_ns, "miss_ns": miss_ns,
                "compile_ns": compile_ns,
            }));
        }
    }
    let wildcard_hosts = PATH_COUNTS.map(|count| wildcard_sample(count, &registry));
    let data = json!({
        "calls_per_sample": BATCH, "repetitions": REPEATS, "samples": samples,
        "wildcard_hosts": wildcard_hosts,
    });
    println!("{}", serde_json::to_string_pretty(&data).unwrap());
}
