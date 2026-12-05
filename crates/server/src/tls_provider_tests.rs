//! Keep `ring` out of every TLS crate. With it gone from rustls's features,
//! `rustls::crypto::ring` does not even compile, so aws-lc-rs (installed by
//! `tunnel_protocol::tls`) is the only provider any TLS code can reach.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Package name → names of the packages it depends on, from Cargo.lock.
fn lock_graph() -> BTreeMap<String, BTreeSet<String>> {
    let lock = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock")).unwrap();
    let lock: toml::Value = toml::from_str(&lock).unwrap();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for package in lock["package"].as_array().unwrap() {
        let deps = graph.entry(package["name"].as_str().unwrap().into()).or_default();
        for dependency in package.get("dependencies").and_then(toml::Value::as_array).into_iter().flatten() {
            deps.insert(dependency.as_str().unwrap().split_whitespace().next().unwrap().into());
        }
    }
    graph
}

#[test]
fn lockfile_keeps_ring_out_of_tls() {
    let graph = lock_graph();
    // rustls-webpki is listed because of its weak `ring?/alloc` feature while
    // stun/turn keep ring in the graph; Cargo records such edges without
    // building them (`cargo tree -i ring` shows only stun and turn). ring
    // would reach webpki only through rustls's `ring` feature, which puts
    // ring into rustls's own entry and fails below.
    let ring_users: BTreeSet<&str> =
        graph.iter().filter(|(_, deps)| deps.contains("ring")).map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        ring_users,
        BTreeSet::from(["rustls-webpki", "stun", "turn"]),
        "only the STUN message integrity HMAC may use ring"
    );
    assert!(graph["rustls"].contains("aws-lc-rs"));
    for package in [
        "rustls",
        "tokio-rustls",
        "hyper-rustls",
        "tokio-tungstenite",
        "tungstenite",
        "reqwest",
        "lettre",
        "instant-acme",
        "rcgen",
        "tunnel-protocol",
        "tunnel-client",
    ] {
        let mut pending = vec![package];
        let mut seen = BTreeSet::new();
        while let Some(name) = pending.pop() {
            assert_ne!(name, "ring", "{package} depends on ring");
            if name != "rustls-webpki" && seen.insert(name) {
                pending.extend(
                    graph.get(name).unwrap_or_else(|| panic!("{name} is not in Cargo.lock")).iter().map(String::as_str),
                );
            }
        }
    }
}
