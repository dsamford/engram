#![allow(clippy::disallowed_methods)]
//! `[limits] dropped_databases_purge_minutes`, on a server that acts on it: on
//! a store that is not encrypted the rows of a dropped database wait for the
//! next purge as long as the file says, and no longer. A minute is the least
//! it can say, and the test takes that long; unset, it would be an hour.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_authz::AUTHZ_NS;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::counters::DATABASES_AWAITING_PURGE;
use engram_server::databases::{Databases, NewDatabase};
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{NamespaceRegistry, NamespaceRole, Store};
use engram_test_tls::pki;

/// A store with the databases `harbor` and `quarry` of namespace 1 of realm
/// 1, a node in each, made before a server opens it.
fn store_with_two() -> Store {
    let store = Store::new();
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    let list = Databases::default();
    for (name, fill) in [("harbor", 3), ("quarry", 5)] {
        let new = NewDatabase {
            realm: Realm(1),
            home: Namespace(1),
            name,
            now_ms: 1_000,
        };
        let made = list.make(&store, &registry, &cap, new, &mut |b| {
            b.fill(fill);
            Ok(())
        });
        let number = made.unwrap_or_else(|e| panic!("{name}: {e:?}")).number;
        Graph::new(store.clone(), Realm(1), number)
            .create_node(&["Crate".to_string()], &BTreeMap::new())
            .expect("a node");
    }
    store
}

#[test]
fn the_next_purge_comes_when_the_file_says() {
    engram_bolt::server::serve_databases_for_test(true);
    let text = format!("{}\n[limits]\ndropped_databases_purge_minutes = 1\n", pki().unauthenticated_config());
    let cfg = ServerConfig {
        security: Some(Arc::new(SecurityConfig::parse(&text).expect("the configuration parses"))),
        ..ServerConfig::default()
    };
    let store = store_with_two();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(1), Namespace(1)), cfg);
    });
    let mut c = engram_test_tls::connect(addr).expect("a session");
    let waiting = || DATABASES_AWAITING_PURGE.load(Ordering::Relaxed);

    c.query("DROP DATABASE harbor").expect("the first drop");
    // Counted until its purge is done, which is asked at once and well within the minute.
    let since = Instant::now();
    while waiting() > 0 {
        assert!(since.elapsed() < Duration::from_secs(30), "the first drop waits, with no purge before it");
        std::thread::sleep(Duration::from_millis(50));
    }
    c.query("DROP DATABASE quarry").expect("the second drop");
    assert_eq!(waiting(), 1, "the control: the second waits for the next purge");
    let since = Instant::now();
    while waiting() > 0 {
        assert!(since.elapsed() < Duration::from_secs(150), "a dropped database waits longer for a purge than the file says");
        std::thread::sleep(Duration::from_millis(250));
    }
}
