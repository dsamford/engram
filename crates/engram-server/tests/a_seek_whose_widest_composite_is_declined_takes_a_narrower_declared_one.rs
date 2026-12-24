#![allow(clippy::disallowed_methods)]
//! A seek whose widest declared composite cannot be served takes a narrower
//! declared composite on a prefix of its keys before anything else (ledger
//! L-2163).
//!
//! The platform's Poller polls `MATCH (c:Gorse {orgId:
//! $orgId, repoId: $repoId, branch: $branch}) RETURN
//! c.cinderSeason AS rev` about 1,200 times a second, and
//! declares `CREATE INDEX gorse_repo IF NOT EXISTS FOR (c:
//! Gorse) ON (c.orgId, c.repoId)` beside the composite on all
//! three keys. On a loaded server (build 1034) the three-key composite's
//! derivation was declined, and each statement took the per-key path beside
//! the declared composite on `(orgId, repoId)`, which answers the exact
//! population of the two keys in one probe.
//!
//! Here both composites are declared, the two-key one is built, and the
//! graph's share of the index memory leaves no room for the three-key one:
//! the platform's statement, over TLS to a server configured as production's
//! is, is served by the two-key composite, counted, and answers as before.

use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

/// The cursors: ten organisations, a thousand repositories, a branch each.
const CURSORS: i64 = 20_000;

/// A SEEK WHOSE WIDEST COMPOSITE IS DECLINED TAKES THE NARROWER ONE. With
/// the three-key composite's derivation past its graph's share, the
/// poller's statement is served by the declared composite on `(orgId,
/// repoId)`, the rest of its keys re-verified, counted on the metrics, and
/// its answer is the one a scan gives.
#[test]
fn the_pollers_poll_is_served_by_the_declared_two_key_composite_when_the_three_key_one_is_declined() {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 2,
        warm_caches: false,
        ..ServerConfig::default()
    };
    let host = Host::start(
        move || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let g = host
        .graphs()
        .into_iter()
        .find(|g| g.coordinate() == (Realm(1), Namespace(1)))
        .expect("the served graph");
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.run("CREATE INDEX gorse_repo IF NOT EXISTS FOR (c:Gorse) ON (c.orgId, c.repoId)")
        .expect("the platform's declared composite");
    c.run("CREATE INDEX gorse_key IF NOT EXISTS FOR (c:Gorse) ON (c.orgId, c.repoId, c.branch)")
        .expect("the composite on all three keys");
    c.run(&format!(
        "UNWIND range(1, {CURSORS}) AS i CREATE (:Gorse {{orgId: 'org' + toString(i % 10), repoId: 'repo' + \
         toString(i % 1000), branch: 'b' + toString(i), cinderSeason: 'rev' + toString(i)}})"
    ))
    .expect("the cursors");
    // The two-key composite, derived by a seek on its keys.
    assert_eq!(
        c.run("MATCH (c:Gorse {orgId: 'org7', repoId: 'repo7'}) RETURN c.branch").expect("a two-key seek"),
        20,
        "the fixture: twenty cursors of one repository"
    );
    let held = g.memory_report().range_index_bytes;
    assert!(held > 0, "the fixture: the two-key composite and its components are built");
    // No room left in the graph's share for the three-key composite's
    // derivation, or its branch component.
    g.set_derived_index_budget(held + (256 << 10));

    let served = engram_graph::counters::SEEKS_SERVED_BY_A_NARROWER_COMPOSITE.load(Relaxed);
    let mut params = std::collections::BTreeMap::new();
    params.insert("orgId".to_string(), Value::Str("org7".into()));
    params.insert("repoId".to_string(), Value::Str("repo7".into()));
    params.insert("branch".to_string(), Value::Str("b7".into()));
    let poll = "MATCH (c:Gorse {orgId: $orgId, repoId: $repoId, branch: $branch}) RETURN \
                c.cinderSeason AS rev";
    let rows = c.query_with(poll, params).expect("the poller's poll");
    let served = engram_graph::counters::SEEKS_SERVED_BY_A_NARROWER_COMPOSITE.load(Relaxed) - served;
    let three_key_held = g.memory_report().range_index_bytes > held + (256 << 10);
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));

    assert!(!three_key_held, "the fixture: the three-key composite was built within the share");
    assert_eq!(rows.len(), 1, "the poll's answer: one cursor, {rows:?}");
    assert!(format!("{:?}", rows[0]).contains("rev7"), "the poll's answer: {rows:?}");
    assert!(
        served >= 1,
        "the poller's poll, its three-key composite declined, was not served by the declared composite on \
         (orgId, repoId): it took the per-key path"
    );
}
