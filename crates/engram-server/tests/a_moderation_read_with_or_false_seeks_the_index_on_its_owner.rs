#![allow(clippy::disallowed_methods)]
//! The platform's moderation read, `... AND (s.userId = $viewerId OR false)`,
//! seeks the index on `userId` over TLS as the equality alone does (ledger
//! L-2169).
//!
//! On a loaded server the platform's Granite, Document and Spreadsheet
//! moderation reads took 4.3 s each against Neo4j's 2 to 4 ms: as one OR,
//! the conjunct named no equality, so the index on `userId` was not sought
//! and the label was scanned. The constant operand is now folded away before
//! an index is chosen, and the fold is counted on the metrics.
//!
//! A scan of the label reads it by its property columns, built for the
//! purpose; a seek of the index on `userId` builds that index and no column.
//! So the read's plan is seen in the graph's memory: before the fold, the
//! read built both columns it reads and one range index; now it builds no
//! column.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use engram_cypher::Value;
use engram_graph::counters::CONSTANT_BOOLEAN_OPERANDS_FOLDED;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

const DECKS: i64 = 3_000;
/// Owners: 301, so one owner's ten decks take every status in turn, seven of
/// them the three the read asks for.
const USERS: i64 = 301;

const READ: &str = "MATCH (s:Granite) WHERE s.cedarFrond IN ['quarantined', 'approved', 'rejected'] AND \
                    (s.userId = $viewerId OR false) RETURN s.cedarFrond AS status, s.k AS k ORDER BY k";

/// THE MODERATION READ SEEKS ITS OWNER'S INDEX. Over TLS to a server, the
/// platform's statement has its constant operand folded (counted), builds
/// no column to scan its label, and answers as the equality alone does.
#[test]
fn a_moderation_read_seeks_the_index_on_its_owner_over_tls() {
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
    c.run("CREATE INDEX granite_user IF NOT EXISTS FOR (s:Granite) ON (s.userId)")
        .expect("the platform's index on the owner");
    c.run(&format!(
        "UNWIND range(1, {DECKS}) AS i CREATE (:Granite {{k: i, userId: 'u' + toString(i % {USERS}), \
         cedarFrond: ['quarantined', 'approved', 'rejected', 'pending'][i % 4]}})"
    ))
    .expect("the decks");
    let before = g.memory_report();

    let mut params = BTreeMap::new();
    params.insert("viewerId".to_string(), Value::Str("u7".into()));
    let folded = CONSTANT_BOOLEAN_OPERANDS_FOLDED.load(Relaxed);
    let rows = c.query_with(READ, params.clone()).expect("the moderation read");
    let folded = CONSTANT_BOOLEAN_OPERANDS_FOLDED.load(Relaxed) - folded;
    let after = g.memory_report();
    let plain = c
        .query_with(&READ.replace("(s.userId = $viewerId OR false)", "s.userId = $viewerId"), params)
        .expect("the equality alone");
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));

    assert_eq!(
        (before.prop_columns, before.range_indexes),
        (0, 0),
        "the fixture: nothing had read the decks before the moderation read"
    );
    assert_eq!(rows.len(), 7, "the viewer's quarantined, approved and rejected decks: {rows:?}");
    assert_eq!(rows, plain, "the read answers as the equality alone does");
    assert_eq!(
        after.prop_columns, 0,
        "the moderation read built {} column(s) to scan every Granite: it did not seek the index on userId",
        after.prop_columns
    );
    assert!(after.range_indexes >= 1, "the moderation read built no index: it sought none");
    assert!(folded >= 1, "the read's `OR false` was not folded away");
}
