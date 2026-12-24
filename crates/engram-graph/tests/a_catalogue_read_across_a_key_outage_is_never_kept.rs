#![allow(clippy::disallowed_methods)]
//! A catalogue read across a key outage is never kept (remediation plan
//! NEW-1, and M26's "transient error, never panic").
//!
//! A value that does not open — its key evicted and its custodian not
//! answering — no longer panics the statement reading it: the read answers
//! none, the refusal is latched in the statement's key view, and the
//! statement fails with it. A read that answers none is a read that answers
//! "absent". So anything a graph keeps for the next statement, built from
//! reads under a view that refused one, holds rows as missing that are not:
//! and a constraint list kept that way enforces nothing once the custodian is
//! back. Each catalogue a graph keeps must be built again from the store after
//! the outage, not served from what the refused statement saw.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));

/// A store sealed at rest, its key ring, and the key table the ring's
/// custodian answers from — which a test can take offline.
struct Sealed {
    ring: Arc<KeyRing>,
    table: Arc<MemoryKeyTable>,
    store: Store,
    dir: PathBuf,
}

impl Sealed {
    fn new(tag: &str) -> Sealed {
        let rng = Arc::new(SystemKeyRng::new());
        let table = Arc::new(MemoryKeyTable::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            table.clone(),
            rng,
            KeyRingConfig::default(),
        ));
        let dir = std::env::temp_dir().join(format!("engram-catalogue-outage-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
        Sealed { ring, table, store, dir }
    }

    /// Everything written so far to disk, sealed at rest in blocks, and a
    /// graph opened afresh over it: nothing of the rows is held above the
    /// store, so each is opened with the realm's key when it is read.
    fn paged(&self) -> Graph {
        self.store.into_paged(&self.dir, 64 << 10).expect("into paged");
        Graph::new(self.store.clone(), MINE.0, MINE.1)
    }

    /// The realm's key leaves the ring, and its custodian stops answering.
    fn outage(&self) {
        self.ring.evict(MINE.0);
        self.table.set_offline(true);
    }

    /// The custodian answers again.
    fn restored(&self) {
        self.table.set_offline(false);
    }
}

impl Drop for Sealed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// The refusal a statement fails with when a value it reads does not open.
const UNOPENED: &str = "was not opened";

#[test]
fn a_constraint_is_still_enforced_after_a_key_outage_ends() {
    let s = Sealed::new("constraint");
    let writer = Graph::new(s.store.clone(), MINE.0, MINE.1);
    ok(&writer, "CREATE CONSTRAINT person_email FOR (n:Person) REQUIRE n.email IS UNIQUE");
    ok(&writer, "CREATE (:Person {email: 'a'})");
    let g = s.paged();
    // The graph serves for a while with its key resident: ids are reserved in
    // memory, and a later constraint DDL leaves the constraint list to be read
    // again by the next constrained write.
    ok(&g, "CREATE (:Other {k: 1})");
    ok(&g, "CREATE CONSTRAINT other_k FOR (n:Other) REQUIRE n.k IS UNIQUE");

    s.outage();
    match run(&g, "CREATE (:Person {email: 'a'})") {
        Err(e) => assert!(e.contains(UNOPENED), "refused, but not as a value that did not open: {e}"),
        Ok(rows) => panic!("a write enforced against constraints it could not read was answered: {rows:?}"),
    }

    // The custodian is back: the same write meets the constraint it always
    // had, not the list the refused statement was shown.
    s.restored();
    match run(&g, "CREATE (:Person {email: 'a'})") {
        Err(e) => assert!(e.contains("constraint violation"), "refused, but not by the constraint: {e}"),
        Ok(_) => panic!(
            "a duplicate `email` committed after the outage: the constraint list a refused read left \
             behind was served, and it enforced nothing"
        ),
    }
    assert_eq!(
        ok(&g, "MATCH (p:Person {email: 'a'}) RETURN count(p)"),
        vec![vec![Value::Int(1)]],
        "one Person holds `a`"
    );
}

#[test]
fn the_index_catalogues_are_not_left_empty_by_a_key_outage() {
    let s = Sealed::new("indexes");
    let writer = Graph::new(s.store.clone(), MINE.0, MINE.1);
    ok(&writer, "CREATE INDEX person_email FOR (n:Person) ON (n.email)");
    ok(&writer, "CREATE TRIGRAM INDEX person_name FOR (n:Person) ON (n.name)");
    ok(&writer, "CREATE (:Person {email: 'a', name: 'alpha'})");
    let g = s.paged();

    // The custodian is down when the graph is first used: its boot warm pass
    // and a statement's planning both read the index catalogue, and every
    // read of it is refused.
    s.outage();
    let _ = g.warm();
    match run(&g, "MATCH (p:Person {email: 'a'}) WHERE p.name CONTAINS 'lph' RETURN p.name") {
        Err(e) => assert!(e.contains(UNOPENED), "refused, but not as a value that did not open: {e}"),
        Ok(rows) => panic!("a read whose values did not open was answered: {rows:?}"),
    }

    s.restored();
    assert_eq!(
        g.declared_index_props(),
        vec!["email".to_string()],
        "the declared range indexes, after the outage, are the catalogue's, not the refused reads' none"
    );
    let range = engram_graph::counters::WARM_INDEXES_BUILT.load(Ordering::Relaxed);
    let trigram = engram_graph::counters::WARM_TRIGRAM_INDEXES.load(Ordering::Relaxed);
    let _ = g.warm();
    assert!(
        engram_graph::counters::WARM_INDEXES_BUILT.load(Ordering::Relaxed) > range,
        "the warm pass after the outage built no declared range index"
    );
    assert!(
        engram_graph::counters::WARM_TRIGRAM_INDEXES.load(Ordering::Relaxed) > trigram,
        "the warm pass after the outage built no declared trigram index: the trigram catalogue a \
         refused read left empty was served"
    );
    assert_eq!(
        ok(&g, "MATCH (p:Person {email: 'a'}) WHERE p.name CONTAINS 'lph' RETURN p.name"),
        vec![vec![Value::Str("alpha".into())]]
    );
}
