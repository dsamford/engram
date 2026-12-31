#![allow(clippy::disallowed_methods)]
//! A `CREATE CONSTRAINT` declares the constraint in a transaction of its own
//! and then backfills its markers over the label's population, batch by
//! batch, which on a large label runs long. The schema fence orders a
//! declaration's look for an encrypted property with an `ENCRYPT`'s install,
//! and a `DROP INDEX`'s check of a definition with its delete; the
//! constraint held it for its whole call, backfill included, so a
//! `CREATE INDEX` or `DROP INDEX` on the same graph — on a worker thread that
//! serves other sessions — waited until the build ended. The fence is held
//! for the declaration only: once its row is committed, an `ENCRYPT` finds
//! the constraint and refuses, so the backfill needs none.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use engram_cypher::parse_any;
use engram_graph::schema::set_constraint_build_hook_for_test;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn ok(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e}"));
}

#[test]
fn a_declaration_on_the_graph_does_not_wait_for_a_constraints_backfill() {
    let g = Arc::new(Graph::new(Store::new(), Realm(7), Namespace(1)));
    ok(&g, "UNWIND range(1, 3000) AS i CREATE (:Person {k: i, name: 'p' + toString(i)})");
    ok(&g, "CREATE INDEX gone FOR (n:Person) ON (n.name)");
    let other = Arc::clone(&g);
    let landed = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&landed);
    // Inside the build, after the declaration and before the backfill:
    // another administrator declares an index and drops one.
    set_constraint_build_hook_for_test(Some(Box::new(move |_: &Graph| {
        let (done, rx) = mpsc::channel();
        let session = std::thread::spawn(move || {
            // Not on the constraint's own schema, `(n.k)`, which its own
            // index covers and a CREATE INDEX of is refused, as Neo4j
            // refuses it (ledger L-2167).
            ok(&other, "CREATE INDEX made FOR (n:Person) ON (n.k, n.name)");
            let _ = done.send("CREATE INDEX");
            ok(&other, "DROP INDEX gone");
            let _ = done.send("DROP INDEX");
        });
        let wait = Duration::from_secs(5);
        let got = (rx.recv_timeout(wait), rx.recv_timeout(wait));
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some((got, session));
    })));
    ok(&g, "CREATE CONSTRAINT person_k FOR (n:Person) REQUIRE n.k IS UNIQUE");
    let (got, session) = landed.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the hook ran inside the build");
    session.join().expect("the other session's declarations");
    assert_eq!(got.0, Ok("CREATE INDEX"), "a CREATE INDEX waited for a constraint's backfill");
    assert_eq!(got.1, Ok("DROP INDEX"), "a DROP INDEX waited for a constraint's backfill");
    // And the constraint was built, and holds.
    let dup = parse_any("CREATE (:Person {k: 7})").expect("parses");
    let refused = run_stmt(&g, &dup, BTreeMap::new()).expect_err("the constraint holds").to_string();
    assert!(refused.contains("a value already exists"), "refused as something else than a duplicate: {refused}");
}
