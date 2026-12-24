#![allow(clippy::disallowed_methods)]
//! `EXPLAIN` and `PROFILE` over the wire (ledger L-2195), read as Neo4j's
//! drivers read a result summary: `EXPLAIN` answers the statement's fields,
//! no record and a `plan`, and runs nothing; `PROFILE` answers its rows and a
//! `profile` whose root counts them. The platform's engineers measure plans
//! with `EXPLAIN` against production, and engram refused the word.
//!
//! The server serves TLS with authentication off, as every server test's does.

use std::sync::Arc;
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{Client, pki};

#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

fn start() -> Served {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        ..engram_server::ServerConfig::default()
    };
    serve_until_dropped(|| (Store::new(), Realm(1), Namespace(1)), cfg)
}

fn connect(served: &Served) -> Client {
    for _ in 0..100 {
        if let Ok(c) = engram_test_tls::connect(served.addr) {
            return c;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the server never became reachable");
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn field<'a>(plan: &'a Value, key: &str) -> &'a Value {
    match plan {
        Value::Map(m) => m.get(key).unwrap_or_else(|| panic!("no `{key}` in {m:?}")),
        other => panic!("a plan is a map, not {other:?}"),
    }
}

/// The operators from the root down its first children.
fn spine(plan: &Value) -> Vec<Value> {
    let mut out = vec![field(plan, "operatorType").clone()];
    if let Value::List(children) = field(plan, "children") {
        if let Some(first) = children.first() {
            out.extend(spine(first));
        }
    }
    out
}

#[test]
fn a_driver_reads_explains_plan_and_profiles_rows_from_the_summary() {
    let served = start();
    let mut c = connect(&served);
    c.query("CREATE (:Person {name: 'ann'})-[:KNOWS]->(:Person {name: 'bo'})").expect("seed");

    let rows = c.query("EXPLAIN MATCH (a:Person)-[:KNOWS]->(b) RETURN b.name AS friend").expect("EXPLAIN");
    assert!(rows.is_empty(), "EXPLAIN answered records: {rows:?}");
    assert_eq!(c.last_run().get("fields"), Some(&Value::List(vec![s("friend")].into())));
    assert_eq!(c.last_summary().get("type"), Some(&s("r")));
    let plan = c.last_summary().get("plan").expect("EXPLAIN's summary carries its plan");
    assert_eq!(
        spine(plan),
        [s("ProduceResults"), s("Projection"), s("Expand(All)"), s("NodeByLabelScan")]
    );

    let rows = c.query("EXPLAIN CREATE (:Person {name: 'never'})").expect("EXPLAIN of a write");
    assert!(rows.is_empty());
    assert_eq!(c.last_summary().get("type"), Some(&s("w")));
    assert_eq!(
        c.query("MATCH (p:Person {name: 'never'}) RETURN count(p)").expect("count"),
        [Value::List(vec![Value::Int(0)].into())],
        "EXPLAIN ran its write"
    );

    let rows = c.query("PROFILE MATCH (a:Person)-[:KNOWS]->(b) RETURN b.name AS friend").expect("PROFILE");
    assert_eq!(rows, [Value::List(vec![s("bo")].into())]);
    let profile = c.last_summary().get("profile").expect("PROFILE's summary carries its profile");
    assert_eq!(field(profile, "rows"), &Value::Int(1));
    for key in ["dbHits", "time", "pageCacheHits", "pageCacheMisses", "pageCacheHitRatio"] {
        let _ = field(profile, key);
    }
    drop(c);
    drop(served);
}
