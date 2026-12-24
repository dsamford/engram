#![allow(clippy::disallowed_methods)]
//! `SHOW CONSTRAINTS` answers Neo4j 5's columns over the wire (ledger
//! L-2196): `ownedIndex`, `propertyType` and `options` beside the five it
//! answered. `SHOW CONSTRAINTS YIELD ownedIndex` was refused as naming no
//! column, read from a loaded server by a driver as Neo4j 5 answers it. A
//! uniqueness or key constraint's `ownedIndex` is the index `SHOW INDEXES`
//! lists as its own, the link `owningConstraint` gives the other way; an
//! existence constraint owns none.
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

fn rows(c: &mut Client, q: &str) -> Vec<Value> {
    c.query(q).unwrap_or_else(|e| panic!("`{q}`: {e}"))
}

#[test]
fn a_driver_reads_each_constraints_owned_index_as_neo4j_5_answers_it() {
    let served = start();
    let mut c = connect(&served);
    for ddl in [
        "CREATE CONSTRAINT kingfisher_id_unique FOR (c:Kingfisher) REQUIRE c.chestnutBloom IS UNIQUE",
        "CREATE CONSTRAINT account_key FOR (a:Account) REQUIRE (a.realm, a.id) IS NODE KEY",
        "CREATE CONSTRAINT plan_title FOR (p:Crocus) REQUIRE p.title IS NOT NULL",
    ] {
        rows(&mut c, ddl);
    }
    assert_eq!(
        rows(
            &mut c,
            "SHOW CONSTRAINTS YIELD name, ownedIndex, propertyType RETURN name, ownedIndex, propertyType ORDER BY name"
        ),
        vec![
            Value::List(vec![s("account_key"), s("account_key"), Value::Null].into()),
            Value::List(
                vec![s("kingfisher_id_unique"), s("kingfisher_id_unique"), Value::Null].into()
            ),
            Value::List(vec![s("plan_title"), Value::Null, Value::Null].into()),
        ]
    );
    // The two links agree: each owned index names its constraint back.
    assert_eq!(
        rows(
            &mut c,
            "SHOW CONSTRAINTS YIELD name, ownedIndex WHERE ownedIndex IS NOT NULL RETURN ownedIndex, name ORDER BY name"
        ),
        rows(
            &mut c,
            "SHOW INDEXES YIELD name, owningConstraint WHERE owningConstraint IS NOT NULL RETURN name, owningConstraint ORDER BY owningConstraint"
        ),
    );
    // The owned index's options, as SHOW INDEXES gives them.
    assert_eq!(
        rows(
            &mut c,
            "SHOW CONSTRAINTS YIELD name, options WHERE name = 'account_key' RETURN options.indexProvider"
        ),
        vec![Value::List(vec![s("range-1.0")].into())]
    );
    drop(c);
    drop(served);
}
