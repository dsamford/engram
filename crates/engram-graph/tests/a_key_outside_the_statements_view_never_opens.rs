#![allow(clippy::disallowed_methods)]
//! A key outside the statement's view never opens (remediation plan NEW-1).
//!
//! The store is shared by every graph, and it used to take the realm it
//! opened a value under from the row it was reading. So a routing bug that
//! pointed one namespace's statement at another's rows got the other's
//! plaintext back: its key opened its rows. Here the bug is made on purpose —
//! a graph that answers to one coordinate while its rows point at another's —
//! and every read of the other namespace must be refused, by name, with none
//! of its values in the answer: from the tail, from paged blocks sealed at
//! rest, and through a read of another namespace the statement was handed.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnGrants, Federation, FederationView, Graph, Source, run_query, with_federation};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(2));
const CORPUS: (Realm, Namespace) = (Realm(0), Namespace(5));

/// What the refusal says: the store's name for a key outside the view.
const REFUSED: &str = "outside the statement's key view";

fn keyed_store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1)))
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let parsed = parse_statement(q).map_err(|e| e.to_string())?;
    run_query(g, &parsed, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// Their namespace's secrets, and a graph of mine beside them.
fn populate(store: &Store) {
    let theirs = Graph::new(store.clone(), THEIRS.0, THEIRS.1);
    for i in 0..40 {
        ok(&theirs, &format!("CREATE (:Doc {{secret: 'THEIR-SECRET-{i:02}'}})"));
    }
    ok(&theirs, "MATCH (a:Doc {secret: 'THEIR-SECRET-00'}), (b:Doc {secret: 'THEIR-SECRET-01'}) CREATE (a)-[:MIGRATES_TO]->(b)");
    let mine = Graph::new(store.clone(), MINE.0, MINE.1);
    ok(&mine, "CREATE (:Doc {secret: 'mine'})");
}

/// A graph that answers to `MINE` and reads `THEIRS`'s rows.
fn misrouted(store: &Store) -> Graph {
    let mut g = Graph::new(store.clone(), MINE.0, MINE.1);
    g.misroute_for_test(THEIRS.0, THEIRS.1);
    assert_eq!(g.coordinate(), MINE, "the misrouted graph still answers to its own coordinate");
    g
}

const READS: &[&str] = &[
    "MATCH (n:Doc) RETURN n.secret AS s",
    "MATCH (n) RETURN n",
    "MATCH (a)-[r]->(b) RETURN a.secret, b.secret",
    "MATCH (n:Doc) RETURN count(n) AS c",
    "MATCH (n:Doc {secret: 'THEIR-SECRET-07'}) RETURN n.secret",
];

/// Every read through `g` is refused by the view, and none of their values
/// comes back — not as an answer, not in the refusal.
fn every_read_is_refused(g: &Graph, arm: &str) {
    for q in READS {
        match run(g, q) {
            Ok(rows) => panic!("{arm}: `{q}` was answered through a misrouted graph: {rows:?}"),
            Err(e) => {
                assert!(e.contains(REFUSED), "{arm}: `{q}` failed, but not by the key view: {e}");
                assert!(!e.contains("THEIR-SECRET"), "{arm}: the refusal carries their value: {e}");
            }
        }
    }
}

#[test]
fn a_key_outside_the_statements_view_never_opens() {
    let store = keyed_store();
    populate(&store);

    // In the tail: plaintext in memory, held back by the store's check.
    every_read_is_refused(&misrouted(&store), "tail");

    // Paged, behind a small cache: their values are sealed at rest in blocks,
    // and a read would have to open them under their realm's key.
    let dir = std::env::temp_dir().join(format!("engram-keyview-misroute-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    store.into_paged(&dir, 64 << 10).expect("into paged");
    every_read_is_refused(&misrouted(&store), "paged");

    // A statement handed another namespace to read: its view names that
    // namespace too, and still not theirs. The source itself is read, as a
    // statement of the corpus's own would read it.
    let corpus = Graph::new(store.clone(), CORPUS.0, CORPUS.1);
    ok(&corpus, "CREATE (:Doc {secret: 'the corpus'})");
    let fed = Arc::new(
        Federation::new(
            FederationView::Overlay {
                primary: MINE,
                system: vec![CORPUS].into(),
            },
            vec![Source::new(Arc::new(corpus), ColumnGrants::default())],
        )
        .expect("the view names its source"),
    );
    let mine = Graph::new(store.clone(), MINE.0, MINE.1);
    assert_eq!(
        with_federation(Some(Arc::clone(&fed)), || ok(&mine, "USE NAMESPACE 5 MATCH (d:Doc) RETURN d.secret")),
        vec![vec![Value::Str("the corpus".into())]],
        "the namespace the statement was handed is read"
    );
    for q in READS {
        let e = with_federation(Some(Arc::clone(&fed)), || run(&misrouted(&store), q))
            .expect_err("a misrouted statement with a federation was answered");
        assert!(e.contains(REFUSED), "federated: `{q}` failed, but not by the key view: {e}");
        assert!(!e.contains("THEIR-SECRET"), "federated: the refusal carries their value: {e}");
    }

    // A graph whose own coordinate is outside the view installed for the
    // statement is refused before it reads anything.
    let theirs = Graph::new(store.clone(), THEIRS.0, THEIRS.1);
    let view = engram_store::KeyView::statement(MINE, &[]);
    let e = engram_store::with_key_view(Arc::clone(&view), || run(&theirs, "MATCH (n:Doc) RETURN n.secret"))
        .expect_err("a statement ran on a graph its view does not name");
    assert!(e.contains(REFUSED), "{e}");

    // The controls: correctly routed, every graph answers its own.
    assert_eq!(ok(&mine, "MATCH (n:Doc) RETURN n.secret"), vec![vec![Value::Str("mine".into())]]);
    assert_eq!(ok(&theirs, "MATCH (n:Doc) RETURN count(n)"), vec![vec![Value::Int(40)]]);
    let _ = std::fs::remove_dir_all(&dir);
}
