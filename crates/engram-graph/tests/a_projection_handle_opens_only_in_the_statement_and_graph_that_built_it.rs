#![allow(clippy::disallowed_methods)]
//! H5: a projection `engram.algo.project` builds opens only in the statement,
//! and the graph, that built it.
//!
//! The registry was process-wide and keyed by `(statement generation, name)`,
//! and the handle a caller passes back was `name#generation` — so the handle
//! of a statement still running in ANOTHER tenant resolved from anywhere, with
//! no graph check, and handed over that tenant's node ids and weights. The
//! generation came from a global sequence, too, so the handle itself counted
//! every statement the process had run.
//!
//! The race is made deterministic with the MERGE race hook: the building
//! statement writes its handle down, then MERGEs, and the hook — firing while
//! that statement is still live — tries the handle from everywhere else.
//!
//! A statement that reads a shared corpus through `USE NAMESPACE` runs part of
//! itself on the corpus's graph, which is another realm's. So the last two
//! tests hold that its projections are charged to its own realm there, and
//! that an algorithm's per-statement projection is the graph's it ran on.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnGrants, Federation, FederationView, Graph, Source, run_query, with_federation};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str, params: BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, String> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &s, params)
        .map(|r| r.rows)
        .map_err(|e| e.to_string())
}

/// A ring of six weighted people, the same shape in every graph.
fn seeded(store: &Store, realm: u32) -> Arc<Graph> {
    ring(store, Realm(realm), Namespace(1), 6)
}

/// A ring of `n` weighted people in `(realm, ns)`.
fn ring(store: &Store, realm: Realm, ns: Namespace, n: i64) -> Arc<Graph> {
    let g = Graph::new(store.clone(), realm, ns);
    let params = BTreeMap::from([("n".to_string(), Value::Int(n))]);
    run(&g, "UNWIND range(0, $n - 1) AS i CREATE (:P {v: i})", params.clone()).expect("nodes");
    run(
        &g,
        "MATCH (a:P), (b:P) WHERE b.v = (a.v + 1) % $n CREATE (a)-[:K {w: 1.0 + a.v}]->(b)",
        params,
    )
    .expect("edges");
    Arc::new(g)
}

/// The system corpus every tenant may read, as a realm-0 namespace.
const CORPUS: (Realm, Namespace) = (Realm(0), Namespace(5));

/// What a statement of `tenant`'s may read: its own graph and the corpus.
fn over_corpus(tenant: &Graph, corpus: &Arc<Graph>) -> Arc<Federation> {
    Arc::new(
        Federation::new(
            FederationView::Overlay {
                primary: (tenant.realm(), tenant.namespace()),
                system: vec![CORPUS].into(),
            },
            vec![Source::new(Arc::clone(corpus), ColumnGrants::default())],
        )
        .expect("the view names its source"),
    )
}

/// Run `q` as a statement of `tenant`'s that may read the corpus.
fn read(tenant: &Graph, fed: &Arc<Federation>, q: &str) -> Result<Vec<Vec<Value>>, String> {
    with_federation(Some(Arc::clone(fed)), || run(tenant, q, BTreeMap::new()))
}

/// Build `g`, write its handle down, MERGE (which fires the hook while the
/// statement is live), then read the projection back in the same statement.
const BUILD: &str = "MATCH (a:P)-[k:K]->(b:P) \
     WITH collect({source: id(a), target: id(b), weight: k.w}) AS edges \
     CALL engram.algo.project({name: 'g', nodeLabels: ['P'], edges: edges}) YIELD projection \
     CREATE (:Handle {h: projection}) \
     MERGE (:Gate {k: 1}) \
     WITH projection \
     MATCH (s:P {v: 0}), (t:P {v: 3}) \
     CALL engram.algo.kshortestpaths.stream({projection: projection, sourceNode: id(s), \
       targetNode: id(t), k: 1}) YIELD nodeIds \
     RETURN projection, size(nodeIds) AS hops";

/// Build `g` and answer its handle: 168 bytes over a six-person ring.
const PROJECT: &str = "MATCH (a:P)-[k:K]->(b:P) \
     WITH collect({source: id(a), target: id(b), weight: k.w}) AS edges \
     CALL engram.algo.project({name: 'g', nodeLabels: ['P'], edges: edges}) \
     YIELD projection RETURN projection";

/// Open `handle` in a statement of `g`'s.
const OPEN: &str = "MATCH (s:P {v: 0}), (t:P {v: 3}) \
     CALL engram.algo.kshortestpaths.stream({projection: $h, sourceNode: id(s), \
       targetNode: id(t), k: 1}) YIELD nodeIds RETURN nodeIds";

/// Who tried, the handle tried, and what came back.
type Attempt = (&'static str, String, Result<Vec<Vec<Value>>, String>);

fn open(g: &Graph, handle: &str) -> Result<Vec<Vec<Value>>, String> {
    run(g, OPEN, BTreeMap::from([("h".to_string(), Value::Str(handle.into()))]))
}

#[test]
fn a_projection_handle_opens_only_in_the_statement_and_graph_that_built_it() {
    let store = Store::new();
    let mine = seeded(&store, 1);
    let theirs = seeded(&store, 2);
    // Realm 1's other namespace: another `Graph`, the same realm's budget.
    let sibling = ring(&store, Realm(1), Namespace(2), 6);

    // What each attempt to open the live statement's handle answered.
    let attempts: Arc<Mutex<Vec<Attempt>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let (mine2, theirs2, attempts) = (Arc::clone(&mine), Arc::clone(&theirs), Arc::clone(&attempts));
        let sibling2 = Arc::clone(&sibling);
        mine.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
            // The handle, as the building statement wrote it down — the
            // statement is still running, so its projection is live.
            let handle = std::thread::scope(|s| {
                s.spawn(|| run(&mine2, "MATCH (h:Handle) RETURN h.h", BTreeMap::new()))
                    .join()
                    .expect("reader")
            })
            .expect("the handle was written");
            let Some(Value::Str(handle)) = handle.first().and_then(|r| r.first()).cloned() else {
                panic!("no handle written: {handle:?}");
            };
            let mut out = attempts.lock().expect("attempts");
            std::thread::scope(|s| {
                let a = s.spawn(|| open(&theirs2, &handle));
                let b = s.spawn(|| open(&mine2, &handle));
                out.push(("another tenant's concurrent statement", handle.clone(), a.join().expect("a")));
                out.push(("a concurrent statement of the same graph", handle.clone(), b.join().expect("b")));
            });
            // On the building statement's own thread, so sharing its
            // statement identity: only the graph differs. Under the building
            // statement's key view another tenant's graph reads nothing at
            // all (remediation plan NEW-1); under that graph's own view it
            // reaches the projection check, which must refuse the handle.
            out.push((
                "another graph, under the building statement's key view",
                handle.clone(),
                open(&theirs2, &handle),
            ));
            let own_view = engram_store::KeyView::statement((Realm(2), Namespace(1)), &[]);
            out.push((
                "another graph, inside the building statement",
                handle.clone(),
                engram_store::with_key_view(own_view, || open(&theirs2, &handle)),
            ));
            // The byte budget is the realm's: realm 1's live projection
            // counts nothing against realm 2's, whose ceiling fits its own
            // (168 bytes) and not the two together.
            theirs2.set_algo_byte_ceiling(200);
            let own = std::thread::scope(|s| {
                s.spawn(|| run(&theirs2, PROJECT, BTreeMap::new())).join().expect("builder")
            });
            out.push(("another tenant's budget", handle.clone(), own));
            // And the realm's own projections are summed, across its
            // namespaces — the reason the registry is not a field of one
            // `Graph`. Realm 1's other namespace, under the same ceiling, is
            // refused for the 168 bytes realm 1 already holds here.
            sibling2.set_algo_byte_ceiling(200);
            let same_realm = std::thread::scope(|s| {
                s.spawn(|| run(&sibling2, PROJECT, BTreeMap::new())).join().expect("builder")
            });
            out.push(("the same realm's budget, from another namespace", handle.clone(), same_realm));
        })));
    }

    let built = run(&mine, BUILD, BTreeMap::new()).expect("the statement that built it opens it");
    let attempts = attempts.lock().expect("attempts").clone();
    assert_eq!(attempts.len(), 6, "the hook never fired: the race was not run");
    let mut wrong = Vec::new();
    for (who, handle, got) in &attempts {
        match (*who, got) {
            ("another graph, under the building statement's key view", Err(e))
                if e.contains("outside the statement's key view") => {}
            // Only the key view's refusal: the projection check's own "no
            // projection" is the next attempt's to prove, and here would mean
            // another tenant's graph was read under this statement's view.
            ("another graph, under the building statement's key view", other) => {
                wrong.push(format!("{who}: not refused by the key view: {other:?}"))
            }
            ("another tenant's budget", Ok(_)) => {}
            ("another tenant's budget", Err(e)) => {
                wrong.push(format!("{who}: realm 2 was refused for realm 1's projection: {e}"));
            }
            ("the same realm's budget, from another namespace", Err(e))
                if e.contains("has 336 bytes of live row-built projections")
                    && e.contains("ENGRAM_ALGO_BYTE_CEILING") => {}
            ("the same realm's budget, from another namespace", Err(e)) => wrong.push(format!(
                "{who}: refused, but not for realm 1's 168 + 168 bytes, by name: {e}"
            )),
            ("the same realm's budget, from another namespace", Ok(rows)) => wrong.push(format!(
                "{who}: two of realm 1's projections under a one-projection ceiling: {rows:?}"
            )),
            (_, Err(e)) if e.contains("no projection") => {}
            (_, Err(e)) => wrong.push(format!("{who}: refused, but not by name: {e}")),
            (_, Ok(rows)) => wrong.push(format!(
                "{who} opened another statement's projection `{handle}` and read its routes: {rows:?}"
            )),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(built.len(), 1, "the building statement reads its own projection: {built:?}");

    // The handle is statement-local: the first projection of a statement is
    // `#1` whatever else the process has run, so it counts nothing.
    let Value::Str(first) = &built[0][0] else {
        panic!("a handle: {built:?}");
    };
    let again = run(
        &theirs,
        "MATCH (a:P)-[k:K]->(b:P) \
         WITH collect({source: id(a), target: id(b), weight: k.w}) AS edges \
         CALL engram.algo.project({name: 'g', nodeLabels: ['P'], edges: edges}) YIELD projection \
         RETURN projection",
        BTreeMap::new(),
    )
    .expect("another graph builds its own");
    assert_eq!(first, "g#1", "the handle carries a statement-local index, not a global sequence");
    assert_eq!(again[0][0], Value::Str("g#1".into()), "and every statement's first is the same");

    // After the statement, the handle opens nowhere, its own graph included.
    let e = open(&mine, first).expect_err("a finished statement's projection is gone");
    assert!(e.contains("no projection"), "{e}");
}

/// Build `'g'` over the corpus, from a tenant's statement.
const PROJECT_CORPUS: &str = "CALL { USE NAMESPACE 5 MATCH (a:P)-[k:K]->(b:P) \
     WITH collect({source: id(a), target: id(b), weight: k.w}) AS edges \
     CALL engram.algo.project({name: 'g', nodeLabels: ['P'], edges: edges}) YIELD projection \
     RETURN projection } \
     RETURN projection";

/// Build `'g'` over the corpus and hold it: the MERGE fires the hook while the
/// statement, and so its projection, is live.
const HOLD_CORPUS: &str = "CALL { USE NAMESPACE 5 MATCH (a:P)-[k:K]->(b:P) \
     WITH collect({source: id(a), target: id(b), weight: k.w}) AS edges \
     CALL engram.algo.project({name: 'g', nodeLabels: ['P'], edges: edges}) YIELD projection \
     RETURN projection } \
     MERGE (:Gate {k: 1}) \
     RETURN projection";

/// Build `'g'` over the corpus, then `'h'`: the corpus's six people and no
/// edges. 168 bytes and 96, so 264 together.
const PROJECT_CORPUS_TWICE: &str = "CALL { USE NAMESPACE 5 MATCH (a:P)-[k:K]->(b:P) \
     WITH collect({source: id(a), target: id(b), weight: k.w}) AS edges \
     CALL engram.algo.project({name: 'g', nodeLabels: ['P'], edges: edges}) YIELD projection AS first \
     CALL engram.algo.project({name: 'h', nodeLabels: ['P'], edges: []}) YIELD projection AS second \
     RETURN first, second } \
     RETURN first, second";

/// What a builder's single projection, and its two, answered.
type Built = (Result<Vec<Vec<Value>>, String>, Result<Vec<Vec<Value>>, String>);

/// Tenants share a system corpus, and a tenant's statement builds a projection
/// over it through `USE NAMESPACE`. Its bytes are the BUILDING realm's to pay
/// for. The corpus is realm 0's, and charging realm 0 put every tenant that
/// reads the corpus on one budget: one tenant holding a projection got
/// another's refused, and the refusal counted the holder's bytes.
#[test]
fn a_projection_over_a_shared_corpus_is_charged_to_the_realm_that_built_it() {
    let store = Store::new();
    let corpus = ring(&store, CORPUS.0, CORPUS.1, 6);
    // A six-person, six-edge projection is 168 bytes: one fits, two do not.
    corpus.set_algo_byte_ceiling(200);
    let a = Arc::new(Graph::new(store.clone(), Realm(7), Namespace(1)));
    let b = Arc::new(Graph::new(store.clone(), Realm(8), Namespace(1)));
    let (fed_a, fed_b) = (over_corpus(&a, &corpus), over_corpus(&b, &corpus));

    let mut wrong = Vec::new();
    for ((holder, held_by), (builder, built_by), who) in [
        ((&a, &fed_a), (&b, &fed_b), "realm 8, while realm 7 holds one"),
        ((&b, &fed_b), (&a, &fed_a), "realm 7, while realm 8 holds one"),
    ] {
        let seen: Arc<Mutex<Option<Built>>> = Arc::new(Mutex::new(None));
        {
            let (builder, built_by, seen) = (Arc::clone(builder), Arc::clone(built_by), Arc::clone(&seen));
            holder.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
                // Another thread, so another statement: the holder's is live.
                let got = std::thread::scope(|s| {
                    s.spawn(|| {
                        (
                            read(&builder, &built_by, PROJECT_CORPUS),
                            read(&builder, &built_by, PROJECT_CORPUS_TWICE),
                        )
                    })
                    .join()
                    .expect("builder")
                });
                *seen.lock().expect("seen") = Some(got);
            })));
        }
        let held = read(holder, held_by, HOLD_CORPUS).expect("the holder builds its own");
        assert_eq!(held, vec![vec![Value::Str("g#1".into())]], "{who}");
        let Some((one, two)) = seen.lock().expect("seen").take() else {
            panic!("{who}: the hook never fired, so nothing was held");
        };
        if let Err(e) = one {
            wrong.push(format!("{who}: refused for the other realm's projection: {e}"));
        }
        match two {
            Err(e) if e.contains("has 264 bytes of live row-built projections") => {}
            Err(e) => wrong.push(format!("{who}: a refusal that counts more than its own 264 bytes: {e}")),
            Ok(rows) => wrong.push(format!("{who}: two projections under a one-projection ceiling: {rows:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An algorithm's projection is kept for the statement that built it, and a
/// statement that reads another namespace runs on more than one graph. The
/// same call there must project THAT namespace. Handing back the statement's
/// own graph's projection, or the reverse, answers one namespace's node ids
/// and scores as the other's.
#[test]
fn an_algorithm_inside_a_read_of_another_namespace_projects_that_namespace() {
    const DEGREE: &str =
        "CALL engram.algo.degree.stream({nodeLabels: ['P'], relationshipTypes: ['K']}) YIELD nodeId";
    let store = Store::new();
    let corpus = ring(&store, CORPUS.0, CORPUS.1, 3);
    let tenant = ring(&store, Realm(7), Namespace(1), 6);
    let fed = over_corpus(&tenant, &corpus);
    let here_first = format!(
        "{DEGREE} WITH count(nodeId) AS here \
         CALL {{ USE NAMESPACE 5 {DEGREE} RETURN count(nodeId) AS there }} \
         RETURN here, there"
    );
    let there_first = format!(
        "CALL {{ USE NAMESPACE 5 {DEGREE} RETURN count(nodeId) AS there }} \
         {DEGREE} RETURN count(nodeId) AS here, there"
    );
    for (order, q) in [("its own graph first", here_first), ("the corpus first", there_first)] {
        let got = read(&tenant, &fed, &q).unwrap_or_else(|e| panic!("{order}: {e}"));
        assert_eq!(
            got,
            vec![vec![Value::Int(6), Value::Int(3)]],
            "{order}: six people here and three in the corpus"
        );
    }
}
