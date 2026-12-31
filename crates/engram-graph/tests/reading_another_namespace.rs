#![allow(clippy::disallowed_methods)]
//! Reading another namespace (security milestone §7, F1 and F2): a tenant's
//! statement reads a shared corpus through `USE NAMESPACE`, gets its nodes as
//! peers that name their namespace and never equal the tenant's node of the
//! same id, and is refused — by name, before anything runs — every use of one
//! that would need the other namespace's graph.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{
    AccessScope, ColumnDef, ColumnGrants, ColumnPhase, Federation, FederationView, Graph, PeerRef, RunError, Source,
    run_query, with_federation,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

const TENANT: (Realm, Namespace) = (Realm(7), Namespace(1));
const SYSTEM: (Realm, Namespace) = (Realm(0), Namespace(5));

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let parsed = parse_statement(q).map_err(|e| e.to_string())?;
    run_query(g, &parsed, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// A tenant graph and a system corpus over one store, their ids colliding:
/// each namespace's first node is id 0.
fn corpus(store: Store) -> (Graph, Arc<Graph>) {
    let tenant = Graph::new(store.clone(), TENANT.0, TENANT.1);
    let system = Arc::new(Graph::new(store, SYSTEM.0, SYSTEM.1));
    ok(&system, "CREATE (:Caraway {code: 'A', name: 'aspirin'}), (:Caraway {code: 'B', name: 'bupivacaine'})");
    ok(&tenant, "CREATE (:Islet {name: 'ann', drug: 'A'}), (:Islet {name: 'bob', drug: 'B'})");
    let id = |g: &Graph, l: &str| ok(g, &format!("MATCH (n:{l}) RETURN id(n) ORDER BY id(n)"));
    assert_eq!(id(&tenant, "Islet"), id(&system, "Caraway"), "the corpora are built to collide");
    (tenant, system)
}

fn federation(system: &Arc<Graph>, grants: ColumnGrants) -> Arc<Federation> {
    Arc::new(
        Federation::new(
            FederationView::Overlay {
                primary: TENANT,
                system: vec![SYSTEM].into(),
            },
            vec![Source::new(Arc::clone(system), grants)],
        )
        .expect("the view names its source"),
    )
}

fn read(tenant: &Graph, fed: &Arc<Federation>, q: &str) -> Result<Vec<Vec<Value>>, String> {
    with_federation(Some(Arc::clone(fed)), || run(tenant, q))
}

#[test]
fn a_shared_corpus_is_read_as_peers_that_never_equal_a_local_node_of_the_same_id() {
    let (tenant, system) = corpus(Store::new());
    let fed = federation(&system, ColumnGrants::default());
    let rows = read(
        &tenant,
        &fed,
        "MATCH (p:Islet {name: 'ann'}) \
         CALL { USE NAMESPACE 5 MATCH (d:Caraway {code: 'A'}) RETURN d } \
         RETURN p, d, p = d, d.name, labels(d), elementId(d), elementId(p)",
    )
    .expect("read");
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    let (Value::Node { id: pid, .. }, Some(peer)) = (&r[0], PeerRef::of(&r[1])) else {
        panic!("a patient node and a drug peer: {r:?}");
    };
    assert_eq!((peer.realm, peer.ns, peer.relationship), (SYSTEM.0, SYSTEM.1, false));
    assert_eq!(peer.id, *pid, "the ids collide, as built");
    assert_eq!(r[2], Value::Bool(false), "a peer never equals a local node, whatever its id");
    assert_eq!(r[3], Value::Str("aspirin".into()), "its properties are its own namespace's");
    assert_eq!(r[4], Value::List(vec![Value::Str("Caraway".into())].into()));
    assert_eq!(r[5], Value::Str(format!("n:5:{}", peer.id)), "its element id names its namespace");
    assert_eq!(r[6], Value::Str(format!("n:{pid}")));
    // Grouping and DISTINCT keep the two namespaces' node 0 apart.
    let rows = read(
        &tenant,
        &fed,
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d AS x UNION MATCH (p:Islet) RETURN p AS x } \
         RETURN count(DISTINCT x)",
    )
    .expect("read");
    assert_eq!(rows, vec![vec![Value::Int(4)]], "two drugs and two patients, never merged by id");
    // A whole statement can read the corpus.
    let rows = read(&tenant, &fed, "USE NAMESPACE 5 MATCH (d:Caraway) RETURN d.name ORDER BY d.name").expect("read");
    assert_eq!(rows.len(), 2);
    // And `id()` of a peer is refused: its id names something else here.
    let e = read(&tenant, &fed, "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } RETURN id(d)")
        .expect_err("id of a peer");
    assert!(e.contains("elementId"), "{e}");
    // Inside the read, the entity is the source's own, and so is its id.
    let rows = read(&tenant, &fed, "USE NAMESPACE 5 MATCH (d:Caraway {code: 'A'}) RETURN id(d)").expect("read");
    assert_eq!(rows, vec![vec![Value::Int(i64::try_from(peer.id).expect("small"))]]);
}

#[test]
fn a_join_by_value_across_namespaces_answers_like_one_namespace() {
    let (tenant, system) = corpus(Store::new());
    let fed = federation(&system, ColumnGrants::default());
    let scoped = read(
        &tenant,
        &fed,
        "MATCH (p:Islet) WITH p.name AS who, p.drug AS code \
         CALL (code) { USE NAMESPACE 5 MATCH (d:Caraway {code: code}) RETURN d.name AS drug } \
         RETURN who, drug ORDER BY who",
    )
    .expect("read");
    let classic = read(
        &tenant,
        &fed,
        "MATCH (p:Islet) WITH p, p.drug AS code \
         CALL { USE NAMESPACE 5 WITH code MATCH (d:Caraway) WHERE d.code = code RETURN d.name AS drug } \
         RETURN p.name AS who, drug ORDER BY who",
    )
    .expect("read");
    let expected = vec![
        vec![Value::Str("ann".into()), Value::Str("aspirin".into())],
        vec![Value::Str("bob".into()), Value::Str("bupivacaine".into())],
    ];
    assert_eq!(scoped, expected);
    assert_eq!(classic, expected);
}

/// Every use of a peer that would need this graph is refused by name, by
/// the walk of the statement before it runs: each is asked as written, and
/// again behind `WITH d WHERE false`, where no row reaches the use and the
/// walk alone can refuse it. The entity handed on inside a pattern
/// comprehension's map, and a pattern inside its WHERE or its map, inside a
/// pattern body's WHERE or inside a path's inline map, are in the list
/// (ledger L-2433): the walk did not see them, and only the use itself, at
/// run time, refused them.
#[test]
fn an_entity_read_from_another_namespace_is_never_matched_written_or_traversed_here() {
    let (tenant, system) = corpus(Store::new());
    ok(&tenant, "MATCH (a:Islet {name: 'ann'}), (b:Islet {name: 'bob'}) CREATE (a)-[:SEES]->(b)");
    let fed = federation(&system, ColumnGrants::default());
    let body = "CALL { USE NAMESPACE 5 MATCH (d:Caraway {code: 'A'}) RETURN d } ";
    for tail in [
        "MATCH (d)-[:SEES]->(x) RETURN x",
        "MATCH (d) RETURN d",
        "WITH d AS e MATCH (e)-->(x) RETURN x",
        "WITH collect(d) AS ds UNWIND ds AS e MATCH (e)--() RETURN e",
        "SET d.seen = true",
        "SET d:Seen",
        "REMOVE d.name",
        "DETACH DELETE d",
        "MERGE (d)-[:TAKES]->(:Dose)",
        "CREATE (d)-[:TAKES]->(:Dose)",
        "RETURN exists((d)-->())",
        "RETURN [(d)-->(x) | x]",
        "WITH d WHERE EXISTS { MATCH (d)-->() } RETURN d",
        "FOREACH (x IN [d] | SET x.seen = true)",
        "WITH [(x:Islet {name: 'bob'})<-[:SEES]-() | d] AS ds UNWIND ds AS e MATCH (e)-[:SEES]->(y) RETURN y.name",
        "WITH [(x:Islet {name: 'bob'})<-[:SEES]-() | d][0] AS e MATCH (e)-[:SEES]->(y) RETURN y.name",
        "CALL (d) { RETURN [(x:Islet {name: 'bob'})<-[:SEES]-() | d][0] AS e } MATCH (e)-[:SEES]->(y) RETURN y.name",
        "RETURN [(x:Islet {name: 'bob'})<-[:SEES]-() | [(d)-[:SEES]->(y) | y.name]] AS k",
        "RETURN [(x:Islet {name: 'bob'})<-[:SEES]-() | COUNT { (d)-[:SEES]->() }] AS k",
        "RETURN [(x:Islet)-[:SEES]->() WHERE exists((d)-[:SEES]->()) | x.name] AS k",
        "RETURN COUNT { (x:Islet)-[:SEES]->() WHERE exists((d)-[:SEES]->()) } AS k",
        "MATCH (x:Islet {rank: size([(d)-[:SEES]->(y) | y])}) RETURN x.name",
        "WITH [(x:Islet {name: 'bob'})<-[:SEES]-() | d][0] AS e SET e.seen = true",
        "WITH [(x:Islet {name: 'bob'})<-[:SEES]-() | d][0] AS e SET e:Seen",
        "WITH [(x:Islet {name: 'bob'})<-[:SEES]-() | d][0] AS e DETACH DELETE e",
        "WITH [(x:Islet {name: 'bob'})<-[:SEES]-() | d][0] AS e MERGE (e)-[:TAKES]->(:Dose)",
        "WITH [(x:Islet {name: 'bob'})<-[:SEES]-() | d][0] AS e CREATE (e)-[:TAKES]->(:Dose)",
        "CALL (d) { RETURN [(x:Islet {name: 'bob'})<-[:SEES]-() | d][0] AS e } SET e.seen = true",
        "RETURN COLLECT { MATCH (d)-[:SEES]->(y) RETURN y.name } AS k",
        "RETURN COLLECT { MATCH (x:Islet) RETURN x.name AS n UNION MATCH (d)-[:SEES]->(y) RETURN y.name AS n } AS k",
        "RETURN COUNT { MATCH (x:Islet) RETURN x.name AS n UNION MATCH (d)-[:SEES]->(y) RETURN y.name AS n } AS k",
        "RETURN COLLECT { WITH d AS e MATCH (e)-[:SEES]->(y) RETURN y.name } AS k",
        "WITH COLLECT { MATCH (x:Islet) RETURN d } AS ds UNWIND ds AS e MATCH (e)-[:SEES]->(y) RETURN y.name",
        "WITH COLLECT { MATCH (x:Islet) WITH d AS e RETURN e }[0] AS e MATCH (e)-[:SEES]->(y) RETURN y.name",
        "WITH COLLECT { RETURN 1 AS n UNION RETURN d AS n } AS ds UNWIND ds AS e SET e.seen = true",
        "WITH COLLECT { RETURN COLLECT { RETURN d } } AS ds MATCH (x:Islet) WITH ds[0][0] AS e MATCH (e)-[:SEES]->(y) RETURN y.name",
    ] {
        for q in [format!("{body}{tail}"), format!("{body}WITH d WHERE false {tail}")] {
            let e = read(&tenant, &fed, &q).expect_err(&q);
            assert!(e.contains("another namespace"), "{q}: {e}");
        }
    }
    // What the refusal protects: the tenant's node of the same id is ann,
    // and `MATCH (d)-[:SEES]->(x)` bound to it would have answered bob.
    let rows = read(&tenant, &fed, &format!("{body}RETURN d")).expect("read");
    let peer = PeerRef::of(&rows[0][0]).expect("a peer");
    assert_eq!(
        ok(&tenant, &format!("MATCH (d)-[:SEES]->(x) WHERE id(d) = {} RETURN x.name", peer.id)),
        vec![vec![Value::Str("bob".into())]]
    );
    // Reading a peer's own properties is fine, projected any way.
    let rows = read(&tenant, &fed, &format!("{body}WITH d AS e RETURN e.name, properties(e).code")).expect("read");
    assert_eq!(rows, vec![vec![Value::Str("aspirin".into()), Value::Str("A".into())]]);
}

#[test]
fn an_entity_of_this_namespace_is_never_passed_into_another() {
    let (tenant, system) = corpus(Store::new());
    let fed = federation(&system, ColumnGrants::default());
    for q in [
        "MATCH (p:Islet) CALL (p) { USE NAMESPACE 5 MATCH (d:Caraway {code: p.drug}) RETURN d }  RETURN d",
        "MATCH (p:Islet) CALL { USE NAMESPACE 5 WITH p MATCH (d:Caraway {code: p.drug}) RETURN d } RETURN d",
        "MATCH (p:Islet) WITH collect(p) AS ps CALL (ps) { USE NAMESPACE 5 RETURN size(ps) AS n } RETURN n",
    ] {
        let e = read(&tenant, &fed, q).expect_err(q);
        assert!(e.contains("of this namespace"), "{q}: {e}");
    }
}

#[test]
fn a_read_of_another_namespace_is_refused_unless_the_statement_was_handed_it() {
    let (tenant, system) = corpus(Store::new());
    let q = "USE NAMESPACE 5 MATCH (d:Caraway) RETURN d";
    // No federation installed: the engine reads its own graph only.
    let e = run(&tenant, q).expect_err("no view");
    assert!(e.contains("not open"), "{e}");
    // A local view: the same.
    let local = Arc::new(Federation::new(FederationView::Local(TENANT.0, TENANT.1), Vec::new()).expect("view"));
    assert!(read(&tenant, &local, q).is_err());
    // A view with the corpus, and a statement naming another namespace.
    let fed = federation(&system, ColumnGrants::default());
    let e = read(&tenant, &fed, "USE NAMESPACE 6 MATCH (d) RETURN d").expect_err("namespace 6");
    assert!(e.contains("not open"), "{e}");
    // A source the view does not name is refused when the federation is built.
    assert!(
        Federation::new(
            FederationView::Local(TENANT.0, TENANT.1),
            vec![Source::new(Arc::clone(&system), ColumnGrants::default())]
        )
        .is_err()
    );
    // A read does not write, and a source reads no third namespace.
    for q in [
        "USE NAMESPACE 5 CREATE (:Caraway {code: 'C'})",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) SET d.x = 1 RETURN d.code AS c } RETURN c",
        "CALL { USE NAMESPACE 5 CALL { USE NAMESPACE 1 MATCH (p) RETURN p } RETURN p } RETURN p",
    ] {
        let e = read(&tenant, &fed, q).expect_err(q);
        assert!(e.contains("does not write") || e.contains("no third"), "{q}: {e}");
    }
    assert_eq!(ok(&system, "MATCH (d:Caraway) RETURN count(d)"), vec![vec![Value::Int(2)]], "nothing was written");
    // USE is a first clause only, and never inside EXISTS or COUNT.
    for q in [
        "MATCH (n) USE NAMESPACE 5 RETURN n",
        "MATCH (n) WHERE EXISTS { USE NAMESPACE 5 MATCH (d) RETURN d } RETURN n",
    ] {
        assert!(parse_statement(q).is_err(), "{q} parsed");
    }
}

fn keyed_store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ))
}

fn encrypt(g: &Graph, store: &Store, realm: Realm, property: &str) -> KeyId {
    encrypt_as(g, store, realm, property, Mode::Randomized)
}

fn encrypt_as(g: &Graph, store: &Store, realm: Realm, property: &str, mode: Mode) -> KeyId {
    let ring = store.at_rest().expect("at rest").ring();
    let _ = ring.provision(realm, 1);
    let k = ring.create_column_key(realm, 1).expect("column key");
    let mut cat = g.column_catalog();
    cat.columns.insert(
        property.to_string(),
        ColumnDef {
            mode,
            keys: vec![k],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    g.set_columns(cat).expect("columns");
    k
}

fn grants(decrypt: &[&str], search: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    }
}

/// `q` on `tenant` as a session holding `here` on the tenant's columns and
/// `there` on the corpus's, under a federation built for the one statement,
/// as a session builds one.
fn read_as(
    tenant: &Graph,
    system: &Arc<Graph>,
    here: &ColumnGrants,
    there: &ColumnGrants,
    q: &str,
    params: &[(&str, Value)],
) -> Result<Vec<Vec<Value>>, String> {
    let parsed = parse_statement(q).map_err(|e| e.to_string())?;
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    let fed = federation(system, there.clone());
    with_federation(Some(fed), || {
        tenant.with_columns(here, || run_query(tenant, &parsed, params)).expect("columns").0
    })
    .map(|r| r.rows)
    .map_err(|e| e.to_string())
}

/// One statement's SEARCH looks up at most 64 values through the blind
/// index, in its own graph and in every namespace it reads, together: each
/// value is a membership test against a column, and the bound is the
/// statement's. Each arm read from another namespace was checked under a
/// column reader of its own, so each had 64 to itself, and a statement nested
/// inside one was given 64 again on every row (the R3 review of M24).
#[test]
fn a_search_is_bounded_across_every_namespace_one_statement_reads() {
    let store = keyed_store();
    let tenant = Graph::new(store.clone(), TENANT.0, TENANT.1);
    let system = Arc::new(Graph::new(store.clone(), SYSTEM.0, SYSTEM.1));
    encrypt_as(&system, &store, SYSTEM.0, "email", Mode::Searchable);
    encrypt_as(&tenant, &store, TENANT.0, "email", Mode::Searchable);
    ok(&system, "UNWIND range(0, 69) AS i CREATE (:P {i: i, email: 'u' + toString(i) + '@example.com'})");
    ok(&tenant, "UNWIND range(0, 69) AS i CREATE (:Q {i: i, email: 'u' + toString(i) + '@example.com'})");
    let search = grants(&[], &["email"]);
    let emails = |from: i64, n: i64| {
        Value::List((from..from + n).map(|i| Value::Str(format!("u{i}@example.com"))).collect::<Vec<_>>().into())
    };
    let run = |q: &str, p: &[(&str, Value)]| read_as(&tenant, &system, &search, &search, q, p);
    let pt = system.commit_point();
    let bounded = |e: &str| e.contains("`email`") && e.contains("64");
    let mut out = Vec::new();
    for (what, r) in [
        (
            "two arms of 40 joined by UNION ALL",
            run(
                "USE NAMESPACE 5 MATCH (n:P) WHERE n.email IN $a RETURN count(n) AS c \
                 UNION ALL USE NAMESPACE 5 MATCH (n:P) WHERE n.email IN $b RETURN count(n) AS c",
                &[("a", emails(0, 40)), ("b", emails(30, 40))],
            ),
        ),
        (
            "two CALL bodies of 40",
            run(
                "CALL { USE NAMESPACE 5 MATCH (n:P) WHERE n.email IN $a RETURN count(n) AS a } \
                 CALL { USE NAMESPACE 5 MATCH (n:P) WHERE n.email IN $b RETURN count(n) AS b } RETURN a, b",
                &[("a", emails(0, 40)), ("b", emails(30, 40))],
            ),
        ),
        (
            "40 here and 40 in the corpus",
            run(
                "MATCH (q:Q) WHERE q.email IN $a RETURN q.i AS i \
                 UNION ALL USE NAMESPACE 5 MATCH (n:P) WHERE n.email IN $b RETURN n.i AS i",
                &[("a", emails(0, 40)), ("b", emails(30, 40))],
            ),
        ),
        (
            "65 rows, each a statement nested in a read of the corpus",
            run(
                &format!(
                    "UNWIND range(0, 64) AS i CALL (i) {{ USE NAMESPACE 5 \
                     CALL engram.snapshot.run('eg:{pt}', 'MATCH (n:P {{email: $e}}) RETURN n.i AS i', \
                     {{e: 'u' + toString(i) + '@example.com'}}) YIELD value RETURN value.i AS j }} RETURN count(j)"
                ),
                &[],
            ),
        ),
    ] {
        match r {
            Err(e) if bounded(&e) => {}
            other => out.push(format!("{what}: {other:?}")),
        }
    }
    assert!(out.is_empty(), "a statement looked up more than 64 values:\n{}", out.join("\n"));

    // The controls: one arm of 64 is answered, and an arm run once for each
    // outer row looks its values up once, for the statement.
    assert_eq!(
        run("USE NAMESPACE 5 MATCH (n:P) WHERE n.email IN $a RETURN count(n) AS c", &[("a", emails(0, 64))]),
        Ok(vec![vec![Value::Int(64)]])
    );
    assert_eq!(
        run(
            "UNWIND range(1, 3) AS r CALL { USE NAMESPACE 5 MATCH (n:P) WHERE n.email IN $a RETURN count(n) AS c } RETURN r, c",
            &[("a", emails(0, 40))],
        ),
        Ok((1..=3).map(|r| vec![Value::Int(r), Value::Int(40)]).collect())
    );
}

/// A node another namespace returned carries the properties read there: one
/// encrypted there, and not decryptable by the session there, is not in it.
/// A property read off it is held to the source's columns and the grants the
/// session holds there — refused by name rather than read as missing, and,
/// decrypted, held to the order rule as a property of this graph is. So is a
/// column the arm computed from one, and a value this statement decrypted
/// and handed into the arm (the R3 review of M24).
#[test]
fn what_another_namespace_returns_is_held_to_that_namespaces_columns() {
    let store = keyed_store();
    let tenant = Graph::new(store.clone(), TENANT.0, TENANT.1);
    let system = Arc::new(Graph::new(store.clone(), SYSTEM.0, SYSTEM.1));
    // The corpus encrypts `code`; the tenant, `weight` alone.
    encrypt(&system, &store, SYSTEM.0, "code");
    encrypt(&tenant, &store, TENANT.0, "weight");
    ok(&system, "CREATE (:Caraway {code: 'A', name: 'aspirin'}), (:Caraway {code: 'B', name: 'bupivacaine'})");
    ok(&tenant, "CREATE (:Islet {name: 'ann', drug: 'A', weight: 70}), (:Islet {name: 'bob', drug: 'B', weight: 80})");
    let none = grants(&[], &[]);
    let weigher = grants(&["weight"], &[]);
    let coder = grants(&["code"], &[]);

    // Without DECRYPT there, `code` is refused by name, wherever the node
    // went first; never read as missing. (Its RANDOMIZED mode refuses an
    // equality before the grant is asked.)
    let withheld = |e: &str| e.contains("`code`") && (e.contains("DECRYPT") || e.contains("RANDOMIZED"));
    let mut out = Vec::new();
    for q in [
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } RETURN d.code",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } WITH d WHERE d.code = 'A' RETURN d.name",
        "MATCH (p:Islet) CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } WITH p, d WHERE d.code = p.drug RETURN p.name",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN collect(d) AS ds } UNWIND ds AS x RETURN x.code",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } RETURN properties(d).code",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d AS x UNION ALL MATCH (p:Islet) RETURN p AS x } RETURN x.code",
    ] {
        match read_as(&tenant, &system, &none, &none, q, &[]) {
            Err(e) if withheld(&e) => {}
            other => out.push(format!("{q}\n    -> {other:?}")),
        }
    }
    // Decrypted there, it is answered, and an order over it, or over a column
    // the arm computed from it, is refused as it is here.
    let order_refused = |e: &str| e.contains("`code`") && e.contains("order-revealing");
    for q in [
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } RETURN d.name ORDER BY d.code",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN toLower(d.code) AS c } RETURN c ORDER BY c",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d.code AS c UNION ALL MATCH (p:Islet) RETURN p.drug AS c } RETURN c ORDER BY c",
        "USE NAMESPACE 5 MATCH (d:Caraway) RETURN d.name ORDER BY d.code",
    ] {
        match read_as(&tenant, &system, &none, &coder, q, &[]) {
            Err(e) if order_refused(&e) => {}
            other => out.push(format!("{q}\n    -> {other:?}")),
        }
    }
    // A value this statement decrypted, handed into the read of the corpus,
    // is held to this graph's columns there.
    let weight_refused = |e: &str| e.contains("`weight`") && e.contains("order-revealing");
    for q in [
        "MATCH (p:Islet) WITH collect(p.weight) AS ws CALL (ws) { USE NAMESPACE 5 UNWIND ws AS w RETURN w ORDER BY w } RETURN w",
        "MATCH (p:Islet) WITH p.weight AS w CALL (w) { USE NAMESPACE 5 MATCH (d:Caraway) RETURN w + 0 AS v } RETURN v ORDER BY v",
    ] {
        match read_as(&tenant, &system, &weigher, &none, q, &[]) {
            Err(e) if weight_refused(&e) => {}
            other => out.push(format!("{q}\n    -> {other:?}")),
        }
    }
    assert!(out.is_empty(), "what another namespace returned escaped its columns:\n{}", out.join("\n"));

    // The controls: a plain property of the corpus's node is answered and
    // ordered, and a decrypted one is returned.
    assert_eq!(
        read_as(&tenant, &system, &none, &none, "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } RETURN d.name ORDER BY d.name", &[]),
        Ok(vec![vec![Value::Str("aspirin".into())], vec![Value::Str("bupivacaine".into())]])
    );
    assert_eq!(
        read_as(
            &tenant,
            &system,
            &none,
            &coder,
            "MATCH (p:Islet) CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } WITH p, d WHERE d.name = 'aspirin' \
             RETURN p.name, d.code ORDER BY p.name",
            &[],
        ),
        Ok(vec![
            vec![Value::Str("ann".into()), Value::Str("A".into())],
            vec![Value::Str("bob".into()), Value::Str("A".into())]
        ])
    );
    assert_eq!(
        read_as(
            &tenant,
            &system,
            &weigher,
            &none,
            "MATCH (p:Islet) WITH p.name AS n, p.weight AS w CALL (w) { USE NAMESPACE 5 RETURN w + 1 AS v } RETURN n, v ORDER BY n",
            &[],
        ),
        Ok(vec![vec![Value::Str("ann".into()), Value::Int(71)], vec![Value::Str("bob".into()), Value::Int(81)]])
    );
}

#[test]
fn a_source_is_read_under_its_own_columns_and_the_grants_held_there() {
    let store = keyed_store();
    let tenant = Graph::new(store.clone(), TENANT.0, TENANT.1);
    let system = Arc::new(Graph::new(store.clone(), SYSTEM.0, SYSTEM.1));
    // The corpus encrypts `code`; the tenant, separately, encrypts `name` —
    // each before it holds a value.
    encrypt(&system, &store, SYSTEM.0, "code");
    encrypt(&tenant, &store, TENANT.0, "name");
    ok(&system, "CREATE (:Caraway {code: 'A', name: 'aspirin'}), (:Caraway {code: 'B', name: 'bupivacaine'})");
    let tenant_grants = ColumnGrants::default();
    let run_as = |source_grants: ColumnGrants, q: &str| {
        let fed = federation(&system, source_grants);
        with_federation(Some(fed), || {
            tenant.with_columns(&tenant_grants, || run(&tenant, q)).expect("columns").0
        })
    };
    // Without DECRYPT on the corpus's column, a returned drug does not carry
    // it — and the tenant's own encrypted `name` does not reach into the
    // corpus, where `name` is plaintext.
    let rows = run_as(
        ColumnGrants::default(),
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d, d.name AS name } RETURN d, name ORDER BY name",
    )
    .expect("read");
    let Value::Peer { value, .. } = &rows[0][0] else {
        panic!("a peer: {rows:?}");
    };
    let Value::Node { props, .. } = value.as_ref() else {
        panic!("a node: {value:?}");
    };
    assert!(!props.contains_key("code") && props.contains_key("name"), "{props:?}");
    assert_eq!(rows[0][1], Value::Str("aspirin".into()));
    // A use of its value without DECRYPT is refused against the CORPUS's
    // column, by the corpus's checker.
    for q in [
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d.code AS c } RETURN c",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) WHERE d.code = 'A' RETURN d.name AS n } RETURN n",
    ] {
        let e = run_as(ColumnGrants::default(), q).expect_err(q);
        assert!(e.contains("`code`"), "{q}: {e}");
    }
    // DECRYPT granted on the corpus's column — there, not here — opens it.
    let mut g = ColumnGrants::default();
    g.decrypt.insert("code".into());
    let rows = run_as(
        g,
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d.name AS n, d.code AS c } RETURN n, c ORDER BY n LIMIT 1",
    )
    .expect("read");
    assert_eq!(rows, vec![vec![Value::Str("aspirin".into()), Value::Str("A".into())]]);
}

#[test]
fn a_source_opens_no_key_of_a_realm_its_view_does_not_name() {
    let store = keyed_store();
    let (tenant, system) = corpus(store.clone());
    // A corpus whose catalogue names a column key of the TENANT's realm — the
    // one key its view would not let it open.
    let foreign = encrypt(&tenant, &store, TENANT.0, "code");
    let mut cat = system.column_catalog();
    cat.columns.insert(
        "code".into(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![foreign],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    system.set_columns(cat).expect("columns");
    let fed = Arc::new(
        Federation::new(
            // A view naming only the corpus's realm.
            FederationView::Overlay {
                primary: (Realm(9), Namespace(1)),
                system: vec![SYSTEM].into(),
            },
            vec![Source::new(Arc::clone(&system), {
                let mut g = ColumnGrants::default();
                g.decrypt.insert("code".into());
                g
            })],
        )
        .expect("view"),
    );
    let other = Graph::new(store, Realm(9), Namespace(1));
    let e = with_federation(Some(fed), || {
        run(&other, "USE NAMESPACE 5 MATCH (d:Caraway) RETURN d.code")
    })
    .expect_err("a key outside the view");
    // Refused by name, as a read outside the statement's key view — never as
    // a key that is unavailable, which a client is told to retry.
    assert!(
        e.contains("outside the statement's key view") && e.contains(&format!("realm {}", TENANT.0.0)),
        "a key of a realm the view does not name was not refused by name: {e}"
    );
    assert!(!e.contains("unavailable"), "refused as unavailable: {e}");
}

#[test]
fn a_crash_between_reading_a_source_and_returning_it_leaves_nothing_installed() {
    let (tenant, system) = corpus(Store::new());
    let fed = federation(&system, ColumnGrants::default());
    let crashed = engram_observe::with_crash_at("federation.between_reading_a_source_and_returning_it", || {
        read(&tenant, &fed, "USE NAMESPACE 5 MATCH (d:Caraway) RETURN d")
    });
    assert!(crashed.is_err(), "the crash point fired");
    assert!(!engram_graph::federation::federation_installed(), "the unwind left a federation installed");
    // And the next statement on this thread reads its own graph only.
    assert!(run(&tenant, "USE NAMESPACE 5 MATCH (d:Caraway) RETURN d").is_err());
    assert_eq!(ok(&tenant, "MATCH (p:Islet) RETURN count(p)"), vec![vec![Value::Int(2)]]);
}

#[test]
fn a_source_is_read_under_the_scope_held_there_and_never_the_statements_own() {
    let (tenant, system) = corpus(Store::new());
    // The corpus's `name` is denied THERE.
    let there = Arc::new(AccessScope {
        denied_props: ["name".to_string()].into_iter().collect(),
        ..AccessScope::default()
    });
    let fed = Arc::new(
        Federation::new(
            FederationView::Overlay {
                primary: TENANT,
                system: vec![SYSTEM].into(),
            },
            vec![Source::new(Arc::clone(&system), ColumnGrants::default()).with_scope(Some(there))],
        )
        .expect("view"),
    );
    // The statement's own graph denies `code`, which the corpus does not.
    let here = Arc::new(AccessScope {
        denied_props: ["code".to_string()].into_iter().collect(),
        ..AccessScope::default()
    });
    let read_here = |q: &str| {
        engram_graph::with_access(Some(Arc::clone(&here)), || read(&tenant, &fed, q))
    };
    let rows = read_here("CALL { USE NAMESPACE 5 MATCH (d:Caraway {code: 'A'}) RETURN d } RETURN d").expect("read");
    let Value::Peer { value, .. } = &rows[0][0] else {
        panic!("a peer: {rows:?}");
    };
    let Value::Node { props, .. } = value.as_ref() else {
        panic!("a node: {value:?}");
    };
    assert!(!props.contains_key("name"), "the corpus's denied property came back: {props:?}");
    assert!(props.contains_key("code"), "the statement's scope reached into the corpus: {props:?}");
    // A filter on it is refused against the corpus's scope.
    let e = read_here("CALL { USE NAMESPACE 5 MATCH (d:Caraway) WHERE d.name = 'aspirin' RETURN d.code AS c } RETURN c")
        .expect_err("a filter on the corpus's denied property");
    assert!(e.contains("`name`"), "{e}");
}


/// A source whose scope restricts rows holds a caller's parameters to it too.
/// A node value names an id in whichever namespace reads it, and claims its
/// labels: handed to a read of the corpus, a forged one started a traversal
/// from a node the corpus hides there.
#[test]
fn an_entity_passed_as_a_parameter_is_refused_by_a_source_that_restricts_rows() {
    let (tenant, system) = corpus(Store::new());
    ok(&system, "MATCH (d:Caraway {code: 'A'}) CREATE (:Trial {name: 'unpublished'})-[:TESTS]->(d)");
    let trial = match &ok(&system, "MATCH (t:Trial) RETURN id(t)")[0][0] {
        Value::Int(i) => *i as u64,
        other => panic!("{other:?}"),
    };
    let there = Arc::new(AccessScope {
        labels: engram_graph::Visibility {
            only: None,
            hidden: ["Trial".to_string()].into_iter().collect(),
        },
        ..AccessScope::default()
    });
    let fed = Arc::new(
        Federation::new(
            FederationView::Overlay {
                primary: TENANT,
                system: vec![SYSTEM].into(),
            },
            vec![Source::new(Arc::clone(&system), ColumnGrants::default()).with_scope(Some(there))],
        )
        .expect("view"),
    );
    let forged = Value::Node {
        id: trial,
        labels: vec!["Caraway".into()],
        props: BTreeMap::new(),
    };
    let q = "CALL { USE NAMESPACE 5 WITH $p AS x MATCH (x)-->(d) RETURN d.name AS n } RETURN n";
    let parsed = parse_statement(q).expect("parses");
    let params: BTreeMap<String, Value> = [("p".to_string(), forged)].into_iter().collect();
    let answer = with_federation(Some(Arc::clone(&fed)), || run_query(&tenant, &parsed, params.clone()))
        .map(|r| r.rows)
        .map_err(|e| e.to_string());
    let e = answer.expect_err("a forged node walked out of a trial the corpus hides");
    assert!(e.contains("an entity passed as a parameter"), "{e}");
    // Named as the caller named it, where a map's value was worked out from it
    // before the corpus was read.
    tenant.set_embedder("hash", Some(Arc::new(engram_graph::embed::HashEmbedder::new(8))));
    let q = "OPTIONAL MATCH (i:Islet {name: CASE WHEN ai.text.embed('a', 'hash') IS NULL THEN 'ann' ELSE $p END}) \
             CALL { USE NAMESPACE 5 MATCH (d:Caraway {code: 'A'}) RETURN d.name AS n } RETURN n";
    let parsed = parse_statement(q).expect("parses");
    let e = with_federation(Some(Arc::clone(&fed)), || run_query(&tenant, &parsed, params.clone()))
        .map(|r| r.rows)
        .map_err(|e| e.to_string())
        .expect_err("a forged node is among the parameters");
    assert!(e.contains("(`$p` holds a node)") && !e.contains(char::is_control), "the refusal names the engine's own: {e:?}");
    // The trial is there, and hidden only by the source's scope.
    assert_eq!(ok(&system, "MATCH (:Trial)-->(d) RETURN d.name"), vec![vec![Value::Str("aspirin".into())]]);
}

/// What the walk is in front of: a peer that reaches a pattern's start or a
/// write without passing through it — handed in as a parameter here, which
/// the walk does not see — is refused at the use itself, with the walk's
/// refusal, which says nothing of the entity; and nothing of it is read or
/// written here. A peer is never resolved by its id, so a pattern's end or a
/// relationship bound to one matches nothing. The tenant's ids collide with
/// the corpus's (ann with the peer read, bob with the other, and their SEES
/// with the corpus's), so a peer resolved by its id would answer. Each is
/// asked in every lane that may claim a statement before the matcher does
/// (`in_lane`).
#[test]
fn a_peer_that_reaches_a_traversal_or_a_write_is_refused_there() {
    let (_, system) = corpus(Store::new());
    ok(&system, "MATCH (a:Caraway {code: 'A'}), (b:Caraway {code: 'B'}) CREATE (a)-[:SEES]->(b)");
    let fed = federation(&system, ColumnGrants::default());
    let fresh = |lane: Lane| {
        let (tenant, _) = corpus(Store::new());
        ok(&tenant, "MATCH (a:Islet {name: 'ann'}), (b:Islet {name: 'bob'}) CREATE (a)-[:SEES]->(b)");
        in_lane(&tenant, lane);
        tenant
    };
    let read_peers =
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway {code: 'A'})-[r:SEES]->(b) RETURN d, r, b } RETURN d, r, b";
    let peers = read(&fresh(LANES[0]), &fed, read_peers).expect("read");
    assert!(peers[0].iter().all(|p| PeerRef::of(p).is_some()), "peers: {peers:?}");
    let held = |t: &Graph| {
        (
            ok(t, "MATCH (n) RETURN id(n), labels(n), properties(n), COUNT { (n)--() } ORDER BY id(n)"),
            ok(t, "MATCH ()-[r]->() RETURN id(r), type(r), properties(r) ORDER BY id(r)"),
        )
    };
    let ask = |t: &Graph, q: &str, peer: &Value, installed: bool| {
        let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let params = BTreeMap::from([("e".to_string(), peer.clone())]);
        let go = || run_query(t, &parsed, params.clone()).map(|r| r.rows);
        if installed { with_federation(Some(Arc::clone(&fed)), go) } else { go() }
    };
    for q in [
        "WITH $e AS e MATCH (e)-[:SEES]->(y) RETURN y.name",
        "UNWIND [$e] AS e MATCH (e)-->(y) RETURN y.name",
        "WITH $e AS e MATCH (e) RETURN e.name",
        "WITH $e AS e OPTIONAL MATCH (e)-[:SEES]->(y) RETURN y.name",
        "WITH $e AS e MATCH (e)-[:SEES*1..2]->(y) RETURN y.name",
        "WITH $e AS e MATCH p = shortestPath((e)-[:SEES*]->(y)) RETURN y.name",
        "WITH $e AS e RETURN COUNT { (e)-[:SEES]->() } AS k",
        "WITH $e AS e RETURN EXISTS { (e)-[:SEES]->() } AS k",
        "WITH $e AS e RETURN [(e)-[:SEES]->(y) | y.name] AS k",
        "WITH $e AS e RETURN exists((e)-[:SEES]->()) AS k",
        "WITH $e AS e SET e.seen = true",
        "WITH $e AS e SET e += {seen: true}",
        "WITH $e AS e SET e = {seen: true}",
        "WITH $e AS e SET e:Seen",
        "WITH $e AS e REMOVE e:Islet",
        "WITH $e AS e REMOVE e.name",
        "WITH $e AS e DELETE e",
        "WITH $e AS e DETACH DELETE e",
        "WITH $e AS e MERGE (e)-[:TAKES]->(:Dose)",
        "WITH $e AS e CREATE (e)-[:TAKES]->(:Dose)",
        "WITH $e AS e MATCH (b:Islet {name: 'bob'}) CREATE (b)-[:SEES]->(e)",
        "FOREACH (x IN [$e] | SET x.seen = true)",
        "FOREACH (x IN [$e] | DETACH DELETE x)",
        "WITH [$e] AS es DETACH DELETE es",
        "WITH $e AS e MATCH (b:Islet {name: 'bob'}) SET b = e",
        "WITH $e AS e MATCH (b:Islet {name: 'bob'}) SET b += e",
    ] {
        for lane in LANES {
            for peer in &peers[0] {
                for installed in [false, true] {
                    let tenant = fresh(lane);
                    let before = held(&tenant);
                    let e = ask(&tenant, q, peer, installed).expect_err(q).to_string();
                    assert!(e.contains("another namespace"), "{q} with {peer:?}, {lane:?}, federation {installed}: {e}");
                    assert!(
                        !e.contains("Caraway") && !e.contains("aspirin") && !e.contains("code"),
                        "the refusal says something of the entity: {e}"
                    );
                    assert_eq!(held(&tenant), before, "{q} with {peer:?}, {lane:?}, federation {installed} wrote here");
                }
            }
        }
    }
    // The refusal is a denial, as the walk's is.
    let e = ask(&fresh(LANES[0]), "WITH $e AS e RETURN COUNT { (e)-[:SEES]->() } AS k", &peers[0][0], true)
        .expect_err("refused");
    assert!(matches!(e, RunError::Forbidden(_)), "{e:?}");
    // A peer as a pattern's end, or as its relationship, matches nothing here.
    for q in ["WITH $e AS e MATCH (x:Islet)-[:SEES]->(e) RETURN x.name", "WITH $e AS e MATCH ()-[e]->() RETURN type(e)"] {
        for lane in LANES {
            for peer in &peers[0] {
                let tenant = fresh(lane);
                assert_eq!(ask(&tenant, q, peer, true).expect(q), Vec::<Vec<Value>>::new(), "{q} with {peer:?}, {lane:?}");
            }
        }
    }
}

/// One lane a statement may be claimed by before the matcher sees it.
#[derive(Clone, Copy, Debug)]
struct Lane {
    columnar: bool,
    count_fold: bool,
    /// A 4-wide executor, with every row set split across it.
    wide: bool,
    bind_at_the_breaker: bool,
    late_projection: bool,
}

/// Every lane: each switch on and off.
const LANES: [Lane; 32] = {
    let first = Lane {
        columnar: true,
        count_fold: true,
        wide: false,
        bind_at_the_breaker: true,
        late_projection: true,
    };
    let mut out = [first; 32];
    let mut m = 0;
    while m < 32 {
        out[m] = Lane {
            columnar: m & 1 == 0,
            count_fold: m & 2 == 0,
            wide: m & 4 != 0,
            bind_at_the_breaker: m & 8 == 0,
            late_projection: m & 16 == 0,
        };
        m += 1;
    }
    out
};

fn in_lane(g: &Graph, lane: Lane) {
    g.set_columnar_scans(lane.columnar);
    g.set_chain_count_fold(lane.count_fold);
    if lane.wide {
        g.set_exec(Some(Arc::new(TestExec(4))));
        g.set_parallel_min_rows(1);
    }
    g.set_bind_at_the_breaker(lane.bind_at_the_breaker);
    g.set_late_projection(lane.late_projection);
}
