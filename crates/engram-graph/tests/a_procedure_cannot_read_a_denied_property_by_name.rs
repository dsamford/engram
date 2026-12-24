//! Procedures read no denied property by name (remediation plan M10). A
//! session that may not read `fee` is refused `r.fee` in any position but the
//! final `RETURN`, but a procedure reads properties the statement never spells
//! as an expression: an algorithm's `relationshipWeightProperty` and
//! `writeProperty`, the property a sketch samples, and the index a full-text,
//! vector or sparse search reads, its filter columns among them. Each
//! procedure's catalogue entry now declares what its call names, and a call
//! naming a property the session may not read — in its configuration, or
//! through a cached result computed from one — is refused by name. An index
//! over one is not there for the session, as it is not in its `SHOW INDEXES`:
//! a query over it is refused as one naming no index. `db.propertyKeys` leaves
//! such a property out.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn run_with(
    g: &Graph,
    s: Option<&Arc<AccessScope>>,
    src: &str,
    params: BTreeMap<String, Value>,
) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    with_access(s.cloned(), || run_stmt(g, &stmt, params))
        .map(|r| r.rows)
        .map_err(|e| e.to_string())
}

fn run(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> Result<Vec<Vec<Value>>, String> {
    run_with(g, s, src, BTreeMap::new())
}

fn ok(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> Vec<Vec<Value>> {
    run(g, s, src).unwrap_or_else(|e| panic!("{src}: {e}"))
}

/// Four people in a ring of `KNOWS`, each relationship weighted by an open
/// `w` and a denied `fee`, and holding an open and a denied vector; each
/// person has an open `bio` and a denied `diary`, an open and a denied
/// vector, and an open and a denied sparse vector. A vector or sparse index
/// is declared over each, and over an open one with an open or a denied
/// filter column.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in [
        "CREATE FULLTEXT INDEX bios FOR (n:Person) ON EACH [n.bio]",
        "CREATE FULLTEXT INDEX diaries FOR (n:Person) ON EACH [n.bio, n.diary]",
        "CREATE VECTOR INDEX looks FOR (n:Person) ON (n.look)",
        "CREATE VECTOR INDEX faces FOR (n:Person) ON (n.face)",
        "CREATE VECTOR INDEX looks_by_k FOR (n:Person) ON (n.look) WITH [n.k]",
        "CREATE VECTOR INDEX looks_by_diary FOR (n:Person) ON (n.look) WITH [n.diary]",
        "CREATE VECTOR INDEX known_looks FOR ()-[r:KNOWS]-() ON (r.look)",
        "CREATE VECTOR INDEX known_faces FOR ()-[r:KNOWS]-() ON (r.face)",
        "CREATE SPARSE INDEX words FOR (n:Person) ON (n.words) WITH [n.k]",
        "CREATE SPARSE INDEX words_by_diary FOR (n:Person) ON (n.words) WITH [n.diary]",
        "CREATE SPARSE INDEX hushed FOR (n:Person) ON (n.whispers)",
        "UNWIND range(0, 3) AS i CREATE (:Person {k: i, bio: 'rides a bike', diary: 'owes money', \
           look: [1.0, toFloat(i)], face: [toFloat(i), 1.0], \
           words: engram.sparse([1, 2], [1.0, toFloat(i) + 1.0]), \
           whispers: engram.sparse([1, 2], [toFloat(i) + 1.0, 1.0])})",
        "UNWIND range(0, 3) AS i MATCH (a:Person {k: i}), (b:Person {k: (i + 1) % 4}) \
           CREATE (a)-[:KNOWS {w: 1.0, fee: toFloat(10 * i + 1), look: [1.0, toFloat(i)], face: [toFloat(i), 1.0]}]->(b)",
    ] {
        ok(&g, None, q);
    }
    g
}

fn id_of(g: &Graph, k: i64) -> i64 {
    match ok(g, None, &format!("MATCH (n:Person {{k: {k}}}) RETURN id(n)")).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(i)] => *i,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_procedure_cannot_read_a_denied_property_by_name() {
    let g = graph();
    let (src, dst) = (id_of(&g, 0), id_of(&g, 2));
    // Results computed by a session that may read everything, and cached for
    // the graph — not for the session that computed them.
    ok(&g, None, "CALL engram.algo.pageRank.mutate({relationshipWeightProperty: 'fee', mutateKey: 'by_fee'}) YIELD nodeCount RETURN nodeCount");
    ok(&g, None, "CALL engram.algo.pageRank.mutate({relationshipWeightProperty: 'w', mutateKey: 'by_w'}) YIELD nodeCount RETURN nodeCount");
    ok(
        &g,
        None,
        "MATCH (a:Person)-[r:KNOWS]->(b:Person) \
         WITH collect({source: id(a), target: id(b), weight: r.fee}) AS edges \
         CALL engram.algo.project({name: 'fees', nodeLabels: ['Person'], edges: edges}) YIELD projection \
         CALL engram.algo.pageRank.mutate({projection: projection, mutateKey: 'rows_of_fees'}) YIELD nodeCount \
         RETURN nodeCount",
    );
    // Built from rows reading only `w`, but by a statement that could have
    // read `fee`: what the rows read is not recorded, what the statement could
    // read is, so it is refused too.
    ok(
        &g,
        None,
        "MATCH (a:Person)-[r:KNOWS]->(b:Person) \
         WITH collect({source: id(a), target: id(b), weight: r.w}) AS edges \
         CALL engram.algo.project({name: 'unscoped_ws', nodeLabels: ['Person'], edges: edges}) YIELD projection \
         CALL engram.algo.pageRank.mutate({projection: projection, mutateKey: 'unscoped_rows_of_w'}) YIELD nodeCount \
         RETURN nodeCount",
    );

    let denied =
        Arc::new(AccessScope { denied_props: set(&["fee", "diary", "face", "whispers"]), ..AccessScope::default() });
    let s = Some(&denied);
    let weighted = |alg: &str, extra: &str| {
        format!("CALL engram.algo.{alg}({{relationshipWeightProperty: 'fee'{extra}}}) YIELD nodeId RETURN count(nodeId)")
    };
    let refused = [
        weighted("pageRank.stream", ""),
        weighted("degree.stream", ""),
        weighted("sssp.stream", &format!(", sourceNode: {src}")),
        "CALL engram.algo.degree.stats({relationshipWeightProperty: 'fee'}) YIELD nodeCount RETURN nodeCount".into(),
        "CALL engram.algo.pageRank.mutate({relationshipWeightProperty: 'fee', mutateKey: 'mine'}) YIELD nodeCount RETURN nodeCount".into(),
        format!(
            "CALL engram.algo.kShortestPaths.stream({{relationshipWeightProperty: 'fee', sourceNode: {src}, \
             targetNode: {dst}}}) YIELD totalCost RETURN totalCost"
        ),
        // A name the statement computes is the name the call reads.
        "WITH 'fe' + 'e' AS p CALL engram.algo.pageRank.stream({relationshipWeightProperty: p}) YIELD nodeId RETURN count(nodeId)".into(),
        // Written to is named too, as `SET n.fee` would be.
        "CALL engram.algo.pageRank.write({writeProperty: 'fee'}) YIELD nodesWritten RETURN nodesWritten".into(),
        // A sketch of a property samples its values.
        "CALL engram.stats.property('Person', 'diary') YIELD rows, mostCommon RETURN rows, mostCommon".into(),
    ];
    for q in &refused {
        let e = run(&g, s, q).err().unwrap_or_else(|| panic!("`{q}` was answered"));
        assert!(e.contains("not readable by this session"), "`{q}`: refused by name: {e}");
    }
    // An index over a denied property, among others too, is answered as no
    // index at all: refused as forbidden, it told the session the index
    // exists (`a_hidden_index_and_a_missing_index_are_refused_alike`). So is
    // one whose filter column is denied, though the call filters on nothing,
    // and one over relationships; and so for every procedure that searches
    // an index, the lean `engram.vector.search` that yields only ids among
    // them: each is answered as it answers a name no index holds.
    for (q, index) in [
        ("CALL db.index.fulltext.queryNodes('diaries', 'bike') YIELD node RETURN count(node)", "diaries"),
        ("CALL db.index.vector.queryNodes('faces', 2, [1.0, 1.0]) YIELD node RETURN count(node)", "faces"),
        (
            "CALL db.index.vector.queryRelationships('known_faces', 2, [1.0, 1.0]) YIELD relationship \
             RETURN count(relationship)",
            "known_faces",
        ),
        ("CALL engram.fulltext.search('diaries', 'bike') YIELD node RETURN count(node)", "diaries"),
        ("CALL engram.vector.search('faces', 2, [1.0, 1.0]) YIELD id RETURN count(id)", "faces"),
        ("CALL engram.vector.search('looks_by_diary', 2, [1.0, 1.0]) YIELD id RETURN count(id)", "looks_by_diary"),
        ("CALL engram.sparse.search('hushed', {`1`: 1.0}, 2) YIELD node RETURN count(node)", "hushed"),
        ("CALL engram.sparse.search('words_by_diary', {`1`: 1.0}, 2) YIELD node RETURN count(node)", "words_by_diary"),
    ] {
        let e = run(&g, s, q).err().unwrap_or_else(|| panic!("`{q}` was answered"));
        let unknown = run(&g, s, &q.replace(&format!("'{index}'"), "'no_index_has_this_name'"))
            .expect_err("a name no index holds");
        assert_eq!(e, unknown.replace("no_index_has_this_name", index), "`{q}`: refused as a missing index");
        run(&g, None, q).unwrap_or_else(|e| panic!("`{q}` with no scope: {e}"));
    }
    // The configuration handed as a parameter is held the same way.
    let cfg = Value::Map([("relationshipWeightProperty".to_string(), Value::Str("fee".into()))].into_iter().collect());
    let e = run_with(
        &g,
        s,
        "CALL engram.algo.pageRank.stream($cfg) YIELD nodeId RETURN count(nodeId)",
        [("cfg".to_string(), cfg.clone())].into_iter().collect(),
    )
    .expect_err("a parameter's configuration");
    assert!(e.contains("`fee`"), "{e}");
    // Nothing was written.
    assert!(ok(&g, None, "CALL engram.algo.result.list() YIELD mutateKey RETURN mutateKey").iter().all(|r| r[0] != Value::Str("mine".into())));
    assert_eq!(ok(&g, None, "MATCH ()-[r:KNOWS]->() RETURN sum(r.fee)"), vec![vec![Value::Float(64.0)]]);
    assert_eq!(ok(&g, None, "MATCH (n:Person) WHERE n.fee IS NOT NULL RETURN count(n)"), vec![vec![Value::Int(0)]]);

    // The property keys it may read, and none it may not.
    let keys: BTreeSet<String> = ok(&g, s, "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey")
        .into_iter()
        .map(|r| match &r[0] {
            Value::Str(k) => k.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert!(keys.contains("bio") && keys.contains("w"), "{keys:?}");
    for k in ["fee", "diary", "face", "whispers"] {
        assert!(!keys.contains(k), "db.propertyKeys names `{k}`: {keys:?}");
    }

    // The control: what names no denied property is answered, for this
    // session and with no scope alike.
    let open = [
        "CALL engram.algo.pageRank.stream({relationshipWeightProperty: 'w'}) YIELD nodeId RETURN count(nodeId)".to_string(),
        "CALL engram.algo.wcc.stream({}) YIELD nodeId RETURN count(nodeId)".into(),
        format!("CALL engram.algo.sssp.stream({{relationshipWeightProperty: 'w', sourceNode: {src}}}) YIELD nodeId RETURN count(nodeId)"),
        "CALL db.index.fulltext.queryNodes('bios', 'bike') YIELD node RETURN count(node)".into(),
        "CALL db.index.vector.queryNodes('looks', 4, [1.0, 1.0]) YIELD node RETURN count(node)".into(),
        "CALL engram.algo.result.stream({mutateKey: 'by_w'}) YIELD value RETURN count(value)".into(),
        "CALL engram.stats.property('Person', 'bio') YIELD rows RETURN rows".into(),
        "CALL db.index.vector.queryRelationships('known_looks', 2, [1.0, 1.0]) YIELD relationship \
         RETURN count(relationship)"
            .into(),
        "CALL engram.fulltext.search('bios', 'bike') YIELD node RETURN count(node)".into(),
        "CALL engram.vector.search('looks', 2, [1.0, 1.0]) YIELD id RETURN count(id)".into(),
        "CALL engram.vector.search('looks_by_k', 2, [1.0, 1.0], {filter: {k: 1}}) YIELD id RETURN count(id)".into(),
        "CALL engram.sparse.search('words', {`1`: 1.0}, 2, {filter: {k: 1}}) YIELD node RETURN count(node)".into(),
    ];
    for q in &open {
        let under = run(&g, s, q).unwrap_or_else(|e| panic!("`{q}` under the scope: {e}"));
        assert_eq!(under, ok(&g, None, q), "`{q}`");
        assert_ne!(under, vec![vec![Value::Int(0)]], "`{q}` answered nothing, which proves nothing");
    }
    // The listing names only the results the session is served (F063); with
    // no scope, every one.
    let list = "CALL engram.algo.result.list() YIELD mutateKey RETURN mutateKey ORDER BY mutateKey";
    let keys = |ks: &[&str]| ks.iter().map(|k| vec![Value::Str(k.to_string())]).collect::<Vec<_>>();
    assert_eq!(run(&g, s, list), Ok(keys(&["by_w"])));
    assert_eq!(ok(&g, None, list), keys(&["by_fee", "by_w", "rows_of_fees", "unscoped_rows_of_w"]));
    // And without the scope, every refused call is answered.
    for q in &refused {
        run(&g, None, q).unwrap_or_else(|e| panic!("`{q}` with no scope: {e}"));
    }
    // A result another session computed from one, by name or from rows, is
    // answered as one never cached (`a_withheld_cached_result_is_answered_as_a_missing_one`).
    for key in ["by_fee", "rows_of_fees", "unscoped_rows_of_w"] {
        let q = format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD value RETURN count(value)");
        let e = run(&g, s, &q).expect_err("a withheld result");
        assert!(e.contains("no cached result"), "`{key}`: answered as missing: {e}");
        run(&g, None, &q).unwrap_or_else(|e| panic!("`{q}` with no scope: {e}"));
    }
    // A session's own row-built result is served back to it: its statement
    // could read nothing it may not.
    ok(
        &g,
        s,
        "MATCH (a:Person)-[r:KNOWS]->(b:Person) \
         WITH collect({source: id(a), target: id(b), weight: r.w}) AS edges \
         CALL engram.algo.project({name: 'ws', nodeLabels: ['Person'], edges: edges}) YIELD projection \
         CALL engram.algo.pageRank.mutate({projection: projection, mutateKey: 'rows_of_w'}) YIELD nodeCount \
         RETURN nodeCount",
    );
    assert_eq!(
        ok(&g, s, "CALL engram.algo.result.stream({mutateKey: 'rows_of_w'}) YIELD value RETURN count(value)"),
        vec![vec![Value::Int(4)]]
    );
}

/// `faces` is queried by a session that may read `face`, which warms it, and
/// is then dropped and created again under the same name over `look`, of the
/// same dimension, with nothing written since. The call is held by the new
/// definition, and so let through for a session that may not read `face` —
/// and was answered from the vectors warmed over `face`, ranking every node
/// by it.
#[test]
fn a_vector_index_created_again_is_never_answered_from_the_one_it_replaced() {
    let g = graph();
    let by = |s: Option<&Arc<AccessScope>>, index: &str| {
        ok(&g, s, &format!("CALL db.index.vector.queryNodes('{index}', 4, [1.0, 0.0]) YIELD node, score RETURN node.k, score"))
    };
    let over_face = by(None, "faces");
    for q in ["DROP INDEX faces", "CREATE VECTOR INDEX faces FOR (n:Person) ON (n.look)"] {
        ok(&g, None, q);
    }
    let denied = Arc::new(AccessScope { denied_props: set(&["face"]), ..AccessScope::default() });
    let over_look = by(None, "looks");
    assert_ne!(over_face, over_look, "the two properties rank the nodes alike, which proves nothing");
    assert_eq!(by(Some(&denied), "faces"), over_look, "`faces` is answered over `look`, as `looks` is");
    assert_eq!(by(None, "faces"), over_look, "with no scope too");
}

/// The same for a full-text index: `diaries` over `bio` and `diary` is warmed,
/// then created again over `bio` alone. Nothing has written `bio` since, so
/// the term index built over both was judged current, and a session that may
/// not read `diary` found its words.
#[test]
fn a_fulltext_index_created_again_is_never_answered_from_the_one_it_replaced() {
    let g = graph();
    let search = |s: Option<&Arc<AccessScope>>, index: &str, words: &str| {
        ok(&g, s, &format!("CALL db.index.fulltext.queryNodes('{index}', '{words}') YIELD node, score RETURN node.k, score"))
    };
    assert_eq!(search(None, "diaries", "money").len(), 4, "the diaries hold the word");
    for q in ["DROP INDEX diaries", "CREATE FULLTEXT INDEX diaries FOR (n:Person) ON EACH [n.bio]"] {
        ok(&g, None, q);
    }
    let denied = Arc::new(AccessScope { denied_props: set(&["diary"]), ..AccessScope::default() });
    assert!(search(Some(&denied), "diaries", "money").is_empty(), "a word only a diary holds is found");
    assert!(search(None, "diaries", "money").is_empty(), "with no scope too");
    let bios = search(None, "bios", "bike");
    assert_eq!(bios.len(), 4, "every bio holds the word");
    assert_eq!(search(Some(&denied), "diaries", "bike"), bios, "`diaries` is answered over `bio`, as `bios` is");
}

/// A cached result the session would not be served is answered as one that
/// was never cached, by `engram.algo.result.stream` and `.drop` alike. Refused
/// by name, it confirmed that a result exists under a guessed key — the
/// oracle a hidden index answered as a missing one closes for indexes — and
/// `.drop` removed a result the session could not stream, its `dropped`
/// column answering whether it existed.
#[test]
fn a_withheld_cached_result_is_answered_as_a_missing_one() {
    let g = graph();
    ok(&g, None, "CALL engram.algo.pageRank.mutate({relationshipWeightProperty: 'fee', mutateKey: 'by_fee'}) YIELD nodeCount RETURN nodeCount");
    ok(&g, None, "CALL engram.algo.pageRank.mutate({relationshipWeightProperty: 'w', mutateKey: 'by_w'}) YIELD nodeCount RETURN nodeCount");
    let denied = Arc::new(AccessScope { denied_props: set(&["fee"]), ..AccessScope::default() });
    let s = Some(&denied);
    let stream = |key: &str| format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD value RETURN count(value)");
    let drop = |key: &str| format!("CALL engram.algo.result.drop({{mutateKey: '{key}'}}) YIELD dropped RETURN dropped");
    let withheld = run(&g, s, &stream("by_fee")).expect_err("a withheld result");
    let missing = run(&g, s, &stream("never_cached")).expect_err("a missing result");
    assert_eq!(withheld, missing.replace("never_cached", "by_fee"), "a withheld result is answered as a missing one");
    assert_eq!(ok(&g, s, &drop("by_fee")), ok(&g, s, &drop("never_cached")), "dropped alike");
    assert_eq!(ok(&g, s, &drop("by_fee")), vec![vec![Value::Bool(false)]]);
    // And it was not dropped: the session that may read `fee` is served it.
    assert_eq!(ok(&g, None, &stream("by_fee")), vec![vec![Value::Int(4)]], "a withheld result is left in place");
    // The control: a result the session is served is streamed and dropped.
    assert_eq!(ok(&g, s, &stream("by_w")), vec![vec![Value::Int(4)]]);
    assert_eq!(ok(&g, s, &drop("by_w")), vec![vec![Value::Bool(true)]]);
    assert!(run(&g, None, &stream("by_w")).is_err(), "the served result was dropped");
}

/// A session's `mutate` under a key whose result it would not be served
/// leaves that result where it is (the review of L-1108). It replaced it: a
/// session denied `fee` removed, or swapped its own result in for, the one an
/// unscoped session computed weighted by `fee`, which that session then
/// streamed as its own. Its mutate is answered as any is — refused, it would
/// say the key holds a result — and its result is not kept. A mutate under a
/// key holding one it is served replaces it, as before.
#[test]
fn a_mutate_under_a_withheld_key_leaves_the_result_there() {
    let g = graph();
    let stream = |key: &str| {
        format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD nodeId, value RETURN nodeId, value ORDER BY nodeId")
    };
    ok(&g, None, "CALL engram.algo.pageRank.mutate({relationshipWeightProperty: 'fee', mutateKey: 'by_fee'}) YIELD nodeCount RETURN nodeCount");
    let held = ok(&g, None, &stream("by_fee"));
    let denied = Arc::new(AccessScope { denied_props: set(&["fee"]), ..AccessScope::default() });
    let s = Some(&denied);
    let mutate = |key: &str| format!("CALL engram.algo.wcc.mutate({{mutateKey: '{key}'}}) YIELD mutateKey, nodeCount RETURN mutateKey, nodeCount");
    assert_eq!(
        ok(&g, s, &mutate("by_fee")),
        vec![vec![Value::Str("by_fee".into()), Value::Int(4)]],
        "the mutate is answered as any is"
    );
    assert_eq!(ok(&g, None, &stream("by_fee")), held, "the scoped session's mutate replaced the result it is not served");
    assert!(run(&g, s, &stream("by_fee")).is_err_and(|e| e.contains("no cached result")), "still withheld from it");
    // The control: a result it is served is replaced, and its own is kept.
    ok(&g, None, "CALL engram.algo.pageRank.mutate({mutateKey: 'open'}) YIELD nodeCount RETURN nodeCount");
    ok(&g, s, &mutate("open"));
    let replaced = ok(&g, None, &stream("open"));
    assert_eq!(replaced, ok(&g, s, &stream("open")));
    assert_ne!(replaced, held, "the control: the components are not the ranks");
}
