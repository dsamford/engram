//! Every procedure a program can call answers a `CALL` sent through the
//! embedded library, by the name the book and the catalogue give it, and
//! answers what the procedure promises (the owner's decision, 2026-10-17,
//! item 36; ledger L-1071).
//!
//! # What this guards
//!
//! The docs gate's register (`xtask/surfaces.txt`, remediation plan G7)
//! holds every procedure to a test that drives it as a client or a program
//! does: over Bolt to a server, or through this library. An engine crate's
//! test calls the engine's own API with no session between it and the
//! procedure, so a procedure that answered there, and lost its rows, its
//! columns or its arm on the way through a session, would still pass it.
//! Here each one is called from a session and its answer is checked: against
//! what the fixture's arithmetic gives, or against the same answer reached
//! another way through the same session. The algorithms' grid — fourteen
//! algorithms in four modes, which the book names as a grid — is called name
//! by name. The procedures only a server reaches (a checkpoint, a file
//! export, an embedding provider's batch, an algorithm's published results
//! over Bolt) are held by the server's own tests.

use engram::{Database, Options, Param, Params, Row, Session, Value};

fn db() -> Database {
    Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens")
}

/// What `text` answers, row by row, as the library hands it back.
fn answer(s: &mut Session, text: &str, params: impl Into<Params>) -> Vec<Vec<Value>> {
    s.run(text, params)
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

/// Column `col` of every row, as integers.
fn ints(rows: &[Vec<Value>], col: usize) -> Vec<i64> {
    rows.iter()
        .map(|r| r[col].as_int().unwrap_or_else(|| panic!("an integer: {r:?}")))
        .collect()
}

/// Column `col` of every row, as floats.
fn floats(rows: &[Vec<Value>], col: usize) -> Vec<f64> {
    rows.iter()
        .map(|r| r[col].as_float().unwrap_or_else(|| panic!("a float: {r:?}")))
        .collect()
}

/// Column `col` of every row, as text.
fn strs(rows: &[Vec<Value>], col: usize) -> Vec<String> {
    rows.iter()
        .map(|r| r[col].as_str().unwrap_or_else(|| panic!("text: {r:?}")).to_string())
        .collect()
}

/// A list of floats, as a parameter.
fn floats_param(xs: &[f64]) -> Param {
    Param::List(xs.iter().map(|x| Param::Float(*x)).collect())
}

/// The catalogue's grid, each by the name the book and the catalogue give it.
const GRID: [&str; 56] = [
    "engram.algo.pageRank.stream",
    "engram.algo.pageRank.stats",
    "engram.algo.pageRank.mutate",
    "engram.algo.pageRank.write",
    "engram.algo.wcc.stream",
    "engram.algo.wcc.stats",
    "engram.algo.wcc.mutate",
    "engram.algo.wcc.write",
    "engram.algo.scc.stream",
    "engram.algo.scc.stats",
    "engram.algo.scc.mutate",
    "engram.algo.scc.write",
    "engram.algo.degree.stream",
    "engram.algo.degree.stats",
    "engram.algo.degree.mutate",
    "engram.algo.degree.write",
    "engram.algo.closeness.stream",
    "engram.algo.closeness.stats",
    "engram.algo.closeness.mutate",
    "engram.algo.closeness.write",
    "engram.algo.betweenness.stream",
    "engram.algo.betweenness.stats",
    "engram.algo.betweenness.mutate",
    "engram.algo.betweenness.write",
    "engram.algo.bfs.stream",
    "engram.algo.bfs.stats",
    "engram.algo.bfs.mutate",
    "engram.algo.bfs.write",
    "engram.algo.sssp.stream",
    "engram.algo.sssp.stats",
    "engram.algo.sssp.mutate",
    "engram.algo.sssp.write",
    "engram.algo.triangleCount.stream",
    "engram.algo.triangleCount.stats",
    "engram.algo.triangleCount.mutate",
    "engram.algo.triangleCount.write",
    "engram.algo.localClusteringCoefficient.stream",
    "engram.algo.localClusteringCoefficient.stats",
    "engram.algo.localClusteringCoefficient.mutate",
    "engram.algo.localClusteringCoefficient.write",
    "engram.algo.labelPropagation.stream",
    "engram.algo.labelPropagation.stats",
    "engram.algo.labelPropagation.mutate",
    "engram.algo.labelPropagation.write",
    "engram.algo.louvain.stream",
    "engram.algo.louvain.stats",
    "engram.algo.louvain.mutate",
    "engram.algo.louvain.write",
    "engram.algo.articleRank.stream",
    "engram.algo.articleRank.stats",
    "engram.algo.articleRank.mutate",
    "engram.algo.articleRank.write",
    "engram.algo.eigenvector.stream",
    "engram.algo.eigenvector.stats",
    "engram.algo.eigenvector.mutate",
    "engram.algo.eigenvector.write",
];

/// How many nodes the grid's graph holds.
const NODES: usize = 12;

/// Each algorithm of the grid answers in each of its modes, called
/// standalone over one small graph: two triangles joined by a path, so every
/// algorithm has something to find (components, cycles, triangles,
/// communities, and a source to start from). `stream` answers a row for each
/// node it scores, `stats` one summary row, `mutate` one row naming its key,
/// which `engram.algo.result.stream` then serves, and `write` one row, after
/// which the property it wrote is on the nodes.
#[test]
fn every_algorithm_answers_in_every_mode() {
    let db = db();
    let mut s = db.session().expect("a session");
    answer(&mut s, &format!("UNWIND range(0, {}) AS k CREATE (:N {{k: k}})", NODES - 1), ());
    let edges: Vec<Param> = [(0, 1), (1, 2), (2, 0), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 5), (7, 8), (8, 9), (9, 10), (10, 11), (11, 9)]
        .into_iter()
        .map(|(a, b)| Param::List(vec![Param::Int(a), Param::Int(b)]))
        .collect();
    answer(
        &mut s,
        "UNWIND $edges AS e MATCH (a:N {k: e[0]}), (b:N {k: e[1]}) CREATE (a)-[:R {w: 1.0 + e[0]}]->(b)",
        Params::new().with("edges", Param::List(edges)),
    );
    let source = ints(&answer(&mut s, "MATCH (n:N {k: 0}) RETURN id(n)", ()), 0)[0];
    for (k, name) in GRID.iter().enumerate() {
        let (algorithm, mode) = name.strip_prefix("engram.algo.").and_then(|r| r.rsplit_once('.')).expect("a grid name");
        let from = if matches!(algorithm, "bfs" | "sssp") { format!(", sourceNode: {source}") } else { String::new() };
        let config = match mode {
            "mutate" => format!("{{nodeLabels: ['N'], relationshipTypes: ['R']{from}, mutateKey: 'm{k}'}}"),
            "write" => format!("{{nodeLabels: ['N'], relationshipTypes: ['R']{from}, writeProperty: 'p{k}'}}"),
            _ => format!("{{nodeLabels: ['N'], relationshipTypes: ['R']{from}}}"),
        };
        let answered = answer(&mut s, &format!("CALL {name}({config})"), ());
        match mode {
            "stream" => assert!(!answered.is_empty() && answered.len() <= NODES, "{name}: {} row(s)", answered.len()),
            "stats" => assert_eq!(answered.len(), 1, "{name}: a stats call answers one summary row"),
            "mutate" => {
                assert_eq!(answered.len(), 1, "{name}: a mutate call answers one row");
                let served = answer(
                    &mut s,
                    &format!("CALL engram.algo.result.stream({{mutateKey: 'm{k}'}}) YIELD nodeId RETURN nodeId"),
                    (),
                );
                assert!(!served.is_empty(), "{name}: what it published under its key is not served");
            }
            _ => {
                assert_eq!(answered.len(), 1, "{name}: a write call answers one row");
                let written = ints(&answer(&mut s, &format!("MATCH (n:N) WHERE n.p{k} IS NOT NULL RETURN count(n)"), ()), 0);
                assert!(written[0] > 0, "{name}: no node holds the property it wrote");
            }
        }
    }
    db.close().expect("the database closes");
}

/// The catalogue's introspection answers from the graph: its labels, its
/// property keys and its relationship types, each exactly, and the engine's
/// own name. `db.awaitIndexes`, which a driver calls on connect, answers
/// `true` at once in both of its arities, since an index is built on the
/// read that first needs it.
#[test]
fn the_introspection_procedures_answer_from_the_graph() {
    let db = db();
    let mut s = db.session().expect("a session");
    answer(
        &mut s,
        "CREATE (:Person {name: 'Ada'})-[:KNOWS]->(:Person {name: 'Grace'})-[:DAMS]->(:City {name: 'London'})",
        (),
    );
    let labels = answer(&mut s, "CALL db.labels() YIELD label RETURN label ORDER BY label", ());
    assert_eq!(strs(&labels, 0), ["City", "Person"]);
    let keys = answer(&mut s, "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey", ());
    assert_eq!(strs(&keys, 0), ["name"]);
    let types = answer(
        &mut s,
        "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType ORDER BY relationshipType",
        (),
    );
    assert_eq!(strs(&types, 0), ["DAMS", "KNOWS"]);
    let components = answer(&mut s, "CALL dbms.components() YIELD name, versions RETURN name, versions", ());
    assert_eq!(components.len(), 1, "one component row");
    assert_eq!(components[0][0].as_str(), Some("Engram"));
    let info = answer(&mut s, "CALL db.info() YIELD name RETURN name", ());
    assert_eq!(strs(&info, 0), ["neo4j"], "a namespace's own graph is its home database");
    assert_eq!(components[0][1].view().as_list().map(|l| l.len()), Some(1), "one version string");
    for text in ["CALL db.awaitIndexes()", "CALL db.awaitIndexes(5)"] {
        let r = s.run(text, ()).unwrap_or_else(|e| panic!("`{text}`: {e}")).into_result_set();
        assert_eq!(r.columns(), ["ok".to_string()], "{text}");
        assert_eq!(r.single().and_then(|v| v.as_bool()), Some(true), "{text}");
    }
    answer(&mut s, "CREATE INDEX names FOR (p:Person) ON (p.name)", ());
    let r = s.run("CALL db.awaitIndex('names', 5)", ()).expect("the index is there").into_result_set();
    assert!(r.columns().is_empty(), "it yields nothing");
    assert_eq!(r.into_rows().count(), 0);
    db.close().expect("the database closes");
}

/// APOC's procedures that write: each makes or finds what its Cypher would, and answers it, asked by `YIELD` or not.
#[test]
fn apocs_procedures_that_write_answer_what_they_made() {
    let db = db();
    let mut s = db.session().expect("a session");
    for name in ["Ada", "Grace"] {
        let params = [("name", Param::from(name))];
        let r = s.run("CALL apoc.create.node(['Person'], {name: $name})", params).expect("creates").into_result_set();
        assert_eq!(r.columns(), ["node".to_string()], "a call that ends its statement answers its column");
        assert_eq!(r.into_rows().count(), 1);
    }
    let ends = "MATCH (a:Person {name: 'Ada'}), (b:Person {name: 'Grace'}) ";
    for (call, want) in [
        ("CALL apoc.create.relationship(a, 'KNOWS', {w: 1}, b) YIELD rel RETURN type(rel), rel.w", 1),
        // Found, so its third map is set on it and its second is not.
        ("CALL apoc.merge.relationship(a, 'KNOWS', {w: 1}, {n: 2}, b, {n: 3}) YIELD rel RETURN type(rel), rel.n", 3),
    ] {
        let rows = answer(&mut s, &format!("{ends}{call}"), ());
        assert_eq!((strs(&rows, 0), ints(&rows, 1)), (vec!["KNOWS".to_string()], vec![want]), "{call}");
    }
    for (call, want) in [
        ("MATCH (p:Person) WITH collect(p) AS ps CALL apoc.create.addLabels(ps, ['Pioneer']) YIELD node RETURN count(node)", 2),
        ("CALL apoc.merge.node(['Pioneer'], {name: 'Ada'}, {n: 4}, {n: 5}) YIELD node RETURN node.n", 5),
        ("CALL apoc.merge.node(['Pioneer'], {name: 'Mary'}, {n: 4}, {n: 5}) YIELD node RETURN node.n", 4),
        ("MATCH (p:Pioneer) RETURN count(p)", 3),
        ("MATCH ()-[r:KNOWS]->() RETURN count(r)", 1),
    ] {
        assert_eq!(ints(&answer(&mut s, call, ()), 0), [want], "{call}");
    }
    db.close().expect("the database closes");
}

/// The change feed: the current position, the earliest one, and a query
/// from a position that reports the one change committed since, with its
/// values when asked for them.
#[test]
fn the_change_feed_reports_what_was_committed_since_a_position() {
    let db = db();
    let mut s = db.session().expect("a session");
    let from = strs(&answer(&mut s, "CALL db.cdc.current() YIELD id RETURN id", ()), 0).remove(0);
    let earliest = strs(&answer(&mut s, "CALL db.cdc.earliest() YIELD id RETURN id", ()), 0).remove(0);
    answer(&mut s, "CREATE (:Doc {t: 'x'})", ());
    let since = answer(
        &mut s,
        "CALL db.cdc.query($from, [{select: 'n'}], {includeValues: true}) \
         YIELD id, txId, seq, metadata, event \
         RETURN event.operation AS op, event.state.after.properties.t AS t, seq",
        Params::new().with("from", from),
    );
    assert_eq!(since.len(), 1, "one change since the position: {since:?}");
    assert_eq!((since[0][0].as_str(), since[0][1].as_str(), since[0][2].as_int()), (Some("c"), Some("x"), Some(0)));
    // The earliest position reaches back at least as far.
    let all = answer(
        &mut s,
        "CALL db.cdc.query($from) YIELD event RETURN event.operation AS op",
        Params::new().with("from", earliest),
    );
    assert_eq!(strs(&all, 0).last().map(String::as_str), Some("c"), "{all:?}");
    db.close().expect("the database closes");
}

/// Vectors are written by the two procedures that set them, on a node and
/// on a relationship, and searched through both indexes: nearest first, and
/// over a candidate set a statement matched.
#[test]
fn the_vector_procedures_write_vectors_and_search_them() {
    let db = db();
    let mut s = db.session().expect("a session");
    answer(&mut s, "CREATE VECTOR INDEX v FOR (d:Doc) ON d.e", ());
    answer(&mut s, "CREATE VECTOR INDEX rv FOR ()-[r:NEAR]-() ON r.e", ());
    answer(&mut s, "UNWIND range(0, 3) AS i CREATE (:Doc {i: i})", ());
    for (i, e) in [(0, [1.0, 0.0, 0.0]), (1, [0.9, 0.1, 0.0]), (2, [0.2, 1.0, 0.0]), (3, [0.0, 0.0, 1.0])] {
        // As the last clause the procedure answers no rows.
        let set = answer(
            &mut s,
            "MATCH (d:Doc {i: $i}) CALL db.create.setNodeVectorProperty(d, 'e', $e)",
            Params::new().with("i", i).with("e", floats_param(&e)),
        );
        assert!(set.is_empty(), "{set:?}");
    }
    let near = answer(
        &mut s,
        "CALL engram.vector.search('v', 2, [1.0, 0.0, 0.0]) YIELD node, score RETURN node.i AS i, score",
        (),
    );
    assert_eq!(ints(&near, 0), [0, 1], "nearest first");
    let scores = floats(&near, 1);
    assert!(scores[0] >= scores[1], "{scores:?}");
    // Over the candidates a statement matched: of docs 2 and 3, doc 2 leans
    // towards the query.
    let among = answer(
        &mut s,
        "MATCH (d:Doc) WHERE d.i >= 2 WITH collect(d) AS candidates \
         CALL engram.vector.search('v', 1, [1.0, 0.0, 0.0], {ids: candidates}) YIELD node RETURN node.i",
        (),
    );
    assert_eq!(ints(&among, 0), [2]);

    answer(&mut s, "MATCH (a:Doc {i: 0}), (b:Doc {i: 1}) CREATE (a)-[:NEAR {k: 'ab'}]->(b)", ());
    answer(&mut s, "MATCH (c:Doc {i: 2}), (d:Doc {i: 3}) CREATE (c)-[:NEAR {k: 'cd'}]->(d)", ());
    for (k, e) in [("ab", [1.0, 0.0]), ("cd", [0.0, 1.0])] {
        answer(
            &mut s,
            "MATCH ()-[r:NEAR {k: $k}]->() CALL db.create.setRelationshipVectorProperty(r, 'e', $e)",
            Params::new().with("k", k).with("e", floats_param(&e)),
        );
    }
    let rel = answer(
        &mut s,
        "CALL db.index.vector.queryRelationships('rv', 1, [0.9, 0.1]) YIELD relationship, score \
         RETURN relationship.k",
        (),
    );
    assert_eq!(strs(&rel, 0), ["ab"]);
    db.close().expect("the database closes");
}

/// Text is found by the two fulltext procedures, which agree, and a learned
/// sparse vector by its index, which ranks as scoring each by hand ranks.
#[test]
fn the_text_procedures_rank_what_they_find() {
    let db = db();
    let mut s = db.session().expect("a session");
    answer(&mut s, "CREATE FULLTEXT INDEX docs FOR (d:Doc) ON EACH [d.title]", ());
    answer(&mut s, "CREATE (:Doc {name: 'rare', title: 'quasar database'})", ());
    answer(&mut s, "UNWIND range(0, 19) AS i CREATE (:Doc {name: 'common' + i, title: 'database database database'})", ());
    let classic = answer(
        &mut s,
        "CALL db.index.fulltext.queryNodes('docs', 'quasar') YIELD node, score RETURN node.name, id(node), score",
        (),
    );
    assert_eq!(strs(&classic, 0), ["rare"], "only one title holds the rare term");
    let lean = answer(
        &mut s,
        "CALL engram.fulltext.search('docs', 'quasar') YIELD node, id, score RETURN node.name, id, score",
        (),
    );
    assert_eq!(lean, classic, "the two fulltext procedures answer alike");
    let common = answer(
        &mut s,
        "CALL engram.fulltext.search('docs', 'database', {limit: 5}) YIELD id RETURN id",
        (),
    );
    assert_eq!(common.len(), 5, "the limit is kept");

    answer(&mut s, "CREATE SPARSE INDEX lex FOR (p:Passage) ON (p.v)", ());
    answer(
        &mut s,
        "CREATE (:Passage {i: 0, v: engram.sparse({`1`: 1.0, `2`: 0.5})}), \
                (:Passage {i: 1, v: engram.sparse({`1`: 0.25, `3`: 2.0})}), \
                (:Passage {i: 2, v: engram.sparse({`2`: 3.0})})",
        (),
    );
    let searched = answer(
        &mut s,
        "CALL engram.sparse.search('lex', {`1`: 1.0, `2`: 0.5}, 3) YIELD node, score RETURN node.i AS i, score",
        (),
    );
    // By hand: 0.5 * 3.0, then 1.0 * 1.0 + 0.5 * 0.5, then 1.0 * 0.25.
    assert_eq!(ints(&searched, 0), [2, 0, 1]);
    for (got, want) in floats(&searched, 1).into_iter().zip([1.5, 1.25, 0.25]) {
        assert!((got - want).abs() < 1e-9, "{got} against {want}");
    }
    db.close().expect("the database closes");
}

/// A hybrid search answers as fusing its two searches by hand does, by the
/// rule the book gives: `rrf = Σ weight / (60 + rank)` over the sources that
/// returned a node, summed in source order and sorted stably, and `score`
/// that over the best one's.
#[test]
fn a_hybrid_search_answers_as_fusing_its_searches_by_hand() {
    let db = db();
    let mut s = db.session().expect("a session");
    answer(&mut s, "CREATE VECTOR INDEX dense FOR (d:Doc) ON d.e", ());
    answer(&mut s, "CREATE FULLTEXT INDEX text FOR (d:Doc) ON EACH [d.body]", ());
    let words = ["graph", "vector", "search", "tenant", "index"];
    for i in 0..20u32 {
        let (x, y) = ((f64::from(i) * 0.37).sin(), (f64::from(i) * 0.37).cos());
        answer(
            &mut s,
            "CREATE (:Doc {i: $i, e: $e, body: $body})",
            Params::new()
                .with("i", i)
                .with("e", floats_param(&[x, y, 0.5]))
                .with("body", format!("{} {}", words[(i % 5) as usize], words[((i / 5) % 5) as usize])),
        );
    }
    let q = floats_param(&[0.2, 0.9, 0.5]);
    let fused = answer(
        &mut s,
        "CALL engram.search.hybrid({sources: [
            {name: 'dense', vector: [{index: 'dense', query: $q, k: 6}]},
            {name: 'lexical', fulltext: {index: 'text', query: 'graph search', k: 6}}
         ], limit: 4})
         YIELD node, score, rrf, sources, overlap
         RETURN id(node), score, rrf, sources, overlap",
        Params::new().with("q", q.clone()),
    );
    // By hand: each search through the same session, then the book's rule.
    let dense = ints(&answer(&mut s, "CALL engram.vector.search('dense', 6, $q) YIELD id RETURN id", Params::new().with("q", q)), 0);
    let lexical = ints(
        &answer(&mut s, "CALL engram.fulltext.search('text', 'graph search', {limit: 6}) YIELD id RETURN id", ()),
        0,
    );
    let mut by_hand: Vec<(i64, f64, Vec<&str>)> = Vec::new();
    for (source, ids) in [("dense", &dense), ("lexical", &lexical)] {
        for (rank, id) in ids.iter().enumerate() {
            let add = 1.0 / (60.0 + (rank + 1) as f64);
            match by_hand.iter_mut().find(|(n, _, _)| n == id) {
                Some((_, rrf, from)) => {
                    *rrf += add;
                    from.push(source);
                }
                None => by_hand.push((*id, add, vec![source])),
            }
        }
    }
    by_hand.sort_by(|a, b| b.1.total_cmp(&a.1));
    let best = by_hand[0].1;
    let overlap = by_hand.iter().filter(|(_, _, from)| from.len() > 1).count() as f64 / by_hand.len() as f64;
    assert!(overlap > 0.0, "the two searches share no node, so the fusion is not tested: {by_hand:?}");
    assert_eq!(fused.len(), 4, "the limit");
    for (row, (id, rrf, from)) in fused.iter().zip(&by_hand) {
        assert_eq!(row[0].as_int(), Some(*id), "{fused:?} against {by_hand:?}");
        let (score, got_rrf, got_overlap) = (row[1].as_float(), row[2].as_float(), row[4].as_float());
        assert!(got_rrf.is_some_and(|r| (r - rrf).abs() < 1e-12), "{got_rrf:?} against {rrf}");
        assert!(score.is_some_and(|v| (v - rrf / best).abs() < 1e-12), "normalised over the whole result: {score:?}");
        assert!(got_overlap.is_some_and(|o| (o - overlap).abs() < 1e-12), "{got_overlap:?} against {overlap}");
        let sources: Vec<String> = row[3]
            .view()
            .as_list()
            .expect("a list")
            .iter()
            .map(|v| v.as_str().expect("a source's name").to_string())
            .collect();
        assert_eq!(sources, *from);
    }
    db.close().expect("the database closes");
}

/// A late-interaction rerank returns what scoring each candidate's token
/// matrix against the query's by hand returns, best first.
#[test]
fn a_rerank_returns_what_scoring_each_candidate_by_hand_returns() {
    let db = db();
    let mut s = db.session().expect("a session");
    let rows = |seed: u32, n: u32| {
        Param::List(
            (0..n)
                .map(|r| floats_param(&(0..4).map(|c| (f64::from(seed * 7 + r * 3 + c) * 0.91).sin()).collect::<Vec<_>>()))
                .collect(),
        )
    };
    for i in 0..8u32 {
        answer(
            &mut s,
            "CREATE (:Passage {i: $i, m: engram.matrix($rows, 4, FLOAT16)})",
            Params::new().with("i", i).with("rows", rows(i, 3)),
        );
    }
    let q = Params::new().with("q", rows(100, 2));
    let by_hand = answer(
        &mut s,
        "MATCH (p:Passage) RETURN p.i AS i, engram.maxsim($q, p.m) AS s ORDER BY s DESC, id(p) LIMIT 3",
        q.clone(),
    );
    let reranked = answer(
        &mut s,
        "MATCH (p:Passage) WITH collect(p) AS ps \
         CALL engram.rerank.maxsim($q, ps, {property: 'm', k: 3}) YIELD node, score RETURN node.i AS i, score",
        q,
    );
    assert_eq!(by_hand.len(), 3);
    assert_eq!(reranked, by_hand);
    db.close().expect("the database closes");
}

/// The `k` shortest loopless routes come back cheapest first, over the
/// stored weights and over the same weights projected from rows.
#[test]
fn the_routes_come_back_cheapest_first_from_the_store_and_from_rows() {
    let db = db();
    let mut s = db.session().expect("a session");
    // s -> a -> t (cost 2), s -> b -> t (cost 3), s -> c -> t (cost 10).
    answer(
        &mut s,
        "CREATE (s:N {name: 's'}), (t:N {name: 't'}), (a:N {name: 'a'}), (b:N {name: 'b'}), (c:N {name: 'c'}), \
                (s)-[:R {w: 1.0}]->(a), (a)-[:R {w: 1.0}]->(t), (s)-[:R {w: 1.0}]->(b), (b)-[:R {w: 2.0}]->(t), \
                (s)-[:R {w: 5.0}]->(c), (c)-[:R {w: 5.0}]->(t)",
        (),
    );
    let stored = answer(
        &mut s,
        "MATCH (s:N {name: 's'}), (t:N {name: 't'}) \
         CALL engram.algo.kShortestPaths.stream({nodeLabels: ['N'], relationshipTypes: ['R'], \
           relationshipWeightProperty: 'w', orientation: 'UNDIRECTED', sourceNode: id(s), targetNode: id(t), k: 3}) \
         YIELD index, totalCost RETURN index, totalCost",
        (),
    );
    assert_eq!(ints(&stored, 0), [0, 1, 2], "`index` numbers the routes in the order they are returned");
    assert_eq!(floats(&stored, 1), [2.0, 3.0, 10.0], "cheapest first");
    let projected = answer(
        &mut s,
        "MATCH (a:N)-[r:R]->(b:N) \
         WITH collect({source: id(a), target: id(b), weight: r.w}) AS edges \
         CALL engram.algo.project({name: 'g', nodeLabels: ['N'], edges: edges, orientation: 'UNDIRECTED'}) \
         YIELD projection \
         MATCH (s:N {name: 's'}), (t:N {name: 't'}) \
         CALL engram.algo.kShortestPaths.stream({projection: projection, sourceNode: id(s), targetNode: id(t), k: 3}) \
         YIELD index, totalCost RETURN index, totalCost",
        (),
    );
    assert_eq!(projected, stored, "the same weights, projected from rows, give the same routes");
    db.close().expect("the database closes");
}

/// A named snapshot pins the graph as it stood, a statement reads it there
/// while the graph moves on, the pin is listed, and released.
#[test]
fn a_named_snapshot_is_pinned_read_listed_and_released() {
    let db = db();
    let mut s = db.session().expect("a session");
    answer(&mut s, "UNWIND range(1, 3) AS i CREATE (:Person {i: i})", ());
    let pinned = answer(&mut s, "CALL engram.snapshot.pin('eval-set', 3600) YIELD name, bookmark RETURN name, bookmark", ());
    assert_eq!(strs(&pinned, 0), ["eval-set"]);
    let bookmark = strs(&pinned, 1).remove(0);
    answer(&mut s, "UNWIND range(4, 5) AS i CREATE (:Person {i: i})", ());
    let then = answer(
        &mut s,
        "CALL engram.snapshot.run($bookmark, 'MATCH (p:Person) RETURN count(p) AS n, $k AS k', {k: 7}) \
         YIELD value RETURN value.n AS n, value.k AS k",
        Params::new().with("bookmark", bookmark.clone()),
    );
    assert_eq!((ints(&then, 0), ints(&then, 1)), (vec![3], vec![7]), "the graph as it stood at the pin");
    assert_eq!(ints(&answer(&mut s, "MATCH (p:Person) RETURN count(p)", ()), 0), [5], "and as it stands");
    let listed = answer(
        &mut s,
        "CALL engram.snapshot.list() YIELD name, bookmark, expiresInSeconds RETURN name, bookmark, expiresInSeconds",
        (),
    );
    assert_eq!((strs(&listed, 0), strs(&listed, 1)), (vec!["eval-set".to_string()], vec![bookmark]));
    assert!(ints(&listed, 2)[0] > 3500, "{listed:?}");
    let released = answer(&mut s, "CALL engram.snapshot.release('eval-set') YIELD released RETURN released", ());
    assert_eq!(released[0][0].as_bool(), Some(true));
    assert!(answer(&mut s, "CALL engram.snapshot.list() YIELD name RETURN name", ()).is_empty(), "the pin is gone");
    db.close().expect("the database closes");
}

/// An adopted identity is the node's element id: `elementId()` answers it, a
/// seek by it (one id or a list) finds the node, the property map never shows
/// it, and a second, different identity for the node is refused while the same
/// one again is harmless.
#[test]
fn an_adopted_identity_is_the_nodes_element_id() {
    let db = db();
    let mut s = db.session().expect("a session");
    answer(&mut s, "UNWIND range(1, 2) AS i CREATE (:Person {i: i})", ());
    let adopt = "MATCH (p:Person {i: 1}) CALL engram.identity.adopt(p, $x) YIELD node RETURN p.i";
    let neo = Params::new().with("x", "4:neo:17");
    assert_eq!(ints(&answer(&mut s, adopt, neo.clone()), 0), [1]);
    assert_eq!(
        strs(&answer(&mut s, "MATCH (p:Person {i: 1}) RETURN elementId(p)", ()), 0),
        ["4:neo:17"],
        "the identity in place of the native id"
    );
    // A node the rows hold carries it too, as the statement read it.
    let set = s.run("MATCH (p:Person) RETURN p ORDER BY p.i", ()).expect("the people").into_result_set();
    let named: Vec<&String> = set.node_identities().values().collect();
    assert_eq!(named, ["4:neo:17"], "the adopted node, and only it, is named by its identity");
    let native = strs(&answer(&mut s, "MATCH (p:Person {i: 2}) RETURN elementId(p)", ()), 0).remove(0);
    assert!(native.starts_with("n:"), "a node without one keeps its native id: {native}");
    assert_eq!(
        ints(&answer(&mut s, "MATCH (p) WHERE elementId(p) = '4:neo:17' RETURN p.i", ()), 0),
        [1],
        "a seek by the identity"
    );
    let both = Params::new().with("xs", Param::List(vec![Param::from("4:neo:17"), Param::from(native.as_str())]));
    let mut found = ints(&answer(&mut s, "MATCH (p) WHERE elementId(p) IN $xs RETURN p.i", both), 0);
    found.sort_unstable();
    assert_eq!(found, [1, 2], "a list of identities and native ids");
    assert_eq!(
        strs(&answer(&mut s, "MATCH (p:Person {i: 1}) UNWIND keys(p) AS k RETURN k", ()), 0),
        ["i"],
        "never a property"
    );
    assert_eq!(ints(&answer(&mut s, adopt, neo), 0), [1], "the same identity again does nothing");
    let yielded = "MATCH (p:Person {i: 1}) CALL engram.identity.adopt(p, '4:neo:17') YIELD node RETURN elementId(node)";
    assert_eq!(strs(&answer(&mut s, yielded, ()), 0), ["4:neo:17"], "it yields the node it named");
    s.run(adopt, Params::new().with("x", "4:neo:18")).expect_err("a second, different identity is refused");
    db.close().expect("the database closes");
}

/// A property's sketch counts the label's members and the values they hold,
/// most common first.
#[test]
fn a_propertys_sketch_counts_its_values() {
    let db = db();
    let mut s = db.session().expect("a session");
    answer(
        &mut s,
        "UNWIND range(1, 10) AS i CREATE (:Marble {status: CASE WHEN i <= 7 THEN 'open' ELSE 'done' END})",
        (),
    );
    answer(&mut s, "CREATE (:Marble)", ());
    let sketch = answer(
        &mut s,
        "CALL engram.stats.property('Marble', 'status') YIELD rows, nonNull, mostCommon RETURN rows, nonNull, mostCommon",
        (),
    );
    assert_eq!((ints(&sketch, 0), ints(&sketch, 1)), (vec![11], vec![10]), "{sketch:?}");
    let common = sketch[0][2].view().as_list().expect("a list");
    let first = common.get(0).and_then(|v| v.as_map()).expect("{value, frequency}");
    assert_eq!(first.get("value").and_then(|v| v.as_str()), Some("open"), "{sketch:?}");
    db.close().expect("the database closes");
}

/// A graph's constraint markers are checked member by member and counted by
/// constraint: a constraint that holds answers the members read, the one
/// with no value (no marker is owed for it), and no fault; and the check is
/// refused in a transaction that has written.
#[test]
fn a_constraints_markers_are_checked_by_constraint() {
    let db = db();
    let mut s = db.session().expect("a session");
    answer(&mut s, "CREATE CONSTRAINT task_key FOR (t:Marble) REQUIRE t.key IS UNIQUE", ());
    answer(&mut s, "UNWIND range(1, 5) AS i CREATE (:Marble {key: i})", ());
    answer(&mut s, "CREATE (:Marble)", ());
    let check = "CALL engram.constraints.check() \
                 YIELD constraint, state, members, noMarkerOwed, unmarked, shared, mismatched, sample \
                 RETURN constraint, state, members, noMarkerOwed, unmarked, shared, mismatched, size(sample)";
    let checked = answer(&mut s, check, ());
    assert_eq!(strs(&checked, 0), ["task_key"], "{checked:?}");
    assert_eq!(strs(&checked, 1), ["checked"], "{checked:?}");
    assert_eq!((ints(&checked, 2), ints(&checked, 3)), (vec![6], vec![1]), "{checked:?}");
    for fault in 4..8 {
        assert_eq!(ints(&checked, fault), [0], "column {fault}: {checked:?}");
    }
    // In a transaction that has written it is refused, by name.
    let mut tx = s.begin().expect("a transaction");
    tx.run("CREATE (:Marble {key: 6})", ()).expect("a write");
    let refused = tx
        .run(check, ())
        .expect_err("the check ran in a transaction that had written")
        .to_string();
    assert!(refused.contains("a transaction that has written"), "{refused}");
    tx.rollback().expect("rolled back");
    assert_eq!(ints(&answer(&mut s, check, ()), 2), [6]);
    db.close().expect("the database closes");
}
