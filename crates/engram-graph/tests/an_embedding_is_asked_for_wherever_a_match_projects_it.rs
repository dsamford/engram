//! `ai.text.embed` over what a MATCH found is answered wherever it stands: projected alone or inside another call, sorted
//! by, grouped, in a WHERE, carried by a WITH. The roads that answer a MATCH from columns hold no graph, and so no
//! provider, and leave such a statement to the ones that do.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::embed::{EmbedError, Embedded, Embedder};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Two coordinates for a text, the first how long it is; and what it was sent.
struct Provider(Mutex<Vec<String>>);

impl Embedder for Provider {
    fn embed(&self, texts: &[String], _: Option<&str>) -> Result<Embedded, EmbedError> {
        self.0.lock().expect("lock").extend(texts.iter().cloned());
        Ok(Embedded { space: "test@1".into(), vectors: texts.iter().map(|t| vec![t.len() as f32, 1.0]).collect() })
    }
}

/// The first coordinate of `x`'s embedding, whole.
fn first(x: &str) -> String {
    format!("toInteger(toFloatList(ai.text.embed({x}, 'p'))[0])")
}

#[test]
fn a_text_a_match_found_is_embedded_wherever_it_stands() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let provider = Arc::new(Provider(Mutex::default()));
    g.set_embedder("p", Some(Arc::clone(&provider) as Arc<dyn Embedder>));
    let run = |q: &str| run_query(&g, &parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}")), BTreeMap::new());
    run("CREATE (a:Memo {k: 1, t: 'one'})-[:NEXT]->(:Memo {k: 2, t: 'three'})").expect("written");
    let (n, m) = (first("n.t"), first("m.t"));
    for q in [
        format!("MATCH (n:Memo) RETURN {n} AS x ORDER BY n.k"),
        format!("MATCH (n:Memo) RETURN {n} AS x ORDER BY {n}"),
        format!("MATCH (n:Memo) WITH n, {n} AS x RETURN x ORDER BY n.k"),
        format!("MATCH (n:Memo) WHERE {n} > 0 RETURN size(n.t) AS x ORDER BY n.k"),
        format!("MATCH (n:Memo) WITH {n} AS x, count(*) AS c RETURN x ORDER BY x"),
        format!("MATCH (n:Memo {{k: 1}})-[:NEXT]->(m:Memo) UNWIND [{n}, {m}] AS x RETURN x"),
        format!("MATCH (n:Memo {{k: 1}}) RETURN {n} AS x UNION ALL MATCH (m:Memo {{k: 2}}) RETURN {m} AS x"),
    ] {
        provider.0.lock().expect("lock").clear();
        let rows = run(&q).unwrap_or_else(|e| panic!("an embedding was refused where it stands: `{q}`: {e}")).rows;
        assert_eq!(rows, [[Value::Int(3)], [Value::Int(5)]], "`{q}`");
        let mut sent = provider.0.lock().expect("lock").clone();
        sent.sort();
        sent.dedup();
        assert_eq!(sent, ["one", "three"], "`{q}`");
    }
}

/// A WHERE that a cheap operand has decided sends no text: not for a row the conjunct before the embedding drops, nor for
/// one the disjunct before it keeps, and not earlier in the pattern than the conjunct before it is judged.
#[test]
fn no_text_is_sent_for_a_row_the_where_had_decided_before_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let provider = Arc::new(Provider(Mutex::default()));
    g.set_embedder("p", Some(Arc::clone(&provider) as Arc<dyn Embedder>));
    let run = |q: &str| {
        run_query(&g, &parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}")), BTreeMap::new())
            .unwrap_or_else(|e| panic!("`{q}`: {e}"))
            .rows
    };
    run("CREATE (:Memo {k: 1, t: 'one'})-[:NEXT]->(:Memo {k: 2, t: 'three'})-[:NEXT]->(:Memo {k: 3, t: 'seventh'})");
    // More relationships than a hop reads one by one.
    run("MATCH (a:Memo {k: 1}) UNWIND range(1, 200) AS i CREATE (a)-[:NOTED {t: 'slip'}]->(:Slip {k: i})");
    let (n, b, r) = (first("n.t"), first("b.t"), first("r.t"));
    let cases: [(String, &[i64], &[&str]); 7] = [
        (format!("MATCH (n:Memo) WHERE n.k = 1 AND {n} > 0 RETURN n.k AS x"), &[1], &["one"]),
        (format!("MATCH (n:Memo) WITH n, n.k AS k WHERE k = 1 AND {n} > 0 RETURN k AS x"), &[1], &["one"]),
        (format!("MATCH (n:Memo) WITH n, n.k AS k WHERE k = 1 AND ({n} > 0 AND k < 9) RETURN k AS x"), &[1], &["one"]),
        (format!("MATCH (n:Memo) WHERE n.k > 1 OR {n} = 9 RETURN n.k AS x ORDER BY x"), &[2, 3], &["one"]),
        (format!("MATCH (n:Memo) WHERE n.k > 8 AND {n} > 0 RETURN n.k AS x"), &[], &[]),
        (format!("MATCH (a:Memo)-[:NEXT]->(b)-[:NEXT]->(c) WHERE c.k > 8 AND {b} > 0 RETURN c.k AS x"), &[], &[]),
        (format!("MATCH (a:Memo {{k: 1}})-[r:NOTED]->(s) WHERE s.k < 0 AND {r} > 0 RETURN s.k AS x"), &[], &[]),
    ];
    for (q, answer, texts) in cases {
        provider.0.lock().expect("lock").clear();
        let rows = run(&q);
        assert_eq!(rows, answer.iter().map(|&x| vec![Value::Int(x)]).collect::<Vec<_>>(), "`{q}`");
        let sent = provider.0.lock().expect("lock").clone();
        assert_eq!(sent, texts, "a text was sent for a row the WHERE had decided: `{q}`");
    }
}

/// Nor is one asked ahead of its place by a road that judges a condition apart from its row: a body's own condition over
/// every node of a label, or over every path of the body; a WHERE before its projection or its DISTINCT; a quantifier on
/// the walk; a comprehension's condition on its row alone. Each asks for what the statement as it is written comes to.
#[test]
fn no_road_asks_for_an_embedding_ahead_of_its_place() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let provider = Arc::new(Provider(Mutex::default()));
    g.set_embedder("p", Some(Arc::clone(&provider) as Arc<dyn Embedder>));
    let index = parse_any("CREATE INDEX memo_g FOR (n:Memo) ON (n.g)").expect("parse");
    run_stmt(&g, &index, BTreeMap::new()).expect("index");
    let run = |q: &str| {
        run_query(&g, &parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}")), BTreeMap::new())
            .unwrap_or_else(|e| panic!("`{q}`: {e}"))
            .rows
    };
    run("CREATE (:Memo {k: 1, g: 'all', t: 'one'})-[:NEXT]->(:Memo {k: 2, g: 'all', t: 'three'})\
         -[:NEXT]->(:Memo {k: 3, g: 'all', t: 'seventh'})");
    run("MATCH (a:Memo {k: 1}) UNWIND range(1, 200) AS i CREATE (a)-[:NOTED {t: 'slip'}]->(:Slip {k: i})");
    let (n, x, m, r, y) = (first("n.t"), first("x.t"), first("m.t"), first("r.t"), first("toString(y)"));
    let cases: [(&str, String, &[i64], &[&str]); 9] = [
        (
            "a body's own condition",
            format!("MATCH (m:Memo {{k: 1}}) WHERE EXISTS {{ MATCH (n:Memo) WHERE n.k = m.k + 1 AND {n} = 5 }} RETURN m.k AS x"),
            &[1],
            &["three"],
        ),
        (
            "a body's end",
            format!(
                "MATCH (a:Memo) WHERE a.k < 3 AND EXISTS {{ MATCH (x:Memo {{g: 'all'}})-[:NEXT]->(a) WHERE {x} > 0 }} \
                 RETURN a.k AS x"
            ),
            &[2],
            &["one"],
        ),
        (
            "a WHERE after its projection",
            format!("MATCH (n:Memo) WITH n, n.k + 1 AS z WHERE z = 2 AND {n} > 0 RETURN z AS x"),
            &[2],
            &["one"],
        ),
        (
            "a WHERE after a DISTINCT",
            format!("MATCH (n:Memo)-[:NOTED]->(s:Slip) WITH DISTINCT n WHERE {n} > 0 RETURN n.k AS x"),
            &[1],
            &["one"],
        ),
        (
            "a quantifier over a hop",
            format!("MATCH (a:Memo {{k: 1}})-[r:NOTED*1..2]->(s) WHERE s.k < 0 AND all(x IN r WHERE {x} > 0) RETURN s.k AS x"),
            &[],
            &[],
        ),
        (
            "a comprehension's condition",
            // Of a name its pattern does not hold, so that it is the same for every match.
            format!("MATCH (m:Memo {{k: 2}}) RETURN size([(a:Memo)-[:NOTED]->(s) WHERE s.k < 0 AND {m} > 0 | s.k]) AS x"),
            &[0],
            &[],
        ),
        (
            "a comprehension of which some matches are dropped",
            format!("MATCH (m:Memo {{k: 2}}) RETURN size([(a:Memo)-[r:NOTED]->(s) WHERE s.k < 3 AND {r} > 0 | s.k]) AS x"),
            &[2],
            &["slip", "slip"],
        ),
        (
            "a list's comprehension",
            format!("MATCH (m:Memo {{k: 2}}) RETURN size([y IN range(1, 5) WHERE y > 9 AND {m} > 0 | y]) AS x"),
            &[0],
            &[],
        ),
        (
            "a list's comprehension of which some are dropped",
            format!("MATCH (m:Memo {{k: 2}}) RETURN size([y IN range(1, 5) WHERE y > 3 AND {y} > 0 | y]) AS x"),
            &[2],
            &["4", "5"],
        ),
    ];
    for (what, q, answer, texts) in cases {
        provider.0.lock().expect("lock").clear();
        let rows = run(&q);
        assert_eq!(rows, answer.iter().map(|&x| vec![Value::Int(x)]).collect::<Vec<_>>(), "`{q}`");
        let sent = provider.0.lock().expect("lock").clone();
        assert_eq!(sent, texts, "{what} sent a text ahead of its place: `{q}`");
    }
}

/// Three memos, each leading to the next, `n` slips the first one notes and one more the last one leads to; and the
/// provider.
fn graph_of(n: i64) -> (Graph, Arc<Provider>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let provider = Arc::new(Provider(Mutex::default()));
    g.set_embedder("p", Some(Arc::clone(&provider) as Arc<dyn Embedder>));
    for q in [
        "CREATE INDEX memo_g FOR (n:Memo) ON (n.g)",
        "CREATE INDEX slip_v FOR (s:Slip) ON (s.v)",
        "CREATE INDEX noted_v FOR ()-[r:NOTED]-() ON (r.v)",
        "CREATE POINT INDEX slip_at FOR (s:Slip) ON (s.at)",
        "CREATE (:Memo {k: 1, g: 'one', t: 'one'})-[:NEXT]->(:Memo {k: 2, g: 'two', t: 'three'})\
         -[:NEXT]->(:Memo {k: 3, g: 'three', t: 'seventh'})",
        // No slip leads anywhere, though the type is one that is used.
        "MATCH (a:Memo {k: 3}) CREATE (a)-[:LOST]->(:Slip {k: 0, j: 0, v: 0, at: point({x: 0.0, y: 1.0})})",
    ] {
        run_stmt(&g, &parse_any(q).unwrap_or_else(|e| panic!("`{q}`: {e}")), BTreeMap::new())
            .unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    let q = format!(
        "MATCH (a:Memo {{k: 1}}) UNWIND range(1, {n}) AS i \
         CREATE (a)-[:NOTED {{v: i}}]->(:Slip {{k: i, j: 0, v: i, at: point({{x: toFloat(i), y: 1.0}})}})"
    );
    run_query(&g, &parse_statement(&q).expect("parse"), BTreeMap::new()).expect("written");
    (g, provider)
}

type Asked = (Vec<Vec<Value>>, Vec<String>, BTreeMap<String, u64>);

/// The rows `q` answers, the texts it asked for in their order, and what it counted.
fn asked(g: &Graph, provider: &Provider, q: &str) -> Asked {
    provider.0.lock().expect("lock").clear();
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let (r, counts) = engram_observe::with_counters(|| run_query(g, &parsed, BTreeMap::new()));
    let rows = r.unwrap_or_else(|e| panic!("`{q}`: {e}")).rows;
    let sent = provider.0.lock().expect("lock").clone();
    (rows, sent, counts.into_iter().collect())
}

/// Nor by a road that seeks by it, or that walks a path from its other end: here an index over the nodes of a body, over
/// a relationship and over a place would be asked for the value of the row, and none of the rows it is written for comes
/// to be; and a path no slip begins is walked from its end, which the value names or stands on the way to.
#[test]
fn no_seek_and_no_turned_path_asks_for_an_embedding_first() {
    let (g, provider) = graph_of(600);
    let t = first("m.t");
    for (what, q) in [
        ("a body's seek", format!("MATCH (m:Memo {{k: 1}}) WHERE EXISTS {{ MATCH (s:Slip) WHERE s.j > m.k AND s.v = {t} }} RETURN m.k")),
        ("a relationship's seek", format!("MATCH (m:Memo {{k: 1}}) MATCH (a)-[r:NOTED]->(s:Slip) WHERE s.j > 8 AND r.v = {t} RETURN s.k")),
        ("a place's seek", format!("MATCH (m:Memo {{k: 1}}) MATCH (s:Slip) WHERE s.j > 8 AND s.at = point({{x: {t}, y: 1.0}}) RETURN s.k")),
        ("a path turned to its key", format!("MATCH (m:Memo {{k: 1}}) MATCH (a:Slip)-[:LOST]->(b:Memo {{g: toString({t})}}) RETURN b.k")),
        (
            "a path turned to its id",
            format!(
                "MATCH (m:Memo {{k: 1}}), (z:Memo {{k: 3}}) WITH m, id(z) AS i \
                 MATCH (a:Slip)-[:LOST]->(b {{k: {t}}})-[:NEXT]->(c) WHERE id(c) = i RETURN c.k"
            ),
        ),
        (
            "a repeated path turned",
            format!(
                "MATCH (m:Memo {{k: 1}}) \
                 MATCH (a:Slip) ((x)-[:LOST]->(y) WHERE x.k >= 0){{1,2}} (b:Memo {{g: toString({t})}}) RETURN b.k"
            ),
        ),
    ] {
        let (rows, sent, _) = asked(&g, &provider, &q);
        assert!(rows.is_empty(), "`{q}`: {rows:?}");
        assert!(sent.is_empty(), "{what} sent a text ahead of its place: `{q}`: {sent:?}");
    }
}

/// What names nothing is one value for the statement and no row's text: a condition made of such alone is asked once,
/// whatever number of rows it is of. One that reads its row is asked for each, in its place.
#[test]
fn a_text_that_is_no_rows_is_asked_for_once() {
    let (g, provider) = graph_of(199);
    let q = format!("MATCH (s:Slip) WHERE {} = 4 RETURN count(s) AS x", first("'slip'"));
    let (rows, sent, _) = asked(&g, &provider, &q);
    assert_eq!(rows, [[Value::Int(200)]], "`{q}`");
    assert_eq!(sent, ["slip"], "one text for the whole statement was not asked for once: `{q}`");
    let q = format!("MATCH (s:Slip) WHERE s.k < 3 AND {} = 5 RETURN count(s) AS x", first("'slip' + toString(s.k)"));
    let (rows, mut sent, _) = asked(&g, &provider, &q);
    sent.sort();
    assert_eq!(rows, [[Value::Int(3)]], "`{q}`");
    assert_eq!(sent, ["slip0", "slip1", "slip2"], "`{q}`");
}

/// And so is one in a map of a MATCH, of its start, of a hop's end or of a relationship, whatever number of nodes the map
/// is held against.
#[test]
fn a_constant_text_in_a_map_is_asked_for_once() {
    let (g, provider) = graph_of(199);
    let x = first("'slip'");
    for (what, q, n) in [
        ("a start's map", format!("MATCH (s:Slip {{j: {x} - 4}}) RETURN count(s) AS x"), 200),
        ("an end's map", format!("MATCH (a:Memo {{k: 1}})-[:NOTED]->(s:Slip {{j: {x} - 4}}) RETURN count(s) AS x"), 199),
        ("a relationship's map", format!("MATCH (a:Memo {{k: 1}})-[r:NOTED {{v: {x}}}]->(s) RETURN count(r) AS x"), 1),
    ] {
        let (rows, sent, _) = asked(&g, &provider, &q);
        assert_eq!(rows, [[Value::Int(n)]], "`{q}`");
        assert_eq!(sent, ["slip"], "{what}: its one text was not asked for once: `{q}`");
    }
}

/// Such a value is read from a parameter of the engine's own, and no error names it: whatever fails in a statement that has
/// one says what the statement as it was written would say. A value of a kind its index does not hold is no node's.
#[test]
fn no_error_names_what_a_map_was_told() {
    const TOLD: &str = "interp.a map's embedding was asked for once for its statement";
    let (g, _) = graph_of(199);
    let unique = parse_any("CREATE CONSTRAINT slip_k FOR (s:Slip) REQUIRE s.k IS UNIQUE").expect("parse");
    run_stmt(&g, &unique, BTreeMap::new()).expect("constraint");
    let x = first("'slip'");
    let vector = "ai.text.embed('slip', 'p')";
    for (q, says) in [
        (format!("MATCH (s:Slip {{v: {vector}}}) RETURN count(s) AS x"), None),
        (format!("MATCH (s:Slip {{at: {vector}}}) RETURN count(s) AS x"), None),
        (format!("MATCH (:Memo)-[r:NOTED {{v: {vector}}}]->() RETURN count(r) AS x"), None),
        (format!("MATCH (s:Slip {{v: {x}}}) RETURN $missing AS x"), Some("$missing")),
        (format!("MATCH (s:Slip {{v: {x}, j: size(toFloatList(ai.text.embed('slip', 'nobody')))}}) RETURN s.k AS x"), Some("`nobody`")),
        (format!("MATCH (s:Slip {{v: {x}}}) SET s.k = 1 RETURN s.k AS x"), Some("already exists")),
        (
            format!("MATCH (s:Slip {{v: {x}}}) CALL {{ MATCH (n:Slip {{v: {x} + 1}}) RETURN n.k + $missing AS k }} RETURN k AS x"),
            Some("$missing"),
        ),
    ] {
        let parsed = parse_statement(&q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
        let (answer, counts) = engram_observe::with_counters(|| run_query(&g, &parsed, BTreeMap::new()));
        assert!(counts.get(TOLD).copied().unwrap_or(0) > 0, "the premise: nothing was told: `{q}`");
        match (answer.map(|r| r.rows).map_err(|e| e.to_string()), says) {
            (Ok(rows), None) => assert_eq!(rows, [[Value::Int(0)]], "`{q}`"),
            (Err(e), Some(says)) => {
                assert!(e.contains(says), "`{q}`: {e:?}");
                assert!(!e.contains("told") && !e.contains(char::is_control), "an error names the engine's own: `{q}`: {e:?}");
            }
            (answer, _) => panic!("`{q}`: {answer:?}"),
        }
    }
}

/// Whether an expression asks a provider is asked for each row by some roads: names are gathered to tell it only of an
/// expression that holds a subquery.
#[test]
fn telling_that_nothing_is_asked_gathers_nothing_for_a_row() {
    const GATHERED: &str = "cypher.a subquery's names were gathered to tell whether it asks a provider";
    let (g, provider) = graph_of(199);
    let gathered = |q: &str, n: i64| {
        let (rows, _, counts) = asked(&g, &provider, q);
        assert_eq!(rows, [[Value::Int(n)]], "`{q}`");
        counts.get(GATHERED).copied().unwrap_or(0)
    };
    for (q, n) in [
        ("MATCH (s:Slip) WHERE EXISTS { MATCH (x:Memo {g: 'one'})-[:NOTED]->(s) WHERE x.k = 1 } RETURN count(s) AS x", 199),
        ("MATCH (s:Slip) MATCH (a:Slip)-[:LOST]->(b:Memo {g: toString(s.k)}) RETURN count(b) AS x", 0),
        ("MATCH (s:Slip) MATCH (a:Memo) ((x)-[:NEXT]->(y) WHERE x.k > s.k){1,2} (b:Memo {g: 'three'}) RETURN count(b) AS x", 3),
    ] {
        assert_eq!(gathered(q, n), 0, "names were gathered for a row with no subquery: `{q}`");
    }
    // The control: where there is one, they are.
    assert!(gathered("MATCH (n:Memo) WITH n WHERE EXISTS { (n)-[:NOTED]->() } RETURN count(n) AS x", 1) > 0);
}
