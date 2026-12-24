//! A columnar projection binds every pattern its WHERE and its RETURN read, on every path (ledger L-2326).
//!
//! An application's finding read was refused on a loaded server with "variable `__ex_0` is not
//! in scope": `MATCH (f:AcornBluebell {chestnutMist: $p}) WHERE … AND NOT EXISTS { MATCH (:Dunlin
//! {chestnutMist: $p})-[:ABOUT]->(f) } RETURN f.id, f.content, f.facet, f.year ORDER BY … LIMIT 3`. Its RETURN reads
//! columns its WHERE does not, so the projection judges the WHERE first over its own reads, which hold the pattern's
//! local; where the account's findings are few enough that a seek of chestnutMist beats the label scan, the projection
//! takes its sought path, which bound each sought node's properties and no pattern. It binds the patterns now, as the
//! walk binds them per member.
//!
//! And the WHERE's patterns and the RETURN's were named apart, each set's first `__ex_0`: one phase merged the two,
//! keeping one pattern under the name, and the WHERE read the RETURN's pattern for its own. The RETURN's reads are
//! named after the WHERE's now, a pattern both read sharing one local and any other its own.
//!
//! Each statement is checked against itself with the columnar paths off, and the finding read against the same read
//! written with no pattern predicate.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str, p: &BTreeMap<String, Value>) -> Result<QueryResult, String> {
    let stmt = parse_any(q).map_err(|e| format!("parse: {e}"))?;
    run_stmt(g, &stmt, p.clone()).map_err(|e| e.to_string())
}

fn none() -> BTreeMap<String, Value> {
    BTreeMap::new()
}

/// `q` with the columnar paths on, its answer the same as with them off; the counters of the run with them on.
fn same_either_way(g: &Graph, q: &str, p: &BTreeMap<String, Value>) -> (QueryResult, BTreeMap<String, u64>) {
    g.set_columnar_scans(false);
    let off = run(g, q, p).unwrap_or_else(|e| panic!("columnar paths off: {e}\n{q}"));
    g.set_columnar_scans(true);
    let (on, c) = engram_observe::with_counters(|| run(g, q, p));
    let on = on.unwrap_or_else(|e| panic!("columnar paths on: {e}\n{q}"));
    assert_eq!(on.rows, off.rows, "the columnar paths answered otherwise than the general path\n{q}");
    (on, c)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

const FINDINGS: &str = "MATCH (f:AcornBluebell {chestnutMist: $chestnutMist})
       WHERE f.content IS NOT NULL
         AND NOT coalesce(f.facet, '') IN ['speech', 'quotes'] AND coalesce(f.kind, '') <> 'quote'
         AND ($since IS NULL OR f.extractedAt > $since)
         AND NOT EXISTS { MATCH (:Dunlin {chestnutMist: $chestnutMist})-[:ABOUT]->(f) }
       RETURN f.id AS id, f.content AS content, f.facet AS facet, f.year AS year
       ORDER BY f.extractedAt DESC LIMIT 3";

const WANT: &str = "MATCH (f:AcornBluebell)
       WHERE f.chestnutMist = $chestnutMist AND f.content IS NOT NULL
         AND NOT coalesce(f.facet, '') IN ['speech', 'quotes'] AND coalesce(f.kind, '') <> 'quote'
         AND ($since IS NULL OR f.extractedAt > $since)
       OPTIONAL MATCH (t:Dunlin)-[:ABOUT]->(f) WHERE t.chestnutMist = $chestnutMist
       WITH f, count(t) AS about WHERE about = 0
       RETURN f.id AS id, f.content AS content, f.facet AS facet, f.year AS year
       ORDER BY f.extractedAt DESC LIMIT 3";

const SOUGHT_PATTERNS: &str = "interp.columnar projection bound a sought id's patterns";

/// Fifty accounts' findings, a third of them the subject of a thought of their account's and some of another's.
fn findings(g: &Graph, n: i64, index: bool) {
    if index {
        run(g, "CREATE INDEX prf_persona IF NOT EXISTS FOR (f:AcornBluebell) ON (f.chestnutMist)", &none())
            .expect("index");
    }
    run(
        g,
        "UNWIND range(0, $n - 1) AS i
         CREATE (:AcornBluebell {id: 'f' + toString(i), chestnutMist: 'p' + toString(i % 50),
           content: CASE WHEN i % 7 = 0 THEN null ELSE 'c' + toString(i) END,
           facet: ['bio', 'speech', null, 'work'][i % 4],
           kind: CASE WHEN i % 9 = 0 THEN 'quote' ELSE null END,
           extractedAt: '2026-0' + toString(1 + i % 9) + '-' + toString(10 + i % 18) + 'T00:00:00.000Z',
           year: 1900 + i})",
        &BTreeMap::from([("n".to_string(), Value::Int(n))]),
    )
    .expect("findings");
    run(
        g,
        "MATCH (f:AcornBluebell) WHERE toInteger(substring(f.id, 1)) % 3 = 0
         CREATE (:Dunlin {chestnutMist: f.chestnutMist, id: 't' + f.id})-[:ABOUT]->(f)",
        &none(),
    )
    .expect("thoughts");
    run(
        g,
        "MATCH (f:AcornBluebell) WHERE toInteger(substring(f.id, 1)) % 11 = 1
         CREATE (:Dunlin {chestnutMist: 'q', id: 'x' + f.id})-[:ABOUT]->(f)",
        &none(),
    )
    .expect("another persona's thoughts");
}

#[test]
fn a_read_of_that_shape_answers_on_its_sought_path() {
    for index in [false, true] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        findings(&g, 3000, index);
        let mut sought = 0;
        for since in [Value::Null, Value::Str("2026-03-15T00:00:00.000Z".into())] {
            for persona in ["p1", "p3", "p48"] {
                let p = BTreeMap::from([
                    ("chestnutMist".to_string(), Value::Str(persona.into())),
                    ("since".to_string(), since.clone()),
                ]);
                let want = run(&g, WANT, &p).expect("the read without a pattern predicate");
                assert!(!want.rows.is_empty(), "the estate gives {persona} findings to read");
                for pass in 0..3 {
                    let (got, c) = same_either_way(&g, FINDINGS, &p);
                    assert_eq!(got.rows, want.rows, "index {index}, {persona}, since {since:?}, pass {pass}");
                    sought += count(&c, SOUGHT_PATTERNS);
                }
            }
        }
        assert!(sought > 0, "index {index}: the finding read never took the projection's sought path");
    }
}

/// Nodes with one pattern of each of two types, the first on every third and the second on every other.
fn two_patterns(g: &Graph) {
    run(
        g,
        "UNWIND range(0, 2999) AS i
         CREATE (n:Pc {x: i, y: 3000 - i, k: 'k' + toString(i % 50)})
         FOREACH (_ IN CASE WHEN i % 3 = 0 THEN [1] ELSE [] END | CREATE (n)-[:PA]->(:Pend))
         FOREACH (_ IN CASE WHEN i % 2 = 0 THEN [1] ELSE [] END | CREATE (n)-[:PB]->(:Pend))",
        &none(),
    )
    .expect("the estate");
}

#[test]
fn a_where_pattern_and_a_return_pattern_are_read_as_two() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    two_patterns(&g);
    // One phase: the RETURN reads no column the WHERE does not.
    let one = "MATCH (n:Pc) WHERE n.x >= 0 AND NOT EXISTS { MATCH (n)-[:PA]->() }
               RETURN n.x AS x, EXISTS { MATCH (n)-[:PB]->() } AS b ORDER BY x LIMIT 12";
    let (r, _) = same_either_way(&g, one, &none());
    let xs: Vec<Value> = r.rows.iter().map(|row| row[0].clone()).collect();
    assert_eq!(
        xs,
        [1, 2, 4, 5, 7, 8, 10, 11, 13, 14, 16, 17].iter().map(|&i| Value::Int(i)).collect::<Vec<_>>(),
        "the WHERE kept the nodes with no PA"
    );
    let bs: Vec<Value> = r.rows.iter().map(|row| row[1].clone()).collect();
    assert_eq!(
        bs,
        [1, 2, 4, 5, 7, 8, 10, 11, 13, 14, 16, 17].iter().map(|&i| Value::Bool(i % 2 == 0)).collect::<Vec<_>>(),
        "the RETURN read each node's PB"
    );
    // The same pattern in both reads one local.
    let same = "MATCH (n:Pc) WHERE n.x < 30 AND NOT EXISTS { MATCH (n)-[:PA]->() }
                RETURN n.x AS x, EXISTS { MATCH (n)-[:PA]->() } AS a ORDER BY x";
    let (r, _) = same_either_way(&g, same, &none());
    assert!(r.rows.iter().all(|row| row[1] == Value::Bool(false)), "a node the WHERE kept has no PA: {:?}", r.rows);
}

#[test]
fn a_sought_projection_binds_its_where_and_return_patterns() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    two_patterns(&g);
    // Two phases (the RETURN reads x and y, the WHERE k), over a key a seek answers.
    let q = "MATCH (n:Pc {k: $k}) WHERE NOT EXISTS { MATCH (n)-[:PA]->() }
             RETURN n.x AS x, n.y AS y, EXISTS { MATCH (n)-[:PB]->() } AS b ORDER BY x";
    let mut sought = 0;
    for k in ["k1", "k6", "k49"] {
        let p = BTreeMap::from([("k".to_string(), Value::Str(k.into()))]);
        for _ in 0..3 {
            let (r, c) = same_either_way(&g, q, &p);
            assert!(!r.rows.is_empty(), "{k}: the estate gives it rows");
            for row in &r.rows {
                let Value::Int(x) = row[0] else { panic!("{row:?}") };
                assert!(x % 3 != 0, "{k}: a node with a PA was kept: {row:?}");
                assert_eq!(row[2], Value::Bool(x % 2 == 0), "{k}: the RETURN's pattern: {row:?}");
            }
            sought += count(&c, SOUGHT_PATTERNS);
        }
    }
    assert!(sought > 0, "the statement never took the projection's sought path");
}
