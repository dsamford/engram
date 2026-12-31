//! A columnar stage keeps its walk's locals from row to row and rebinds them
//! in place (ledger L-2324).
//!
//! Held here: stages that bind columns, a presence test, a label test, an
//! adjacency probe and a degree, with a per-row predicate, a hop chain after
//! the walk and an ORDER BY over projected columns, each answer what the
//! general path answers (columnar scans switched off), where a survivor's
//! value is absent, null or differs from the row before.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const KEPT: &str = "interp.columnar stage kept its walk's locals from row to row";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 600 items: a name on all, a score on two in three, a flag on one in
/// five, a second label on one in four, a TAGGED relationship from one in
/// six to one of four tags.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    counted(&g, "UNWIND range(0, 3) AS t CREATE (:Tag {t: t})");
    counted(
        &g,
        "UNWIND range(0, 599) AS i CREATE (n:Item {name: 'n-' + toString(i), k: i % 13}) \
         WITH n, i \
         FOREACH (_ IN CASE WHEN i % 3 = 0 THEN [] ELSE [1] END | SET n.score = i % 17) \
         FOREACH (_ IN CASE WHEN i % 5 = 0 THEN [1] ELSE [] END | SET n.flag = true) \
         FOREACH (_ IN CASE WHEN i % 4 = 0 THEN [1] ELSE [] END | SET n:Hot)",
    );
    counted(
        &g,
        "MATCH (n:Item) WHERE n.k % 6 = 0 MATCH (t:Tag {t: n.k % 4}) CREATE (n)-[:TAGGED]->(t)",
    );
    g
}

#[test]
fn a_stages_rows_answer_as_the_general_path() {
    let g = estate();
    let statements = [
        // Columns, one absent on a third of the rows, ordered by two keys.
        "MATCH (n:Item) WHERE n.k > 2 WITH n, coalesce(n.score, -1) AS s ORDER BY s DESC, n.name ASC LIMIT 400 RETURN collect(n.name) AS names",
        // A presence test and a label test per row.
        "MATCH (n:Item) WHERE n.k < 11 WITH n, n.flag IS NOT NULL AS flagged, n:Hot AS hot ORDER BY n.name LIMIT 500 RETURN collect([n.name, flagged, hot]) AS rows",
        // An adjacency probe and a degree.
        "MATCH (n:Item) WHERE n.k <> 5 WITH n, EXISTS { (n)-[:TAGGED]->() } AS tagged, COUNT { (n)-[:TAGGED]->() } AS d ORDER BY n.name LIMIT 500 RETURN collect([n.name, tagged, d]) AS rows",
        // A per-row predicate the column filter does not answer.
        "MATCH (n:Item) WHERE n.k + coalesce(n.score, 0) > 9 WITH n ORDER BY n.name DESC LIMIT 300 RETURN collect(n.name) AS names",
        // An aggregating breaker.
        "MATCH (n:Item) WHERE n.k > 0 WITH n.k AS k, count(*) AS c, sum(coalesce(n.score, 0)) AS s ORDER BY k RETURN collect([k, c, s]) AS rows",
    ];
    for src in statements {
        let (got, c) = counted(&g, src);
        g.set_columnar_scans(false);
        let (want, _) = counted(&g, src);
        g.set_columnar_scans(true);
        assert_eq!(got, want, "{src}");
        // The stage's own, whatever takes the statement as written: an aggregate
        // whose rows are aggregated again is answered by itself, over whole columns
        // (ledger L-2777), but for a clause between the two.
        let staged = src.replace(" AS s ORDER BY k RETURN ", " AS s ORDER BY k UNWIND [0] AS once RETURN ");
        let (again, c) = if staged == src { (got, c) } else { counted(&g, &staged) };
        assert_eq!(again, want, "{staged}");
        assert!(count(&c, KEPT) >= 1, "{staged}: {c:#?}");
    }
}

/// TWO ROWS, THE FIRST BINDING WHAT THE SECOND LACKS (the security
/// session's reading): a column present then absent, a presence test true
/// then null, a probe true then false, a label true then false. The second
/// row answers its own value or null, never the first's.
#[test]
fn a_second_row_never_reads_the_first_rows_value() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    counted(&g, "CREATE (:End)");
    counted(&g, "CREATE (a:Pair:Lit {name: 'a', score: 1, flag: true}) WITH a MATCH (e:End) CREATE (a)-[:T]->(e)");
    counted(&g, "CREATE (:Pair {name: 'b'})");
    for (src, want) in [
        (
            "MATCH (n:Pair) WHERE n.name >= 'a' WITH n, n.score AS s ORDER BY n.name LIMIT 2 RETURN collect([n.name, s]) AS rows",
            vec![vec![Value::Str("a".into()), Value::Int(1)], vec![Value::Str("b".into()), Value::Null]],
        ),
        (
            "MATCH (n:Pair) WHERE n.name >= 'a' WITH n, n.flag IS NOT NULL AS f ORDER BY n.name LIMIT 2 RETURN collect([n.name, f]) AS rows",
            vec![vec![Value::Str("a".into()), Value::Bool(true)], vec![Value::Str("b".into()), Value::Bool(false)]],
        ),
        (
            "MATCH (n:Pair) WHERE n.name >= 'a' WITH n, EXISTS { (n)-[:T]->() } AS t, COUNT { (n)-[:T]->() } AS d ORDER BY n.name LIMIT 2 RETURN collect([n.name, t, d]) AS rows",
            vec![
                vec![Value::Str("a".into()), Value::Bool(true), Value::Int(1)],
                vec![Value::Str("b".into()), Value::Bool(false), Value::Int(0)],
            ],
        ),
        (
            "MATCH (n:Pair) WHERE n.name >= 'a' WITH n, n:Lit AS lit ORDER BY n.name LIMIT 2 RETURN collect([n.name, lit]) AS rows",
            vec![vec![Value::Str("a".into()), Value::Bool(true)], vec![Value::Str("b".into()), Value::Bool(false)]],
        ),
    ] {
        let (got, c) = counted(&g, src);
        let want: Vec<Value> = want.into_iter().map(|r| Value::List(r.into())).collect();
        assert_eq!(got, vec![vec![Value::List(want.into())]], "{src}");
        assert!(count(&c, KEPT) >= 1, "{src}: {c:#?}");
    }
}
