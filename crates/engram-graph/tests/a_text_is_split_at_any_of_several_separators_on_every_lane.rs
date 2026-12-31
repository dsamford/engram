//! `split()` at a list of separators, and of an empty text, as Neo4j answers them,
//! on every lane that applies it: written out, given, out of a row, in a filter, a
//! sort and a grouping, over cached columns and without them.

use std::collections::BTreeMap;

use engram_cypher::{EvalError, Value, parse_any};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn texts(of: &[&str]) -> Value {
    Value::List(of.iter().map(|t| Value::Str((*t).to_string())).collect::<Vec<_>>().into())
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let params = BTreeMap::from([
        ("marks".to_string(), texts(&[",", ";"])),
        ("short".to_string(), texts(&["ab", "abc"])),
        ("gap".to_string(), Value::List(vec![Value::Str(",".to_string()), Value::Null].into())),
        ("numbers".to_string(), Value::List(vec![Value::Int(1)].into())),
        ("one".to_string(), Value::Int(1)),
    ]);
    run_stmt(g, &stmt, params).map(|r| r.rows)
}

/// Asked twice, so that the second finds the columns the first had made.
fn warm(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"))
}

#[test]
fn a_text_is_split_at_a_list_on_every_lane() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // 1,000 each of a text of three pieces, of two, and of none but itself, empty.
    run(
        &g,
        "UNWIND range(0, 2999) AS i CREATE (:Crate {number: i, text: ['a,b;c', 'a;b', ''][i % 3], marks: [',', ';']})",
    )
    .expect("the crates");
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        for (q, want) in [
            ("RETURN split('a,b;c', [',', ';']) AS v", texts(&["a", "b", "c"])),
            ("RETURN split('a,b;c', $marks) AS v", texts(&["a", "b", "c"])),
            ("RETURN split('xabcy', $short) AS v", texts(&["x", "cy"])),
            ("RETURN split('abc', []) AS v", texts(&["abc"])),
            ("RETURN split('a,b', $gap) AS v", Value::Null),
            ("RETURN split('', $one) AS v", texts(&[""])),
            ("MATCH (n:Crate {number: 0}) RETURN split(n.text, n.marks) AS v", texts(&["a", "b", "c"])),
            ("MATCH (n:Crate {number: 2}) RETURN split(n.text, n.number) AS v", texts(&[""])),
            ("MATCH (n:Crate) WHERE size(split(n.text, [',', ';'])) = 3 RETURN count(n) AS v", Value::Int(1_000)),
            ("MATCH (n:Crate) WHERE size(split(n.text, $marks)) > 1 RETURN count(n) AS v", Value::Int(2_000)),
            ("MATCH (n:Crate) WHERE 'c' IN split(n.text, n.marks) RETURN count(n) AS v", Value::Int(1_000)),
            ("MATCH (n:Crate) RETURN sum(size(split(n.text, $marks))) AS v", Value::Int(6_000)),
            (
                "MATCH (n:Crate) RETURN n.number AS v ORDER BY size(split(n.text, $marks)) DESC, n.number LIMIT 1",
                Value::Int(0),
            ),
        ] {
            assert_eq!(warm(&g, q), [[want]], "columnar {columnar}: `{q}`");
        }
        assert_eq!(
            warm(&g, "MATCH (n:Crate) RETURN split(n.text, $marks) AS v, count(*) AS n ORDER BY size(v)"),
            [
                [texts(&[""]), Value::Int(1_000)],
                [texts(&["a", "b"]), Value::Int(1_000)],
                [texts(&["a", "b", "c"]), Value::Int(1_000)]
            ],
            "columnar {columnar}: as what the rows are gathered by"
        );
        for q in [
            "RETURN split('a', $one) AS v",
            "RETURN split('a', $numbers) AS v",
            "MATCH (n:Crate) RETURN split(n.text, n.number) AS v",
            "MATCH (n:Crate) WHERE size(split(n.text, $numbers)) > 1 RETURN count(n) AS v",
        ] {
            let got = run(&g, q);
            assert!(
                matches!(got, Err(RunError::Eval(EvalError::Type { .. }))),
                "columnar {columnar}: no text to split at: `{q}`: {got:?}"
            );
        }
    }
}
