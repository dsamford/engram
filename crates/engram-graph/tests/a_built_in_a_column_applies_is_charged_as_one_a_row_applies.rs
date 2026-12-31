//! A built-in the column-at-a-time evaluator applies is held to the list rule as one the per-row evaluator applies
//! is (ledger L-2367): what it would build is charged before it builds it, a call past the statement's list allowance
//! is refused with nothing built, and what it builds is told to the statement's memory meter.
//!
//! The columnar evaluator (`vectorized::eval_column`) applied a built-in through `engram_cypher::apply_scalar_fn`,
//! which reached the function registry past every charge. Under a 10,000-value allowance, `MATCH (n:Person) WHERE
//! size(range(1, 1000000)) > 0 RETURN count(n)` was refused with columnar scans off and answered with them on, a
//! million values built for each person: the count over cached columns applied `range()` a row at a time. Each
//! statement here is run both ways, and must be refused, or answered, the same way.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, take_last_statement_peak};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The tests here set the process's memory ceiling; one at a time.
static PROCESS: Mutex<()> = Mutex::new(());

const BUDGET: usize = 10_000;

/// Three people, and a document whose text is 20,000 commas: its split is 20,001 values.
fn graph(budget: Option<usize>) -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    let mut params = BTreeMap::new();
    params.insert("text".to_string(), Value::Str(",".repeat(20_000)));
    for q in [
        "CREATE (:Person {name: 'ann', salary: 10}), (:Person {name: 'bob', salary: 20}), (:Person {name: 'cy', salary: 30})",
        "CREATE (:Doc {text: $text})",
    ] {
        run_stmt(&g, &parse_any(q).expect("parse"), params.clone()).expect("create");
    }
    g.set_row_budget(budget);
    g.set_list_values(budget);
    g
}

fn run(g: &Graph, q: &str, params: &[(&str, Value)]) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
    run_stmt(g, &stmt, params).map(|r| r.rows).map_err(|e| e.to_string())
}

fn s(text: &str) -> Value {
    Value::Str(text.to_string())
}

/// A predicate a count answers over cached columns, a filter, a sort key and a projection, each applying a built-in
/// that would build past the allowance: refused with columnar scans on as with them off, by the list rule, before it
/// builds.
#[test]
fn a_list_a_column_would_build_past_the_allowance_is_refused_as_a_rows_is() {
    let _held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let g = graph(Some(BUDGET));
    let wide = s(&"x".repeat(1_000));
    let wider = s(&"x".repeat(200_000));
    let nested = s(&format!("[[{}0]]", "0,".repeat(20_000)));
    let refused: [(&str, &[(&str, Value)]); 11] = [
        // The count over cached columns: the shape that was answered.
        ("MATCH (n:Person) WHERE size(range(1, 1000000)) > 0 RETURN count(n)", &[]),
        ("MATCH (n:Person) WHERE n.salary > 0 AND size(range(1, 1000000)) > 0 RETURN count(n)", &[]),
        // A built-in over a column, in a filter, a sort key and a projection.
        ("MATCH (n:Person) WHERE size(range(n.salary, 1000000)) > 0 RETURN n.name", &[]),
        ("MATCH (n:Person) RETURN n.name AS name ORDER BY size(range(n.salary, 1000000))", &[]),
        ("MATCH (n:Person) RETURN size(range(n.salary, 1000000)) AS s", &[]),
        // split() of a column: 20,001 pieces.
        ("MATCH (d:Doc) WHERE size(split(d.text, ',')) > 0 RETURN count(d)", &[]),
        ("MATCH (d:Doc) RETURN size(split(d.text, ',')) AS s", &[]),
        // The same at a list of separators.
        ("MATCH (d:Doc) WHERE size(split(d.text, [';', ','])) > 0 RETURN count(d)", &[]),
        // replace() growing a column: 20,000 commas, each 1,000 bytes, at 64 bytes a value.
        ("MATCH (d:Doc) RETURN size(replace(d.text, ',', $wide)) AS s", &[("wide", wide)]),
        // An empty search matches at each of a name's four places: 800,000 bytes and more.
        ("MATCH (n:Person) WHERE size(replace(n.name, '', $wide)) > 0 RETURN count(n)", &[("wide", wider)]),
        // A JSON list nested in a list: 20,002 values, from two bytes of text a value.
        ("MATCH (n:Person) WHERE size(apoc.convert.fromJsonList($j)) > 0 RETURN count(n)", &[("j", nested)]),
    ];
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        for (q, params) in &refused {
            let e = run(&g, q, params).err().unwrap_or_else(|| panic!("{q} (columnar {columnar}) was answered"));
            assert!(
                e.contains("would build more values"),
                "{q} (columnar {columnar}): refused, but not by the list rule: {e}"
            );
        }
    }
}

/// The two evaluators charge a call the same: at the allowance's edge, one that builds exactly the allowance is
/// answered and one that builds one value more is refused, whichever evaluator applies it.
#[test]
fn a_column_and_a_row_are_charged_the_same_at_the_allowance() {
    let _held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let g = graph(Some(BUDGET));
    let commas = |n: usize| s(&",".repeat(n));
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        for q in [
            "MATCH (n:Person) WHERE size(range(1, $n)) > 0 RETURN count(n)",
            "MATCH (n:Person) RETURN size(range(1, $n)) AS s",
        ] {
            let within = run(&g, q, &[("n", Value::Int(BUDGET as i64))]);
            assert!(within.is_ok(), "{q} (columnar {columnar}) builds {BUDGET}: {within:?}");
            let past = run(&g, q, &[("n", Value::Int(BUDGET as i64 + 1))]).expect_err("one value past");
            assert!(past.contains("would build more values"), "{q} (columnar {columnar}): {past}");
        }
        // The separators as a parameter: a list written out is built by each row, and charged beside the pieces.
        let at = || Value::List(vec![s(";"), s(",")].into());
        for q in [
            "MATCH (n:Person) WHERE size(split($s, ',')) > 0 RETURN count(n)",
            "MATCH (n:Person) WHERE size(split($s, $at)) > 0 RETURN count(n)",
        ] {
            let within = run(&g, q, &[("s", commas(BUDGET - 1)), ("at", at())]);
            assert!(within.is_ok(), "{q} (columnar {columnar}) builds {BUDGET}: {within:?}");
            let past = run(&g, q, &[("s", commas(BUDGET)), ("at", at())]).expect_err("one piece past");
            assert!(past.contains("would build more values"), "{q} (columnar {columnar}): {past}");
        }
    }
}

/// A list a column builds is told to the statement's memory meter as one a row builds is: the count over cached
/// columns, which once built it unmetered, peaks at what it built, as the per-row walk does.
#[test]
fn the_statements_memory_meter_is_told_of_a_list_a_column_builds() {
    let _held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let was = (MEMORY_MAX_MB.swap(4_000, Relaxed), STATEMENT_POOL.swap(0, Relaxed));
    let g = graph(None);
    // Over a column, so no planner folds it once: ann's list is 199,991 values, the largest a row builds.
    let q = "MATCH (n:Person) WHERE size(range(n.salary, 200000)) > 0 RETURN count(n)";
    let built = 199_991 * std::mem::size_of::<Value>() as u64;
    let mut peaks = Vec::new();
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        // The first count over the label walks it whole to build its columns; the next counts over them.
        run(&g, q, &[]).expect("the walk that builds the columns");
        let _ = take_last_statement_peak();
        let (rows, trace) = engram_observe::with_trace(|| run(&g, q, &[]));
        assert_eq!(rows, Ok(vec![vec![Value::Int(3)]]), "{q} (columnar {columnar})");
        let counted_over_columns =
            trace.counters().get("interp.columnar aggregate counted over cached columns").copied().unwrap_or(0) > 0;
        assert_eq!(counted_over_columns, columnar, "{q}: the count over cached columns answers iff columnar is on");
        let peak = take_last_statement_peak();
        assert!(peak >= built, "{q} (columnar {columnar}): the meter peaked at {peak} bytes, under the {built} built");
        peaks.push(peak);
    }
    MEMORY_MAX_MB.store(was.0, Relaxed);
    STATEMENT_POOL.store(was.1, Relaxed);
    assert!(peaks[0] >= peaks[1] / 2 && peaks[1] >= peaks[0] / 2, "the two peaks are of one list: {peaks:?}");
}
