//! Whatever the parser ACCEPTS, the interpreter answers on the stack the
//! parser declares — for every shape a statement can be deep in, not only
//! nested expressions.
//!
//! The parser's nesting limit was sized against the parser. The interpreter
//! recurses on things the parser never nested, and each was a dead process on
//! the declared 4 MiB stack (measured unoptimised, 2026-10-01; the optimised
//! figure, which is what a deployment runs, in brackets):
//!
//! * a chain of operators, a level of tree each — 109 `+` (2,830);
//! * `MATCH` after `MATCH`, each streamed into the next — 82 clauses (579);
//!   `OPTIONAL MATCH` — 64 (403); `WITH` or `UNWIND` — 303 (2,519);
//! * a path's hops, expanded one inside another — 272 when the path is bound
//!   to a variable or optional (1,304), 1,177 anonymous;
//! * comma-separated paths in one `MATCH`, whose relationships the
//!   interpreter keeps apart with a predicate per PAIR — 49 one-hop paths;
//! * `CALL (v) { CALL (v) { … } }` — 175 levels (1,304), and `FOREACH` in
//!   `FOREACH` — 187 (1,524), where the parser itself did not die first;
//! * `reduce(a = 0, x IN xs | a + reduce(…))`, two levels of tree per level
//!   of nesting — accepted at 62 by the nesting limit, dead at 55;
//! * a value nested at RUN time, `reduce(a = [], x IN range(1, N) | [a])` —
//!   7,227 levels (37,353), in a statement fifty bytes long.
//!
//! They share one stack, so the parser now bounds their SUM
//! (`engram_cypher`'s `stack` module) and the evaluator bounds the last
//! (`MAX_VALUE_DEPTH`). This test is what holds those bounds to the
//! interpreter they describe: for each shape it finds the DEEPEST statement
//! the parser accepts and runs exactly that, on a thread with exactly the
//! declared stack. A weight in the parser's estimate that falls behind the
//! frame it stands for fails here — as a dead test process, which is the only
//! way a stack overflow can fail — rather than in a server.
#![allow(clippy::disallowed_methods)] // threads sized to the declared stack are the assertion

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_cypher::{MIN_PARSER_STACK_BYTES, Value, ZoneProvider, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The longest path in the fixture: every shape below that walks one stays
/// inside it, so its deepest accepted form MATCHES rather than stopping short.
const CHAIN: usize = 400;

fn on_the_declared_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("the statement must be answered, not overflow the stack")
}

/// `(:P {id: 0})-[:T]->(:P {id: 1})-[:T]->…`, `CHAIN` hops long.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let run = |src: &str| {
        let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    };
    run(&format!("UNWIND range(0, {CHAIN}) AS i CREATE (:P {{id: i}})"));
    run("CREATE INDEX p_id IF NOT EXISTS FOR (n:P) ON (n.id)");
    run(&format!(
        "UNWIND range(0, {}) AS i MATCH (a:P {{id: i}}) MATCH (b:P {{id: i + 1}}) CREATE (a)-[:T]->(b)",
        CHAIN - 1
    ));
    g
}

/// The largest `n` up to `most` for which `shape(n)` parses, and its text.
/// Acceptance is monotone in `n` for every shape here, so a bisection finds
/// the edge. Probed on the declared stack: the parser's own recursion is
/// part of the contract.
fn deepest_accepted(shape: fn(usize) -> String, most: usize) -> (usize, String) {
    on_the_declared_stack(move || {
        assert!(parse_any(&shape(1)).is_ok(), "the shallowest form must parse: {}", shape(1));
        let (mut lo, mut hi) = (1, most);
        if parse_any(&shape(hi)).is_ok() {
            return (hi, shape(hi));
        }
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if parse_any(&shape(mid)).is_ok() { lo = mid } else { hi = mid }
        }
        (lo, shape(lo))
    })
}

/// Run `src` against the fixture on the declared stack and hand back its
/// first column — or the refusal. Parsed, run and DROPPED on that thread.
fn answer(src: String) -> Result<Vec<Value>, String> {
    answer_after(Vec::new(), src)
}

/// As [`answer`], over the fixture once `setup` has run against it — on the
/// same thread, so what `setup` leaves behind is dropped there too.
fn answer_after(setup: Vec<String>, src: String) -> Result<Vec<Value>, String> {
    answer_given(setup, None, src)
}

/// As [`answer_after`], with the parameter `$s` bound to `text` in `setup`
/// and in `src` alike — a string the statement's own text never holds, so the
/// parser's limits never see inside it.
fn answer_given(setup: Vec<String>, text: Option<String>, src: String) -> Result<Vec<Value>, String> {
    on_the_declared_stack(move || {
        let g = graph();
        let params = || -> BTreeMap<String, Value> {
            text.iter().map(|t| ("s".to_string(), Value::Str(t.clone()))).collect()
        };
        for s in setup {
            let stmt = parse_any(&s).map_err(|e| format!("setup: {e}"))?;
            run_stmt(&g, &stmt, params()).map_err(|e| format!("setup: {e}"))?;
        }
        let stmt = parse_any(&src).map_err(|e| e.to_string())?;
        let out = run_stmt(&g, &stmt, params()).map_err(|e| e.to_string())?;
        Ok(out.rows.into_iter().map(|mut r| r.swap_remove(0)).collect())
    })
}

// ─── The shapes ─────────────────────────────────────────────────────────────

fn nested_calls(n: usize) -> String {
    // The innermost body returns a name of its own: `v` is in use around it.
    format!("WITH 1 AS v {}RETURN v AS w{} RETURN v", "CALL (v) { ".repeat(n), " }".repeat(n))
}
fn nested_foreach(n: usize) -> String {
    format!("{}CREATE (:F){} RETURN 1 AS v", "FOREACH (i IN [1] | ".repeat(n), ")".repeat(n))
}
fn nested_exists(n: usize) -> String {
    format!(
        "MATCH (n:P {{id: 0}}) WHERE {}true{} RETURN count(n) AS v",
        "EXISTS { MATCH (n) WHERE ".repeat(n),
        " }".repeat(n)
    )
}
fn nested_counts(n: usize) -> String {
    format!(
        "MATCH (n:P {{id: 0}}) RETURN {}1{} AS v",
        "COUNT { MATCH (n) WHERE 1 = ".repeat(n),
        " }".repeat(n)
    )
}
fn nested_pattern_comprehensions(n: usize) -> String {
    format!(
        "MATCH (n:P {{id: 0}}) RETURN size({}1{}) AS v",
        "[(n)-[:T]->(m) | ".repeat(n),
        "]".repeat(n)
    )
}
fn nested_reduces(n: usize) -> String {
    format!("RETURN {}0{} AS v", "reduce(a = 0, x IN [1] | a + ".repeat(n), ")".repeat(n))
}
fn nested_lists(n: usize) -> String {
    format!("RETURN size({}1{}) AS v", "[".repeat(n), "]".repeat(n))
}
fn property_chain(n: usize) -> String {
    format!("WITH null AS m RETURN m{} AS v", ".a".repeat(n))
}
fn index_chain(n: usize) -> String {
    format!("WITH null AS m RETURN m{} AS v", "[0]".repeat(n))
}
fn is_null_chain(n: usize) -> String {
    format!("RETURN 1{} AS v", " IS NULL".repeat(n))
}
fn set_property_chain(n: usize) -> String {
    format!("MATCH (n:P {{id: 0}}) SET n{} = 1 RETURN 1 AS v", ".a".repeat(n))
}
fn matches(n: usize) -> String {
    format!("{}RETURN count(*) AS v", "MATCH (n:P {id: 0}) ".repeat(n))
}
fn matches_of_a_hop(n: usize) -> String {
    let clauses: String = (0..n).map(|i| format!("MATCH (a{i}:P {{id: 0}})-[:T]->(b{i}) ")).collect();
    format!("{clauses}RETURN count(*) AS v")
}
fn optional_matches(n: usize) -> String {
    let clauses: String = (0..n).map(|i| format!("OPTIONAL MATCH (n)-[:T]->(m{i}) ")).collect();
    format!("MATCH (n:P {{id: 0}}) {clauses}RETURN count(*) AS v")
}
fn withs(n: usize) -> String {
    format!("WITH 1 AS v {}RETURN v", "WITH v ".repeat(n))
}
fn aggregating_withs(n: usize) -> String {
    format!("WITH 1 AS v {}RETURN v", "WITH count(v) AS v ".repeat(n))
}
/// `collect()` is the one construct that adds a level to a value without
/// being measured against `MAX_VALUE_DEPTH` (it lives in the interpreter,
/// and the evaluator documents why it need not be): a level per aggregating
/// clause, over a value that is already as deep as a value may be built.
fn collects_of_a_value_at_the_depth_limit(n: usize) -> String {
    format!(
        "WITH reduce(a = [], x IN range(1, 127) | [a]) AS v {}RETURN v = v AS v",
        "WITH collect(v) AS v ".repeat(n)
    )
}
fn unwinds(n: usize) -> String {
    // Each gives its rows a name of its own: one in use is refused, and this is not to ask that.
    let clauses: String = (0..n).map(|i| format!("UNWIND [1] AS x{i} ")).collect();
    format!("{clauses}RETURN 1 AS v")
}
fn hops(n: usize) -> String {
    format!("MATCH (a:P {{id: 0}}){} RETURN count(*) AS v", "-[:T]->()".repeat(n))
}
fn hops_of_a_bound_path(n: usize) -> String {
    format!("MATCH p = (a:P {{id: 0}}){} RETURN length(p) AS v", "-[:T]->()".repeat(n))
}
fn optional_hops(n: usize) -> String {
    format!(
        "MATCH (a:P {{id: 0}}) OPTIONAL MATCH (a){} RETURN count(*) AS v",
        "-[:T]->()".repeat(n)
    )
}
fn comma_paths(n: usize) -> String {
    let paths: Vec<String> = (0..n).map(|i| format!("(a{i}:P {{id: {i}}})")).collect();
    format!("MATCH {} RETURN count(*) AS v", paths.join(", "))
}
fn comma_paths_of_a_hop(n: usize) -> String {
    let paths: Vec<String> = (0..n).map(|i| format!("(a{i}:P {{id: {i}}})-[:T]->(b{i})")).collect();
    format!("MATCH {} RETURN count(*) AS v", paths.join(", "))
}
fn hops_in_a_pattern_predicate(n: usize) -> String {
    format!("MATCH (a:P {{id: 0}}) WHERE (a){} RETURN count(*) AS v", "-[:T]->()".repeat(n))
}
/// A repeated part whose condition asks by a repeated part: the walk stands inside a walk.
fn repeated_parts_that_ask_by_one(n: usize) -> String {
    // Each stands at a node of its own name, one below the last.
    let open: String = (0..n)
        .map(|i| format!("EXISTS {{ MATCH (a{i}:P {{id: 0}}) ((x{i})-[:T]->(y{i}) WHERE "))
        .collect();
    let close: String = (0..n).rev().map(|i| format!("){{1}} (b{i}) }}")).collect();
    format!("MATCH (n:P {{id: 0}}) WHERE {open}true{close} RETURN count(n) AS v")
}
fn matches_of_a_repeated_part(n: usize) -> String {
    let clauses: String = (0..n)
        .map(|i| format!("MATCH (a{i}:P {{id: 0}}) ((x{i})-[:T]->(y{i})){{2}} (b{i}) "))
        .collect();
    format!("{clauses}RETURN count(*) AS v")
}
fn the_hops_of_a_repeated_part(n: usize) -> String {
    format!("MATCH (a:P {{id: 0}}) ((x){}){{1}} RETURN count(*) AS v", "-[:T]->()".repeat(n))
}
fn repeated_parts_side_by_side(n: usize) -> String {
    let parts: String = (0..n).map(|i| format!("((x{i})-[:T]->(y{i})){{1}} ")).collect();
    format!("MATCH (a:P {{id: 0}}) {parts}RETURN count(*) AS v")
}

/// Everything at once, which is what a budget on the SUM exists for: nested
/// subqueries, each holding a `MATCH` with hops and an `OPTIONAL MATCH`, and
/// in the innermost a `WHERE` as tall as what is left allows.
fn everything_at_once(n: usize) -> String {
    let open = "CALL (v) { MATCH p = (a:P {id: 0})-[:T]->()-[:T]->() OPTIONAL MATCH (a)-[:T]->(o) WITH v, a ";
    format!(
        "WITH 1 AS v {}WITH v WHERE v = {}1{} RETURN v AS w{} RETURN v",
        open.repeat(n),
        "(1 * ".repeat(n * 4),
        ")".repeat(n * 4),
        " }".repeat(n)
    )
}

#[test]
fn the_deepest_accepted_statement_of_every_shape_is_answered() {
    // (name, shape, how far to look, what the answer's first value must be —
    // `None` where the deepest form is a refusal by the ENGINE, which is an
    // answer; what it must never be is a dead process)
    type Shape = (&'static str, fn(usize) -> String, usize, Option<Value>);
    let shapes: [Shape; 29] = [
        ("a repeated part that asks by a repeated part", repeated_parts_that_ask_by_one, 4_000, Some(Value::Int(1))),
        ("MATCH after MATCH of a repeated part", matches_of_a_repeated_part, 100_000, Some(Value::Int(1))),
        ("the hops of a repeated part", the_hops_of_a_repeated_part, CHAIN, Some(Value::Int(1))),
        ("repeated parts side by side", repeated_parts_side_by_side, CHAIN, Some(Value::Int(1))),
        ("CALL (v) { … } in itself", nested_calls, 4_000, Some(Value::Int(1))),
        ("FOREACH in FOREACH", nested_foreach, 4_000, Some(Value::Int(1))),
        ("EXISTS { … } in itself", nested_exists, 4_000, Some(Value::Int(1))),
        ("COUNT { … } in itself", nested_counts, 4_000, None),
        ("a pattern comprehension in itself", nested_pattern_comprehensions, 4_000, Some(Value::Int(1))),
        ("reduce in a reduce's step", nested_reduces, 4_000, Some(Value::Int(0))),
        ("lists in lists", nested_lists, 4_000, Some(Value::Int(1))),
        ("a property chain", property_chain, 100_000, Some(Value::Null)),
        ("an index chain", index_chain, 100_000, Some(Value::Null)),
        ("IS NULL of IS NULL", is_null_chain, 100_000, None),
        ("a property chain as a SET target", set_property_chain, 100_000, None),
        ("MATCH after MATCH", matches, 100_000, Some(Value::Int(1))),
        ("MATCH of a hop after MATCH of a hop", matches_of_a_hop, 100_000, Some(Value::Int(1))),
        ("OPTIONAL MATCH after OPTIONAL MATCH", optional_matches, 100_000, Some(Value::Int(1))),
        ("WITH after WITH", withs, 100_000, Some(Value::Int(1))),
        ("an aggregating WITH after another", aggregating_withs, 100_000, Some(Value::Int(1))),
        (
            "collect() after collect() of a value at the depth limit",
            collects_of_a_value_at_the_depth_limit,
            100_000,
            Some(Value::Bool(true)),
        ),
        ("UNWIND after UNWIND", unwinds, 100_000, Some(Value::Int(1))),
        ("the hops of one path", hops, CHAIN, Some(Value::Int(1))),
        ("the hops of a path bound to a variable", hops_of_a_bound_path, CHAIN, None),
        ("the hops of an optional path", optional_hops, CHAIN, Some(Value::Int(1))),
        ("comma-separated paths", comma_paths, CHAIN, Some(Value::Int(1))),
        ("comma-separated paths of a hop each", comma_paths_of_a_hop, CHAIN, Some(Value::Int(1))),
        ("the hops of a pattern predicate", hops_in_a_pattern_predicate, CHAIN, Some(Value::Int(1))),
        ("everything at once", everything_at_once, 4_000, Some(Value::Int(1))),
    ];
    for (name, shape, most, expected) in shapes {
        let (depth, src) = deepest_accepted(shape, most);
        // The bound must be a BOUND: a shape the parser accepts at any size
        // is a shape with no limit, which is the defect.
        assert!(depth < most, "{name}: accepted at {most}, so nothing bounds it");
        let answered = answer(src);
        match (&expected, &answered) {
            (Some(want), Ok(rows)) => {
                assert_eq!(rows.first(), Some(want), "{name} at {depth}, the deepest accepted");
            }
            (Some(_), Err(e)) => panic!("{name} at {depth}, the deepest accepted, was refused: {e}"),
            // Answered either way: it came back. But not for a name, which is asked before anything runs, so that such a
            // refusal would hide the depth.
            (None, Err(e)) => assert!(
                !e.contains("already declared") && !e.contains("is shadowing"),
                "{name} at {depth} was refused for a name, so its depth was not asked: {e}"
            ),
            (None, Ok(_)) => {}
        }
        // One hop of a bound path too many to match: the length is the depth.
        if name == "the hops of a path bound to a variable" {
            assert_eq!(answered, Ok(vec![Value::Int(depth as i64)]), "{name} at {depth}");
        }
        eprintln!("{name}: the deepest accepted is {depth}, and it is answered");
    }
}

/// Where a statement asks for this zone's time it is as deep as it gets: the
/// provider says at which address of the stack it stands.
struct Deep(Arc<AtomicUsize>);

const DEEP: &str = "Test/Deep";

impl ZoneProvider for Deep {
    fn resolve(&self, zone: &str, _: i64) -> Option<i32> {
        (zone == DEEP).then(|| {
            self.0.fetch_min(here(), Ordering::Relaxed);
            0
        })
    }
}

/// An address in the frame that calls it, or just under.
#[inline(never)]
fn here() -> usize {
    let at = 0u8;
    std::ptr::from_ref(std::hint::black_box(&at)) as usize
}

/// The stack `src` used, in bytes, from the thread's first frame to where its last
/// clause asks for the time of [`DEEP`]. On a thread of four times the declared
/// stack: a statement that needs more than it is told of, and does not end the
/// process.
fn used_by(src: String) -> usize {
    std::thread::Builder::new()
        .stack_size(4 * MIN_PARSER_STACK_BYTES)
        .spawn(move || {
            let top = here();
            let deepest = Arc::new(AtomicUsize::new(top));
            let g = graph();
            g.set_zone_provider(Arc::new(Deep(Arc::clone(&deepest))));
            let stmt = parse_any(&src).expect("it was accepted");
            let rows = run_stmt(&g, &stmt, BTreeMap::new()).expect("it is answered").rows;
            assert_eq!(rows, [vec![Value::Int(1)]], "the statement ran to its last clause");
            let deepest = deepest.load(Ordering::Relaxed);
            assert!(deepest < top, "the last clause never asked for the time");
            top - deepest
        })
        .expect("spawn")
        .join()
        .expect("answered")
}

/// The condition of the last clause of a chain, on its node `v`: true, and asked for
/// where every clause before it is still running.
fn asks_for_the_time(v: &str) -> String {
    format!("WHERE datetime({{year: 2000 + {v}.id, month: 1, day: 1, timezone: '{DEEP}'}}) > datetime('0500-01-01T00:00:00Z') ")
}
fn matches_timed(n: usize) -> String {
    format!("{}{}RETURN count(*) AS v", "MATCH (n:P {id: 0}) ".repeat(n), asks_for_the_time("n"))
}
fn matches_of_a_hop_timed(n: usize) -> String {
    let clauses: String = (0..n).map(|i| format!("MATCH (a{i}:P {{id: 0}})-[:T]->(b{i}) ")).collect();
    format!("{clauses}{}RETURN count(*) AS v", asks_for_the_time(&format!("b{}", n - 1)))
}
fn optional_matches_timed(n: usize) -> String {
    let clauses: String = (0..n).map(|i| format!("OPTIONAL MATCH (n)-[:T]->(m{i}) ")).collect();
    format!("MATCH (n:P {{id: 0}}) {clauses}{}RETURN count(*) AS v", asks_for_the_time(&format!("m{}", n - 1)))
}

/// ROOM, AND NOT ONLY AN ANSWER. The parser takes a statement it reckons to need
/// three quarters of the declared stack at most, and leaves the rest for what it does
/// not reckon with. So a chain of MATCHes stays within those three quarters at its
/// deepest: a frame that has outgrown its weight fails here, saying by how much, before
/// it is a process that dies. What the two others use is said, and held to the stack.
#[test]
fn a_chain_of_matches_stays_within_what_it_is_reckoned() {
    type Shape = (&'static str, fn(usize) -> String, usize);
    let mut over = Vec::new();
    let shapes: [Shape; 3] = [
        ("MATCH after MATCH", matches_timed, 3),
        ("MATCH of a hop after MATCH of a hop", matches_of_a_hop_timed, 4),
        ("OPTIONAL MATCH after OPTIONAL MATCH", optional_matches_timed, 4),
    ];
    for (name, shape, quarters) in shapes {
        let (depth, src) = deepest_accepted(shape, 100_000);
        let used = used_by(src);
        let said = format!(
            "{name}: {depth} deep, {} KiB of the declared {} used, {} a clause",
            used >> 10,
            MIN_PARSER_STACK_BYTES >> 10,
            (used / depth) >> 10
        );
        eprintln!("{said}");
        if used > MIN_PARSER_STACK_BYTES / 4 * quarters {
            over.push(said);
        }
    }
    assert!(over.is_empty(), "past its share of the declared stack: {over:#?}");
}

/// The innermost body asks for the time of [`DEEP`], and nothing around it does.
fn nested_calls_timed(n: usize) -> String {
    format!(
        "WITH '2000-01-01T00:00:00[{DEEP}]' AS v {}RETURN datetime(v) AS w{} RETURN 1 AS v",
        "CALL (v) { ".repeat(n),
        " }".repeat(n)
    )
}
fn nested_foreach_timed(n: usize) -> String {
    format!(
        "{}CREATE (:F {{y: datetime('2000-01-01T00:00:00[{DEEP}]').year}}){} RETURN 1 AS v",
        "FOREACH (i IN [1] | ".repeat(n),
        ")".repeat(n)
    )
}
fn hops_of_a_bound_path_timed(n: usize) -> String {
    let path = "-[:T]->()".repeat(n - 1);
    format!("MATCH p = (a:P {{id: 0}}){path}-[:T]->(b) {}RETURN count(p) AS v", asks_for_the_time("b"))
}

/// HOW NEAR A RUN INSIDE A RUN COMES TO THE STACK IT IS GIVEN. The deepest that is accepted leaves a tenth of the declared
/// stack: a frame that grows fails here, with its figure. What asks for the time nests a little itself, so that fewer
/// levels of it are taken than of the plain shape: the levels between are added at what one of them used. The hops of a
/// path bound to a variable are said, and held to nothing.
#[test]
fn a_run_inside_a_run_leaves_a_tenth_of_the_stack() {
    type Shape = (&'static str, fn(usize) -> String, fn(usize) -> String, usize, bool);
    let shapes: [Shape; 3] = [
        ("CALL (v) { … } in itself", nested_calls_timed, nested_calls, 4_000, true),
        ("FOREACH in FOREACH", nested_foreach_timed, nested_foreach, 4_000, true),
        ("the hops of a path bound to a variable", hops_of_a_bound_path_timed, hops_of_a_bound_path, CHAIN, false),
    ];
    let most = MIN_PARSER_STACK_BYTES / 10 * 9;
    let mut over = Vec::new();
    for (name, timed, shape, up_to, is_held) in shapes {
        let (asked, src) = deepest_accepted(timed, up_to);
        let (deepest, _) = deepest_accepted(shape, up_to);
        let used = used_by(src);
        let a_level = used / asked;
        let reckoned = used + a_level * deepest.saturating_sub(asked);
        let said = format!(
            "{name}: {deepest} deep, {} KiB of the declared {}, {} a level ({} KiB used at {asked})",
            reckoned >> 10,
            MIN_PARSER_STACK_BYTES >> 10,
            a_level >> 10,
            used >> 10
        );
        eprintln!("{said}");
        if is_held && reckoned > most {
            over.push(said);
        }
    }
    assert!(over.is_empty(), "nearer than a tenth to the end of the declared stack: {over:#?}");
}

/// A chain of operators is not bounded by the parser at all — it is built
/// shallow — so there is no "deepest accepted" to find: 5,000 terms, in each
/// position the planner reads an expression from, are run.
#[test]
fn a_five_thousand_term_chain_is_answered_wherever_the_planner_reads_one() {
    let n = 5_000;
    let sum = |first: &str| format!("{first}{}", " + 0".repeat(n));
    let any = format!("n.id = 0{}", " OR n.id = 1".repeat(n));
    let all = format!("n.id >= 0{}", " AND n.id >= 0".repeat(n));
    let ladder = (0..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(" < ");
    let cases: Vec<(String, Value)> = vec![
        (format!("RETURN 1{} AS v", " + 1".repeat(n)), Value::Int(n as i64 + 1)),
        (format!("RETURN {ladder} AS v"), Value::Bool(true)),
        (format!("MATCH (n:P) WHERE {any} RETURN count(n) AS v"), Value::Int(2)),
        (format!("MATCH (n:P) WHERE {all} RETURN count(n) AS v"), Value::Int(CHAIN as i64 + 1)),
        (format!("MATCH (n:P) WHERE n.id = {} RETURN count(n) AS v", sum("7")), Value::Int(1)),
        (format!("MATCH (n:P) WHERE n.id < 3 RETURN n.id AS v ORDER BY {} DESC LIMIT 1", sum("n.id")), Value::Int(2)),
        (format!("MATCH (n:P) RETURN {} AS v", sum("count(n)")), Value::Int(CHAIN as i64 + 1)),
        (format!("MATCH (n:P) WHERE n.id < 3 WITH {} AS v RETURN v", sum("sum(n.id)")), Value::Int(3)),
        (format!("UNWIND [{}] AS v RETURN v", sum("5")), Value::Int(5)),
        (format!("MATCH (n:P {{id: 3}}) SET n.mark = {} RETURN n.mark AS v", sum("n.id")), Value::Int(3)),
    ];
    for (src, want) in cases {
        let shown: String = src.chars().take(70).collect();
        let answered = answer(src);
        assert_eq!(answered.as_ref().map(|r| r.first()), Ok(Some(&want)), "{shown}…");
    }
}

/// A chain the parser built shallow has to STAY shallow through every pass
/// that takes it apart and puts it back together.
///
/// The parser builds a long `AND` / `OR` chain as a balanced tree. The
/// interpreter's rewrites flatten a `WHERE` into its operands — to fold a
/// constant one away, to move the subqueries behind the cheap ones, to push
/// a `WITH … WHERE` into the `MATCH` before it, to fold `type(r) = 'T'` into
/// its hop — and then re-joined what was left with `reduce`, which builds a
/// LEFT-DEEP tree: one level per operand again. The statement had parsed, was
/// estimated at thirteen levels, and was evaluated (and cloned, and dropped)
/// five thousand deep.
///
/// Measured on the declared stack, unoptimised, on 2026-10-01, before the
/// passes joined through `Expr::join`: every statement below marked DIED
/// ended the process with `STATUS_STACK_OVERFLOW`.
///
/// Each is compared with the same predicate written ONCE, which no rewrite
/// has anything to re-join in: the long form must give that answer, and the
/// answer is checked against the fixture too.
#[test]
fn a_long_chain_a_rewrite_takes_apart_is_put_back_shallow() {
    let n = 5_000;
    // (what the rewrite is, the statement around the predicate `<p>`, the
    // predicate's first operand, the operator and operand repeated, the count)
    let cases: [(&str, &str, &str, &str, i64); 9] = [
        // DIED. `true` folds away and the 5,000 that are left are re-joined.
        ("a constant conjunct folded away", "MATCH (n:P) WHERE <p> RETURN count(n) AS v", "true", " AND n.id >= 1", 400),
        // DIED. The subquery is moved behind the 5,000 cheap operands.
        (
            "a subquery moved last in an AND",
            "MATCH (n:P) WHERE <p> RETURN count(n) AS v",
            "EXISTS { (n)-->() }",
            " AND n.id >= 1",
            399,
        ),
        // DIED. The same, in an OR.
        (
            "a subquery moved last in an OR",
            "MATCH (n:P) WHERE <p> RETURN count(n) AS v",
            "EXISTS { (n)-->() }",
            " OR n.id < 0",
            400,
        ),
        // Answered before too — no pass re-joins an XOR chain — and held here
        // so that a pass which starts to has this to answer for.
        (
            "a subquery in an XOR",
            "MATCH (n:P) WHERE <p> RETURN count(n) AS v",
            "EXISTS { (n)-->() }",
            " XOR n.id < 0",
            400,
        ),
        // DIED. A subquery among the operands of an OR that is itself an
        // operand: the inner chain is re-joined, and then the outer one.
        (
            "a subquery moved last in an OR inside an AND",
            "MATCH (n:P) WHERE n.id >= 1 AND (<p>) RETURN count(n) AS v",
            "EXISTS { (n)-->() }",
            " OR n.id < 0",
            399,
        ),
        // DIED. The WITH's filter is pushed into the MATCH before it.
        (
            "a WITH's filter pushed into its MATCH",
            "MATCH (n:P) WITH n WHERE <p> RETURN count(n) AS v",
            "n.id >= 1",
            " AND n.id >= 1",
            400,
        ),
        // DIED. `type(r) = 'T'` folds into the hop and the rest are re-joined.
        (
            "a type test folded into its hop",
            "MATCH (a:P)-[r]->(b) WHERE <p> RETURN count(b) AS v",
            "type(r) = 'T'",
            " AND a.id >= 1",
            399,
        ),
        // DIED. Not a chain the statement wrote at all: one test per label,
        // conjoined by the columnar scan.
        ("a label predicate of 5,000 labels", "MATCH (n:P) WHERE n<p> RETURN count(n) AS v", "", ":P", 401),
        // The control: nothing to rewrite. Answered before, and the count the
        // others are variations of.
        ("no rewrite at all", "MATCH (n:P) WHERE <p> RETURN count(n) AS v", "n.id >= 1", " AND n.id >= 1", 400),
    ];
    for (what, around, first, link, count) in cases {
        let long = around.replace("<p>", &format!("{first}{}", link.repeat(n)));
        let once = around.replace("<p>", &format!("{first}{link}"));
        let written_once = answer(once.clone());
        assert_eq!(written_once, Ok(vec![Value::Int(count)]), "{what}, written once: `{once}`");
        assert_eq!(answer(long), written_once, "{what}: {n} operands must answer as one does");
    }
}

/// The same defect, from a chain no statement writes as one: an inline
/// property map is an equality per KEY, and the planner conjoins them — into
/// the `WHERE` of a columnar scan, a seed's column filter, a hop chain's
/// anchors, a probe's far end. A map is one level of the statement's tree
/// however wide it is, so the budget never saw the thousand levels the
/// interpreter built from it. Every statement here DIED, as above, before
/// those joins went through `Expr::join`.
#[test]
fn a_wide_inline_map_is_conjoined_shallow() {
    // A thousand keys: ten times what overflowed the stack as a left-deep
    // tree. (Five thousand are answered too, but a node of 5,000 properties
    // takes 15 s to match unoptimised — which would be this test's time, and
    // is not its subject.)
    let n = 1_000;
    let keys = (0..n).map(|i| format!("k{i}: {i}")).collect::<Vec<_>>().join(", ");
    // Every key but one more matches the node; the one more decides.
    let near_miss = format!("{keys}, k{n}: 0");
    // (where the map is, what puts a node with those properties in the
    // fixture, the statement around the map `<map>`)
    let cases: [(&str, &str, &str); 5] = [
        ("a node pattern's map", "CREATE (:Q <map>)", "MATCH (n:Q <map>) RETURN count(n) AS v"),
        (
            "a node pattern's map beside a WHERE",
            "CREATE (:Q <map>)",
            "MATCH (n:Q <map>) WHERE n.k1 = 1 RETURN count(n) AS v",
        ),
        (
            "the map of a hop's start",
            "CREATE (:Q <map>)-[:T]->(:R)",
            "MATCH (n:Q <map>)-[:T]->(m) RETURN count(m) AS v",
        ),
        (
            "the map of a hop's far end",
            "CREATE (:R)-[:T]->(:Q <map>)",
            "MATCH (m:R)-[:T]->(n:Q <map>) RETURN count(m) AS v",
        ),
        (
            "the map of a subquery's far end",
            "CREATE (:R)-[:T]->(:Q <map>)",
            "MATCH (m:R) WHERE EXISTS { (m)-[:T]->(:Q <map>) } RETURN count(m) AS v",
        ),
    ];
    for (what, setup, around) in cases {
        let setup = vec![setup.replace("<map>", &format!("{{{keys}}}"))];
        assert_eq!(
            answer_after(setup.clone(), around.replace("<map>", &format!("{{{keys}}}"))),
            Ok(vec![Value::Int(1)]),
            "{what}: every one of {n} keys matches"
        );
        assert_eq!(
            answer_after(setup, around.replace("<map>", &format!("{{{near_miss}}}"))),
            Ok(vec![Value::Int(0)]),
            "{what}: the last of {} keys does not match",
            n + 1
        );
    }
}

/// What a statement nests as it RUNS, the parser cannot see: the evaluator
/// refuses it at `MAX_VALUE_DEPTH`. Before, each of these built its value and
/// died dropping, comparing or returning it.
#[test]
fn a_value_nested_at_run_time_is_refused_not_a_crash() {
    for src in [
        "RETURN reduce(a = [], x IN range(1, 100000) | [a]) AS v",
        "RETURN reduce(a = {}, x IN range(1, 100000) | {k: a}) AS v",
        "RETURN size(reduce(a = [], x IN range(1, 100000) | [a, x])) AS v",
        "WITH reduce(a = [], x IN range(1, 100000) | [a]) AS l RETURN l = l AS v",
        "RETURN reduce(a = [], x IN range(1, 100000) | a + {k: a}) AS v",
        "UNWIND range(1, 100000) AS i WITH collect(i) AS l RETURN size(reduce(a = [], x IN l | [a])) AS v",
    ] {
        let refused = answer(src.to_string()).expect_err("a value nested 100,000 deep was built");
        assert!(refused.contains("MAX_VALUE_DEPTH"), "`{src}` was refused, but not by the depth limit: {refused}");
    }
    // A value that SHARES its parts: sixty lists in memory, sixty-one levels
    // deep, and 2^60 paths through them. It is within the limit, and must be
    // measured as the sixty lists it is — walked a path at a time, the
    // measuring itself never returns.
    let shared = "RETURN size(reduce(a = [1], x IN range(1, 60) | [a, a])) AS v";
    assert_eq!(answer(shared.to_string()), Ok(vec![Value::Int(2)]));
    // Nesting as statements write it is untouched.
    let nested = "RETURN reduce(a = [], x IN range(1, 50) | [a]) AS v";
    assert!(answer(nested.to_string()).is_ok(), "fifty levels is a value, not an attack");
}

/// Nor can the parser see what a statement nests in TEXT it hands a function:
/// `apoc.convert.fromJsonList($s)` is given one string — a scalar, to
/// PackStream and to the evaluator's own "did an argument nest" test alike —
/// and returns whatever the string spells.
///
/// Measured on the declared stack, unoptimised, on 2026-10-01, before the
/// JSON reader was bounded: a string of 2,000 `[` or more overflowed the
/// stack inside the reader, and one of 129 to 1,500 came back as a value that
/// deep, past `MAX_VALUE_DEPTH` and unmeasured. Each statement here is run
/// with such a string — as a parameter, as a literal, and as a property read
/// back — in each position the engine evaluates a function in.
#[test]
fn a_value_spelled_in_text_is_refused_past_the_depth_limit_not_a_crash() {
    use engram_cypher::MAX_VALUE_DEPTH;
    let lists = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
    let maps = |n: usize| format!("{}1{}", "{\"k\":".repeat(n), "}".repeat(n));
    let store = "MATCH (n:P {id: 0}) SET n.doc = $s";
    for levels in [MAX_VALUE_DEPTH + 1, 1_500, 2_000, 300_000] {
        // (what is run first, the statement, the text `$s` is bound to)
        let cases: [(Option<&str>, String, String); 8] = [
            (None, "RETURN apoc.convert.fromJsonList($s) AS v".to_string(), lists(levels)),
            (None, "RETURN apoc.convert.fromJsonMap($s) AS v".to_string(), maps(levels)),
            // Never closed: refused where it goes too deep, not at its end.
            (None, "RETURN apoc.convert.fromJsonList($s) AS v".to_string(), "[".repeat(levels)),
            // In a predicate the planner reads.
            (
                None,
                "MATCH (n:P) WHERE size(apoc.convert.fromJsonList($s)) = n.id RETURN count(n) AS v".to_string(),
                lists(levels),
            ),
            // Under an aggregate, which adds a level of its own.
            (
                None,
                "UNWIND range(1, 3) AS i WITH collect(apoc.convert.fromJsonList($s)) AS l RETURN size(l) AS v"
                    .to_string(),
                lists(levels),
            ),
            // Compared with itself, which recurses per level too.
            (
                None,
                "WITH apoc.convert.fromJsonList($s) AS l RETURN l = l AS v".to_string(),
                lists(levels),
            ),
            // Stored, and read back by a later statement.
            (
                Some(store),
                "MATCH (n:P {id: 0}) RETURN apoc.convert.fromJsonList(n.doc) AS v".to_string(),
                lists(levels),
            ),
            // Written in the statement itself: a string literal is one token.
            (None, format!("RETURN apoc.convert.fromJsonList('{}') AS v", lists(levels)), String::new()),
        ];
        for (setup, src, text) in cases {
            let shown: String = src.chars().take(90).collect();
            let setup = setup.map(str::to_string).into_iter().collect();
            let refused = answer_given(setup, Some(text), src)
                .expect_err("a value nested past the limit was built from text");
            assert!(
                refused.contains("MAX_VALUE_DEPTH"),
                "`{shown}` at {levels} levels was refused, but not by the depth limit: {}",
                refused.chars().take(200).collect::<String>()
            );
        }
        // `vector()` reads the string form of a list through the same reader:
        // refused as not being a list of numbers, at any depth.
        let refused = answer_given(Vec::new(), Some(lists(levels)), "RETURN vector($s, 1, FLOAT) AS v".to_string())
            .expect_err("a string of brackets is not a vector");
        assert!(refused.starts_with("vector()"), "{}", refused.chars().take(200).collect::<String>());
    }
    // A document as deep as a value may be is a value: read, measured,
    // compared with itself, returned and dropped.
    let at_the_limit = |src: &str| answer_given(Vec::new(), Some(lists(MAX_VALUE_DEPTH)), src.to_string());
    assert_eq!(at_the_limit("RETURN size(apoc.convert.fromJsonList($s)) AS v"), Ok(vec![Value::Int(1)]));
    assert_eq!(
        at_the_limit("WITH apoc.convert.fromJsonList($s) AS l RETURN l = l AS v"),
        Ok(vec![Value::Bool(true)])
    );
    assert_eq!(
        at_the_limit("RETURN apoc.convert.toJson(apoc.convert.fromJsonList($s)) = $s AS v"),
        Ok(vec![Value::Bool(true)])
    );
    assert!(at_the_limit("RETURN apoc.convert.fromJsonList($s) AS v").is_ok());
}
