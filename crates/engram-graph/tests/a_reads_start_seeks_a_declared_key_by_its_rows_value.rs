//! A read's start whose WHERE equates a declared key with a value only the
//! row's bound variables give is sought once a row (ledger L-2219).
//!
//! An application's agent cursor reads
//! `MATCH (w:Anvil) WHERE w.assigneeType = 'agent' ... WITH w, ... MATCH
//! (c:Lichen) WHERE c.targetLabel = 'WorkItem' AND c.targetId = w.id AND
//! ...`. `Lichen(targetId)` is declared, and Neo4j answers the second MATCH
//! by one seek of it for each work item: 3.1 ms on a loaded server's data for 27
//! work items. engram offered a seek only for a value that reads no
//! variable, so the second MATCH was seeded from the undeclared `targetLabel`,
//! which the clause-scan memo declines, and walked the label's 67,189
//! comments for each of the 27 rows: 8.9 s. The equality on the declared key
//! is now a seek candidate whose value the row gives, evaluated once a row.
//!
//! Every statement here is also run on a twin graph that declares no index on
//! the comments, which walks or memoises its label: the answers must be the
//! same, a null or an ill-typed value and an `OPTIONAL MATCH` included.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DECLARED: &str = "interp.seed answered by a declared index";
const BY_ROW: &str = "interp.seed sought a declared key by its row's value";

/// The comments: past the floor a label is sought at (512 nodes).
const COMMENTS: i64 = 20_000;
/// The work items; one in 74 is an agent's, 27 of them.
const ITEMS: i64 = 2_000;
const AGENTS: usize = 27;

fn run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

/// The work items and their comments, ten a work item; `indexed`: whether
/// the comments' `targetId` and `seq` are declared. An agent's work item with
/// no `id` and one whose `id` is a number are among them.
fn corpus(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut ddl = vec!["CREATE INDEX anvil_assignee FOR (n:Anvil) ON (n.assigneeType)"];
    if indexed {
        ddl.push("CREATE INDEX lichen_target FOR (n:Lichen) ON (n.targetId)");
        ddl.push("CREATE INDEX lichen_seq FOR (n:Lichen) ON (n.seq)");
    }
    for d in ddl {
        run_stmt(&g, &parse_any(d).expect("parse"), BTreeMap::new()).expect("ddl");
    }
    ok(
        &g,
        &format!(
            "UNWIND range(1, {ITEMS}) AS i CREATE (:Anvil {{id: 'w-' + toString(i), n: i, f: toFloat(i), \
             kind: 'user', assigneeType: CASE WHEN i % 74 = 0 THEN 'agent' ELSE 'user' END}})"
        ),
    );
    ok(
        &g,
        &format!(
            "UNWIND range(1, {COMMENTS}) AS i CREATE (:Lichen {{targetId: 'w-' + toString(i % {ITEMS} + 1), \
             targetLabel: 'WorkItem', userType: 'user', seq: i, createdAt: i}})"
        ),
    );
    // The declared indexes built once, by a seek of each.
    ok(&g, "MATCH (w:Anvil {assigneeType: 'agent'}) RETURN count(w)");
    if indexed {
        ok(&g, "MATCH (c:Lichen {targetId: 'w-1'}) RETURN count(c)");
        ok(&g, "MATCH (c:Lichen {seq: 1}) RETURN count(c)");
    }
    g
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, trace) = engram_observe::with_trace(|| ok(g, src));
    (r, trace.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The agent cursor's shape: the agents' work items, then each one's
/// comments by the declared `targetId`.
const CURSOR: &str = "MATCH (w:Anvil) WHERE w.assigneeType = 'agent' \
                      WITH w, coalesce(w.cursorAt, 0) AS cursorAt \
                      MATCH (c:Lichen) WHERE c.targetLabel = 'WorkItem' AND c.targetId = w.id \
                      AND NOT (coalesce(c.userType, '') = 'agent') AND c.createdAt > cursorAt \
                      WITH w, count(c) AS unread, max(c.createdAt) AS newestAt \
                      RETURN w.id AS id, unread, newestAt ORDER BY id";

/// THE AGENT CURSOR'S SECOND MATCH SEEKS ITS DECLARED KEY ONCE A ROW, on
/// either lane: 27 work items, ten comments each, read by 27 seeks and not by
/// a walk of the 20,000 comments for each.
#[test]
fn the_agent_cursors_second_match_seeks_its_declared_key_once_a_row() {
    let g = corpus(true);
    let oracle = ok(&corpus(false), CURSOR);
    assert_eq!(oracle.len(), AGENTS, "the premise: the agents' work items");
    assert!(oracle.iter().all(|r| r[1] == Value::Int(10)), "the premise: ten comments each: {oracle:?}");
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        let (rows, c) = traced(&g, CURSOR);
        assert_eq!(rows, oracle, "columnar {columnar}: answers otherwise than the graph with no index");
        assert_eq!(
            count(&c, BY_ROW),
            AGENTS as u64,
            "columnar {columnar}: the second MATCH was not sought once a row: {c:#?}"
        );
        // Neither start walks its label: the work items are sought by their
        // declared `assigneeType`, the comments by each row's `targetId`. On
        // the tree before, the comments' label was walked once a row, 27
        // times, its 20,000 rows tested column-at-a-time each time.
        assert_eq!(
            count(&c, "interp.seed walked its label"),
            0,
            "columnar {columnar}: a label was walked: {c:#?}"
        );
        assert_eq!(count(&c, "graph.range index builds"), 0, "columnar {columnar}: an index was built: {c:#?}");
        // 27 work items and their 270 comments, and no label of 20,000.
        assert!(
            count(&c, "store.gets") <= 1_000,
            "columnar {columnar}: the comments' label was read ({} store gets): {c:#?}",
            count(&c, "store.gets")
        );
    }
    g.set_columnar_scans(true);
    let described = engram_graph::interp::anchor_attempts_for_test(&g, CURSOR, &BTreeMap::new()).expect("described");
    assert!(
        described.len() >= 2 && described.iter().all(|d| d.first().copied() == Some(DECLARED)),
        "the cursor's two starts are not both described as declared seeks: {described:?}"
    );
}

/// A VALUE THE ROW GIVES ANSWERS AS THE WHERE DOES: against the twin with no
/// index, each form of the equality, a value that is null, one that is a
/// number against a string key, a float against an integer key, a list the
/// row gives, and an OPTIONAL MATCH that matches nothing.
#[test]
fn a_value_the_row_gives_answers_as_the_where_does() {
    let g = corpus(true);
    let twin = corpus(false);
    let agents = "MATCH (w:Anvil) WHERE w.assigneeType = 'agent' WITH w ";
    for (what, tail, sought) in [
        ("the equality", "MATCH (c:Lichen) WHERE c.targetId = w.id RETURN w.id, count(c) ORDER BY w.id", true),
        ("its sides turned", "MATCH (c:Lichen) WHERE w.id = c.targetId RETURN w.id, count(c) ORDER BY w.id", true),
        ("a null", "MATCH (c:Lichen) WHERE c.targetId = w.missing RETURN w.id, count(c) ORDER BY w.id", true),
        ("a number against a string key", "MATCH (c:Lichen) WHERE c.targetId = w.n RETURN count(c)", true),
        ("a float against an integer key", "MATCH (c:Lichen) WHERE c.seq = w.f RETURN w.id, c.seq ORDER BY c.seq", true),
        ("a list the row gives", "MATCH (c:Lichen) WHERE c.targetId IN [w.id, 'w-1'] RETURN w.id, count(c) ORDER BY w.id", true),
        (
            "an OPTIONAL MATCH that matches nothing",
            "OPTIONAL MATCH (c:Lichen) WHERE c.targetId = w.id AND c.createdAt > 1000000 \
             RETURN w.id, count(c) ORDER BY w.id",
            true,
        ),
        // An undeclared key is no row's seek: the label is scanned once for
        // every row, or walked.
        ("an undeclared key", "MATCH (c:Lichen) WHERE c.userType = w.kind RETURN count(c)", false),
    ] {
        let src = format!("{agents}{tail}");
        let want = run(&twin, &src);
        for columnar in [true, false] {
            g.set_columnar_scans(columnar);
            let (got, trace) = engram_observe::with_trace(|| run(&g, &src));
            assert_eq!(got, want, "{what}, columnar {columnar}: `{src}`");
            let by_row = count(trace.counters(), BY_ROW);
            assert_eq!(
                by_row > 0,
                sought,
                "{what}, columnar {columnar}: {by_row} seek(s) by a row's value: {:#?}",
                trace.counters()
            );
        }
    }
    g.set_columnar_scans(true);
}

/// A VALUE THAT DOES NOT EVALUATE IS LEFT TO THE WHERE: a property of a
/// string is no value, and the statement is refused as the twin with no
/// index refuses it, the WHERE raising it over the label's walk.
#[test]
fn a_value_that_does_not_evaluate_is_left_to_the_where() {
    let g = corpus(true);
    let twin = corpus(false);
    let src = "MATCH (w:Anvil) WHERE w.assigneeType = 'agent' WITH w \
               MATCH (c:Lichen) WHERE c.targetId = w.id.nothing RETURN count(c)";
    let want = run(&twin, src);
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        assert_eq!(run(&g, src), want, "columnar {columnar}: `{src}`");
    }
    g.set_columnar_scans(true);
}
