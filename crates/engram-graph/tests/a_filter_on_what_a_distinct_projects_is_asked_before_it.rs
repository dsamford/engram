//! A filter on what a DISTINCT projects is asked before the DISTINCT
//! (ledger L-2237).
//!
//! An application's anchored visibility list writes each branch `MATCH
//! (w:Anvil {scope: $scope}) WITH DISTINCT w WHERE <visible> AND ..`,
//! and the DISTINCT carried every item the MATCH found whole to the filter.
//! `WITH DISTINCT v WHERE p` is now `WITH v WHERE p` then `WITH DISTINCT v`
//! where its items are bare variables, it has no ORDER BY, SKIP or LIMIT, and
//! `p` holds no aggregate, reads no other variable and draws nothing.
//!
//! Held here: the branch as an application writes it answers what the filter
//! written into the MATCH answers, row for row and in order, takes the split,
//! and takes fewer whole values out of its rows; rows that repeat a node
//! keep the DISTINCT's answer; a subquery in the filter that names a variable
//! the WITH drops reads it as unbound either way; and each shape the split
//! must leave alone is left alone and answers as before (an ORDER BY or
//! LIMIT on the WITH, a renamed item, an aggregate, a draw, a read of an
//! input the WITH drops, a stage a later WITH continues, and the first
//! clause of a CALL body).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SPLIT: &str = "interp.a filter on what a DISTINCT projects was asked before it";
const WHOLE: &str = "interp.projection took a whole value out of its row";

fn counted(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    counted(g, src, params()).0
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn params() -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("viewerId".to_string(), Value::Str("user-1".into())),
        ("viewerOrgId".to_string(), Value::Str("org-1".into())),
        ("status".to_string(), Value::Str("open".into())),
        ("n".to_string(), Value::Int(20)),
    ])
}

/// 2,000 work items, three in four of the organization's scope, a body of
/// 2 KB each; one viewer who is a member of one project of 30 items; and
/// items with several links to tags, so a MATCH over them repeats an item.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:User {userId: 'user-1'})-[:FLOWS_INTO {state: 'active'}]->(:Aster {id: 'p-1'})");
    run(
        &g,
        "UNWIND range(0, 1999) AS i CREATE (:Anvil {id: 'wi-' + toString(10000 + i), \
         scope: CASE WHEN i % 4 = 0 THEN 'personal' ELSE 'organization' END, orgId: CASE WHEN i % 7 = 0 THEN 'org-2' ELSE 'org-1' END, \
         userId: CASE WHEN i % 50 = 0 THEN 'user-1' ELSE 'user-' + toString(i % 9 + 2) END, \
         status: CASE WHEN i % 3 = 0 THEN 'done' ELSE 'open' END, updatedAt: i % 997, \
         body: reduce(s = '', k IN range(1, 200) | s + 'bbbbbbbbbb')})",
    );
    run(&g, "MATCH (p:Aster {id: 'p-1'}), (w:Anvil) WHERE w.id < 'wi-10030' CREATE (w)-[:FORAGES_IN]->(p)");
    run(&g, "UNWIND range(0, 9) AS t CREATE (:Tag {t: t})");
    run(&g, "MATCH (w:Anvil), (t:Tag) WHERE w.id < 'wi-10200' AND (w.updatedAt + t.t) % 3 = 0 CREATE (w)-[:TAGGED]->(t)");
    g
}

/// The visibility predicate for an alias, as an application writes it.
fn visible(a: &str) -> String {
    format!(
        "(( coalesce({a}.scope,'') IN ['organization'] AND ($viewerOrgId IS NULL OR {a}.orgId = $viewerOrgId) ) \
          OR {a}.userId = $viewerId \
          OR EXISTS {{ MATCH ({a})-[:FORAGES_IN]->(:Aster)<-[_visMem:FLOWS_INTO]-(:User {{userId: $viewerId}}) \
                       WHERE coalesce(_visMem.state,'active') = 'active' }})"
    )
}

/// THE APPLICATION'S BRANCH answers what the filter written into the MATCH
/// answers, takes the split, and takes fewer whole values out of its rows.
#[test]
fn the_visibility_branch_answers_as_the_filter_asked_first() {
    let g = estate();
    let v = visible("w");
    let sent = format!(
        "CALL {{ UNWIND ['organization'] AS s MATCH (w:Anvil {{scope: s}}) WITH DISTINCT w WHERE {v} AND w.status = $status \
         RETURN w ORDER BY w.updatedAt DESC, w.id LIMIT toInteger($n) }} RETURN w.id AS id, w.updatedAt AS at ORDER BY at DESC, id"
    );
    let meant = format!(
        "CALL {{ UNWIND ['organization'] AS s MATCH (w:Anvil {{scope: s}}) WHERE {v} AND w.status = $status WITH DISTINCT w \
         RETURN w ORDER BY w.updatedAt DESC, w.id LIMIT toInteger($n) }} RETURN w.id AS id, w.updatedAt AS at ORDER BY at DESC, id"
    );
    let (rows, c) = counted(&g, &sent, params());
    let (want, mc) = counted(&g, &meant, params());
    assert_eq!(rows.len(), 20);
    assert_eq!(rows, want);
    assert_eq!(count(&c, SPLIT), 1, "{c:#?}");
    assert_eq!(count(&mc, SPLIT), 0, "{mc:#?}");
    assert!(count(&c, WHOLE) <= count(&mc, WHOLE) + 20, "{} whole values against {}", count(&c, WHOLE), count(&mc, WHOLE));
}

/// ROWS THAT REPEAT A NODE keep the DISTINCT's answer, in order, and a
/// subquery in the filter that names a variable the WITH drops reads it as
/// unbound in both forms.
#[test]
fn repeated_rows_and_a_dropped_name_answer_as_before() {
    let g = estate();
    let pairs = [
        (
            "MATCH (w:Anvil)-[:TAGGED]->(t:Tag) WITH DISTINCT w WHERE w.status = 'open' RETURN w.id AS id ORDER BY id",
            "MATCH (w:Anvil)-[:TAGGED]->(t:Tag) WITH DISTINCT w WITH w WHERE w.status = 'open' RETURN w.id AS id ORDER BY id",
        ),
        (
            "MATCH (w:Anvil)-[:TAGGED]->(t:Tag) WITH DISTINCT w WHERE w.status = 'open' RETURN w.id AS id",
            "MATCH (w:Anvil)-[:TAGGED]->(t:Tag) WITH DISTINCT w WITH w WHERE w.status = 'open' RETURN w.id AS id",
        ),
        (
            "MATCH (w:Anvil)-[:TAGGED]->(t:Tag) WITH DISTINCT w WHERE EXISTS { MATCH (t)-[:TAGGED]-(:Anvil {status: 'done'}) } \
             RETURN count(w) AS n",
            "MATCH (w:Anvil)-[:TAGGED]->(t:Tag) WITH DISTINCT w WITH w WHERE EXISTS { MATCH (t)-[:TAGGED]-(:Anvil {status: 'done'}) } \
             RETURN count(w) AS n",
        ),
    ];
    for (src, oracle) in pairs {
        // A recogniser may claim the shape first, and keeps it whole; the
        // answer is the oracle's either way.
        let (rows, _) = counted(&g, src, params());
        assert!(!rows.is_empty(), "{src}");
        let (want, oc) = counted(&g, oracle, params());
        assert_eq!(count(&oc, SPLIT), 0, "{oracle}");
        assert_eq!(rows, want, "{src}");
    }
}

/// THE SHAPES LEFT ALONE: each takes no split, and answers what the same
/// question written another way answers.
#[test]
fn the_shapes_the_split_must_leave_alone_are_left_alone() {
    let g = estate();
    let alone = [
        // A LIMIT before the filter is another query.
        "MATCH (w:Anvil) WITH DISTINCT w ORDER BY w.id LIMIT 50 WHERE w.status = 'open' RETURN count(w) AS n",
        // A renamed item.
        "MATCH (w:Anvil) WITH DISTINCT w AS x WHERE x.status = 'open' RETURN count(x) AS n",
        // An item that is no bare variable.
        "MATCH (w:Anvil) WITH DISTINCT w.status AS s WHERE s = 'open' RETURN count(s) AS n",
        // A draw.
        "MATCH (w:Anvil) WITH DISTINCT w WHERE rand() < 2.0 AND w.status = 'open' RETURN count(w) AS n",
        // A draw inside a subquery.
        "MATCH (w:Anvil) WITH DISTINCT w WHERE EXISTS { MATCH (w)-[:TAGGED]->(t:Tag) WHERE rand() < 2.0 } RETURN count(w) AS n",
        // A read of an input the WITH drops.
        "MATCH (w:Anvil)-[:TAGGED]->(t:Tag) WITH DISTINCT w WHERE t.t > 4 RETURN count(w) AS n",
        // A stage a later WITH continues (the similarity search's exact arm).
        "MATCH (w:Anvil) WITH DISTINCT w WHERE w.status = 'open' WITH w, w.updatedAt AS at RETURN w.id AS id ORDER BY at DESC, id LIMIT 5",
    ];
    for src in alone {
        let (_, c) = counted(&g, src, params());
        assert_eq!(count(&c, SPLIT), 0, "{src}: {c:#?}");
    }
    // Each answers as written: the LIMIT before the filter keeps fifty
    // items then filters them; the draw keeps every open item.
    assert_eq!(
        run(&g, alone[0]),
        run(&g, "MATCH (w:Anvil) WITH w ORDER BY w.id LIMIT 50 WITH w WHERE w.status = 'open' RETURN count(w) AS n")
    );
    assert_eq!(run(&g, alone[3]), run(&g, "MATCH (w:Anvil) WHERE w.status = 'open' RETURN count(w) AS n"));
    // The first clause of a CALL body keeps its form.
    let body = "MATCH (w:Anvil) WHERE w.id < 'wi-10010' CALL { WITH w WITH DISTINCT w WHERE w.status = 'open' RETURN w.id AS id } \
                RETURN id ORDER BY id";
    let (rows, _) = counted(&g, body, params());
    assert_eq!(
        rows,
        run(&g, "MATCH (w:Anvil) WHERE w.id < 'wi-10010' AND w.status = 'open' RETURN w.id AS id ORDER BY id")
    );
}
