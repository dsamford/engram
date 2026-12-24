//! A declared composite a write of its own label left stale is brought
//! current by carrying the nodes written, each read once at the catch-up's
//! stamp, not derived again from every tuple of its label (ledger L-2183).
//!
//! The Poller cursor's composite over `(orgId, repoId, branch)` is
//! read by every poll and written by every dispatch: each write of a cursor
//! made the next poll derive the composite again, O(label), and past the
//! memory ceiling's low-water mark a derivation could be declined, the poll
//! taking the per-key path. Every answer below is the one the cursors hold.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DERIVED: &str = "graph.composite index derived";
const CARRIED: &str = "graph.composite index carried its own label's written nodes";
const DECLINED: &str = "graph.composite carry declined: more nodes written than it reads";

const POLL: &str = "MATCH (c:Gorse {orgId: $org, repoId: $repo, branch: $branch}) RETURN c.rev AS rev";

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn run(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

/// `cursors` cursors: org `i % 10`, repo `i`, branch main, revision `rev-i`;
/// and as many nodes of another label carrying the same properties.
fn corpus(cursors: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run_stmt(
        &g,
        &parse_any("CREATE INDEX gorse_key FOR (c:Gorse) ON (c.orgId, c.repoId, c.branch)")
            .expect("parse ddl"),
        BTreeMap::new(),
    )
    .expect("ddl");
    for i in 0..cursors {
        for label in ["Gorse", "CiRun"] {
            let mut m = BTreeMap::new();
            m.insert("orgId".to_string(), s(&format!("org-{}", i % 10)));
            m.insert("repoId".to_string(), s(&format!("repo-{i}")));
            m.insert("branch".to_string(), s("main"));
            m.insert("rev".to_string(), s(&format!("rev-{i}")));
            g.create_node(&[label.into()], &m).expect("node");
        }
    }
    g
}

fn poll(g: &Graph, org: Value, repo: Value, branch: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let mut p = BTreeMap::new();
    p.insert("org".to_string(), org);
    p.insert("repo".to_string(), repo);
    p.insert("branch".to_string(), s(branch));
    let q = parse_statement(POLL).expect("parse");
    let (r, trace) = engram_observe::with_trace(|| run_query(g, &q, p).expect("poll").rows);
    (r, trace.counters().clone())
}

/// One poll after a write: its org, repo and branch, and the revisions it
/// answers.
type Poll = (Value, Value, &'static str, Vec<Vec<Value>>);

/// A write, and the polls it changes.
type Step = (&'static str, Vec<Poll>);

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

fn rev(r: &str) -> Vec<Vec<Value>> {
    vec![vec![s(r)]]
}

fn org(i: i64) -> Value {
    s(&format!("org-{}", i % 10))
}

fn repo(i: i64) -> Value {
    s(&format!("repo-{i}"))
}

#[test]
fn every_write_of_its_own_label_is_carried_and_none_derived() {
    let g = corpus(2_000);
    let (got, c) = poll(&g, org(7), repo(7), "main");
    assert_eq!(got, rev("rev-7"));
    assert_eq!(count_of(&c, DERIVED), 1, "the fixture: the first poll derives the composite: {c:?}");

    // Each write, then the polls it changes; each poll after the first
    // carried, none derived.
    let steps: Vec<Step> = vec![
        (
            "CREATE (:Gorse {orgId: 'org-new', repoId: 'repo-new', branch: 'main', rev: 'rev-new'})",
            vec![(s("org-new"), s("repo-new"), "main", rev("rev-new"))],
        ),
        (
            "MATCH (c:Gorse {repoId: 'repo-9'}) SET c.branch = 'release'",
            vec![(org(9), repo(9), "main", vec![]), (org(9), repo(9), "release", rev("rev-9"))],
        ),
        ("MATCH (c:Gorse {repoId: 'repo-11'}) DELETE c", vec![(org(11), repo(11), "main", vec![])]),
        (
            "MATCH (c:Gorse {repoId: 'repo-13'}) REMOVE c:Gorse",
            vec![(org(13), repo(13), "main", vec![])],
        ),
        (
            "MATCH (r:CiRun {repoId: 'repo-14'}) SET r:Gorse, r.rev = 'rev-14-run'",
            vec![(org(14), repo(14), "main", vec![vec![s("rev-14")], vec![s("rev-14-run")]])],
        ),
        (
            "MATCH (c:Gorse {repoId: 'repo-15'}) SET c.repoId = 15",
            vec![(org(15), repo(15), "main", vec![]), (org(15), Value::Int(15), "main", rev("rev-15"))],
        ),
        ("MATCH (c:Gorse {repoId: 'repo-17'}) REMOVE c.branch", vec![(org(17), repo(17), "main", vec![])]),
        (
            "UNWIND range(100, 199) AS i MATCH (c:Gorse {repoId: 'repo-' + toString(i)}) SET c.rev = 'moved-' + toString(i), c.orgId = 'org-moved'",
            vec![(org(150), repo(150), "main", vec![]), (s("org-moved"), repo(150), "main", rev("moved-150"))],
        ),
    ];
    for (write, polls) in steps {
        run(&g, write);
        let mut carried = 0;
        for (o, r, b, want) in polls {
            let (mut got, c) = poll(&g, o.clone(), r.clone(), b);
            got.sort_by_key(|row| format!("{row:?}"));
            assert_eq!(got, want, "after `{write}`, ({o:?}, {r:?}, {b})");
            assert_eq!(count_of(&c, DERIVED), 0, "after `{write}`: derived again: {c:?}");
            carried += count_of(&c, CARRIED);
        }
        assert_eq!(carried, 1, "after `{write}`: the composite was carried {carried} times");
    }
    // Untouched cursors answer as before.
    assert_eq!(poll(&g, org(8), repo(8), "main").0, rev("rev-8"));
    assert_eq!(poll(&g, org(1999), repo(1999), "main").0, rev("rev-1999"));
}

/// PAST THE CARRY'S BOUND the composite is derived, as before: more nodes of
/// its label written than a carry reads, within what its logs still hold.
#[test]
fn more_nodes_written_than_a_carry_reads_are_derived() {
    let g = corpus(15_000);
    assert_eq!(poll(&g, org(7), repo(7), "main").0, rev("rev-7"));
    run(
        &g,
        "UNWIND range(1, 4100) AS i CREATE (:Gorse {orgId: 'org-bulk', repoId: 'bulk-' + toString(i), branch: 'main', rev: 'b-' + toString(i)})",
    );
    let (got, c) = poll(&g, s("org-bulk"), s("bulk-4100"), "main");
    assert_eq!(got, rev("b-4100"));
    assert_eq!(count_of(&c, DECLINED), 1, "{c:?}");
    assert_eq!(count_of(&c, DERIVED), 1, "{c:?}");
    assert_eq!(count_of(&c, CARRIED), 0, "{c:?}");
}
