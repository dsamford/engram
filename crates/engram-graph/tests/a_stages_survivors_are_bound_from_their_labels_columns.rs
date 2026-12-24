//! A stage's survivors are bound from their label's columns, which its walk
//! reads for them (ledger L-2318).
//!
//! An application's plain story rankings, `MATCH (s:Brook) WHERE s.status IN
//! $fStatuses AND true WITH s, <score> AS score ORDER BY .. LIMIT .. RETURN
//! collect(s.chestnutBark) AS ids`, read each surviving story from the store for
//! the properties the ordering reads: 94 ms against Neo4j's 24.6 by date.
//!
//! Held here: by date and by relevance, each answers what the same ranking
//! over carried values answers, and at its second asking binds every survivor
//! from columns with next to no store read; a story without a property binds
//! it absent; a continuation that tests a label, and a statement in a
//! transaction, read records as before and answer the same; a commit between
//! two askings is seen by the second.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BOUND: &str = "interp.columnar stage bound a survivor from its label's columns";
const GETS: &str = "store.gets";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 3,000 stories, one in ten stale, one in seven Featured, one in eleven
/// without an urgency score; the composite index on (status, acornHue).
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE INDEX brook_status_updated_idx FOR (s:Brook) ON (s.status, s.acornHue)",
        "CREATE INDEX brook_storyid_idx FOR (s:Brook) ON (s.chestnutBark)",
    ] {
        run_stmt(&g, &parse_any(q).expect("parse"), BTreeMap::new()).expect("index");
    }
    counted(
        &g,
        "UNWIND range(0, 2999) AS i CREATE (s:Brook {chestnutBark: 's-' + toString(i), \
         status: CASE WHEN i % 10 = 0 THEN 'stale' WHEN i % 3 = 0 THEN 'developing' ELSE 'active' END, \
         acornHue: '2026-11-' + toString(10 + i % 3) + 'T' + CASE WHEN i % 24 < 10 THEN '0' ELSE '' END + toString(i % 24) + ':00:00Z', \
         relevanceScore: toFloat(i % 89) / 88.0}) \
         WITH s, i FOREACH (_ IN CASE WHEN i % 11 = 0 THEN [] ELSE [1] END | SET s.chestnutKnot = toFloat(i % 101) / 100.0) \
         FOREACH (_ IN CASE WHEN i % 7 = 0 THEN [1] ELSE [] END | SET s:Featured)",
    );
    counted(&g, "CREATE (f:Feed) WITH f MATCH (s:Featured) CREATE (s)-[:IN]->(f)");
    g
}

const ST: &str = "['active', 'developing']";
const REC: &str = "CASE WHEN s.acornHue IS NULL THEN 0.0 ELSE exp(-((toFloat(1794571200000) - datetime(s.acornHue).epochMillis) / 3600000.0) / 48.0) END";

// Ledger L-2320 carries a node a WITH carries only for the properties its
// aggregating RETURN reads as those properties; a second WITH keeps the
// stage's carry a node here, so its survivors are still bound from columns.
fn by_date() -> String {
    format!("MATCH (s:Brook) WHERE s.status IN {ST} AND true WITH s, 0.0 AS score ORDER BY s.acornHue DESC, s.chestnutBark ASC LIMIT toInteger(25000) WITH s RETURN collect(s.chestnutBark) AS ids")
}
fn by_date_values() -> String {
    format!("MATCH (s:Brook) WHERE s.status IN {ST} WITH s.chestnutBark AS id, s.acornHue AS u ORDER BY u DESC, id ASC RETURN collect(id) AS ids")
}
fn relevance() -> String {
    format!("MATCH (s:Brook) WHERE s.status IN {ST} AND true WITH s, coalesce(s.chestnutKnot, s.relevanceScore, 0.0) * ({REC}) AS score ORDER BY score DESC, s.chestnutBark ASC LIMIT toInteger(25000) WITH s RETURN collect(s.chestnutBark) AS ids")
}
fn relevance_values() -> String {
    let rec = REC.replace("s.acornHue", "u");
    format!("MATCH (s:Brook) WHERE s.status IN {ST} WITH s.chestnutBark AS id, s.acornHue AS u, coalesce(s.chestnutKnot, s.relevanceScore, 0.0) AS base WITH id, base * ({rec}) AS score ORDER BY score DESC, id ASC RETURN collect(id) AS ids")
}

/// BY DATE AND BY RELEVANCE: the answer over carried values, and at the
/// second asking every survivor bound from columns with next to no store read.
#[test]
fn the_plain_rankings_bind_their_survivors_from_columns() {
    let g = estate();
    for (src, oracle) in [(by_date(), by_date_values()), (relevance(), relevance_values())] {
        let (want, _) = counted(&g, &oracle);
        let (first, _) = counted(&g, &src);
        let (second, c) = counted(&g, &src);
        assert_eq!(first, want, "{src}");
        assert_eq!(second, want, "{src}");
        let Value::List(ids) = &want[0][0] else { panic!("{want:?}") };
        assert_eq!(ids.len(), 2_700, "the premise: 2,700 stories not stale");
        assert_eq!(count(&c, BOUND), 2_700, "{src}: {c:#?}");
        assert!(count(&c, GETS) <= 50, "{src}: {} store gets", count(&c, GETS));
    }
}

/// A CONTINUATION THAT TESTS A LABEL reads records, and answers the same.
#[test]
fn a_continuation_that_tests_a_label_reads_records() {
    let g = estate();
    let src = format!("MATCH (s:Brook) WHERE s.status IN {ST} WITH s ORDER BY s.acornHue DESC, s.chestnutBark ASC RETURN collect(CASE WHEN s:Featured THEN s.chestnutBark END) AS ids");
    let oracle = format!("MATCH (s:Brook) WHERE s.status IN {ST} WITH s.chestnutBark AS id, s.acornHue AS u, s:Featured AS f ORDER BY u DESC, id ASC RETURN collect(CASE WHEN f THEN id END) AS ids");
    let (want, _) = counted(&g, &oracle);
    counted(&g, &by_date());
    let (got, c) = counted(&g, &src);
    assert_eq!(got, want);
    assert_eq!(count(&c, BOUND), 0, "{c:#?}");
}

/// A LABEL TESTED IN A PATTERN AFTER THE BREAKER, or the labels read, reads
/// records, and answers what the record holds: the Featured stories, of two
/// labels, met through their IN to the feed.
#[test]
fn a_label_tested_in_a_pattern_after_the_breaker_reads_records() {
    let g = estate();
    counted(&g, &by_date());
    let src = format!("MATCH (s:Brook) WHERE s.status IN {ST} WITH s ORDER BY s.acornHue DESC, s.chestnutBark ASC LIMIT 500 WITH s WHERE EXISTS {{ (s:Featured)-[:IN]->(:Feed) }} RETURN collect(s.chestnutBark) AS ids");
    let oracle = format!("MATCH (s:Brook) WHERE s.status IN {ST} WITH s.chestnutBark AS id, s.acornHue AS u, s:Featured AS f ORDER BY u DESC, id ASC LIMIT 500 WITH id, f WHERE f RETURN collect(id) AS ids");
    let (want, _) = counted(&g, &oracle);
    let (got, c) = counted(&g, &src);
    let Value::List(ids) = &want[0][0] else { panic!("{want:?}") };
    assert!(!ids.is_empty(), "the premise: Featured stories among the first 500");
    assert_eq!(got, want);
    assert_eq!(count(&c, BOUND), 0, "{c:#?}");
    let src = format!("MATCH (s:Brook) WHERE s.status IN {ST} WITH s ORDER BY s.acornHue DESC, s.chestnutBark ASC LIMIT 500 RETURN sum(size(labels(s))) AS n");
    let oracle = format!("MATCH (s:Brook) WHERE s.status IN {ST} WITH s.chestnutBark AS id, s.acornHue AS u, size(labels(s)) AS l ORDER BY u DESC, id ASC LIMIT 500 RETURN sum(l) AS n");
    let (want, _) = counted(&g, &oracle);
    let (got, c) = counted(&g, &src);
    assert_eq!(got, want);
    assert_eq!(count(&c, BOUND), 0, "{c:#?}");
}

/// IN A TRANSACTION the records are read, its own writes among them; a
/// COMMIT between two askings is seen by the second.
#[test]
fn a_transaction_reads_records_and_a_commit_is_seen() {
    let g = estate();
    counted(&g, &by_date());
    g.begin_txn().expect("begin");
    counted(&g, "MATCH (s:Brook {chestnutBark: 's-1'}) SET s.acornHue = '2026-11-20T00:00:00Z'");
    let (got, c) = counted(&g, &by_date());
    let (want, _) = counted(&g, &by_date_values());
    assert_eq!(got, want);
    assert_eq!(count(&c, BOUND), 0, "{c:#?}");
    let Value::List(ids) = &got[0][0] else { panic!() };
    assert_eq!(ids[0], Value::Str("s-1".into()), "the transaction's own write leads");
    g.rollback_txn();
    counted(&g, "MATCH (s:Brook {chestnutBark: 's-2'}) SET s.acornHue = '2026-11-21T00:00:00Z'");
    let (got, _) = counted(&g, &by_date());
    let (want, _) = counted(&g, &by_date_values());
    assert_eq!(got, want);
    let Value::List(ids) = &got[0][0] else { panic!() };
    assert_eq!(ids[0], Value::Str("s-2".into()), "the commit's write leads");
}
