//! A statement Neo4j stopped at its own transaction time limit is a TIMEOUT,
//! whatever status the harness wrote for it, and a row a limit decided is not
//! a comparison.
//!
//! The published LSQB SF10 documents are the case: Neo4j's q9 is recorded as
//! `status: error` with `Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration`
//! in its detail, under a 900 s limit, and PostgreSQL answered q9 in 931 s
//! under an 1,800 s limit. Read as an `error`, the row passed the time-limit
//! rule and the table said Neo4j could not answer a query that PostgreSQL
//! needed more time than Neo4j was given to answer. Read as a timeout, the
//! comparison is refused and names the row.

use engram_bench::report::{CompareRefusal, compare, is_engine_timeout, parse};

const NEO4J_TIMEOUT: &str = r#"query: transport: query failed: Map({\"description\": Str(\"error: general processing exception - unexpected error\"), \"neo4j_code\": Str(\"Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration\")})"#;

fn document(engine: &str, seconds: u64, query_json: &str) -> String {
    format!(
        r#"{{
          "engine": "{engine}",
          "workload": "lsqb",
          "catalogue_digest": "2cf626ba1f178f53",
          "catalogue_families": {{"lsqb-stress": "2cf626ba1f178f53"}},
          "writes_mode": "n/a",
          "fairness": {{"thread_cap": 40, "cache_budget_mb": 8192, "clients": 1, "seconds": {seconds}}},
          "fairness_check": {{"status": "verified"}},
          "rig": {{"name": "bench-sf3-40", "cpu_quota_cores": 40}},
          "rig_check": {{"status": "verified"}},
          "queries": [{query_json}]
        }}"#
    )
}

#[test]
fn the_neo4j_timeout_codes_are_recognised() {
    assert!(is_engine_timeout(NEO4J_TIMEOUT));
    assert!(is_engine_timeout(
        "Neo.ClientError.Transaction.TransactionTimedOut: the transaction has been terminated"
    ));
    assert!(!is_engine_timeout(
        "Neo.ClientError.Statement.SyntaxError: no such procedure apoc.path.subgraphNodes"
    ));
    assert!(!is_engine_timeout("Neo.TransientError.General.MemoryPoolOutOfMemoryError"));
}

#[test]
fn a_recorded_neo4j_timeout_parses_as_a_timeout_row() {
    let neo4j = parse(&document(
        "neo4j",
        900,
        &format!(r#"{{"query": "q9", "status": "error", "detail": "{NEO4J_TIMEOUT}"}}"#),
    ))
    .expect("parses");
    assert_eq!(neo4j.rows[0].cause.as_deref(), Some("query_status_timeout"));
    assert!(!neo4j.rows[0].quotable);
    // A genuine error stays an error.
    let other = parse(&document(
        "neo4j",
        900,
        r#"{"query": "q3", "status": "error", "detail": "Neo.DatabaseError.General.UnknownError"}"#,
    ))
    .expect("parses");
    assert_eq!(other.rows[0].cause.as_deref(), Some("query_status_error"));
}

#[test]
fn the_published_lsqb_sf10_q9_row_is_refused_as_limit_decided() {
    let neo4j = parse(&document(
        "neo4j",
        900,
        &format!(r#"{{"query": "q9", "status": "error", "detail": "{NEO4J_TIMEOUT}"}}"#),
    ))
    .expect("parses");
    let postgres = parse(&document(
        "postgres",
        1800,
        r#"{"query": "q9", "status": "ok", "millis": 930992.0, "count": 1}"#,
    ))
    .expect("parses");
    match compare(&[&neo4j, &postgres]) {
        Err(CompareRefusal::CeilingDecided { detail }) => {
            assert!(detail.contains("q9: neo4j stopped at its 900 s limit"), "{detail}");
            assert!(detail.contains("postgres answered in 931.0 s"), "{detail}");
        }
        other => panic!("q9 was decided by Neo4j's shorter limit, got {other:?}"),
    }
    // Engram answered q9 in about 5 s: inside Neo4j's limit, so the same
    // timeout beside it is Neo4j's own and the pair compares.
    let engram = parse(&document(
        "engram",
        1800,
        r#"{"query": "q9", "status": "ok", "millis": 5082.0, "count": 1}"#,
    ))
    .expect("parses");
    assert_eq!(compare(&[&engram, &neo4j]), Ok(()));
}
