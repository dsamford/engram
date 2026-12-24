//! An EXISTS body over one unbound node evaluates the conjuncts of its WHERE
//! that read only that node once per statement, and each row tests only its
//! own conjuncts over the nodes they kept.
//!
//! An application's stranded-plan sweep:
//!
//! ```cypher
//! MATCH (p:Crocus {status: 'in_progress'})
//! WHERE p.updatedAt IS NOT NULL AND p.updatedAt < $before
//!   AND NOT EXISTS {
//!     MATCH (e:Bramble)
//!     WHERE e.context CONTAINS p.id
//!       AND (e.status = 'waiting'
//!            OR (e.status IN ['running', 'paused'] AND e.updated_at IS NOT NULL AND e.updated_at > $before))
//!   }
//! SET p.status = 'failed', p.updatedAt = $now, p.failureReason = '…'
//! RETURN p.id AS id, p.title AS title
//! ```
//!
//! walked every bramble and searched its context for every stale plan: one
//! run held a loaded server follower for 17 minutes (1,020 s of execute).
//! The brambles that can show themselves alive are found once; each plan
//! searches only theirs.
//!
//! Every answer is checked against the same body with a `RETURN`, which the
//! general subquery path runs per row and the memo never sees.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const ONCE: &str = "interp.exists body's own conjuncts evaluated once for the statement";
const FROM_MEMO: &str = "interp.exists body's own conjuncts answered from the statement's memo";
const TOO_MANY: &str = "interp.exists body's own conjuncts kept more than the memo holds";

const PLANS: i64 = 300;
const BRAMBLES: i64 = 2_000;

const SWEEP: &str = "MATCH (p:Crocus {status: 'in_progress'})
    WHERE p.updatedAt IS NOT NULL AND p.updatedAt < $before
      AND NOT EXISTS {
        MATCH (e:Bramble)
        WHERE e.context CONTAINS p.id
          AND (e.status = 'waiting'
               OR (e.status IN ['running', 'paused'] AND e.updated_at IS NOT NULL AND e.updated_at > $before))
      }
    SET p.status = 'failed', p.updatedAt = $now, p.failureReason = 'stranded'
    RETURN p.id AS id ORDER BY id";

/// The same sweep with its body ending in a RETURN: a general body, run per
/// row, which the memo never sees — the oracle.
const SWEEP_ORACLE: &str = "MATCH (p:Crocus {status: 'in_progress'})
    WHERE p.updatedAt IS NOT NULL AND p.updatedAt < $before
      AND NOT EXISTS {
        MATCH (e:Bramble)
        WHERE e.context CONTAINS p.id
          AND (e.status = 'waiting'
               OR (e.status IN ['running', 'paused'] AND e.updated_at IS NOT NULL AND e.updated_at > $before))
        RETURN e
      }
    SET p.status = 'failed', p.updatedAt = $now, p.failureReason = 'stranded'
    RETURN p.id AS id ORDER BY id";

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// 300 stale in-progress plans and 20 fresh ones; 2,000 brambles, each
/// naming one plan in a long context, most of them completed. Of the stale
/// plans, every seventh has a waiting bramble, every eleventh a running
/// one that spoke recently, and every thirteenth a running one that did not.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for i in 0..PLANS + 20 {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), s(&format!("plan-{i:05}")));
        m.insert("status".to_string(), s("in_progress"));
        let at = if i < PLANS { "2026-11-01T00:00:00Z" } else { "2026-11-10T02:00:00Z" };
        m.insert("updatedAt".to_string(), s(at));
        g.create_node(&["Crocus".into()], &m).expect("plan");
    }
    let padding = "x".repeat(2_000);
    for i in 0..BRAMBLES {
        let plan = i % PLANS;
        let (status, updated) = if i < PLANS && plan % 7 == 0 {
            ("waiting", "2026-11-01T00:00:00Z")
        } else if i < PLANS && plan % 11 == 0 {
            ("running", "2026-11-10T01:59:00Z")
        } else if i < PLANS && plan % 13 == 0 {
            ("running", "2026-11-01T00:00:00Z")
        } else {
            ("completed", "2026-11-01T00:00:00Z")
        };
        let mut m = BTreeMap::new();
        m.insert("chestnut_crest".to_string(), s(&format!("exec-{i}")));
        m.insert(
            "context".to_string(),
            s(&format!("{{\"planId\":\"plan-{plan:05}\",\"padding\":\"{padding}\"}}")),
        );
        m.insert("status".to_string(), s(status));
        m.insert("updated_at".to_string(), s(updated));
        g.create_node(&["Bramble".into()], &m).expect("bramble");
    }
    g
}

fn params() -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("before".to_string(), s("2026-11-10T01:30:00Z"));
    p.insert("now".to_string(), s("2026-11-10T02:00:00Z"));
    p
}

fn traced(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, params.clone())
            .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
            .rows
    });
    (r, trace.counters().clone())
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

/// The plans that stand failed, and why.
fn failed(g: &Graph) -> Vec<Vec<Value>> {
    traced(
        g,
        "MATCH (p:Crocus {status: 'failed'}) RETURN p.id, p.failureReason ORDER BY p.id",
        &BTreeMap::new(),
    )
    .0
}

#[test]
fn the_stranded_sweep_finds_the_live_brambles_once() {
    let g = corpus();
    let (rows, c) = traced(&g, SWEEP, &params());
    assert_eq!(count_of(&c, ONCE), 1, "{c:#?}");
    assert_eq!(count_of(&c, FROM_MEMO), PLANS as u64 - 1, "every stale plan after the first from the memo: {c:#?}");
    assert_eq!(count_of(&c, TOO_MANY), 0);

    let oracle = corpus();
    let (want, c) = traced(&oracle, SWEEP_ORACLE, &params());
    assert_eq!(count_of(&c, ONCE), 0, "the oracle's general body met the memo: {c:#?}");
    assert_eq!(rows, want);
    assert_eq!(failed(&g), failed(&oracle));
    // The stale plans with no live bramble, none of the fresh ones.
    let alive = |p: i64| p % 7 == 0 || p % 11 == 0;
    let expected: Vec<Vec<Value>> =
        (0..PLANS).filter(|p| !alive(*p)).map(|p| vec![s(&format!("plan-{p:05}"))]).collect();
    assert_eq!(rows, expected);
}

/// A body with no conjunct of the row's answers the same for every row: the
/// nodes are looked for once.
#[test]
fn an_uncorrelated_body_is_decided_once_for_the_statement() {
    let g = corpus();
    let src = "MATCH (p:Crocus) WHERE EXISTS { MATCH (e:Bramble) WHERE e.status = 'paused' } RETURN count(p)";
    let (rows, c) = traced(&g, src, &BTreeMap::new());
    assert_eq!(rows, vec![vec![Value::Int(0)]]);
    assert!(count_of(&c, ONCE) <= 1, "{c:#?}");
    let src = "MATCH (p:Crocus) WHERE EXISTS { MATCH (e:Bramble) WHERE e.status = 'waiting' } RETURN count(p)";
    let (rows, _) = traced(&g, src, &BTreeMap::new());
    assert_eq!(rows, vec![vec![Value::Int(PLANS + 20)]]);
}

/// Past the memo's bound the body is matched per row, and answers alike.
#[test]
fn a_prefilter_that_keeps_more_than_the_memo_holds_matches_per_row() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for i in 0..5i64 {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), s(&format!("plan-{i}")));
        g.create_node(&["Crocus".into()], &m).expect("plan");
    }
    for i in 0..4_200i64 {
        let mut m = BTreeMap::new();
        m.insert("context".to_string(), s(&format!("plan-{}", i % 3)));
        m.insert("status".to_string(), s("waiting"));
        g.create_node(&["Bramble".into()], &m).expect("bramble");
    }
    let src = "MATCH (p:Crocus) WHERE NOT EXISTS { MATCH (e:Bramble) WHERE e.status = 'waiting' AND e.context = p.id } RETURN p.id ORDER BY p.id";
    let (rows, c) = traced(&g, src, &BTreeMap::new());
    assert_eq!(count_of(&c, TOO_MANY), 1, "{c:#?}");
    assert_eq!(rows, vec![vec![s("plan-3")], vec![s("plan-4")]]);
}

/// A body evaluated after the statement's own write sees it.
#[test]
fn a_body_after_the_statements_own_write_sees_it() {
    let g = corpus();
    let src = "CREATE (:Bramble {context: 'plan-00001 resumed', status: 'waiting'})
        WITH 1 AS one
        MATCH (p:Crocus {id: 'plan-00001'})
        WHERE NOT EXISTS { MATCH (e:Bramble) WHERE e.context CONTAINS p.id AND e.status = 'waiting' }
        RETURN p.id";
    let (rows, _) = traced(&g, src, &BTreeMap::new());
    assert!(rows.is_empty(), "the statement's own bramble was not seen: {rows:?}");
}

/// THE SAME BODY, ASKED AGAIN AFTER A WRITE TO WHAT IT HOLDS, IS READ AGAIN:
/// a subquery run once per row asks one body, and the first row's CREATE
/// makes the second row's answer different. A memo kept across the write
/// would answer the second row from before it.
#[test]
fn a_body_asked_again_after_a_write_to_its_label_reads_it_again() {
    let g = corpus();
    let src = "UNWIND [1, 2] AS x
        CALL {
          WITH x
          MATCH (p:Crocus {id: 'plan-00001'})
          WHERE NOT EXISTS { MATCH (e:Bramble) WHERE e.status = 'waiting' AND e.context CONTAINS p.id }
          CREATE (:Bramble {context: 'plan-00001 resumed', status: 'waiting'})
          RETURN p.id AS id
        }
        RETURN x, id";
    let (rows, _) = traced(&g, src, &BTreeMap::new());
    assert_eq!(rows, vec![vec![Value::Int(1), s("plan-00001")]], "the second row was answered from before the first's write");
    let (n, _) = traced(
        &g,
        "MATCH (e:Bramble {context: 'plan-00001 resumed'}) RETURN count(e)",
        &BTreeMap::new(),
    );
    assert_eq!(n, vec![vec![Value::Int(1)]]);
}

/// A WRITE TO A PROPERTY NO INDEX KEEPS, made by the statement between two
/// asks of one body, is seen by the second. Such a property keeps no change
/// log, so no epoch of its own moves; the memo is read again after any
/// commit of its graph. Plan 1's one bramble is completed until the first
/// row marks it waiting, which the second row's body must see.
#[test]
fn a_body_asked_again_after_a_write_to_an_unindexed_property_reads_it_again() {
    let g = corpus();
    let src = "UNWIND [1, 2] AS x
        CALL {
          WITH x
          MATCH (p:Crocus {id: 'plan-00001'})
          WHERE NOT EXISTS { MATCH (e:Bramble) WHERE e.status = 'waiting' AND e.context CONTAINS p.id }
          MATCH (e:Bramble {chestnut_crest: 'exec-1'})
          SET e.status = 'waiting'
          RETURN p.id AS id
        }
        RETURN x, id";
    let (rows, _) = traced(&g, src, &BTreeMap::new());
    assert_eq!(rows, vec![vec![Value::Int(1), s("plan-00001")]], "the second row was answered from before the first's write");
}

