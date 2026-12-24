#![allow(non_snake_case)]
//! The backfill contract (the remediation plan's D5): an embedding backfill
//! written the documented way is EXACTLY-ONCE across a crash, and running it
//! again changes nothing the vector index holds.
//!
//! The shape (see "Backfilling embeddings" in the loading guide):
//!
//! * keyset order — each batch is the rows after the last key done;
//! * each batch's writes and its checkpoint in ONE transaction — so a batch
//!   that did not commit left neither, and a resumed run redoes exactly it;
//! * writes by `MERGE` under a unique constraint, guarded by the embedding's
//!   hash — so a redone row is the same row, and an unchanged embedding is
//!   not written at all. Written anyway, it is still not a change to the
//!   index.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_observe::with_crash_at;
use engram_store::Store;

fn run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        Value::Null => -1,
        other => panic!("{other:?}"),
    }
}

/// A deterministic stand-in for the embedding service.
fn embed(id: i64) -> Value {
    let v: Vec<Value> = (0..4)
        .map(|j| Value::Float(((id * 7 + j) % 11) as f64 / 10.0 - 0.5))
        .collect();
    Value::List(v.into())
}

/// The embedding's content hash, as the pipeline stamps it beside the vector.
fn hash_of(id: i64) -> Value {
    Value::Str(format!("{:?}", embed(id)))
}

fn declare(g: &Graph) {
    run(g, "CREATE CONSTRAINT doc_id IF NOT EXISTS FOR (d:Doc) REQUIRE d.id IS UNIQUE", BTreeMap::new());
    run(g, "CREATE VECTOR INDEX doc_emb IF NOT EXISTS FOR (d:Doc) ON d.emb", BTreeMap::new());
}

fn load(g: &Graph, n: i64) {
    declare(g);
    for i in 1..=n {
        run(g, &format!("CREATE (:Doc {{id: {i}, text: 'doc {i}'}})"), BTreeMap::new());
    }
}

fn corpus(n: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    load(&g, n);
    g
}

const BATCH: i64 = 7;

/// The documented write: MERGE under the constraint, skipped when the stored
/// hash already matches.
const GUARDED: &str = "UNWIND $rows AS r MERGE (d:Doc {id: r.id}) \
     WITH d, r WHERE d.embedHash IS NULL OR d.embedHash <> r.hash \
     SET d.emb = r.emb, d.embedHash = r.hash RETURN count(d) AS written";
/// The same without the guard: every row written, changed or not.
const UNGUARDED: &str = "UNWIND $rows AS r MERGE (d:Doc {id: r.id}) \
     SET d.emb = r.emb, d.embedHash = r.hash RETURN count(d) AS written";

#[derive(Clone, Copy, PartialEq)]
enum End {
    Commit,
    /// The client goes away before COMMIT.
    Abandon,
    /// The process is killed at the commit, before its log append.
    Kill,
}

/// One batch: the rows after the checkpoint, embedded, written with the
/// checkpoint in ONE transaction. Returns `(rows covered, rows written)`,
/// both zero when the batch did not commit.
fn batch(g: &Graph, write: &str, end: End) -> (i64, i64) {
    let after = int(
        &run(
            g,
            "OPTIONAL MATCH (c:__Backfill {job: 'emb'}) RETURN coalesce(c.lastKey, 0) AS k",
            BTreeMap::new(),
        )
        .rows[0][0],
    );
    let ids: Vec<i64> = run(
        g,
        "MATCH (d:Doc) WHERE d.id > $after RETURN d.id AS id ORDER BY id LIMIT $n",
        BTreeMap::from([("after".into(), Value::Int(after)), ("n".into(), Value::Int(BATCH))]),
    )
    .rows
    .iter()
    .map(|r| int(&r[0]))
    .collect();
    let Some(&last) = ids.last() else {
        return (0, 0);
    };
    let rows: Vec<Value> = ids
        .iter()
        .map(|id| {
            Value::Map(BTreeMap::from([
                ("id".into(), Value::Int(*id)),
                ("emb".into(), embed(*id)),
                ("hash".into(), hash_of(*id)),
            ]))
        })
        .collect();
    let txn = g.open_txn();
    let (txn, written) = g.with_txn(txn, || {
        let w = run(g, write, BTreeMap::from([("rows".into(), Value::List(rows.into()))]));
        run(
            g,
            "MERGE (c:__Backfill {job: 'emb'}) SET c.lastKey = $last",
            BTreeMap::from([("last".into(), Value::Int(last))]),
        );
        int(&w.rows[0][0])
    });
    match end {
        End::Commit => {
            g.commit_owned(txn).expect("commit");
            (ids.len() as i64, written)
        }
        End::Abandon => {
            g.rollback_owned(txn);
            (0, 0)
        }
        End::Kill => {
            let crashed = with_crash_at("store.before_log_append", || g.commit_owned(txn));
            assert!(crashed.is_err(), "the crash point must fire");
            (0, 0)
        }
    }
}

/// Run batches until one covers nothing; the rows covered and written.
fn backfill(g: &Graph, write: &str) -> (i64, i64) {
    let (mut covered, mut written) = (0, 0);
    loop {
        let (c, w) = batch(g, write, End::Commit);
        if c == 0 {
            return (covered, written);
        }
        covered += c;
        written += w;
    }
}

/// `(docs, docs with an embedding, checkpoint nodes, the checkpoint's key)`.
fn state(g: &Graph) -> (i64, i64, i64, i64) {
    let r = run(
        g,
        "MATCH (d:Doc) WITH count(d) AS docs, count(d.emb) AS embedded \
         OPTIONAL MATCH (c:__Backfill) RETURN docs, embedded, count(c) AS checkpoints, max(c.lastKey) AS last",
        BTreeMap::new(),
    );
    let row = &r.rows[0];
    (int(&row[0]), int(&row[1]), int(&row[2]), int(&row[3]))
}

fn assert_every_embedding_is_its_docs(g: &Graph) {
    let r = run(g, "MATCH (d:Doc) RETURN d.id AS id, d.emb AS emb ORDER BY id", BTreeMap::new());
    for row in r.rows {
        assert_eq!(row[1], embed(int(&row[0])));
    }
}

#[test]
fn an_abandoned_batch_leaves_nothing_and_the_resumed_run_finishes_exactly_once() {
    let g = corpus(30);
    assert_eq!(batch(&g, GUARDED, End::Commit), (7, 7));
    assert_eq!(batch(&g, GUARDED, End::Commit), (7, 7));
    // The third batch is abandoned after its writes: neither they nor the
    // checkpoint landed.
    assert_eq!(batch(&g, GUARDED, End::Abandon), (0, 0));
    assert_eq!(state(&g), (30, 14, 1, 14), "the abandoned batch left nothing");
    // Resume: that batch again, then the rest — each row written once.
    assert_eq!(backfill(&g, GUARDED), (16, 16));
    assert_eq!(state(&g), (30, 30, 1, 30), "every doc once, one checkpoint");
    assert_every_embedding_is_its_docs(&g);
}

struct TmpWal(PathBuf);

impl TmpWal {
    fn new(tag: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!("engram-backfill-{tag}-{}.wal", std::process::id()));
        let _ = std::fs::remove_file(&p);
        TmpWal(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpWal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn a_process_killed_at_a_batchs_commit_resumes_exactly_once_after_restart() {
    let wal = TmpWal::new("kill");
    {
        let g = Graph::new(Store::open_wal(wal.path()).expect("open"), Realm(1), Namespace(1));
        load(&g, 25);
        assert_eq!(batch(&g, GUARDED, End::Commit), (7, 7));
        assert_eq!(batch(&g, GUARDED, End::Kill), (0, 0));
        // The process is gone: nothing of it but what the log holds.
    }
    let g = Graph::new(Store::open_wal(wal.path()).expect("reopen"), Realm(1), Namespace(1));
    declare(&g);
    assert_eq!(state(&g), (25, 7, 1, 7), "the killed batch is not in the log");
    assert_eq!(backfill(&g, GUARDED), (18, 18));
    assert_eq!(state(&g), (25, 25, 1, 25));
    assert_every_embedding_is_its_docs(&g);
    // And that is what the log holds: a second restart agrees.
    drop(g);
    let g = Graph::new(Store::open_wal(wal.path()).expect("reopen"), Realm(1), Namespace(1));
    assert_eq!(state(&g), (25, 25, 1, 25));
}

#[test]
fn running_the_backfill_again_changes_nothing_the_index_holds() {
    let g = corpus(20);
    let q = [0.1, -0.2, 0.3, 0.0];
    // One batch, then a query: the index is built from those 7.
    assert_eq!(batch(&g, GUARDED, End::Commit), (7, 7));
    assert_eq!(g.vector_query("doc_emb", 5, &q).expect("query").0.len(), 5);
    // The rest arrive as the index's catch-up, not a rebuild.
    assert_eq!(backfill(&g, GUARDED), (13, 13));
    let first = g.vector_query("doc_emb", 5, &q).expect("query").0;
    let stats = g.vector_index_stats("doc_emb");
    assert_eq!((stats[0].live, stats[0].pending), (20, 13), "caught up from the backfill's writes");

    // From the start again, guarded: nothing is written.
    run(&g, "MATCH (c:__Backfill) SET c.lastKey = 0", BTreeMap::new());
    assert_eq!(backfill(&g, GUARDED), (20, 0), "an unchanged embedding is not written");
    // And unguarded: every row written again, with the same embedding.
    run(&g, "MATCH (c:__Backfill) SET c.lastKey = 0", BTreeMap::new());
    assert_eq!(backfill(&g, UNGUARDED), (20, 20));
    assert_eq!(state(&g), (20, 20, 1, 20), "MERGE under the constraint: no duplicate rows");
    let again = g.vector_query("doc_emb", 5, &q).expect("query").0;
    assert_eq!(again, first);
    let stats = g.vector_index_stats("doc_emb");
    assert_eq!(
        (stats[0].live, stats[0].pending),
        (20, 13),
        "the same embeddings written again are not a change to the index"
    );

    // A changed embedding IS one: the index answers with it.
    run(
        &g,
        "MATCH (d:Doc {id: 3}) SET d.emb = [0.1, -0.2, 0.3, 0.0], d.embedHash = 'moved'",
        BTreeMap::new(),
    );
    let moved = g.vector_query("doc_emb", 1, &q).expect("query").0;
    match &moved[0].0 {
        Value::Node { props, .. } => assert_eq!(props.get("id"), Some(&Value::Int(3))),
        other => panic!("{other:?}"),
    }
}
