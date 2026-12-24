// Real threads: two commits, each on a thread of its own, held in their
// windows and released in turn, are the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A commit that takes its step after a later-stamped commit of its graph has
//! taken its own is counted, whichever way it was committed (ledger L-2545):
//! `engram_commits_stepped_out_of_stamp_order_total`, on the committing
//! thread's trace as "graph.commit stepped after a later-stamped commit of
//! its graph". A commit that begins publishing while another of its graph
//! publishes is counted too, as "graph.commit began publishing beside another
//! commit of its graph".
//!
//! Every commit publishes at one of three sites, each from before the store
//! allocates its stamp: a transaction's commit (`Graph::commit_owned`), a row
//! written outside a transaction, and a row deleted outside one. The paths
//! here reach each: a transaction; an autocommit statement; a batch of
//! `CALL { … } IN TRANSACTIONS`; the replica apply path's transaction, which
//! records its sequence number (`Graph::follower_note_applied`); a direct
//! write, which commits a transaction of its own; and, with the entity
//! latches off, a direct write and a direct delete whose rows are each
//! written alone.
//!
//! Commit A, on the path, is held in its window; commit B, a transaction
//! setting another member, begins then, is held in its own, and is released
//! first; then A is released and takes its step after B's. A's thread counts
//! one step out of stamp order, and B's thread counts one commit begun beside
//! another. With the re-stamp on and off.
//!
//! Each commit here begins publishing once, is counted beside another then,
//! and never beside itself: A, which began alone, counts none. A direct
//! write publishes from its fence until its entries are recorded, and each
//! of its rows publishes again as it is written; it is counted at its
//! fence, so neither its own fence nor its rows count it again. The two
//! counts are diagnostics of steps: a direct write that publishes in parts
//! outside one fence counts once a part, which no path here does.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, run_query};

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

#[path = "support/held_commits.rs"]
mod held_commits;

use held_commits::{BESIDE_ANOTHER, Commit, STEPPED_OUT_OF_ORDER, commit_held_and_step_in, corpus, count_of, in_txn};

/// The member A writes, and the one B writes, and the member A deletes on
/// the direct delete path: one no corpus relationship touches.
const A_KEY: usize = 7;
const B_KEY: usize = 8;
const DELETED_KEY: usize = 500;

#[derive(Clone, Copy, Debug)]
enum Path {
    Transaction,
    Autocommit,
    CallInTransactions,
    ReplicaApply,
    DirectWrite,
    DirectRowWrite,
    DirectRowDelete,
}

/// A statement run as an autocommit statement is: in a transaction the
/// statement owns, committed once it has run.
fn autocommit(g: &Graph, src: &str) -> Result<(), String> {
    let q = parse_statement(src).map_err(|e| format!("parse {src}: {e}"))?;
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).map_err(|e| format!("commit {src}: {e}")),
        Err(e) => {
            g.rollback_owned(txn);
            Err(format!("run {src}: {e}"))
        }
    }
}

/// A's commit, on `path`.
fn commit_a(g: &Graph, path: Path, a: u64, deleted: u64) -> Result<(), String> {
    let set = || g.set_prop(true, a, "score", &Value::Int(100));
    match path {
        Path::Transaction => in_txn(g, set),
        Path::Autocommit => autocommit(g, &format!("MATCH (i:Item {{key: {A_KEY}}}) SET i.score = 100")),
        Path::CallInTransactions => autocommit(
            g,
            &format!(
                "UNWIND [{A_KEY}] AS k CALL {{ WITH k MATCH (i:Item {{key: k}}) SET i.score = 100 }} \
                 IN TRANSACTIONS OF 1 ROWS"
            ),
        ),
        Path::ReplicaApply => {
            let s = g.follower_stream("issuer-one", "subject-one", "stream-one").map_err(|e| format!("stream: {e}"))?;
            let (txn, r) = g.with_txn(g.open_txn(), || -> Result<(), GraphError> {
                if g.follower_seq_applied(&s, 1)? {
                    return Err(GraphError::Txn("sequence 1 already applied".into()));
                }
                set()?;
                g.follower_note_applied(&s, 1)
            });
            match r {
                Ok(()) => g.commit_owned(txn).map_err(|e| format!("commit: {e}")),
                Err(e) => {
                    g.rollback_owned(txn);
                    Err(format!("apply: {e}"))
                }
            }
        }
        Path::DirectWrite | Path::DirectRowWrite => set().map_err(|e| format!("direct write: {e}")),
        Path::DirectRowDelete => g.delete_node(deleted, false).map_err(|e| format!("direct delete: {e}")),
    }
}

fn counted_on(path: Path, restamp: bool) -> Vec<String> {
    let at = format!("{path:?}, re-stamp {}", if restamp { "on" } else { "off" });
    let mut failures = Vec::new();
    let (g, ids, _) = corpus(restamp, true, false);
    if let Path::DirectRowWrite | Path::DirectRowDelete = path {
        g.set_entity_latching(false);
    }
    let (a, b, deleted) = (ids[A_KEY], ids[B_KEY], ids[DELETED_KEY]);
    let on_path = |g: &Graph| commit_a(g, path, a, deleted);
    let other = |g: &Graph| in_txn(g, || g.set_prop(true, b, "score", &Value::Int(200)));
    let before = engram_graph::counters::COMMITS_STEPPED_OUT_OF_STAMP_ORDER.load(Relaxed);
    let beside_before = engram_graph::counters::COMMITS_PUBLISHED_BESIDE_ANOTHER.load(Relaxed);
    let commits: [Commit<'_>; 2] = [&on_path, &other];
    let held = commit_held_and_step_in(&g, &commits, &[1, 0], |_, _| {});
    for (who, h) in ["A", "B"].iter().zip(&held) {
        if !h.committed() || h.ts.is_none() {
            failures.push(format!("{at}: setup: {who} was not held and committed: {:?} {:?}", h.ts, h.outcome));
        }
    }
    if held[0].ts >= held[1].ts {
        failures.push(format!("{at}: setup: B's stamp {:?} is not after A's {:?}", held[1].ts, held[0].ts));
    }
    let stepped = count_of(&held[0].counters, STEPPED_OUT_OF_ORDER);
    if stepped != 1 {
        failures.push(format!("{at}: A's thread counted {stepped} step(s) after a later-stamped commit, not one"));
    }
    if count_of(&held[1].counters, STEPPED_OUT_OF_ORDER) != 0 {
        failures.push(format!("{at}: B, which stepped first, was counted as stepping out of stamp order"));
    }
    let beside = count_of(&held[0].counters, BESIDE_ANOTHER);
    if beside != 0 {
        failures.push(format!("{at}: A, which began alone, counted {beside} commit(s) begun beside another"));
    }
    let beside = count_of(&held[1].counters, BESIDE_ANOTHER);
    if beside != 1 {
        failures.push(format!("{at}: B, begun once while A was held, counted {beside} commit(s) begun beside another"));
    }
    if engram_graph::counters::COMMITS_STEPPED_OUT_OF_STAMP_ORDER.load(Relaxed) <= before {
        failures.push(format!("{at}: the exported count of steps out of stamp order did not rise"));
    }
    if engram_graph::counters::COMMITS_PUBLISHED_BESIDE_ANOTHER.load(Relaxed) <= beside_before {
        failures.push(format!("{at}: the exported count of commits begun beside another did not rise"));
    }
    eprintln!("{at}: stamps {:?}; A counted {stepped}", held.iter().map(|h| h.ts).collect::<Vec<_>>());
    failures
}

fn on(path: Path) {
    let failures: Vec<String> = [true, false].into_iter().flat_map(|restamp| counted_on(path, restamp)).collect();
    assert!(failures.is_empty(), "{path:?}: {} failure(s):\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn a_transaction_that_steps_after_a_later_stamped_commit_is_counted() {
    on(Path::Transaction);
}

#[test]
fn an_autocommit_statement_that_steps_after_a_later_stamped_commit_is_counted() {
    on(Path::Autocommit);
}

#[test]
fn a_batch_of_call_in_transactions_that_steps_after_a_later_stamped_commit_is_counted() {
    on(Path::CallInTransactions);
}

#[test]
fn a_replica_apply_that_steps_after_a_later_stamped_commit_is_counted() {
    on(Path::ReplicaApply);
}

#[test]
fn a_direct_write_that_steps_after_a_later_stamped_commit_is_counted() {
    on(Path::DirectWrite);
}

#[test]
fn a_direct_row_write_published_after_a_later_stamped_commit_is_counted() {
    on(Path::DirectRowWrite);
}

#[test]
fn a_direct_row_delete_published_after_a_later_stamped_commit_is_counted() {
    on(Path::DirectRowDelete);
}
