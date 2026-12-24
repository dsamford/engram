#![allow(clippy::disallowed_methods)]
//! The change feed tells a session nothing of a column it may not read (the
//! rev 275 review's minors 5 and 14). A change was detected by comparing the
//! raw records, and the property withheld from the session dropped only
//! later: a write to an encrypted property alone was an event to a session
//! without DECRYPT — `changed: []`, but its commit and its entity named. An
//! update that looks alike before and after to the session is now no event
//! to it, and a cursor still means one place to every session — under an id
//! of each session's own view of the graph (ledger L-1803).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

fn grants(decrypt: &[&str]) -> ColumnGrants {
    ColumnGrants { decrypt: decrypt.iter().map(|s| s.to_string()).collect(), search: Default::default() }
}

#[test]
fn a_write_to_a_withheld_property_alone_is_no_event_to_the_session() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("columns");
    let (none, all) = (grants(&[]), grants(&["secret"]));
    let run = |gr: &ColumnGrants, q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        g.with_columns(gr, || run_query(&g, &stmt, BTreeMap::new())).expect("keys").0.unwrap_or_else(|e| panic!("{q}: {e}"))
    };
    run(&none, "CREATE (:P {name: 'a', secret: 1})");
    let from = g.cdc_current().expect("current");
    run(&none, "MATCH (p:P) SET p.secret = 2");
    run(&none, "MATCH (p:P) SET p.name = 'b'");
    let feed = |gr: &ColumnGrants| g.with_columns(gr, || g.cdc_query(&from, &[], false, 100)).expect("keys").0.expect("query");
    let (blind, sighted) = (feed(&none), feed(&all));
    assert_eq!(sighted.len(), 2, "a DECRYPT holder sees both writes");
    assert_eq!(blind.len(), 1, "the write to the withheld property alone was an event: {blind:?}");
    let changed = |e: &engram_graph::ChangeEvent| match &e.event {
        Value::Map(m) => m.get("changed").cloned(),
        other => panic!("{other:?}"),
    };
    assert_eq!(changed(&blind[0]), Some(Value::List(vec![Value::Str("name".into())].into())));
    // The visible change sits at one position for both sessions: each is
    // handed an id of its own view, and either id resumes where the other
    // does, for either session.
    assert_ne!(blind[0].id, sighted[1].id, "two views of the graph were handed one id");
    for gr in [&none, &all] {
        let from = |id: &str| g.with_columns(gr, || g.cdc_query(id, &[], false, 100)).expect("keys").0.expect("query");
        assert_eq!(from(&blind[0].id), from(&sighted[1].id), "a cursor means one place to every session");
    }
}

/// Within a commit that also changes what the session sees, a hidden change
/// leaves no gap in the events' numbering (the review of #28): `seq` counts
/// what the session sees, so a missing number would otherwise say a withheld
/// property changed there, between two visible entities.
#[test]
fn a_hidden_change_leaves_no_gap_in_a_commits_numbering() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("columns");
    let (none, all) = (grants(&[]), grants(&["secret"]));
    let run = |gr: &ColumnGrants, q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        g.with_columns(gr, || run_query(&g, &stmt, BTreeMap::new())).expect("keys").0.unwrap_or_else(|e| panic!("{q}: {e}"))
    };
    run(&none, "CREATE (:P {name: 'a'}), (:P {name: 'b', secret: 1}), (:P {name: 'c'})");
    let from = g.cdc_current().expect("current");
    // One commit: a visible change, a hidden one, a visible one, in key order.
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        run(&none, "MATCH (a:P {name: 'a'}) SET a.n = 1");
        run(&none, "MATCH (b:P {name: 'b'}) SET b.secret = 2");
        run(&none, "MATCH (c:P {name: 'c'}) SET c.n = 1");
    });
    g.commit_owned(txn).expect("commit");
    let feed = |gr: &ColumnGrants| g.with_columns(gr, || g.cdc_query(&from, &[], false, 100)).expect("keys").0.expect("query");
    let seqs = |es: &[engram_graph::ChangeEvent]| es.iter().map(|e| e.seq).collect::<Vec<_>>();
    let (blind, sighted) = (feed(&none), feed(&all));
    assert_eq!(seqs(&sighted), vec![0, 1, 2], "a DECRYPT holder sees three changes");
    assert_eq!(seqs(&blind), vec![0, 1], "a gap in the numbering told of the hidden change");
    // Each view is handed ids of its own, and a cursor still means one place
    // to every session: either session resumed from either view's id of one
    // change is handed the same changes after it.
    for (b, s) in [(&blind[0], &sighted[0]), (&blind[1], &sighted[2])] {
        assert_ne!(b.id, s.id, "two views of the graph were handed one id");
        for gr in [&none, &all] {
            let from = |id: &str| g.with_columns(gr, || g.cdc_query(id, &[], false, 100)).expect("keys").0.expect("query");
            assert_eq!(from(&b.id), from(&s.id), "a cursor means one place to every session");
        }
    }
}

/// Once a release of the log took the graph's last commit, a position inside
/// it is refused, as one whose changes after it the log no longer holds
/// (ledger L-1803), and the position after the last change of it a session
/// saw is answered to a session of the same view. Which change is a session's
/// last is its own: a change it cannot see after it does not make its
/// position one the release refuses, or the refusal would tell it a withheld
/// property changed there. A DECRYPT holder, which saw that change, has its
/// position before it refused.
#[test]
fn a_release_of_the_last_commit_tells_a_session_nothing_of_a_change_it_cannot_see() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("columns");
    let (none, all) = (grants(&[]), grants(&["secret"]));
    let run = |gr: &ColumnGrants, q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        g.with_columns(gr, || run_query(&g, &stmt, BTreeMap::new())).expect("keys").0.unwrap_or_else(|e| panic!("{q}: {e}"))
    };
    run(&none, "CREATE (:P {name: 'a', n: 0}), (:P {name: 'b', secret: 1}), (:P {name: 'c', n: 0})");
    // Two commits of a visible change: in the first a change to the withheld
    // property follows it in key order, in the second nothing does. To a
    // session without DECRYPT the two are alike: one change it sees, and the
    // commit's last.
    let commit = |second: &str| {
        let txn = g.open_txn();
        let (txn, ()) = g.with_txn(txn, || {
            run(&none, "MATCH (a:P {name: 'a'}) SET a.n = a.n + 1");
            run(&none, second);
        });
        g.commit_owned(txn).expect("commit");
    };
    let feed = |gr: &ColumnGrants, from: &str| g.with_columns(gr, || g.cdc_query(from, &[], false, 100)).expect("keys").0;
    let mut refused = Vec::new();
    for (what, second) in [("a hidden change", "MATCH (b:P {name: 'b'}) SET b.secret = 2"), ("none", "MATCH (c:P) WHERE c.name = 'z' SET c.n = 1")] {
        let from = g.cdc_current().expect("current");
        commit(second);
        let (blind, sighted) = (feed(&none, &from).expect("query"), feed(&all, &from).expect("query"));
        assert_eq!(blind.len(), 1, "the fixture, {what} after it: the session without DECRYPT sees one change");
        store.truncate_log_below(store.log_len());
        // The session's own last position, after a release of the commit.
        refused.push(feed(&none, &blind[0].id).is_err());
        if what == "a hidden change" {
            assert_eq!(sighted.len(), 2, "the fixture: a DECRYPT holder sees both changes");
            match feed(&all, &sighted[0].id) {
                Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
                Ok(got) => panic!(
                    "a DECRYPT holder's position before a change it sees, inside the released last commit, was \
                     answered short: {got:?}"
                ),
            }
            assert!(feed(&all, &sighted[1].id).is_ok(), "the DECRYPT holder's last position was refused");
        }
    }
    assert_eq!(
        refused,
        vec![false, false],
        "a release of the last commit refused the position after the last change a session saw, by whether a \
         change it cannot see came after it"
    );
}

// ─── An id's view (ledger L-1803) ─────────────────────────────────────────

/// A graph over a store sealed at rest, `secret` encrypted on it, and three
/// people: `a` and `c` with a visible `n`, `b` with a `secret` — and the
/// store, to release its log.
fn people_with_a_secret() -> (Store, Graph) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("columns");
    commit_as(&g, &grants(&[]), &["CREATE (:P {name: 'a', n: 0}), (:P {name: 'b', secret: 1}), (:P {name: 'c', n: 0})"]);
    (store, g)
}

/// What each event names: its operation and its element.
fn ops(events: &[engram_graph::ChangeEvent]) -> Vec<String> {
    events
        .iter()
        .map(|e| match &e.event {
            Value::Map(m) => format!("{:?} {:?}", m.get("operation"), m.get("elementId")),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// A write to a property withheld from a session, alone, is no change to it
/// — the review of #28 closed that for updates. But the feed reads an
/// update's before-image from the store once the log no longer holds the
/// record that wrote it, and a compaction at or past the write retired that
/// version: the write then read as a creation, which the invisible-update
/// check never looked at, and a session without DECRYPT was handed an event
/// naming the entity and the commit of a write to `secret` (ledger L-1864).
/// A consumer behind a `--cdc-retain` trim meets it in normal operation. A
/// compaction now keeps every version a record the log holds superseded, so
/// a log released before the compaction keeps the before-image exact; and a
/// read whose before-image a compaction may have taken before the release
/// is refused to a session that withholds a property, never answered with
/// the creation.
#[test]
fn a_write_to_a_withheld_property_alone_whose_before_image_a_compaction_took_is_never_a_creation() {
    for released_first in [true, false] {
        let what = if released_first { "the log released, then compacted" } else { "compacted, then the log released" };
        let (store, g) = people_with_a_secret();
        let (none, all) = (grants(&[]), grants(&["secret"]));
        let from = g.cdc_current().expect("current");
        let commit_starts = store.log_len();
        // A write to `secret` alone: no change to a session without DECRYPT.
        commit_as(&g, &none, &["MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
        assert!(feed_as(&g, &none, &from).expect("query").is_empty(), "{what}: the fixture: no change to the blind session");
        // `b`'s creation released from the log, and its version, which the
        // write superseded, given to a compaction.
        if released_first {
            store.truncate_log_below(commit_starts);
        }
        store.seal();
        store.compact_all();
        if !released_first {
            store.truncate_log_below(commit_starts);
        }
        assert!(store.log_earliest() > 0, "{what}: the fixture: the release took nothing");
        match feed_as(&g, &none, &from) {
            Err(e) => {
                assert!(!released_first, "{what}: a before-image the compaction kept was refused: {e}");
                assert!(e.to_string().contains("before the earliest change still held"), "{what}: {e}");
            }
            Ok(blind) => assert!(
                blind.is_empty(),
                "{what}: a session without DECRYPT was handed an event of a write to `secret` alone, its before-image \
                 lost: {:?}",
                ops(&blind)
            ),
        }
        // A DECRYPT holder sees the write: as the update it was where the
        // before-image was kept.
        let sighted = feed_as(&g, &all, &from).expect("a DECRYPT holder's read");
        assert_eq!(sighted.len(), 1, "{what}: a DECRYPT holder sees the write to `secret`");
        if released_first {
            assert_eq!(changed_names(&sighted[0]), ["secret"], "{what}: the kept before-image was not read");
        }
    }
}

/// A compaction before the log's first release retires against its full
/// watermark, and a release after it leaves a session that withholds a
/// property refused at every position below that watermark (above) —
/// `db.cdc.earliest()` among them, which is just before the first change the
/// log still holds: such a consumer got past only by starting again from
/// `db.cdc.current()`, past every change after the watermark too (ledger
/// L-1922). Its `db.cdc.earliest()` is now before the graph's first change
/// committed after what the compaction may have taken, from where every
/// change it sees is answered; a DECRYPT holder's is where it was.
#[test]
fn a_withheld_views_earliest_after_a_compaction_before_the_logs_first_release_is_answered() {
    let (store, g) = people_with_a_secret();
    let (none, all) = (grants(&[]), grants(&["secret"]));
    let commit_starts = store.log_len();
    // A write to `secret` alone, compacted before the log's first release,
    // and the log released below it.
    commit_as(&g, &none, &["MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    store.seal();
    store.compact_all();
    store.truncate_log_below(commit_starts);
    assert!(store.log_earliest() > 0, "the fixture: the release took nothing");
    // A change the session sees, after the compaction.
    commit_as(&g, &none, &["MATCH (c:P {name: 'c'}) SET c.n = 1"]);
    let earliest_of = |gr: &ColumnGrants| g.with_columns(gr, || g.cdc_earliest()).expect("keys").0.expect("earliest");
    let blind = feed_as(&g, &none, &earliest_of(&none)).unwrap_or_else(|e| {
        panic!(
            "a session without DECRYPT was refused a read from db.cdc.earliest() after a compaction before the log's \
             first release, with no way past it but db.cdc.current(): {e}"
        )
    });
    assert_eq!(blind.len(), 1, "the session without DECRYPT is not answered the change after the compaction: {:?}", ops(&blind));
    assert_eq!(changed_names(&blind[0]), ["n"], "the change after the compaction was not the update to `n`");
    // A DECRYPT holder withholds nothing: its earliest is where it was, and
    // it is answered the write to `secret` too.
    let sighted = feed_as(&g, &all, &earliest_of(&all)).expect("a DECRYPT holder's read from its earliest");
    assert_eq!(sighted.len(), 2, "a DECRYPT holder's earliest moved: {:?}", ops(&sighted));
}

/// THE EARLIEST POSITION ABOVE IS FOUND, NOT WALKED TO (ledger L-1922's
/// re-review). A walk from the log's first record copied every chunk of
/// it under the latch every commit takes, past each change at or below
/// what the compaction may have retired — most of the window a log
/// released after its first compaction holds, on every call. Here three
/// chunks of the graph's changes lie below that line, and the read of
/// `db.cdc.earliest()` copies at most one chunk.
#[test]
fn a_withheld_views_earliest_past_a_compaction_reads_no_more_than_a_chunk_of_the_log() {
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let commit_starts = store.log_len();
    commit_as(&g, &none, &[&format!("UNWIND range(1, {}) AS i CREATE (:Q {{i: i}})", 3 * 4_096)]);
    commit_as(&g, &none, &["MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    store.seal();
    store.compact_all();
    store.truncate_log_below(commit_starts);
    assert!(store.log_earliest() > 0, "the fixture: the release took nothing");
    commit_as(&g, &none, &["MATCH (c:P {name: 'c'}) SET c.n = 1"]);
    let (earliest, read) = engram_observe::with_trace(|| g.with_columns(&none, || g.cdc_earliest()).expect("keys").0);
    let read = read.counters().get("graph.cdc log entries read for the earliest position").copied().unwrap_or(0);
    let earliest = earliest.expect("earliest");
    let blind = feed_as(&g, &none, &earliest).expect("a read from db.cdc.earliest()");
    assert_eq!(blind.len(), 1, "the session without DECRYPT is not answered the change after the compaction: {:?}", ops(&blind));
    assert!(
        read <= 4_096,
        "db.cdc.earliest() read {read} of the log's entries, walking past what the compaction may have retired"
    );
}

/// The refusal above is for a before-image the log cannot give. A log never
/// released and never purged (`--keep-full-log`) holds every write, and a
/// compaction there retires against its full watermark; but the feed reads
/// back at most [`engram_graph::CDC_PRIOR_SCAN`] of the graph's entries from
/// a query's start, and an update to a key last written further back read
/// its before-image from the store. Compacted, that read was refused to a
/// session without DECRYPT, and `db.cdc.earliest()` — `eg:0` on such a log —
/// gave it no way past: every read that began after the key's previous write
/// met the same refusal, while the log held the before-image all along. It
/// is read from the log, past the scan's bound.
#[test]
fn a_withheld_views_read_of_a_log_kept_whole_takes_a_before_image_past_the_scans_bound_from_the_log() {
    let (store, g) = people_with_a_secret();
    let (none, all) = (grants(&[]), grants(&["secret"]));
    // More of the graph's entries than a query reads back from its start.
    let before_bulk = store.log_len();
    commit_as(&g, &none, &[&format!("UNWIND range(1, {}) AS i CREATE (:Q {{i: i}})", engram_graph::CDC_PRIOR_SCAN)]);
    assert!(
        store.log_len() - before_bulk > engram_graph::CDC_PRIOR_SCAN as u64,
        "the premise: more of the graph's entries than a query reads back"
    );
    // A query reads its position's commit from its start: one after the bulk.
    commit_as(&g, &none, &["MATCH (c:P {name: 'c'}) SET c.n = 1"]);
    let from = g.cdc_current().expect("current");
    // A write to `secret` alone, whose before-image — `b`'s creation — the
    // scan back from `from` does not reach; then a compaction retires it.
    commit_as(&g, &none, &["MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    store.seal();
    store.compact_all();
    assert_eq!(store.log_earliest(), 0, "the premise: the log was never released");
    let blind = feed_as(&g, &none, &from).unwrap_or_else(|e| {
        panic!(
            "a session without DECRYPT was refused a read whose before-image the log, never released, still holds: \
             {e}"
        )
    });
    assert!(
        blind.is_empty(),
        "a session without DECRYPT was handed an event of a write to `secret` alone: {:?}",
        ops(&blind)
    );
    let sighted = feed_as(&g, &all, &from).expect("a DECRYPT holder's read");
    assert_eq!(sighted.len(), 1, "a DECRYPT holder sees the write to `secret`");
}

/// The graph's entries a query read back past the scan's bound, in `f`.
fn read_past_the_bound<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let (out, trace) = engram_observe::with_trace(f);
    let read = trace
        .counters()
        .get("graph.cdc log entries read before the position past the scan's bound, for a withheld view")
        .copied()
        .unwrap_or(0);
    (out, read)
}

/// The read past the scan's bound on a log kept whole had no bound of its
/// own: a creation, whose key was never written before, read the graph's log
/// back to its start, once a query, holding an entry for every key it met —
/// so a consumer catching up paid a read of the graph's whole history on
/// each page, and memory counted against no budget (ledger L-1864's
/// re-review). It reads at most [`engram_graph::CDC_WHOLE_LOG_SCAN`] of the
/// graph's entries a query, in one pass for every key of a chunk of the walk
/// that needs it, and past that refuses the read as one below the window,
/// never answering it with a creation. Here the bound is held to one chunk.
///
/// That pass is what a graph with no room in its share of the derived-index
/// bytes for its index of its log reads (ledger L-1923): the graph here has
/// none, as one past its share has.
#[test]
fn a_withheld_views_read_past_the_scans_bound_of_a_log_kept_whole_is_bounded_and_refused_past_it() {
    const BOUND: usize = 4_096;
    let (store, g) = people_with_a_secret();
    g.set_derived_index_budget(1);
    let (none, all) = (grants(&[]), grants(&["secret"]));
    // More of the graph's entries than a query reads back from its start and
    // then past its bound.
    let bulk = engram_graph::CDC_PRIOR_SCAN + 3 * BOUND;
    commit_as(&g, &none, &[&format!("UNWIND range(1, {bulk}) AS i CREATE (:Q {{i: i}})")]);
    commit_as(&g, &none, &["MATCH (c:P {name: 'c'}) SET c.n = 1"]);
    let from = g.cdc_current().expect("current");
    let below = store.log_len();
    // Two creations, whose keys were never written before, and a write to
    // `secret` alone, whose before-image is `b`'s creation, before the bulk;
    // then a compaction retires that version.
    commit_as(&g, &none, &["CREATE (:P {name: 'd', n: 0}), (:P {name: 'e', n: 0})", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    store.seal();
    store.compact_all();
    assert_eq!(store.log_earliest(), 0, "the premise: the log was never released");
    // Within the bound: answered, the creations alone, and the history below
    // read past the bound at most once for the chunk's keys.
    let (blind, read) = read_past_the_bound(|| feed_as(&g, &none, &from));
    let blind = blind.expect("a read within the bound");
    assert_eq!(blind.len(), 2, "the session without DECRYPT sees the two creations and not the write to `secret`: {:?}", ops(&blind));
    assert!(
        read <= below - engram_graph::CDC_PRIOR_SCAN as u64 + 4_096,
        "one chunk's keys sent more than one pass past the bound: {read} entries, of {below} below the position"
    );
    // Held to one chunk past the bound: refused, never answered.
    engram_graph::set_cdc_whole_log_scan_for_test(Some(BOUND));
    let (held, read) = read_past_the_bound(|| feed_as(&g, &none, &from));
    engram_graph::set_cdc_whole_log_scan_for_test(None);
    assert!(read <= BOUND as u64, "a query read {read} entries past the scan's bound, held to {BOUND}");
    match held {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "refused as another failure: {e}"),
        Ok(got) => panic!(
            "a read whose before-images lie further back than its bound was answered, having read {read} entries past \
             it: {:?}",
            ops(&got)
        ),
    }
    // A DECRYPT holder withholds nothing, reads no further back, and sees
    // all three changes.
    assert_eq!(feed_as(&g, &all, &from).expect("a DECRYPT holder's read").len(), 3);
}

/// The graph's entries read into its index of its log, in `f`.
fn read_into_the_index<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let (out, trace) = engram_observe::with_trace(f);
    let read = trace
        .counters()
        .get("graph.cdc log entries read into the graph's index of its log")
        .copied()
        .unwrap_or(0);
    (out, read)
}

/// A CONSUMER THAT WITHHOLDS A PROPERTY STAYS LIVE PAST THE BUDGET of a log
/// kept whole (ledger L-1923). A read past the scan's bound looked for each
/// before-image a compaction took in a pass down the graph's log, a
/// creation's to the log's start, on every page: past the pass's budget,
/// about a million of the graph's entries a query, the read was refused at
/// every position, and `db.cdc.earliest()` (`eg:0`) was no way past it. The
/// graph reads its log once into an index by key and answers each such
/// before-image from it; the next page reads only what the log gained
/// since. Here the budget is held to one chunk, as in the test above, which
/// a graph whose share has no room for the index still meets.
#[test]
fn a_withheld_views_read_past_the_budget_of_a_log_kept_whole_is_answered_from_the_graphs_index_of_its_log() {
    const BOUND: usize = 4_096;
    let (store, g) = people_with_a_secret();
    let (none, all) = (grants(&[]), grants(&["secret"]));
    let bulk = engram_graph::CDC_PRIOR_SCAN + 3 * BOUND;
    commit_as(&g, &none, &[&format!("UNWIND range(1, {bulk}) AS i CREATE (:Q {{i: i}})")]);
    commit_as(&g, &none, &["MATCH (c:P {name: 'c'}) SET c.n = 1"]);
    let from = g.cdc_current().expect("current");
    let below = store.log_len();
    // Two creations and a write to `secret` alone, whose before-image is
    // `b`'s creation, before the bulk; then a compaction retires that version.
    commit_as(&g, &none, &["CREATE (:P {name: 'd', n: 0}), (:P {name: 'e', n: 0})", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    store.seal();
    store.compact_all();
    assert_eq!(store.log_earliest(), 0, "the premise: the log was never released");
    engram_graph::set_cdc_whole_log_scan_for_test(Some(BOUND));
    let (first, indexed) = read_into_the_index(|| feed_as(&g, &none, &from));
    let first = first.unwrap_or_else(|e| {
        engram_graph::set_cdc_whole_log_scan_for_test(None);
        panic!(
            "a session without DECRYPT was refused a read past the budget of a log kept whole, which holds every \
             before-image it needs: {e}"
        )
    });
    assert_eq!(first.len(), 2, "the session without DECRYPT sees the two creations and not the write to `secret`: {:?}", ops(&first));
    assert!(
        indexed <= below,
        "the index read {indexed} entries, more than the {below} of the log below the position"
    );
    // The next page: another creation, and another write to `secret` alone,
    // compacted. The index reads what the log gained since its last read.
    let next = first.last().expect("an event").id.clone();
    commit_as(&g, &none, &["CREATE (:P {name: 'f', n: 0})", "MATCH (b:P {name: 'b'}) SET b.secret = 3"]);
    store.seal();
    store.compact_all();
    let (second, read) = read_into_the_index(|| feed_as(&g, &none, &next));
    engram_graph::set_cdc_whole_log_scan_for_test(None);
    let second = second.unwrap_or_else(|e| panic!("the next page was refused: {e}"));
    assert_eq!(second.len(), 1, "the next page is the creation of `f` alone: {:?}", ops(&second));
    assert!(
        read <= store.log_len() - below,
        "the next page read {read} entries into the index: the graph's log again, not what it gained since"
    );
    // A DECRYPT holder sees all five changes.
    assert_eq!(feed_as(&g, &all, &from).expect("a DECRYPT holder's read").len(), 5);
}

/// The graph's index of its log is HELD FOR SPEED, and given back as its
/// undeclared indexes are (ledger L-1923): the server's memory reclaim takes
/// it at the undeclared indexes' rung, its bytes counted there, and the next
/// read that needs it reads the log into it again, answered as before.
#[test]
fn the_graphs_index_of_its_log_is_given_back_under_memory_pressure_and_read_again() {
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let bulk = engram_graph::CDC_PRIOR_SCAN + 4_096;
    commit_as(&g, &none, &[&format!("UNWIND range(1, {bulk}) AS i CREATE (:Q {{i: i}})")]);
    commit_as(&g, &none, &["MATCH (c:P {name: 'c'}) SET c.n = 1"]);
    let from = g.cdc_current().expect("current");
    commit_as(&g, &none, &["CREATE (:P {name: 'd', n: 0})", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    store.seal();
    store.compact_all();
    let (first, indexed) = read_into_the_index(|| feed_as(&g, &none, &from));
    assert_eq!(first.expect("the read").len(), 1, "the creation of `d` alone");
    assert!(indexed > 0, "the premise: the read built the graph's index of its log");
    let held = g.reclaimable().undeclared_index;
    assert!(held > 0, "the graph's index of its log is under no rung of the reclaim");
    let freed = g.reclaim(engram_graph::ReclaimRung::UndeclaredIndexes, u64::MAX);
    assert!(freed.alone >= held, "the reclaim freed {} of the {held} bytes its rung held", freed.alone);
    assert_eq!(g.reclaimable().undeclared_index, 0, "the index was not let go of");
    let (again, read) = read_into_the_index(|| feed_as(&g, &none, &from));
    assert_eq!(again.expect("the read after the reclaim").len(), 1, "answered otherwise after the reclaim");
    assert_eq!(read, indexed, "the next read did not read the log into the index again");
}

/// `people_with_a_secret`'s graph behind a history of `bulk` nodes, more of
/// the graph's log than a query reads back from its start, then a position,
/// the creation of `d` and a write to `secret` alone, and a compaction that
/// retired the write's before-image, `b`'s creation: the position. A session
/// without DECRYPT is answered the creation of `d` alone from it.
fn a_history_a_compaction_passed(store: &Store, g: &Graph, bulk: usize) -> String {
    let none = grants(&[]);
    commit_as(g, &none, &[&format!("UNWIND range(1, {bulk}) AS i CREATE (:Q {{i: i}})")]);
    commit_as(g, &none, &["MATCH (c:P {name: 'c'}) SET c.n = 1"]);
    let from = g.cdc_current().expect("current");
    commit_as(g, &none, &["CREATE (:P {name: 'd', n: 0})", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    store.seal();
    store.compact_all();
    assert_eq!(store.log_earliest(), 0, "the premise: the log was never released");
    from
}

/// What `f` counted of `name`.
fn counting<T>(name: &str, f: impl FnOnce() -> T) -> (T, u64) {
    let (out, trace) = engram_observe::with_trace(f);
    let n = trace.counters().get(name).copied().unwrap_or(0);
    (out, n)
}

/// The graph's index of its log is GIVEN BACK FOR A BUILD WITHIN ITS SHARE
/// that needs the room, as its undeclared indexes are (ledger L-1923's
/// re-review): a seek's index over `:Q(i)` does not fit beside it in a share
/// that holds it and little more, and is built once the index is let go of.
#[test]
fn the_graphs_index_of_its_log_is_let_go_of_for_a_build_within_its_share_that_needs_the_room() {
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 4_096);
    let (first, indexed) = read_into_the_index(|| feed_as(&g, &none, &from));
    assert_eq!(first.expect("the read").len(), 1, "the creation of `d` alone");
    assert!(indexed > 0, "the premise: the read built the graph's index of its log");
    let held = g.memory_report().range_index_bytes as u64;
    assert!(held > 0, "the premise: the graph's index of its log is counted with its indexes");
    // A share that holds the index and 64 KiB more.
    g.set_derived_index_budget(held as usize + (64 << 10));
    assert_eq!(g.memory_report().range_index_bytes as u64, held, "the premise: the share took nothing back");
    let (seek, let_go) = counting("graph.cdc index of the log let go of for room", || {
        g.index_probe_eq_scoped("i", &Value::Int(3), None, Some("Q")).expect("a seek")
    });
    assert_eq!(let_go, 1, "the graph's index of its log was not let go of for the seek's build");
    assert_eq!(seek.map(|ids| ids.len()), Some(1), "the seek's build within the share was declined");
    assert_eq!(g.memory_report().range_indexes, 1, "the seek's index was not kept");
    assert!(
        (g.memory_report().range_index_bytes as u64) <= held + (64 << 10),
        "the graph holds {} bytes of indexes past its share of {}",
        g.memory_report().range_index_bytes,
        held + (64 << 10)
    );
}

/// The graph's index of its log is LET GO OF ONCE THE LOG IS RELEASED (ledger
/// L-1923's re-review). Every log is whole until its first release, so a
/// consumer that withholds a property builds the index on a log not kept by
/// `--keep-full-log` as well; and a read asks for the index only while the
/// log is whole, so after the release none let go of it: it was held,
/// counted against the graph's share, until memory pressure took it. A
/// release frees it where the graph next counts what its indexes hold, or
/// at the next feed read.
#[test]
fn the_graphs_index_of_its_log_is_let_go_of_once_the_log_is_released() {
    for counted_at in ["the memory line", "the next feed read"] {
        let (store, g) = people_with_a_secret();
        let none = grants(&[]);
        let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 4_096);
        // What the graph's indexes hold before the read: the pattern seeks'.
        let (bytes_before, held_before) = (g.memory_report().range_index_bytes, g.reclaimable().undeclared_index);
        let (first, indexed) = read_into_the_index(|| feed_as(&g, &none, &from));
        assert_eq!(first.expect("the read").len(), 1, "{counted_at}: the creation of `d` alone");
        assert!(indexed > 0, "{counted_at}: the premise: the read built the graph's index of its log");
        assert!(g.reclaimable().undeclared_index > held_before, "{counted_at}: the premise: the index is held");
        store.truncate_log_below(store.log_len() / 2);
        assert!(store.log_earliest() > 0, "{counted_at}: the fixture: the release took nothing");
        let ((), let_go) =
            counting("graph.cdc index of the log let go of: the log is no longer kept whole as it was read", || {
                match counted_at {
                    "the memory line" => {
                        let _ = g.memory_report();
                    }
                    _ => {
                        let _ = feed_as(&g, &none, &g.cdc_current().expect("current"));
                    }
                }
            });
        assert_eq!(let_go, 1, "{counted_at}: the index the log no longer supports was not let go of");
        assert_eq!(
            g.memory_report().range_index_bytes,
            bytes_before,
            "{counted_at}: the index's bytes are still counted"
        );
        assert_eq!(g.reclaimable().undeclared_index, held_before, "{counted_at}: the index is still held");
    }
}

/// A CATCH-UP THE SHARE STOPS PART WAY gives back what it held (ledger
/// L-1923's re-review): a share that admits a few of its steps and then
/// declines lets the index go, what the graph's indexes hold returns to
/// what it was, and the read takes the bounded pass, answered within it.
#[test]
fn a_catch_up_its_share_declines_part_way_gives_back_what_it_held_and_takes_the_pass() {
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 4 * 4_096);
    // What the graph's indexes hold before the read: the pattern seeks'.
    let (before, held_before) = (g.memory_report().range_index_bytes, g.reclaimable().undeclared_index);
    // A position for each of the graph's log entries, the least the index
    // would hold — below it the read reads nothing into the index
    // (`a_share_too_small_for_the_positions_of_the_graphs_writes_reads_nothing_into_its_index_of_its_log`)
    // — and about two steps more: each adds some 4,096 writes and keys.
    g.set_derived_index_budget(before + store.log_len() as usize * 16 + (1 << 20));
    let (read, trace) = engram_observe::with_trace(|| feed_as(&g, &none, &from));
    let c = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    let read = read.expect("a read the pass answers within its budget");
    assert_eq!(read.len(), 1, "the creation of `d` alone: {:?}", ops(&read));
    assert!(
        c("graph.cdc log entries read into the graph's index of its log") > 4_096,
        "the fixture: the share declined the catch-up at its first step"
    );
    assert_eq!(
        c("graph.cdc index of the log not kept: it did not fit its graph's share or the memory ceiling"),
        1,
        "the share did not decline the catch-up part way"
    );
    assert!(c("graph.cdc passes past the scan's bound, for a withheld view") > 0, "the read did not take the pass");
    assert_eq!(
        g.memory_report().range_index_bytes,
        before,
        "the steps the share admitted before it declined are still counted"
    );
    assert_eq!(g.reclaimable().undeclared_index, held_before, "the part-read index is still held");
}

/// A SHARE LOWERED BELOW WHAT THE GRAPH HOLDS lets go of its index of its
/// log, as it lets go of its undeclared indexes (ledger L-1923's re-review):
/// it is given back with them, and read again by the next read that needs
/// it, if it fits.
#[test]
fn a_share_lowered_below_the_graphs_index_of_its_log_lets_it_go() {
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 4_096);
    let (first, indexed) = read_into_the_index(|| feed_as(&g, &none, &from));
    assert_eq!(first.expect("the read").len(), 1, "the creation of `d` alone");
    assert!(indexed > 0, "the premise: the read built the graph's index of its log");
    let held = g.memory_report().range_index_bytes;
    assert!(held > 0, "the premise: the index is counted");
    let ((), let_go) = counting("graph.cdc index of the log let go of by a lowered derived-index share", || {
        g.set_derived_index_budget(held / 2);
    });
    assert_eq!(let_go, 1, "a share lowered below the graph's index of its log kept it");
    assert!(g.memory_report().range_index_bytes <= held / 2, "the index's bytes are still counted");
}

/// A SHARE STEP DOES NOT WAIT ON THE STORE'S LOG LATCH (ledger L-2032). A
/// graph holding the change feed's index of its log counts it wherever it
/// counts what its indexes hold, and that count asked whether the log was
/// still whole through the log latch: a share lowered under the lock every
/// session's LOGON takes, and the graph's memory line, waited on a history
/// purge's install, which holds the latch through its swap. Here another
/// thread holds the latch, as an install does, while the share is lowered
/// and the memory line read: both are answered while it is held.
#[test]
fn a_share_lowered_while_another_holds_the_log_latch_is_answered_without_waiting_for_it() {
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 4_096);
    let (first, indexed) = read_into_the_index(|| feed_as(&g, &none, &from));
    assert_eq!(first.expect("the read").len(), 1, "the creation of `d` alone");
    assert!(indexed > 0, "the premise: the read built the graph's index of its log");
    let held = g.memory_report().range_index_bytes;
    assert!(held > 0, "the premise: the index is counted");
    // A share well above what the indexes hold, lowered to one still above
    // it: the lowered share counts them, and keeps the index.
    g.set_derived_index_budget(held.saturating_mul(16));
    let (latched, release) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
    let (said, answered) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        let st = &store;
        s.spawn(move || {
            st.with_log_latch_held_for_test(|| {
                latched.0.send(()).expect("say the latch is held");
                let _ = release.1.recv_timeout(std::time::Duration::from_secs(60));
            });
        });
        latched.1.recv().expect("the latch held");
        let gr = &g;
        s.spawn(move || {
            gr.set_derived_index_budget(held.saturating_mul(4));
            let _ = said.send(gr.memory_report().range_index_bytes);
        });
        let counted = answered.recv_timeout(std::time::Duration::from_secs(10));
        release.0.send(()).expect("let the latch go");
        assert_eq!(
            counted,
            Ok(held),
            "a lowered share, or the memory line, waited on another thread's hold of the store's log latch"
        );
    });
}

/// A POINT-IN-TIME VIEW CATCHES UP ITS GRAPH'S INDEX of its log (ledger
/// L-1923's re-review). A feed read under `BEGIN {engram.asOf}` reads its
/// graph's view, which took the bounded pass where the graph's own reads had
/// not read the index to its start, and was refused past the pass's budget.
/// The log is the store's whatever the view's point, so the view reads it
/// into its graph's index, held to the graph's share, and the graph's next
/// read reads nothing more into it. Here the budget is held to one chunk.
#[test]
fn a_point_in_time_views_feed_read_catches_up_its_graphs_index_of_its_log() {
    const BOUND: usize = 4_096;
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 3 * BOUND);
    let view = g.as_of(store.now_ts()).expect("a view");
    engram_graph::set_cdc_whole_log_scan_for_test(Some(BOUND));
    let (on_the_view, indexed) = read_into_the_index(|| feed_as(&view, &none, &from));
    let (on_the_graph, again) = read_into_the_index(|| feed_as(&g, &none, &from));
    engram_graph::set_cdc_whole_log_scan_for_test(None);
    let on_the_view = on_the_view.unwrap_or_else(|e| {
        panic!("a point-in-time view's read past the pass's budget of a log kept whole was refused: {e}")
    });
    assert_eq!(on_the_view.len(), 1, "the view's read is the creation of `d` alone: {:?}", ops(&on_the_view));
    assert!(indexed > 0, "the view's read read nothing into its graph's index of its log");
    assert_eq!(on_the_graph.expect("the graph's read").len(), 1, "the graph's read is the creation of `d` alone");
    assert_eq!(again, 0, "the graph's read read its log again, into an index the view had caught up");
    assert!(g.memory_report().range_index_bytes > 0, "the index the view caught up is not its graph's");
}

/// ONE READ CATCHING UP THE INDEX HOLDS ITS LOCK A STEP AT A TIME (ledger
/// L-1923's re-review). Held for the whole catch-up — the first read's reads
/// the graph's whole log — every other withholding read of the graph waited
/// on it, unable to see its cancellation or its timeout. Here a second read
/// runs while the first is between two steps of its catch-up: it is
/// answered, having caught the index up itself, and so is the first.
#[test]
fn a_second_feed_read_is_answered_while_a_first_catches_up_the_index() {
    let (store, g) = people_with_a_secret();
    let g = Arc::new(g);
    let none = grants(&[]);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 3 * 4_096);
    let (tx, rx) = std::sync::mpsc::channel();
    let answered_beside = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let (g, from, answered_beside) = (Arc::clone(&g), from.clone(), Arc::clone(&answered_beside));
        engram_graph::set_feed_keys_step_hook_for_test(Some(Box::new(move || {
            std::thread::spawn(move || {
                let _ = tx.send(feed_as(&g, &grants(&[]), &from).map(|events| events.len()));
            });
            if let Ok(second) = rx.recv_timeout(std::time::Duration::from_secs(30)) {
                assert_eq!(second.expect("the second read"), 1, "the second read is the creation of `d` alone");
                answered_beside.store(true, Ordering::SeqCst);
            }
        })));
    }
    let first = feed_as(&g, &none, &from);
    engram_graph::set_feed_keys_step_hook_for_test(None);
    assert_eq!(first.expect("the first read").len(), 1, "the first read is the creation of `d` alone");
    assert!(
        answered_beside.load(Ordering::SeqCst),
        "a second read of the graph's feed waited for a first read's whole catch-up of the index of its log"
    );
}

/// A CATCH-UP ITS SHARE DECLINED IS NOT READ AGAIN until room for the whole of
/// it has appeared, not a step's more, and lets go of no undeclared index for
/// an index it cannot keep (ledger L-1923's re-review). The decline let the
/// index go and nothing remembered it: the next chunk of the walk that
/// needed a before-image past the scan's bound, and every page after it,
/// read the graph's log into a new index from its start until the share
/// declined it again, each step making room by letting go of the graph's
/// undeclared indexes, for an index then thrown away, and only then took the
/// bounded pass. Here the share holds about half the index beside a seek's
/// index over `:Q(i)`: a read whose walk has two chunks of creations, each
/// needing a before-image past the bound, a second read from the same
/// position, and a third once the share has grown by a step's bytes.
#[test]
fn a_catch_up_its_share_declined_is_not_read_again_and_lets_go_of_no_undeclared_index() {
    const AFTER: usize = 5_000;
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 4 * 4_096);
    // After the position, more creations than a chunk of the walk reads.
    commit_as(&g, &none, &[&format!("UNWIND range(1, {AFTER}) AS i CREATE (:R {{i: i}})")]);
    store.seal();
    store.compact_all();
    let events = 1 + AFTER;
    // The whole index, read with no share set, and let go of again.
    let before = g.memory_report().range_index_bytes as u64;
    let (unshared, indexed) = read_into_the_index(|| feed_of(&g, &none, &from, 10_000));
    assert_eq!(unshared.expect("the read with no share").len(), events, "the creations after the position");
    let whole = (g.memory_report().range_index_bytes as u64).saturating_sub(before);
    assert!(indexed > 0 && whole > 0, "the premise: the read built the graph's index of its log");
    let _ = g.reclaim(engram_graph::ReclaimRung::UndeclaredIndexes, u64::MAX);
    // An undeclared seek's index over `:Q(i)`: more than a step of the
    // catch-up adds, less than half the index.
    let seek = g.index_probe_eq_scoped("i", &Value::Int(3), None, Some("Q")).expect("a seek");
    assert_eq!(seek.map(|ids| ids.len()), Some(1), "the seek's index was not built");
    let held = g.memory_report().range_index_bytes as u64;
    assert!(
        held > 4_096 * (16 + 128) && held < whole / 2,
        "the premise: the seek's index ({held} bytes) is more than a step of the catch-up adds and less than half \
         the index ({whole} bytes)"
    );
    g.set_derived_index_budget((held + whole / 2) as usize);
    let (first, trace) = engram_observe::with_trace(|| feed_of(&g, &none, &from, 10_000));
    let c = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(first.expect("the read the pass answers").len(), events, "answered otherwise at the share");
    assert!(
        c("graph.cdc passes past the scan's bound, for a withheld view") >= 2,
        "the fixture: the walk's two chunks did not each need a before-image past the bound"
    );
    assert_eq!(
        c("graph.cdc index of the log not kept: it did not fit its graph's share or the memory ceiling"),
        1,
        "the walk's next chunk read the graph's log into the index again after its share declined it"
    );
    // One attempt: what half the index holds, and the step it was declined.
    assert!(
        c("graph.cdc log entries read into the graph's index of its log") <= indexed / 2 + 2 * 4_096,
        "one read read {} entries into the index, more than one attempt at half of it ({indexed} entries)",
        c("graph.cdc log entries read into the graph's index of its log")
    );
    let (second, trace) = engram_observe::with_trace(|| feed_of(&g, &none, &from, 10_000));
    let c = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(second.expect("the second read").len(), events, "the second read is answered otherwise");
    assert_eq!(
        c("graph.cdc log entries read into the graph's index of its log"),
        0,
        "the next page read the graph's log into the index again, at a share that declined it"
    );
    assert_eq!(
        g.memory_report().range_index_bytes as u64,
        held,
        "the seek's index was let go of to make room for an index its share then declined"
    );
    // The share raised by what a step adds at most, a position and a key for
    // each of 4,096 entries, still far short of the index: the decline
    // remembered the whole index the catch-up reckoned it needed, not what it
    // held and the step it was declined at, so the next read reads nothing
    // into the index. Remembering the step, a share grown by that much — as
    // the server divides its shares again, or another index's fold shrinks it
    // — had the next read read half the index again, to be declined at the
    // same edge.
    g.set_derived_index_budget((held + whole / 2 + 4_096 * (16 + 128)) as usize);
    let (grown, trace) = engram_observe::with_trace(|| feed_of(&g, &none, &from, 10_000));
    let c = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(grown.expect("the read at a share grown by a step").len(), events, "answered otherwise at the grown share");
    assert_eq!(
        c("graph.cdc log entries read into the graph's index of its log"),
        0,
        "a share grown by a step's worth, far short of the index, had the next read read the graph's log into it again"
    );
    assert_eq!(
        c("graph.cdc index of the log not kept: it did not fit its graph's share or the memory ceiling"),
        0,
        "a share grown by a step's worth had the next read declined again at the same edge"
    );
    // The share raised: room for it has appeared, and the next read reads
    // the index and answers from it.
    g.set_derived_index_budget((held + 2 * whole) as usize);
    let (third, trace) = engram_observe::with_trace(|| feed_of(&g, &none, &from, 10_000));
    let c = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(third.expect("the read at the raised share").len(), events, "answered otherwise at the raised share");
    assert_eq!(
        c("graph.cdc log entries read into the graph's index of its log"),
        indexed,
        "a read at a share raised past the index did not read it"
    );
    assert_eq!(c("graph.cdc passes past the scan's bound, for a withheld view"), 0, "the read took the pass");
}

/// A SHARE THAT CANNOT HOLD EVEN THE POSITIONS of the graph's writes below a
/// read's start reads nothing into the index (ledger L-1923's re-review):
/// the count of the graph's log entries below the start says so before any
/// is read, and the read takes the bounded pass at once. A catch-up read the
/// log a step at a time into an index the share then declined.
#[test]
fn a_share_too_small_for_the_positions_of_the_graphs_writes_reads_nothing_into_its_index_of_its_log() {
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 4 * 4_096);
    let held = g.memory_report().range_index_bytes;
    g.set_derived_index_budget(held + (64 << 10));
    let (read, trace) = engram_observe::with_trace(|| feed_as(&g, &none, &from));
    let c = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(read.expect("the read the pass answers").len(), 1, "the creation of `d` alone");
    assert_eq!(
        c("graph.cdc log entries read into the graph's index of its log"),
        0,
        "the read read the graph's log into an index whose positions alone its share cannot hold"
    );
    assert!(c("graph.cdc passes past the scan's bound, for a withheld view") > 0, "the read did not take the pass");
    assert_eq!(g.memory_report().range_index_bytes, held, "what the graph's indexes hold moved");
}

/// A POINT-IN-TIME VIEW'S DECLINED CATCH-UP LEAVES ITS GRAPH'S INDEX of its
/// log as it stood (ledger L-1923's re-review). A view judges its graph's
/// share by what the graph last noted its indexes holding, and lets go of
/// nothing to make room: a step its share declined let go of the graph's
/// index, which the graph's own reads had read and still answered from, and
/// the graph's next read read its log into it again from the start. Here the
/// graph's read reads the index to a first position; a view's read from a
/// later one, its share holding the index and little more, takes the pass;
/// and the graph's read from the first position reads nothing more into it.
#[test]
fn a_point_in_time_views_declined_catch_up_leaves_its_graphs_index_of_its_log() {
    let (store, g) = people_with_a_secret();
    let none = grants(&[]);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 4_096);
    let (first, indexed) = read_into_the_index(|| feed_as(&g, &none, &from));
    assert_eq!(first.expect("the read").len(), 1, "the creation of `d` alone");
    assert!(indexed > 0, "the premise: the read built the graph's index of its log");
    // More history, a later position — a query reads its position's commit
    // from its start, so one after the history — and after it a creation
    // and a write to `secret` alone, compacted.
    commit_as(&g, &none, &["UNWIND range(1, 12288) AS i CREATE (:S {i: i})"]);
    commit_as(&g, &none, &["MATCH (c:P {name: 'c'}) SET c.n = 2"]);
    let later = g.cdc_current().expect("current");
    commit_as(&g, &none, &["CREATE (:P {name: 'f', n: 0})", "MATCH (b:P {name: 'b'}) SET b.secret = 3"]);
    store.seal();
    store.compact_all();
    let held = g.memory_report().range_index_bytes;
    g.set_derived_index_budget(held + (16 << 10));
    let view = g.as_of(store.now_ts()).expect("a view");
    let (on_the_view, trace) = engram_observe::with_trace(|| feed_as(&view, &none, &later));
    let c = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(on_the_view.expect("the view's read the pass answers").len(), 1, "the creation of `f` alone");
    assert!(
        c("graph.cdc passes past the scan's bound, for a withheld view") > 0,
        "the fixture: the view's catch-up fitted its share: {:?}",
        trace.counters().iter().filter(|(k, _)| k.starts_with("graph.cdc")).collect::<Vec<_>>()
    );
    assert_eq!(
        c("graph.cdc index of the log not kept: it did not fit its graph's share or the memory ceiling"),
        0,
        "the view's declined catch-up let go of its graph's index of its log"
    );
    assert!(g.memory_report().range_index_bytes >= held, "the graph's index of its log is no longer held");
    // The share grown by what a step adds at most, a position and a key for
    // each of 4,096 entries: the view's decline remembered the rest of its
    // catch-up as well as the step, so the view's next read reads nothing
    // into the index. Remembering the step alone, it read a step again, to
    // be declined at the next.
    g.set_derived_index_budget(held + (16 << 10) + 4_096 * (16 + 128));
    let (again_on_the_view, trace) = engram_observe::with_trace(|| feed_as(&view, &none, &later));
    let c = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(again_on_the_view.expect("the view's next read").len(), 1, "the creation of `f` alone");
    assert_eq!(
        c("graph.cdc log entries read into the graph's index of its log"),
        0,
        "a share grown by a step's worth had the view's next read read its graph's log into the index again"
    );
    assert_eq!(
        c("graph.cdc index of the log kept as it stood: a point-in-time view's catch-up of it did not fit"),
        0,
        "a share grown by a step's worth had the view's next read declined again"
    );
    let (again, read) = read_into_the_index(|| feed_as(&g, &none, &from));
    assert_eq!(again.expect("the graph's read").len(), 100, "the graph's read from the first position");
    assert_eq!(read, 0, "the graph's read read its log again into an index a view's declined catch-up let go of");
}

/// READS THAT CATCH UP THE INDEX AT ONCE TAKE TURNS, a step each (ledger
/// L-1923's re-review). The index's lock was let go of between steps, but a
/// lock is not handed to a read waiting on it: the read that let it go took
/// it again at once, so the other waited for the whole of the first's
/// catch-up all the same, unable to see its cancellation or its timeout.
///
/// Ordered by the turns themselves, not by how a scheduler runs two threads
/// (ledger L-2033): inside its first step's turn the first read starts the
/// second and waits until it has asked for a turn, and each read's steps are
/// recorded as they end, their turns still held: the second read's first
/// step lands before the first read's next.
#[test]
fn two_feed_reads_catching_up_the_index_at_once_take_turns_a_step_each() {
    type Second = std::thread::JoinHandle<Result<usize, String>>;
    let (store, g) = people_with_a_secret();
    let g = Arc::new(g);
    let from = a_history_a_compaction_passed(&store, &g, engram_graph::CDC_PRIOR_SCAN + 16 * 4_096);
    let steps: Arc<std::sync::Mutex<Vec<char>>> = Arc::default();
    let recorder = |who: char| -> engram_graph::FeedKeysStepRecorder {
        let steps = Arc::clone(&steps);
        Box::new(move || steps.lock().unwrap_or_else(|e| e.into_inner()).push(who))
    };
    let second: Arc<std::sync::Mutex<Option<Second>>> = Arc::default();
    {
        let (g, from, second, steps) = (Arc::clone(&g), from.clone(), Arc::clone(&second), Arc::clone(&steps));
        engram_graph::set_feed_keys_turn_hook_for_test(Some(Box::new(move || {
            let (reader, from) = (Arc::clone(&g), from.clone());
            let read = std::thread::spawn(move || {
                let steps = Arc::clone(&steps);
                engram_graph::set_feed_keys_step_recorder_for_test(Some(Box::new(move || {
                    steps.lock().unwrap_or_else(|e| e.into_inner()).push('B')
                })));
                let read = feed_as(&reader, &grants(&[]), &from);
                engram_graph::set_feed_keys_step_recorder_for_test(None);
                read.map(|events| events.len()).map_err(|e| e.to_string())
            });
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while g.feed_keys_reads_waiting_for_test() < 1 {
                assert!(std::time::Instant::now() < deadline, "the fixture: the second read never asked for a turn");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            *second.lock().unwrap_or_else(|e| e.into_inner()) = Some(read);
        })));
    }
    engram_graph::set_feed_keys_step_recorder_for_test(Some(recorder('A')));
    let first = feed_as(&g, &grants(&[]), &from);
    engram_graph::set_feed_keys_step_recorder_for_test(None);
    engram_graph::set_feed_keys_turn_hook_for_test(None);
    let second = second
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the fixture: the first read's turn started the second")
        .join()
        .expect("the second read");
    assert_eq!(first.expect("the first read").len(), 1, "a read is the creation of `d` alone");
    assert_eq!(second.expect("the second read"), 1, "a read is the creation of `d` alone");
    let steps = steps.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        steps.len() >= 4 && steps.contains(&'B'),
        "the premise: the two reads took many steps into the index between them: {steps:?}"
    );
    assert_eq!(
        &steps[..2],
        &['A', 'B'],
        "the second read, waiting for its turn while the first held one, waited for more than a step of the \
         first's: {steps:?}"
    );
}

/// `statements` run in one transaction by a session holding `gr`, committed.
fn commit_as(g: &Graph, gr: &ColumnGrants, statements: &[&str]) {
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        for q in statements {
            let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
            g.with_columns(gr, || run_query(g, &stmt, BTreeMap::new()))
                .expect("keys")
                .0
                .unwrap_or_else(|e| panic!("{q}: {e}"));
        }
    });
    g.commit_owned(txn).expect("commit");
}

/// The feed after `from`, read by a session holding `gr`.
fn feed_as(g: &Graph, gr: &ColumnGrants, from: &str) -> Result<Vec<engram_graph::ChangeEvent>, engram_graph::GraphError> {
    feed_of(g, gr, from, 100)
}

/// The feed after `from`, read by a session holding `gr`, at most `limit`
/// events.
fn feed_of(
    g: &Graph,
    gr: &ColumnGrants,
    from: &str,
    limit: usize,
) -> Result<Vec<engram_graph::ChangeEvent>, engram_graph::GraphError> {
    g.with_columns(gr, || g.cdc_query(from, &[], false, limit)).expect("keys").0
}

/// What follows the visible change in each fixture commit: a change to the
/// property withheld from a session without DECRYPT, or nothing.
const SECOND: [(&str, &str); 2] = [
    ("a hidden change", "MATCH (b:P {name: 'b'}) SET b.secret = $hidden"),
    ("nothing", "MATCH (c:P) WHERE c.name = 'z' SET c.n = 1"),
];

/// `SECOND`'s statement for the `round`th commit: each hidden change writes
/// a value no earlier one did.
fn second(what: &str, round: i64) -> String {
    let (_, q) = SECOND.iter().find(|(w, _)| *w == what).expect("a fixture");
    q.replace("$hidden", &(round + 10).to_string())
}

/// The id of the last change of its commit that a session saw is answered
/// after a release of the commit as the position past it — to the view of
/// the graph that saw it, and to no other (ledger L-1803). A session that
/// sees a property the issuing one did not may have a change after the id
/// there, which the release took: handed the id, it is refused, never
/// answered short. It is refused whether or not such a change followed, so
/// the refusal tells it nothing the issuing session could not see.
#[test]
fn an_id_handed_to_a_session_that_sees_more_is_refused_after_a_release_never_answered_short() {
    let (store, g) = people_with_a_secret();
    let (none, all) = (grants(&[]), grants(&["secret"]));
    for (round, (what, _)) in SECOND.iter().enumerate() {
        let from = g.cdc_current().expect("current");
        commit_as(&g, &none, &["MATCH (a:P {name: 'a'}) SET a.n = a.n + 1", &second(what, round as i64)]);
        let blind = feed_as(&g, &none, &from).expect("query");
        assert_eq!(blind.len(), 1, "the fixture, {what} after it: the session without DECRYPT sees one change");
        let ahead = feed_as(&g, &all, &blind[0].id).expect("query").len();
        assert_eq!(
            ahead,
            usize::from(*what == "a hidden change"),
            "the fixture, {what} after it: before the release a DECRYPT holder reads on from the id to what it sees"
        );
        store.truncate_log_below(store.log_len());
        match feed_as(&g, &all, &blind[0].id) {
            Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{what}: {e}"),
            Ok(got) => panic!(
                "{what} after it: an id issued to a session without DECRYPT was answered to a DECRYPT holder, after \
                 a release of its commit, with {} change(s), where it sees {ahead} there",
                got.len()
            ),
        }
        assert!(
            feed_as(&g, &none, &blind[0].id).is_ok(),
            "{what} after it: the issuing view's own id was refused after the release"
        );
    }
}

/// A consumer that stores its last id and is then granted DECRYPT sees more
/// of the graph than it did when the id was issued: a change of the commit
/// after the id, to the property it may now read, is one it has still to be
/// handed. Once a release took the commit its id is refused, as one before
/// the earliest change still held, and the consumer starts again from
/// `db.cdc.earliest()`; it is never answered as though nothing followed.
#[test]
fn a_consumer_granted_decrypt_after_storing_its_id_is_refused_rather_than_answered_short() {
    let (store, g) = people_with_a_secret();
    let mut held = grants(&[]);
    let from = g.cdc_current().expect("current");
    commit_as(&g, &held, &["MATCH (a:P {name: 'a'}) SET a.n = 1", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    let stored = feed_as(&g, &held, &from).expect("query").pop().expect("the change it sees").id;
    held = grants(&["secret"]);
    assert_eq!(
        feed_as(&g, &held, &stored).expect("query").len(),
        1,
        "the fixture: granted DECRYPT, the consumer has the change to `secret` after its id still to be handed"
    );
    store.truncate_log_below(store.log_len());
    match feed_as(&g, &held, &stored) {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
        Ok(got) => panic!(
            "a consumer granted DECRYPT after storing its id was answered from it, after a release of its commit, with \
             {} change(s): the change to `secret` after it went with the release",
            got.len()
        ),
    }
    // From the earliest position still held it reads on.
    let earliest = g.cdc_earliest().expect("earliest");
    commit_as(&g, &held, &["MATCH (b:P {name: 'b'}) SET b.secret = 3"]);
    assert_eq!(feed_as(&g, &held, &earliest).expect("query").len(), 1, "the change after the release, once");
}

/// Two sessions that see different properties are handed different ids for
/// one event, whatever follows it in its commit. The ids once differed only
/// where a change hidden from one of them followed the event, so whoever held
/// both — a table of offsets the consumers share, a log — learned that a
/// withheld property changed there. Either id still resumes where the other
/// does, for either session.
#[test]
fn two_sessions_that_see_different_properties_hold_different_ids_for_one_event_whatever_follows_it() {
    let (_store, g) = people_with_a_secret();
    let (none, all) = (grants(&[]), grants(&["secret"]));
    let after = [
        ("a hidden change".to_string(), second("a hidden change", 0)),
        ("nothing".to_string(), second("nothing", 0)),
        ("a change both see".to_string(), "MATCH (c:P {name: 'c'}) SET c.n = c.n + 1".to_string()),
    ];
    for (what, then) in &after {
        let from = g.cdc_current().expect("current");
        commit_as(&g, &none, &["MATCH (a:P {name: 'a'}) SET a.n = a.n + 1", then]);
        let (blind, sighted) = (feed_as(&g, &none, &from).expect("query"), feed_as(&g, &all, &from).expect("query"));
        let (b, s) = (&blind[0], &sighted[0]);
        assert_eq!(b.event, s.event, "the fixture, {what} after it: both sessions' first event is the change to `a`");
        assert_ne!(
            b.id, s.id,
            "{what} after it: the two views were handed one id for the change to `a`, as they once were exactly \
             when no change hidden from one of them followed it"
        );
        for gr in [&none, &all] {
            assert_eq!(
                feed_as(&g, gr, &b.id).expect("query"),
                feed_as(&g, gr, &s.id).expect("query"),
                "{what} after it: the two views' ids of one change resume at different places"
            );
        }
    }
}

// ─── A column changed while a feed reads (ledger L-1803) ─────────────────────

/// The three people of [`people_with_a_secret`], over a store sealed at rest
/// whose ring holds a column key for `secret`, with nothing encrypted yet —
/// and the catalogue that encrypts `secret`, for a test to install.
fn people_whose_secret_is_not_yet_encrypted() -> (Store, Arc<Graph>, ColumnCatalog) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Arc::new(Graph::new(store.clone(), Realm(7), Namespace(1)));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    commit_as(&g, &grants(&[]), &["CREATE (:P {name: 'a', n: 0}), (:P {name: 'b', secret: 1}), (:P {name: 'c', n: 0})"]);
    (store, g, cat)
}

/// An `ENCRYPT` that lands while a feed reads changes which of a commit's
/// changes the reading session sees. The mark of the session's view was taken
/// once, before the walk, and each record was decoded under the catalogue as
/// it stood when the walk reached it: on a graph that encrypted nothing, an
/// encryption landing between the two left a session without DECRYPT seeing
/// the visible change of a commit as the commit's last — the write to
/// `secret` after it now withheld — under the mark of a view that withholds
/// nothing. Once a release took the commit, any session that withholds
/// nothing, a DECRYPT holder handed the id among them, was answered from it
/// as from past the commit, and never handed the change to `secret` (ledger
/// L-1803). A read decodes its whole walk under the one catalogue its ids'
/// mark names, and is read again when the catalogue moved under it.
#[test]
fn a_column_encrypted_while_a_feed_reads_hands_out_no_id_marked_for_a_view_it_did_not_read_with() {
    let (store, g, encrypt_secret) = people_whose_secret_is_not_yet_encrypted();
    let (none, all) = (grants(&[]), grants(&["secret"]));
    let from = g.cdc_current().expect("current");
    commit_as(&g, &none, &["MATCH (a:P {name: 'a'}) SET a.n = a.n + 1", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    // `secret` is encrypted once the walk's first chunk is read, before any
    // record of it is decoded.
    let installs = Arc::new(AtomicUsize::new(0));
    let (g2, installs2) = (Arc::clone(&g), Arc::clone(&installs));
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        g2.set_columns(encrypt_secret).expect("columns");
        installs2.fetch_add(1, Ordering::SeqCst);
    })));
    let blind = feed_as(&g, &none, &from);
    engram_graph::set_cdc_chunk_hook_for_test(None);
    assert_eq!(installs.load(Ordering::SeqCst), 1, "the fixture: the encryption did not land in the walk");
    let blind = blind.expect("query");
    // Answered as the catalogue now stands: the write to `secret` alone is
    // no change to a session without DECRYPT.
    assert_eq!(blind.len(), 1, "the session without DECRYPT sees the change to `a` alone: {blind:?}");
    assert_eq!(feed_as(&g, &all, &from).expect("query").len(), 2, "the fixture: a DECRYPT holder sees both changes");
    store.truncate_log_below(store.log_len());
    match feed_as(&g, &all, &blind[0].id) {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
        Ok(got) => panic!(
            "an id handed out by a read an encryption landed in was answered to a DECRYPT holder, after a release \
             of its commit, with {} change(s), where the change to `secret` follows it",
            got.len()
        ),
    }
    assert!(feed_as(&g, &none, &blind[0].id).is_ok(), "the issuing view's own id was refused after the release");
}

/// Arm the chunk hook `left` times over: each time a read meets its first
/// chunk, `secret` is encrypted if it is not, and decrypted if it is.
fn change_the_columns_under_every_read(g: Arc<Graph>, encrypt: ColumnCatalog, changes: Arc<AtomicUsize>, left: usize) {
    if left == 0 {
        return;
    }
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        let next = if changes.load(Ordering::SeqCst).is_multiple_of(2) { encrypt.clone() } else { ColumnCatalog::default() };
        g.set_columns(next).expect("columns");
        changes.fetch_add(1, Ordering::SeqCst);
        change_the_columns_under_every_read(g, encrypt, changes, left - 1);
    })));
}

/// A read the encrypted properties changed under at every attempt is refused
/// by name, as one to run again — never answered under a catalogue that no
/// longer stands, and never told as a key outage. Run again once they stand
/// still, it is answered.
#[test]
fn a_feed_read_the_encrypted_properties_kept_changing_under_is_refused_as_one_to_run_again() {
    let (_store, g, encrypt_secret) = people_whose_secret_is_not_yet_encrypted();
    let none = grants(&[]);
    let from = g.cdc_current().expect("current");
    commit_as(&g, &none, &["MATCH (a:P {name: 'a'}) SET a.n = a.n + 1", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    let changes = Arc::new(AtomicUsize::new(0));
    change_the_columns_under_every_read(Arc::clone(&g), encrypt_secret, Arc::clone(&changes), 8);
    let answered = feed_as(&g, &none, &from);
    engram_graph::set_cdc_chunk_hook_for_test(None);
    match answered {
        Err(e) => {
            assert!(changes.load(Ordering::SeqCst) >= 3, "the fixture: the columns did not change under each attempt");
            assert!(matches!(e, engram_graph::GraphError::ColumnsChanged), "refused as another failure: {e:?}");
            let said = e.to_string();
            assert!(said.contains("encrypted properties changed"), "the refusal does not say why: {said}");
            assert!(!said.contains("unavailable"), "a read the columns kept changing under was told as a key outage: {said}");
        }
        Ok(got) => panic!(
            "a read the encrypted properties changed under at every attempt was answered, under a catalogue that \
             no longer stands: {got:?}"
        ),
    }
    assert!(feed_as(&g, &none, &from).is_ok(), "the read run again was refused");
}

/// An `ENCRYPT` and a `DECRYPT FORCE` that both land while a feed reads
/// leave the catalogue as it was when the read began, so a read that looked
/// only at its start and its end would take its answer as current. Decoded
/// under the catalogue as it stood when the walk reached each record, the
/// records read between the two withheld `secret`: the write to it alone was
/// no change, and the change before it was handed out as its commit's last,
/// under the mark of a view that withholds nothing. Once a release took that
/// commit and none after it, a session that withholds nothing was answered
/// from the id with the later commits' changes, never the one to `secret`
/// (ledger L-1803). Every record of a walk is decoded under the one
/// catalogue its ids' mark names.
#[test]
fn a_column_encrypted_and_decrypted_again_while_a_feed_reads_leaves_every_record_decoded_under_one_catalogue() {
    let (store, g, encrypt_secret) = people_whose_secret_is_not_yet_encrypted();
    let none = grants(&[]);
    let from = g.cdc_current().expect("current");
    commit_as(&g, &none, &["MATCH (a:P {name: 'a'}) SET a.n = a.n + 1", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    // A commit after it that takes more than one chunk of the log to read.
    let later = store.log_len();
    commit_as(&g, &none, &["UNWIND range(1, 3000) AS i CREATE (:Q {i: i})"]);
    // `secret` is encrypted once the walk's first chunk is read, before it is
    // decoded, and decrypted again once its second is.
    let changes = Arc::new(AtomicUsize::new(0));
    change_the_columns_under_every_read(Arc::clone(&g), encrypt_secret, Arc::clone(&changes), 2);
    let read = g.with_columns(&none, || g.cdc_query(&from, &[], false, 100_000)).expect("keys").0;
    engram_graph::set_cdc_chunk_hook_for_test(None);
    assert_eq!(changes.load(Ordering::SeqCst), 2, "the fixture: the columns did not change twice in the walk");
    let read = read.expect("query");
    let touched_secret = |e: &engram_graph::ChangeEvent| match &e.event {
        Value::Map(m) => m.get("changed") == Some(&Value::List(vec![Value::Str("secret".into())].into())),
        other => panic!("{other:?}"),
    };
    assert!(
        read.iter().any(touched_secret),
        "a read whose catalogue withholds nothing, at its start and at its end, was not handed the change to `secret`"
    );
    // The change to `a`, and the position after it: the change to `secret`
    // follows it in its commit.
    let first = &read[0];
    store.truncate_log_below(later);
    match feed_as(&g, &none, &first.id) {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
        Ok(got) => panic!(
            "an id inside a released commit, the change to `secret` after it, was answered with {} change(s) of the \
             commits after it, and never the change to `secret`: the walk decoded it under a catalogue its id's \
             mark does not name",
            got.len()
        ),
    }
}

// ─── A column key rotated under a feed's statement (ledger L-1803) ─────────

/// The three people of [`people_with_a_secret`], with the key ring and the
/// catalogue that encrypts `secret`, for a test to rotate its column key.
fn people_whose_secret_key_can_rotate() -> (Store, Arc<Graph>, Arc<KeyRing>, ColumnCatalog) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Arc::new(Graph::new(store.clone(), Realm(7), Namespace(1)));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat.clone()).expect("columns");
    commit_as(&g, &grants(&[]), &["CREATE (:P {name: 'a', n: 0}), (:P {name: 'b', secret: 1}), (:P {name: 'c', n: 0})"]);
    (store, g, ring, cat)
}

/// `cat` with `secret`'s column key rotated: a new generation, which seals
/// every value of it written from then on.
fn rotated(ring: &KeyRing, cat: &ColumnCatalog) -> ColumnCatalog {
    let mut next = cat.clone();
    let k = ring.create_column_key(Realm(7), 1).expect("the next generation");
    next.columns.get_mut("secret").expect("secret").keys.push(k);
    next
}

/// Two commits once `secret`'s key is rotated: `b`'s secret written under
/// the new generation, then the change to `a` and `b`'s secret written again.
/// Read with the old generation's key alone, the second write to `secret` is
/// absent before and after it — no change — and the change to `a` reads as
/// the last of its commit.
fn write_under_the_new_generation(g: &Graph) {
    let none = grants(&[]);
    commit_as(g, &none, &["MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    commit_as(g, &none, &["MATCH (a:P {name: 'a'}) SET a.n = a.n + 1", "MATCH (b:P {name: 'b'}) SET b.secret = 3"]);
}

/// The properties an event says changed.
fn changed_names(e: &engram_graph::ChangeEvent) -> Vec<String> {
    match &e.event {
        Value::Map(m) => match m.get("changed") {
            Some(Value::List(names)) => names
                .iter()
                .map(|n| match n {
                    Value::Str(s) => s.clone(),
                    other => panic!("{other:?}"),
                })
                .collect(),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// `read`, a DECRYPT holder's feed read from `from` by a statement that
/// began before `secret`'s key was rotated, is refused as one to run again,
/// or answered as the statement run again answers — and no id it hands out
/// is answered short once a release took its commit: resumed from the id of
/// the change to `a` by a session of the same view, the feed refuses the id
/// or hands it the change to `secret` that followed it there.
fn refused_or_answered_whole(
    store: &Store,
    g: &Graph,
    gr: &ColumnGrants,
    from: &str,
    read: Result<Vec<engram_graph::ChangeEvent>, engram_graph::GraphError>,
    what: &str,
) {
    // The statement run again, as a client does on a read refused as one to
    // run again: its reader holds every generation.
    let again = feed_as(g, gr, from).expect("the statement run again");
    assert_eq!(
        again.iter().map(changed_names).collect::<Vec<_>>(),
        vec![vec!["secret"], vec!["n"], vec!["secret"]],
        "the fixture, {what}: the statement run again sees both writes to `secret` and the change to `a`"
    );
    let handed = match read {
        Ok(events) => events,
        Err(e) => {
            assert!(matches!(e, engram_graph::GraphError::ColumnsChanged), "{what}: refused as another failure: {e:?}");
            again.clone()
        }
    };
    let to_a = handed
        .iter()
        .find(|e| changed_names(e) == ["n"])
        .unwrap_or_else(|| panic!("{what}: the change to `a` was not handed out: {handed:?}"))
        .id
        .clone();
    store.truncate_log_below(store.log_len());
    match feed_as(g, gr, &to_a) {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{what}: {e}"),
        Ok(got) => assert!(
            got.iter().any(|e| changed_names(e) == ["secret"]),
            "{what}: a DECRYPT holder resumed from the id of the change to `a`, after a release of its commit, was \
             answered short — never handed the change to `secret` after it there: {got:?}"
        ),
    }
    assert_eq!(
        handed, again,
        "{what}: the read was answered otherwise than the statement run again answers: a value under the new \
         generation was read as absent"
    );
}

/// A statement's reader fetches the keys of the column key generations its
/// catalogue names as the statement begins, and reads a value sealed under
/// any other as absent. A `ROTATE COLUMN KEY` landing between the reader's
/// making and the feed's walk withholds nothing more, so the view's mark
/// stands: the walk read a change to `secret` written under the new
/// generation as no change, and handed out the change before it as its
/// commit's last. Once a release took that commit, a DECRYPT holder resuming
/// from the id was judged past the commit and never handed the change
/// (ledger L-1803).
#[test]
fn a_feed_read_whose_statement_began_before_a_column_key_rotation_hands_out_no_id_answered_short() {
    let (store, g, ring, cat) = people_whose_secret_key_can_rotate();
    let sighted = grants(&["secret"]);
    let from = g.cdc_current().expect("current");
    let next = rotated(&ring, &cat);
    // The DECRYPT holder's statement begins, and with it its reader; the
    // rotation and the writes under the new generation land before its walk.
    let read = g
        .with_columns(&sighted, || {
            g.set_columns(next).expect("rotated");
            write_under_the_new_generation(&g);
            g.cdc_query(&from, &[], false, 100)
        })
        .expect("keys")
        .0;
    refused_or_answered_whole(&store, &g, &sighted, &from, read, "a rotation before the walk");
}

/// The same rotation, landing in a feed read's first attempt: after the
/// attempt's first chunk, `secret`'s key is rotated, the writes under the
/// new generation commit, and `note` is encrypted, which the session holds no
/// DECRYPT on — a change of what it may read, so the read is run again, with
/// the statement's reader made before the rotation. The read run again walks
/// the writes under the new generation (ledger L-1803).
#[test]
fn a_column_key_rotated_in_a_feed_read_that_is_run_again_hands_out_no_id_answered_short() {
    let (store, g, ring, cat) = people_whose_secret_key_can_rotate();
    let sighted = grants(&["secret"]);
    let from = g.cdc_current().expect("current");
    let mut next = rotated(&ring, &cat);
    let note = ring.create_column_key(Realm(7), 1).expect("note's column key");
    next.columns.insert(
        "note".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![note], audit_reads: false, state: ColumnPhase::Active },
    );
    let landed = Arc::new(AtomicUsize::new(0));
    let (g2, landed2) = (Arc::clone(&g), Arc::clone(&landed));
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        g2.set_columns(next).expect("rotated, and `note` encrypted");
        write_under_the_new_generation(&g2);
        landed2.fetch_add(1, Ordering::SeqCst);
    })));
    let read = feed_as(&g, &sighted, &from);
    engram_graph::set_cdc_chunk_hook_for_test(None);
    assert_eq!(landed.load(Ordering::SeqCst), 1, "the fixture: the rotation did not land in the read");
    refused_or_answered_whole(&store, &g, &sighted, &from, read, "a rotation in a read run again");
}

// ─── A catalogue that names less than a feed's statement opens (ledger L-1803) ─

/// `f`, run in a DECRYPT holder's statement that began under the catalogue
/// as it stands, once `next` is installed.
fn in_a_statement_begun_before<T>(g: &Graph, next: ColumnCatalog, f: impl FnOnce() -> T) -> T {
    g.with_columns(&grants(&["secret"]), || {
        g.set_columns(next).expect("the next catalogue");
        f()
    })
    .expect("keys")
    .0
}

/// The id of the change to `a` among `events`.
fn id_of_the_change_to_a(events: &[engram_graph::ChangeEvent]) -> String {
    events
        .iter()
        .find(|e| changed_names(e) == ["n"])
        .unwrap_or_else(|| panic!("the change to `a` was not handed out: {events:?}"))
        .id
        .clone()
}

/// `read`, a feed read resumed from the id of the change to `a` after a
/// release of its commit, by a DECRYPT holder whose statement still opens
/// the write to `secret` after it there: refused as one to run again, or
/// handed that write — never answered as though nothing followed the id.
fn refused_or_handed_the_change_to_secret(
    read: Result<Vec<engram_graph::ChangeEvent>, engram_graph::GraphError>,
    what: &str,
) {
    match read {
        Err(e) => assert!(matches!(e, engram_graph::GraphError::ColumnsChanged), "{what}: refused as another failure: {e:?}"),
        Ok(got) => assert!(
            got.iter().any(|e| changed_names(e) == ["secret"]),
            "{what}: a DECRYPT holder's statement that opens the write to `secret` after the change to `a` was \
             answered from a later statement's id of that change, after a release of its commit, without it: {got:?}"
        ),
    }
}

/// `DECRYPT FORCE` takes a property out of the graph's catalogue as it
/// begins to return it to plaintext, and what of it is still sealed then
/// opens for no statement begun after — the log's values among it. A DECRYPT
/// holder's statement begun before still holds its column key, so it opened
/// the write to `secret` that a statement begun after reads as no change,
/// and withholds nothing either does: both read with one view's mark. The
/// later statement hands out the change to `a` before that write as its
/// commit's last, and once a release took the commit the earlier statement,
/// resumed from that id, was judged past the commit and answered without the
/// write to `secret`, never refused (ledger L-1803). With no column left in
/// the catalogue, or another that neither statement may read.
#[test]
fn a_feed_read_whose_statement_began_before_a_decrypt_force_is_never_answered_short_from_a_later_id() {
    for what in ["no column left", "another column left"] {
        let (store, g, ring, _) = people_whose_secret_key_can_rotate();
        let sighted = grants(&["secret"]);
        let mut decrypting = ColumnCatalog::default();
        if what == "another column left" {
            let k = ring.create_column_key(Realm(7), 1).expect("note's column key");
            decrypting.columns.insert(
                "note".into(),
                ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
            );
        }
        let from = g.cdc_current().expect("current");
        commit_as(&g, &grants(&[]), &["MATCH (a:P {name: 'a'}) SET a.n = a.n + 1", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
        let (later, resumed, to_a) = in_a_statement_begun_before(&g, decrypting, || {
            let later = feed_as(&g, &sighted, &from).expect("a statement begun after the DECRYPT FORCE");
            let to_a = id_of_the_change_to_a(&later);
            store.truncate_log_below(store.log_len());
            (later, g.cdc_query(&to_a, &[], false, 100), to_a)
        });
        assert_eq!(
            later.iter().map(changed_names).collect::<Vec<_>>(),
            vec![vec!["n"]],
            "the fixture, {what}: a statement begun after the DECRYPT FORCE reads the write to `secret` as no change"
        );
        refused_or_handed_the_change_to_secret(resumed, what);
        assert!(feed_as(&g, &sighted, &to_a).is_ok(), "{what}: the statement run again was refused");
    }
}

/// A `DECRYPT FORCE` takes `secret` out of the catalogue, and what the log
/// holds of it sealed then opens for no reader made since; an `ENCRYPT`
/// under the same column key — allowed once the forced decrypt is done —
/// puts it back, its old generation with it, and the log's sealed values open
/// again. Three catalogues, and a DECRYPT holder's view withholds nothing
/// under any of them, so its ids carried one mark across them: an id handed
/// out while `secret` was decrypted, as the last change of its commit that
/// view saw, was honoured under the re-encryption, which sees a change after
/// it there — and once a release took that commit, the read from it was
/// answered short, not refused (ledger L-1900). The mark names the encrypted
/// properties a view reads, and the column key each is read under, as well as
/// those it withholds.
#[test]
fn a_feed_read_across_a_decrypt_force_and_an_encrypt_again_is_never_answered_short() {
    let (store, g, _ring, cat) = people_whose_secret_key_can_rotate();
    let sighted = grants(&["secret"]);
    let from = g.cdc_current().expect("current");
    // C: the change to `a`, then `secret` written under the column key.
    commit_as(&g, &grants(&[]), &["MATCH (a:P {name: 'a'}) SET a.n = a.n + 1", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    let after_c = store.log_len();
    // The forced decrypt's catalogue; then D, a later commit the release keeps.
    g.set_columns(ColumnCatalog::default()).expect("DECRYPT FORCE");
    commit_as(&g, &grants(&[]), &["MATCH (c:P {name: 'c'}) SET c.n = c.n + 1"]);
    let decrypted = feed_as(&g, &sighted, &from).expect("a read while `secret` is decrypted");
    assert_eq!(
        decrypted.iter().map(changed_names).collect::<Vec<_>>(),
        vec![vec!["n"], vec!["n"]],
        "the fixture: while `secret` is decrypted, its sealed write in C opens for no reader"
    );
    let to_a = id_of_the_change_to_a(&decrypted);
    // ENCRYPT again, under the same column key: its generation opens C's
    // sealed write again.
    g.set_columns(cat).expect("ENCRYPT under the same key");
    let before_release = feed_as(&g, &sighted, &to_a).expect("a read before the release");
    assert_eq!(
        before_release.iter().map(changed_names).collect::<Vec<_>>(),
        vec![vec!["secret"], vec!["n"]],
        "the fixture: re-encrypted, the write to `secret` in C after the change to `a` is read again"
    );
    store.truncate_log_below(after_c);
    match feed_as(&g, &sighted, &to_a) {
        Err(e) => assert!(e.to_string().contains("before the earliest change still held"), "{e}"),
        Ok(got) => assert!(
            got.iter().any(|e| changed_names(e) == ["secret"]),
            "an id handed out while `secret` was decrypted, read after it was encrypted again and C released, was \
             answered short — the write to `secret` after the id never handed out: {got:?}"
        ),
    }
}

/// Two properties encrypted under one column key — `ENCRYPT ... WITH KEY
/// hr_pii`, the shared key the book shows — and then `secret` moved to a key
/// of its own by a `DECRYPT FORCE` and an `ENCRYPT`: the log's values of
/// `secret` from before the move are sealed under the shared key's
/// generation, which only `note` names now. A statement opened a value under
/// any generation among the keys its reader held, and a reader holds the
/// keys of every property its session may read or search: a session holding
/// `DECRYPT` on `secret` and `SEARCH` on `note` opened `secret`'s old values
/// with `note`'s key, and one holding `DECRYPT` on `secret` alone did not —
/// two answers to sessions of one view, under one mark, so an id one handed
/// out as its commit's last could skip a change the other saw (ledger
/// L-1900). A value opens only under a generation its own property names.
#[test]
fn a_property_moved_off_a_shared_key_opens_its_old_values_alike_to_every_session_of_a_view() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store, Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let shared = ring.create_column_key(Realm(7), 1).expect("the shared column key");
    let under = |key| ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active };
    let mut cat = ColumnCatalog::default();
    cat.columns.insert("secret".into(), under(shared));
    cat.columns.insert("note".into(), under(shared));
    g.set_columns(cat.clone()).expect("both under the shared key");
    let from = g.cdc_current().expect("current");
    commit_as(&g, &grants(&[]), &["CREATE (:P {name: 'b', secret: 1, note: 'x'})"]);
    // `secret` moved to a key of its own.
    let mut decrypted = cat.clone();
    decrypted.columns.remove("secret");
    g.set_columns(decrypted).expect("DECRYPT FORCE");
    let own = ring.create_column_key(Realm(7), 1).expect("secret's own column key");
    cat.columns.insert("secret".into(), under(own));
    g.set_columns(cat).expect("ENCRYPT under its own key");
    let searching = ColumnGrants {
        decrypt: ["secret".to_string()].into_iter().collect(),
        search: ["note".to_string()].into_iter().collect(),
    };
    let read = |gr: &ColumnGrants| g.with_columns(gr, || g.cdc_query(&from, &[], true, 100)).expect("keys").0.expect("query");
    let (with_search, without) = (read(&searching), read(&grants(&["secret"])));
    assert_eq!(with_search.len(), 1, "the fixture: one change, `b`'s creation");
    assert_eq!(
        with_search, without,
        "a session that may search `note` opened `secret`'s old value under `note`'s key, where a session of the \
         same view that may not search it read it as absent"
    );
}

/// A reseal's end takes its column key's old generations out of the
/// catalogue, and destroys them after. Between the two, a DECRYPT holder's
/// statement begun before still holds the old generation's key and opens
/// what the log holds sealed under it, which a statement begun after reads
/// as absent, under the same view's mark: resumed from the later statement's
/// id of the change to `a`, once a release took its commit, it was judged
/// past the commit and answered without the write to `secret` there (ledger
/// L-1803). Once the old generation is destroyed it opens no more than a
/// statement begun after, and is answered as that one is.
#[test]
fn a_feed_read_whose_statement_began_before_a_reseal_ended_is_never_answered_short_from_a_later_id() {
    let (store, g, ring, cat) = people_whose_secret_key_can_rotate();
    let sighted = grants(&["secret"]);
    let from = g.cdc_current().expect("current");
    // Written under the old generation, then the key rotated to reseal: the
    // catalogue names both generations while the reseal rewrites the values.
    commit_as(&g, &grants(&[]), &["MATCH (a:P {name: 'a'}) SET a.n = a.n + 1", "MATCH (b:P {name: 'b'}) SET b.secret = 2"]);
    let resealing = rotated(&ring, &cat);
    g.set_columns(resealing.clone()).expect("rotated");
    let mut ended = resealing;
    let old = ended.columns.get_mut("secret").expect("secret").keys.remove(0);
    let (later, resumed, (destroyed, after)) = in_a_statement_begun_before(&g, ended, || {
        let later = feed_as(&g, &sighted, &from).expect("a statement begun after the reseal's end");
        let to_a = id_of_the_change_to_a(&later);
        store.truncate_log_below(store.log_len());
        let resumed = g.cdc_query(&to_a, &[], false, 100);
        ring.destroy_ids(&[old], 2).expect("the old generation destroyed");
        let destroyed = g.cdc_query(&to_a, &[], false, 100);
        (later, resumed, (destroyed, feed_as(&g, &sighted, &to_a)))
    });
    assert_eq!(
        later.iter().map(changed_names).collect::<Vec<_>>(),
        vec![vec!["n"]],
        "the fixture: a statement begun after the reseal's end reads the write to `secret` under the old generation \
         as no change"
    );
    refused_or_handed_the_change_to_secret(resumed, "the reseal's end, its old generation not yet destroyed");
    assert_eq!(
        destroyed.expect("the statement begun before the reseal's end, once its old generation was destroyed"),
        after.expect("a statement begun after the destruction"),
        "once the old generation was destroyed, the statement begun before the reseal's end was answered otherwise \
         than a statement begun after"
    );
}
