#![allow(clippy::disallowed_methods)]
//! A history purge of the commit log a store holds in memory alone takes what
//! the purge targets, and nothing else (ledger L-1712).
//!
//! A paged store's change-feed window below its checkpoint (`--keep-full-log`,
//! `--cdc-retain`, the follow-up L-1278) and a log with no file at all
//! (ledger L-1582) are no file a purge can rewrite, so the purge's pass let
//! the whole window go: what it was to drop went with it, and so did every
//! other tenant's windowed history. Rewritten in memory keeping only what the
//! store still held, it still took every tenant's updates and deletions: the
//! purge's compaction retires every tenant's superseded versions. The window
//! now loses a shredded realm's records, a dropped namespace's, and the
//! superseded versions of the graphs the purge names — a column shred's, an
//! `ENCRYPT`'s, a reseal's; every other tenant keeps every record, updates
//! and deletions included, and its positions are answered.
//!
//! The purged tenant's positions are refused up to the compaction's
//! watermark: past a version the purge took, its feed could not tell the
//! change that superseded it from a creation. A purge that names no graph
//! takes every graph's superseded versions, and the graphs a purge names are
//! still named when it is asked again, until a pass is done.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::ChainVerify;
use engram_store::{Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-window-purge-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The tenant whose history the purge drops.
const PURGED: (Realm, Namespace) = (Realm(7), Namespace(1));
/// The neighbour, which creates, updates and deletes nodes.
const NEIGHBOUR: (Realm, Namespace) = (Realm(8), Namespace(1));
/// The neighbour's node records: 50 created, 25 of them updated, 10 deleted.
const NEIGHBOURS_RECORDS: usize = 50 + 25 + 10;

fn at((realm, namespace): (Realm, Namespace), kind: Kind) -> KeyPrefix {
    KeyPrefix {
        realm,
        namespace,
        kind,
        partition: Partition(0),
    }
}

fn put(store: &Store, who: (Realm, Namespace), kind: Kind, i: u32, v: &str) {
    store
        .put(&at(who, kind), &i.to_be_bytes(), StoredValue::Plain(v.as_bytes().to_vec()))
        .expect("put");
}

/// The log records of `who` the store holds in memory, as its change feed
/// reads them: its own records, under its own view.
fn in_memory(store: &Store, who: (Realm, Namespace), kind: Kind) -> Vec<engram_log::Entry> {
    engram_store::with_key_view(engram_store::MaintenanceView::graph(who.0, who.1), || {
        store.log_range_of(&at(who, kind), 0, u64::MAX, usize::MAX, false)
    })
    .into_iter()
    .filter(|e| e.header.kind == kind)
    .collect()
}

/// The store's clock at the points the assertions name.
struct Points {
    /// Before the neighbour's writes.
    before_neighbour: u64,
    /// Before the purged tenant's second writes, which superseded its first.
    before_second: u64,
}

/// The neighbour's 50 nodes, a counter of its own written over and over — a
/// record no change feed reads — 25 of the nodes updated and 10 deleted; then
/// the purged tenant's 50 nodes, each written twice.
fn history(store: &Store) -> Points {
    let before_neighbour = store.now_ts();
    for i in 0..50 {
        put(store, NEIGHBOUR, Kind::NODE, i, "neighbour");
        put(store, NEIGHBOUR, Kind::KV, 0, &format!("counter {i}"));
    }
    for i in 0..25 {
        put(store, NEIGHBOUR, Kind::NODE, i, "updated");
    }
    for i in 25..35u32 {
        store.delete(&at(NEIGHBOUR, Kind::NODE), &i.to_be_bytes());
    }
    for i in 0..50 {
        put(store, PURGED, Kind::NODE, i, "first");
    }
    let before_second = store.now_ts();
    for i in 0..50 {
        put(store, PURGED, Kind::NODE, i, "second");
    }
    Points {
        before_neighbour,
        before_second,
    }
}

/// What every shape asserts once its purge's pass has run, `after` being the
/// store's clock once the purge's compaction ran.
fn assert_kept_and_dropped(store: &Store, shape: &str, points: &Points, after: u64, len: u64) {
    assert_eq!(store.log_len(), len, "{shape}: the purge moved the log's length");
    let neighbour = in_memory(store, NEIGHBOUR, Kind::NODE);
    assert_eq!(
        neighbour.len(),
        NEIGHBOURS_RECORDS,
        "{shape}: the purge took records of the neighbour, none of whose history it purges — its updates and \
         deletions supersede versions the compaction retired — from the log in memory"
    );
    assert!(
        !store.log_released_after(NEIGHBOUR.0, NEIGHBOUR.1, points.before_neighbour, u64::MAX),
        "{shape}: the neighbour's change-feed position from before its writes is refused, and it lost nothing"
    );
    // The control: the purged tenant's superseded records went, its newest
    // stayed, and its positions are refused until the purge's watermark.
    let purged = in_memory(store, PURGED, Kind::NODE);
    assert_eq!(purged.len(), 50, "{shape}: the purged tenant's superseded records are still in memory");
    assert!(
        purged.iter().all(|e| e.payload.windows(6).any(|w| w == b"second")),
        "{shape}: a superseded record of the purged tenant is still in memory"
    );
    assert!(
        store.log_released_after(PURGED.0, PURGED.1, points.before_neighbour, u64::MAX),
        "{shape}: the purged tenant's position before the records the purge took is answered"
    );
    assert!(
        store.log_released_after(PURGED.0, PURGED.1, points.before_second, u64::MAX),
        "{shape}: the purged tenant's position between its first writes, which the purge took, and the second, \
         which superseded them, is answered: its feed would report each update as a creation"
    );
    assert!(
        !store.log_released_after(PURGED.0, PURGED.1, after, u64::MAX),
        "{shape}: the purged tenant's position after the purge's watermark is refused"
    );
    assert!(
        matches!(store.verify_log(), ChainVerify::Intact { .. }),
        "{shape}: the log in memory no longer verifies: {:?}",
        store.verify_log()
    );
}

/// A store with no log file: the purge's pass after its compaction keeps the
/// neighbour's records, its updates and deletions among them, and takes the
/// purged tenant's superseded ones.
#[test]
fn a_purge_of_a_log_with_no_file_keeps_the_records_its_store_still_holds() {
    let store = Store::new();
    let points = history(&store);
    store.request_history_purge_of(PURGED.0, PURGED.1);
    store.seal();
    store.compact_all();
    let after = store.now_ts();
    let len = store.log_len();
    store.purge_log_window();
    assert_kept_and_dropped(&store, "no file", &points, after, len);

    // The log goes on: a write after it is appended, and the chain verifies
    // across where the purge's rewrite ended.
    put(&store, NEIGHBOUR, Kind::NODE, 99, "after");
    assert_eq!(in_memory(&store, NEIGHBOUR, Kind::NODE).len(), NEIGHBOURS_RECORDS + 1);
    assert!(matches!(store.verify_log(), ChainVerify::Intact { .. }), "{:?}", store.verify_log());
}

fn open(dir: &Path) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

fn settle(store: &Store, dir: &Path, cache: &std::sync::Arc<engram_store::paged::BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
}

/// A paged store keeping the change feed's window below its checkpoint: the
/// purge's pass after its compaction keeps the neighbour's records and takes
/// the purged tenant's superseded ones; a checkpoint after it rotates the
/// file across where the rewrite ended, and the directory reopens.
#[test]
fn a_purge_of_a_paged_stores_window_below_its_checkpoint_keeps_the_records_its_store_still_holds() {
    let d = Dir::new("paged");
    let (store, cache) = open(&d.0);
    store.set_log_kept_at_checkpoint(u64::MAX);
    let points = history(&store);
    store.request_history_purge_of(PURGED.0, PURGED.1);
    settle(&store, &d.0, &cache);
    assert_eq!(
        in_memory(&store, NEIGHBOUR, Kind::NODE).len(),
        NEIGHBOURS_RECORDS,
        "the premise: the window is kept across the checkpoint"
    );
    store.compact_paged_purging(&d.0, &cache, None).expect("the purge's compaction");
    let after = store.now_ts();
    let len = store.log_len();
    store.purge_log_window();
    assert_kept_and_dropped(&store, "paged", &points, after, len);

    // A write after the purge, and a checkpoint past it: the file is rotated
    // across where the rewrite ended, and the directory opens again.
    put(&store, NEIGHBOUR, Kind::NODE, 99, "after");
    settle(&store, &d.0, &cache);
    put(&store, NEIGHBOUR, Kind::NODE, 100, "in the log");
    assert!(matches!(store.verify_log(), ChainVerify::Intact { .. }), "{:?}", store.verify_log());
    drop((store, cache));
    let (reopened, _cache) = open(&d.0);
    let v = engram_store::with_key_view(engram_store::MaintenanceView::graph(NEIGHBOUR.0, NEIGHBOUR.1), || {
        reopened.get(&at(NEIGHBOUR, Kind::NODE), &100u32.to_be_bytes())
    });
    assert_eq!(v.as_deref(), Some(&b"in the log"[..]), "the write the reopened log replays");
}

/// A shredded realm's purge — which names no graph's superseded versions,
/// only the realm's rows — takes every record of the realm and no other
/// tenant's: the neighbour's updates and deletions stay, and its positions
/// are answered.
#[test]
fn a_shredded_realms_purge_takes_its_records_and_no_other_tenants_history() {
    let store = Store::new();
    let points = history(&store);
    store.drop_realm_rows(PURGED.0);
    assert!(store.take_history_purge(), "the premise: the realm's drop asks for a purge");
    let pass = store.history_purge_pass();
    store.seal();
    store.compact_all();
    store.purge_log_window();
    store.history_purge_done(pass);
    assert!(in_memory(&store, PURGED, Kind::NODE).is_empty(), "the shredded realm's records are still in memory");
    assert_eq!(
        in_memory(&store, NEIGHBOUR, Kind::NODE).len(),
        NEIGHBOURS_RECORDS,
        "a realm's shred took the neighbour's updates and deletions from the log in memory"
    );
    assert!(
        !store.log_released_after(NEIGHBOUR.0, NEIGHBOUR.1, points.before_neighbour, u64::MAX),
        "a realm's shred refused the neighbour's position"
    );
}

/// A purge asked by a caller that names no graph takes every graph's
/// superseded versions, as a data directory's rewrite does: what it was
/// asked to drop may be any tenant's. The neighbour's position before its
/// update is then refused, as the purged tenant's is.
#[test]
fn a_purge_that_names_no_graph_takes_every_graphs_superseded_versions() {
    let store = Store::new();
    let points = history(&store);
    store.request_history_purge();
    store.seal();
    store.compact_all();
    store.purge_log_window();
    // Of the neighbour's records, its 25 updates and the 15 nodes it never
    // touched again stay: the versions they superseded, and the deleted
    // nodes, whose keys the compaction dropped, go.
    assert_eq!(
        in_memory(&store, NEIGHBOUR, Kind::NODE).len(),
        25 + 15,
        "a purge that names no graph left the neighbour's superseded versions in memory"
    );
    assert!(
        store.log_released_after(NEIGHBOUR.0, NEIGHBOUR.1, points.before_neighbour, u64::MAX),
        "the neighbour's position before versions the purge took is answered"
    );
}

/// The graphs a purge names are still named when a pass that took it gives up
/// and asks it again, and no longer once a pass is done: a later purge that
/// names none of them leaves their superseded versions in memory.
#[test]
fn a_purge_asked_again_still_names_its_graphs_until_a_pass_is_done() {
    let store = Store::new();
    history(&store);
    store.request_history_purge_of(PURGED.0, PURGED.1);
    assert!(store.take_history_purge());
    // The pass gave up — another compaction was running — and asks again.
    store.request_history_purge_again();
    assert!(store.take_history_purge());
    let pass = store.history_purge_pass();
    store.seal();
    store.compact_all();
    store.purge_log_window();
    store.history_purge_done(pass);
    assert!(
        in_memory(&store, PURGED, Kind::NODE).iter().all(|e| e.payload.windows(6).any(|w| w == b"second")),
        "a purge asked again forgot the graph it was to purge"
    );
    // Served: the next purge, a realm's drop elsewhere, names no graph.
    for i in 0..50 {
        put(&store, PURGED, Kind::NODE, i, "third");
    }
    store.drop_realm_rows(Realm(99));
    put(&store, (Realm(99), Namespace(1)), Kind::NODE, 0, "doomed");
    store.drop_realm_rows(Realm(99));
    store.seal();
    store.compact_all();
    store.purge_log_window();
    assert_eq!(
        in_memory(&store, PURGED, Kind::NODE).len(),
        100,
        "a purge done still named the graph it served: a later purge took its superseded versions"
    );
}

/// The record beside the log that a purge is owed.
fn record(d: &Dir) -> PathBuf {
    engram_store::history_purge_record(&d.0.join("engram.wal"))
}

/// The reopened store's window, written after the open, kept across a
/// checkpoint, then the pass of the purge the reopened store asked again.
fn reopened_and_purged(d: &Dir, shape: &str) -> (Store, Points, u64, u64) {
    let (store, cache) = open(&d.0);
    store.set_log_kept_at_checkpoint(u64::MAX);
    assert!(store.take_history_purge(), "{shape}: the reopened store did not ask the owed purge again");
    let points = history(&store);
    settle(&store, &d.0, &cache);
    store.compact_paged_purging(&d.0, &cache, None).expect("the purge's compaction");
    let after = store.now_ts();
    let len = store.log_len();
    store.purge_log_window();
    drop(cache);
    (store, points, after, len)
}

/// A purge asked for one graph and owed across a restart — asked, and the
/// store stopped before the pass that serves it — still names that graph when
/// the reopened store asks it again: the record beside the log says whose
/// superseded versions it takes, and the window the reopened store keeps
/// loses that graph's and no other's (ledger L-1805). It named none, and the
/// purge asked again took every graph's.
#[test]
fn a_purge_owed_across_a_restart_takes_only_the_graphs_it_names_from_the_window() {
    let d = Dir::new("owed");
    {
        let (store, _cache) = open(&d.0);
        put(&store, PURGED, Kind::NODE, 0, "shredded");
        store.request_history_purge_of(PURGED.0, PURGED.1);
        assert!(record(&d).exists(), "the premise: the purge is recorded as owed");
    }
    let (store, points, after, len) = reopened_and_purged(&d, "named");
    assert_kept_and_dropped(&store, "owed across a restart", &points, after, len);
}

/// A record that does not say whose history its purge takes — one an earlier
/// build wrote, or one cut short — is read as every graph's, as it was: a
/// purge that takes too much costs windowed history, one that takes too
/// little leaves what it was to drop in memory.
#[test]
fn a_record_that_does_not_say_whose_history_its_purge_takes_is_every_graphs() {
    for (shape, text) in [
        ("an earlier build's", &b"engram: a history purge is owed; the next start of this directory runs it\n"[..]),
        ("cut short", &b"engram: a history purge is owed; the next start of this directory runs it\ngraph 7 1\n"[..]),
        ("empty", &b""[..]),
    ] {
        let d = Dir::new("unsaid");
        drop(open(&d.0));
        std::fs::write(record(&d), text).expect("the record");
        let (store, _, _, _) = reopened_and_purged(&d, shape);
        assert_eq!(
            in_memory(&store, NEIGHBOUR, Kind::NODE).len(),
            25 + 15,
            "{shape}: a record that does not say whose history its purge takes left the neighbour's superseded \
             versions in memory"
        );
    }
}

/// The record names each graph a purge is asked for until there are more than
/// a record holds, and every graph's from then on: ten thousand tenants'
/// purges asked between two passes keep it to a bounded size, and a restart
/// still takes the history of every graph they named.
#[test]
fn a_purge_asked_of_ten_thousand_graphs_keeps_its_record_bounded() {
    let d = Dir::new("many");
    {
        let (store, _cache) = open(&d.0);
        for r in 0..10_000u32 {
            store.request_history_purge_of(Realm(1_000 + r), Namespace(1));
        }
        let bytes = std::fs::metadata(record(&d)).expect("the record").len();
        assert!(bytes < 32 * 1024, "the record of ten thousand graphs' purges holds {bytes} bytes");
    }
    // Every graph's: the neighbour, which no purge named, loses its
    // superseded versions as every other graph does.
    let (store, _, _, _) = reopened_and_purged(&d, "ten thousand");
    assert_eq!(in_memory(&store, NEIGHBOUR, Kind::NODE).len(), 25 + 15);
}

/// The graphs the record that a purge is owed names, as its file says them.
fn recorded_graphs(d: &Dir) -> Vec<String> {
    std::fs::read_to_string(record(d))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("graph ") || *l == "every")
        .map(str::to_string)
        .collect()
}

/// A caller that deletes in many steps and asks for its purge once, at their
/// end — a column shred, an `ENCRYPT`'s backfill, a reseal, the start's
/// keying of unique-constraint markers — owes the purge beside the log before
/// its first delete commits, so a stop before its ask leaves the purge to the
/// next start. A storage pass serving another purge, which took it before
/// that owe, ended between the owe and the ask, and its end removed the
/// record: an owe set nothing the pass's end looked at, and the pass's
/// compaction cut came before the caller's deletes. A stop then lost the
/// purge, and what the deletes left — a shredded column's plaintext, unkeyed
/// marker digests — stayed in the files until some unrelated purge (ledger
/// L-1863). The pass's end keeps the record, naming the graph owed since it
/// took its purge.
#[test]
fn a_purge_owed_after_a_pass_took_one_outlives_that_passs_end() {
    let d = Dir::new("owed-after-take");
    {
        let (store, _cache) = open(&d.0);
        // A pass takes another graph's purge…
        store.request_history_purge_of(NEIGHBOUR.0, NEIGHBOUR.1);
        assert!(store.take_history_purge(), "the premise: a purge was asked");
        let pass = store.history_purge_pass();
        // …a caller owes its graph's purge before its first delete commits,
        // after the pass's cut, and the pass ends before the caller asks.
        let owed = store.owe_history_purge_of(PURGED.0, PURGED.1);
        store.history_purge_done(pass);
        assert!(
            recorded_graphs(&d).iter().any(|l| l == "graph 7 1" || l == "every"),
            "a pass that ended after a caller owed its purge, and before it asked, removed the record of it: a stop \
             now loses the purge ({:?})",
            recorded_graphs(&d)
        );
        // The process stops: what the caller owed goes with it, and the
        // record the pass's end kept is what the next start finds.
        drop((owed, store));
    }
    // A stop before the caller asks: the next start asks for the purge.
    let (store, _cache) = open(&d.0);
    assert!(store.take_history_purge(), "the start after the stop did not ask for the purge the caller owed");
}

/// The caller that owed its purge before the pass took one — an `ENCRYPT`'s
/// backfill owes it once, before its first batch, and asks at its end — goes
/// on committing deletes after the pass's cut: the pass's end keeps the
/// record of the purge it owes until it asks. Once it has asked, a pass that
/// takes that purge removes the record, and the next start asks for nothing.
#[test]
fn a_purge_owed_by_a_caller_that_has_not_asked_outlives_a_pass_that_ends_meanwhile() {
    let d = Dir::new("owed-not-asked");
    {
        let (store, _cache) = open(&d.0);
        // The backfill owes its graph's purge; another graph's is asked, and
        // a pass takes and serves it while the backfill's batches go on.
        let owed = store.owe_history_purge_of(PURGED.0, PURGED.1);
        store.request_history_purge_of(NEIGHBOUR.0, NEIGHBOUR.1);
        assert!(store.take_history_purge());
        let pass = store.history_purge_pass();
        store.history_purge_done(pass);
        assert!(
            recorded_graphs(&d).iter().any(|l| l == "graph 7 1" || l == "every"),
            "a pass that ended while a caller that owed its purge had not asked removed the record of it ({:?})",
            recorded_graphs(&d)
        );
        drop((owed, store));
    }
    // A stop before the backfill asked: the next start asks for the purge,
    // and the pass that serves it removes the record.
    {
        let (store, _cache) = open(&d.0);
        assert!(store.take_history_purge(), "the start after the stop did not ask for the purge the caller owed");
        let pass = store.history_purge_pass();
        store.history_purge_done(pass);
        assert!(!record(&d).exists(), "the pass that served the owed purge left its record");
    }
    // In one process: the caller owes, asks at its end, and the pass that
    // takes it is done; nothing is owed after it.
    {
        let (store, _cache) = open(&d.0);
        assert!(!store.take_history_purge(), "a purge served was asked again at the next start");
        let owed = store.owe_history_purge_of(PURGED.0, PURGED.1);
        owed.ask();
        assert!(store.take_history_purge());
        let pass = store.history_purge_pass();
        store.history_purge_done(pass);
        assert!(!record(&d).exists(), "a purge owed, asked and served left its record");
    }
    let (store, _cache) = open(&d.0);
    assert!(!store.take_history_purge());
}

/// A caller that owed its graph's purge and then failed before it asked — an
/// `ENCRYPT`'s backfill cancelled between batches, a shred whose commit lost
/// every attempt, a reseal whose catalogue commit failed, a keying refused a
/// key part way — left the graph owed for the life of the process: only its
/// ask ended an owe. Every pass's end kept the record naming it, and every
/// later compaction retired the graph's superseded versions against its full
/// watermark, whatever the change feed's window, and lifted the floor of every
/// tenant's point-in-time reads with it (ledger L-1863's re-review). What its
/// batches committed needs the purge all the same: an owe is asked for on
/// every way out, as what the caller holds of it is dropped, and the pass that
/// takes the ask serves it.
#[test]
fn a_purge_owed_by_a_caller_that_failed_before_it_asked_is_asked_and_served() {
    let d = Dir::new("owed-failed");
    let store = Store::open_wal(&d.0.join("engram.wal")).expect("a data directory's log");
    // The caller owes its graph's purge, a batch of its deletes commits, and
    // it fails before its ask, dropping what it owes on its way out.
    let owed = store.owe_history_purge_of(PURGED.0, PURGED.1);
    put(&store, PURGED, Kind::NODE, 0, "replaced");
    drop(owed);
    assert!(
        store.take_history_purge(),
        "a caller that owed its graph's purge and failed before it asked left the purge unasked: what its batches \
         committed stays in the files"
    );
    let pass = store.history_purge_pass();
    store.seal();
    store.compact_all();
    store.history_purge_done(pass);
    assert!(
        !record(&d).exists(),
        "the pass that served the purge of a caller that failed left its record, naming {:?}",
        recorded_graphs(&d)
    );
    // Nothing is owed: a compaction under the change feed's window keeps the
    // graph's before-images in it, and every tenant's point-in-time reads.
    let before = store.now_ts();
    let window = store.log_len();
    for i in 0..10 {
        put(&store, PURGED, Kind::NODE, i, "in the window");
    }
    store.truncate_log_below(window);
    store.seal();
    store.compact_all();
    assert!(
        store.before_images_retired_below(PURGED.0, PURGED.1) <= before,
        "a graph whose caller failed is still owed a purge after the pass that served it: a compaction retired its \
         before-images in the change feed's window, up to {} past {before}",
        store.before_images_retired_below(PURGED.0, PURGED.1)
    );
    assert!(
        store.view_floor() <= before,
        "a graph whose caller failed is still owed a purge after the pass that served it: a compaction lifted every \
         tenant's point-in-time floor to {} past {before}",
        store.view_floor()
    );
}

/// Two callers owe one graph's purge — the backfill of one property's
/// `ENCRYPT` and the deletion of another's shredded plaintext, or the start's
/// keying of its markers beside a backfill resumed — and the first to finish
/// asks while the other still deletes. Each owe is its own: the graph stays
/// owed, and a pass that ends meanwhile keeps its record, until both have
/// asked. Had the first ask ended the graph's owe, that pass would have
/// removed the record, though the other's deletes after its compaction cut
/// were not in it, and a stop would have lost their purge.
#[test]
fn a_graph_owed_by_two_callers_stays_owed_until_both_have_asked() {
    let d = Dir::new("owed-twice");
    let (store, _cache) = open(&d.0);
    let first = store.owe_history_purge_of(PURGED.0, PURGED.1);
    let second = store.owe_history_purge_of(PURGED.0, PURGED.1);
    first.ask();
    assert!(store.take_history_purge(), "the premise: the first caller asked");
    let pass = store.history_purge_pass();
    store.history_purge_done(pass);
    assert!(
        recorded_graphs(&d).iter().any(|l| l == "graph 7 1" || l == "every"),
        "a pass that ended after one of two callers owing a graph's purge asked removed the record, the other still \
         deleting ({:?})",
        recorded_graphs(&d)
    );
    second.ask();
    assert!(store.take_history_purge(), "the second caller's ask asked for nothing");
    let pass = store.history_purge_pass();
    store.history_purge_done(pass);
    assert!(!record(&d).exists(), "the pass after both callers asked left the record, naming {:?}", recorded_graphs(&d));
}

/// The server's maintenance tick takes a purge before it learns whether a
/// background compaction is running, and asks it again when one is. A
/// running pass that took an earlier purge and ended between the two found
/// no purge asked since: it cleared what the purges asked named and removed
/// their record, and the purge asked again named no graph. Since a released
/// window holds compaction below its oldest record but for the graphs a purge
/// names (ledger L-1864), the next pass's compaction then kept the shredded,
/// backfilled, resealed or keyed graph's superseded versions in the files,
/// and its end removed the record as served. A pass's end leaves named what
/// was asked after its take.
#[test]
fn a_pass_that_ends_after_a_later_tick_took_a_purge_leaves_that_purges_graph_named() {
    let store = Store::new();
    let newest = |store: &Store| {
        engram_store::with_key_view(engram_store::MaintenanceView::graph(PURGED.0, PURGED.1), || {
            store.get_at(&at(PURGED, Kind::NODE), &0u32.to_be_bytes(), store.now_ts())
        })
    };
    for i in 0..10 {
        put(&store, PURGED, Kind::NODE, i, "first");
    }
    let before_second = store.now_ts();
    let second = store.log_len();
    for i in 0..10 {
        put(&store, PURGED, Kind::NODE, i, "second");
    }
    // The window: the log released below the second writes, which it holds.
    store.truncate_log_below(second);
    assert!(store.log_earliest() > 0, "the premise: the log was released");
    // A pass takes another graph's purge, and runs.
    store.request_history_purge_of(NEIGHBOUR.0, NEIGHBOUR.1);
    assert!(store.take_history_purge());
    let running = store.history_purge_pass();
    // The graph's purge is asked, and the next tick takes it, finds a
    // compaction running, and — once the running pass has ended — asks again.
    store.request_history_purge_of(PURGED.0, PURGED.1);
    assert!(store.take_history_purge());
    store.history_purge_done(running);
    store.request_history_purge_again();
    // The pass that serves it.
    assert!(store.take_history_purge());
    let pass = store.history_purge_pass();
    store.seal();
    store.compact_all();
    store.history_purge_done(pass);
    let kept = engram_store::with_key_view(engram_store::MaintenanceView::graph(PURGED.0, PURGED.1), || {
        store.get_at(&at(PURGED, Kind::NODE), &0u32.to_be_bytes(), before_second)
    });
    assert_eq!(
        kept, None,
        "the purge asked of the graph, taken by a tick that found a pass running and asked again after that pass \
         ended, kept the graph's superseded version in the files"
    );
    assert_eq!(newest(&store).as_deref(), Some(&b"second"[..]), "the control: the graph's newest version stays");
}

/// The same tick, in the record beside the log: a caller owes its graph's
/// purge and asks for it while a pass that took an earlier purge runs, a
/// tick takes the ask, and the running pass ends. Its end found no purge
/// asked since, and the graph no longer owed by a caller still deleting, so
/// it removed the record; a stop before the tick asked again lost the purge
/// (ledger L-1863's review).
#[test]
fn a_purge_asked_while_a_pass_runs_outlives_that_passs_end_when_a_tick_took_it() {
    let d = Dir::new("asked-taken-meanwhile");
    {
        let (store, _cache) = open(&d.0);
        store.request_history_purge_of(NEIGHBOUR.0, NEIGHBOUR.1);
        assert!(store.take_history_purge(), "the premise: a pass takes a purge");
        let running = store.history_purge_pass();
        store.owe_history_purge_of(PURGED.0, PURGED.1).ask();
        assert!(store.take_history_purge(), "the premise: a tick takes the caller's ask");
        store.history_purge_done(running);
        assert!(
            recorded_graphs(&d).iter().any(|l| l == "graph 7 1" || l == "every"),
            "a pass that ended after a tick took a purge asked since its own take removed the record of it ({:?})",
            recorded_graphs(&d)
        );
    }
    let (store, _cache) = open(&d.0);
    assert!(store.take_history_purge(), "the start after the stop did not ask for the purge the tick took");
}

/// A pass that took its purge and gave up — its log's records released under
/// its rewrite (`Store::purge_log_history`), which then asks the purge again
/// and reports nothing to rewrite — still reaches its end, and that end
/// keeps the record: the purge asked again is asked after the pass's take,
/// whatever it was first asked before.
#[test]
fn a_purge_its_own_pass_asked_again_outlives_that_passs_end() {
    let d = Dir::new("asked-again");
    {
        let (store, _cache) = open(&d.0);
        store.request_history_purge_of(PURGED.0, PURGED.1);
        assert!(store.take_history_purge());
        let pass = store.history_purge_pass();
        store.request_history_purge_again();
        store.history_purge_done(pass);
        assert!(
            recorded_graphs(&d).iter().any(|l| l == "graph 7 1" || l == "every"),
            "a pass that asked its purge again removed the record of it at its end ({:?})",
            recorded_graphs(&d)
        );
    }
    let (store, _cache) = open(&d.0);
    assert!(store.take_history_purge(), "the start after the stop did not ask for the purge asked again");
}

/// A record that a purge is owed names at most sixteen graphs, and every
/// graph's past them; the purge asked in the same process still takes only
/// the graphs named. A pass that ended with more than sixteen graphs owed —
/// the start's keying of unique-constraint markers owes one for each graph it
/// moves, and a maintenance pass ends while it runs — narrowed the purges
/// asked in memory to the record's form, every graph's: each later
/// compaction then retired every tenant's superseded versions against its
/// full watermark, whatever the change feed's window, and each later window
/// purge took every tenant's superseded records out of memory and refused
/// their positions. A neighbour no purge named lost its change-feed window.
#[test]
fn a_pass_that_ends_with_more_graphs_owed_than_a_record_names_takes_no_other_graphs_history() {
    let store = Store::new();
    // A record of a third tenant, released from the log: the window, which
    // holds the neighbour's history and the purged tenant's.
    put(&store, (Realm(98), Namespace(1)), Kind::NODE, 0, "released");
    let window = store.log_len();
    let points = history(&store);
    store.truncate_log_below(window);
    // A pass takes the purged graph's purge, and seventeen graphs are owed
    // while it runs, their callers still deleting as it ends.
    store.request_history_purge_of(PURGED.0, PURGED.1);
    assert!(store.take_history_purge(), "the premise: a purge was asked");
    let pass = store.history_purge_pass();
    let owed = (0..17u32)
        .map(|r| store.owe_history_purge_of(Realm(1_000 + r), Namespace(1)))
        .collect::<Vec<_>>();
    store.history_purge_done(pass);
    // The owing callers ask at their end, and the purged graph's purge is
    // asked again; the next pass serves them.
    for owed in owed {
        owed.ask();
    }
    store.request_history_purge_of(PURGED.0, PURGED.1);
    assert!(store.take_history_purge());
    let pass = store.history_purge_pass();
    store.seal();
    store.compact_all();
    let after = store.now_ts();
    let len = store.log_len();
    store.purge_log_window();
    store.history_purge_done(pass);
    assert_kept_and_dropped(&store, "more graphs owed than a record names", &points, after, len);
    assert!(
        store.before_images_retired_below(NEIGHBOUR.0, NEIGHBOUR.1) < points.before_second,
        "the neighbour's before-images were taken as retired up to the purge's watermark ({}), though no purge \
         named it",
        store.before_images_retired_below(NEIGHBOUR.0, NEIGHBOUR.1)
    );
}

/// Each graph a record names costs a rewrite of it, synced with its
/// directory, under the lock every purge asked takes. The start's keying of
/// unique-constraint markers in a directory just opted in to encryption owes
/// a purge for every graph whose markers it moves, before their deletes
/// commit, and at ten thousand such graphs that rewrote the record 1,025
/// times, the last ones about 28 KB each. The record names a few graphs, and
/// every graph's past them, so it is rewritten a few times however many are
/// owed between two passes.
#[test]
fn ten_thousand_graphs_owed_a_purge_between_two_passes_rewrite_its_record_a_few_times() {
    let d = Dir::new("rewrites");
    let (store, _cache) = open(&d.0);
    // Each caller still deleting: what it owes is held, as the start's
    // keying pass holds each graph's until the pass ends.
    let (owed, trace) = engram_observe::with_trace(|| {
        (0..10_000u32)
            .map(|r| store.owe_history_purge_of(Realm(1_000 + r), Namespace(1)))
            .collect::<Vec<_>>()
    });
    let rewrites = trace.counters().get("store.history purges recorded as owed").copied().unwrap_or(0);
    assert!(
        (1..=17).contains(&rewrites),
        "ten thousand graphs owed a purge between two passes rewrote its record {rewrites} times"
    );
    let bytes = std::fs::metadata(record(&d)).expect("the record").len();
    assert!(bytes < 1024, "the record holds {bytes} bytes");
    assert!(std::fs::read_to_string(record(&d)).expect("the record").lines().any(|l| l == "every"));
    // Each asked as its caller ends: the record says every graph's already,
    // and is not rewritten again.
    let ((), trace) = engram_observe::with_trace(|| drop(owed));
    let rewrites = trace.counters().get("store.history purges recorded as owed").copied().unwrap_or(0);
    assert_eq!(rewrites, 0, "ten thousand owed purges asked rewrote the record {rewrites} times");
}
