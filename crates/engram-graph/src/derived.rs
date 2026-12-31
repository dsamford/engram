//! Derived structures — the one rule, written once.
//!
//! A graph keeps many structures DERIVED from its store: label memberships,
//! range indexes, adjacency tables, degree tables, BFS memos. Each is a cache
//! of some SOURCE (a label's membership rows, a property's values, one
//! relationship type's adjacency rows) and is correct exactly as long as that
//! source has not changed since the structure was built.
//!
//! # The defect this module exists to end
//!
//! Six times in one day the same defect was found in six different caches,
//! and three times since — in a test that was watching for it, in a lever
//! nothing could reach, and in a benchmark too short to see the event it was
//! run to measure:
//!
//! 1. **Validity keyed on the wrong clock.** A cache compared its build clock
//!    to the store's GLOBAL commit clock, which every write advances — so a
//!    write to an unrelated structure invalidated it. A `SET n.hits` rebuilt
//!    the label membership; a `CREATE (:Message)` reset the adjacency probe
//!    gate so every traversal, over relationship types the write never
//!    touched, bypassed a current table for its first 1,024 hops.
//! 2. **Catch-up by copy.** Applying a delta of five ids copied the whole
//!    label. O(label) per read after a write.
//! 3. **Deltas consumed by the first reader.** The first stale reader took the
//!    delta; a concurrent reader on another worker found none and fell to a
//!    full rebuild under the store's read lock, stalling every writer. Worse,
//!    a rebuild at an older epoch could be published over a newer catch-up
//!    and lose a row — a correctness fault, reachable.
//!
//! Every one was fixed as a special case, and the next cache had it again.
//!
//! There is a fourth, and it is the one this list did not warn about: **a
//! SCOPED structure has more than one source, and its currency test must read
//! them all.** A trigram index built over a label's members, keyed on the
//! indexed property's epoch, was judged current after `SET n:File` — the node
//! joined the label, no property was written, and every text predicate
//! silently omitted the row. The guard existed, was checked, and measured the
//! wrong quantity, which is worse than a missing guard because a missing guard
//! gets noticed. A structure derived from N sources needs the newest of N
//! epochs, and a change to a source the log cannot express forces a rebuild
//! rather than a catch-up.
//!
//! And a fifth, which is the same defect wearing different clothes: **an
//! estimate that is safe where it feeds a BUDGET is not safe where it meets a
//! THRESHOLD.** A cheap upper bound consumed as `min(cost, share)` costs at
//! worst a smaller slice; the same bound compared against a ceiling FLIPS the
//! decision, and a repair that was always taken becomes a decline. Which
//! consumers a number has is a grep, not a memory — and the reverse holds too:
//! moving a decision onto a cheap estimate is sound exactly when its consumer
//! is a comparison rather than a ceiling.
//!
//! Every one of these is the same sentence: THE GUARD EXISTED, WAS CHECKED,
//! AND MEASURED THE WRONG QUANTITY. That is worse than a missing guard,
//! because a missing guard gets noticed.
//!
//! And a sixth, which is that sentence turned on the TESTS rather than on the
//! guards: **a differential is evidence only once the path it compares has
//! been shown to run, and its inputs to tell the two arms apart.** The
//! algorithm layer's width-invariance test compared PageRank at seven widths
//! and was green while `ScopedExec::for_each` was never called at all — the
//! morsel arithmetic varied, the execution did not — and stayed green under a
//! deliberately broken merge, because the corpus was regular enough that the
//! answer was uniform and a permutation of it was itself. Green is not the
//! property. Ask what the test would have to see to fail, then arrange for it
//! to see it: assert the seam was crossed (from the TEST's side — a `counted!`
//! inside a worker records onto that thread and is dropped), and assert the
//! inputs discriminate, before believing what the comparison proves.
//! `docs/book/src/architecture/graph-algorithms.md` works the case.
//!
//! There is a sharper form of that, found the hard way in the ordering test:
//! **a PROXY metric can be silently invalidated by a change to the very
//! mechanism it proxies for.** `order_by_peak_not_by_next_step` priced a plan
//! by `graph.adjacency tables reused`, which tracked plan work only because
//! every fold close probed the table once per row. The hoisted close reads one
//! bound row per BINDING, so thousands of probes became one lookup and the
//! counter — still counting exactly what it always counted — stopped standing
//! for the quantity under test. The test went red about its subject while
//! being wrong about its evidence.
//!
//! Note how this differs from the fourth and fifth defects: there a guard
//! measured the wrong quantity from the start. Here the metric was right when
//! written and was retired by a change elsewhere, silently, with no site to
//! grep. The defence is to prefer a metric the mechanism under test CANNOT
//! move — the fold's walk count is invariant under the hoist, because the
//! hoist changes what a walk costs and never how many there are — and, when a
//! differential flips after an unrelated change, to ask whether the measure
//! still means what it meant before assuming the subject regressed.
//!
//! And a seventh, about the OVERLAY rather than the currency test, which is
//! here because the FIX was wrong and the measurement said so: **before
//! enlarging a structure to make a rare operation rarer, check what the
//! frequent operation pays for the size.**
//!
//! The trigram index folds its overlay into a new base past a threshold, and
//! that threshold is a constant inherited from the range index whose UNITS did
//! not survive the copy — a range write contributes one overlay entry, a
//! trigram write contributes one per distinct trigram, about a hundred. So the
//! fold arrived a hundred times too often and each arrival rebuilt the base on
//! a reader's thread: a 236 ms spike against a 0.9 ms median.
//!
//! The textbook repair is to fold at a FRACTION of the base, so O(base) work
//! buys O(base) insertions. On a 500-pair benchmark it looked like a 63x win
//! on the maximum. Over 5,000 pairs it measured a **5.5x median regression and
//! 2.6x the wall time**, and was reverted. Two reasons, both invisible in the
//! short run: a catch-up begins `self.clone()`, so the overlay is DEEP-COPIED
//! on every stale read and a larger overlay charges the frequent operation to
//! spare the rare one; and the large thresholds did not make the fold cheap,
//! they meant no fold occurred within the run at all. The spike was postponed,
//! not amortised, and would land larger.
//!
//! Two rules, then. Amortisation arguments assume the enlarged structure is
//! free to carry; where it is copied per read, the assumption fails and the
//! arithmetic inverts. And **a benchmark shorter than the period of the event
//! it is measuring reports the event's absence as its cure** — the 500-pair
//! run was not weak evidence for the fraction, it was evidence for the
//! opposite, read backwards.
//!
//! What did fix it was making the fold CHEAP rather than RARE — merge the two
//! already-ordered inputs instead of re-sorting their concatenation, and share
//! a document's key across its entries behind an `Arc` so rebuilding the base
//! is a refcount bump per entry rather than a heap allocation. Maximum 239 ms
//! to 60-84 ms, and the median and the throughput improved TOO, which is the
//! signature of removing work rather than moving it. When a change helps one
//! metric and hurts another, that is the shape of a trade; when it helps all
//! of them, something was simply being wasted.
//!
//! This module is the general case. A derived structure is:
//!
//! - **a [`ChangeLog`]** of its source — append-only, stamped with the commit
//!   timestamp of each change, carrying the source's own epoch. Readers apply
//!   entries newer than their snapshot and **never consume**; two concurrent
//!   readers apply the same entries and publish the same result. Entries are
//!   pruned only behind a published snapshot, so nothing a live snapshot needs
//!   is ever dropped. A change that cannot be expressed as an entry (an
//!   overflow, a write inside a transaction) is a `touch`, which raises the
//!   floor and forces a rebuild for anything older — the conservative
//!   direction, and the only one.
//! - **a [`Slot`]** holding the current snapshot, published **monotonically**:
//!   an older-epoch build can never overwrite a newer one.
//! - **a [`SingleFlight`]** guard around the BUILD path only, ONE PER SLOT,
//!   so N workers that miss at once on the same structure do one rebuild,
//!   not N, and a build of one structure never holds up a builder of another.
//! - a snapshot that applies a delta in **O(delta)**, not O(base) — a shared
//!   immutable base plus a SMALL overlay, folded on a threshold sized by what
//!   the overlay costs to carry rather than by what the fold costs to run
//!   (the seventh defect above; [`MembersView`] is the reference
//!   implementation for id sets).
//!
//! # The reader protocol
//!
//! ```text
//! snap = slot.load()
//! if snap.at >= log.epoch            -> current, use it            (no lock)
//! else if log.covers(snap.at)        -> take log.delta_since(snap.at) and
//!                                       fenced(log.epoch)  (log lock; see the fence),
//!                                       apply the delta, publish  (no lock)
//! else                               -> reload slot (someone published); if still uncovered,
//!                                       enter SingleFlight and re-check:
//!                                         snap.at >= epoch      -> the winner's, use it
//!                                         log.covers(snap.at)   -> the winner's, published
//!                                                                  FENCED below the epoch:
//!                                                                  catch up from the log,
//!                                                                  never rescan
//!                                         else                  -> build: at = now_ts()
//!                                                                  BEFORE the scan,
//!                                                                  publish at fenced(at)
//!                                                                  read AFTER it
//! ```
//!
//! The epoch a catch-up is stamped with is the log's epoch READ UNDER THE
//! LOG'S LOCK, in the same critical section as the entries, then clamped
//! below every in-flight writer (`Graph::fenced`, next section) in that same
//! section. The entries are TAKEN in that section and READ after it: a
//! [`LogDelta`] holds them by handle, fixed when it is taken, so the stamp
//! describes it exactly and no writer waits while it is read. A catch-up
//! that reads several logs — a term, vector or sparse index reads each of
//! its properties' and labels' — looks at them one after another, each in
//! its own section, and is stamped with the newest of those clamped epochs
//! held to what its earliest look can vouch for: the store's clock at that
//! look, clamped the same way (`CatchUpStamp`, ledger L-1520). A write to
//! an earlier log after its look, below a later log's epoch, is in no delta
//! the catch-up took, and only that hold has the next reader catch it up. A build's stamp is `now_ts()` read BEFORE the scan (every change
//! at or below it has rows the scan sees), clamped AFTER the scan. Reading
//! the clock separately from the entries is the stale-stamp hazard: a reader
//! that took `now_ts()` after a write's rows committed but before the write
//! logged them would stamp a snapshot as newer than a change it does not
//! contain, and then be judged current for ever.
//!
//! The loser's re-check behind `SingleFlight` has THREE arms, not two, because
//! of the clamp: the winner's publish is below the epoch whenever any writer
//! was in flight when it published, so `snap.at >= epoch` alone would judge
//! a table walked a moment ago stale and walk it again — N workers missing
//! at once did N builds, serially. The entries above the winner's stamp are
//! exactly the in-flight writers' rows (the winner pruned only below its
//! stamp), so the loser repairs from them, and only a snapshot the log no
//! longer reaches (or one the repair gate declines) is rebuilt.
//!
//! # The write fence — why a publish stamp is CLAMPED, not just read
//!
//! Reading the epoch under the lock is necessary and was not sufficient. A
//! writer commits its rows at commit ts `t` and only THEN records its log
//! entry; between the two, another writer can commit at `t' > t` and record
//! first, moving the epoch to `t'`. A catch-up that runs in that window
//! publishes at `t'`, prunes behind it — and the late entry, stamped `t ≤ t'`
//! (or folded up to `t'`), is below `since(t')` for every reader after. The
//! row is in the store and in no snapshot, for ever: `Slot::publish` is
//! monotone, so nothing older can displace the snapshot that missed it.
//! Measured: 2 writers + the maintenance refresh, 4,847 adjacency and
//! 431,164 membership bounds violations and a settled `:Message` membership
//! 24 short of the acknowledged count while a direct store walk had every
//! row (`tests/derived_refresh_concurrent.rs`).
//!
//! The fix is a LOW-WATER MARK the graph keeps (`Graph::inflight`): every
//! direct writer and every committing transaction registers the visible
//! clock `r` it observed BEFORE its first row write and unregisters AFTER
//! its entries are recorded; its rows and entries are stamped `t > r`. A
//! publisher reads the lowest registered `r` in the same critical section
//! as the log's epoch and publishes at `min(epoch, r)`. Every entry a still
//! in-flight writer will record is then stamped above the publish stamp and
//! inside `since(at)` of the next catch-up. Scan-built snapshots take the
//! same clamp (the registry read AFTER the walk, so a writer registering
//! later has `r` at or past the walk's clock): with it, no entry is ever
//! recorded at or below a stamp a published snapshot has pruned behind, and
//! [`ChangeLog::record`] treats one that is as an invariant violation — the
//! log is POISONED (entries dropped, floor raised, counted) and the graph
//! retracts the affected snapshots so the next reader rebuilds from the
//! store rather than trusting a repair. Fail closed.
//!
//! # House rules honoured
//!
//! No `unsafe`; no clock or thread; `VecDeque`/`BTreeMap` only (no `HashMap`
//! — iteration order is part of the determinism trace); every path counted.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use engram_observe::counted;

/// The slot maps' use clock: moved on by every slot a map inserts, so a slot
/// asked for since an insertion is stamped above every slot that was not
/// ([`Slot::touch`]). A count of insertions, not a clock: the engine reads
/// none, and a map past its bound needs only which slot was asked for least
/// recently, not when.
static USE_CLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The slot for `key` in a map of slots, inserted if absent.
///
/// Insertion is a whole-map rcu (rare: once per key ever); every later access
/// is a lock-free load and a per-key publish. This is what replaces the old
/// `ArcSwap<BTreeMap<key, (epoch, Arc<T>)>>` maps, whose EVERY publish cloned
/// the whole map — and whose publishes were not monotone. Past `max` keys the
/// least recently used slot is let go of, one for each slot inserted past the
/// bound, so a workload that mints unbounded key sets (type-set fan-out)
/// cannot grow the map without limit ([`slot_in_keeping`]).
pub(crate) fn slot_in<K: Ord + Clone, T>(
    map: &arc_swap::ArcSwap<BTreeMap<K, Arc<Slot<T>>>>,
    key: &K,
    max: usize,
) -> Arc<Slot<T>> {
    slot_in_keeping(map, key, max, &|_| false).0
}

/// [`slot_in`], where the slots whose keys `kept` holds are neither counted
/// against `max` nor ever the one let go of — a DECLARED index's, which the
/// operator asked for and the warm built. Returns the slot and the keys of
/// the slots let go of to insert it, least recently used first, for the
/// caller to say so.
///
/// # Why one at a time, and never the whole map
///
/// The bound used to CLEAR the map when an insert found it full. A map of a
/// derived structure's slots is its cache, so a clear threw away every built
/// structure for the sake of one new one, and each was rebuilt by the next
/// statement that wanted it, on that statement's thread — while the cleared
/// copies lived on in the statements still holding them. The production port
/// declares 651 single-property and 152 composite range indexes against
/// bounds of 256 and 64: on a loaded server the warm ended holding an arbitrary
/// subset (243 built indexes, 1,050 MB, fell to 8 at once), and under the
/// shadow the 257th distinct seek cleared the rest, until the rebuilds took
/// the pod past its memory limit (ledger L-1959). Now a map past its bound
/// lets go of the one slot asked for least recently ([`Slot::touch`]), and
/// only of a slot nothing declared.
pub(crate) fn slot_in_keeping<K: Ord + Clone, T>(
    map: &arc_swap::ArcSwap<BTreeMap<K, Arc<Slot<T>>>>,
    key: &K,
    max: usize,
    kept: &dyn Fn(&K) -> bool,
) -> (Arc<Slot<T>>, Vec<K>) {
    if let Some(s) = map.load().get(key) {
        s.touch();
        return (Arc::clone(s), Vec::new());
    }
    let fresh = Arc::new(Slot::default());
    let mut out = Arc::clone(&fresh);
    let mut let_go: Vec<K> = Vec::new();
    map.rcu(|old| {
        let_go.clear();
        if let Some(s) = old.get(key) {
            // Lost the insert race: use theirs, publish nothing.
            out = Arc::clone(s);
            return Arc::clone(old);
        }
        let mut new = (**old).clone();
        new.insert(key.clone(), Arc::clone(&fresh));
        let mut counted = new.keys().filter(|k| !kept(k)).count();
        while counted > max {
            // The least recently used slot nothing keeps, the first by key
            // among equals: never the one being inserted.
            let Some(victim) = new
                .iter()
                .filter(|(k, _)| *k != key && !kept(k))
                .min_by_key(|(_, s)| s.used())
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            new.remove(&victim);
            let_go.push(victim);
            counted -= 1;
        }
        out = Arc::clone(&fresh);
        Arc::new(new)
    });
    // The slot inserted is the one used most recently: every slot asked for
    // from here on is stamped above every slot not asked for since.
    USE_CLOCK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    out.touch();
    if !let_go.is_empty() {
        counted!("derived.slot let go of at its map's bound", let_go.len() as u64);
    }
    (out, let_go)
}

// ── AdjChangeFilter ─────────────────────────────────────────────────────────

/// Stamp slots in [`AdjChangeFilter`]. 2 MiB, allocated once per `Graph`.
///
/// Sized against the number of DISTINCT nodes written between two publishes of
/// a table, not against the corpus: a slot whose stamp is older than the
/// reader's table passes, so the filter cleans itself by comparison and never
/// needs a reset. A few thousand writes into 262,144 slots leaves the false
/// "maybe" rate around 1%, and a false "maybe" only costs the slower check it
/// was avoiding.
pub(crate) const ADJ_CHANGE_FILTER_SLOTS: usize = 1 << 18;

/// The last stamp at which SOME node hashing to each slot had its adjacency
/// row moved — a lock-free approximation of "has this node changed since?".
///
/// # Why this exists
///
/// A single-node reader whose adjacency table is stale as a whole can still be
/// served from it when the change set does not touch ITS node. Answering that
/// from [`ChangeLog`] means taking the log's lock — the same lock every write
/// takes exclusively — and scanning the delta. Measured on `balattr` at 8
/// clients 50/50, that path left writes running at 24% of their solo rate
/// while a disjoint-type control (readers whose table no writer invalidates)
/// showed only 2.7% interference: all of it was here, and none of it was in
/// the store or the commit path.
///
/// A read must therefore not touch the writers' structure at all. This is one
/// atomic load against one atomic `fetch_max` per changed row.
///
/// # Why the approximation is SOUND
///
/// The filter is keyed on `(tag, node)` and NOT on relationship type, and
/// slots collide. Both make it answer "maybe changed" for nodes that did not
/// change — which costs only the slower check it was in front of. It can never
/// answer "unchanged" for a node that did: a slot's stamp is the maximum over
/// everything hashing to it, so it is at least the node's own last change.
///
/// The freshness argument is the ordering one. `note` runs inside the same
/// write critical section as [`ChangeLog::record`] and BEFORE it, so the filter
/// is never staler than the log a reader would otherwise have consulted. A
/// reader that sees an unchanged slot would have seen an empty delta.
///
/// # Noted at the stamp the log files the change at (ledger L-2550b)
///
/// A change recorded after a later-stamped one is filed at the log's epoch,
/// above its own stamp ([`ChangeLog::record`]), and a delta selects by that
/// filing stamp. Noted at its own stamp, the slot said "unchanged since" a
/// table cut short at a filing stamp below the change ([`crate::Graph`]'s
/// sliced repair), while the log, asked, would have named the node: its row
/// was served without the change. So every change is noted at the stamp it is
/// filed at, `ts.max(log.epoch())` read under the log's lock; the slot then
/// says "unchanged since" only where the log's delta from there is empty of
/// the node. A slot's lowest bit marks that its newest note was such a late
/// filing, for the count of reads it sends to the log for that reason; the
/// stamp is the slot's value shifted down by one.
/// # Why the table is allocated lazily
///
/// A `Graph` that never writes a relationship never needs it, and the test
/// suite builds `Graph`s in the thousands. Two megabytes zeroed in
/// `Graph::new` is a cost every one of them would pay for a structure only a
/// mixed read/write load uses. `OnceLock` puts it on the first adjacency write
/// instead, and makes an unallocated filter answer "maybe" — the conservative
/// direction, and exactly what a graph with no writes should say.
#[derive(Debug, Default)]
pub(crate) struct AdjChangeFilter {
    slots: std::sync::OnceLock<Box<[std::sync::atomic::AtomicU64]>>,
}

impl AdjChangeFilter {
    /// The slot `(tag, node)` hashes to. A splitmix64 finaliser, so ids that
    /// are dense and sequential — which every id this engine mints is — spread
    /// across the whole table instead of clustering into one run of slots.
    fn index(tag: u8, node: u64) -> usize {
        let mut x = node
            .wrapping_add((tag as u64) << 56)
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        (x as usize) & (ADJ_CHANGE_FILTER_SLOTS - 1)
    }

    /// Record that `node`'s `tag`-side adjacency row moved by a change its
    /// log files at `filed` (see the type's doc): `late` where that is the
    /// log's epoch, above the change's own stamp.
    ///
    /// `Release`, paired with `unchanged_since`'s `Acquire`: a reader that
    /// sees the stamp must also see the row the stamp describes.
    pub(crate) fn note(&self, tag: u8, node: u64, filed: u64, late: bool) {
        let slots = self.slots.get_or_init(|| {
            (0..ADJ_CHANGE_FILTER_SLOTS)
                .map(|_| std::sync::atomic::AtomicU64::new(0))
                .collect()
        });
        let value = (filed.min(u64::MAX >> 1) << 1) | u64::from(late);
        slots[Self::index(tag, node)].fetch_max(value, std::sync::atomic::Ordering::Release);
    }

    /// Whether nothing hashing to `node`'s slot has changed since `at`.
    ///
    /// `true` is a guarantee about `node`; `false` is only "ask something more
    /// precise" — which is also what an unallocated table answers, because
    /// nothing has written through it and it can vouch for nothing.
    pub(crate) fn unchanged_since(&self, tag: u8, node: u64, at: u64) -> bool {
        match self.slots.get() {
            Some(s) => s[Self::index(tag, node)].load(std::sync::atomic::Ordering::Acquire) >> 1 <= at,
            None => false,
        }
    }

    /// Whether the newest note of `node`'s slot was a change filed late
    /// (ledger L-2550b): what a reader the slot sent to the log is counted
    /// by, since noted at its own stamp the slot could have cleared it.
    pub(crate) fn newest_filed_late(&self, tag: u8, node: u64) -> bool {
        match self.slots.get() {
            Some(s) => s[Self::index(tag, node)].load(std::sync::atomic::Ordering::Acquire) & 1 == 1,
            None => false,
        }
    }
}

// ── ChangeLog ───────────────────────────────────────────────────────────────

/// How many entries a [`ChangeLog`] seals into one shared, immutable chunk.
///
/// It bounds what a catch-up does while writers wait. A catch-up takes its
/// delta under the log's lock ([`ChangeLog::delta_since`]): one handle for
/// each sealed chunk, and a copy of the newest entries, which are not sealed
/// yet and so number fewer than this. It reads the delta after releasing the
/// lock.
pub(crate) const CHANGE_LOG_CHUNK: usize = 128;

/// An append-only, epoch-stamped log of changes to one source.
///
/// `E` is one change (an id joining or leaving a label, a row's new index key,
/// a node whose adjacency row moved). Entries are kept in commit-timestamp
/// order, which is the order they are recorded in — a writer stamps its change
/// with the commit ts of the row it describes (a transaction with its commit
/// ts), never with a clock read before the row was written: a stamp below the
/// row's ts would put the entry inside a scan-built snapshot's `since(at)`
/// while the row itself was past the scan.
///
/// # Why the entries are kept in sealed chunks
///
/// A log is pruned only behind its slowest consumer (`Graph::prune_prop_log`),
/// so one index probed rarely lets it grow toward the cap, and that index's
/// next catch-up reads the whole backlog: in each SF3 delete-churn run
/// measured, one catch-up read 143,000 to 168,000 entries, where a typical
/// one reads about 28. Every writer of
/// every property records under the same lock (`Graph::prop_log` is one
/// `RwLock` over all of them), and a reader queues behind a waiting writer,
/// so a catch-up that read its backlog under the lock held them all for as
/// long as the reading took.
///
/// Entries are therefore sealed, [`CHANGE_LOG_CHUNK`] at a time, into
/// `Arc<[_]>` chunks that never change once sealed: entries are only ever
/// appended at the newest end and dropped from the oldest. A catch-up takes
/// handles to the chunks it needs and copies only the unsealed tail
/// ([`ChangeLog::delta_since`]), then reads them with the lock released. A
/// writer that records meanwhile appends to the log's own tail; a prune that
/// drops a chunk the catch-up still holds frees it when the catch-up is done.
#[derive(Debug)]
pub(crate) struct ChangeLog<E> {
    /// Sealed chunks, oldest first, each exactly [`CHANGE_LOG_CHUNK`]
    /// entries long. The first `head` entries of the oldest chunk are
    /// dropped already.
    sealed: VecDeque<Arc<[(u64, E)]>>,
    /// Entries of the oldest sealed chunk that are dropped: always below
    /// [`CHANGE_LOG_CHUNK`], and `0` when nothing is sealed.
    head: usize,
    /// The newest entries, not sealed yet: fewer than [`CHANGE_LOG_CHUNK`].
    tail: Vec<(u64, E)>,
    /// Entries held: those of `sealed` past `head`, and `tail`.
    len: usize,
    /// Entries stamped at or below this are gone — pruned behind a published
    /// snapshot, dropped on overflow, or never logged (`touch`). A snapshot at
    /// `at < floor` cannot be caught up from this log.
    floor: u64,
    /// The stamp of the newest change to the source, logged or not. A
    /// snapshot at `at >= epoch` is current.
    epoch: u64,
    cap: usize,
    /// The highest stamp a PUBLISHED snapshot has pruned behind
    /// (`prune_below`) — distinct from `floor`, which overflow and `touch`
    /// also raise without any snapshot existing at it. An entry recorded at
    /// or below THIS stamp describes a row a published snapshot may lack and
    /// nothing will ever apply: the write fence (see the module doc) makes
    /// that impossible, so `record` treats it as an invariant violation.
    pruned_to: u64,
    /// The sequence number of the oldest entry held: every entry recorded
    /// gets the next number, in recording order, and keeps it while it stays.
    /// Stamps cannot say which entries a snapshot has applied — a catch-up
    /// applies entries stamped above its own fenced stamp, and the next
    /// catch-up sees them again — and a sequence number can (see `LogMark`).
    first_seq: u64,
    /// The store's clock when the log was made ([`ChangeLog::born_at`]): of
    /// a source whose writers record only into a log that exists (a
    /// property's), every change stamped above it is here, and one at or
    /// below it may never have been. `0` for a log every change is recorded
    /// into, made or not (a label's).
    born: u64,
}

impl<E> ChangeLog<E> {
    pub(crate) fn new(cap: usize) -> Self {
        ChangeLog::born_at(cap, 0)
    }

    /// A log made at the store's clock `born`, for a source whose writers
    /// record only into a log that already exists (a property's: a write to
    /// a property with no log records nothing, since an index built later
    /// scans the store). Its floor is `0` all the same: the structure whose
    /// build makes the log scans after it is made, so it holds every change
    /// before. Only a reader whose snapshot is older than the log — a
    /// transaction's view of its snapshot (L-1088) — must ask
    /// [`ChangeLog::born`].
    pub(crate) fn born_at(cap: usize, born: u64) -> Self {
        ChangeLog {
            sealed: VecDeque::new(),
            head: 0,
            tail: Vec::new(),
            len: 0,
            floor: 0,
            epoch: 0,
            cap,
            pruned_to: 0,
            first_seq: 0,
            born,
        }
    }

    /// The store's clock when the log was made ([`ChangeLog::born_at`]).
    pub(crate) fn born(&self) -> u64 {
        self.born
    }

    /// The source's epoch: the stamp of its newest change.
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The highest stamp a published snapshot has pruned this log behind
    /// ([`ChangeLog::prune_below`]): a change at or below it is one that
    /// snapshot holds, and no snapshot older than it is caught up from here.
    pub(crate) fn pruned_to(&self) -> u64 {
        self.pruned_to
    }

    /// Widen the cap to `cap` — never narrow it.
    ///
    /// Fix 88b. A log is worth keeping while it is cheaper than the rebuild
    /// it prevents, so a consumer that would rebuild from N records asks for
    /// a cap proportional to N (`Graph::widen_prop_log`). With the default
    /// cap alone, fix 88 bounded WHO pays at the cap but not how much: on the
    /// SF1 sweep the `Message.id` index sat idle through two write-only
    /// levels (~118k id-writes in 40 s), fell below the halved log's floor,
    /// and its next probe rebuilt from 3,055,775 records — 3.5 s on the
    /// first read of the level that followed, a single stalled second that
    /// failed it. At 1/8 of the index's rows the same stretch is a catch-up.
    pub(crate) fn widen_to(&mut self, cap: usize) {
        if cap > self.cap {
            self.cap = cap;
            counted!("derived.change log widened");
        }
    }

    /// The cap in force.
    pub(crate) fn cap(&self) -> usize {
        self.cap
    }

    /// Record one change stamped `ts`. Returns `true` when the log was
    /// POISONED by it — see below — so the caller can retract the snapshots
    /// the entry would otherwise have been lost to.
    ///
    /// Past `cap` pending entries the OLDEST HALF is dropped and the floor
    /// rises to the last dropped stamp — bounded memory, said with the
    /// floor: a snapshot stamped inside the kept half still catches up, one
    /// older than it rebuilds, and nothing is dropped silently (a snapshot
    /// below the floor is refused by `covers`, never handed a delta with a
    /// hole in it).
    ///
    /// Fix 88. This used to clear the WHOLE log and set the floor to the
    /// epoch, which stranded every snapshot — including the one a reader
    /// had caught up a millisecond earlier. On the SF1 write-heavy sweep the
    /// `id` log (shared by `Person.id` and `Message.id`, and pinned by
    /// whichever sibling is not being probed — see `prune_prop_log`)
    /// overflowed every ~9 s at ~1,700 id-writes/s, and each overflow sent
    /// the NEXT `Message.id` reader through all 3,055,775 Message records
    /// (4.4–5.7 s) with every other reader behind its build guard: the whole
    /// server at 0 ops/s for three seconds, three times a level, on a
    /// structure that was current when the log overflowed.
    ///
    /// A stamp at or below `pruned_to` is a change that a published snapshot
    /// was stamped past without holding: under the write fence this cannot
    /// happen (every publish is clamped below every in-flight writer's
    /// stamp), so when it does the log FAILS CLOSED rather than folding the
    /// entry forward silently — the entries are dropped and the floor raised
    /// to the epoch, so no snapshot older than the epoch is repaired from
    /// this log again; the event is counted; and the caller retracts the
    /// snapshot at the epoch itself, which the floor cannot reach.
    pub(crate) fn record(&mut self, ts: u64, e: E) -> bool {
        let poisoned = ts <= self.pruned_to;
        if ts < self.epoch {
            // Stamps must not go backwards: a reader relies on `since(at)`
            // being a suffix. A writer that observed the clock before a
            // concurrent writer's stamp is folded up to the current epoch —
            // its change is still applied by every reader older than that.
            self.push((self.epoch, e));
        } else {
            self.epoch = ts;
            self.push((ts, e));
        }
        if poisoned {
            counted!("derived.change log poisoned by a stamp below a published snapshot");
            engram_store::CHANGE_LOGS_POISONED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.drop_oldest(self.len);
            self.floor = self.floor.max(self.epoch);
            return true;
        }
        if self.len > self.cap {
            counted!("derived.change log overflowed");
            // The oldest half, never everything (see above). `max(1)` keeps a
            // zero-cap log honest: it drops the one entry it holds.
            let drop = (self.len / 2).max(1);
            let last_dropped = self.entry(drop - 1).0;
            self.drop_oldest(drop);
            self.floor = self.floor.max(last_dropped);
        }
        false
    }

    /// Append one entry, sealing the tail into a chunk once it is full. The
    /// tail is drained into the chunk, not replaced, so it keeps its buffer
    /// and a writer recording under the lock does not regrow it.
    fn push(&mut self, entry: (u64, E)) {
        self.tail.push(entry);
        self.len += 1;
        if self.tail.len() == CHANGE_LOG_CHUNK {
            let chunk: Arc<[(u64, E)]> = self.tail.drain(..).collect();
            self.sealed.push_back(chunk);
        }
    }

    /// Drop the `n` oldest entries. A chunk goes once its last entry has;
    /// one a catch-up still holds is freed when that catch-up lets it go.
    fn drop_oldest(&mut self, n: usize) {
        debug_assert!(n <= self.len, "dropping {n} of {} entries", self.len);
        self.len -= n;
        self.first_seq += n as u64;
        self.head += n;
        while self.head >= CHANGE_LOG_CHUNK && !self.sealed.is_empty() {
            self.sealed.pop_front();
            self.head -= CHANGE_LOG_CHUNK;
        }
        if self.sealed.is_empty() && self.head > 0 {
            self.tail.drain(..self.head);
            self.head = 0;
        }
    }

    /// The `i`th oldest entry held.
    fn entry(&self, i: usize) -> &(u64, E) {
        let j = self.head + i;
        let sealed = self.sealed.len() * CHANGE_LOG_CHUNK;
        if j < sealed {
            &self.sealed[j / CHANGE_LOG_CHUNK][j % CHANGE_LOG_CHUNK]
        } else {
            &self.tail[j - sealed]
        }
    }

    /// How many of the entries held are stamped at or below `at`. Stamps
    /// never go backwards (`record`), so they are a prefix, found by halving.
    fn stamped_through(&self, at: u64) -> usize {
        let (mut lo, mut hi) = (0, self.len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.entry(mid).0 <= at {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// The entries held from the `start`th oldest on, oldest first.
    fn entries_from(&self, start: usize) -> impl Iterator<Item = &(u64, E)> {
        let j = self.head + start;
        let first = j / CHANGE_LOG_CHUNK;
        let sealed = self.sealed.len() * CHANGE_LOG_CHUNK;
        self.sealed
            .iter()
            .enumerate()
            .skip(first)
            .flat_map(move |(c, chunk)| {
                let skip = if c == first { j % CHANGE_LOG_CHUNK } else { 0 };
                chunk[skip..].iter()
            })
            .chain(self.tail[j.saturating_sub(sealed)..].iter())
    }

    /// Record that the source changed at `ts` in a way this log does not
    /// express. Everything older than `ts` must rebuild.
    ///
    /// No production writer uses this any more: a transaction used to
    /// `touch` every source it changed at commit, and once every statement
    /// was a transaction that made every insert's readers rebuild —
    /// 130 ms per insert on the pod. Commits now replay their entries
    /// (`record`) like the direct path. Kept for the unit test of the
    /// overflow semantics it shares with `record`.
    #[cfg(test)]
    pub(crate) fn touch(&mut self, ts: u64) {
        self.epoch = self.epoch.max(ts);
        self.drop_oldest(self.len);
        self.floor = self.floor.max(self.epoch);
        counted!("derived.change log touched");
    }

    /// Whether a snapshot taken at `at` can be caught up from this log.
    pub(crate) fn covers(&self, at: u64) -> bool {
        at >= self.floor
    }

    /// The entries newer than `at`, in stamp order. It reads the log, so it
    /// holds the log's lock for as long as it is read: a catch-up that reads
    /// more than a few entries takes [`ChangeLog::delta_since`] instead.
    pub(crate) fn since(&self, at: u64) -> impl Iterator<Item = &(u64, E)> {
        self.entries_from(self.stamped_through(at))
    }

    /// The sequence number the next entry recorded will get.
    pub(crate) fn next_seq(&self) -> u64 {
        self.first_seq + self.len as u64
    }

    /// How many entries [`Self::since`] would yield, WITHOUT yielding them.
    ///
    /// The same search the iterator starts with, and then arithmetic: O(log
    /// n) against `since(at).count()`'s O(delta). It exists because pricing a
    /// repair needs the size of the delta and nothing else, and walking the
    /// delta to learn its size is the whole cost the price was meant to avoid
    /// paying — under the very lock writers take to record into.
    pub(crate) fn count_since(&self, at: u64) -> usize {
        self.len - self.stamped_through(at)
    }

    /// The oldest stamp a snapshot can stand at and be caught up from at
    /// most `n` of the entries held: the floor, when the log holds no more
    /// than `n`; else the stamp of the newest entry a snapshot there would
    /// not need, so that [`ChangeLog::count_since`] it is at most `n`, and
    /// at any older stamp more. O(1): one entry read.
    pub(crate) fn stamp_keeping_at_most(&self, n: usize) -> u64 {
        if self.len <= n {
            return self.floor;
        }
        self.entry(self.len - n - 1).0.max(self.floor)
    }

    /// Drop entries at or below `at` — legal only once a snapshot stamped
    /// `>= at` has been PUBLISHED, because after this no older snapshot can
    /// catch up from here (it reloads the published one instead).
    pub(crate) fn prune_below(&mut self, at: u64) {
        let n = self.stamped_through(at);
        if n > 0 {
            self.drop_oldest(n);
            counted!("derived.change log pruned");
        }
        self.floor = self.floor.max(at);
        self.pruned_to = self.pruned_to.max(at);
    }

    /// Pending entries.
    pub(crate) fn len(&self) -> usize {
        self.len
    }
}

impl<E: Clone> ChangeLog<E> {
    /// The entries newer than `at`, taken to be read after the log's lock is
    /// released: a handle to each sealed chunk they lie in, and a copy of
    /// those not sealed yet, fewer than [`CHANGE_LOG_CHUNK`]. Taking it costs
    /// O(delta / chunk + chunk) under the lock, whatever the delta's length.
    ///
    /// What it holds is fixed when it is taken. The entries and sequence
    /// numbers it yields are those [`ChangeLog::since`] yielded at that
    /// moment, whatever is recorded, pruned or dropped after, so the epoch
    /// and `next_seq` read in the same critical section describe it exactly.
    pub(crate) fn delta_since(&self, at: u64) -> LogDelta<E> {
        let start = self.stamped_through(at);
        let j = self.head + start;
        let sealed = self.sealed.len() * CHANGE_LOG_CHUNK;
        let chunks: Vec<Arc<[(u64, E)]>> = self
            .sealed
            .iter()
            .skip(j / CHANGE_LOG_CHUNK)
            .cloned()
            .collect();
        LogDelta {
            skip: if chunks.is_empty() { 0 } else { j % CHANGE_LOG_CHUNK },
            chunks,
            tail: self.tail[j.saturating_sub(sealed)..].to_vec(),
            first_seq: self.first_seq + start as u64,
        }
    }
}

/// A change log's entries newer than a stamp, held apart from the log
/// ([`ChangeLog::delta_since`]). A catch-up takes one under the log's lock
/// and reads it after releasing the lock, so a writer recording into the log
/// waits for the taking, never for the reading.
#[derive(Debug)]
pub(crate) struct LogDelta<E> {
    /// The sealed chunks the delta lies in, oldest first.
    chunks: Vec<Arc<[(u64, E)]>>,
    /// Entries of the first chunk that are not in the delta.
    skip: usize,
    /// The entries that were not sealed when it was taken, copied.
    tail: Vec<(u64, E)>,
    /// The sequence number of the delta's first entry.
    first_seq: u64,
}

impl<E> LogDelta<E> {
    /// The entries, oldest first, as [`ChangeLog::since`] yielded them.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &(u64, E)> {
        let skip = self.skip;
        self.chunks
            .iter()
            .enumerate()
            .flat_map(move |(c, chunk)| chunk[if c == 0 { skip } else { 0 }..].iter())
            .chain(self.tail.iter())
    }

    /// [`LogDelta::iter`], each entry with its sequence number in the log.
    pub(crate) fn numbered(&self) -> impl Iterator<Item = (u64, &(u64, E))> {
        let first = self.first_seq;
        self.iter()
            .enumerate()
            .map(move |(i, e)| (first + i as u64, e))
    }

    /// How many entries it holds.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.chunks.len() * CHANGE_LOG_CHUNK - self.skip + self.tail.len()
    }

    /// How many of them were copied entry by entry when it was taken, under
    /// the log's lock: the ones not sealed yet. The rest were shared by
    /// handle.
    pub(crate) fn copied(&self) -> usize {
        self.tail.len()
    }
}

// ── Slot ────────────────────────────────────────────────────────────────────

/// A published snapshot and the epoch it describes.
#[derive(Debug)]
pub(crate) struct Snapshot<T> {
    pub(crate) at: u64,
    pub(crate) value: Arc<T>,
}

/// Where a derived structure's current snapshot lives. Lock-free to read;
/// published monotonically; built under its OWN single-flight guard.
#[derive(Debug)]
pub(crate) struct Slot<T> {
    inner: arc_swap::ArcSwapOption<Snapshot<T>>,
    /// The build guard for THIS slot. It was one guard per family (every
    /// adjacency table shared one), so a maintenance refresh rebuilding one
    /// table — 25 s for an untyped table on SF1 paged — held every worker
    /// that needed to build ANY other table, which then still built its own.
    /// Per slot, a build of A never delays a builder of B; N workers missing
    /// the SAME table still do one build.
    build: SingleFlight,
    /// The snapshot stamp whose repair cost has already been priced, plus one
    /// so that `0` means "nothing priced yet", and the verdict that pricing
    /// reached.
    ///
    /// Pricing walks the change set, under the same lock every write takes
    /// exclusively. A published snapshot is IMMUTABLE and its change set only
    /// grows, so the verdict "this is too much work for a reader" cannot
    /// become false while the snapshot stands — which makes it a property of
    /// the snapshot rather than of the read, and lets every reader after the
    /// first have it for two atomic loads.
    ///
    /// Measured on `balattr`: pricing per read left 42,801 declining reads
    /// each walking the change set under the log's lock, and the writers went
    /// from 55,816 to 20,364 ops/s. The work was correct and the frequency was
    /// not.
    priced_at: std::sync::atomic::AtomicU64,
    priced_decline: std::sync::atomic::AtomicBool,
    /// When this slot was last asked for, on the slot maps' use clock: what
    /// a map past its bound lets go of the least recently used slot by
    /// ([`slot_in_keeping`]).
    used: std::sync::atomic::AtomicU64,
    /// The hot stamp a running statement's seeks of this slot leave
    /// ([`Slot::touch_for_statement`], `crate::reclaim::stamped`): the use
    /// epoch it was last sought in, 0 for never, what the memory reclaim
    /// calls hot (ledger L-2055), and the gaps between its seeks, what it
    /// calls warm (ledger L-2398). Stamped by statements alone, so a warm, a
    /// restore, the idle persist or maintenance never make a structure hot.
    hot_stamp: std::sync::atomic::AtomicU64,
    /// The room (`build_budget::room_epoch`) a build of this slot was last
    /// declined or stopped for memory in, if it was: not tried again until
    /// the room moves ([`Slot::declined_for`], ledger L-2086). A stopped or
    /// declined partition-wide build left the slot empty, and each statement
    /// after it walked the partition again.
    declined_in: std::sync::Mutex<Option<(u64, u64)>>,
    /// What the snapshot the memory reclaim let go of held when it went,
    /// while no snapshot has been published since, 0 otherwise, and in its
    /// top bit ([`SOUGHT`]) whether a statement has sought the slot since
    /// (ledger L-2133). An adjacency table's: what a statement seeking it
    /// again counts as room the process will hold again
    /// ([`Slot::note_sought`]), in
    /// [`crate::reclaim::ADJACENCY_SOUGHT_LET_GO_BYTES`]. One word, so the
    /// mark and the bytes it counts change together: kept as two atomics, a
    /// seeker that read the bytes before a publish cleared them marked the
    /// slot sought after it, and added bytes no publish took back.
    let_go: std::sync::atomic::AtomicU64,
    /// What a build of this slot's index sampled of its keys (ledger
    /// L-1984): their mean heap bytes plus one in the low half, the rows its
    /// label held then in the high half; 0 before any sample. Kept, so that a
    /// build declined at every statement reads its sample once, until the
    /// label has doubled ([`Slot::key_heap`]).
    key_heap: std::sync::atomic::AtomicU64,
    /// What this slot's last measured build took, in thousandths of a use
    /// epoch (`crate::reclaim::use_epoch`), plus one; 0 before any (unit B).
    /// An adjacency table's: the rebuild time the memory reclaim weighs the
    /// period of its reads against, in the same epochs
    /// (`crate::reclaim`'s HELD tables).
    rebuild: std::sync::atomic::AtomicU64,
    /// Whether what this slot holds was built for no statement, on the use
    /// clock of the memory reclaim's wakes (`crate::reclaim::use_epoch`),
    /// what its unread pass reads (`Graph::reclaim_unread`). While the slot
    /// is empty: the epoch it was emptied in, at its making or a
    /// retraction. At a publish that fills it while empty: that publish's
    /// epoch where no statement has sought the slot since it was emptied,
    /// and 0 where one has, a reader that found it empty and built it or
    /// asked the build thread for it, or one that asked for it with the
    /// degree gate shut, which a compaction's fold then filled for it,
    /// however long after. A publish over a published snapshot
    /// leaves it as it is: a fold's, a maintenance refold's, a reader's
    /// repair. So a table read before a fold is still read after it, and a
    /// table the warm built that no one has read is still unread.
    unread_since: std::sync::atomic::AtomicU64,
    /// Why the snapshot this slot last held was taken out of it, and when,
    /// for the build that fills it again to say (ledger L-2653): the use
    /// epoch (`crate::reclaim::use_epoch`) shifted left by eight bits, the
    /// reason's code in the low eight (an adjacency table's are
    /// `crate::AdjEmptied`); 0 where nothing was taken out since the last
    /// publish, so an empty slot reading 0 has held nothing since its
    /// making. Set by whoever takes the snapshot out, cleared by the
    /// publish that fills the slot again.
    emptied: std::sync::atomic::AtomicU64,
}

/// The bit of [`Slot`]'s `let_go` word saying a statement sought the slot
/// since its snapshot was let go; the bits below it hold the bytes.
const SOUGHT: u64 = 1 << 63;

impl<T> Default for Slot<T> {
    fn default() -> Self {
        Slot {
            inner: arc_swap::ArcSwapOption::empty(),
            build: SingleFlight::default(),
            priced_at: std::sync::atomic::AtomicU64::new(0),
            priced_decline: std::sync::atomic::AtomicBool::new(false),
            used: std::sync::atomic::AtomicU64::new(USE_CLOCK.load(std::sync::atomic::Ordering::Relaxed)),
            hot_stamp: std::sync::atomic::AtomicU64::new(0),
            declined_in: std::sync::Mutex::new(None),
            let_go: std::sync::atomic::AtomicU64::new(0),
            key_heap: std::sync::atomic::AtomicU64::new(0),
            rebuild: std::sync::atomic::AtomicU64::new(0),
            unread_since: std::sync::atomic::AtomicU64::new(u64::from(crate::reclaim::use_epoch())),
            emptied: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

impl<T> Drop for Slot<T> {
    fn drop(&mut self) {
        self.forget_let_go();
    }
}

/// Take back from `gauge` the bytes a slot's `let_go` word `word`, just
/// cleared or replaced, counted there: its bytes when it was marked sought.
fn give_back_sought(word: u64, gauge: &std::sync::atomic::AtomicU64) {
    use std::sync::atomic::Ordering::{AcqRel, Acquire};
    if word & SOUGHT != 0 {
        let bytes = word & !SOUGHT;
        let _ = gauge.fetch_update(AcqRel, Acquire, |n| Some(n.saturating_sub(bytes)));
    }
}

impl<T> Slot<T> {
    /// The mean heap bytes of the keys a build of this slot's index sampled
    /// (ledger L-1984), while its label holds no more than twice the rows it
    /// held at the sample: `None` before any, and past that, where the keys
    /// are read again.
    pub(crate) fn key_heap(&self, rows: usize) -> Option<u64> {
        let word = self.key_heap.load(std::sync::atomic::Ordering::Relaxed);
        let mean = (word & u64::from(u32::MAX)).checked_sub(1)?;
        ((rows as u64) <= (word >> 32).saturating_mul(2)).then_some(mean)
    }

    /// Keep the mean heap bytes a build sampled of the keys of this slot's
    /// index, with the `rows` its label held.
    pub(crate) fn note_key_heap(&self, bytes: u64, rows: usize) {
        let mean = bytes.min(u64::from(u32::MAX) - 1) + 1;
        let rows = (rows as u64).min(u64::from(u32::MAX));
        self.key_heap.store(rows << 32 | mean, std::sync::atomic::Ordering::Relaxed);
    }

    /// Note that a build of this slot took `milli` thousandths of a use epoch
    /// (unit B): its rebuild time, until the next measured build.
    pub(crate) fn note_rebuild(&self, milli: u64) {
        self.rebuild.store(milli.saturating_add(1), std::sync::atomic::Ordering::Relaxed);
    }

    /// What this slot's last measured build took, in thousandths of a use
    /// epoch: `None` before any.
    pub(crate) fn rebuild(&self) -> Option<u64> {
        self.rebuild.load(std::sync::atomic::Ordering::Relaxed).checked_sub(1)
    }

    /// Stamp this slot as asked for now. A store only when the use clock has
    /// moved since the slot's last stamp, which is once per insertion into
    /// any map: every other ask is two loads of lines nobody writes, on the
    /// per-statement path every slot map's hit takes.
    pub(crate) fn touch(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let now = USE_CLOCK.load(Relaxed);
        if self.used.load(Relaxed) < now {
            self.used.store(now, Relaxed);
        }
    }

    /// Stamp this slot as asked for now, the use clock moved on first (ledger
    /// L-2667): for a map that lets go of its least recently asked slot,
    /// where two asks between insertions must be told apart.
    pub(crate) fn touch_as_asked(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        self.used.store(USE_CLOCK.fetch_add(1, Relaxed) + 1, Relaxed);
    }

    /// When this slot was last asked for, on the use clock ([`Slot::touch`]).
    pub(crate) fn used(&self) -> u64 {
        self.used.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Stamp this slot as sought by the running statement in the current use
    /// epoch ([`crate::reclaim::use_epoch`]): nothing on a thread that runs
    /// no metered statement, and a store only when the epoch has moved since
    /// the last stamp.
    pub(crate) fn touch_for_statement(&self) {
        if !crate::stmt_memory::in_statement() {
            return;
        }
        crate::reclaim::stamp(&self.hot_stamp);
    }

    /// The memory reclaim let go of this slot's snapshot, which held
    /// `bytes` (ledger L-2133): remembered until a snapshot is published
    /// again, so a statement that seeks it meanwhile counts it as sought.
    pub(crate) fn note_let_go(&self, bytes: u64) {
        self.note_let_go_in(bytes, &crate::reclaim::ADJACENCY_SOUGHT_LET_GO_BYTES);
    }

    /// [`Slot::note_let_go`], counted in `gauge`: what a let-go it
    /// replaces, sought, added there is taken back with it.
    fn note_let_go_in(&self, bytes: u64, gauge: &std::sync::atomic::AtomicU64) {
        let old = self.let_go.swap(bytes & !SOUGHT, std::sync::atomic::Ordering::AcqRel);
        give_back_sought(old, gauge);
    }

    /// A statement sought this slot and found nothing published: the first
    /// such since the reclaim let its snapshot go counts what it held as
    /// sought ([`crate::reclaim::ADJACENCY_SOUGHT_LET_GO_BYTES`]), room the
    /// block cache's restore leaves out until it is built again. Two loads
    /// when the reclaim let nothing of it go.
    pub(crate) fn note_sought(&self) {
        self.note_sought_in(&crate::reclaim::ADJACENCY_SOUGHT_LET_GO_BYTES);
    }

    /// [`Slot::note_sought`], counted in `gauge`. The bytes are added
    /// before the slot is marked, so whoever clears the mark takes back
    /// bytes already added and the gauge never wraps; a mark that loses to
    /// a publish or a newer let-go gives its bytes back. One load when the
    /// reclaim let nothing of it go, or it is marked already.
    fn note_sought_in(&self, gauge: &std::sync::atomic::AtomicU64) {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        let mut word = self.let_go.load(Acquire);
        loop {
            let bytes = word & !SOUGHT;
            if bytes == 0 || word & SOUGHT != 0 {
                return;
            }
            gauge.fetch_add(bytes, AcqRel);
            match self.let_go.compare_exchange(word, word | SOUGHT, AcqRel, Acquire) {
                Ok(_) => {
                    counted!("derived.a structure the reclaim let go of was sought again");
                    return;
                }
                Err(now) => {
                    let _ = gauge.fetch_update(AcqRel, Acquire, |n| Some(n.saturating_sub(bytes)));
                    word = now;
                }
            }
        }
    }

    /// Forget what the reclaim let go of here: a snapshot was published
    /// again, the reclaim lets go of a newer one, or the slot is gone.
    fn forget_let_go(&self) {
        self.forget_let_go_in(&crate::reclaim::ADJACENCY_SOUGHT_LET_GO_BYTES);
    }

    /// [`Slot::forget_let_go`], counted in `gauge`.
    fn forget_let_go_in(&self, gauge: &std::sync::atomic::AtomicU64) {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        if self.let_go.load(Acquire) == 0 {
            return;
        }
        give_back_sought(self.let_go.swap(0, AcqRel), gauge);
    }

    /// This slot's hot stamp (`crate::reclaim::stamped`); 0 for never sought.
    pub(crate) fn hot_stamp(&self) -> u64 {
        self.hot_stamp.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The use epoch what this slot holds was built in for no statement,
    /// 0 where a statement sought it since the slot was last emptied (the
    /// slot's `unread_since`); while the slot is empty, the epoch it was
    /// emptied in. Whether a statement has sought it since is the reclaim's
    /// to judge, by the hot stamp (`crate::reclaim`).
    pub(crate) fn unread_since(&self) -> u64 {
        self.unread_since.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The slot was emptied now: what fills it next is built for no
    /// statement unless one seeks it first.
    fn note_emptied(&self) {
        self.unread_since
            .store(u64::from(crate::reclaim::use_epoch()), std::sync::atomic::Ordering::Relaxed);
    }

    /// A publish filled the slot while it was empty: its epoch where no
    /// statement has sought the slot since it was emptied, 0 where one has.
    fn note_filled(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let since = self.unread_since.load(Relaxed);
        let sought = crate::reclaim::sought_since(self.hot_stamp.load(Relaxed), since);
        self.unread_since
            .store(if sought { 0 } else { u64::from(crate::reclaim::use_epoch()) }, Relaxed);
    }

    /// The cached repair-cost verdict for the snapshot at `at`, or `None` if
    /// this snapshot has not been priced yet.
    pub(crate) fn priced(&self, at: u64) -> Option<bool> {
        use std::sync::atomic::Ordering::Acquire;
        (self.priced_at.load(Acquire) == at.wrapping_add(1))
            .then(|| self.priced_decline.load(Acquire))
    }

    /// Record the verdict for `at`. A racing pricer reaches the same verdict
    /// from the same immutable snapshot, so the two cannot disagree and the
    /// pair does not need to be written atomically together — the worst a
    /// torn read costs is one extra pricing.
    pub(crate) fn note_priced(&self, at: u64, decline: bool) {
        use std::sync::atomic::Ordering::Release;
        self.priced_decline.store(decline, Release);
        self.priced_at.store(at.wrapping_add(1), Release);
    }

    /// The current snapshot, owned.
    pub(crate) fn load(&self) -> Option<Arc<Snapshot<T>>> {
        self.inner.load_full()
    }

    /// The current snapshot BORROWED through the arc-swap guard, with no
    /// refcount traffic — for the per-hop hot path, where cloning the `Arc`
    /// is one cache line every worker contends on.
    pub(crate) fn peek(&self) -> arc_swap::Guard<Option<Arc<Snapshot<T>>>> {
        self.inner.load()
    }

    /// Enter this slot's build path — held while ONE worker rebuilds this
    /// structure from the store. Never held on a hit or a catch-up.
    pub(crate) fn enter_build(&self) -> BuildGuard<'_> {
        self.build.enter()
    }

    /// [`Slot::enter_build`] if nobody is building or folding this slot now,
    /// without waiting: for work that one worker should do and the others
    /// should skip rather than queue behind.
    pub(crate) fn try_enter_build(&self) -> Option<BuildGuard<'_>> {
        self.build.try_enter()
    }

    /// [`Slot::enter_build`], unless `stopped` says so while it waits on
    /// another worker's build: `None` then, and the caller does without.
    /// Asked before it waits, again each time the builder looks at its own
    /// stop ([`Slot::wake_waiters`]), and when the builder lets go.
    pub(crate) fn enter_build_unless(&self, stopped: &dyn Fn() -> bool) -> Option<BuildGuard<'_>> {
        self.build.enter_unless(stopped)
    }

    /// Have every worker waiting on this slot's build through
    /// [`Slot::enter_build_unless`] ask its stop again: what a build calls as
    /// it looks at its own, so a statement stopped while it waits ends then
    /// rather than when the build does (ledger L-2086).
    pub(crate) fn wake_waiters(&self) {
        self.build.wake();
        #[cfg(test)]
        at_a_look();
    }

    /// Whether a build of this slot was declined or stopped for memory in
    /// the room `now` describes (`build_budget::room_epoch`): nothing has
    /// made room for it since, and asked again it would be declined again,
    /// or walk again to be stopped again.
    pub(crate) fn declined_for(&self, now: (u64, u64)) -> bool {
        *self.declined_in.lock().unwrap_or_else(|e| e.into_inner()) == Some(now)
    }

    /// Remember the room a build of this slot was declined or stopped for
    /// memory in, `None` to forget it.
    pub(crate) fn note_declined(&self, room: Option<(u64, u64)>) {
        *self.declined_in.lock().unwrap_or_else(|e| e.into_inner()) = room;
    }

    /// Publish `value` as the snapshot at `at` — unless a snapshot at a
    /// LATER epoch is already there, in which case this one is discarded and
    /// `false` is returned. Discarded too, `false`, while the thread's key
    /// view has refused a read: see [`Slot::publish_snapshot`].
    ///
    /// Monotone by construction. This is the line that closes the lost-row
    /// hazard: a worker that built at an older epoch, however long it took,
    /// cannot overwrite the catch-up another worker published meanwhile.
    pub(crate) fn publish(&self, at: u64, value: Arc<T>) -> bool {
        self.publish_snapshot(Arc::new(Snapshot { at, value }))
    }

    /// [`Slot::publish`], where `prefers(new, published)` ranks the two:
    /// `Greater`, and the new one wins at an equal stamp too; `Less`, and it
    /// loses at any. So what a reader carried from an index since replaced by a
    /// better one is not published over that, however new it is.
    pub(crate) fn publish_preferring(&self, at: u64, value: Arc<T>, prefers: &dyn Fn(&T, &T) -> std::cmp::Ordering) -> bool {
        self.publish_snapshot_ranked(Arc::new(Snapshot { at, value }), true, prefers)
    }

    /// [`Slot::publish`] of a snapshot the caller keeps a handle to — so the
    /// worker that built it can SERVE it whether or not the publish won. A
    /// publish loses to an equal stamp too (a fenced publish can land exactly
    /// on the slot's current stamp while a writer is in flight), and the
    /// loser's own snapshot is at least as current as what it lost to; it
    /// used to reload the slot and serve whatever was there.
    ///
    /// A snapshot built while the thread's key view has refused a read
    /// (remediation plan NEW-1) is never published: it serves its builder's
    /// failing statement, and nothing after it.
    pub(crate) fn publish_snapshot(&self, snap: Arc<Snapshot<T>>) -> bool {
        self.publish_snapshot_into(snap, true)
    }

    /// [`Slot::publish_snapshot`] over a published snapshot alone: refused
    /// by an empty slot as well as by a newer snapshot, in the same swap. A
    /// compaction's fold, which rebuilds the structures published when it
    /// began, publishes them so (ledger L-2434): one the memory reclaim let
    /// go of while the merge ran stays let go, and its next reader builds it.
    pub(crate) fn publish_snapshot_over(&self, snap: Arc<Snapshot<T>>) -> bool {
        self.publish_snapshot_into(snap, false)
    }

    /// [`Slot::publish_snapshot`], into an empty slot only when `into_empty`.
    fn publish_snapshot_into(&self, snap: Arc<Snapshot<T>>, into_empty: bool) -> bool {
        self.publish_snapshot_ranked(snap, into_empty, &|_, _| std::cmp::Ordering::Equal)
    }

    /// [`Slot::publish_snapshot`], where a snapshot at the SAME stamp as the
    /// published one also wins when `outranks(new, published)` says so
    /// (ledger L-2550b): a whole adjacency table over one a repair cut short,
    /// which is current at no epoch, so that a full repair clamped to exactly
    /// the cut's stamp by a writer in flight is not thrown away. Every other
    /// rule is `publish_snapshot`'s.
    pub(crate) fn publish_snapshot_outranking(&self, snap: Arc<Snapshot<T>>, outranks: &dyn Fn(&T, &T) -> bool) -> bool {
        self.publish_snapshot_ranked(snap, true, &|new, published| outranks(new, published).cmp(&false))
    }

    /// [`Slot::publish_snapshot_over`], with
    /// [`Slot::publish_snapshot_outranking`]'s rule at an equal stamp.
    pub(crate) fn publish_snapshot_over_outranking(
        &self,
        snap: Arc<Snapshot<T>>,
        outranks: &dyn Fn(&T, &T) -> bool,
    ) -> bool {
        self.publish_snapshot_ranked(snap, false, &|new, published| outranks(new, published).cmp(&false))
    }

    /// The publish every other one is: a newer snapshot wins, an older one
    /// loses, and at an equal stamp the published one stays, but as
    /// `prefers(new, published)` ranks them ([`Slot::publish_preferring`]).
    fn publish_snapshot_ranked(
        &self,
        snap: Arc<Snapshot<T>>,
        into_empty: bool,
        prefers: &dyn Fn(&T, &T) -> std::cmp::Ordering,
    ) -> bool {
        // Whether the snapshot loses to the one published.
        let loses = |c: &Snapshot<T>| {
            c.at > snap.at
                || match prefers(snap.value.as_ref(), c.value.as_ref()) {
                    std::cmp::Ordering::Less => true,
                    std::cmp::Ordering::Equal => c.at == snap.at,
                    std::cmp::Ordering::Greater => false,
                }
        };
        // Built while the thread's key view refused a read (remediation plan
        // NEW-1), the snapshot holds what it was not shown as absent: it
        // serves its own statement's failure, and is never published for the
        // next statement to answer from without a read. The misroute suite
        // (NEW-2) found `MATCH (n) RETURN n` answering an empty list, unrefused,
        // from a membership a refused statement had published.
        if engram_store::current_key_view().is_some_and(|v| v.is_refused()) {
            counted!("derived.snapshot not published: a read under its view was refused");
            return false;
        }
        let (mut won, mut empty) = (false, false);
        self.inner.rcu(|cur| match cur {
            Some(c) if loses(c.as_ref()) => {
                (won, empty) = (false, false);
                cur.clone()
            }
            None if !into_empty => {
                (won, empty) = (false, true);
                None
            }
            _ => {
                (won, empty) = (true, cur.is_none());
                Some(Arc::clone(&snap))
            }
        });
        if won {
            // Filled while empty: built for a statement that sought it, or
            // for none (the unread pass's mark). Over a snapshot, the mark
            // stands.
            if empty {
                self.note_filled();
            }
            self.forget_let_go();
            self.emptied.store(0, std::sync::atomic::Ordering::Release);
            counted!("derived.snapshot published");
        } else if !empty {
            counted!("derived.snapshot publish lost to a newer one");
        }
        won
    }

    /// Whether the memory reclaim let go of this slot's snapshot
    /// ([`Slot::note_let_go`]) and nothing has been published in it since.
    pub(crate) fn let_go_of(&self) -> bool {
        self.let_go.load(std::sync::atomic::Ordering::Acquire) & !SOUGHT != 0
    }

    /// What the snapshot the memory reclaim let go of held when it went
    /// ([`Slot::note_let_go`]), while nothing has been published here
    /// since; 0 otherwise.
    pub(crate) fn let_go_bytes(&self) -> u64 {
        self.let_go.load(std::sync::atomic::Ordering::Acquire) & !SOUGHT
    }

    /// Note that this slot's snapshot was taken out of it for the reason
    /// `why`, a code of 1 to 255, in the use epoch now (ledger L-2653): the
    /// caller has just taken it out. Kept until a publish fills the slot.
    pub(crate) fn note_emptied_by(&self, why: u8) {
        let at = u64::from(crate::reclaim::use_epoch());
        self.emptied.store((at << 8) | u64::from(why), std::sync::atomic::Ordering::Release);
    }

    /// Why and in which use epoch this slot's snapshot was last taken out
    /// ([`Slot::note_emptied_by`]), or `None` where nothing was since the last
    /// publish, or since its making.
    pub(crate) fn emptied(&self) -> Option<(u8, u32)> {
        let word = self.emptied.load(std::sync::atomic::Ordering::Acquire);
        (word != 0).then_some(((word & 0xFF) as u8, (word >> 8) as u32))
    }

    /// Replace the published snapshot `original` with `snap` at the SAME
    /// stamp — a fold in place: the same rows in a different layout. A
    /// compare-and-swap on the snapshot's IDENTITY, not its stamp: a stamp
    /// does not identify content once a retract (the fail-closed response to
    /// a poisoned log) and a rebuild have put a different table at the same
    /// stamp, and a swap on the stamp alone would reinstate the rows the
    /// retract threw away. Refused when the slot holds anything but
    /// `original` — moved on, retracted, rebuilt, or already refolded. Fix
    /// 83's maintenance pass uses it to fold a CURRENT table whose overlay a
    /// reader's repair left past the threshold — nothing else would.
    pub(crate) fn publish_refold(
        &self,
        original: &Arc<Snapshot<T>>,
        snap: Arc<Snapshot<T>>,
    ) -> bool {
        // A fold made while the thread's key view refused a read is not
        // published either (remediation plan M26): whatever the fold read
        // to make it was not all shown to it.
        if !crate::statement_view::keeps() {
            return false;
        }
        let mut won = false;
        self.inner.rcu(|cur| match cur {
            Some(c) if Arc::ptr_eq(c, original) => {
                won = true;
                Some(Arc::clone(&snap))
            }
            _ => {
                won = false;
                cur.clone()
            }
        });
        if won {
            counted!("derived.snapshot refolded in place");
        } else {
            counted!("derived.snapshot refold lost to a newer one");
        }
        won
    }

    /// RETRACT the published snapshot, whatever its stamp: the next reader
    /// finds nothing and builds from the store. The fail-closed response to
    /// a poisoned change log (see [`ChangeLog::record`]) — the one snapshot
    /// the raised floor cannot send to a rebuild is the one stamped AT the
    /// epoch, and that is the one that may be missing the row.
    pub(crate) fn retract(&self) {
        if self.inner.swap(None).is_some() {
            self.note_emptied();
            counted!("derived.snapshot retracted");
        }
    }

    /// [`Slot::retract`] of `original` alone: the slot emptied only while it
    /// holds that snapshot, by its IDENTITY, as [`Slot::publish_refold`]
    /// swaps one, and whether it did. A view's table its graph's base was
    /// let go under (`Graph::settle_lent_adj`): the graph that settles it
    /// must not empty a slot the view has filled again since.
    pub(crate) fn retract_if(&self, original: &Arc<Snapshot<T>>) -> bool {
        let mut retracted = false;
        self.inner.rcu(|cur| match cur {
            Some(c) if Arc::ptr_eq(c, original) => {
                retracted = true;
                None
            }
            _ => {
                retracted = false;
                cur.clone()
            }
        });
        if retracted {
            self.note_emptied();
            counted!("derived.snapshot retracted");
        }
        retracted
    }
}

// ── SingleFlight ────────────────────────────────────────────────────────────

/// A guard for the BUILD path only.
///
/// Held while one worker rebuilds a structure from the store so that N
/// workers missing at once do one rebuild. It is never held on the hit path
/// or the catch-up path, so single-threaded traces are unchanged and the
/// common case takes no lock. The loser re-checks the slot after acquiring
/// and usually finds the winner's publish. One per [`Slot`].
///
/// A worker that may be stopped while it waits — a statement waiting on
/// another's build (ledger L-2086) — waits through
/// [`SingleFlight::enter_unless`] instead of on the lock, which no stop
/// reaches: on a condition the guard's release and the builder's own looks
/// at its stop signal ([`SingleFlight::wake`]). The engine keeps no clock, so
/// nothing else wakes it.
#[derive(Debug, Default)]
pub(crate) struct SingleFlight {
    lock: std::sync::Mutex<()>,
    /// How many workers wait in [`SingleFlight::enter_unless`] now.
    waiting: std::sync::Mutex<usize>,
    /// Signalled when the guard is let go of, and when the builder looks at
    /// its stop, while a worker waits.
    woken: std::sync::Condvar,
}

/// A [`SingleFlight`]'s guard: the build path is this worker's until it is
/// dropped, and then every worker waiting through
/// [`SingleFlight::enter_unless`] is woken to take it.
#[derive(Debug)]
pub(crate) struct BuildGuard<'a> {
    held: Option<std::sync::MutexGuard<'a, ()>>,
    flight: &'a SingleFlight,
}

impl Drop for BuildGuard<'_> {
    fn drop(&mut self) {
        // Let go first, then wake: a waiter woken before the lock is free
        // would find it held and wait again, with nothing left to wake it.
        drop(self.held.take());
        self.flight.wake();
    }
}

impl SingleFlight {
    pub(crate) fn enter(&self) -> BuildGuard<'_> {
        if let Some(g) = self.try_enter() {
            return g;
        }
        let _counted = crate::waits::counted_on_a_worker();
        BuildGuard {
            held: Some(self.lock.lock().unwrap_or_else(|e| e.into_inner())),
            flight: self,
        }
    }

    /// The guard if nobody holds it, without waiting.
    pub(crate) fn try_enter(&self) -> Option<BuildGuard<'_>> {
        let held = match self.lock.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(BuildGuard {
            held: Some(held),
            flight: self,
        })
    }

    /// The guard, waiting for it while another worker holds it, unless
    /// `stopped` answers `true` — asked before each wait and each time this
    /// waiter is woken — and then `None`.
    ///
    /// The guard is tried with `waiting` held, and this waiter is counted in
    /// it before the condition releases it, so a guard let go of between the
    /// try and the wait still wakes it: the release takes `waiting` once the
    /// lock is free ([`BuildGuard`]'s drop), which it cannot do until this
    /// waiter waits.
    pub(crate) fn enter_unless(&self, stopped: &dyn Fn() -> bool) -> Option<BuildGuard<'_>> {
        let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        // Its place among the workers that wait, from its first wait on.
        let mut place = None;
        loop {
            if let Some(g) = self.try_enter() {
                return Some(g);
            }
            if stopped() {
                return None;
            }
            counted!("derived.a build's waiter waited for it");
            if place.is_none() {
                place = crate::waits::counted_on_a_worker();
            }
            *waiting += 1;
            waiting = self.woken.wait(waiting).unwrap_or_else(|e| e.into_inner());
            *waiting -= 1;
        }
    }

    /// Wake every worker waiting in [`SingleFlight::enter_unless`], to try
    /// the guard and ask its stop again: one lock of an uncontended mutex
    /// when none waits.
    pub(crate) fn wake(&self) {
        if *self.waiting.lock().unwrap_or_else(|e| e.into_inner()) > 0 {
            self.woken.notify_all();
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// What a test runs on a build's thread at each of the build's looks at
    /// its stops, once its waiters are woken ([`Slot::wake_waiters`]).
    static AT_A_LOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` on this thread at each look of a build it runs, once the
/// build has woken its waiters, until set to `None` (ledger L-2096's tests).
#[cfg(test)]
pub(crate) fn set_at_a_look_for_test(hook: Option<Box<dyn FnMut()>>) {
    AT_A_LOOK.with(|h| *h.borrow_mut() = hook);
}

/// Where a build looks at its stops: an armed [`set_at_a_look_for_test`]
/// runs here.
#[cfg(test)]
pub(crate) fn at_a_look() {
    AT_A_LOOK.with(|h| {
        if let Some(hook) = h.borrow_mut().as_mut() {
            hook();
        }
    });
}

// ── MembersView — an id set that catches up in O(delta) ────────────────────

/// Past this many pending ids in the overlay, fold into a new base.
///
/// Every `contains` is two or three binary searches whatever the overlay
/// holds, so this bounds the overlay's MEMORY and the cost of the sorted
/// insert that maintains it, not the read. Chosen equal to the range index's
/// `FOLD_AT` so the two structures age the same way.
pub(crate) const MEMBERS_FOLD_AT: usize = 4_096;

/// Ids a base must hold before a presence bitmap is worth building over it.
///
/// Below this the base fits in a few cache lines and a binary search over it
/// costs ~12 probes that mostly hit; the bitmap would save nothing and cost an
/// allocation.
pub(crate) const MEMBERS_BITS_MIN: usize = 4_096;

/// Bytes of bitmap a base may spend PER ID before it is judged too sparse.
///
/// The bitmap covers the base's id SPAN, so a label of n ids scattered over a
/// span of s costs s/8 bytes. Four bytes per id caps that at half what the
/// base vector itself already costs (8 bytes an id), which is the point past
/// which a denser test stops being obviously worth its memory.
pub(crate) const MEMBERS_BITS_MAX_BYTES_PER_ID: u64 = 4;

/// A dense presence bitmap over a base's id span.
///
/// `MembersView::contains` walks the base with a binary search — ~21 probes
/// over 3.1M `Message` ids at SF1, nearly all cache misses, on EVERY candidate
/// peer a hop's label filter examines. This answers the same question with one
/// probe into a structure small enough to stay resident: `Message`'s span is
/// its own length, so 3.1M ids cost 390 KB.
///
/// Built at most once per BASE and shared by every view that carries it — the
/// overlay changes on catch-up but the base does not, so a bitmap outlives
/// every catch-up between two rebuilds.
#[derive(Debug)]
pub(crate) struct BaseBits {
    lo: u64,
    words: Box<[u64]>,
}

impl BaseBits {
    /// Build over `base`, or decline when it is too small or too sparse to be
    /// worth the memory. `base` must be sorted ascending.
    pub(crate) fn build(base: &[u64]) -> Option<BaseBits> {
        let lo = *base.first()?;
        let hi = *base.last()?;
        if base.len() < MEMBERS_BITS_MIN {
            return None;
        }
        let span = hi - lo + 1;
        let words = span.div_ceil(64);
        if words.saturating_mul(8)
            > (base.len() as u64).saturating_mul(MEMBERS_BITS_MAX_BYTES_PER_ID)
        {
            return None;
        }
        let mut w = vec![0u64; usize::try_from(words).ok()?];
        for &id in base {
            let off = id - lo;
            w[usize::try_from(off >> 6).expect("span fits, checked above")] |= 1u64 << (off & 63);
        }
        Some(BaseBits {
            lo,
            words: w.into_boxed_slice(),
        })
    }

    /// Is `id` present? One bounds check and one probe.
    pub(crate) fn test(&self, id: u64) -> bool {
        let Some(off) = id.checked_sub(self.lo) else {
            return false;
        };
        let Ok(w) = usize::try_from(off >> 6) else {
            return false;
        };
        self.words
            .get(w)
            .is_some_and(|x| (x >> (off & 63)) & 1 == 1)
    }
}

/// A sorted set of ids as an immutable base plus a small overlay.
///
/// The membership of a label was an `Arc<Vec<u64>>`, and applying a delta of
/// k ids to it copied the whole vector: O(label) per catch-up. This keeps the
/// base shared and untouched, records adds and removes in two small sorted
/// overlays, and folds into a new base only past `MEMBERS_FOLD_AT`.
///
/// Invariants, maintained by [`MembersView::apply`] and relied on by `len`:
/// `added ∩ base = ∅` and `removed ⊆ base`. They make `len` O(1) and
/// `contains` three binary searches.
#[derive(Debug, Clone)]
pub struct MembersView {
    base: Arc<Vec<u64>>,
    added: Arc<Vec<u64>>,
    removed: Arc<Vec<u64>>,
    /// The materialised sorted vector, for the consumers that need a slice:
    /// computed at most ONCE per snapshot and shared by every clone of it.
    /// Without this a snapshot carrying an overlay was re-materialised by
    /// every read that asked for a slice — O(label) per query for as long as
    /// the overlay lived, which under a read-only load is for ever. Measured
    /// on the pod: the 90k-id `:Message` label copied on every pipeline
    /// statement, ~1.5 ms a read.
    flat: Arc<std::sync::OnceLock<Arc<Vec<u64>>>>,
    /// A presence bitmap over the BASE, built at most once per base and shared
    /// by every view that carries it (catch-up clones the base, so it clones
    /// this too). `None` inside the `OnceLock` records a base judged too small
    /// or too sparse — a decision, taken once, not re-taken per probe.
    base_bits: Arc<std::sync::OnceLock<Option<BaseBits>>>,
    /// Base probes seen so far, so the bitmap is built only once THIS base has
    /// proven busy. A label touched a handful of times must not pay a build.
    base_probes: Arc<std::sync::atomic::AtomicU64>,
}

impl MembersView {
    /// A view over a sorted id vector, with no overlay.
    pub fn from_base(base: Arc<Vec<u64>>) -> Self {
        MembersView {
            base,
            added: Arc::new(Vec::new()),
            removed: Arc::new(Vec::new()),
            flat: Arc::new(std::sync::OnceLock::new()),
            base_bits: Arc::new(std::sync::OnceLock::new()),
            base_probes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    /// The empty set.
    pub fn empty() -> Self {
        Self::from_base(Arc::new(Vec::new()))
    }

    /// Whether nothing but this view holds its base: a statement reading the
    /// membership holds a clone, which shares the base and keeps it in
    /// memory however the cache stands.
    pub(crate) fn holds_its_base_alone(&self) -> bool {
        Arc::strong_count(&self.base) == 1
    }

    /// Membership test: three binary searches, no allocation.
    pub fn contains(&self, id: u64) -> bool {
        self.contains_with(id, 0)
    }

    /// [`MembersView::contains`], with the base answered from a presence
    /// BITMAP once this base has been probed `bitmap_after` times.
    ///
    /// The overlays stay binary searches — they are small and cache-resident,
    /// and they are what changes. Only the base is worth a denser form, and
    /// only when it is large, dense and busy: the threshold is a probe count
    /// rather than a size so a label touched a handful of times never pays a
    /// build. `0` never builds, which is what plain `contains` asks for.
    pub fn contains_with(&self, id: u64, bitmap_after: usize) -> bool {
        if self.added.binary_search(&id).is_ok() {
            return true;
        }
        self.base_contains(id, bitmap_after) && self.removed.binary_search(&id).is_err()
    }

    fn base_contains(&self, id: u64, bitmap_after: usize) -> bool {
        if bitmap_after == 0 {
            return self.base.binary_search(&id).is_ok();
        }
        if let Some(decided) = self.base_bits.get() {
            return match decided {
                Some(bits) => bits.test(id),
                None => self.base.binary_search(&id).is_ok(),
            };
        }
        let seen = self
            .base_probes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(1);
        if seen < bitmap_after as u64 {
            return self.base.binary_search(&id).is_ok();
        }
        match self.base_bits.get_or_init(|| {
            let built = BaseBits::build(&self.base);
            if built.is_some() {
                counted!("derived.members base bitmap built");
                crate::counters::MEMBERS_BITMAPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else {
                counted!("derived.members base declined a bitmap");
            }
            built
        }) {
            Some(bits) => bits.test(id),
            None => self.base.binary_search(&id).is_ok(),
        }
    }

    /// The number of ids — O(1) by the invariants above.
    pub fn len(&self) -> usize {
        self.base.len() - self.removed.len() + self.added.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether any change is layered over the base.
    pub fn has_overlay(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty()
    }

    /// The ids in ascending order — a sorted merge of the base (minus removes)
    /// and the adds.
    ///
    /// The removals are applied by a single forward cursor, not a binary
    /// search per base element. `removed ⊆ base` and both are sorted, so one
    /// pass suffices: this is O(base + removed) rather than
    /// O(base · log removed), which over a 3.1M-id `:Message` base is 3.1M
    /// searches saved on every materialisation.
    pub fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        let mut rem = self.removed.iter().copied().peekable();
        let mut base = self
            .base
            .iter()
            .copied()
            .filter(move |id| {
                while rem.peek().is_some_and(|r| r < id) {
                    rem.next();
                }
                if rem.peek() == Some(id) {
                    rem.next();
                    return false;
                }
                true
            })
            .peekable();
        let mut add = self.added.iter().copied().peekable();
        std::iter::from_fn(move || match (base.peek(), add.peek()) {
            (Some(b), Some(a)) => {
                if a < b {
                    add.next()
                } else {
                    base.next()
                }
            }
            (Some(_), None) => base.next(),
            (None, Some(_)) => add.next(),
            (None, None) => None,
        })
    }

    /// Materialise as a plain sorted vector, for the consumers that genuinely
    /// need a slice. With no overlay this is a clone of the shared base's
    /// `Arc`, not of its contents; with one, the O(n) merge is paid once per
    /// snapshot and every later call (from any clone) shares it.
    pub fn to_arc_vec(&self) -> Arc<Vec<u64>> {
        if !self.has_overlay() {
            return Arc::clone(&self.base);
        }
        Arc::clone(self.flat.get_or_init(|| {
            counted!("derived.members view materialised");
            crate::counters::MEMBERS_MATERIALISED
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let out: Vec<u64> = self.iter().collect();
            crate::counters::MEMBERS_FLAT_ROWS
                .fetch_add(out.len() as u64, std::sync::atomic::Ordering::Relaxed);
            Arc::new(out)
        }))
    }

    /// Apply `changes` — `(id, joined)` pairs in stamp order — and return the
    /// caught-up view. O((overlay + k) + k log k) for k changes; folds past
    /// `MEMBERS_FOLD_AT`. This is the BATCHED fold (see
    /// [`MembersView::apply_batched`]); [`MembersView::apply_serial`] is the
    /// fold it replaced, kept as the differential arm.
    pub fn apply(&self, changes: impl IntoIterator<Item = (u64, bool)>) -> MembersView {
        self.apply_batched(changes)
    }

    /// [`MembersView::apply`] with the fold chosen by the caller — the lever
    /// the graph exposes so a test can prove the two arms agree.
    pub fn apply_with(
        &self,
        changes: impl IntoIterator<Item = (u64, bool)>,
        batch: bool,
    ) -> MembersView {
        self.apply_with_folding_at(changes, batch, MEMBERS_FOLD_AT)
    }

    /// [`MembersView::apply_with`], folding only past `fold_at` pending ids
    /// (`usize::MAX`: never). Who folds, and when, is the caller's decision.
    pub(crate) fn apply_with_folding_at(
        &self,
        changes: impl IntoIterator<Item = (u64, bool)>,
        batch: bool,
        fold_at: usize,
    ) -> MembersView {
        if batch {
            self.apply_batched_at(changes, fold_at)
        } else {
            self.apply_serial_at(changes, fold_at)
        }
    }

    /// The fold as one sort and one merge pass.
    ///
    /// Only the LAST change to an id decides its state — a join after a leave
    /// is a member, a leave after a join is not — so the k changes collapse to
    /// a sorted map of last-change-per-id (O(k log k)), and that map merges
    /// with the sorted `added`/`removed` overlays in a single two-pointer pass
    /// (O(overlay + k)). Every id in the map REPLACES its old overlay entry;
    /// every id not in the map keeps it. That is exactly the state the serial
    /// fold reaches by applying each change in turn, proven by the
    /// `batched_fold_equals_serial_fold` differential below.
    ///
    /// The serial fold inserted each change into a sorted `Vec` at its
    /// position — O(overlay) per change, O(k²) per catch-up — and a 5k-write
    /// burst with no reader between made the first `:Message` scan after it
    /// 40-50× its steady cost.
    pub fn apply_batched(&self, changes: impl IntoIterator<Item = (u64, bool)>) -> MembersView {
        self.apply_batched_at(changes, MEMBERS_FOLD_AT)
    }

    fn apply_batched_at(
        &self,
        changes: impl IntoIterator<Item = (u64, bool)>,
        fold_at: usize,
    ) -> MembersView {
        let mut last: BTreeMap<u64, bool> = BTreeMap::new();
        for (id, joined) in changes {
            last.insert(id, joined); // later stamps overwrite: last change wins
        }
        let mut added: Vec<u64> = Vec::with_capacity(self.added.len() + last.len());
        let mut removed: Vec<u64> = Vec::with_capacity(self.removed.len() + last.len());
        let mut a = self.added.iter().copied().peekable();
        let mut r = self.removed.iter().copied().peekable();
        for (&id, &joined) in &last {
            // Carry the old overlay entries below `id` forward unchanged.
            while a.peek().is_some_and(|&x| x < id) {
                added.push(a.next().expect("peeked"));
            }
            while r.peek().is_some_and(|&x| x < id) {
                removed.push(r.next().expect("peeked"));
            }
            // An old entry AT `id` is superseded by the change.
            if a.peek() == Some(&id) {
                a.next();
            }
            if r.peek() == Some(&id) {
                r.next();
            }
            let in_base = self.base.binary_search(&id).is_ok();
            match (joined, in_base) {
                (true, true) | (false, false) => {} // the base already says so
                (true, false) => added.push(id),
                (false, true) => removed.push(id),
            }
        }
        added.extend(a);
        removed.extend(r);
        self.finish_apply(added, removed, fold_at)
    }

    /// The fold as it was: each change inserted into the sorted overlay at
    /// its position — O(overlay) per change. Kept for the differential test
    /// and the graph's `members_batch_fold` lever; not the production path.
    pub fn apply_serial(&self, changes: impl IntoIterator<Item = (u64, bool)>) -> MembersView {
        self.apply_serial_at(changes, MEMBERS_FOLD_AT)
    }

    fn apply_serial_at(
        &self,
        changes: impl IntoIterator<Item = (u64, bool)>,
        fold_at: usize,
    ) -> MembersView {
        let mut added: Vec<u64> = (*self.added).clone();
        let mut removed: Vec<u64> = (*self.removed).clone();
        for (id, joined) in changes {
            let in_base = self.base.binary_search(&id).is_ok();
            if joined {
                if in_base {
                    // Re-added after a remove: undo the remove.
                    if let Ok(i) = removed.binary_search(&id) {
                        removed.remove(i);
                    }
                } else if let Err(i) = added.binary_search(&id) {
                    added.insert(i, id);
                }
            } else if in_base {
                if let Err(i) = removed.binary_search(&id) {
                    removed.insert(i, id);
                }
            } else if let Ok(i) = added.binary_search(&id) {
                added.remove(i);
            }
        }
        self.finish_apply(added, removed, fold_at)
    }

    /// The tail both folds share: the new view over the shared base, folded
    /// into a fresh base past `fold_at` pending ids.
    fn finish_apply(&self, added: Vec<u64>, removed: Vec<u64>, fold_at: usize) -> MembersView {
        let next = MembersView {
            base: Arc::clone(&self.base),
            added: Arc::new(added),
            removed: Arc::new(removed),
            // A new snapshot, so a fresh materialisation cache — but the SAME
            // base, so the same bitmap and the same probe count. The overlay is
            // what moved; the base the bitmap describes did not.
            flat: Arc::new(std::sync::OnceLock::new()),
            base_bits: Arc::clone(&self.base_bits),
            base_probes: Arc::clone(&self.base_probes),
        };
        if next.added.len() + next.removed.len() > fold_at {
            return next.folded();
        }
        counted!("derived.members view caught up");
        next
    }

    /// Pending ids: additions plus withdrawn base ids.
    pub(crate) fn overlay_len(&self) -> usize {
        self.added.len() + self.removed.len()
    }

    /// The same members over a fresh base, nothing pending. O(label).
    pub(crate) fn folded(&self) -> MembersView {
        counted!("derived.members view folded");
        crate::counters::MEMBERS_FOLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        MembersView::from_base(Arc::new(self.iter().collect()))
    }

    /// `self`, a later view over the SAME base as `source`, re-expressed over
    /// `folded`, the fold of `source`: the same members, with an overlay of
    /// only what changed since `source`. O(overlay), no walk of the label.
    /// `None` when `self` does not stand on `source`'s base (a rebuild or
    /// another fold replaced it), which the caller treats as "do not
    /// publish".
    ///
    /// With `B` the shared base, `As`/`Rs` the source's overlay and `A'`/`R'`
    /// this view's, the fold is `F = (B - Rs) | As` and this view's members
    /// `L = (B - R') | A'`; so `F - L = (R' - Rs) | (As - A')` and
    /// `L - F = (A' - As) | (Rs - R')`, which keep the invariants
    /// `added & F = {}` and `removed <= F`.
    pub(crate) fn rebased_onto(&self, source: &MembersView, folded: &MembersView) -> Option<MembersView> {
        if !Arc::ptr_eq(&self.base, &source.base) || !folded.added.is_empty() || !folded.removed.is_empty() {
            return None;
        }
        fn minus(a: &[u64], b: &[u64]) -> Vec<u64> {
            let mut out = Vec::new();
            let mut j = 0;
            for &x in a {
                while j < b.len() && b[j] < x {
                    j += 1;
                }
                if j >= b.len() || b[j] != x {
                    out.push(x);
                }
            }
            out
        }
        fn union(a: Vec<u64>, b: Vec<u64>) -> Vec<u64> {
            let mut out = Vec::with_capacity(a.len() + b.len());
            let (mut i, mut j) = (0, 0);
            while i < a.len() || j < b.len() {
                let take_a = j >= b.len() || (i < a.len() && a[i] <= b[j]);
                let x = if take_a { a[i] } else { b[j] };
                if take_a {
                    i += 1;
                } else {
                    j += 1;
                }
                if out.last() != Some(&x) {
                    out.push(x);
                }
            }
            out
        }
        let removed = union(minus(&self.removed, &source.removed), minus(&source.added, &self.added));
        let added = union(minus(&self.added, &source.added), minus(&source.removed, &self.removed));
        Some(MembersView {
            base: Arc::clone(&folded.base),
            added: Arc::new(added),
            removed: Arc::new(removed),
            // The same members, so the same materialised vector, if a reader
            // has already paid for it.
            flat: Arc::clone(&self.flat),
            base_bits: Arc::clone(&folded.base_bits),
            base_probes: Arc::clone(&folded.base_probes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WHAT A LET-GO SLOT'S SEEKERS COUNT IS GIVEN BACK WHATEVER THE
    /// INTERLEAVING (ledger L-2133). Statements seek a table the reclaim let
    /// go of while one of them rebuilds and publishes it, and the reclaim
    /// lets it go again, many times over: once every thread is done and the
    /// last let-go is forgotten, the gauge holds nothing. Kept as two
    /// atomics, a seeker that read the bytes before a publish cleared them
    /// marked the slot sought after it, and added bytes no publish would
    /// take back: the gauge drifted for the life of the process, and the
    /// block cache's restore left that much room out for good.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn what_a_let_go_slots_seekers_count_is_given_back_whatever_the_interleaving() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let gauge = AtomicU64::new(0);
        let slot: Slot<u32> = Slot::default();
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        slot.note_sought_in(&gauge);
                    }
                });
            }
            s.spawn(|| {
                // Each let-go a different size, so bytes added for one and
                // taken back for another show.
                for round in 1..=200_000u64 {
                    slot.note_let_go_in(round, &gauge);
                    std::hint::spin_loop();
                    slot.forget_let_go_in(&gauge);
                }
                done.store(true, Ordering::Relaxed);
            });
        });
        slot.forget_let_go_in(&gauge);
        assert_eq!(
            gauge.load(Ordering::Acquire),
            0,
            "the gauge kept bytes no slot holds as sought: what a seeker added was never given back"
        );
        // And while a let-go stands sought, it is counted once.
        slot.note_let_go_in(4096, &gauge);
        slot.note_sought_in(&gauge);
        slot.note_sought_in(&gauge);
        assert_eq!(gauge.load(Ordering::Acquire), 4096, "a let-go slot sought twice was counted twice");
        slot.forget_let_go_in(&gauge);
        assert_eq!(gauge.load(Ordering::Acquire), 0);
    }

    /// A slot map past its bound lets go of the slot asked for least
    /// recently, one for each slot inserted: never the whole map, and never a
    /// slot whose key is kept (ledger L-1959).
    #[test]
    fn a_slot_map_past_its_bound_lets_go_of_its_least_recently_used_slot_and_never_a_kept_one() {
        let map: arc_swap::ArcSwap<BTreeMap<u32, Arc<Slot<u32>>>> = Default::default();
        let kept = |k: &u32| *k >= 100;
        for k in [100u32, 101, 1, 2, 3] {
            let (_, gone) = slot_in_keeping(&map, &k, 3, &kept);
            assert!(gone.is_empty(), "{k}: three unkept slots fit a bound of three");
        }
        // 1 asked for again: 2 is the one asked for least recently now.
        let (_, gone) = slot_in_keeping(&map, &1, 3, &kept);
        assert!(gone.is_empty(), "a hit inserts nothing");
        let (_, gone) = slot_in_keeping(&map, &4, 3, &kept);
        assert_eq!(gone, vec![2], "the least recently used unkept slot goes, and only it");
        assert_eq!(map.load().keys().copied().collect::<Vec<_>>(), vec![1, 3, 4, 100, 101]);
        // More kept slots than the bound: none goes.
        for k in 102u32..110 {
            let (_, gone) = slot_in_keeping(&map, &k, 3, &kept);
            assert!(gone.is_empty(), "{k}: a kept slot is not counted against the bound");
        }
        // With nothing kept, the bound holds the three asked for last.
        let plain: arc_swap::ArcSwap<BTreeMap<u32, Arc<Slot<u32>>>> = Default::default();
        for k in 0..5u32 {
            let _ = slot_in(&plain, &k, 3);
        }
        assert_eq!(plain.load().keys().copied().collect::<Vec<_>>(), vec![2, 3, 4]);
    }

    #[test]
    fn change_log_since_is_a_suffix_and_prune_raises_the_floor() {
        let mut l: ChangeLog<u64> = ChangeLog::new(100);
        for ts in 1..=5u64 {
            l.record(ts * 10, ts);
        }
        assert_eq!(l.epoch(), 50);
        let got: Vec<u64> = l.since(20).map(|(_, e)| *e).collect();
        assert_eq!(
            got,
            vec![3, 4, 5],
            "since(20) must be exactly the entries stamped after 20"
        );
        assert!(l.covers(0));
        l.prune_below(30);
        assert!(
            !l.covers(20),
            "a snapshot older than the prune point cannot catch up"
        );
        assert!(l.covers(30));
        let got: Vec<u64> = l.since(30).map(|(_, e)| *e).collect();
        assert_eq!(got, vec![4, 5]);
    }

    /// The oldest stamp a catch-up of at most `n` entries can stand at: the
    /// floor while the log holds no more, and otherwise the stamp below
    /// which more than `n` lie — equal stamps kept together.
    #[test]
    fn the_stamp_keeping_at_most_n_entries_is_the_oldest_that_needs_no_more() {
        let mut l: ChangeLog<u64> = ChangeLog::new(100);
        for (ts, e) in [(10, 1), (20, 2), (20, 3), (30, 4), (40, 5)] {
            l.record(ts, e);
        }
        assert_eq!(l.stamp_keeping_at_most(5), 0, "every entry fits: the floor");
        assert_eq!(l.stamp_keeping_at_most(2), 20);
        assert_eq!(l.count_since(20), 2);
        assert_eq!(l.count_since(19), 4, "and any older stamp needs more");
        assert_eq!(l.stamp_keeping_at_most(3), 20, "two entries at one stamp are one step");
        assert_eq!(l.stamp_keeping_at_most(0), 40);
        l.prune_below(25);
        assert_eq!(l.stamp_keeping_at_most(5), 25, "never below the floor");
        assert_eq!(ChangeLog::<u64>::born_at(10, 7).born(), 7);
        assert_eq!(ChangeLog::<u64>::new(10).born(), 0);
    }

    #[test]
    fn a_backwards_stamp_is_folded_forward_not_reordered() {
        let mut l: ChangeLog<&str> = ChangeLog::new(100);
        l.record(10, "a");
        l.record(5, "b"); // observed the clock before a concurrent writer
        let got: Vec<&str> = l.since(9).map(|(_, e)| *e).collect();
        assert_eq!(
            got,
            vec!["a", "b"],
            "the late entry must still be seen by a reader at 9"
        );
    }

    #[test]
    fn overflow_and_touch_force_a_rebuild_rather_than_a_short_catch_up() {
        let mut l: ChangeLog<u64> = ChangeLog::new(3);
        for ts in 1..=4u64 {
            l.record(ts, ts);
        }
        assert_eq!(
            l.len(),
            2,
            "past the cap the OLDEST HALF is dropped (fix 88), never everything"
        );
        assert!(
            !l.covers(1),
            "a snapshot from before the dropped half must rebuild"
        );
        assert!(
            l.covers(2),
            "a snapshot at the last dropped stamp still catches up: everything after it is kept"
        );
        let got: Vec<u64> = l.since(2).map(|(_, e)| *e).collect();
        assert_eq!(got, vec![3, 4]);
        assert!(l.covers(4));
        let mut t: ChangeLog<u64> = ChangeLog::new(3);
        t.record(1, 1);
        t.touch(7);
        assert_eq!(t.epoch(), 7);
        assert!(!t.covers(6));
    }

    /// A snapshot built after the statement's key view latched a refusal
    /// holds what the refused read was not shown as absent, so it is not
    /// published: the next statement would answer from it with no read, and
    /// so meet no refusal.
    #[test]
    fn a_snapshot_built_under_a_refused_key_view_is_not_published() {
        use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
        let s: Slot<&str> = Slot::default();
        let store = engram_store::Store::new();
        let view = engram_store::KeyView::statement((Realm(1), Namespace(1)), &[]);
        engram_store::with_key_view(std::sync::Arc::clone(&view), || {
            assert!(s.publish(3, Arc::new("built before any refusal")));
            // A read of another realm's rows: refused, and latched in the view.
            let theirs = KeyPrefix {
                realm: Realm(2),
                namespace: Namespace(1),
                kind: Kind::NODE,
                partition: Partition(0),
            };
            assert_eq!(store.get(&theirs, b"n"), None);
            assert!(
                !s.publish(5, Arc::new("built from what the refused read was not shown")),
                "a snapshot built after a refusal was published"
            );
        });
        assert!(view.is_refused());
        assert_eq!(*s.load().expect("snap").value, "built before any refusal");
        assert!(s.publish(5, Arc::new("built by the next statement")), "the next statement publishes");
    }

    /// A refold replaces the EXACT snapshot it was given, never merely one at
    /// the same stamp: a retract (the fail-closed response to a poisoned log)
    /// followed by a rebuild puts a different table at the same stamp, and a
    /// swap on the stamp alone would have reinstated the rows the retract
    /// threw away.
    #[test]
    fn slot_refold_replaces_only_the_snapshot_it_was_given() {
        let s: Slot<&str> = Slot::default();
        assert!(s.publish(5, Arc::new("five")));
        let x = s.load().expect("snap");
        let folded = Arc::new(Snapshot {
            at: 5,
            value: Arc::new("five, folded"),
        });
        assert!(
            s.publish_refold(&x, folded),
            "the snapshot that was folded must refold"
        );
        assert_eq!(*s.load().expect("snap").value, "five, folded");
        assert!(
            !s.publish_refold(
                &x,
                Arc::new(Snapshot {
                    at: 5,
                    value: Arc::new("five, folded twice"),
                })
            ),
            "a refold of a snapshot the slot no longer holds must be refused"
        );
        s.retract();
        assert!(s.publish(5, Arc::new("five, rebuilt")));
        assert!(
            !s.publish_refold(
                &x,
                Arc::new(Snapshot {
                    at: 5,
                    value: Arc::new("five, folded stale"),
                })
            ),
            "a rebuild at the same stamp must not be displaced by a fold of what the retract removed"
        );
        assert_eq!(*s.load().expect("snap").value, "five, rebuilt");
        let y = s.load().expect("snap");
        assert!(s.publish(6, Arc::new("six")));
        assert!(
            !s.publish_refold(
                &y,
                Arc::new(Snapshot {
                    at: 5,
                    value: Arc::new("five, folded late"),
                })
            ),
            "a newer stamp is never displaced"
        );
        assert_eq!(*s.load().expect("snap").value, "six");
    }

    #[test]
    fn slot_publish_is_monotone() {
        let s: Slot<&str> = Slot::default();
        assert!(s.publish(5, Arc::new("five")));
        assert!(
            !s.publish(3, Arc::new("three")),
            "an older build must not overwrite"
        );
        assert_eq!(*s.load().expect("snap").value, "five");
        assert!(s.publish(6, Arc::new("six")));
        assert_eq!(*s.load().expect("snap").value, "six");
        s.retract();
        assert!(s.load().is_none(), "a retracted slot holds nothing");
        assert!(
            s.publish(2, Arc::new("two")),
            "after a retract any stamp publishes"
        );
    }

    /// A stamp at or below what a PUBLISHED snapshot pruned behind poisons
    /// the log: the entries go, the floor rises to the epoch, the caller is
    /// told. An overflow-raised floor is NOT a published snapshot and a late
    /// stamp below it is folded forward as before — that case is legitimate
    /// (a writer in flight across an overflow) and must not fail closed.
    #[test]
    fn a_stamp_below_a_published_snapshot_poisons_the_log() {
        let mut l: ChangeLog<&str> = ChangeLog::new(100);
        assert!(!l.record(10, "a"));
        l.prune_below(10); // a snapshot at 10 was published
        assert!(!l.record(12, "b"));
        assert!(
            l.record(9, "late"),
            "a stamp below the published snapshot must poison"
        );
        assert_eq!(l.len(), 0, "the entries are dropped");
        assert_eq!(l.epoch(), 12);
        assert!(!l.covers(11), "everything below the epoch must rebuild");
        assert!(l.covers(12));
        // Overflow raises the floor but not `pruned_to`.
        let mut o: ChangeLog<u64> = ChangeLog::new(2);
        for ts in 1..=3u64 {
            assert!(!o.record(ts, ts));
        }
        assert!(
            !o.covers(0),
            "overflowed: the oldest entry (stamp 1) is gone"
        );
        assert!(o.covers(1), "and the floor is the last DROPPED stamp");
        assert!(
            !o.record(1, 9),
            "a late stamp below an overflow floor is folded, not poison"
        );
    }

    /// Fix 88, at the mechanism: a log that overflows keeps its newest half,
    /// so a snapshot that was current a moment before the overflow catches
    /// up over exactly the entries it lacks, while one from before the
    /// dropped half is refused. The memory bound is unchanged: the log
    /// never holds more than `cap` entries after a record.
    #[test]
    fn an_overflow_keeps_the_newest_half_so_a_current_snapshot_still_catches_up() {
        let cap = 8;
        let mut l: ChangeLog<u64> = ChangeLog::new(cap);
        for ts in 1..=cap as u64 {
            l.record(ts, ts);
        }
        assert_eq!(l.len(), cap, "at the cap nothing is dropped");
        // A reader caught up at stamp 7 (a published snapshot prunes behind
        // itself in production; here the snapshot simply IS at 7).
        let at = 7u64;
        l.record(9, 9); // the ninth entry: overflow
        assert_eq!(l.len(), 5, "the oldest four of nine go: {}", l.len());
        assert!(
            l.covers(at),
            "a snapshot one entry behind the overflow is still covered"
        );
        let got: Vec<u64> = l.since(at).map(|(_, e)| *e).collect();
        assert_eq!(got, vec![8, 9], "and catches up over exactly what it lacks");
        assert!(
            !l.covers(3),
            "a snapshot from before the dropped half rebuilds"
        );
        assert!(
            l.covers(4),
            "the floor is the last dropped stamp, inclusive"
        );
        // Keep writing: the bound holds and the floor keeps pace.
        for ts in 10..=100u64 {
            l.record(ts, ts);
            assert!(l.len() <= cap, "the cap is a bound on memory: {}", l.len());
        }
        assert!(l.covers(100));
        assert!(!l.covers(50));
    }

    /// The log as it was before its entries were sealed into chunks: one
    /// `VecDeque`, the same rules. The chunked log must answer every question
    /// exactly as this does.
    struct PlainLog {
        entries: VecDeque<(u64, u64)>,
        first_seq: u64,
        epoch: u64,
        floor: u64,
        pruned_to: u64,
        cap: usize,
    }

    impl PlainLog {
        fn record(&mut self, ts: u64, e: u64) -> bool {
            let poisoned = ts <= self.pruned_to;
            if ts < self.epoch {
                self.entries.push_back((self.epoch, e));
            } else {
                self.epoch = ts;
                self.entries.push_back((ts, e));
            }
            if poisoned {
                self.first_seq += self.entries.len() as u64;
                self.entries.clear();
                self.floor = self.floor.max(self.epoch);
                return true;
            }
            if self.entries.len() > self.cap {
                let drop = (self.entries.len() / 2).max(1);
                let last = self.entries[drop - 1].0;
                self.entries.drain(..drop);
                self.first_seq += drop as u64;
                self.floor = self.floor.max(last);
            }
            false
        }

        fn prune_below(&mut self, at: u64) {
            let n = self.entries.partition_point(|(ts, _)| *ts <= at);
            self.entries.drain(..n);
            self.first_seq += n as u64;
            self.floor = self.floor.max(at);
            self.pruned_to = self.pruned_to.max(at);
        }

        fn since_numbered(&self, at: u64) -> Vec<(u64, (u64, u64))> {
            let start = self.entries.partition_point(|(ts, _)| *ts <= at);
            self.entries
                .iter()
                .skip(start)
                .enumerate()
                .map(|(i, e)| (self.first_seq + (start + i) as u64, *e))
                .collect()
        }
    }

    /// Thousands of entries, so every answer crosses chunk boundaries:
    /// records (some with a stamp that went backwards), prunes that leave a
    /// backlog of several chunks, overflows that drop half the log from the
    /// middle of a chunk, and, rarely, a stamp below a pruned one, which
    /// poisons. After each step the chunked log yields the same entries,
    /// under the same sequence numbers, read directly or taken as a delta, as
    /// the plain one; and the deltas taken did start inside sealed chunks.
    #[test]
    fn a_chunked_log_answers_as_the_plain_list_of_its_entries() {
        let cap = 5 * CHANGE_LOG_CHUNK + 37;
        let mut l: ChangeLog<u64> = ChangeLog::new(cap);
        let mut m = PlainLog {
            entries: VecDeque::new(),
            first_seq: 0,
            epoch: 0,
            floor: 0,
            pruned_to: 0,
            cap,
        };
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut clock = 0u64;
        let (mut poisoned, mut overflowed, mut longest) = (0, 0, 0);
        let (mut inside_a_chunk, mut sealed_deltas) = (0, 0);
        for step in 0..12_000u64 {
            match next(10_000) {
                0..=9_959 => {
                    clock += 1 + next(2);
                    // Now and then a writer that read the clock earlier, but
                    // never below a published snapshot (the write fence).
                    let ts = if next(20) == 0 {
                        clock.saturating_sub(next(5)).max(m.pruned_to + 1)
                    } else {
                        clock
                    };
                    let before = m.first_seq;
                    assert!(!l.record(ts, step));
                    assert!(!m.record(ts, step));
                    overflowed += (m.first_seq != before) as usize;
                }
                9_960..=9_994 => {
                    // A snapshot published in the older half of the log.
                    let at = m.floor + next(clock.saturating_sub(m.floor) / 2 + 1);
                    l.prune_below(at);
                    m.prune_below(at);
                }
                _ => {
                    // A writer stamped below a published snapshot: poison.
                    if m.pruned_to > 0 {
                        let ts = m.pruned_to - next(2).min(m.pruned_to - 1);
                        assert!(l.record(ts, step));
                        assert!(m.record(ts, step));
                        poisoned += 1;
                    }
                }
            }
            longest = longest.max(m.entries.len());
            assert_eq!(l.len(), m.entries.len(), "length at step {step}");
            assert_eq!(l.next_seq(), m.first_seq + m.entries.len() as u64);
            assert_eq!(l.epoch(), m.epoch);
            let back = clock.saturating_sub(m.floor);
            for at in [0, m.floor, m.floor + next(back + 1), clock.saturating_sub(next(300)), clock] {
                assert_eq!(l.covers(at), at >= m.floor);
                let want = m.since_numbered(at);
                let direct: Vec<(u64, u64)> = l.since(at).copied().collect();
                assert_eq!(
                    direct,
                    want.iter().map(|(_, e)| *e).collect::<Vec<_>>(),
                    "since({at}) at step {step}"
                );
                assert_eq!(l.count_since(at), want.len());
                let d = l.delta_since(at);
                assert_eq!(d.len(), want.len());
                assert!(d.copied() < CHANGE_LOG_CHUNK, "{} entries copied", d.copied());
                sealed_deltas += !d.chunks.is_empty() as usize;
                inside_a_chunk += (d.skip > 0) as usize;
                let taken: Vec<(u64, (u64, u64))> = d.numbered().map(|(seq, e)| (seq, *e)).collect();
                assert_eq!(taken, want, "delta_since({at}) at step {step}");
            }
        }
        assert!(poisoned > 0, "the run never poisoned the log");
        assert!(overflowed > 0, "the run never overflowed the log");
        assert!(longest > 4 * CHANGE_LOG_CHUNK, "the log never held five chunks: {longest}");
        assert!(sealed_deltas > 1_000, "few deltas held a sealed chunk: {sealed_deltas}");
        assert!(inside_a_chunk > 1_000, "few deltas began inside a chunk: {inside_a_chunk}");
    }

    /// A delta is fixed when it is taken: the log can record, seal, prune
    /// the delta's chunks away and overflow, and the delta still yields the
    /// entries and sequence numbers it was taken with. Of a long delta, only
    /// the unsealed newest entries were copied.
    #[test]
    fn a_delta_is_fixed_when_taken_and_copies_only_the_unsealed_tail() {
        let mut l: ChangeLog<u64> = ChangeLog::new(12_000);
        for ts in 1..=10_000u64 {
            l.record(ts, ts);
        }
        let d = l.delta_since(100);
        let want: Vec<(u64, u64)> = (101..=10_000u64).map(|ts| (ts - 1, ts)).collect();
        let seqs = |d: &LogDelta<u64>| -> Vec<(u64, u64)> { d.numbered().map(|(seq, e)| (seq, e.1)).collect() };
        assert_eq!(seqs(&d), want);
        assert_eq!(d.copied(), 10_000 % CHANGE_LOG_CHUNK, "only the unsealed tail is copied");
        // Over the cap: an overflow drops the oldest half, most of the
        // delta's chunks with it; then a prune drops nearly all the rest.
        for ts in 10_001..=12_001u64 {
            l.record(ts, ts);
        }
        assert!(!l.covers(100), "the overflow dropped what the delta began with");
        l.prune_below(11_500);
        assert_eq!(seqs(&d), want, "the delta changed after it was taken");
        assert_eq!(l.since(0).count(), 501, "the log itself moved on");
    }

    /// A log's chunks are held by the log and by the deltas taken of it, and
    /// by nothing else. A property's log is removed at its `ENCRYPT` and at a
    /// shred (`Graph::forget_property`, `Graph::forget_all_cached`), and its
    /// entries carry the values written, in the clear: a catch-up that took a
    /// delta before the removal keeps the delta's chunks alive while it reads
    /// them, and they are freed when it lets the delta go.
    #[test]
    fn a_removed_logs_chunks_live_only_as_long_as_a_delta_taken_of_them() {
        let mut logs: BTreeMap<u32, ChangeLog<u64>> = BTreeMap::new();
        let l = logs.entry(7).or_insert_with(|| ChangeLog::new(12_000));
        for ts in 1..=1_000u64 {
            l.record(ts, ts);
        }
        let d = l.delta_since(100);
        let held: Vec<std::sync::Weak<[(u64, u64)]>> = d.chunks.iter().map(Arc::downgrade).collect();
        assert_eq!(held.len(), 1_000 / CHANGE_LOG_CHUNK, "the premise: the delta holds every sealed chunk");
        // Removed, as at an ENCRYPT of the property.
        logs.remove(&7);
        assert!(
            held.iter().all(|w| w.strong_count() == 1),
            "something besides the delta holds a removed log's chunk"
        );
        assert_eq!(d.iter().count(), 900, "the delta no longer reads what it took");
        drop(d);
        assert!(
            held.iter().all(|w| w.upgrade().is_none()),
            "a removed log's chunk outlived the delta taken of it"
        );
    }

    /// Fix 88b: a widened cap is a bigger window, never a smaller one, and
    /// it takes effect on the next record.
    #[test]
    fn a_widened_cap_keeps_more_and_never_narrows() {
        let mut l: ChangeLog<u64> = ChangeLog::new(4);
        for ts in 1..=4u64 {
            l.record(ts, ts);
        }
        l.widen_to(16);
        assert_eq!(l.cap(), 16);
        l.widen_to(8);
        assert_eq!(l.cap(), 16, "a narrower request is ignored");
        for ts in 5..=16u64 {
            l.record(ts, ts);
        }
        assert_eq!(l.len(), 16, "sixteen entries fit under the widened cap");
        assert!(l.covers(0), "nothing was dropped");
        l.record(17, 17);
        assert_eq!(l.len(), 9, "the seventeenth drops the oldest eight");
        assert!(l.covers(8));
        assert!(!l.covers(7));
    }

    /// Two slots' build guards are independent: holding one does not block
    /// entering the other. (Holding the SAME one does — that is the guard.)
    #[test]
    fn build_guards_are_per_slot() {
        let a: Slot<u8> = Slot::default();
        let b: Slot<u8> = Slot::default();
        let _held = a.enter_build();
        assert!(
            a.build.lock.try_lock().is_err(),
            "the same slot's guard is held"
        );
        assert!(b.build.lock.try_lock().is_ok(), "another slot's guard is free");
    }

    #[test]
    fn members_view_contains_len_iter_agree_with_a_plain_set() {
        let base: Vec<u64> = (0..1000).map(|i| i * 2).collect(); // evens
        let v = MembersView::from_base(Arc::new(base.clone()));
        // add some odds, remove some evens, re-add a removed even
        let v = v.apply(vec![
            (1, true),
            (3, true),
            (4, false),
            (6, false),
            (4, true),
            (1999, true),
        ]);
        let mut expect: std::collections::BTreeSet<u64> = base.into_iter().collect();
        expect.insert(1);
        expect.insert(3);
        expect.remove(&6);
        expect.insert(1999);
        assert_eq!(v.len(), expect.len());
        assert_eq!(
            v.iter().collect::<Vec<_>>(),
            expect.iter().copied().collect::<Vec<_>>()
        );
        for id in 0..2001u64 {
            assert_eq!(v.contains(id), expect.contains(&id), "id {id}");
        }
        assert_eq!(*v.to_arc_vec(), expect.iter().copied().collect::<Vec<_>>());
        // Materialised once per snapshot, shared across clones.
        let again = v.clone();
        assert!(
            Arc::ptr_eq(&v.to_arc_vec(), &again.to_arc_vec()),
            "a clone must share the snapshot's materialised vector, not copy again"
        );
    }

    /// The BITMAP arm must answer exactly what the binary-search arm answers,
    /// on the same view, for every id in and around the base's span — and the
    /// build must actually happen, or the differential compares one path with
    /// itself.
    #[test]
    fn the_base_bitmap_answers_exactly_what_the_binary_search_answers() {
        // Dense enough to accept a bitmap and past MEMBERS_BITS_MIN: 8,192 ids
        // over a span of 24,576, which is 3 bytes an id.
        let base: Vec<u64> = (0..8_192u64).map(|i| 1_000 + i * 3).collect();
        let v = MembersView::from_base(Arc::new(base.clone()));
        let v = v.apply(vec![
            (7, true),
            (1_003, false),
            (999_999, true),
            (1_006, false),
        ]);

        // THE CANARY: prove the bitmap is built and used, not silently declined.
        // One probe past the threshold is enough; `base_bits` records the
        // decision either way, so `Some(Some(_))` is the build having happened.
        assert!(v.contains_with(1_000, 1), "an id in the base");
        assert!(
            matches!(v.base_bits.get(), Some(Some(_))),
            "the bitmap must have been BUILT — a declined base would take the \
             binary-search path and this test would compare it with itself"
        );

        for id in 0..3_000u64 {
            assert_eq!(v.contains_with(id, 1), v.contains(id), "low id {id}");
        }
        for id in 24_000..26_000u64 {
            assert_eq!(v.contains_with(id, 1), v.contains(id), "span edge id {id}");
        }
        for id in [
            0,
            7,
            999,
            1_000,
            1_003,
            1_006,
            25_573,
            25_574,
            999_999,
            u64::MAX,
        ] {
            assert_eq!(v.contains_with(id, 1), v.contains(id), "boundary id {id}");
        }
        // And against a plain set, so neither arm is the oracle for the other.
        let mut expect: std::collections::BTreeSet<u64> = base.into_iter().collect();
        expect.insert(7);
        expect.insert(999_999);
        expect.remove(&1_003);
        expect.remove(&1_006);
        for id in 0..3_000u64 {
            assert_eq!(
                v.contains_with(id, 1),
                expect.contains(&id),
                "vs set, id {id}"
            );
        }

        // A base too sparse for the memory bound DECLINES, and still answers.
        let sparse =
            MembersView::from_base(Arc::new((0..8_192u64).map(|i| i * 64).collect::<Vec<_>>()));
        assert!(sparse.contains_with(64, 1));
        assert!(
            matches!(sparse.base_bits.get(), Some(None)),
            "8 bytes an id is past MEMBERS_BITS_MAX_BYTES_PER_ID — the decision \
             is taken once and recorded, not re-taken on every probe"
        );
        assert!(!sparse.contains_with(65, 1));

        // Below the probe threshold nothing is built at all.
        let cold = MembersView::from_base(Arc::new((0..8_192u64).collect::<Vec<_>>()));
        assert!(cold.contains_with(5, 1_000_000));
        assert!(
            cold.base_bits.get().is_none(),
            "a barely-probed base pays no build"
        );
    }

    /// The batched fold must reach exactly the state the serial fold reaches,
    /// over a change stream that exercises every transition: an id joining
    /// and leaving repeatedly, ids in and out of the base, and an existing
    /// overlay to merge with. Byte-identical overlays, not merely the same
    /// membership — the overlays are what later folds build on.
    #[test]
    fn batched_fold_equals_serial_fold() {
        // A deterministic LCG: no `rand` dependency, reproducible failures.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let base: Vec<u64> = (0..5_000u64).map(|i| i * 3).collect();
        let start = MembersView::from_base(Arc::new(base));
        // An existing overlay, itself built serially.
        let seed: Vec<(u64, bool)> = (0..300)
            .map(|_| (next() % 20_000, next() % 2 == 0))
            .collect();
        let start = start.apply_serial(seed);
        assert!(start.has_overlay());
        for k in [1usize, 2, 17, 1_000, 6_000] {
            let changes: Vec<(u64, bool)> =
                (0..k).map(|_| (next() % 20_000, next() % 3 != 0)).collect();
            let serial = start.apply_serial(changes.clone());
            let batched = start.apply_batched(changes);
            assert_eq!(
                *serial.added, *batched.added,
                "k={k}: added overlays differ"
            );
            assert_eq!(
                *serial.removed, *batched.removed,
                "k={k}: removed overlays differ"
            );
            assert_eq!(serial.len(), batched.len(), "k={k}");
            assert_eq!(
                serial.iter().collect::<Vec<_>>(),
                batched.iter().collect::<Vec<_>>(),
                "k={k}: memberships differ"
            );
            assert!(Arc::ptr_eq(&serial.base, &batched.base) || !serial.has_overlay());
        }
    }

    #[test]
    fn members_view_folds_past_the_threshold() {
        let v = MembersView::from_base(Arc::new(vec![0]));
        let big: Vec<(u64, bool)> = (1..=(MEMBERS_FOLD_AT as u64 + 1))
            .map(|i| (i, true))
            .collect();
        let v = v.apply(big);
        assert!(
            !v.has_overlay(),
            "past the threshold the overlay must fold into a new base"
        );
        assert_eq!(v.len(), MEMBERS_FOLD_AT + 2);
        assert!(v.contains(MEMBERS_FOLD_AT as u64 + 1));
    }

    /// A refold re-expresses a LATER view over the fold of an earlier one:
    /// the same members, an overlay of only what changed since the earlier
    /// view, and the invariants `len` relies on. Over changes that move ids
    /// in and out of the base and in and out of the earlier view's overlay.
    #[test]
    fn a_view_rebased_onto_a_fold_keeps_its_members() {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let start = MembersView::from_base(Arc::new((0..5_000u64).map(|i| i * 3).collect()));
        for round in 0..20 {
            let k = 1 + (next() % 3_000) as usize;
            let changes: Vec<(u64, bool)> =
                (0..k).map(|_| (next() % 20_000, next() % 3 != 0)).collect();
            let source = start.apply_with_folding_at(changes, round % 2 == 0, usize::MAX);
            let folded = source.folded();
            let later = (next() % 3_000) as usize;
            let more: Vec<(u64, bool)> =
                (0..later).map(|_| (next() % 20_000, next() % 2 == 0)).collect();
            let cur = source.apply_with_folding_at(more, round % 2 == 1, usize::MAX);
            assert!(Arc::ptr_eq(&cur.base, &start.base), "round {round}: unfolded");
            let rebased = cur.rebased_onto(&source, &folded).expect("same base");
            assert!(Arc::ptr_eq(&rebased.base, &folded.base));
            assert_eq!(rebased.len(), cur.len(), "round {round}");
            assert_eq!(
                rebased.iter().collect::<Vec<_>>(),
                cur.iter().collect::<Vec<_>>(),
                "round {round}: members differ"
            );
            assert!(rebased.added.windows(2).all(|w| w[0] < w[1]));
            assert!(rebased.removed.windows(2).all(|w| w[0] < w[1]));
            assert!(rebased.added.iter().all(|a| folded.base.binary_search(a).is_err()));
            assert!(rebased.removed.iter().all(|r| folded.base.binary_search(r).is_ok()));
            assert!(
                rebased.overlay_len() <= later,
                "round {round}: only what changed since the fold is pending"
            );
            for id in (0..20_000u64).step_by(7) {
                assert_eq!(rebased.contains(id), cur.contains(id), "round {round}: {id}");
            }
        }
        let a = start.apply_with_folding_at(vec![(1, true)], true, usize::MAX);
        let other = MembersView::from_base(Arc::new(vec![1, 2, 3]));
        assert!(other.rebased_onto(&a, &a.folded()).is_none(), "another base");
        assert!(a.rebased_onto(&a, &a).is_none(), "onto a view that is not a fold");
    }
}
