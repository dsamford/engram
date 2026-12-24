//! Building the derived structures as a BY-PRODUCT of compaction.
//!
//! # The cost this removes
//!
//! `build_adj_table` maintains the adjacency CSR by SCANNING the whole
//! adjacency span — 17.26M rows at official LDBC SF1, across ~32 tables — and
//! `members_at_token` rebuilds label membership the same way. That rebuild is
//! what the derived-refresh pass costs, and it is why every headline write
//! number in this programme so far was measured with `--no-derived-refresh`.
//!
//! # Why compaction can produce it for free
//!
//! The adjacency span's key order IS a CSR. A key is
//! `tag | from | type | to | rel`, so walking the span in order and packing
//! `offsets`/`entries` is exactly what `build_adj_table` does — and compaction
//! already walks every key in the merged run, in that order, because it has to
//! write them out sorted. Membership is the same shape: `'L' | label | node`
//! is already grouped by label and ascending by node, which is precisely what
//! `MembersView`'s base wants.
//!
//! So the structure costs O(merged run) rather than O(corpus), and it is
//! produced by work that must happen anyway.
//!
//! # The three properties that make it safe
//!
//! **1. Only a FULL compaction emits.** `compact_paged_to_dir` merges every
//! segment, so what this observer sees is the complete sealed set. A partial
//! merge would produce a partial CSR — a wrong answer rather than a stale one.
//!
//! **2. The stamp never exceeds what the CSR covers.** The stamp is the max
//! `max_commit_ts` over the merged segments, and the seal fence
//! (`store/lib.rs`) makes the tail strictly newer than every segment and
//! segment N+1 strictly newer than N. So every row at or below the stamp IS in
//! the merged set. `Graph::fenced` is then applied at publish time and can only
//! LOWER it, never raise it — which is what keeps the published claim true even
//! though the merge ran for minutes.
//!
//! **3. A base the change log cannot reach declines to a rebuild.**
//! `adj_repair_change_set` refuses on `!log.covers(built_at)` and
//! `members_caught_up` makes the same check, so a base published at a stamp the
//! log has already pruned past causes a REBUILD — today's behaviour — not a
//! silently short answer.
//!
//! Together those three are why this is a base rather than a cache: the reader
//! catches up from the change log for everything above the stamp, exactly as it
//! does for a table it built itself.

use std::collections::{BTreeMap, BTreeSet};

use engram_observe::{counted, sometimes};
use engram_store::MergeObserver;

use crate::derived::{MembersView, Slot, Snapshot, slot_in};
use crate::{
    ADJ_TABLE_CACHE_MAX, AdjTable, DEGREE_TABLE_MAX_ID, Graph, MEMBERS_CACHE_MAX, SlimAdj,
};

/// The key an adjacency table is cached under: a side tag and a SORTED type
/// token set, empty meaning "any type". Mirrors `AdjTables`' key exactly, so a
/// bucket built here lands in the slot a reader looks in.
type AdjKey = (u8, Vec<u32>);

/// What one merge collected for one graph: its adjacency CSRs, keyed as
/// `adj_tables` is, and its membership id-sets by label token.
type Collected = (Vec<(AdjKey, AdjTable)>, BTreeMap<u32, Vec<u64>>);

/// Collects adjacency and membership from one graph's share of a compaction.
pub(crate) struct MergeDerived {
    /// The encoded `index` key prefix — every row this cares about lives under
    /// it, and the observer is handed FULL logical keys.
    index_prefix: Vec<u8>,
    /// One CSR per WANTED table. Not "one per type": building all 32 buckets
    /// unconditionally would add ~1.6 GB to compaction's peak at SF1, so the
    /// wanted set is the tables a reader has actually asked for.
    adj: Vec<(AdjKey, AdjBuild)>,
    /// Wanted label tokens, and their ascending member ids.
    members: BTreeMap<u32, Vec<u64>>,
    /// The stamp the merged segments cover, once `finish` has been called.
    stamp: Option<u64>,
    /// Entries any ONE table may hold before this observer gives up on it.
    /// Mirrors `adj_table_max_entries` — a budget so a pathological corpus
    /// cannot turn a maintenance pass into an allocation.
    max_entries: usize,
    /// Whether any table went over budget. The whole graph's adjacency is then
    /// dropped, for the reason a walk lets go of a table past its budget:
    /// publishing what fit of it would publish a table that answers, and
    /// answers SHORT.
    over_budget: bool,
    /// What the structures it rebuilds hold as published now: what it will
    /// hold once the merge has walked them, about, and what a compaction
    /// reserves for it before it begins (ledger L-2130).
    published_bytes: u64,
    /// The tables of `adj` published when it began: each published again
    /// only over a table its slot still holds (ledger L-2434).
    refresh: BTreeSet<AdjKey>,
}

/// One lock per sidecar, held for the whole of `Graph::persist_derived_now`
/// and for the whole of `Graph::adopt_derived_sidecar`: one persist or
/// adoption of a graph's sidecar at a time, whichever thread asks. Keyed by
/// the sidecar's path — its directory, and the graph's index prefix, its
/// coordinate, which names the file — as the writer's claim on the file is
/// (`derived_sidecar::WRITING`), and held weakly, so a file nothing is
/// persisting or adopting keeps no entry.
///
/// PER SIDECAR, NOT PER PROCESS (remediation plan L9). It was one lock for
/// every graph, on the argument that persists are rare and adoption runs once
/// at open — true of one graph, and not of a server holding many tenants'.
/// An SF1 sidecar is 1.69 GB, so one realm's persist or adoption held every
/// other realm's for tens of seconds, and a tenant's graph opened meanwhile
/// could not serve until another tenant's file was written
/// (`a_realm_with_a_maintenance_backlog_does_not_delay_another_realms_maintenance`).
/// What the lock protects is one graph's sidecar and its vintage, which no
/// other graph's persist touches.
///
/// AND PER DIRECTORY. A process may hold several databases, each in its own
/// directory, and each has a graph of the default coordinate. Keyed by the
/// coordinate alone, one database's start waited, before its first commit,
/// behind another database's persist or adoption of that graph's file in
/// another directory — a whole paced write, or a cold adoption, tens of
/// seconds at scale — and its first step, which judges every graph's file in
/// its directory, behind each such graph's.
static PERSIST_DERIVED: std::sync::Mutex<BTreeMap<std::path::PathBuf, std::sync::Weak<std::sync::Mutex<()>>>> =
    std::sync::Mutex::new(BTreeMap::new());

/// The lock of the sidecar in `dir` written for the graph whose index prefix
/// is `prefix` — see [`PERSIST_DERIVED`].
fn persist_lock(dir: &std::path::Path, prefix: &[u8]) -> std::sync::Arc<std::sync::Mutex<()>> {
    let path = crate::derived_sidecar::sidecar_path(dir, prefix);
    let mut locks = PERSIST_DERIVED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(lock) = locks.get(&path).and_then(std::sync::Weak::upgrade) {
        return lock;
    }
    locks.retain(|_, w| w.strong_count() > 0);
    let lock = std::sync::Arc::new(std::sync::Mutex::new(()));
    locks.insert(path, std::sync::Arc::downgrade(&lock));
    lock
}

/// The vintage a written sidecar is remembered by: the sealed set it describes
/// and how many adjacency / membership bases it holds. See
/// `Graph::persisted_vintage` for why the count is part of it.
fn derived_vintage(sealed_id: u64, n_adj: usize, n_members: usize) -> u64 {
    // A mix rather than a tuple so it fits the one atomic; collisions cost a
    // skipped write at worst only when BOTH the sealed set and the counts
    // move to a colliding pair, and a redundant write otherwise.
    let mut h = sealed_id ^ 0x9E37_79B9_7F4A_7C15;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ (n_adj as u64).wrapping_mul(0x94D0_49BB_1331_11EB);
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (n_members as u64).wrapping_mul(0x2545_F491_4F6C_DD1D);
    h ^ (h >> 31)
}

/// How many adjacency tables (the high half) and memberships (the low half)
/// a sidecar holds, in the one atomic `Graph::persisted_bases` keeps.
fn pack_bases(n_adj: usize, n_members: usize) -> u64 {
    let half = |n: usize| u64::try_from(n).unwrap_or(u64::MAX).min(u64::from(u32::MAX));
    (half(n_adj) << 32) | half(n_members)
}

/// [`pack_bases`]'s counts back.
fn unpack_bases(packed: u64) -> (usize, usize) {
    ((packed >> 32) as usize, (packed & u64::from(u32::MAX)) as usize)
}

/// What a stop's persist of a graph's derived sidecar did
/// ([`Graph::persist_derived_at_stop_within`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StopPersisted {
    /// Whether a file was written.
    pub written: bool,
    /// The published bases the file was written without, each built at the
    /// next start instead: stale at the stop's clock, published past it, or
    /// one the memory left no room to write. A base the file on disk held and
    /// that nothing has changed since is carried into the new file all the
    /// same, and is not counted here.
    pub left_out: usize,
}

/// What a stop's repair-only pass over a graph's published derived bases did
/// ([`Graph::repair_derived_for_stop`]): the bases it brought current from
/// their change logs, those it left behind and why, and where it stopped. A
/// base left behind is left out of the stop's file and built at the next
/// start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StopRepair {
    /// Adjacency tables behind their epoch, caught up from their change logs.
    pub adjacency_repaired: usize,
    /// Label memberships behind their label's epoch, caught up from its
    /// change log.
    pub memberships_caught_up: usize,
    /// Adjacency tables left behind: a change log they cover no longer
    /// reaches their stamp.
    pub left_log_floor: usize,
    /// Adjacency tables left behind: more nodes changed since their stamp
    /// than a repair holds.
    pub left_node_ceiling: usize,
    /// Adjacency tables left behind: their repair would cost their own
    /// length or more.
    pub left_cost: usize,
    /// Bases left behind otherwise: a membership its log could not carry,
    /// or a repair whose publish lost to a writer in flight.
    pub left_behind: usize,
    /// Bases behind their epoch the pass did not reach, having stopped.
    pub not_reached: usize,
    /// Why the pass stopped before it reached every base behind its epoch,
    /// if it did.
    pub stopped: Option<StopRepairEnd>,
}

/// Why a stop's repair-only pass ([`StopRepair::stopped`]) ended before it
/// reached every base behind its epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopRepairEnd {
    /// The stop's grace ran out: the statement running the stop was told to
    /// stop, by its timeout, a RESET or its client gone.
    Grace,
    /// The process reached the memory reclaim's line, the low-water mark of
    /// its ceiling, or the server told builds to stop for memory.
    ReclaimLine,
}

impl std::fmt::Display for StopRepair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} adjacency table(s) repaired and {} membership(s) caught up; left behind: {} past their log's \
             floor, {} past the node ceiling, {} by cost, {} otherwise, {} not reached",
            self.adjacency_repaired,
            self.memberships_caught_up,
            self.left_log_floor,
            self.left_node_ceiling,
            self.left_cost,
            self.left_behind,
            self.not_reached,
        )?;
        match self.stopped {
            None => Ok(()),
            Some(StopRepairEnd::Grace) => f.write_str(", stopped at the stop's grace"),
            Some(StopRepairEnd::ReclaimLine) => f.write_str(", stopped at the reclaim line"),
        }
    }
}

/// What a stop asks of a persist ([`Graph::persist_derived_in_view`]): the
/// bytes writing one base may hold, and, back, how many published bases
/// were left out and how many went in.
struct AtStop {
    room: u64,
    left_out: usize,
    written: usize,
}

/// A stop's cut of a graph's published bases (ledger L-2208): the clock read
/// with no commit of the graph's publishing, and every base published at or
/// below it and current for its epoch, held for the write. A commit of the
/// graph's at or below the clock is visible, so it began publishing before
/// the clock was read; with none publishing after, every one of them has
/// recorded what it changed, and a base current for its epoch holds it. A
/// base published at or below the clock holds nothing above it: a published
/// snapshot is immutable and describes its epoch.
struct StopCut {
    now: u64,
    adj: Vec<CutTable>,
    members: Vec<(u32, std::sync::Arc<crate::derived::Snapshot<crate::derived::MembersView>>)>,
    left_out: usize,
}

/// An adjacency table's cache key and the snapshot of it a stop's cut holds.
type CutTable = ((u8, Vec<u32>), std::sync::Arc<crate::derived::Snapshot<crate::AdjTable>>);

/// A RUNNING WRITE GIVEN UP WAITS BEFORE THE NEXT (ledger L-2618). The
/// running write of a graph's sidecar folds its tables into whole copies, some
/// gigabytes on a large graph, and is given up at the first row of the graph's
/// that lands while it writes (`Persist::Abandoned`): under steady writes,
/// nearly every one, each a climb in memory and bulk writing for no file. So
/// after one is given up the graph's next running try waits this long, and
/// after each further one given up in a row twice as long as before, up to
/// [`DERIVED_WRITE_PAUSE_MAX_SECS`]. A file written for the graph, by any
/// write, or one adopted at a start, ends the row, as does the start itself
/// (the pause is held in memory); a sealed set that moves does not, as under
/// writes it moves every few seconds. A stop's write, a start's, the rewrite a
/// start owes and a compaction's never wait.
const DERIVED_WRITE_PAUSE_FIRST_SECS: u64 = 5;
/// The longest pause [`DERIVED_WRITE_PAUSE_FIRST_SECS`] doubles to.
const DERIVED_WRITE_PAUSE_MAX_SECS: u64 = 30 * 60;

/// The pause after a running write given up when the one before it was
/// `prev` seconds (`0`: none).
fn next_derived_write_pause(prev: u64) -> u64 {
    if prev == 0 {
        DERIVED_WRITE_PAUSE_FIRST_SECS
    } else {
        prev.saturating_mul(2).min(DERIVED_WRITE_PAUSE_MAX_SECS)
    }
}

/// ONE RUNNING WRITE AT A TIME FOR A SIDECAR DIRECTORY, server-wide (ledger
/// L-2618): the directories one is writing in. A running write folds whole
/// copies of its graph's tables, and a server holding thousands of graphs
/// would hold one copy for each graph whose tick came up together. Taken
/// once the write's checks find a file to write that can be kept, before
/// the log is synced and the first copy, so a graph with nothing to write
/// neither waits nor holds the directory from one that has; given back as
/// the write ends, written, given up, failed or panicked
/// ([`RunningDerivedWrite`]'s drop). A graph that finds it taken tries at a
/// later tick.
static RUNNING_DERIVED_WRITES: std::sync::Mutex<BTreeSet<std::path::PathBuf>> =
    std::sync::Mutex::new(BTreeSet::new());

/// A running write's hold on its directory ([`RUNNING_DERIVED_WRITES`]).
struct RunningDerivedWrite(std::path::PathBuf);

impl RunningDerivedWrite {
    /// The hold on `dir`, or `None` while another graph's running write holds
    /// it.
    fn take(dir: &std::path::Path) -> Option<RunningDerivedWrite> {
        let mut running = RUNNING_DERIVED_WRITES.lock().unwrap_or_else(|e| e.into_inner());
        running.insert(dir.to_path_buf()).then(|| RunningDerivedWrite(dir.to_path_buf()))
    }
}

impl Drop for RunningDerivedWrite {
    fn drop(&mut self) {
        RUNNING_DERIVED_WRITES.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

/// How many times a stop looks for a moment at which no commit of the
/// graph's is publishing before it writes nothing: a commit publishes for
/// microseconds, between its rows becoming visible and what it changed being
/// recorded.
const STOP_CUT_LOOKS: usize = 10_000;

/// The most keys of one kind (label rows, node records, or one side's
/// adjacency rows) a catch-up over the segments an older sidecar does not
/// name may find above its stamp (ledger L-2208). The walk holds each until
/// its end, about a hundred bytes a key, and each is then a change-log entry;
/// past this a rebuild, which holds one structure at a time, is the cheaper
/// start.
const OLDER_SET_CATCH_UP_KEYS_MAX: usize = 2_000_000;

/// Whether every segment of an older set a derived sidecar names, each by
/// its seal sequence and greatest commit timestamp, still stands among
/// `now`, the graph's segments as they stand, for a file stamped at `stamp`
/// (ledger L-2208): as itself, or inside a young merge's output, which holds
/// what the segments numbered from its first to below its own held.
///
/// Or inside a FULL compaction's output that was given nothing above the
/// stamp (ledger L-2257). Such an output supersedes every segment below its
/// number, and its merge may have dropped a delete together with the row it
/// deleted, which is why it stands in for nothing in general: nothing then
/// says what of the graph's is above the stamp. Where the newest commit its
/// merge was given, which its footer records, is at or below the stamp,
/// every row it was given is one the bases were built over, a delete among
/// them, and what it dropped the bases never held. A compaction that falls
/// due between two seals is that case: the file a checkpoint wrote names
/// every segment it merges, what was written since is in the log's tail,
/// and the file was refused for its name alone.
///
/// A range-index sidecar of an older set is held to it in the same way
/// (ledger L-2225, `Graph::older_set_index_adopted`).
pub(crate) fn older_set_stands(named: &[(u64, u64)], now: &[engram_store::SegmentAt], stamp: u64) -> bool {
    !named.is_empty()
        && named.iter().all(|&(seq, ts)| {
            now.iter().any(|s| {
                (s.seq == seq && s.max_commit_ts == ts)
                    || s.young_first.is_some_and(|first| first <= seq && seq < s.seq)
                    || (s.full_output && seq < s.seq && s.max_commit_ts <= stamp)
            })
        })
}

/// The clock a file stamped in an earlier life of its store is judged by
/// (ledger L-1955): the clock the store opened at, `opened_at`, or the clock
/// `now` where that is lower, for a file not written by this process
/// (`own`); the clock now for one that was, stamped at this process's
/// commits, and for a store opened from no directory. A file stamped above
/// it describes commits the directory no longer holds, and is refused: an
/// adoption over it would miss every commit this process stamps at or below
/// the stamp. Shared by the derived sidecar's adoption and a range-index
/// sidecar's adoption of an older set (ledger L-2225).
pub(crate) fn clock_a_stamp_is_judged_by(opened_at: Option<u64>, own: bool, now: u64) -> u64 {
    match opened_at {
        Some(opened) if !own => opened.min(now),
        _ => now,
    }
}

/// What one persist of a graph's derived sidecar did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Persist {
    /// A file was written.
    Written,
    /// The file on disk holds as many bases as are published, at the graph's
    /// sealed set as it stands: there is nothing to write.
    Current,
    /// Nothing was written, for a reason counted where it was found before a
    /// byte of the file was: a rewrite is paced, nothing is published, a
    /// write of the graph's is publishing, a base is stale, the log could not
    /// be made durable, the graph's rows are in the tail of a store with no
    /// log, the key could not be had, or the file could not be begun.
    Declined,
    /// The file was begun and given up, for a reason counted where it was
    /// found: a write of the graph's landed under it (a row above its stamp,
    /// a base gone stale, the graph's vintage moved), a segment of the
    /// graph's newer than its stamp was sealed, or the write failed.
    Abandoned,
}

/// One CSR under construction, in the layout `AdjTable` takes. The row
/// directory is built SPARSE as rows arrive (`RowIndexBuilder`): a dense
/// offsets vector per table was O(ids) per table × 318 tables of transient
/// on the production mirror, at exactly the moment a compaction had the
/// heap largest.
struct AdjBuild {
    index: crate::RowIndexBuilder,
    entries: Vec<SlimAdj>,
    /// The rows the table published held: its vector is taken at that at
    /// its first row, once the compaction's reservation is held.
    expect: usize,
    /// Whether every node's row is non-decreasing in `peer`. ESTABLISHED here
    /// by the same per-entry comparison `build_adj_table` makes, never inferred
    /// from the key layout — see `AdjTable::sorted_by_peer` for why a property
    /// relied on silently is one a later change can break unnoticed.
    sorted: bool,
}

impl MergeDerived {
    /// An observer for the tables and labels `graph` has CURRENTLY PUBLISHED.
    ///
    /// Scoping to published slots is what bounds the memory, and it is also the
    /// right set on its own terms: an unpublished table has no reader waiting
    /// on it, and one that appears later builds itself as it always did.
    ///
    /// Besides those, an adjacency slot a reader asked for whose degree gate
    /// never admitted a build is filled (`compaction_emits_csr`). A slot the
    /// memory reclaim let go of is not, nor a membership's that is empty
    /// (ledger L-2434): a slot stays in its map once let go of, until the
    /// map's bound lets go of the slot itself, and a fold that built every
    /// slot in the map rebuilt each such structure at its full size, past
    /// what the compaction reserved, and published it again, taking back at
    /// every compaction what the reclaim had let go of.
    pub(crate) fn for_graph(graph: &Graph) -> MergeDerived {
        let mut adj: Vec<(AdjKey, AdjBuild)> = Vec::new();
        let mut refresh: BTreeSet<AdjKey> = BTreeSet::new();
        let mut published_bytes = 0u64;
        for (key, slot) in graph.adj_tables.load().iter() {
            // Each table's rows taken at the size published, so its vector
            // is not grown by doubling over the merge: grown, a table held
            // up to twice its rows as it doubled, beside the published copy
            // (ledger L-2130).
            let rows = match slot.load() {
                Some(snap) => {
                    published_bytes = published_bytes.saturating_add(crate::adj_table_bytes(&snap.value) as u64);
                    refresh.insert(key.clone());
                    snap.value.entries.len()
                }
                // Let go of, and built by no reader since: its next reader
                // builds it.
                None if slot.let_go_of() => continue,
                None => 0,
            };
            adj.push((key.clone(), AdjBuild::with_rows(rows)));
        }
        // NOT THE MEMBERSHIP OF EVERY NODE (`u32::MAX`). Its members are the
        // node records, which the merge offers no observer: `visit` fills a
        // label's set from its `'L' | label | node` rows, and no row names
        // that token. Asked for, it was emitted EMPTY, published over the one
        // the process served whenever the merge's stamp was above it, and
        // persisted, so an unlabelled `MATCH (n)` answered no node, or only
        // those created since, in the compacting process and at every start
        // that adopted the file. Left out, the published one stays where it
        // is, and a reader catches it up from the change log or rebuilds it.
        let members: BTreeMap<u32, Vec<u64>> = graph
            .members_cache
            .load()
            .iter()
            .filter(|(t, _)| **t != u32::MAX)
            // A reader's build of a membership is never declined, so an empty
            // slot is one the reclaim let go of or a retract emptied, or one a
            // reader is building now: none is the merge's to fill.
            .filter_map(|(t, slot)| {
                let n = slot.load()?.value.len();
                published_bytes = published_bytes.saturating_add((n * std::mem::size_of::<u64>()) as u64);
                Some((*t, Vec::new()))
            })
            .collect();
        MergeDerived {
            index_prefix: graph.index_prefix_bytes(),
            adj,
            members,
            stamp: None,
            max_entries: graph.adj_table_max_entries.get(),
            over_budget: false,
            published_bytes,
            refresh,
        }
    }

    /// What the structures it rebuilds hold as published: what a compaction
    /// reserves for it (ledger L-2130).
    pub(crate) fn published_bytes(&self) -> u64 {
        self.published_bytes
    }

    /// What it holds now: its tables' rows and directories, and its
    /// memberships, at what their vectors have allocated.
    fn held_bytes(&self) -> u64 {
        let adj = self.adj.iter().fold(0usize, |a, (_, b)| {
            a.saturating_add(b.entries.capacity() * std::mem::size_of::<SlimAdj>())
                .saturating_add(b.index.capacity_bytes())
        });
        let members = self.members.values().fold(0usize, |a, ids| a.saturating_add(ids.capacity() * 8));
        adj.saturating_add(members) as u64
    }

    /// Whether this observer would collect anything at all — the cheap check
    /// that keeps a compaction on a graph with no published derived structures
    /// from paying any per-key cost.
    pub(crate) fn is_empty(&self) -> bool {
        self.adj.is_empty() && self.members.is_empty()
    }

    /// The stamp, once the merge finished.
    pub(crate) fn stamp(&self) -> Option<u64> {
        self.stamp
    }

    /// Whether a table exceeded the entry budget, so adjacency was abandoned.
    pub(crate) fn over_budget(&self) -> bool {
        self.over_budget
    }

    /// The completed adjacency CSRs as `AdjTable`s, keyed as `adj_tables` is.
    /// Empty if any went over budget.
    pub(crate) fn into_tables(self) -> Collected {
        let members = self.members;
        if self.over_budget {
            return (Vec::new(), members);
        }
        let tables = self
            .adj
            .into_iter()
            .map(|(key, b)| {
                (
                    key,
                    AdjTable {
                        index: std::sync::Arc::new(b.index.finish(b.entries.len())),
                        entries: std::sync::Arc::new(b.entries),
                        overlay: BTreeMap::new(),
                        sorted_by_peer: b.sorted,
                        base_lent: false,
                        partial: false,
                    },
                )
            })
            .collect();
        (tables, members)
    }
}

impl MergeObserver for MergeDerived {
    fn key_prefixes(&self) -> Vec<Vec<u8>> {
        // Adjacency (the tags actually wanted) and membership. Everything else
        // in the merge — records, guards, counters, properties — is offered to
        // nobody, so the per-key cost on a compaction is a prefix test.
        let mut tags: BTreeSet<u8> = self.adj.iter().map(|((t, _), _)| *t).collect();
        if !self.members.is_empty() {
            tags.insert(b'L');
        }
        tags.into_iter()
            .map(|tag| {
                let mut p = self.index_prefix.clone();
                p.push(tag);
                p
            })
            .collect()
    }

    fn visit(&mut self, key: &Vec<u8>, live: bool) {
        // A TOMBSTONE that survived compaction still shadows a base row, so it
        // is not part of the derived structure. (After a FULL compaction a
        // surviving tombstone is rare — `retain_chain` purges those at or below
        // the watermark — but a newer one is kept and must be honoured.)
        if !live {
            return;
        }
        let Some(body) = key.get(self.index_prefix.len()..) else {
            return;
        };
        match body.first() {
            // `'L' | label(4) | node(8)`
            Some(b'L') if body.len() == 1 + 4 + 8 => {
                let label = u32::from_be_bytes(body[1..5].try_into().expect("4"));
                let Some(ids) = self.members.get_mut(&label) else {
                    return; // a label with no published snapshot
                };
                // Ascending BY CONSTRUCTION: the merge visits keys in order and
                // `label | node` is big-endian, so pushing preserves the sort
                // `MembersView`'s base requires.
                ids.push(u64::from_be_bytes(body[5..13].try_into().expect("8")));
            }
            // `tag | from(8) | type(4) | to(8) | rel(8)`
            Some(&tag) if body.len() == 1 + 8 + 4 + 8 + 8 => {
                if self.over_budget {
                    return;
                }
                let node = u64::from_be_bytes(body[1..9].try_into().expect("8"));
                if node > DEGREE_TABLE_MAX_ID {
                    return;
                }
                let t = u32::from_be_bytes(body[9..13].try_into().expect("4"));
                let e = SlimAdj {
                    rel: u64::from_be_bytes(body[21..29].try_into().expect("8")),
                    type_token: t,
                    peer: u64::from_be_bytes(body[13..21].try_into().expect("8")),
                };
                let max = self.max_entries;
                for ((want_tag, types), b) in self.adj.iter_mut() {
                    if *want_tag != tag {
                        continue;
                    }
                    // Empty type set = the untyped table, which accepts every
                    // row; otherwise the same `binary_search` filter
                    // `build_adj_table` applies, over the same sorted tokens.
                    if !types.is_empty() && types.binary_search(&t).is_err() {
                        continue;
                    }
                    if b.entries.len() >= max {
                        // ABANDON, do not truncate. A CSR missing rows answers
                        // a traversal with a subset and no error — the silent
                        // wrong answer this whole path exists to avoid.
                        self.over_budget = true;
                        return;
                    }
                    b.push(node, e);
                }
            }
            _ => {}
        }
    }

    fn finish(&mut self, stamp: u64) {
        // The directories close themselves in `into_tables` (the terminator
        // `build_adj_table` writes is `RowIndexBuilder::finish`'s).
        self.stamp = Some(stamp);
    }
}

impl AdjBuild {
    /// A table to be built of about `rows` rows, its vector taken at that.
    fn with_rows(rows: usize) -> AdjBuild {
        AdjBuild {
            index: crate::RowIndexBuilder::new(),
            entries: Vec::new(),
            expect: rows,
            sorted: true,
        }
    }

    /// Append one entry to `node`'s row, in the same order and with the same
    /// `sorted` rule `build_adj_table` uses.
    fn push(&mut self, node: u64, e: SlimAdj) {
        // The row's start is where this node's row began; an entry past it is
        // this node's previous entry.
        let row_start = self.index.note(node, self.entries.len());
        if self.entries.len() > row_start && self.entries[self.entries.len() - 1].peer > e.peer {
            self.sorted = false;
        }
        if self.entries.capacity() == 0 && self.expect > 0 {
            self.entries.reserve_exact(self.expect);
        }
        self.entries.push(e);
    }
}

/// A compaction that also refreshes every graph's derived structures.
///
/// One observer per graph, composed so the STORE keeps its single-observer API
/// and stays free of any notion of realms, namespaces, labels or edges. The
/// dispatch is by key prefix, which is the only thing that distinguishes one
/// graph's rows from another's in the merged run.
struct Composite {
    parts: Vec<MergeDerived>,
    /// What the compaction reserved under the build budget, for its merge
    /// and the bases it emits, measured as they grow and named on the
    /// memory line as a build's (ledger L-2130).
    reservation: crate::build_budget::Reservation,
    /// Keys visited since it was last measured.
    since_measured: u32,
}

/// Keys a compaction's observer visits between measures of what it holds:
/// a measure walks its tables, so it is not taken at every key.
const MEASURE_EVERY_KEYS: u32 = 1 << 16;

impl Composite {
    /// What the compaction holds now, told to its reservation, which grows
    /// to cover it: the bases emitted so far, and the merge's own rows.
    fn measure(&mut self) {
        let held = self
            .parts
            .iter()
            .fold(0u64, |a, p| a.saturating_add(p.held_bytes()))
            .saturating_add(engram_store::COMPACTION_MERGE_HELD_BYTES.load(std::sync::atomic::Ordering::Acquire));
        if held > self.reservation.bytes() {
            self.reservation.grow_always(held - self.reservation.bytes());
        }
        self.reservation.measured(held);
    }
}

impl MergeObserver for Composite {
    fn key_prefixes(&self) -> Vec<Vec<u8>> {
        self.parts.iter().flat_map(|p| p.key_prefixes()).collect()
    }

    fn visit(&mut self, key: &Vec<u8>, live: bool) {
        self.since_measured += 1;
        if self.since_measured >= MEASURE_EVERY_KEYS {
            self.since_measured = 0;
            self.measure();
        }
        for p in self.parts.iter_mut() {
            if key.starts_with(&p.index_prefix) {
                p.visit(key, live);
                // Prefixes are disjoint across graphs (realm+namespace are part
                // of the encoded prefix), so the first match is the only one.
                return;
            }
        }
    }

    fn finish(&mut self, stamp: u64) {
        self.measure();
        for p in self.parts.iter_mut() {
            p.finish(stamp);
        }
    }
}

/// What a paged compaction's merge holds of its rows at a time, about, as
/// the store bounds it: a chunk, and the resident segments it dissolves.
/// What it reserves for the merge before the merge has said.
const MERGE_HOLDS_BYTES: u64 = 64 << 20;

/// A compaction emitting no derived bases (nothing published, or their
/// emission declined): what its merge holds, reserved and measured as the
/// store tells it ([`MergeObserver::holding`]),
/// and offered no key (ledger L-2130). Reserved at a flat 64 MiB and never
/// measured, the resident segments it dissolves and the chunk it merges were
/// named under no building on the memory line.
struct MergeAlone {
    reservation: crate::build_budget::Reservation,
}

impl MergeObserver for MergeAlone {
    fn key_prefixes(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }

    fn wants_keys(&self) -> bool {
        false
    }

    fn visit(&mut self, _key: &Vec<u8>, _live: bool) {}

    fn holding(&mut self, bytes: u64) {
        if bytes > self.reservation.bytes() {
            self.reservation.grow_always(bytes - self.reservation.bytes());
        }
        self.reservation.measured(bytes);
    }

    fn finish(&mut self, _stamp: u64) {}
}

/// Compact `store`'s paged set, emitting the derived bases for `graphs` from
/// the same merge — §5.2.
///
/// Returns the compaction's `(retired, dropped)` unchanged, so the caller's
/// reporting is identical whether or not anything was emitted.
///
/// `Graph::set_compaction_csr_for_test(false)` on every graph, which only a
/// test build has, makes this exactly `Store::compact_paged_to_dir`, which is
/// what the differential compares against.
pub fn compact_paged_emitting(
    graphs: &[std::sync::Arc<Graph>],
    store: &engram_store::Store,
    dir: &std::path::Path,
    cache: &std::sync::Arc<engram_store::paged::BlockCache>,
) -> std::io::Result<(u64, u64)> {
    compact_paged_emitting_as(graphs, store, dir, cache, false)
}

/// [`compact_paged_emitting`] for a history purge
/// ([`engram_store::Store::request_history_purge`]): every segment is
/// rewritten, one as of many ([`engram_store::Store::compact_paged_purging`]),
/// so nothing a shred deleted stays in a store compacted to one segment.
pub fn compact_paged_emitting_purging(
    graphs: &[std::sync::Arc<Graph>],
    store: &engram_store::Store,
    dir: &std::path::Path,
    cache: &std::sync::Arc<engram_store::paged::BlockCache>,
) -> std::io::Result<(u64, u64)> {
    compact_paged_emitting_as(graphs, store, dir, cache, true)
}

fn compact_paged_emitting_as(
    graphs: &[std::sync::Arc<Graph>],
    store: &engram_store::Store,
    dir: &std::path::Path,
    cache: &std::sync::Arc<engram_store::paged::BlockCache>,
    purge: bool,
) -> std::io::Result<(u64, u64)> {
    let mut parts: Vec<MergeDerived> = Vec::new();
    let mut owners: Vec<std::sync::Arc<Graph>> = Vec::new();
    for g in graphs {
        if !g.compaction_csr.get() {
            continue;
        }
        let part = MergeDerived::for_graph(g);
        if part.is_empty() {
            continue; // nothing published: nothing worth collecting
        }
        parts.push(part);
        owners.push(std::sync::Arc::clone(g));
    }
    // The bases it emits are a second copy of every structure published,
    // built beside it: reserved under the build budget before the merge
    // begins, and declined past it, the compaction running without them
    // (ledger L-2130). On a loaded server's full store they held about 10 GB that
    // no figure named, 11,141 MB falling to 1,314 MB as it ended.
    let emits = parts.iter().fold(0u64, |a, p| a.saturating_add(p.published_bytes()));
    let reservation = if parts.is_empty() {
        None
    } else {
        match crate::build_budget::reserve(emits.saturating_add(MERGE_HOLDS_BYTES), 0) {
            Ok(r) => Some(r),
            Err(short) => {
                crate::build_budget::note_compaction_emission_declined(emits, &short);
                parts.clear();
                owners.clear();
                None
            }
        }
    };
    let Some(reservation) = reservation else {
        // The merge's own rows, reserved and named all the same, and
        // measured as the merge grows.
        let mut merge = MergeAlone {
            reservation: crate::build_budget::reserve_compaction(MERGE_HOLDS_BYTES),
        };
        return if purge {
            store.compact_paged_purging(dir, cache, Some(&mut merge))
        } else {
            store.compact_paged_observed(dir, cache, Some(&mut merge))
        };
    };
    let mut composite = Composite {
        parts,
        reservation,
        // Measured at its first key, so the line names the merge from its
        // first chunk.
        since_measured: MEASURE_EVERY_KEYS - 1,
    };
    let out = if purge {
        store.compact_paged_purging(dir, cache, Some(&mut composite))?
    } else {
        store.compact_paged_observed(dir, cache, Some(&mut composite))?
    };
    // The sealed-set identity is read AFTER the merge published its new
    // segment, so it names the set the emitted bases actually describe. Read
    // before, it would name the set they were merged FROM — a vintage that
    // matches nothing and refuses every load, which is a silent no-op rather
    // than a wrong answer, and therefore exactly the kind of bug that ships.
    // Each graph's own: the segments that may hold its keys.
    let Composite { parts, reservation, .. } = composite;
    let mut published = Vec::with_capacity(owners.len());
    for (g, part) in owners.iter().zip(parts) {
        let (sealed_id, named) = {
            let (lo, hi) = g.key_span();
            g.store.sealed_set_parts_within(&lo, hi.as_deref())
        };
        // Under each graph's own maintenance view (remediation plan NEW-1):
        // the compaction ran under every realm's, and what it emitted for a
        // graph is that graph's to publish and persist. A view refused before
        // it starts — the graph's keys could not be had — publishes nothing.
        if let Ok(Some(p)) = g.under_maintenance_view(|| g.publish_merged_derived(part)) {
            published.push((g, p, sealed_id, named));
        }
    }
    // THE RESERVATION GIVEN BACK ONCE EVERY BASE IS PUBLISHED, before any is
    // persisted (ledger L-2162). It stood for the second copy of every
    // structure the merge built beside the published one; a publish replaces
    // the published one, and what the bases hold from then on is the
    // process's memory, which the governor's sample counts. Held through the
    // persists — each a sidecar paced to the store's volume, tens of seconds
    // at a loaded server's scale — it was counted twice, in the sample and as a
    // build in flight, and a composite index a write had left stale was
    // declined at every seek of the compaction's last 30 s, about 36,000
    // times at 1,200 a second, each statement scanning its label instead.
    drop(reservation);
    for (g, p, sealed_id, named) in published {
        let _ = g.under_maintenance_view(|| g.persist_merged_derived(p, dir, sealed_id, &named));
    }
    Ok(out)
}

/// What [`Graph::publish_merged_derived`] published of a merge, for its
/// persist ([`Graph::persist_merged_derived`]): the stamp it was published
/// at, how many structures won their slots, and those structures.
pub(crate) struct MergedPublished {
    at: u64,
    published: usize,
    published_adj: Vec<(AdjKey, std::sync::Arc<AdjTable>)>,
    published_members: BTreeMap<u32, Vec<u64>>,
}

/// Publish what one merge collected for this graph, then persist it.
impl Graph {
    /// Publish what one merge collected for this graph: what it published,
    /// for [`Graph::persist_merged_derived`], or `None` when the merge never
    /// finished.
    pub(crate) fn publish_merged_derived(&self, part: MergeDerived) -> Option<MergedPublished> {
        let Some(stamp) = part.stamp() else {
            // `finish` was never called: the compaction failed or emitted
            // nothing. Publishing at a stamp we cannot justify is exactly the
            // silent wrong answer, so publish nothing.
            return None;
        };
        if part.over_budget() {
            sometimes!("graph.adjacency table declined by the entry budget", true);
        }
        // FENCED AT PUBLISH TIME, not at merge start — the merge runs for
        // minutes, and `fenced` can only lower the stamp, so this cannot
        // publish a claim wider than what the CSR actually covers.
        let at = self.fenced(stamp);
        let mut part = part;
        let refresh = std::mem::take(&mut part.refresh);
        let (tables, members) = part.into_tables();
        let mut published = 0usize;
        // ONLY WHAT THE PUBLISH WON is persisted. A publish that lost the CAS
        // left a NEWER table in the slot, and writing the older emitted one to
        // disk would persist a base this process never served — which the next
        // start would then adopt as though it had.
        // The published tables THEMSELVES are what gets persisted — by `Arc`,
        // not by a dense copy of each: cloning 318 tables' offsets into a
        // vector before writing was a 4.4 GB transient on the production
        // mirror, at exactly the moment a compaction had the heap largest.
        let mut published_adj: Vec<(AdjKey, std::sync::Arc<AdjTable>)> = Vec::new();
        let mut published_members = BTreeMap::new();
        for (key, table) in tables {
            // Against the budget as it stands NOW: the merge collected under
            // the one it read when it began, minutes ago, and a server
            // lowers a graph's as other realms' graphs open (remediation
            // plan M40).
            if table.entries.len() > self.adj_table_max_entries.get() {
                counted!("graph.adjacency tables not adopted: over the entry budget");
                crate::counters::ADJ_TABLES_NOT_ADOPTED_OVER_BUDGET
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                continue;
            }
            // ONE PUBLISHED WHEN THE MERGE BEGAN, ONLY OVER ONE STILL
            // PUBLISHED (ledger L-2434): a table the memory reclaim let go of
            // while the merge ran stays let go, and a slot its map's bound let
            // go of is not made again; the next reader builds either. So does
            // one a poisoned log's retract emptied meanwhile
            // (`Graph::retract_adj_tables`), which this used to fill: its next
            // reader rebuilds it from the store, as the retract intends.
            // And one the fold built because a reader asked for it with the
            // degree gate shut, which a reader built and the reclaim let go
            // of while the merge ran, stays let go as well.
            let again = refresh.contains(&key);
            let slot: std::sync::Arc<Slot<AdjTable>> = if again {
                let Some(slot) = self.adj_tables.load().get(&key).cloned() else {
                    continue;
                };
                slot.touch();
                slot
            } else {
                let slot = slot_in(&self.adj_tables, &key, ADJ_TABLE_CACHE_MAX);
                if slot.let_go_of() {
                    continue;
                }
                slot
            };
            let table = std::sync::Arc::new(table);
            let snap = std::sync::Arc::new(Snapshot {
                at,
                value: std::sync::Arc::clone(&table),
            });
            if if again {
                slot.publish_snapshot_over_outranking(snap, &crate::adj_outranks)
            } else {
                slot.publish_snapshot_outranking(snap, &crate::adj_outranks)
            } {
                // And again behind the publish, for a budget lowered between
                // the two.
                self.retire_adj_over_budget(&slot);
                published += 1;
                published_adj.push((key, table));
                counted!("graph.adjacency tables published by compaction");
            }
        }
        for (token, ids) in members {
            // Every membership was published when the merge began: published
            // again as a table is above.
            let Some(slot) = self.members_cache.load().get(&token).cloned() else {
                continue;
            };
            slot.touch();
            let copy = ids.clone();
            if slot.publish_snapshot_over(std::sync::Arc::new(Snapshot {
                at,
                value: std::sync::Arc::new(MembersView::from_base(std::sync::Arc::new(ids))),
            })) {
                published += 1;
                published_members.insert(token, copy);
                counted!("graph.membership snapshots published by compaction");
            }
        }
        self.store.phase("compaction bases published");
        if published > 0 {
            // Only behind a publish that WON — a lost one moved no snapshot
            // for a prune to sit behind. Same rule as
            // `publish_repaired_adj_table`.
            for tag in [b'O', b'I'] {
                self.prune_adj_logs(tag);
            }
        }
        self.store.phase("compaction logs pruned");
        Some(MergedPublished {
            at,
            published,
            published_adj,
            published_members,
        })
    }

    /// §5.4 — persist what [`Graph::publish_merged_derived`] just published,
    /// `p`, at the sealed set `sealed_id` names in `dir`, so the next process
    /// start adopts it instead of walking the span again.
    pub(crate) fn persist_merged_derived(&self, p: MergedPublished, dir: &std::path::Path, sealed_id: u64, named: &[(u64, u64)]) {
        let MergedPublished {
            at,
            published,
            published_adj,
            published_members,
        } = p;
        {
            if !self.persist_derived.get() {
                return;
            }
            // WHAT THE PROCESS SERVES, AT THE SET THIS MERGE LEFT (ledger
            // L-1913). The last file a stop leaves is often this one: a
            // checkpoint's spill asks for a compaction, and one in flight at a
            // stop finishes inside it. What this merge emitted is not always
            // what is published, though. A base published since it began, by
            // a reader's repair or a checkpoint's drain, is newer and won, and
            // a segment of this graph's sealed while it merged leaves the
            // merge's bases short of rows it holds, so they cannot be written
            // (below). Written from what the merge won alone, or not at all,
            // the file on disk was a checkpoint's, named for the set this swap
            // replaced, and the next start refused it by its vintage and
            // rebuilt. So the published bases are persisted first, as a
            // settled tick persists them: every one current, the folded
            // overlay included, at the graph's sealed set as the swap left it
            // and stamped at what a restart recovers. Only when that declines
            // before it begins its file is what this merge won written, at its
            // own stamp: when nothing of the graph's is published, a write of
            // the graph's is publishing, a base is stale, the log could not be
            // made durable, the graph's rows are in the tail of a store with
            // no log, or the graph's key or the file could not be had
            // (`Persist::Declined`). And not even then when it would be a file
            // a restart refuses, or one of nothing, or one in place of a file
            // the graph wrote since (below).
            let tick = self.last_tick_secs.load(std::sync::atomic::Ordering::Relaxed);
            // The vintage noted before the persist: a file of the graph's
            // written, or adopted, after it declined moves it.
            let noted = self.persisted_vintage.load(std::sync::atomic::Ordering::Relaxed);
            self.store.phase("compaction sidecar persisting");
            match self.persist_derived_in_view(dir, tick, false, None) {
                Persist::Written | Persist::Current => {
                    self.store.phase("compaction sidecar persisted");
                    return;
                }
                // BEGUN AND GIVEN UP: what stopped it stops this merge's
                // file too. A write of the graph's that landed under it is
                // above the persist's stamp, which is at or above the merge's
                // (the merged segment records the newest commit the merge
                // was given), and a segment newer than the persist's stamp is
                // newer than the merge's and not in the set the merge's file
                // is named for. A stop's checkpoint spills either into a
                // segment file that file does not name, so no start after the
                // stop adopts it, as for a logged row below. A write the disk
                // failed is the same disk's. Written anyway, the merge's file
                // was paced whole to the volume the write-ahead log shares,
                // after what the persist had already written of its own. The
                // next settled tick writes a current one.
                Persist::Abandoned => {
                    self.store.phase("compaction sidecar deferred");
                    return;
                }
                Persist::Declined => {}
            }
            self.store.phase("compaction sidecar persist declined");
            // UNDER THE PERSIST LOCK, from the checks below to the vintage
            // noted after the file, as every persist is: the persist above let
            // go of it, and an adoption takes it. An adoption judges a file
            // this graph wrote by the clock now, and any other by the clock
            // its store opened at, telling them apart by the vintage a write
            // notes. One that opened this file before its vintage was noted
            // judged the graph's own file by the clock the store opened at,
            // below the merge's stamp, removed it saying commits were lost,
            // and left a vintage noted for a file that was gone, so every tick
            // after skipped writing one; one that opened another history's
            // file just before this one replaced it judged that file by the
            // clock now.
            let lock = persist_lock(dir, &self.index_prefix_bytes());
            let _one_at_a_time = lock.lock().unwrap_or_else(|e| e.into_inner());
            // NOT OVER A FILE THE GRAPH WROTE, SINCE THE PERSIST DECLINED, FOR
            // THE SET THIS MERGE LEFT (ledger L-1965). The persist let go of
            // the lock when it declined, and a settled tick or a checkpoint's
            // drain between the two, finding every base current once a read
            // had brought the stale one current, wrote every published base
            // and noted them. What this merge won is fewer of them, stamped no
            // later: written over that file and noted, it put the smaller file
            // in the fuller one's place, and the growth interval held the
            // fuller rewrite back for as long as ten minutes. That file on
            // disk is kept.
            //
            // A file noted since for ANOTHER set is not. A persist, or an
            // adoption, that read the graph's sealed set before this merge's
            // swap and noted its file after it, the persist above waiting for
            // it, named the set the swap replaced: a restart refuses that file
            // by its vintage and rebuilds every structure. The merge's file
            // is written in its place, as when nothing was noted, if the
            // checks below allow it. A file noted for a set sealed since is
            // kept all the same: that set holds a segment newer than the
            // merge's bases, which the check for one below finds.
            if self.persisted_vintage.load(std::sync::atomic::Ordering::Relaxed) != noted
                && self.persisted_sealed_id.load(std::sync::atomic::Ordering::Relaxed) == sealed_id
            {
                counted!("graph.derived sidecar kept: the graph's file was written since its compaction's persist declined");
                return;
            }
            // NOTHING PUBLISHED, NOTHING WRITTEN (ledger L-1952). Every base
            // the merge emitted lost to a newer one, which the persist above
            // declined to write: a file of none adopts nothing, and it
            // replaced the file on disk. The next settled tick writes the
            // published bases.
            if published == 0 {
                return;
            }
            // Written from the SAME structures that were published, and at
            // the SAME `at`, so the file cannot describe a base the process
            // never served. Building the sidecar from a second,
            // separately-derived source is how a persisted cache silently
            // diverges from the live one.
            //
            // NO FILE A RESTART MUST REFUSE. A segment sealed while the merge
            // ran is carried into the set `sealed_id` names, and if it holds
            // this graph's rows they are above the stamp, which is what the
            // merge read (and the merged segment is above a stamp fenced below
            // a writer in flight). Written, the file is refused at the next
            // start, and its vintage, recorded, made every tick after skip it,
            // so the refused file stayed. Not written, the next settled tick
            // writes a current one.
            if self.sealed_above(at) {
                counted!("graph.derived sidecar deferred: a segment of this graph is newer than its bases");
                return;
            }
            // Nor when a row of the graph's above the stamp is in the log
            // (ledger L-1952): in the tail of a store with a log. A crash's
            // restart replays it, into its tail or a segment it seals, and
            // carries it over the file (ledger L-1973), but a stop's
            // checkpoint seals and spills it into a segment file the file
            // does not name, so no start after the stop adopts the file: the
            // checkpoint's own persist replaces it, or the start refuses it by
            // its vintage. The persist above declined for such a row, or for a
            // write that puts one there: a base it left stale, a write still
            // publishing. Written, the file was paced whole to the volume the
            // log shares, and its vintage, noted, made the next settled tick
            // skip writing a current one until the graph's next seal. A store
            // with no log loses its tail at a restart, which adopts the file.
            //
            // And such a row committed WHILE THE FILE IS WRITTEN stops it
            // (ledger L-1964). The file is paced, tens of seconds at scale,
            // and a write of the graph's landing meanwhile left it no more
            // adoptable than one this check refuses: finished, it was paced
            // whole for nothing, and its vintage, noted, held back a current
            // one. So the writer looks for such a row before each piece, as a
            // persist's does, and once more before the file is finished.
            let has_log = self.store.has_wal();
            let looked_at = self.store.now_ts();
            if has_log && holds_a_row_above(&self.store, &self.key_span(), at) {
                counted!("graph.derived sidecar deferred: a logged row of this graph is newer than its bases");
                return;
            }
            let key = match self.derived_sidecar_key() {
                Ok(k) => k,
                Err(_) => {
                    // As a persist without the key: nothing is written, and
                    // the next start builds.
                    counted!("graph.derived sidecar write failed");
                    return;
                }
            };
            match write_sidecar(
                &self.store.bulk_write(),
                dir,
                &self.index_prefix_bytes(),
                key,
                at,
                sealed_id,
                named,
                published_adj.iter().map(|(k, t)| (k, t.as_ref())),
                &published_members,
                has_log.then(|| RowAbove {
                    store: self.store.clone(),
                    span: self.key_span(),
                    looked_at,
                }),
            ) {
                // Record the vintage HERE too, or the next quiescent tick
                // rewrites the same 1.69 GB: `persist_derived_now` skips on an
                // unchanged vintage, and a file written down this path would
                // otherwise look like one that had never been written. The
                // vintage counts what THIS file holds; a tick that finds more
                // bases published than that writes the fuller file once.
                // Stamped with the last tick's clock: the engine reads no clock
                // of its own (the simulation owns time), and a compaction lands
                // between ticks — at worst the growth interval after it is
                // shorter by one tick period, the harmless direction.
                Ok(()) => {
                    self.store.phase("compaction sidecar written");
                    self.note_persisted(
                        sealed_id,
                        at,
                        published_adj.len(),
                        published_members.len(),
                        self.last_tick_secs
                            .load(std::sync::atomic::Ordering::Relaxed),
                    )
                }
                // Stopped by a row of the graph's above the stamp, for the
                // reason the check above defers for one: nothing is noted,
                // and the next settled tick writes a current file.
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    counted!("graph.derived sidecar deferred: a logged row of this graph is newer than its bases");
                    self.store.phase("compaction sidecar deferred");
                    return;
                }
                Err(e) => {
                    // A sidecar that cannot be written costs a rebuild at the
                    // next start. Nothing about the store is wrong, so this is
                    // a note, not a failure — the compaction already succeeded.
                    counted!("graph.derived sidecar write failed");
                    let _ = e;
                }
            }
            self.store.phase("compaction sidecar persisted");
        }
    }

    /// §5.4, kept CURRENT: re-stamp the sidecar from the bases this process is
    /// serving right now.
    ///
    /// # Why this exists, from a measurement
    ///
    /// A sidecar's vintage is the sealed set it was produced from, so the NEXT
    /// SEAL invalidates it. On the pod that is immediate: a full compaction
    /// wrote a 1.69 GB sidecar and the sweep's own writes sealed a new segment
    /// seconds later, leaving a file that would be refused at every subsequent
    /// boot. §5.4 as specified is then correct and useless — it delivers its
    /// 55 s -> <2 s only for a server that compacts and is then stopped without
    /// writing again, which is not how a server is used.
    ///
    /// So on a QUIESCENT tick — the same gate `persist_declared_indexes` uses,
    /// and for the same reason: the serialise is O(corpus) and doing it under
    /// load would trade a restart cost for a steady-state one — the currently
    /// published bases are written out against the CURRENT sealed set.
    ///
    /// # The two conditions, both load-bearing
    ///
    /// **Every published base must be current for the clock.** A base at a
    /// stamp below `now_ts` is short of rows, and at the next boot there is no
    /// change log to carry the difference. Writing it would persist a subset
    /// and call it complete.
    ///
    /// **The overlay must be FOLDED IN, not dropped.** A repaired table's base
    /// holds rows that have since moved; the overlay is where the correction
    /// lives. `AdjTable::flattened` is what makes persisting a repaired table
    /// honest — see its doc.
    ///
    /// Returns `true` if a sidecar was written. `false` is the ordinary case
    /// (something is stale, or a writer is in flight) and costs nothing.
    ///
    /// `now_secs` is the CALLER'S monotonic clock in seconds — the engine
    /// reads none of its own (a direct clock read is invisible to the
    /// simulation); it is what the growth-rewrite interval is measured on.
    pub fn persist_derived_now(&self, dir: &std::path::Path, now_secs: u64) -> bool {
        self.persist_derived_paced(dir, now_secs, true)
    }

    /// `persist_derived_now` for a GRACEFUL STOP (`CALL engram.checkpoint()`'s
    /// drain), with no bound on the memory a base's fold may take: see
    /// [`Graph::persist_derived_at_stop_within`]. Whether a file was written.
    pub fn persist_derived_at_stop(&self, dir: &std::path::Path, now_secs: u64) -> bool {
        self.persist_derived_at_stop_within(dir, now_secs, u64::MAX).written
    }

    /// `persist_derived_now` for a GRACEFUL STOP (`CALL engram.checkpoint()`'s
    /// drain), its stamp the graph's own and its bases those current at it,
    /// whatever the graph's writes do while it writes (ledger L-2208).
    ///
    /// The growth interval does not apply. The interval paces a RECURRING
    /// tick, which would otherwise rewrite the whole file once per base the
    /// traffic builds. A stop is one explicit request whose whole purpose is
    /// that the next start adopts what this process built; deferring it
    /// leaves those bases unwritten for good. Since an adoption records its
    /// file's vintage, every server stopped within the interval of its start
    /// would otherwise have dropped what it built. An unchanged vintage still
    /// skips.
    ///
    /// NOR DOES A WRITE OF THE GRAPH'S STOP IT. A settled tick's persist
    /// declines for a stale base and is given up when a write of the graph's
    /// lands under it, and it runs again at the next tick. A stop has no next
    /// tick, and a server's preStop takes its checkpoint while the traffic
    /// still runs: on a loaded server, at about a write a second, 220 of the 222
    /// persists build 1040 began in two hours were given up, and a file
    /// several gigabytes long is written for over a minute. So a stop writes
    /// a cut (`StopCut`): the clock read with no commit of the graph's
    /// publishing, and the bases published at or below it and current for
    /// their epochs. A base stale at that clock, or published past it, is
    /// left out and built at the next start, and one the file on disk holds
    /// that nothing has changed since is carried. A write of the graph's
    /// after the clock is in the tail, which the log holds: the next start
    /// replays it, seals it, and catches the adopted bases up over it, as it
    /// does over any row above a file's stamp in what it sealed since its
    /// open (ledger L-1973). A seal of the graph's rows while it writes still
    /// gives it up: the set the file would name holds rows above its stamp.
    ///
    /// `room`: the bytes writing one base may hold. A base's record is built
    /// whole in memory before it is written out in chunks, about the bytes
    /// the base holds; one with an overlay is built from a copy with the
    /// overlay folded in, as many again. A base that would hold more is left
    /// out, so a stop close to its memory ceiling persists the bases it has
    /// room for rather than none.
    pub fn persist_derived_at_stop_within(&self, dir: &std::path::Path, now_secs: u64, room: u64) -> StopPersisted {
        if !self.persist_derived.get() {
            return StopPersisted::default();
        }
        let mut at_stop = AtStop { room, left_out: 0, written: 0 };
        let written = self
            .under_maintenance_view(|| self.persist_derived_in_view(dir, now_secs, false, Some(&mut at_stop)) == Persist::Written)
            .unwrap_or(false);
        StopPersisted { written, left_out: at_stop.left_out }
    }

    /// A STOP REPAIRS, NEVER REBUILDS, BEFORE IT PERSISTS (ledger L-2523):
    /// every published adjacency table and membership behind its epoch
    /// brought current from its change logs, the untyped tables first, then
    /// the typed ones and the memberships, so the stop's persist after it
    /// writes them rather than leave them out.
    ///
    /// For a stop whose memory leaves no room for the checkpoint's refresh
    /// and warm, which build (a server's, over half its ceiling). A table no
    /// statement read since the last relationship write of its types is
    /// behind at the stop, and a side's untyped table is behind after a write
    /// of any type: left out, the next start walks the whole side for it.
    /// A repair adds the re-read rows of the changed nodes as an overlay, as
    /// a reader's repair does, folded into a copy of the table only past the
    /// ceiling a reader's deferral holds, so what it holds is bounded by the
    /// change logs, not by the tables. A base the logs cannot carry is left
    /// behind, counted by its reason, and left out of the file.
    ///
    /// Before each base the pass looks at its stops, and ends at the first:
    /// the process past the line its builds are held under — the memory
    /// reclaim's, the ceiling's low-water mark, by the governor's last sample
    /// — or the server telling builds to stop; or `grace` answering `true`,
    /// or the statement running the stop told to stop. The bases not reached
    /// are left out.
    pub fn repair_derived_for_stop(&self, grace: &dyn Fn() -> bool) -> StopRepair {
        if !self.persist_derived.get() {
            return StopRepair::default();
        }
        self.under_maintenance_view(|| self.repair_derived_for_stop_in_view(grace)).unwrap_or_default()
    }

    /// [`Graph::repair_derived_for_stop`], under the graph's view.
    fn repair_derived_for_stop_in_view(&self, grace: &dyn Fn() -> bool) -> StopRepair {
        let mut out = StopRepair::default();
        // The pass's stops, and the one a look last found.
        let ended = std::cell::Cell::new(None);
        let ends = || {
            let end = if crate::build_budget::past_the_reclaim_line() {
                Some(StopRepairEnd::ReclaimLine)
            } else if grace() || crate::cancel::cancel_requested() {
                Some(StopRepairEnd::Grace)
            } else {
                None
            };
            if end.is_some() {
                ended.set(end);
            }
            end
        };
        let mut adj: Vec<(u8, Vec<u32>)> = self
            .adj_tables
            .load()
            .iter()
            .filter(|(key, slot)| {
                let tokens = (!key.1.is_empty()).then(|| key.1.clone());
                slot.peek().as_ref().is_some_and(|snap| !crate::adj_current(snap, self.adjacency_epoch(&tokens)))
            })
            .map(|(key, _)| key.clone())
            .collect();
        // The untyped tables first: each holds every relationship of its
        // side, and one left out costs the next start a walk of the side.
        adj.sort_by_key(|key| !key.1.is_empty());
        let members: Vec<u32> = self
            .members_cache
            .load()
            .iter()
            .filter(|(token, slot)| slot.peek().as_ref().is_some_and(|snap| snap.at < self.label_epoch(**token)))
            .map(|(token, _)| *token)
            .collect();
        let behind = adj.len() + members.len();
        let mut reached = 0usize;
        'pass: {
            for key in &adj {
                if let Some(end) = ends() {
                    out.stopped = Some(end);
                    break 'pass;
                }
                match self.repair_adj_table_only(key, false, &|| ends().is_some()) {
                    crate::RepairOnly::Repaired => {
                        counted!("graph.derived stop repair brought an adjacency table current");
                        out.adjacency_repaired += 1;
                    }
                    crate::RepairOnly::Refused(why) => match why.refusal() {
                        crate::RepairRefusal::LogFloor => {
                            counted!("graph.derived stop repair left a table its log no longer reaches");
                            out.left_log_floor += 1;
                        }
                        crate::RepairRefusal::NodeCeiling => {
                            counted!("graph.derived stop repair left a table past the node ceiling");
                            out.left_node_ceiling += 1;
                        }
                        crate::RepairRefusal::Cost => {
                            counted!("graph.derived stop repair left a table refused by cost");
                            out.left_cost += 1;
                        }
                    },
                    crate::RepairOnly::Deferred => {
                        counted!("graph.derived stop repair left a base behind");
                        out.left_behind += 1;
                    }
                    // Its wait on another's build of it ended at a stop,
                    // which ends the pass with this table not reached.
                    crate::RepairOnly::Stopped => {
                        out.stopped = ended.get();
                        break 'pass;
                    }
                    crate::RepairOnly::Absent | crate::RepairOnly::Current => {}
                }
                reached += 1;
            }
            for &token in &members {
                if let Some(end) = ends() {
                    out.stopped = Some(end);
                    break 'pass;
                }
                match self.members_at_token(token, None, false, false) {
                    Ok((_, crate::MembersOutcome::CaughtUp)) => {
                        counted!("graph.derived stop repair caught a membership up");
                        out.memberships_caught_up += 1;
                    }
                    Ok((_, crate::MembersOutcome::Current)) => {}
                    Ok((_, crate::MembersOutcome::Deferred | crate::MembersOutcome::Rebuilt)) | Err(_) => {
                        counted!("graph.derived stop repair left a base behind");
                        out.left_behind += 1;
                    }
                }
                reached += 1;
            }
        }
        out.not_reached = behind - reached;
        match out.stopped {
            Some(StopRepairEnd::ReclaimLine) => counted!("graph.derived stop repair stopped at the reclaim line"),
            Some(StopRepairEnd::Grace) => counted!("graph.derived stop repair stopped at the stop's grace"),
            None => {}
        }
        out
    }

    /// `persist_derived_now` for a START, once its warm has brought the
    /// bases current, and only for a start that adopted a file named for a
    /// sealed set that no longer stands (ledger L-2006): the growth interval
    /// does not apply, as at a stop. An adoption notes its file's vintage,
    /// and a start that adopted a file named for the segment files its open
    /// found, then sealed what it replayed, stands on another sealed set:
    /// without this, the file for it waited for the first settled tick, and
    /// a process stopped uncleanly again before then left one the next start
    /// refused. A start that adopted the set as it stands writes nothing
    /// here, its file serving the next start as it served this one; nor does
    /// one that adopted nothing — a first start, or one that refused its
    /// file — whose file the settled tick writes, as before, rather than the
    /// start before its first statement. Whether a file was written.
    pub fn persist_derived_at_start(&self, dir: &std::path::Path, now_secs: u64) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let adopted = self.persisted_vintage.load(Relaxed) != 0;
        if !adopted || self.persisted_sealed_id.load(Relaxed) == self.derived_set_id() {
            return false;
        }
        self.persist_derived_paced(dir, now_secs, false)
    }

    /// Whether this graph's start owes the file [`Graph::persist_derived_at_start`]
    /// writes: it adopted a file named for a sealed set that no longer
    /// stands, and no file for the set it stands on has been written since
    /// (ledger L-2006).
    pub fn owes_a_start_persist(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.persist_derived.get()
            && self.persisted_vintage.load(Relaxed) != 0
            && self.persisted_sealed_id.load(Relaxed) != self.derived_set_id()
    }

    /// The file a start owes ([`Graph::owes_a_start_persist`]), written once
    /// the server answers, by its maintenance thread (ledger L-2654): written
    /// before the server listened, it held a start of a live store 68.8 s
    /// more without answers. Under a running write's rules, as a settled
    /// tick's: paused after one given up, one running write at a time for the
    /// directory, and given up when a write of the graph's lands under it.
    /// The growth interval does not apply: the sealed set the file names is
    /// not the one the graph stands on. Until it is written, the file the
    /// start adopted stands: a start after a kill adopts it over the older
    /// set it names, caught up over every segment it does not name (ledger
    /// L-2208), as the start that owes it did.
    ///
    /// `Some(true)` when the file was written; `Some(false)` when nothing is
    /// owed any more: a file for the set the graph stands on was written
    /// meanwhile, by a settled tick or a stop; `None` while the write must
    /// wait: declined, paused, or given up.
    pub fn persist_derived_owed_by_start(&self, dir: &std::path::Path, now_secs: u64) -> Option<bool> {
        if !self.owes_a_start_persist() {
            return Some(false);
        }
        if self.persist_derived_paced(dir, now_secs, true) {
            return Some(true);
        }
        if !self.owes_a_start_persist() {
            return Some(false);
        }
        None
    }

    /// THE FILE A START OWES, WRITTEN BY ONE GROWTH INTERVAL AFTER THE SERVER
    /// BEGAN ANSWERING (the bound of ledger L-2654), for the maintenance
    /// thread's calm tick: `answering_since_secs` is when the server began
    /// answering and `now_secs` now, on the caller's monotonic clock; `idle`
    /// whether no commit of the graph's came since the tick before.
    ///
    /// Within the bound, as [`Graph::persist_derived_owed_by_start`] writes
    /// it, on an idle tick alone. A running write needs every base current
    /// and no write of the graph's under it, which a graph written to around
    /// the clock almost never gives: at a commit a second an idle tick of
    /// five seconds is one in 150, and the write then needs its whole length
    /// with no commit under it.
    ///
    /// Past the bound — the graph's own growth interval
    /// (`persist_growth_interval_secs`, how far a file may stand behind the
    /// bases on an unchanged set; a start's file stands behind a moved one)
    /// — on any calm tick, idle or not, as a stop writes its file: a cut
    /// (`StopCut`), the clock read with no commit of the graph's publishing
    /// and the bases current at it, which a write after it does not give
    /// up, a base stale at it left out for the next start to build. It
    /// keeps the running write's pause after one given up (a seal of the
    /// graph's rows under it gives it up), one running write at a time for
    /// the directory, and `room` for what writing one base holds. And it
    /// starts only while the graph's published bases fit under the build
    /// line: while it runs it holds the snapshots it writes, so a base
    /// republished meanwhile is held twice, which the memory line's figures,
    /// counting published bases, do not see; past the line it waits, and
    /// says so once.
    ///
    /// What [`Graph::persist_derived_owed_by_start`] answers, the same way.
    pub fn persist_derived_owed_by_start_within(
        &self,
        dir: &std::path::Path,
        now_secs: u64,
        answering_since_secs: u64,
        idle: bool,
        room: u64,
    ) -> Option<bool> {
        use std::sync::atomic::Ordering::Relaxed;
        if !self.owes_a_start_persist() {
            return Some(false);
        }
        let owed_for = now_secs.saturating_sub(answering_since_secs);
        if owed_for < self.persist_growth_interval_secs.load(Relaxed) {
            return if idle { self.persist_derived_owed_by_start(dir, now_secs) } else { None };
        }
        if crate::build_budget::short_of(self.published_base_bytes(), 0).is_some() {
            if !self.owed_cut_wait_said.swap(true, Relaxed) {
                engram_observe::log_line!(
                    "[engram-graph] the derived file the start owes in realm {} namespace {}, owed {owed_for} s, \
                     waits for memory: its cut may hold the published bases twice while it writes, and they do not \
                     fit under the build line",
                    self.realm().0,
                    self.namespace().0
                );
            }
            counted!("graph.derived sidecar owed by a start: its cut waited for memory");
            return None;
        }
        if self.derived_write_paused_for(now_secs) > 0 {
            counted!("graph.derived sidecar running write paused after one was given up");
            crate::counters::DERIVED_SIDECAR_WRITES_PAUSED.fetch_add(1, Relaxed);
            return None;
        }
        let mut at = AtStop { room, left_out: 0, written: 0 };
        let outcome = self.under_maintenance_view(|| self.persist_derived_in_view(dir, now_secs, true, Some(&mut at)));
        match outcome {
            Ok(Persist::Written) => {
                self.owed_cut_wait_said.store(false, Relaxed);
                counted!("graph.derived sidecar owed by a start written as a cut past its bound");
                engram_observe::log_line!(
                    "[engram-graph] derived bases persisted as a cut in realm {} namespace {}, the file the start \
                     owed for {owed_for} s since the server began answering: {} written, {} left out as stale, \
                     published past the cut or past the room",
                    self.realm().0,
                    self.namespace().0,
                    at.written,
                    at.left_out
                );
                Some(true)
            }
            Ok(Persist::Abandoned) => {
                let pause = next_derived_write_pause(self.derived_write_pause_secs.load(Relaxed));
                self.derived_write_pause_secs.store(pause, Relaxed);
                self.derived_write_paused_until.store(now_secs.saturating_add(pause), Relaxed);
                None
            }
            _ if !self.owes_a_start_persist() => Some(false),
            _ => None,
        }
    }

    /// What this graph's published adjacency tables and label memberships
    /// hold, in bytes: what a cut of them may hold a second time while it
    /// writes, of each republished meanwhile.
    fn published_base_bytes(&self) -> u64 {
        let adj: u64 = self
            .adj_tables
            .load()
            .values()
            .filter_map(|slot| slot.load())
            .map(|snap| crate::adj_table_bytes(&snap.value) as u64)
            .fold(0, u64::saturating_add);
        let members: u64 = self
            .members_cache
            .load()
            .values()
            .filter_map(|slot| slot.load())
            .map(|snap| (snap.value.len() as u64).saturating_mul(8))
            .fold(0, u64::saturating_add);
        adj.saturating_add(members)
    }

    /// The rewrite a start owes of the file [`Graph::persist_derived_at_start`]
    /// wrote under the memory pressure its warm met (the review of ledger
    /// L-2064), asked once the pressure is over: the file was written at
    /// once, so a process killed before then leaves one the next start
    /// adopts, and holds the bases the warm left. Written again unpaced, as
    /// at a stop, though the sealed set it names has not moved, which a
    /// settled tick's persist would skip within its growth interval: a file
    /// that holds as many bases as are published is kept, and one that holds
    /// fewer is written again with them all.
    ///
    /// `Some(true)` when a file was written, `Some(false)` when nothing is
    /// owed any more — the graph's sealed set has moved from the one it
    /// names, whose file the settled tick writes — and `None` while the
    /// rewrite must wait: the file holds every base published so far, a base
    /// is stale, a write of the graph's is publishing, or the write gave up.
    ///
    /// HELD UNTIL A BASE IS PUBLISHED PAST THE FILE (the post-RC 3o pass over
    /// ledger L-2064), not dropped at the first calm tick that finds nothing
    /// more: the bases the pressure kept from the start's file are built by
    /// the readers after it, and a calm tick can come before the first of
    /// them — the reclaim's own first wake reports it at rest until its first
    /// step — so the debt was dropped with nothing written, and what the
    /// readers then built waited for the settled tick's growth interval, a
    /// kill before which left the next start the start's file again. Held, it
    /// costs a count of the graph's published bases a calm, idle tick.
    pub fn persist_derived_owed(&self, dir: &std::path::Path, now_secs: u64) -> Option<bool> {
        use std::sync::atomic::Ordering::Relaxed;
        if !self.persist_derived.get() || self.persisted_sealed_id.load(Relaxed) != self.derived_set_id() {
            return Some(false);
        }
        match self.under_maintenance_view(|| self.persist_derived_in_view(dir, now_secs, false, None)) {
            Ok(Persist::Written) => Some(true),
            Ok(Persist::Current | Persist::Declined | Persist::Abandoned) | Err(_) => None,
        }
    }

    /// Under the graph's maintenance view (remediation plan NEW-1): a server
    /// persists between statements, and a persist whose view was refused
    /// declines.
    ///
    /// A RUNNING WRITE (`paced`, the settled tick's) waits out the graph's
    /// pause after one given up (ledger L-2618, [`DERIVED_WRITE_PAUSE_FIRST_SECS`]),
    /// and begins only while no other graph's running write holds `dir`
    /// ([`RUNNING_DERIVED_WRITES`]), asked for once its checks find a file to
    /// write; one given up starts the pause, or doubles it. A start's write
    /// (`paced` false) does neither.
    fn persist_derived_paced(&self, dir: &std::path::Path, now_secs: u64, paced: bool) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        if !self.persist_derived.get() {
            return false;
        }
        if paced && self.derived_write_paused_for(now_secs) > 0 {
            counted!("graph.derived sidecar running write paused after one was given up");
            crate::counters::DERIVED_SIDECAR_WRITES_PAUSED.fetch_add(1, Relaxed);
            return false;
        }
        let outcome = self.under_maintenance_view(|| self.persist_derived_in_view(dir, now_secs, paced, None));
        if paced && matches!(outcome, Ok(Persist::Abandoned)) {
            let pause = next_derived_write_pause(self.derived_write_pause_secs.load(Relaxed));
            self.derived_write_pause_secs.store(pause, Relaxed);
            self.derived_write_paused_until.store(now_secs.saturating_add(pause), Relaxed);
        }
        matches!(outcome, Ok(Persist::Written))
    }

    /// How long the pause of this graph's running sidecar write is, in seconds,
    /// where one stands at the caller's monotonic `now_secs`: `0` where none
    /// does (ledger L-2618). For a server's gauge of the longest.
    pub fn derived_write_paused_for(&self, now_secs: u64) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        if now_secs < self.derived_write_paused_until.load(Relaxed) {
            self.derived_write_pause_secs.load(Relaxed)
        } else {
            0
        }
    }

    /// A stop's cut of this graph's published bases ([`StopCut`]), or `None`
    /// when a commit of the graph's was publishing at every look.
    fn stop_cut(&self) -> Option<StopCut> {
        for _ in 0..STOP_CUT_LOOKS {
            let now = self.store.now_ts();
            if self.cache_vintage().is_none() {
                std::thread::yield_now();
                continue;
            }
            let mut cut = StopCut { now, adj: Vec::new(), members: Vec::new(), left_out: 0 };
            for (key, slot) in self.adj_tables.load().iter() {
                let Some(snap) = slot.load() else {
                    continue;
                };
                let tokens = if key.1.is_empty() { None } else { Some(key.1.clone()) };
                if snap.at > now {
                    counted!("graph.derived sidecar at a stop left out a base published past its clock");
                    cut.left_out += 1;
                } else if !crate::adj_current(&snap, self.adjacency_epoch(&tokens)) {
                    counted!("graph.derived sidecar at a stop left out a stale base");
                    cut.left_out += 1;
                } else {
                    cut.adj.push((key.clone(), snap));
                }
            }
            for (token, slot) in self.members_cache.load().iter() {
                let Some(snap) = slot.load() else {
                    continue;
                };
                if snap.at > now {
                    counted!("graph.derived sidecar at a stop left out a base published past its clock");
                    cut.left_out += 1;
                } else if snap.at < self.label_epoch(*token) {
                    counted!("graph.derived sidecar at a stop left out a stale base");
                    cut.left_out += 1;
                } else {
                    cut.members.push((*token, snap));
                }
            }
            return Some(cut);
        }
        None
    }

    /// [`Graph::persist_derived_now`] and its stop's form (`at_stop`, see
    /// [`Graph::persist_derived_at_stop_within`]), under the graph's view:
    /// what it did.
    fn persist_derived_in_view(
        &self,
        dir: &std::path::Path,
        now_secs: u64,
        paced: bool,
        mut at_stop: Option<&mut AtStop>,
    ) -> Persist {
        // ONE PERSIST AT A TIME, held from the vintage check to the rename.
        // The maintenance tick and the drained checkpoint call this from
        // different threads; a caller that waited here reads the vintage the
        // other just recorded and skips, where a racing pair once published
        // an empty file (see `derived_sidecar::WRITING`). The checkpoint
        // waiting is the point: it must return with a current file on disk,
        // not beside a persist its caller's restart is about to kill. This
        // graph's sidecar only: another graph's persist goes on beside it.
        let lock = persist_lock(dir, &self.index_prefix_bytes());
        let _one_at_a_time = lock.lock().unwrap_or_else(|e| e.into_inner());
        self.last_tick_secs
            .store(now_secs, std::sync::atomic::Ordering::Relaxed);
        // SKIP IF THE SEALED SET HAS NOT MOVED since the last file we wrote.
        //
        // The sidecar is 1.69 GB at SF1, and a quiescent tick recurs. Without
        // this, an idle server rewrites the whole CSR to disk every time the
        // tick finds the tail unchanged — gigabytes of writes to produce a file
        // identical in the only way that matters.
        //
        // The sealed set is the right key because it is exactly what the
        // sidecar describes: rows in the TAIL are not in it, and a paged store
        // has no replay contract, so at boot the tail is gone and the segments
        // are the whole store. An unchanged sealed set means an unchanged
        // answer to the only question the file is asked.
        //
        // THIS GRAPH'S sealed set: the segments that may hold its keys
        // (`derived_set_id`). Another tenant's seal leaves it as it was, and
        // rewrote the whole file when the key was every segment of the store
        // (remediation plan NEW-5, from M39).
        //
        // ...FOR THE BASES THE FILE HOLDS. The vintage also counts how many
        // bases were published when the file was written: on the production
        // mirror the first quiescent tick fired while the 74 s warm was still
        // walking the span, wrote a sidecar holding ONE membership, and — the
        // sealed set of a read-only mirror never moving — skipped every tick
        // after it, so the 318 warmed tables were rebuilt at every start and
        // the file existed only to say so. A tick that finds more published
        // than the last file held writes again; once more is never published,
        // it skips as before.
        let sealed_now = self.derived_set_id();
        let n_adj = self
            .adj_tables
            .load()
            .iter()
            .filter(|(_, slot)| slot.load().is_some())
            .count();
        let n_members = self
            .members_cache
            .load()
            .iter()
            .filter(|(_, slot)| slot.load().is_some())
            .count();
        // 0 is the never-written sentinel: a real vintage hashing to 0 costs
        // one redundant write, which is the harmless direction.
        let vintage_now = derived_vintage(sealed_now, n_adj, n_members);
        if self
            .persisted_vintage
            .load(std::sync::atomic::Ordering::Relaxed)
            == vintage_now
        {
            counted!("graph.derived sidecar skipped: the sealed set has not moved");
            return Persist::Current;
        }
        // FEWER BASES ON AN UNCHANGED SEALED SET: the file on disk is kept.
        // The server's memory reclaim lets go of adjacency tables and label
        // memberships under pressure (ledger L-1976), and the next reader
        // builds each again. A file written meanwhile would hold only what
        // was rebuilt, and the next start would rebuild the rest, which the
        // file on disk, describing the same sealed set, still holds. A moved
        // sealed set is written whatever it holds: the file on disk then
        // names rows this store does not have.
        if self
            .persisted_sealed_id
            .load(std::sync::atomic::Ordering::Relaxed)
            == sealed_now
            && self
                .persisted_vintage
                .load(std::sync::atomic::Ordering::Relaxed)
                != 0
        {
            let (had_adj, had_members) = unpack_bases(
                self.persisted_bases
                    .load(std::sync::atomic::Ordering::Relaxed),
            );
            if n_adj < had_adj || n_members < had_members {
                counted!("graph.derived sidecar kept: fewer bases are published than it holds");
                return Persist::Current;
            }
        }
        // GROWTH ON AN UNCHANGED SEALED SET is rate-limited; a moved sealed
        // set is not (the file on disk then names rows this store does not
        // have, and the next start would refuse it). v84 in production wrote
        // the 1.3 GB file nine times in four minutes — once per membership the
        // replayed traffic built — with no limit here.
        if paced
            && self
                .persisted_sealed_id
                .load(std::sync::atomic::Ordering::Relaxed)
                == sealed_now
        {
            let since = now_secs.saturating_sub(
                self.persisted_at_secs
                    .load(std::sync::atomic::Ordering::Relaxed),
            );
            let interval = self
                .persist_growth_interval_secs
                .load(std::sync::atomic::Ordering::Relaxed);
            if since < interval {
                counted!("graph.derived sidecar deferred: growth inside the rewrite interval");
                return Persist::Declined;
            }
        }
        // Nothing published and nothing to carry: nothing to write. A file
        // the graph wrote or adopted may hold bases the reclaim let go of,
        // which the write carries (`carry_let_go_bases`): written for a
        // moved sealed set, it keeps them for the next start.
        if n_adj + n_members == 0
            && (self
                .persisted_vintage
                .load(std::sync::atomic::Ordering::Relaxed)
                == 0
                || self
                    .persisted_bases
                    .load(std::sync::atomic::Ordering::Relaxed)
                    == 0)
        {
            return Persist::Declined;
        }
        // THIS GRAPH'S VINTAGE, read before the clock: a write of this graph
        // that is not counted in it has not finished publishing, and moves it
        // by the end of the write below. One publishing now is in flight, and
        // its rows may be missing from the bases. A stop reads none: it
        // writes a cut, which a write after its clock does not touch.
        let own_before = if at_stop.is_some() {
            None
        } else {
            let Some(own) = self.cache_vintage() else {
                counted!("graph.derived sidecar deferred: a write of this graph landed mid-write");
                return Persist::Declined;
            };
            Some(own)
        };
        // NOTHING IS WRITTEN FOR A FILE THAT CANNOT BE KEPT. Every published
        // base is checked BEFORE the writer is made: the write is paced and a
        // table is hundreds of megabytes, so a stale base found at its turn in
        // the loop below cost everything written before it, and the next tick
        // paid it again. Measured on the bench (2026-10-02, 289 and 291, SF3
        // and SF10 under a write load): the maintenance thread wrote this file
        // at its 64 MB/s pace for the whole of every run and kept none of it,
        // and the write-ahead log's sync waited behind it.
        //
        // And before the log is synced and the stamp is read. A compaction
        // persists at its end, under a write load as much as at rest, and a
        // base is then almost always stale: checked after them, every such
        // persist paid a log fsync and a walk of the graph's rows in the
        // tail, each tail shard's read latch held for its part of the walk
        // against that shard's writers, and then declined. A base that goes
        // stale after this check is found by the loop's own check and the
        // vintage's at the end. A stop leaves a stale base out instead.
        for (key, slot) in self.adj_tables.load().iter().filter(|_| at_stop.is_none()) {
            let Some(snap) = slot.load() else {
                continue;
            };
            let tokens = if key.1.is_empty() { None } else { Some(key.1.clone()) };
            if !crate::adj_current(&snap, self.adjacency_epoch(&tokens)) {
                counted!("graph.derived sidecar deferred: a base is stale");
                return Persist::Declined;
            }
        }
        for (token, slot) in self.members_cache.load().iter().filter(|_| at_stop.is_none()) {
            let Some(snap) = slot.load() else {
                continue;
            };
            if snap.at < self.label_epoch(*token) {
                counted!("graph.derived sidecar deferred: a base is stale");
                return Persist::Declined;
            }
        }
        // ONE RUNNING WRITE AT A TIME FOR THE DIRECTORY (ledger L-2618),
        // asked for once the checks above find a file to write that can be
        // kept, so a graph with nothing to write neither waits for another's
        // nor holds the directory from it: before the log is synced and the
        // first table is folded, and held to the end of the write.
        let _running = if paced {
            let Some(held) = RunningDerivedWrite::take(dir) else {
                counted!("graph.derived sidecar running write waited for another graph's");
                return Persist::Declined;
            };
            Some(held)
        } else {
            None
        };
        let mut cut = match at_stop {
            Some(_) => match self.stop_cut() {
                Some(cut) => Some(cut),
                None => {
                    counted!("graph.derived sidecar deferred: a write of this graph landed mid-write");
                    return Persist::Declined;
                }
            },
            None => None,
        };
        let now = cut.as_ref().map_or_else(|| self.store.now_ts(), |c| c.now);
        // NOTHING IS STAMPED THAT A CRASH CAN TAKE BACK (ledger L-1865). The
        // bases hold every row of this graph's at or below `now`, the tail's
        // among them, and a commit is visible before it is durable: under
        // group commit it is published before the fsync that covers it, and
        // a paged store with no log holds its tail nowhere else. A crash
        // after this file and before that fsync reopened the store with its
        // clock below the stamp, and the bases, adopted, held rows it no
        // longer had. So the log is made durable through every commit at or
        // below `now` first — each was appended before it was published — and
        // a store with no log is persisted only once nothing of this graph's
        // is in its tail. A sync refused, or a log given up, writes nothing.
        if self.store.has_wal() {
            if self.store.sync_pending().is_err() {
                counted!("graph.derived sidecar deferred: the log could not be made durable through its stamp");
                return Persist::Declined;
            }
        } else {
            let (lo, hi) = self.key_span();
            if self.store.tail_newest_within(&lo, hi.as_deref()).is_some() {
                counted!("graph.derived sidecar deferred: rows of this graph are in the tail of a store with no log");
                return Persist::Declined;
            }
        }
        // STAMPED WHERE A RESTART RECOVERS IT (ledger L-1913): at the newest
        // commit this graph's rows and segments carry, not at the store's
        // clock. The clock is every tenant's, and it passes commits no restart
        // sees again: a bulk load's put, published with no log record, and a
        // write set the log was given nothing of. A file stamped there was
        // refused by the next start as ahead of its store, which said commits
        // of this graph's were lost when none were, and rebuilt. This stamp
        // is the newest commit a segment holding the graph's keys records (in
        // its file's footer once spilled, in the log's records of its rows
        // until then), or the commit of a row of the graph's in the tail,
        // which the log, made durable just above, holds: the clock a restart
        // reopens at reaches it. A row of the graph's own that no log records
        // is in the bases and lifts the stamp to it, and a restart that lost
        // the row refuses the file, rightly. The bases hold every row of the
        // graph's at or below `now`, and none of its rows is above this stamp
        // and at or below `now`, so they hold exactly its rows at or below
        // the stamp. Never above `now`: a row past it landed after the clock
        // was read, and the checks below refuse the file it landed under.
        let stamp = {
            let (lo, hi) = self.key_span();
            self.store
                .sealed_newest_within(&lo, hi.as_deref())
                .max(self.store.tail_newest_within(&lo, hi.as_deref()))
                .map_or(0, |newest| newest.min(now))
        };
        // CURRENT FOR ITS OWN EPOCH is the test, not "stamped at the clock".
        //
        // A table is published at the stamp of the last write it saw, and the
        // clock moves for reasons a table has nothing to do with — another
        // label's write, a seal. So `snap.at < now_ts()` is true of a table
        // that is complete, and using it as the gate declines almost every
        // time. (It did: the first cut of this never persisted anything.)
        //
        // The engine's own definition of current is `snap.at >= epoch`, where
        // the epoch is the last write to what the table covers. A table current
        // by that test has every row, and can therefore be STAMPED at the
        // newest commit of its graph's rows (above) — which is what the
        // adoption check at boot needs, since a restored store's clock sits at
        // its newest segment.
        // Written ONE TABLE AT A TIME to the temporary file — a folded copy
        // exists only for a table that has an overlay, and only while it is
        // being written. Gathering every table's flattened copy first was a
        // 4.4 GB transient on the production mirror.
        let prefix = self.index_prefix_bytes();
        // Under the graph's own key in a store sealed at rest (remediation
        // plan NEW-5). A key that cannot be had now — a custodian away, a
        // shredded realm — writes nothing: a file the next start could not
        // check is no file worth writing.
        let Ok(key) = self.derived_sidecar_key() else {
            counted!("graph.derived sidecar write failed");
            return Persist::Declined;
        };
        let Ok(w) = crate::derived_sidecar::SidecarWriter::create(dir, &prefix, key) else {
            counted!("graph.derived sidecar write failed");
            return Persist::Declined;
        };
        // And it STOPS at the first row of this graph's committed above the
        // stamp: the checks at the end refuse a file one landed under, and a
        // restart refuses it too, so every chunk after it is written to be
        // thrown away. ANOTHER TENANT'S WRITE moves the store's clock and
        // nothing the bases describe, and does not stop it (remediation plan
        // NEW-5, from M39). Looked for only when the visible clock has moved
        // since the last look — every version at or below it is in the tail
        // or sealed — so a store at rest costs a load of the clock per chunk,
        // and another tenant's write one walk of this graph's rows in the tail.
        // A stop's cut is not stopped by such a row: it holds nothing above
        // its clock, and the next start catches it up over the row.
        let w = w.writing_as(&self.store.bulk_write());
        let mut w = if cut.is_some() {
            w
        } else {
            let (clock, span) = (self.store.clone(), self.key_span());
            let looked_at = std::sync::atomic::AtomicU64::new(now);
            w.stopping_if(move || {
                let visible = clock.now_ts();
                if looked_at.swap(visible, std::sync::atomic::Ordering::Relaxed) == visible {
                    return false;
                }
                holds_a_row_above(&clock, &span, stamp)
            })
        };
        crate::counters::DERIVED_SIDECAR_WRITES_STARTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let abandoned = || {
            crate::counters::DERIVED_SIDECAR_WRITES_ABANDONED
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        };
        // Why a record was not added: the writer stopped at a row of this
        // graph's above the stamp — counted as the checks at the end count
        // it — or the write failed.
        let not_added = |e: std::io::Error| {
            if e.kind() != std::io::ErrorKind::Interrupted {
                counted!("graph.derived sidecar write failed");
            } else if own_before.is_some_and(|own| self.cache_vintage() != Some(own)) {
                counted!("graph.derived sidecar deferred: a write of this graph landed mid-write");
            } else {
                counted!("graph.derived sidecar deferred: a segment of this graph is newer than its bases");
            }
        };
        // The bases written from what is published, which the carry below
        // leaves to them.
        let mut written_adj: BTreeSet<(u8, Vec<u32>)> = BTreeSet::new();
        let mut written_members: BTreeSet<u32> = BTreeSet::new();
        // A STOP WRITES ITS CUT, each base with no check of its own to make:
        // the cut holds only bases current at its clock. One whose writing
        // would hold more than the room is left out: its record, built whole,
        // and with an overlay the folded copy or the materialised membership
        // it is built from.
        if let Some(cut) = cut.take() {
            let room = at_stop.as_ref().map_or(u64::MAX, |s| s.room);
            let mut left_out = cut.left_out;
            for (key, snap) in &cut.adj {
                let record = crate::adj_table_bytes(&snap.value) as u64;
                let holds = if snap.value.overlay.is_empty() { record } else { record.saturating_mul(2) };
                if holds > room {
                    counted!("graph.derived sidecar at a stop left out a base it had no room to write");
                    left_out += 1;
                    continue;
                }
                written_adj.insert(key.clone());
                let folded;
                let table: &AdjTable = if snap.value.overlay.is_empty() {
                    &snap.value
                } else {
                    folded = snap.value.folded();
                    &folded
                };
                if let Err(e) = w.add_adj(key, &table.index, &table.entries, table.sorted_by_peer) {
                    not_added(e);
                    abandoned();
                    w.abandon();
                    return Persist::Abandoned;
                }
            }
            for (token, snap) in &cut.members {
                let record = (snap.value.len() as u64).saturating_mul(8);
                let holds = if snap.value.has_overlay() { record.saturating_mul(2) } else { record };
                if holds > room {
                    counted!("graph.derived sidecar at a stop left out a base it had no room to write");
                    left_out += 1;
                    continue;
                }
                written_members.insert(*token);
                let ids = snap.value.to_arc_vec();
                let added = if *token == u32::MAX { w.add_every_node(&ids) } else { w.add_members(*token, &ids) };
                if let Err(e) = added {
                    not_added(e);
                    abandoned();
                    w.abandon();
                    return Persist::Abandoned;
                }
            }
            if let Some(stop) = at_stop.as_mut() {
                stop.left_out = left_out;
                stop.written = written_adj.len() + written_members.len();
            }
        }
        for (key, slot) in self.adj_tables.load().iter().filter(|_| at_stop.is_none()) {
            let Some(snap) = slot.load() else {
                continue; // nothing published: not this pass's business
            };
            written_adj.insert(key.clone());
            let (tag, types) = key;
            let tokens = if types.is_empty() {
                None
            } else {
                Some(types.clone())
            };
            let _ = tag;
            if !crate::adj_current(&snap, self.adjacency_epoch(&tokens)) {
                counted!("graph.derived sidecar deferred: a base is stale");
                abandoned();
                w.abandon();
                return Persist::Abandoned;
            }
            // The overlay must be FOLDED IN, not dropped — see the doc above.
            let folded;
            let table: &AdjTable = if snap.value.overlay.is_empty() {
                &snap.value
            } else {
                folded = snap.value.folded();
                &folded
            };
            if let Err(e) = w.add_adj(key, &table.index, &table.entries, table.sorted_by_peer) {
                not_added(e);
                abandoned();
                w.abandon();
                return Persist::Abandoned;
            }
        }
        for (token, slot) in self.members_cache.load().iter().filter(|_| at_stop.is_none()) {
            let Some(snap) = slot.load() else {
                continue;
            };
            if snap.at < self.label_epoch(*token) {
                counted!("graph.derived sidecar deferred: a base is stale");
                abandoned();
                w.abandon();
                return Persist::Abandoned;
            }
            written_members.insert(*token);
            let ids = snap.value.to_arc_vec();
            // The membership of every node MARKED, as this build builds it
            // only from the graph's node records — or adopts it only so
            // marked — and never from a compaction's emission (ledger
            // L-2009): the next start tells it from an earlier build's, which
            // it leaves out (`derived_sidecar::KIND_EVERY_NODE`).
            let added = if *token == u32::MAX { w.add_every_node(&ids) } else { w.add_members(*token, &ids) };
            if let Err(e) = added {
                not_added(e);
                abandoned();
                w.abandon();
                return Persist::Abandoned;
            }
        }
        let (carried_adj, carried_members) =
            match self.carry_let_go_bases(dir, &mut w, &written_adj, &written_members) {
                Ok(carried) => carried,
                Err(e) => {
                    not_added(e);
                    abandoned();
                    w.abandon();
                    return Persist::Abandoned;
                }
            };
        if w.len() == 0 {
            // Nothing published when it came to write: no byte was written.
            abandoned();
            w.abandon();
            return Persist::Declined;
        }
        // The sealed-set id LAST, after the bases were read: if a spill landed
        // in between, the id names a set the bases do not describe, and the
        // vintage check at boot would accept a file it should refuse. Read in
        // this order, a spill in between produces an id that matches nothing
        // and the sidecar is refused — the safe direction.
        let (sealed_id, named) = {
            let (lo, hi) = self.key_span();
            self.store.sealed_set_parts_within(&lo, hi.as_deref())
        };
        // The set's segments, the last record, so that a later start can adopt
        // the file over what follows it (ledger L-2208). Before the checks
        // below, which must follow every byte the file holds.
        if let Err(e) = w.add_segments(&named) {
            not_added(e);
            abandoned();
            w.abandon();
            return Persist::Abandoned;
        }
        // WHAT AN ADOPTION OF THE FILE OVER A SET ITS GRAPH HAS LEFT RELIES
        // ON (ledger L-2208): the bases hold every row of the graph's in the
        // segments `named` records, since that catch-up reads again only what
        // is above the stamp outside them. Here no named segment holds a row
        // of the graph's above the stamp at all: each base is current for its
        // own epoch (the loops above), no commit of the graph's was publishing
        // at `own_before` nor began since (this check, with the commit
        // publishing until its change-log entries are recorded,
        // `Graph::cache_vintage`), and the stamp is the newest commit of the
        // graph's rows, which a segment sealed above it refuses
        // (`Graph::sealed_above`, below).
        if own_before.is_some_and(|own| self.cache_vintage() != Some(own)) {
            // A write of THIS graph landed while we serialised. The bases may
            // not hold it, so the stamp we would write is a claim we cannot
            // make (a stop's cut holds none: see `StopCut`). Another graph's write moves the store's clock and nothing
            // the bases describe: it declined every persist of every other
            // tenant's when this was the clock (remediation plan NEW-5, from
            // M39).
            counted!("graph.derived sidecar deferred: a write of this graph landed mid-write");
            abandoned();
            w.abandon();
            return Persist::Abandoned;
        }
        if self.sealed_above(stamp) {
            // A seal after the stamp was read took rows of this graph's into
            // a segment with rows above the stamp: the next start would refuse
            // the file, and its vintage, recorded, would make every tick after
            // skip it. The next settled tick stamps above that segment.
            counted!("graph.derived sidecar deferred: a segment of this graph is newer than its bases");
            abandoned();
            w.abandon();
            return Persist::Abandoned;
        }
        // A stop's file holds the bases it wrote, which a later persist that
        // finds more published than that writes again in full.
        let (n_adj, n_members) =
            if at_stop.is_some() { (written_adj.len(), written_members.len()) } else { (n_adj, n_members) };
        match w.finish(stamp, sealed_id) {
            Ok(()) => {
                // Keyed on what was COUNTED, not on `w.len()`: a base published
                // between the count and the write is one the next tick should
                // find "more than the file holds" and write. The bases carried
                // are the file's too: a tick that finds only the published
                // ones keeps it, as one that finds fewer than it holds.
                self.note_persisted(
                    sealed_id,
                    stamp,
                    n_adj + carried_adj,
                    n_members + carried_members,
                    now_secs,
                );
                Persist::Written
            }
            Err(_) => {
                counted!("graph.derived sidecar write failed");
                abandoned();
                Persist::Abandoned
            }
        }
    }

    /// The span of this graph's keys: every key of its realm and namespace,
    /// which lead every key it writes (`KeyPrefix` encodes realm, then
    /// namespace, first). `None` above: the last namespace of the last realm.
    pub(crate) fn key_span(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let at = (u64::from(self.realm().0) << 32) | u64::from(self.namespace().0);
        (at.to_be_bytes().to_vec(), at.checked_add(1).map(|n| n.to_be_bytes().to_vec()))
    }

    /// The vintage this graph's derived sidecar is written at and adopted
    /// against: the identity of the sealed segments that may hold its keys
    /// (`Store::sealed_set_id_within`), which another tenant's seal or
    /// compaction does not move, and which a restart leaves as it was
    /// (remediation plan NEW-5, from M39). The whole store's set refused, and
    /// rewrote, a tenant's sidecar for every other tenant's writes. A server
    /// waits for it to hold still across a tick before it persists.
    pub fn derived_set_id(&self) -> u64 {
        let (lo, hi) = self.key_span();
        self.store.sealed_set_id_within(&lo, hi.as_deref())
    }

    /// [`Graph::derived_set_id`] over the segment files the store's open
    /// found in its directory, leaving out what this process sealed since
    /// (`Store::sealed_set_id_within_at_open`): the vintage a sidecar written
    /// before an unclean stop names, at the start that sealed what it
    /// replayed (ledger L-1973). `None` once a compaction of this process has
    /// published, which merged those files away or may have.
    pub(crate) fn derived_set_id_at_open(&self) -> Option<u64> {
        let (lo, hi) = self.key_span();
        self.store.sealed_set_id_within_at_open(&lo, hi.as_deref())
    }

    /// [`Graph::derived_set_id_at_open`] as the set stood before the full
    /// compaction whose output the store's open found beside its inputs, and
    /// took in their place (`Store::sealed_set_id_within_before_a_full_output`):
    /// the vintage a sidecar written before a stop between that compaction's
    /// rename and its swap names (ledger L-1951). `None` when the open found
    /// no such output, and once a compaction of this process has published.
    fn derived_set_id_before_a_full_output(&self) -> Option<u64> {
        let (lo, hi) = self.key_span();
        self.store.sealed_set_id_within_before_a_full_output(&lo, hi.as_deref())
    }

    /// Whether a sealed segment holding this graph's keys carries a commit
    /// above `stamp` (`Store::sealed_newest_within`): a derived sidecar
    /// stamped there is one the next start refuses.
    fn sealed_above(&self, stamp: u64) -> bool {
        let (lo, hi) = self.key_span();
        self.store
            .sealed_newest_within(&lo, hi.as_deref())
            .is_some_and(|ts| ts > stamp)
    }

    /// What this graph's derived sidecar's table of contents is checked with:
    /// a MAC under the graph's own key in a store sealed at rest (remediation
    /// plan NEW-5), so that a writer who can change the directory but holds
    /// no key cannot make a file the graph adopts; an unkeyed hash in a
    /// store that does not seal, which holds no key.
    fn derived_sidecar_key(&self) -> Result<crate::derived_sidecar::TocKey, engram_store::AtRestError> {
        match self.store.at_rest() {
            None => Ok(crate::derived_sidecar::TocKey::Unkeyed),
            Some(ar) => ar
                .structure_mac(self.realm(), self.namespace())
                .map(crate::derived_sidecar::TocKey::Keyed),
        }
    }

    /// Record that a sidecar describing `sealed_id`, stamped `stamp` and
    /// holding `n_adj` adjacency tables and `n_members` memberships was
    /// written, or adopted, at `now_secs` — what the skip, the growth
    /// interval and the fewer-bases guard are measured against, and the file
    /// the next persist carries let-go bases from (ledger L-2064).
    fn note_persisted(&self, sealed_id: u64, stamp: u64, n_adj: usize, n_members: usize, now_secs: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        // A file written, or adopted at a start, ends a running write's
        // pause (ledger L-2618).
        self.derived_write_pause_secs.store(0, Relaxed);
        self.derived_write_paused_until.store(0, Relaxed);
        self.persisted_vintage
            .store(derived_vintage(sealed_id, n_adj, n_members), Relaxed);
        self.persisted_sealed_id.store(sealed_id, Relaxed);
        self.persisted_stamp.store(stamp, Relaxed);
        self.persisted_at_secs.store(now_secs, Relaxed);
        self.persisted_bases.store(pack_bases(n_adj, n_members), Relaxed);
    }

    /// WHAT THE RECLAIM LET GO OF STAYS IN THE FILE (ledger L-2064). Carry
    /// into `w` every record of the file this graph last wrote or adopted
    /// whose base is not among those written above it (`written_adj`,
    /// `written_members`) and has had nothing written to it since that
    /// file's stamp: its epoch, the newest commit of a change to what it
    /// covers, is at or below the stamp. Such a record is that base as it
    /// stands now, at any stamp from the old file's on, so it serves the
    /// file being written as it served the old one, and the next start
    /// adopts it.
    ///
    /// The server's memory reclaim lets go of adjacency tables and label
    /// memberships under pressure, and a reader builds one again only when
    /// it needs it. A persist once the graph's sealed set had moved wrote
    /// what was still published, and every later start adopted that subset:
    /// on a loaded server, 693 structures fell to 640 for good, 414 adjacency tables
    /// to 366, and the warm took three times as long. A base written to since
    /// is not carried — its record is short of the change — and is built on
    /// first use, as before. Nothing is carried from a file this graph
    /// neither wrote nor adopted, nor from one replaced since, which the
    /// file's sealed set and stamp tell.
    ///
    /// Read and written a record at a time, through the reader's one buffer,
    /// and never decoded: a carried table costs its bytes on disk, not its
    /// structure in memory. How many adjacency tables and memberships it
    /// carried; an error is the writer's, which abandons the file.
    fn carry_let_go_bases(
        &self,
        dir: &std::path::Path,
        w: &mut crate::derived_sidecar::SidecarWriter,
        written_adj: &BTreeSet<(u8, Vec<u32>)>,
        written_members: &BTreeSet<u32>,
    ) -> std::io::Result<(usize, usize)> {
        use std::sync::atomic::Ordering::Relaxed;
        if self.persisted_vintage.load(Relaxed) == 0 {
            return Ok((0, 0));
        }
        let (sealed_id, stamp) = (self.persisted_sealed_id.load(Relaxed), self.persisted_stamp.load(Relaxed));
        let Ok(key) = self.derived_sidecar_key() else {
            return Ok((0, 0));
        };
        let Some(mut reader) = crate::derived_sidecar::SidecarReader::open_to_carry(
            dir,
            &self.index_prefix_bytes(),
            sealed_id,
            stamp,
            &key,
        ) else {
            return Ok((0, 0));
        };
        let (mut adj, mut members) = (0usize, 0usize);
        for i in 0..reader.len() {
            // A record that does not verify ends the carry: what follows it
            // is built on first use, as at an adoption.
            let Some((kind, base, body)) = reader.read_raw(i) else {
                break;
            };
            let carried = match &base {
                crate::derived_sidecar::RecordBase::Adj(key) => {
                    let tokens = if key.1.is_empty() { None } else { Some(key.1.clone()) };
                    !written_adj.contains(key) && self.adjacency_epoch(&tokens) <= stamp
                }
                crate::derived_sidecar::RecordBase::Members(token) => {
                    !written_members.contains(token) && self.label_epoch(*token) <= stamp
                }
                crate::derived_sidecar::RecordBase::EarlierEveryNode => false,
            };
            if !carried {
                continue;
            }
            w.add_raw(kind, body)?;
            match base {
                crate::derived_sidecar::RecordBase::Adj(_) => adj += 1,
                _ => members += 1,
            }
        }
        if adj + members > 0 {
            counted!("graph.derived sidecar bases carried: let go of, and unwritten since", (adj + members) as u64);
        }
        Ok((adj, members))
    }

    /// §5.4's load path: adopt every base a sidecar in `dir` still vouches
    /// for, and say how many were adopted.
    ///
    /// Called at open. Each adopted base is published at the sidecar's stamp,
    /// so a reader catches up from the change log for anything above it —
    /// exactly as it does for a table this process built itself. A sidecar that
    /// is absent, corrupt, or of a vintage the sealed set has moved past
    /// adopts NOTHING and every structure is built on first use, which is the
    /// behaviour before this item existed.
    ///
    /// The vintage is the graph's sealed set as it stands, or as the store's
    /// open found it in the directory, the segments sealed since being this
    /// process's own (ledger L-1973): a start after an unclean stop seals
    /// what it replayed from the log before it adopts. What the store holds
    /// of the graph's above the stamp in those segments and in the tail is
    /// recorded in the graph's change logs first, as each row's write would
    /// have recorded it, so the adopted bases are caught up over it. Or the
    /// set as it stood before a full compaction whose output the open found
    /// beside its inputs, which it took in their place: a stop between the
    /// compaction's rename and its swap (ledger L-1951). Once a compaction of
    /// this process has published, before the adoption or during it, the set
    /// the open found no longer stands, and a file named for it is refused by
    /// its vintage, as one named for no set standing is.
    ///
    /// A membership of every node short of a node the file's other bases
    /// name is not adopted, and is built on first use: one a label's
    /// membership in the file holds, or, when it is empty, one at either end
    /// of a relationship its adjacency holds. A compaction of an earlier
    /// build of this release persisted that membership empty.
    ///
    /// A sidecar refused as ahead of its store that could not be taken out of
    /// a later start's way adopts nothing here as well, logged and counted:
    /// only [`Graph::try_adopt_derived_sidecar`], which a server starts with,
    /// refuses for it.
    ///
    /// The store's clock now is taken for the clock it opened at, so this is
    /// for an adoption before anything has committed through the store since
    /// it opened. A start that commits first passes the clock it read at the
    /// open to [`Graph::try_adopt_derived_sidecar`].
    pub fn adopt_derived_sidecar(&self, dir: &std::path::Path) -> usize {
        self.adopt_derived_sidecar_observing(dir, &mut |_, _| {})
    }

    /// [`Graph::adopt_derived_sidecar`] for a start whose store has committed
    /// since it opened at `opened_at`, the store's clock read at its open
    /// before anything was written through it. A sidecar stamped above that
    /// clock is refused as ahead of its store however far the start's own
    /// commits have carried the clock since (ledger L-1955), unless this
    /// graph wrote the file itself since.
    ///
    /// Refused when such a sidecar could be neither removed nor renamed
    /// aside, or its directory not synced after: a start that served on would
    /// hand out the timestamps up to its stamp again, and a later start whose
    /// clock reached the stamp would adopt the file (ledger L-1913). The
    /// refusal names the file, and where it was left, for the operator. A
    /// server takes such a file, every graph's, out of the way before its
    /// start's first commit as well
    /// ([`set_aside_derived_sidecars_ahead_of_their_store`]): a start stopped
    /// before its adoption leaves its commits for the next.
    pub fn try_adopt_derived_sidecar(
        &self,
        dir: &std::path::Path,
        opened_at: u64,
    ) -> Result<usize, crate::derived_sidecar::RefusedSidecarKept> {
        self.adopt_derived_sidecar_reporting(dir, Some(opened_at), &mut |_, _| {})
    }

    /// `adopt_derived_sidecar`, calling `each(i, total)` after record `i` is
    /// adopted — the seam a test uses to act in the middle of an adoption.
    #[doc(hidden)]
    pub fn adopt_derived_sidecar_observing(
        &self,
        dir: &std::path::Path,
        each: &mut dyn FnMut(usize, usize),
    ) -> usize {
        self.adopt_derived_sidecar_reporting(dir, None, each).unwrap_or(0)
    }

    /// [`Graph::try_adopt_derived_sidecar`], calling `each(i, total)` after
    /// record `i` is adopted. `opened_at`: the clock the store opened at, or
    /// `None` for its clock now.
    fn adopt_derived_sidecar_reporting(
        &self,
        dir: &std::path::Path,
        opened_at: Option<u64>,
        each: &mut dyn FnMut(usize, usize),
    ) -> Result<usize, crate::derived_sidecar::RefusedSidecarKept> {
        if !self.persist_derived.get() {
            return Ok(0);
        }
        // NO PERSIST WHILE ADOPTING. The maintenance tick starts before the
        // server adopts, and adoption publishes one record at a time. A settled
        // tick in the middle of it counted the few bases published so far and
        // wrote them over the full file, and the growth interval then deferred
        // the fuller rewrite past the life of a short server. Measured on the
        // benchmark machine: an SF10 server whose cold adoption took 55 s left a file of
        // 1 structure where it had adopted 39, and the next start built the
        // other tables inside its first queries (16-40 s each). A tick that
        // fires now waits, and then finds the vintage noted below and skips.
        // Another graph's adoption or persist does not, nor one of this
        // graph's file in another directory.
        let lock = persist_lock(dir, &self.index_prefix_bytes());
        let _one_at_a_time = lock.lock().unwrap_or_else(|e| e.into_inner());
        // The refusal REASONS are reported, not merely counted.
        //
        // A sidecar that is silently declined looks exactly like one that was
        // never written: the server warms slowly and nothing says why. That
        // cost a pod run to diagnose — the file was present, correct and
        // refused, and the only evidence was a warm time that had not improved.
        // An operator cannot act on a counter they cannot see.
        debug_assert_eq!(
            derived_sidecar_prefix(self.realm(), self.namespace()),
            self.index_prefix_bytes(),
            "a start's first step looks for this graph's sidecar under another name"
        );
        let want = self.derived_set_id();
        // AND THE SET THE STORE'S OPEN FOUND (ledger L-1973). A start after an
        // unclean stop replays what the log alone held and seals it before it
        // adopts: the open seals it when a file an earlier build wrote moved
        // its clock (ledger L-1948), and a server's boot seals and spills the
        // replayed tail whatever the files. The graph's set then holds a
        // segment the file never named, and every structure was rebuilt. A
        // file named for the files the open found is adopted, and what was
        // sealed since is carried over below, row by row.
        //
        // ONLY WHILE THOSE FILES STAND. A compaction of this process merges
        // them away, a maintenance tick's full compaction among them — which
        // the two segments an unclean stop leaves can start before this
        // adoption, the tick running from before the boot adopts — and its
        // merge may purge a replayed delete with what it deleted. Read from
        // the files left, the set the open found was the empty set again, or
        // another subset, and a file named for it matched; the catch-up then
        // walked the merge's output, met nothing of the delete, and the bases
        // kept the deleted node. So the store answers no set the open found
        // once a compaction has published, and the set the file was taken for
        // is read again after the catch-up, below.
        let want_at_open = self.derived_set_id_at_open();
        // OR THE SET AS IT STOOD BEFORE A FULL COMPACTION THE OPEN FOUND
        // UNSWAPPED (ledger L-1951). A stop between a full compaction's
        // rename of its output and its swap leaves the output beside its
        // inputs, and the open takes it for them; a file the checkpoint before
        // that stop wrote names the inputs. The output holds what they held,
        // so the file is adopted as one named for the files the open found:
        // the output held to its stamp, and what was sealed since walked.
        let want_before_full = self.derived_set_id_before_a_full_output();
        let key = match self.derived_sidecar_key() {
            Ok(k) => k,
            Err(e) => {
                // A sealed store's file is checked under the graph's key, and
                // without it nothing in the file can be believed.
                counted!("graph.derived sidecar refused: unreadable");
                engram_observe::log_warn!(
                    "[engram-graph] derived sidecar not read: the graph's key, which checks it, is \
                     unavailable ({e}). The structures are rebuilt."
                );
                return Ok(0);
            }
        };
        // OR AN OLDER SET THE GRAPH'S STILL STANDS ON (ledger L-2208): every
        // segment the file names stands, as itself or inside a young merge's
        // output, and what the graph's set holds besides was sealed or merged
        // after the file; its rows above the stamp are recorded below, as the
        // segments sealed since the open are. A full compaction since replaced
        // the base it names, and refuses it, unless it was given nothing above
        // the file's stamp (`older_set_stands`, ledger L-2257).
        let (lo, hi) = self.key_span();
        let standing = self.store.segments_within(&lo, hi.as_deref());
        let older = |named: &[(u64, u64)], stamp: u64| older_set_stands(named, &standing, stamp);
        let mut reader = match crate::derived_sidecar::SidecarReader::open_reporting_or_older(
            dir,
            &self.index_prefix_bytes(),
            &[want, want_at_open.unwrap_or(want), want_before_full.unwrap_or(want)],
            &key,
            &older,
        ) {
            Ok(r) => r,
            // Absent is the ordinary first start; the vintage refusal reports
            // itself inside `open_reporting`. Everything else is a file that
            // is PRESENT and unusable — said out loud, because the v1→v2
            // transition on the bench deployment refused the old file without
            // a word and the only evidence was a 74 s warm.
            Err(crate::derived_sidecar::SidecarRefusal::Absent)
            | Err(crate::derived_sidecar::SidecarRefusal::Vintage { .. }) => return Ok(0),
            Err(crate::derived_sidecar::SidecarRefusal::Unreadable(why)) => {
                counted!("graph.derived sidecar refused: unreadable");
                engram_observe::log_warn!(
                    "[engram-graph] derived sidecar REFUSED: present but unreadable ({why}) — an \
                     older version, a file this writer did not finish, one written for another \
                     graph, or one written without the graph's key. The structures are rebuilt, \
                     and the next quiescent tick writes a current one."
                );
                return Ok(0);
            }
        };
        // Named for the set the open found, and not for the one standing: the
        // segments sealed since are this process's, and walked below.
        let file_set = reader.sealed_id();
        // The segments of the older set it was taken for, by seal sequence.
        let older_named: Option<BTreeSet<u64>> = reader.named().map(|n| n.iter().map(|&(seq, _)| seq).collect());
        let older_newest = reader.named().and_then(|n| n.iter().map(|&(_, ts)| ts).max());
        let sealed_since_open = file_set != want && older_named.is_none();
        // NOTHING IN THE STORE MAY BE NEWER THAN THE BASE UNLESS IT IS CARRIED.
        //
        // In a running process a base older than the clock is fine: the change
        // log carries the difference and the reader catches up. At OPEN the
        // change log holds nothing this process did not write — it is an
        // in-memory structure — so a base below the clock is brought current
        // only over what is recorded in it, and a reader would treat a table
        // short of the newest rows as current for its epoch. That is the
        // silent subset answer.
        //
        // The sealed-set vintage does not cover this on its own: a WAL replay
        // can reconstruct the same sealed set AND a non-empty tail above it.
        // So what of this graph's is above the sidecar's stamp in the tail,
        // and in the segments sealed since the open when the file names the
        // set the open found, is recorded in its change logs before a base is
        // published (`Graph::note_rows_above`), as each row's write would have
        // recorded it.
        //
        // Anything OF THIS GRAPH'S. Another tenant's rows move the store's
        // clock and nothing the bases describe: a store whose clock another
        // tenant's writes moved past the stamp refused every other tenant's
        // sidecar when the clock was the test (remediation plan NEW-5, from
        // M39).
        //
        // The segments the file names are not walked: they are the corpus,
        // and a walk of them is the rebuild this file saves. Naming them does
        // not say they held nothing above the stamp: a compaction emits at the
        // stamp of what it merged, and a segment of this graph's rows sealed
        // while it merged is carried into the set the file is named by.
        // Adopted with nothing recorded for it, that file was short of the
        // carried rows. So the segments the file names that hold the graph's
        // keys are held to the stamp, by each one's greatest commit timestamp
        // — recorded in its footer, so the same after a restart — and one
        // above it refuses the file.
        let now = self.store.now_ts();
        // NOR MAY THE STORE BE BEHIND THE STAMP (ledger L-1865). A persist
        // stamps its bases at the newest commit of its graph's rows and
        // segments, made durable first, and a compaction at the newest commit
        // its merge was given, which its segment's footer names (ledger
        // L-1913): a restart's clock reaches either. So a store that reopened
        // below the stamp lost commits after the file was written — the bases
        // may hold their rows — or never held what the file describes. A file
        // an earlier build's compaction stamped at a commit its merge purged,
        // which that build's segment did not record, is not behind: the
        // store's open put its clock past every commit such a merge could
        // have purged (ledger L-1948). And
        // bases adopted above the clock would miss every commit this process
        // stamps at or below theirs, which a reader never catches up: it
        // reads the change log only above a base's stamp.
        //
        // Judged by the clock the store OPENED at (ledger L-1955), not the
        // clock now. A server commits before it adopts: each graph's opening
        // keys its constraint markers and mints its column tokens, and the
        // boot upgrades the default graph's constraints and finishes their
        // builds, another graph's opening running beside it. Those commits
        // take the very timestamps between the clock the store opened at and
        // the stamp, and once they reached it the file was adopted, nothing
        // of the graph's being above the stamp, and served what only the
        // lost commits or the other history put in it. A file this graph
        // wrote since is this process's own, stamped at this process's
        // commits, and is judged by the clock now: a write notes its file's
        // vintage, as an adoption does, and nothing else notes one.
        let own = self
            .persisted_vintage
            .load(std::sync::atomic::Ordering::Relaxed)
            != 0;
        let clock = clock_a_stamp_is_judged_by(opened_at, own, now);
        if clock < reader.stamp() {
            let stamp = reader.stamp();
            // And TAKEN OUT OF THE WAY (`refuse_ahead_of_its_store`), however
            // much this start has committed before it adopts, the clock it is
            // judged by being the one its store opened at. A server's start
            // took such a file out of the way before its first commit
            // (`set_aside_derived_sidecars_ahead_of_their_store`); one put in
            // place since, or found by an adoption with no such step, goes
            // here. Closed first: an open file is one Windows will not remove.
            drop(reader);
            let path = crate::derived_sidecar::sidecar_path(dir, &self.index_prefix_bytes());
            refuse_ahead_of_its_store(path, stamp, clock)?;
            return Ok(0);
        }
        if now > reader.stamp() {
            // The segments of the set the file is named for: as it stands, as
            // the open found it, or as it stood before a full compaction the
            // open found unswapped — the inputs it superseded, which held the
            // graph's rows the output holds now, and not the output, which
            // holds every tenant's it merged (ledger L-2030).
            let named = if older_named.is_some() {
                older_newest
            } else if !sealed_since_open {
                self.store.sealed_newest_within(&lo, hi.as_deref())
            } else if want_at_open == Some(file_set) {
                self.store.sealed_newest_within_at_open(&lo, hi.as_deref())
            } else {
                self.store
                    .sealed_newest_within_before_a_full_output(&lo, hi.as_deref())
                    .unwrap_or_else(|| self.store.sealed_newest_within_at_open(&lo, hi.as_deref()))
            };
            if let Some(newest) = named.filter(|&ts| ts > reader.stamp()) {
                counted!("graph.derived sidecar refused: store is newer");
                engram_observe::log_warn!(
                    "[engram-graph] derived sidecar REFUSED: a segment it names holds rows of this \
                     graph's above its stamp {} (as new as {newest}; the store's clock is {now}). \
                     Its bases cover their segments up to the stamp and nothing above it — so the \
                     structures are rebuilt.",
                    reader.stamp()
                );
                return Ok(0);
            }
            #[cfg(test)]
            if let Some(f) = tests::BEFORE_THE_CATCH_UP.with(|s| s.borrow_mut().take()) {
                f();
            }
            // What is above the stamp in the tail and in the segments sealed
            // since the open, recorded before a base is published: a reader
            // that loads one finds it behind its epoch and catches it up.
            let walked = match &older_named {
                Some(named) => engram_store::Walked::AllBut(named, OLDER_SET_CATCH_UP_KEYS_MAX),
                None if sealed_since_open => engram_store::Walked::SinceOpen,
                None => engram_store::Walked::TailAlone,
            };
            let Some(carried) = self.note_rows_above(reader.stamp(), walked) else {
                if older_named.is_some() {
                    counted!("graph.derived sidecar of an older set refused: more followed it than a catch-up holds");
                    engram_observe::log_warn!(
                        "[engram-graph] derived sidecar REFUSED: it describes an older sealed set, \
                         {file_set:#018x}, whose segments stand, and more of this graph's rows were \
                         written after its stamp {} than a catch-up holds ({OLDER_SET_CATCH_UP_KEYS_MAX} \
                         keys of one kind) — the structures are rebuilt.",
                        reader.stamp()
                    );
                    return Ok(0);
                }
                counted!("graph.derived sidecar refused: vintage");
                engram_observe::log_warn!(
                    "[engram-graph] derived sidecar REFUSED: it describes the segment files this \
                     store's open found, sealed set {file_set:#018x}, and a compaction has merged \
                     them since, which may have purged a replayed delete with what it deleted, so \
                     nothing says what of this graph's is above its stamp {} — the structures are \
                     rebuilt.",
                    reader.stamp()
                );
                return Ok(0);
            };
            if carried > 0 {
                counted!("graph.derived sidecar rows carried at adoption", carried as u64);
                sometimes!("graph.derived sidecar adoption carried rows above its stamp", true);
            }
        }
        // AND THE SET THE FILE WAS TAKEN FOR STILL STANDS, read again now that
        // what is above the stamp is recorded. Each walk refuses a set holding
        // a compaction's output, but a set read before the walks can still be
        // gone: the graph's set as it stands moves when a seal takes rows of
        // its from the tail after the segments were held to the stamp, which
        // the tail's walk then never met, and the set the open found stops
        // standing at a compaction's swap. Both only ever move on, so a set
        // that stands now stood through every walk.
        let stands = if let Some(named) = reader.named() {
            older_set_stands(named, &self.store.segments_within(&lo, hi.as_deref()), reader.stamp()).then_some(file_set)
        } else if !sealed_since_open {
            Some(self.derived_set_id())
        } else if want_at_open == Some(file_set) {
            self.derived_set_id_at_open()
        } else {
            self.derived_set_id_before_a_full_output()
        };
        if stands != Some(file_set) {
            counted!("graph.derived sidecar refused: vintage");
            engram_observe::log_warn!(
                "[engram-graph] derived sidecar REFUSED: the sealed set it describes, \
                 {file_set:#018x}, moved while it was adopted (a seal or a compaction landed \
                 beside the adoption) — the structures are rebuilt."
            );
            return Ok(0);
        }
        if let Some(named) = reader.named() {
            counted!("graph.derived sidecar of an older set adopted, caught up over what followed it");
            engram_observe::log_line!(
                "[engram-graph] derived sidecar of an older sealed set, {file_set:#018x}, adopted: \
                 its {} segment(s) stand, and the bases are caught up over what was sealed or merged \
                 since it was written",
                named.len()
            );
        }
        // FENCED, for the same reason a build's stamp is: a writer registered
        // below this stamp is still in flight, and its rows are not in the
        // sidecar. `fenced` can only lower, so the published claim stays true.
        let at = self.fenced(reader.stamp());
        // ONE RECORD AT A TIME: read, verify, publish, drop. The file's other
        // records are on disk, not in memory — the whole point of v2, after
        // the dense v1 file OOM-killed a 12Gi pod at this exact step.
        let mut adopted = 0usize;
        let (mut adopted_adj, mut adopted_members) = (0usize, 0usize);
        let mut whole = true; // every record read; false after a refused one
        let mut held = 0usize; // bytes the adopted tables hold, for the log line
        // THE MEMBERSHIP OF EVERY NODE WAITS FOR THE REST OF THE FILE. A paged
        // compaction of an earlier build of this release emitted it EMPTY —
        // its merge reads label rows, not node records — published it over
        // the one its process served, and persisted it beside each label's
        // (and a later persist, caught up since, with only the nodes created
        // after). Those files are of this format, so this build reads them,
        // and adopted, one answered an unlabelled `MATCH (n)` with no node.
        // (0.2.1's and the candidate's compactions did the same, in formats
        // refused whole.)
        // So it is published only when this build wrote it, marked as built
        // from the graph's node records (ledger L-2009): an earlier build's,
        // short or whole, cannot be told apart, and one short only of nodes
        // that no label's membership in the file holds — unlabelled ones —
        // passed every check below. It is left out, and built on first use.
        // A marked one is held to those checks all the same: it holds every
        // node a label's membership in the file holds and, if empty, the
        // file's adjacency holds no relationship, whose ends are nodes too;
        // otherwise it is built on first use.
        let mut every_node: Option<Vec<u64>> = None;
        let mut labelled: Vec<std::sync::Arc<Vec<u64>>> = Vec::new();
        let mut a_relationship = false;
        let total = reader.len();
        for i in 0..total {
            match reader.read_record(i) {
                Some(crate::derived_sidecar::Record::Adj {
                    key,
                    index,
                    entries,
                    sorted,
                }) => {
                    a_relationship |= !entries.is_empty();
                    let slot: std::sync::Arc<Slot<AdjTable>> =
                        slot_in(&self.adj_tables, &key, ADJ_TABLE_CACHE_MAX);
                    let table = AdjTable {
                        index: std::sync::Arc::new(index),
                        entries: std::sync::Arc::new(entries),
                        overlay: BTreeMap::new(),
                        sorted_by_peer: sorted,
                        base_lent: false,
                        partial: false,
                    };
                    let bytes = table.index.bytes()
                        + table.entries.len() * std::mem::size_of::<crate::SlimAdj>();
                    // A table over the entry budget is not adopted: it is
                    // what a build would decline, and adopting it handed a
                    // graph more than its budget for as long as it stayed
                    // open (remediation plan M40). Built on first use, or
                    // declined then.
                    if table.entries.len() > self.adj_table_max_entries.get() {
                        counted!("graph.adjacency tables not adopted: over the entry budget");
                        crate::counters::ADJ_TABLES_NOT_ADOPTED_OVER_BUDGET
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        // Said by the build that fills the slot, if one does
                        // (ledger L-2653).
                        if slot.peek().is_none() {
                            slot.note_emptied_by(crate::AdjEmptied::NotAdoptedOverBudget as u8);
                        }
                    } else if slot.publish_snapshot(std::sync::Arc::new(Snapshot {
                        at,
                        value: std::sync::Arc::new(table),
                    })) {
                        // A budget lowered between the check and the publish.
                        self.retire_adj_over_budget(&slot);
                        adopted += 1;
                        adopted_adj += 1;
                        held += bytes;
                        counted!("graph.adjacency tables adopted from disk");
                    }
                }
                Some(crate::derived_sidecar::Record::EveryNode { ids }) => every_node = Some(ids),
                // The set's segments, read at the open.
                Some(crate::derived_sidecar::Record::Segments) => {}
                // An earlier build's membership of every node: left out, and
                // the file's other records adopted. The file is recorded as
                // the one on disk all the same, so a start that adopts it by
                // the files its open found writes one for its own set
                // (`Graph::persist_derived_at_start`), and the settled tick
                // writes one with this membership once it is built.
                Some(crate::derived_sidecar::Record::Members { token: u32::MAX, ids }) => {
                    counted!("graph.membership of every node not adopted: an earlier build wrote it");
                    engram_observe::log_warn!(
                        "[engram-graph] derived sidecar's membership of every node NOT ADOPTED: an \
                         earlier build wrote it, holding {} node(s), and it cannot be told from one \
                         short of unlabelled nodes. It is rebuilt from the node records on first use, \
                         and a file written after it carries it marked.",
                        ids.len()
                    );
                }
                Some(crate::derived_sidecar::Record::Members { token, ids }) => {
                    let slot: std::sync::Arc<Slot<MembersView>> =
                        slot_in(&self.members_cache, &token, MEMBERS_CACHE_MAX);
                    held += ids.len() * 8;
                    let ids = std::sync::Arc::new(ids);
                    labelled.push(std::sync::Arc::clone(&ids));
                    if slot.publish(at, std::sync::Arc::new(MembersView::from_base(ids))) {
                        adopted += 1;
                        adopted_members += 1;
                        counted!("graph.membership snapshots adopted from disk");
                    }
                }
                None => {
                    // A corrupt or malformed record: what came before it was
                    // verified on its own and stays; this and the rest are
                    // built on first use. Said out loud, for the same reason
                    // the vintage refusal is.
                    counted!("graph.derived sidecar refused: record");
                    engram_observe::log_warn!(
                        "[engram-graph] derived sidecar record {i} of {total} REFUSED (corrupt or \
                         malformed); {adopted} adopted before it, the rest are rebuilt on first use."
                    );
                    whole = false;
                    break;
                }
            }
            each(i, total);
        }
        // Held to every label's read, so only a file read whole.
        if let Some(ids) = every_node.filter(|_| whole) {
            if (ids.is_empty() && a_relationship) || !labelled.iter().all(|members| holds_every(&ids, members)) {
                counted!("graph.membership of every node not adopted: short of a node its file names");
                engram_observe::log_warn!(
                    "[engram-graph] derived sidecar's membership of every node NOT ADOPTED: it holds \
                     {} node(s), and lacks one the file's label memberships or relationships name, \
                     though this build marked it as built from the node records: the file's \
                     writer was at fault. It is rebuilt on first use, and the next settled tick \
                     writes a file to replace this one.",
                    ids.len()
                );
                // Not recorded as the file on disk, so that tick writes one.
                whole = false;
            } else {
                let slot: std::sync::Arc<Slot<MembersView>> =
                    slot_in(&self.members_cache, &u32::MAX, MEMBERS_CACHE_MAX);
                held += ids.len() * 8;
                if slot.publish(at, std::sync::Arc::new(MembersView::from_base(std::sync::Arc::new(ids)))) {
                    adopted += 1;
                    adopted_members += 1;
                    counted!("graph.membership snapshots adopted from disk");
                }
            }
        }
        // THE FILE ON DISK IS WHAT WAS JUST ADOPTED, so it is recorded as this
        // process's persisted vintage: the next tick skips unless more has been
        // published since, where before it saw "never written" and rewrote the
        // same file. Counted as `persist_derived_now` counts, from what was
        // adopted; a base some other path published meanwhile makes the counts
        // differ and the fuller file is written, the harmless direction. A file
        // with a refused record is not recorded: the next tick replaces it.
        //
        // Under the set the FILE names, which is the one the open found where
        // segments were sealed since: the next settled tick finds the set
        // moved and writes a file for the one standing.
        if whole && adopted > 0 {
            self.note_persisted(
                file_set,
                reader.stamp(),
                adopted_adj,
                adopted_members,
                self.last_tick_secs
                    .load(std::sync::atomic::Ordering::Relaxed),
            );
        }
        if adopted > 0 {
            engram_observe::log_line!(
                "[engram-graph] adopted {adopted} derived structure(s) holding {} MB (sparse row \
                 directories + entries)",
                held / (1024 * 1024)
            );
        }
        Ok(adopted)
    }
}

/// A start's first step for the derived sidecar of the graph `(realm, ns)` in
/// `dir`, taken before the start commits anything through its store, whose
/// clock is `opened_at` (ledger L-1955): a file stamped above that clock is
/// refused as ahead of its store and taken out of every later start's way,
/// as [`Graph::try_adopt_derived_sidecar`] takes one. Refused, naming the
/// file and where it was left, when it can be neither removed nor renamed
/// aside, or not durably. Whether a file was refused.
///
/// # Before the start's first commit
///
/// A server commits before it adopts: each graph's opening keys its
/// constraint markers and mints its column tokens, the start's pass keys
/// every other graph's beside it, and the boot upgrades the default graph's
/// constraints and finishes their builds. The adoption judges a file by the
/// clock the store opened at, so those commits do not carry it to the stamp.
/// But a start stopped between them and its adoption — killed during a long
/// build, or refused — leaves them for the next start to replay: that store
/// opens with its clock at or past the stamp, another tenant's replayed rows
/// leave the graph's sealed set as the file names it, and with nothing of the
/// graph's above the stamp, judged by that clock the file is not ahead of its
/// store. Adopted, it served what only the lost commits or another history
/// put in it. Taken out of the way here, nothing is committed yet.
///
/// # On the footer's stamp, unchecked
///
/// The graph's key, which checks the file, may not be had this early, and is
/// not needed: a file refused here costs a rebuild, and one whose stamp was
/// changed to keep it is refused at its adoption by the check, which covers
/// the stamp. A file whose footer this reader cannot place — absent, short,
/// of another format — is left to the adoption, which refuses it.
pub fn set_aside_derived_sidecar_ahead_of_its_store(
    dir: &std::path::Path,
    realm: engram_key::Realm,
    ns: engram_key::Namespace,
    opened_at: u64,
) -> Result<bool, crate::derived_sidecar::RefusedSidecarKept> {
    let prefix = derived_sidecar_prefix(realm, ns);
    // The graph's sidecar lock, as every writer and adopter of the file
    // holds it: a graph of this coordinate already open in this process
    // persists or adopts before or after this, never through it. The lock of
    // the file in `dir` alone: another database's file of the same
    // coordinate, in its own directory, is not held.
    let lock = persist_lock(dir, &prefix);
    let _one_at_a_time = lock.lock().unwrap_or_else(|e| e.into_inner());
    let path = crate::derived_sidecar::sidecar_path(dir, &prefix);
    match crate::derived_sidecar::footer_stamp(&path) {
        Some(stamp) if stamp > opened_at => refuse_ahead_of_its_store(path, stamp, opened_at).map(|()| true),
        _ => Ok(false),
    }
}

/// [`set_aside_derived_sidecar_ahead_of_its_store`] for every graph whose
/// derived sidecar is in `dir`, in coordinate order: a start's first step,
/// taken before it commits anything through its store, whose clock is
/// `opened_at`. How many files were refused as ahead of their store; refused,
/// as that step is, naming the first that could be neither removed nor
/// renamed aside, or not durably.
///
/// # Every graph's, not the default graph's alone (ledger L-1961)
///
/// A start adopts its default graph's sidecar, and a library may make another
/// graph its default at its next open of the same directory. Another graph's
/// file ahead of its store, left in place by a start that judged only its
/// default graph's, met that start's commits, and every later start's, which
/// carried the store's clock past its stamp: the first start to make that
/// graph its default found the file not ahead of its store, nothing of the
/// graph's above its stamp and the sealed set it names, and adopted it,
/// serving what only lost commits or another history put in it. So every
/// graph's file is judged before the first commit, its coordinate read from
/// its name. A file is read only as far as its footer's stamp, so the step
/// costs one small read for each graph with a sidecar.
///
/// # A directory it cannot list refuses the start (ledger L-2048)
///
/// A listing that fails, or an entry of it that cannot be read, is refused
/// by name (`SidecarLeft::Unjudged`), and the start does not serve: no file
/// in the directory was held to the clock. Skipped, as it was, such a file
/// was left to its graph's adoption, and a server's start adopts its default
/// graph's alone: another graph's file ahead of its store met the start's
/// commits unjudged, which is what this step exists to prevent. A directory
/// that is not there holds no file, and refuses nothing.
pub fn set_aside_derived_sidecars_ahead_of_their_store(
    dir: &std::path::Path,
    opened_at: u64,
) -> Result<usize, crate::derived_sidecar::RefusedSidecarKept> {
    let unjudged = |error: std::io::Error| crate::derived_sidecar::RefusedSidecarKept {
        path: dir.to_path_buf(),
        stamp: 0,
        clock: opened_at,
        left: crate::derived_sidecar::SidecarLeft::Unjudged,
        error,
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            counted!("graph.derived sidecars not judged at a start: their directory could not be listed");
            return Err(unjudged(e));
        }
    };
    let mut graphs: BTreeSet<(engram_key::Realm, engram_key::Namespace)> = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            counted!("graph.derived sidecars not judged at a start: their directory could not be listed");
            unjudged(e)
        })?;
        if let Some(coordinate) = derived_sidecar_coordinate(&entry.file_name()) {
            graphs.insert(coordinate);
        }
    }
    let mut refused = 0;
    for (realm, ns) in graphs {
        if set_aside_derived_sidecar_ahead_of_its_store(dir, realm, ns, opened_at)? {
            refused += 1;
        }
    }
    Ok(refused)
}

/// The coordinate of the graph whose derived sidecar is named `name`
/// (`derived_sidecar::sidecar_path`): `derived-`, the graph's index prefix in
/// hex, realm then namespace leading it, and `.dsc`. `None` for every other
/// name, a refused file renamed aside among them.
fn derived_sidecar_coordinate(name: &std::ffi::OsStr) -> Option<(engram_key::Realm, engram_key::Namespace)> {
    let name = name.to_str()?;
    let hex = name.strip_prefix("derived-")?.strip_suffix(".dsc")?;
    let half = |s: Option<&str>| s.and_then(|s| u32::from_str_radix(s, 16).ok());
    let (realm, ns) = (engram_key::Realm(half(hex.get(..8))?), engram_key::Namespace(half(hex.get(8..16))?));
    // The whole name that graph's sidecar has, and no other: a file named for
    // another kind or partition under its coordinate is no start's to read.
    let own = crate::derived_sidecar::sidecar_path(std::path::Path::new(""), &derived_sidecar_prefix(realm, ns));
    (own.as_os_str() == std::ffi::OsStr::new(name)).then_some((realm, ns))
}

/// The key prefix the derived sidecar of the graph `(realm, ns)` is named
/// and checked by: the graph's index rows' (`Graph::index_prefix_bytes`).
fn derived_sidecar_prefix(realm: engram_key::Realm, ns: engram_key::Namespace) -> Vec<u8> {
    let mut out = Vec::with_capacity(engram_key::PREFIX_LEN);
    engram_key::KeyPrefix {
        realm,
        namespace: ns,
        kind: engram_key::Kind::INDEX_ENTRY,
        partition: engram_key::Partition(0),
    }
    .encode_into(&mut out);
    out
}

/// Refuse the derived sidecar at `path`, stamped `stamp`, as ahead of its
/// store, whose clock `clock` is below the stamp, and take it out of every
/// later start's way: removed, or renamed aside when the disk will not remove
/// it, its directory synced (`derived_sidecar::set_aside`). Counted and
/// logged. An error, naming the file and where it was left, when it could be
/// neither, or not durably: the start that refused it does not serve.
///
/// # Why it goes (ledger L-1913)
///
/// The start that refuses it hands out the very timestamps between the
/// clock its store opened at and the stamp. Its commits at them, durable and
/// not yet sealed at a stop, are replayed into the next start's tail, whose
/// clock then reaches the stamp, with the sealed set the file names and
/// nothing of the graph's above the stamp; another tenant's commits carry the
/// clock past it as surely. Adopted then, the file answers with what the lost
/// commits or the other history put in it, and without what was written at
/// the reused timestamps. A file the disk will not remove is renamed aside,
/// where no start reads it, and a start that can do neither does not serve:
/// it would hand out the timestamps up to the stamp again.
fn refuse_ahead_of_its_store(
    path: std::path::PathBuf,
    stamp: u64,
    clock: u64,
) -> Result<(), crate::derived_sidecar::RefusedSidecarKept> {
    counted!("graph.derived sidecar refused: the store is behind its stamp");
    // What the refusal means. A file is stamped where a restart's clock
    // reaches, an earlier build's compaction's included.
    let why = "commits it describes were lost, or it was written for another history of this directory";
    match crate::derived_sidecar::set_aside(&path) {
        Ok(crate::derived_sidecar::SetAside::Removed) => engram_observe::log_warn!(
            "[engram-graph] derived sidecar REFUSED and removed: its stamp {stamp} is above the store's clock \
             {clock} — {why}. The structures are rebuilt."
        ),
        Ok(crate::derived_sidecar::SetAside::Renamed(to)) => engram_observe::log_warn!(
            "[engram-graph] derived sidecar REFUSED: its stamp {stamp} is above the store's clock {clock} — {why}. \
             The structures are rebuilt. The file could not be removed, and was renamed to {}, which no start \
             reads.",
            to.display()
        ),
        // FAIL CLOSED. The file is where every start looks, or a power loss
        // could put it back there, and this start would hand out the
        // timestamps up to its stamp again: a later start whose clock reached
        // the stamp adopted it. So this start does not serve; the refusal
        // says where the file is.
        Err(crate::derived_sidecar::NotSetAside { left, error }) => {
            counted!("graph.derived sidecar refused ahead of its store could not be set aside");
            let kept = crate::derived_sidecar::RefusedSidecarKept {
                path,
                stamp,
                clock,
                left,
                error,
            };
            engram_observe::log_error!(
                "[engram-graph] derived sidecar REFUSED, and this start does not serve: {kept}. Its stamp is above \
                 the clock because {why}."
            );
            return Err(kept);
        }
    }
    Ok(())
}

/// Whether the graph whose keys are `span` (`Graph::key_span`) holds a row
/// committed above `stamp`, in the tail or in a sealed segment: what a
/// restart refuses a derived sidecar stamped there for
/// (`Graph::adopt_derived_sidecar`). The tail first: a seal publishes its
/// segment before it lets go of the tail, so a row the walk missed is in a
/// segment the second look sees.
fn holds_a_row_above(store: &engram_store::Store, span: &(Vec<u8>, Option<Vec<u8>>), stamp: u64) -> bool {
    let (lo, hi) = span;
    store
        .tail_newest_within(lo, hi.as_deref())
        .max(store.sealed_newest_within(lo, hi.as_deref()))
        .is_some_and(|ts| ts > stamp)
}

/// Whether `all`, ascending, holds every id of `part`, ascending: one pass
/// over `all` that gallops over the ids `part` skips, so a label's membership
/// is checked against the membership of every node in about its own length
/// times a logarithm, not in the graph's.
fn holds_every(all: &[u64], part: &[u64]) -> bool {
    let mut rest = all;
    for id in part {
        let mut step = 1;
        while step < rest.len() && rest[step] < *id {
            step *= 2;
        }
        let at = rest[..rest.len().min(step + 1)].partition_point(|x| x < id);
        if rest.get(at) != Some(id) {
            return false;
        }
        rest = &rest[at + 1..];
    }
    true
}

/// What stops a compaction's own file ([`write_sidecar`]) in a store with a
/// log: a row of its graph's committed above the file's stamp (ledger
/// L-1964).
struct RowAbove {
    /// The graph's store.
    store: engram_store::Store,
    /// The graph's keys (`Graph::key_span`).
    span: (Vec<u8>, Option<Vec<u8>>),
    /// The store's visible clock read before the graph was last found to
    /// hold no such row: a commit since moves it.
    looked_at: u64,
}

/// Write one sidecar from published tables and member sets, one record at a
/// time — the compaction path's writer. Tables here are freshly built (no
/// overlay), so their directory and rows are written as they are. A
/// compaction emits no membership of every node (`MergeDerived::for_graph`);
/// one in `members` is written as a label's, unmarked, the form an earlier
/// build wrote and an adoption leaves out (ledger L-2009).
///
/// With `stop`, the write stops at the first piece after a row of the graph's
/// above `stamp` is committed, and the file is given up rather than finished
/// when one has been by its end: an [`std::io::ErrorKind::Interrupted`] error,
/// with nothing at the file's path. Looked for only when the visible clock
/// has moved since the last look, as a persist's writer looks. A write that
/// fails gives up its file too.
#[allow(clippy::too_many_arguments)]
fn write_sidecar<'a>(
    bulk: &engram_store::BulkWrite,
    dir: &std::path::Path,
    prefix: &[u8],
    key: crate::derived_sidecar::TocKey,
    stamp: u64,
    sealed_id: u64,
    named: &[(u64, u64)],
    adj: impl Iterator<Item = (&'a AdjKey, &'a AdjTable)>,
    members: &BTreeMap<u32, Vec<u64>>,
    stop: Option<RowAbove>,
) -> std::io::Result<()> {
    let mut w = crate::derived_sidecar::SidecarWriter::create(dir, prefix, key)?.writing_as(bulk);
    let last_look = stop.as_ref().map(|s| (s.store.clone(), s.span.clone()));
    if let Some(RowAbove { store, span, looked_at }) = stop {
        let looked_at = std::sync::atomic::AtomicU64::new(looked_at);
        w = w.stopping_if(move || {
            let visible = store.now_ts();
            if looked_at.swap(visible, std::sync::atomic::Ordering::Relaxed) == visible {
                return false;
            }
            holds_a_row_above(&store, &span, stamp)
        });
    }
    let mut added = Ok(());
    for (key, table) in adj {
        debug_assert!(
            table.overlay.is_empty(),
            "a compaction-built table has no overlay"
        );
        added = w.add_adj(key, &table.index, &table.entries, table.sorted_by_peer);
        if added.is_err() {
            break;
        }
    }
    if added.is_ok() {
        for (token, ids) in members {
            added = w.add_members(*token, ids);
            if added.is_err() {
                break;
            }
        }
    }
    // The set's segments, the last record (ledger L-2208), before the look at
    // the end, which must follow every piece.
    if added.is_ok() {
        added = w.add_segments(named);
    }
    // Once more at the end: a row committed after the last piece's look.
    if added.is_ok() && last_look.is_some_and(|(store, span)| holds_a_row_above(&store, &span, stamp)) {
        added = Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "a row of the graph's above the sidecar's stamp was committed while it was written",
        ));
    }
    match added {
        Ok(()) => w.finish(stamp, sealed_id),
        Err(e) => {
            w.abandon();
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    //! The adoption's checks of a file before it serves from it, in three
    //! groups, each test writing the file it adopts as a writer, an earlier
    //! build or a damaged directory could leave it:
    //!
    //! - a file whose named segments hold rows of its graph's above its
    //!   stamp, rows it does not cover and no change log carries, is refused
    //!   as short of them, whether it names the sealed set as it stands or
    //!   the segment files the store's open found;
    //! - a file whose sealed set stops standing while it is adopted, a seal or
    //!   a compaction landing between its vintage and its catch-up, is
    //!   refused by vintage, and the start answers as the store's rows do;
    //! - a file's membership of every node is adopted only when this build
    //!   wrote it, marked as built from the graph's node records, and it holds
    //!   every node the file names; an earlier build's, whatever it holds,
    //!   and a short one are built on first use.

    use super::*;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    thread_local! {
        /// Run once by the next adoption on this thread, after it has taken
        /// the file's vintage and held the segments it names to its stamp,
        /// and before it catches the bases up over the rows above the stamp:
        /// where a test lands a compaction's swap.
        pub(super) static BEFORE_THE_CATCH_UP: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    struct TmpDir(std::path::PathBuf);

    impl TmpDir {
        fn new(tag: &str) -> TmpDir {
            use std::sync::atomic::{AtomicU64, Ordering};
            static N: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "engram-md-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("mkdir");
            TmpDir(p)
        }
    }

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn graph_on(store: &Store) -> Graph {
        Graph::new(store.clone(), Realm(1), Namespace(1))
    }

    fn stmt(g: &Graph, src: &str) {
        let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let txn = g.open_txn();
        let (txn, r) = g.with_txn(txn, || crate::run_query(g, &q, BTreeMap::new()));
        match r {
            Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
            Err(e) => {
                g.rollback_owned(txn);
                panic!("run {src}: {e:?}");
            }
        }
    }

    /// The membership of `P` as `g` answers it now, and the stamp it holds
    /// at: what a file stamped there would honestly hold.
    fn the_members_of_p_now(g: &Graph) -> (u64, BTreeMap<u32, Vec<u64>>) {
        let ids = g.members_ids(Some("P")).expect("the members of P").to_vec();
        let token = g.token_peek("lbl:", &g.labels, "P").expect("the token of P");
        (g.store.now_ts(), BTreeMap::from([(token, ids)]))
    }

    /// A sidecar of `g`'s in `dir` holding `members`, at `stamp`, naming the
    /// sealed set `sealed_id`.
    fn write_a_sidecar(g: &Graph, dir: &std::path::Path, stamp: u64, sealed_id: u64, members: &BTreeMap<u32, Vec<u64>>) {
        let key = g.derived_sidecar_key().expect("the graph's key");
        let no_adjacency = std::iter::empty::<(&AdjKey, &AdjTable)>();
        write_sidecar(&g.store.bulk_write(), dir, &g.index_prefix_bytes(), key, stamp, sealed_id, &[], no_adjacency, members, None)
            .expect("write the sidecar");
    }

    /// The tail sealed, every resident segment spilled to a file in `dir`,
    /// and the log checkpointed behind the spill.
    fn seal_and_spill(store: &Store, dir: &std::path::Path, cache: &std::sync::Arc<engram_store::paged::BlockCache>) {
        store.seal();
        let (_, below) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
        if let Some(below) = below {
            match store.checkpoint_wal(below) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
                Err(e) => panic!("checkpoint the log: {e}"),
            }
        }
    }

    /// A start over `store`, whose clock was `opened_at` at its open, refuses
    /// the sidecar in `dir` as short of rows a segment it names holds, and
    /// answers as the store's rows do.
    fn refused_as_short_of_a_named_segment(store: &Store, dir: &std::path::Path, opened_at: u64, members: usize) {
        let g = graph_on(store);
        let (adopted, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(dir, opened_at));
        let adopted = adopted.unwrap_or_else(|e| panic!("the start refused to serve: {e}"));
        let counters = tr.counters();
        assert_eq!(adopted, 0, "a sidecar short of rows a segment it names holds was adopted: {counters:?}");
        assert_eq!(
            counters.get("graph.derived sidecar refused: store is newer").copied().unwrap_or(0),
            1,
            "the sidecar was not refused for the rows above its stamp in a segment it names: {counters:?}"
        );
        let served = g.members_ids(Some("P")).expect("the members of P").to_vec();
        let rows = graph_on(store).members_ids(Some("P")).expect("the members of P").to_vec();
        assert_eq!(served.len(), members, "the premise: the store's rows hold {members} members of P");
        assert_eq!(served, rows, "the start answers otherwise than the store's rows");
    }

    /// A FILE NAMING THE SEALED SET AS IT STANDS, a segment of which holds
    /// rows of the graph's above the file's stamp, is refused.
    #[test]
    fn a_sidecar_naming_the_sealed_set_whose_segment_holds_rows_above_its_stamp_is_refused() {
        let dir = TmpDir::new("named-newer");
        let store = Store::new();
        let g = graph_on(&store);
        stmt(&g, "CREATE (:P {id: 0})");
        stmt(&g, "CREATE (:P {id: 1})");
        let (stamp, members) = the_members_of_p_now(&g);
        stmt(&g, "CREATE (:P {id: 2})");
        store.seal();
        assert!(g.sealed_above(stamp), "the premise: a segment of the graph's holds a commit above the stamp");
        write_a_sidecar(&g, &dir.0, stamp, g.derived_set_id(), &members);
        refused_as_short_of_a_named_segment(&store, &dir.0, store.now_ts(), 3);
    }

    /// A FILE NAMING THE SEGMENT FILES THE STORE'S OPEN FOUND, one of which
    /// holds rows of the graph's above the file's stamp, is refused, though
    /// the start sealed and spilled what it replayed since: the segments the
    /// start sealed are walked for the rows above the stamp, and the files the
    /// file names are not.
    #[test]
    fn a_sidecar_naming_the_files_the_open_found_whose_segment_holds_rows_above_its_stamp_is_refused() {
        let dir = TmpDir::new("named-newer-at-open");
        let wal = dir.0.join("engram.wal");
        let named = {
            let (store, cache) = Store::open_paged_dir_with_wal(&dir.0, 8 << 20, &wal).expect("open");
            let g = graph_on(&store);
            stmt(&g, "CREATE (:P {id: 0})");
            stmt(&g, "CREATE (:P {id: 1})");
            let (stamp, members) = the_members_of_p_now(&g);
            stmt(&g, "CREATE (:P {id: 2})");
            seal_and_spill(&store, &dir.0, &cache);
            assert!(g.sealed_above(stamp), "the premise: a segment file of the graph's holds a commit above the stamp");
            let named = g.derived_set_id();
            write_a_sidecar(&g, &dir.0, stamp, named, &members);
            // A commit the log alone holds, for the next start to replay.
            stmt(&g, "CREATE (:P {id: 3})");
            store.sync_pending().expect("the commit is durable in the log");
            named
            // Killed: nothing sealed, spilled or checkpointed since.
        };
        let (store, cache) = Store::open_paged_dir_with_wal(&dir.0, 8 << 20, &wal).expect("reopen");
        assert!(store.records_replayed_at_open() > 0, "the premise: the start replays the commit the log alone holds");
        let opened_at = store.now_ts();
        seal_and_spill(&store, &dir.0, &cache);
        let g = graph_on(&store);
        assert_eq!(g.derived_set_id_at_open(), Some(named), "the premise: the file names the segment files the open found");
        assert_ne!(g.derived_set_id(), named, "the premise: the start sealed a segment of the graph's since its open");
        refused_as_short_of_a_named_segment(&store, &dir.0, opened_at, 4);
    }

    /// A FULL COMPACTION SWAPPED IN BETWEEN THE VINTAGE AND THE CATCH-UP
    /// refuses a file named for the segment files the store's open found. The
    /// compaction merged those files away with the segment the start sealed
    /// what it replayed into, and purged a delete above the file's stamp with
    /// the node it deleted: a catch-up that walked its output found nothing of
    /// the delete, and the adopted membership kept the node.
    #[test]
    fn a_compaction_swapped_in_before_the_catch_up_refuses_a_sidecar_named_for_the_files_the_open_found() {
        let dir = TmpDir::new("compacted-mid-adoption");
        let wal = dir.0.join("engram.wal");
        let named = {
            let (store, cache) = Store::open_paged_dir_with_wal(&dir.0, 8 << 20, &wal).expect("open");
            let g = graph_on(&store);
            for i in 0..4 {
                stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
            }
            seal_and_spill(&store, &dir.0, &cache);
            let (stamp, members) = the_members_of_p_now(&g);
            let named = g.derived_set_id();
            write_a_sidecar(&g, &dir.0, stamp, named, &members);
            // A delete above the stamp, which the log alone holds.
            stmt(&g, "MATCH (n:P {id: 3}) DETACH DELETE n");
            store.sync_pending().expect("the delete is durable in the log");
            named
            // Killed: nothing sealed, spilled or checkpointed since.
        };
        let (store, cache) = Store::open_paged_dir_with_wal(&dir.0, 8 << 20, &wal).expect("reopen");
        assert!(store.records_replayed_at_open() > 0, "the premise: the start replays the delete");
        let opened_at = store.now_ts();
        seal_and_spill(&store, &dir.0, &cache);
        let g = graph_on(&store);
        assert_eq!(g.derived_set_id_at_open(), Some(named), "the premise: the file names the segment files the open found");
        let merged = std::sync::Arc::new(std::sync::Mutex::new(None));
        {
            let (store, dir, cache, merged) =
                (store.clone(), dir.0.clone(), std::sync::Arc::clone(&cache), std::sync::Arc::clone(&merged));
            BEFORE_THE_CATCH_UP.with(|s| {
                *s.borrow_mut() = Some(Box::new(move || {
                    let out = store.compact_paged_to_dir(&dir, &cache).expect("compaction");
                    *merged.lock().expect("lock") = Some(out);
                }))
            });
        }
        let (adopted, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(&dir.0, opened_at));
        let adopted = adopted.unwrap_or_else(|e| panic!("the start refused to serve: {e}"));
        let counters = tr.counters();
        let merged = *merged.lock().expect("lock");
        let (_, dropped) = merged.expect("the premise: the compaction ran inside the adoption");
        assert!(dropped > 0, "the premise: the compaction purged the delete with the node it deleted");
        assert_eq!(store.segment_count(), 1, "the premise: the compaction merged every segment");
        let served = g.members_ids(Some("P")).expect("the members of P").to_vec();
        let rows = graph_on(&store).members_ids(Some("P")).expect("the members of P").to_vec();
        assert_eq!(rows.len(), 3, "the premise: the store's rows hold 3 members of P");
        assert_eq!(served, rows, "the adoption kept a node deleted above its stamp, which the compaction purged");
        assert_eq!(adopted, 0, "a file named for segment files merged away mid-adoption was adopted: {counters:?}");
        assert_eq!(
            counters.get("graph.derived sidecar refused: vintage").copied().unwrap_or(0),
            1,
            "the file was not refused as naming a set that no longer stands: {counters:?}"
        );
        assert_eq!(g.derived_set_id_at_open(), None, "the store still answers a set its open found after a compaction");
    }

    /// A SEAL BEFORE THE CATCH-UP refuses a file named for the sealed set as
    /// it stood. The file's segments were held to its stamp, and then a seal
    /// took the graph's rows above the stamp from the tail into a segment the
    /// file does not name: the tail's walk met none of them, and an adopted
    /// membership was short of them. The set read again after the catch-up
    /// is not the file's, so it is refused by vintage.
    #[test]
    fn a_seal_before_the_catch_up_refuses_a_sidecar_named_for_the_set_as_it_stood() {
        let dir = TmpDir::new("sealed-mid-adoption");
        let store = Store::new();
        let g = graph_on(&store);
        for i in 0..3 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        }
        store.seal();
        let (stamp, members) = the_members_of_p_now(&g);
        let named = g.derived_set_id();
        write_a_sidecar(&g, &dir.0, stamp, named, &members);
        // Rows above the stamp in the tail, written through a graph of their
        // own, so no change log of the adopting graph's carries them.
        let writer = graph_on(&store);
        stmt(&writer, "CREATE (:P {id: 3})");
        stmt(&writer, "CREATE (:P {id: 4})");
        assert!(!g.sealed_above(stamp), "the premise: the segments the file names hold nothing above its stamp");
        {
            let store = store.clone();
            BEFORE_THE_CATCH_UP.with(|s| {
                *s.borrow_mut() = Some(Box::new(move || {
                    store.seal();
                }))
            });
        }
        let started = graph_on(&store);
        let (adopted, tr) = engram_observe::with_trace(|| started.try_adopt_derived_sidecar(&dir.0, store.now_ts()));
        let adopted = adopted.unwrap_or_else(|e| panic!("the start refused to serve: {e}"));
        let counters = tr.counters();
        assert_ne!(started.derived_set_id(), named, "the premise: the seal ran inside the adoption");
        let served = started.members_ids(Some("P")).expect("the members of P").to_vec();
        let rows = graph_on(&store).members_ids(Some("P")).expect("the members of P").to_vec();
        assert_eq!(rows.len(), 5, "the premise: the store's rows hold 5 members of P");
        assert_eq!(served, rows, "the adoption missed rows a seal took from the tail before its catch-up");
        assert_eq!(adopted, 0, "a file named for a set a seal moved mid-adoption was adopted: {counters:?}");
        assert_eq!(
            counters.get("graph.derived sidecar refused: vintage").copied().unwrap_or(0),
            1,
            "the file was not refused as naming a set that no longer stands: {counters:?}"
        );
    }

    /// Every node of `g`'s, as a rebuild from its store's rows answers.
    fn every_node_rebuilt(g: &Graph) -> Vec<u64> {
        graph_on(&g.store).members_ids(None).expect("every node").to_vec()
    }

    /// The adjacency tables `g` has published, as a sidecar holds them.
    fn the_published_tables(g: &Graph) -> Vec<(AdjKey, std::sync::Arc<AdjTable>)> {
        g.adj_tables
            .load()
            .iter()
            .filter_map(|(key, slot)| slot.load().map(|snap| (key.clone(), std::sync::Arc::clone(&snap.value))))
            .collect()
    }

    /// A sidecar of `g`'s in `dir` at `stamp`, named for its sealed set as
    /// it stands, as this build's persist writes one: the adjacency
    /// `tables`, each label's membership in `members`, and `every`, the
    /// membership of every node, marked as one built from the graph's node
    /// records (ledger L-2009).
    fn write_as_this_build(
        g: &Graph,
        dir: &std::path::Path,
        stamp: u64,
        tables: &[(AdjKey, std::sync::Arc<AdjTable>)],
        members: &BTreeMap<u32, Vec<u64>>,
        every: &[u64],
    ) {
        let key = g.derived_sidecar_key().expect("the graph's key");
        let mut w = crate::derived_sidecar::SidecarWriter::create(dir, &g.index_prefix_bytes(), key).expect("a writer");
        for (k, t) in tables {
            w.add_adj(k, &t.index, &t.entries, t.sorted_by_peer).expect("an adjacency table");
        }
        for (token, ids) in members {
            w.add_members(*token, ids).expect("a label's membership");
        }
        w.add_every_node(every).expect("the membership of every node");
        w.finish(stamp, g.derived_set_id()).expect("finish the sidecar");
    }

    /// A MEMBERSHIP OF EVERY NODE SHORT OF A NODE ITS FILE NAMES is not
    /// adopted, and is built on first use, though it is marked as this
    /// build's. A paged compaction of an earlier build of this release
    /// emitted that membership empty, the merge reading label rows and not
    /// node records, and its sidecar, of this format, persisted it beside
    /// each label's: adopted, it answered an unlabelled `MATCH (n)` with no
    /// node, or with only the nodes created since. That form, unmarked, is
    /// left out whatever it holds (the next test); a marked one is held to
    /// its file all the same, as only a writer's fault could leave it short.
    /// Every node a label's membership in the file holds is a node, and so is
    /// the one at either end of a relationship its adjacency holds.
    #[test]
    fn a_membership_of_every_node_short_of_a_node_its_file_names_is_not_adopted() {
        for arm in ["empty beside a label's", "only a later node beside a label's", "empty beside adjacency"] {
            let dir = TmpDir::new("every-node-short");
            let store = Store::new();
            let g = graph_on(&store);
            g.set_degree_table_after(0);
            let (tables, members) = if arm == "empty beside adjacency" {
                stmt(&g, "CREATE ({id: 0})-[:R]->({id: 1})");
                for node in every_node_rebuilt(&g) {
                    let _ = g.adjacent_slim(node, crate::Dir::Out, &None);
                }
                let tables = the_published_tables(&g);
                assert!(
                    tables.iter().any(|(_, t)| !t.entries.is_empty()),
                    "{arm}: the premise: an adjacency table holds the relationship"
                );
                (tables, BTreeMap::new())
            } else {
                for i in 0..3 {
                    stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
                }
                (Vec::new(), the_members_of_p_now(&g).1)
            };
            let every = every_node_rebuilt(&g);
            assert_eq!(every.len(), if tables.is_empty() { 3 } else { 2 }, "{arm}: the premise: the store's nodes");
            let short = if arm == "only a later node beside a label's" { vec![every[every.len() - 1]] } else { Vec::new() };
            write_as_this_build(&g, &dir.0, store.now_ts(), &tables, &members, &short);
            let started = graph_on(&store);
            let (adopted, tr) = engram_observe::with_trace(|| started.try_adopt_derived_sidecar(&dir.0, store.now_ts()));
            let adopted = adopted.unwrap_or_else(|e| panic!("{arm}: the start refused to serve: {e}"));
            let counters = tr.counters();
            assert!(adopted > 0, "{arm}: the premise: the file's other bases are adopted: {counters:?}");
            assert_eq!(
                started.members_ids(None).expect("every node").to_vec(),
                every,
                "{arm}: the start answers the membership of every node otherwise than the store's rows"
            );
            assert_eq!(
                counters
                    .get("graph.membership of every node not adopted: short of a node its file names")
                    .copied()
                    .unwrap_or(0),
                1,
                "{arm}: the short membership of every node was not refused by name: {counters:?}"
            );
        }
    }

    /// A MEMBERSHIP OF EVERY NODE AN EARLIER BUILD WROTE is not adopted,
    /// whatever it holds, and is built on first use (ledger L-2009). An
    /// earlier build's paged compaction emitted it from label rows, and a
    /// start of that build which adopted such a file wrote it back as it
    /// stood: one short only of nodes that no label's membership in the file
    /// holds, an unlabelled node for one, passed the test above, and an
    /// unlabelled `MATCH (n)` answered without them. This build marks the
    /// membership of every node it writes, which it builds only from the
    /// graph's node records, and leaves out one without the mark — short, or
    /// whole, which a reader cannot tell apart — adopting every other base in
    /// the file.
    #[test]
    fn a_membership_of_every_node_an_earlier_build_wrote_is_not_adopted() {
        for arm in ["short only of an unlabelled node", "whole"] {
            let dir = TmpDir::new("every-node-earlier");
            let store = Store::new();
            let g = graph_on(&store);
            for i in 0..3 {
                stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
            }
            stmt(&g, "CREATE ({id: 3})");
            let (stamp, mut members) = the_members_of_p_now(&g);
            let every = every_node_rebuilt(&g);
            assert_eq!(every.len(), 4, "{arm}: the premise: the store holds four nodes");
            let of_p = members.values().next().cloned().expect("the members of P");
            assert_eq!(of_p.len(), 3, "{arm}: the premise: every node but the unlabelled one is a member of P");
            members.insert(u32::MAX, if arm == "whole" { every.clone() } else { of_p });
            // As an earlier build wrote it: with no mark.
            write_a_sidecar(&g, &dir.0, stamp, g.derived_set_id(), &members);
            let started = graph_on(&store);
            let (adopted, tr) = engram_observe::with_trace(|| started.try_adopt_derived_sidecar(&dir.0, store.now_ts()));
            let adopted = adopted.unwrap_or_else(|e| panic!("{arm}: the start refused to serve: {e}"));
            let counters = tr.counters();
            let (answered, built) = engram_observe::with_trace(|| started.members_ids(None).expect("every node").to_vec());
            assert_eq!(
                answered, every,
                "{arm}: the start answers the membership of every node otherwise than the store's rows: {counters:?}"
            );
            assert_eq!(adopted, 1, "{arm}: the membership of P alone is adopted: {counters:?}");
            assert_eq!(
                counters
                    .get("graph.membership of every node not adopted: an earlier build wrote it")
                    .copied()
                    .unwrap_or(0),
                1,
                "{arm}: the membership of every node an earlier build wrote was not left out by name: {counters:?}"
            );
            assert_eq!(
                built.counters().get("graph.membership snapshots built").copied().unwrap_or(0),
                1,
                "{arm}: the membership of every node was not built on first use: {:?}",
                built.counters()
            );
        }
    }

    /// The control for the tests above: a WHOLE membership of every node, an
    /// unlabelled node in it beside the label's members, as this build's
    /// persist writes it, built from the node records and marked so, is
    /// adopted and answers without a build.
    #[test]
    fn a_whole_membership_of_every_node_is_adopted_beside_its_labels() {
        let dir = TmpDir::new("every-node-whole");
        let store = Store::new();
        let g = graph_on(&store);
        for i in 0..3 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
        }
        stmt(&g, "CREATE ({id: 3})");
        let every = every_node_rebuilt(&g);
        assert_eq!(every.len(), 4, "the premise: the store holds four nodes");
        // Both memberships built from the store's rows, and persisted by the
        // graph's own writer, once the tail holds none of its rows.
        let _ = g.members_ids(Some("P")).expect("the members of P");
        assert_eq!(g.members_ids(None).expect("every node").to_vec(), every, "the premise: every node, built");
        store.seal();
        assert!(g.persist_derived_now(&dir.0, 0), "the premise: the graph's own writer persisted its bases");
        let started = graph_on(&store);
        let (adopted, tr) = engram_observe::with_trace(|| started.try_adopt_derived_sidecar(&dir.0, store.now_ts()));
        let adopted = adopted.unwrap_or_else(|e| panic!("the start refused to serve: {e}"));
        assert_eq!(adopted, 2, "the memberships of P and of every node were not both adopted: {:?}", tr.counters());
        let (answered, tr) = engram_observe::with_trace(|| started.members_ids(None).expect("every node").to_vec());
        assert_eq!(answered, every, "the adopted membership of every node answers otherwise than the store's rows");
        assert_eq!(
            tr.counters().get("graph.membership snapshots built").copied().unwrap_or(0),
            0,
            "the membership of every node was built, not adopted: {:?}",
            tr.counters()
        );
    }
}

/// The rule an older set's file is adopted by, over lists of segments made by
/// hand (ledgers L-2208 and L-2257).
#[cfg(test)]
mod older_set_stands_tests {
    use super::older_set_stands;
    use engram_store::SegmentAt;

    fn seg(seq: u64, max_commit_ts: u64) -> SegmentAt {
        SegmentAt {
            seq,
            max_commit_ts,
            young_first: None,
            full_output: false,
        }
    }

    fn full(seq: u64, max_commit_ts: u64) -> SegmentAt {
        SegmentAt {
            full_output: true,
            ..seg(seq, max_commit_ts)
        }
    }

    fn young(seq: u64, max_commit_ts: u64, first: u64) -> SegmentAt {
        SegmentAt {
            young_first: Some(first),
            ..seg(seq, max_commit_ts)
        }
    }

    /// A file stamped at 20 that names segments 1 and 2.
    const NAMED: [(u64, u64); 2] = [(1, 10), (2, 20)];

    #[test]
    fn its_segments_stand_as_themselves_and_inside_a_young_merges_output() {
        assert!(older_set_stands(&NAMED, &[seg(1, 10), seg(2, 20), seg(3, 30)], 20));
        assert!(older_set_stands(&NAMED, &[young(4, 40, 1)], 20), "a young merge of both and of what followed");
        assert!(older_set_stands(&NAMED, &[seg(1, 10), young(4, 40, 2)], 20));
        assert!(!older_set_stands(&NAMED, &[young(4, 40, 2)], 20), "segment 1 is in nothing that stands");
        assert!(!older_set_stands(&NAMED, &[seg(1, 10), seg(2, 21)], 20), "segment 2 under its number is another file");
        assert!(!older_set_stands(&[], &[seg(1, 10)], 20), "a file that names nothing stands on nothing");
    }

    #[test]
    fn a_full_output_stands_in_for_them_only_where_its_merge_was_given_nothing_above_the_stamp() {
        // Given the two and nothing else: its newest commit is the file's.
        assert!(older_set_stands(&NAMED, &[full(3, 20)], 20));
        assert!(older_set_stands(&NAMED, &[full(3, 20), seg(4, 30), seg(5, 31)], 20), "and what was sealed after it");
        assert!(older_set_stands(&NAMED, &[full(3, 15)], 20), "a stamp above its newest commit");
        // Given a commit above the stamp: a delete it dropped may be one the bases never saw.
        assert!(!older_set_stands(&NAMED, &[full(3, 21)], 20));
        assert!(!older_set_stands(&NAMED, &[full(6, 31)], 20));
        // A base the file names stands as itself; a full output numbered at or
        // below a named segment superseded none of it.
        assert!(older_set_stands(&[(5, 10)], &[full(5, 10)], 20));
        assert!(!older_set_stands(&[(5, 10)], &[full(5, 12)], 20), "another file under the number");
        assert!(!older_set_stands(&[(5, 10)], &[full(3, 5)], 20));
        // A plain segment numbered above stands in for none.
        assert!(!older_set_stands(&NAMED, &[seg(3, 20)], 20));
        // One of the two in the full output and the other standing sealed after it.
        assert!(older_set_stands(&[(1, 10), (4, 20)], &[full(3, 10), seg(4, 20)], 20));
    }
}

#[cfg(test)]
mod derived_write_pause_tests {
    use super::{DERIVED_WRITE_PAUSE_MAX_SECS, next_derived_write_pause};

    /// The pause of a running sidecar write after one given up doubles from
    /// five seconds at each one given up after it, and stops at thirty
    /// minutes (ledger L-2618).
    #[test]
    fn the_pause_doubles_and_stops_at_thirty_minutes() {
        let mut pause = 0;
        let mut seen = Vec::new();
        for _ in 0..12 {
            pause = next_derived_write_pause(pause);
            seen.push(pause);
        }
        assert_eq!(
            seen,
            vec![5, 10, 20, 40, 80, 160, 320, 640, 1280, 1800, 1800, 1800],
            "the pauses after twelve running writes given up in a row"
        );
        assert_eq!(DERIVED_WRITE_PAUSE_MAX_SECS, 30 * 60, "the bound is not thirty minutes");
    }
}
