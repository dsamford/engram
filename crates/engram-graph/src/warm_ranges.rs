//! A start's range indexes built a label at a time: ONE READING OF A LABEL'S
//! RECORDS FEEDS EVERY INDEX OF IT that no file supplied.
//!
//! Built one after another, each walked its label's members and read each
//! record for its one property: a label of five indexes was read five times,
//! before the server answered. Here the missing indexes of a label are built
//! together, in the order of their properties:
//!
//! - what a file holds is adopted first, as every look adopts it;
//! - the slots of the label's missing indexes are entered for building, their
//!   change logs made, and one point read for all of them;
//! - each index reserves its own room before a record is read. Those there is
//!   no room for go in another reading of the label, once the first have
//!   published;
//! - each is published as a look's build is, at the stamp held before the
//!   members were read, so that what is written meanwhile is carried in.
//!
//! SIDE BY SIDE: one label after another, and each label's reading cut in parts
//! that the graph's executor runs beside each other, as many as it is wide. A
//! start waits for its disk far more than it computes, and a label that holds
//! most of the nodes keeps no worker idle. The room is reserved before, for one
//! label's indexes at a time, and all parts read at the one point.
//!
//! What is left after that, for want of room or by a stop, is left to the look
//! of each index that follows ([`Graph::warm`]): this only does ahead of it, and
//! together, what it would do one by one.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicU8, AtomicUsize};

use engram_observe::counted;
use engram_store::{IndexDef, PropertyId, RangeIndex, RangeRun};

use crate::{
    BuildRoom, DeclaredPair, Graph, P_LABELS, Ranged, build_budget, build_members_read_seam, label_value_holds, range_key,
    tally_range_look, unkeep_slot,
};

/// The fewest nodes a part of a label's reading has: as many as between two
/// looks at the stop.
const PART_LEAST: usize = 1_024;

/// What a warm does now, for whoever waits for it to end.
#[derive(Default)]
pub(crate) struct WarmAt {
    /// Its place in [`WARMING`].
    phase: AtomicU8,
    /// The range indexes no file supplied, and those of them built.
    of: AtomicUsize,
    built: AtomicUsize,
}

/// A phase of a warm, as [`Graph::warm_progress`] names it.
#[derive(Clone, Copy)]
pub(crate) enum WarmPhase {
    None = 0,
    Members,
    Adjacency,
    Counts,
    Ranges,
    Composites,
    Texts,
    Vectors,
}

const WARMING: [&str; 8] = [
    "",
    "reading which nodes each label has",
    "making the relationship tables current",
    "counting nodes and relationships",
    "building range indexes",
    "building indexes of several properties",
    "building text indexes",
    "building vector indexes",
];

impl WarmAt {
    pub(crate) fn begins(&self, phase: WarmPhase) {
        self.of.store(0, Relaxed);
        self.built.store(0, Relaxed);
        self.phase.store(phase as u8, Relaxed);
    }
}

std::thread_local! {
    static ADOPTS_ONLY: Cell<bool> = const { Cell::new(false) };
}

/// Whether a look of this thread's takes an index from its file and builds none.
pub(crate) fn adopts_only() -> bool {
    ADOPTS_ONLY.with(Cell::get)
}

/// [`adopts_only`], for as long as it is held.
struct AdoptsOnly;

impl AdoptsOnly {
    fn begin() -> AdoptsOnly {
        ADOPTS_ONLY.with(|a| a.set(true));
        AdoptsOnly
    }
}

impl Drop for AdoptsOnly {
    fn drop(&mut self) {
        ADOPTS_ONLY.with(|a| a.set(false));
    }
}

/// How one reading of a label ended.
enum Reading {
    /// Those it had room for, by their properties: each built, and published
    /// where it may be kept.
    Tried(BTreeSet<u32>),
    /// None of them had room.
    NoRoom,
    /// A stop, or a read refused: nothing of it is kept.
    Stopped,
}

impl Graph {
    /// What the warm of this graph does now, in words: `None` while none runs.
    #[must_use]
    pub fn warm_progress(&self) -> Option<String> {
        let phase = usize::from(self.warm_at.phase.load(Relaxed));
        let what = WARMING.get(phase).filter(|w| !w.is_empty())?;
        let (built, of) = (self.warm_at.built.load(Relaxed), self.warm_at.of.load(Relaxed));
        Some(if of > 0 { format!("{what}: {built} of {of}") } else { (*what).to_string() })
    }

    /// Whether a start's range indexes are built a label at a time. The other way,
    /// one after another, is what a test compares it with.
    #[doc(hidden)]
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    pub fn set_warm_by_label_for_test(&self, on: bool) {
        self.warm_by_label.set(on);
    }

    /// Adopt each declared range index a file holds, and build the others, a
    /// label's together (this module).
    pub(crate) fn warm_ranges_by_label(&self) {
        if !self.warm_by_label.get() || !self.label_scoped_indexes.get() || self.view_ts().is_some() {
            return;
        }
        let Some(declared) = self.declared_index_keys() else {
            return;
        };
        let (realm, ns) = self.coordinate();
        let mut with_a_file: BTreeSet<u64> = BTreeSet::new();
        for p in declared.pairs.iter().filter(|p| self.lacks_range_index(p)) {
            let held = self.store.persisted_scoped_index_with_set(realm, ns, p.label_token, p.prop_token).is_some()
                || self.store.persisted_index_with_set(realm, ns, p.prop_token).is_some();
            if held {
                with_a_file.insert(range_key(Some(p.label_token), p.prop_token));
                let _only = AdoptsOnly::begin();
                let _ = self.range_index_look(&p.prop, Some(&p.label));
            }
        }
        let mut labels: BTreeMap<u32, Vec<&DeclaredPair>> = BTreeMap::new();
        for p in declared.pairs.iter().filter(|p| self.lacks_range_index(p)) {
            if !self.is_encrypted_token(p.prop_token) {
                labels.entry(p.label_token).or_default().push(p);
            }
        }
        self.warm_at.of.store(labels.values().map(Vec::len).sum(), Relaxed);
        for (label, mut left) in labels {
            left.sort_unstable_by_key(|p| p.prop_token);
            // EACH INDEX IS TRIED ONCE, whatever became of it: one that may not be
            // kept, or is let go of for another as soon as it stands, would have
            // the label read for ever, and the port stays shut meanwhile.
            while !left.is_empty() {
                match self.build_range_indexes_of(label, &left, &with_a_file) {
                    Reading::Tried(tried) => left.retain(|p| !tried.contains(&p.prop_token)),
                    Reading::NoRoom => break,
                    Reading::Stopped => return,
                }
            }
        }
    }

    fn lacks_range_index(&self, p: &DeclaredPair) -> bool {
        !self.range_index_held_without_a_build(&p.prop, Some(&p.label))
    }

    /// Build the range indexes over `pairs`, all of the label of token `label`
    /// and ascending by property, in one reading of its records: those there is
    /// room for now.
    fn build_range_indexes_of(&self, label: u32, pairs: &[&DeclaredPair], with_a_file: &BTreeSet<u64>) -> Reading {
        let Some(name) = pairs.first().map(|p| p.label.as_str()) else {
            return Reading::NoRoom;
        };
        let slots: Vec<_> = pairs.iter().map(|p| self.range_slot(range_key(Some(label), p.prop_token))).collect();
        // Entered in one order by all who enter several: ascending by property.
        let mut building = Vec::with_capacity(slots.len());
        for slot in &slots {
            let Some(guard) = slot.enter_build_unless(&crate::cancel::cancel_requested) else {
                return Reading::Stopped;
            };
            building.push(guard);
        }
        let missing: Vec<usize> = (0..pairs.len()).filter(|&i| self.lacks_range_index(pairs[i])).collect();
        // As a look's build does: the logs before the point, the point before
        // the members, and the stamp held between the two.
        for &i in &missing {
            self.prop_log.borrow_mut().entry(pairs[i].prop_token).or_insert_with(|| self.new_prop_log());
        }
        let at = self.store.now_ts();
        let held = self.held_before_the_members(at);
        let Ok(members) = self.members_committed(Some(name)) else {
            return Reading::Stopped;
        };
        build_members_read_seam(self);
        let rows = members.len();
        let mut chosen = Vec::with_capacity(missing.len());
        for i in missing {
            let (token, slot) = (pairs[i].prop_token, &slots[i]);
            let key = range_key(Some(label), token);
            let per_row = build_budget::range_build_bytes_per_row(self.range_key_heap(slot, &members, token, at));
            let bytes = (rows as u64).saturating_mul(per_row);
            let replacing = slot.peek().as_ref().map_or(0, |s| s.value.index.approx_bytes() as u64);
            let reserved = self.reserve_build_crediting(
                bytes,
                bytes,
                0,
                replacing,
                build_budget::IndexSlot::Range(key),
                &|| true,
                &|| self.range_key_named(key),
                BuildRoom::FreeQuietly,
            );
            if let Some(reserved) = reserved {
                chosen.push((i, reserved, replacing));
            }
        }
        if chosen.is_empty() {
            return Reading::NoRoom;
        }
        build_budget::reserved_seam();
        counted!("graph.a label's records read once for all its missing range indexes");
        counted!("graph.records read for a label's range indexes", rows as u64);
        let wanted: Vec<PropertyId> = chosen.iter().map(|(i, _, _)| PropertyId(pairs[*i].prop_token)).collect();
        // Those who wait for one of them hear their own stops at each look.
        let waited_for: Vec<_> = chosen.iter().map(|(i, _, _)| Arc::clone(&slots[*i])).collect();
        let look = || {
            waited_for.iter().for_each(|slot| slot.wake_waiters());
            build_budget::stop_asked()
        };
        let runs = match self.read_label_runs(label, &wanted, at, &members, &look) {
            Ok(runs) => runs,
            Err(for_memory) => {
                build_budget::note_stopped(for_memory, &|| format!("the range indexes of (:{name})"));
                return Reading::Stopped;
            }
        };
        for ((i, mut reserved, replacing), idx) in chosen.into_iter().zip(self.indexes_of_runs(&wanted, at, runs)) {
            let (token, slot) = (pairs[i].prop_token, &slots[i]);
            let key = range_key(Some(label), token);
            counted!("graph.range index builds");
            let idx = Arc::new(idx);
            reserved.measured(idx.approx_bytes() as u64);
            // Encrypted since the warm began: no cache keeps it.
            if !self.may_keep_build_over([token]) {
                unkeep_slot(&self.range_cache, &key, slot);
                continue;
            }
            slot.publish(held, Arc::new(Ranged::scanned(Arc::clone(&idx), at)));
            let no_file = !with_a_file.contains(&key);
            tally_range_look(|t| {
                t.built += 1;
                t.no_file += usize::from(no_file);
            });
            if no_file {
                counted!("graph.range index built where the store held no file of it");
                crate::counters::RANGE_INDEXES_BUILT_WITH_NO_FILE.fetch_add(1, Relaxed);
            }
            self.declared_let_go.built(&build_budget::IndexSlot::Range(key));
            self.undeclared_let_go.built(&build_budget::IndexSlot::Range(key));
            self.widen_prop_log(token, idx.len());
            self.prune_prop_log(token, held);
            self.note_index_published(&idx, replacing, true);
            drop(reserved);
            self.warm_at.built.fetch_add(1, Relaxed);
        }
        drop(building);
        Reading::Tried(wanted.iter().map(|p| p.0).collect())
    }

    /// The index over each of `wanted` at `at`, of its `runs`: sorted beside each
    /// other, where the graph has an executor.
    fn indexes_of_runs(&self, wanted: &[PropertyId], at: u64, runs: Vec<Vec<RangeRun>>) -> Vec<RangeIndex> {
        let made = |p: &PropertyId, runs| RangeIndex::of_runs(IndexDef::new(p.0, *p), at, runs);
        let Some(exec) = self.exec().filter(|e| e.width() > 1 && wanted.len() > 1) else {
            return wanted.iter().zip(runs).map(|(p, runs)| made(p, runs)).collect();
        };
        let runs: Vec<Mutex<Vec<RangeRun>>> = runs.into_iter().map(Mutex::new).collect();
        let done: Vec<OnceLock<RangeIndex>> = wanted.iter().map(|_| OnceLock::new()).collect();
        exec.for_each(wanted.len(), &|k| {
            let runs = std::mem::take(&mut *runs[k].lock().unwrap_or_else(PoisonError::into_inner));
            let _ = done[k].set(made(&wanted[k], runs));
        });
        done.into_iter().map(|index| index.into_inner().expect("every one ran")).collect()
    }

    /// The entries of an index over each of `wanted`, of the nodes that carry
    /// `label` at `at`, `members` among them: the runs of each, in one reading,
    /// cut in parts for the workers of the graph's executor. `look` is asked
    /// every 1,024 records, by each of them; its stop ends them all, and whether
    /// that was for memory is the error.
    fn read_label_runs(
        &self,
        label: u32,
        wanted: &[PropertyId],
        at: u64,
        members: &crate::MembersView,
        look: &(dyn Fn() -> Option<bool> + Sync),
    ) -> Result<Vec<Vec<RangeRun>>, bool> {
        let ids = members.to_arc_vec();
        let Some(exec) = self.exec().filter(|e| e.width() > 1 && ids.len() >= 2 * PART_LEAST) else {
            return Ok(self.read_label_part(label, wanted, at, &ids, look)?.into_iter().map(|run| vec![run]).collect());
        };
        // More parts than workers: a record may be a thousand times another.
        let parts: Vec<&[u64]> = ids.chunks(ids.len().div_ceil(exec.width() * 4).max(PART_LEAST)).collect();
        counted!("graph.a label's reading for its range indexes was cut in parts", parts.len() as u64);
        let ended: OnceLock<bool> = OnceLock::new();
        let read: Vec<OnceLock<Vec<RangeRun>>> = parts.iter().map(|_| OnceLock::new()).collect();
        exec.for_each(parts.len(), &|k| {
            let hears = || ended.get().copied().or_else(look);
            if ended.get().is_some() {
                return;
            }
            // Under a view of its own, as the thread that asks reads under one: a
            // read refused to it ends them all.
            let part = self.under_maintenance_view(|| self.read_label_part(label, wanted, at, parts[k], &hears));
            match part.unwrap_or(Err(false)) {
                Ok(runs) => {
                    let _ = read[k].set(runs);
                }
                Err(for_memory) => {
                    let _ = ended.set(for_memory);
                }
            }
        });
        if let Some(for_memory) = ended.into_inner() {
            return Err(for_memory);
        }
        let mut out: Vec<Vec<RangeRun>> = wanted.iter().map(|_| Vec::with_capacity(parts.len())).collect();
        for runs in read {
            for (of, run) in out.iter_mut().zip(runs.into_inner().ok_or(false)?) {
                of.push(run);
            }
        }
        Ok(out)
    }

    /// [`Graph::read_label_runs`] of the nodes `ids`, on this thread.
    fn read_label_part(
        &self,
        label: u32,
        wanted: &[PropertyId],
        at: u64,
        ids: &[u64],
        look: &dyn Fn() -> Option<bool>,
    ) -> Result<Vec<RangeRun>, bool> {
        let (mut stopped, mut seen) = (None, 0usize);
        let mut goes_on = || {
            seen += 1;
            if seen.is_multiple_of(1024) {
                stopped = look();
            }
            stopped.is_none()
        };
        let mut takes = |labels: Option<&[u8]>| labels.is_some_and(|l| label_value_holds(l, label));
        let runs = RangeRun::read(&self.store, &self.nodes, wanted, at, ids, P_LABELS, &mut takes, &mut goes_on);
        match stopped {
            Some(for_memory) => Err(for_memory),
            None => Ok(runs),
        }
    }
}
