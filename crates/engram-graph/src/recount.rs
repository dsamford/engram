//! Range indexes whose count of the values they left out is not known, built
//! again in the background.
//!
//! An index says how many values it met that have no key in it, and 0 lets it
//! answer for all its nodes: `=` on a boolean, a page in its order. A file of
//! a version that did not count them all is adopted, for what it holds is
//! right, and its count is [`engram_store::LEFT_OUT_NOT_KNOWN`]: those roads
//! are shut to it, whatever is carried into it since, until it is built from
//! the records. Here it is, one at a time, by a thread of the server's
//! ([`Graph::build_again_one_not_counted`]):
//!
//! - THE OLD ONE SERVES MEANWHILE, and takes what is written. The new one,
//!   scanned at a point the change log is held from, is carried up to where
//!   the old one stands, and put in its place in one swap. From then on
//!   nothing carried from the old one is published over it
//!   ([`ranged_by_count`]).
//! - A composite has no file and takes its count from its parts. It is
//!   derived again once each of them is counted, and swapped the same way.
//! - THE ROOM is a build's, reserved before a record is read, and only what is
//!   free: nothing is let go of for it. Where there is none it is asked again
//!   once room has moved.
//! - The label's file is written again at the next persist, though it is named
//!   for the graph's set still. Stopped before that, or part way through a
//!   build, nothing was published or written, and the next start does it.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError};

use engram_observe::counted;
use engram_store::RangeIndex;

use crate::derived::{Slot, Snapshot};
use crate::schema::RangeIndexDef;
use crate::{CompositeLook, Graph, RangeDelta, RangeLook, Ranged, build_budget, counters, range_key, unkeep_slot};

/// How often an index built again is carried up to where the one it replaces
/// stands before it is given up: a reader may publish between the two.
const ROUNDS: usize = 8;

/// How often one index is built again and given up before it is left as it is
/// until the next start: under a load that outruns its change log, each try
/// reads its label for nothing.
const TRIES: u8 = 3;

/// Which of two snapshots of one index is kept whatever their stamps: one
/// whose count is known, over one whose is not.
pub(crate) fn by_count(new: &RangeIndex, held: &RangeIndex) -> Ordering {
    new.left_out_is_known().cmp(&held.left_out_is_known())
}

/// [`by_count`] of two snapshots of a range index's slot.
pub(crate) fn ranged_by_count(new: &Ranged, held: &Ranged) -> Ordering {
    by_count(&new.index, &held.index)
}

/// What a graph keeps of this work.
#[derive(Default)]
pub(crate) struct Recounts {
    /// Its indexes held whose count is not known, as last looked: its part of
    /// [`counters::INDEXES_TO_BUILD_AGAIN`].
    left: AtomicU64,
    /// Those of them given up until the next start ([`TRIES`]): its part of
    /// [`counters::INDEXES_GIVEN_UP`].
    left_as_they_are: AtomicU64,
    run: Mutex<Run>,
    /// How often each was built and given up ([`TRIES`]).
    given_up: Mutex<BTreeMap<Vec<u32>, u8>>,
    /// The label and property of each index built again whose file is still
    /// the one it was adopted from.
    files: Mutex<BTreeSet<(u32, u32)>>,
}

/// One pass through them, from the first to the last.
#[derive(Default)]
struct Run {
    /// How many it has built, while it runs.
    built: Option<u64>,
    /// The room in which none of what is left could be built.
    declined_in: Option<(u64, u64)>,
}

impl Recounts {
    fn note_left(&self, now: u64) {
        let before = self.left.swap(now, Relaxed);
        counters::INDEXES_TO_BUILD_AGAIN.fetch_add(now, Relaxed);
        counters::INDEXES_TO_BUILD_AGAIN.fetch_sub(before, Relaxed);
    }

    /// `now` of them are given up: whether that is more than before.
    fn note_left_as_they_are(&self, now: u64) -> bool {
        let before = self.left_as_they_are.swap(now, Relaxed);
        counters::INDEXES_GIVEN_UP.fetch_add(now, Relaxed);
        counters::INDEXES_GIVEN_UP.fetch_sub(before, Relaxed);
        now > before
    }

    /// Whether the file of `label`'s index over `prop` is one its index has
    /// been built again since: written again though its set stands.
    fn owes_a_file(&self, label: u32, prop: u32) -> bool {
        self.files.lock().unwrap_or_else(PoisonError::into_inner).contains(&(label, prop))
    }

    /// `written` is the file of `label`'s index over `prop` now.
    fn file_written(&self, label: u32, prop: u32, written: &RangeIndex) {
        if written.left_out_is_known() {
            self.files.lock().unwrap_or_else(PoisonError::into_inner).remove(&(label, prop));
        }
    }
}

impl Drop for Recounts {
    fn drop(&mut self) {
        self.note_left(0);
        self.note_left_as_they_are(0);
    }
}

/// An index to be built again.
enum Uncounted {
    /// By its key in the range indexes' cache.
    Range(u64),
    /// By its label's token and its properties'.
    Composite(Vec<u32>),
}

impl Uncounted {
    /// Its label's token and its properties'.
    fn name(&self) -> Vec<u32> {
        match self {
            Uncounted::Range(key) => vec![(key >> 32) as u32, (key & 0xFFFF_FFFF) as u32],
            Uncounted::Composite(key) => key.clone(),
        }
    }
}

/// What one visit of [`Graph::build_again_one_not_counted`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BuiltAgain {
    /// A pass began at this visit: how many indexes it is to build.
    pub begun: Option<u64>,
    /// One index was built and stands in the old one's place.
    pub built: bool,
    /// The pass is over: how many it built.
    pub ended: Option<u64>,
    /// One more was given up at this visit: how many are now, until the next
    /// start.
    pub given_up: Option<u64>,
}

impl Graph {
    /// Build again one index this graph holds whose count of what it left out
    /// is not known (this module), the smallest that has room, while `may`
    /// says so: asked once, before it is begun. The caller's cancel flag
    /// ([`crate::with_cancel`]) ends a build part way, and nothing of it is
    /// kept. How many are left is told in any case.
    pub fn build_again_one_not_counted(&self, may: &dyn Fn() -> bool) -> BuiltAgain {
        let owed = self.not_counted();
        self.recounts.note_left(owed.len() as u64);
        let mut run = self.recounts.run.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = BuiltAgain::default();
        self.note_given_up_among(&owed);
        if owed.is_empty() {
            out.ended = run.built.take();
            return out;
        }
        if !self.incremental_caches.get() || run.declined_in == Some(build_budget::room_epoch()) || !may() {
            return out;
        }
        if run.built.is_none() {
            run.built = Some(0);
            out.begun = Some(owed.len() as u64);
        }
        out.built = self.under_maintenance_view(|| owed.iter().any(|one| self.build_again(one))).unwrap_or(false);
        // One stopped was not declined: it is begun again once it may. The room
        // as it is now: a build that was given up gave its own back, and is no
        // reason to try again.
        run.declined_in = (!out.built && !crate::cancel::cancel_requested()).then(build_budget::room_epoch);
        if out.built {
            counted!("graph.an index whose count of what it left out was not known was built again");
            counters::INDEXES_BUILT_AGAIN.fetch_add(1, Relaxed);
            run.built = run.built.map(|n| n + 1);
            self.recounts.note_left(self.not_counted().len() as u64);
        }
        out.given_up = self.note_given_up_among(&owed);
        out
    }

    /// Tell how many of `owed` are given up until the next start: that many,
    /// where it is more than was told before. One that was built otherwise since,
    /// or dropped, is none of `owed`.
    fn note_given_up_among(&self, owed: &[Uncounted]) -> Option<u64> {
        let given_up = {
            let times = self.recounts.given_up.lock().unwrap_or_else(PoisonError::into_inner);
            owed.iter().filter(|one| times.get(&one.name()).is_some_and(|n| *n >= TRIES)).count() as u64
        };
        self.recounts.note_left_as_they_are(given_up).then_some(given_up)
    }

    /// This graph's own part of the two figures: how many are to be built again,
    /// and how many of those are given up.
    #[cfg(test)]
    pub(crate) fn recounts_for_test(&self) -> (u64, u64) {
        (self.recounts.left.load(Relaxed), self.recounts.left_as_they_are.load(Relaxed))
    }

    /// Whether the file of `label`'s index over `prop` is to be written again
    /// though its header names the graph's set: its index was built again since,
    /// or the open refused what is in it.
    pub(crate) fn owes_a_range_file(&self, label: u32, prop: u32) -> bool {
        let (realm, ns) = self.coordinate();
        self.recounts.owes_a_file(label, prop) || self.store.index_file_not_loaded(realm, ns, label, prop)
    }

    /// `written` is the file of `label`'s index over `prop` now.
    pub(crate) fn range_file_written(&self, label: u32, prop: u32, written: &RangeIndex) {
        let (realm, ns) = self.coordinate();
        self.recounts.file_written(label, prop, written);
        self.store.note_index_file_written(realm, ns, label, prop);
    }

    /// The indexes held whose count is not known: the range indexes, the
    /// smallest first, then the composites, which wait for them.
    fn not_counted(&self) -> Vec<Uncounted> {
        let mut ranges: Vec<(usize, u64)> = self
            .range_cache
            .load()
            .iter()
            .filter_map(|(key, slot)| {
                let held = slot.peek();
                let index = &held.as_ref()?.value.index;
                (!index.left_out_is_known()).then(|| (index.approx_bytes(), *key))
            })
            .collect();
        ranges.sort_unstable();
        let mut composites: Vec<(usize, Vec<u32>)> = self
            .composite_cache
            .load()
            .iter()
            .filter_map(|(key, slot)| {
                let held = slot.peek();
                let index = &held.as_ref()?.value;
                (!index.left_out_is_known()).then(|| (index.approx_bytes(), key.clone()))
            })
            .collect();
        composites.sort_unstable();
        let ranges = ranges.into_iter().map(|(_, key)| Uncounted::Range(key));
        ranges.chain(composites.into_iter().map(|(_, key)| Uncounted::Composite(key))).collect()
    }

    /// Build `one` again: whether it stands, counted, in its slot.
    fn build_again(&self, one: &Uncounted) -> bool {
        if crate::cancel::cancel_requested() {
            return false;
        }
        let tried = self.recounts.given_up.lock().unwrap_or_else(PoisonError::into_inner).get(&one.name()).copied();
        if tried.is_some_and(|times| times >= TRIES) {
            return false;
        }
        match one {
            Uncounted::Range(key) => self.build_range_again(*key),
            Uncounted::Composite(key) => self.derive_composite_again(key),
        }
    }

    /// The index of `name` ([`Uncounted::name`]) was built again and given up.
    fn note_given_up(&self, name: Vec<u32>) {
        counted!("graph.an index built again was given up: the one it replaces went on without it");
        *self.recounts.given_up.lock().unwrap_or_else(PoisonError::into_inner).entry(name).or_default() += 1;
    }

    fn build_range_again(&self, key: u64) -> bool {
        let (label_token, token) = ((key >> 32) as u32, (key & 0xFFFF_FFFF) as u32);
        let label_token = (label_token != u32::MAX).then_some(label_token);
        if self.is_encrypted_token(token) || (label_token.is_some() && !self.label_scoped_indexes.get()) {
            return false;
        }
        let Ok(prop) = self.token_name("prop:", token) else {
            return false;
        };
        let Ok(label) = label_token.map(|l| self.token_name("lbl:", l)).transpose() else {
            return false;
        };
        let look = self.range_index_look_or_anew(&prop, label.as_deref(), true);
        if !matches!(look, RangeLook::Index(_)) || !self.range_is_counted(key) {
            return false;
        }
        if let Some(l) = label_token {
            // The copy it was adopted from, which a slot let go of would
            // adopt again, and its file, which no persist would look at.
            let (realm, ns) = self.coordinate();
            self.store.forget_persisted_scoped_index(realm, ns, l, token);
            self.recounts.files.lock().unwrap_or_else(PoisonError::into_inner).insert((l, token));
            self.found_named_for.lock().unwrap_or_else(PoisonError::into_inner).1.remove(&(l, token));
            self.written_beside.lock().unwrap_or_else(PoisonError::into_inner).remove(&(l, token));
            *self.range_sidecars_looked.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }
        true
    }

    /// Whether the range index of cache key `key` is held and its count known.
    fn range_is_counted(&self, key: u64) -> bool {
        self.range_cache
            .load()
            .get(&key)
            .is_some_and(|slot| slot.peek().as_ref().is_some_and(|held| held.value.index.left_out_is_known()))
    }

    /// Derive the composite of `key` again, each of its parts being counted.
    fn derive_composite_again(&self, key: &[u32]) -> bool {
        let Some((&label, props)) = key.split_first() else {
            return false;
        };
        if !props.iter().all(|p| self.range_is_counted(range_key(Some(label), *p))) {
            return false;
        }
        let Ok(label) = self.token_name("lbl:", label) else {
            return false;
        };
        let Ok(props) = props.iter().map(|p| self.token_name("prop:", *p)).collect::<Result<Vec<String>, _>>() else {
            return false;
        };
        self.composite_index_or_anew(&label, &props, true).is_some()
            && self
                .composite_cache
                .load()
                .get(key)
                .is_some_and(|slot| slot.peek().as_ref().is_some_and(|held| held.value.left_out_is_known()))
    }

    /// Put `built`, a range index made anew, in `slot`: carried over what the
    /// property's log holds since its stamp until it stands no lower than the
    /// one there. The caller holds the log from that stamp. The index
    /// published and its stamp; `None` where the slot was emptied meanwhile,
    /// the log no longer reaches it, or readers kept publishing past it.
    pub(crate) fn publish_counted(
        &self,
        slot: &Slot<Ranged>,
        token: u32,
        scope: Option<u32>,
        built: Snapshot<Ranged>,
    ) -> Option<(Arc<RangeIndex>, u64)> {
        let mut from = built;
        for _ in 0..ROUNDS {
            let Some(held) = slot.load() else { break };
            if from.at >= held.at && slot.publish_preferring(from.at, Arc::clone(&from.value), &ranged_by_count) {
                return Some((Arc::clone(&from.value.index), from.at));
            }
            let (at, value) = match self.range_index_delta(token, scope, &from) {
                None => break,
                Some(RangeDelta::Unchanged(at, mark)) => (at, Ranged { index: Arc::clone(&from.value.index), mark }),
                Some(RangeDelta::Changed(at, next)) => (at, next),
            };
            from = Snapshot { at, value: Arc::new(value) };
        }
        self.note_given_up(Uncounted::Range(range_key(scope, token)).name());
        None
    }

    /// Put `built`, the composite of `key` derived anew, in `slot`, carried as
    /// a stale one is where the one there was published past it.
    pub(crate) fn publish_composite_counted(&self, key: &[u32], slot: &Slot<RangeIndex>, built: Snapshot<RangeIndex>) {
        if slot.publish_preferring(built.at, Arc::clone(&built.value), &by_count) {
            return;
        }
        for _ in 0..ROUNDS {
            // It publishes what it carried, by the same preference.
            match self.composite_caught_up(key, slot, &built) {
                CompositeLook::Current | CompositeLook::Carried(_) => {}
                CompositeLook::LabelWritten | CompositeLook::LogGone | CompositeLook::PastTheBound => break,
            }
            if slot.load().is_some_and(|held| held.value.left_out_is_known()) {
                return;
            }
        }
        self.note_given_up(key.to_vec());
    }

    /// Let go of what is held in memory of a dropped index, `label`'s over
    /// `props`: created again, it is built from the records, and never the one
    /// held before. A property's own index stays where another declaration of
    /// the label's names it, unless its count is not known: it goes then with
    /// its file.
    pub(crate) fn let_go_of_a_dropped_range_index(&self, label: &str, props: &[String]) {
        let Some(lt) = self.token_peek("lbl:", &self.labels, label) else {
            return;
        };
        let still: Vec<RangeIndexDef> = self.scan_range_indexes().into_iter().filter(|d| d.label == label).collect();
        let tokens: Vec<Option<u32>> = props.iter().map(|p| self.token_peek("prop:", &self.props, p)).collect();
        for (p, token) in props.iter().zip(&tokens) {
            let Some(token) = *token else { continue };
            let key = range_key(Some(lt), token);
            let Some(slot) = self.range_cache.load().get(&key).cloned() else {
                continue;
            };
            let held = slot.load();
            let counted = held.as_ref().is_none_or(|h| h.value.index.left_out_is_known());
            let declared = still.iter().any(|d| d.props.contains(p));
            if declared && counted {
                continue;
            }
            if declared {
                self.remove_scoped_range_sidecar(lt, token);
            }
            unkeep_slot(&self.range_cache, &key, &slot);
            if let Some(held) = held {
                self.note_index_retracted(held.value.index.approx_bytes() as u64);
            }
            counted!("graph.a dropped range index was let go of in memory");
        }
        let Some(tokens) = tokens.into_iter().collect::<Option<Vec<u32>>>().filter(|t| t.len() > 1) else {
            return;
        };
        let mut key = vec![lt];
        key.extend(tokens);
        let Some(slot) = self.composite_cache.load().get(&key).cloned() else {
            return;
        };
        let held = slot.load();
        let counted = held.as_ref().is_none_or(|h| h.value.left_out_is_known());
        if counted && still.iter().any(|d| d.props == props) {
            return;
        }
        unkeep_slot(&self.composite_cache, &key, &slot);
        if let Some(held) = held {
            self.note_index_retracted(held.value.approx_bytes() as u64);
        }
        counted!("graph.a dropped composite index was let go of in memory");
    }
}
