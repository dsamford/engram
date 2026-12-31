//! A DECLARED INDEX OVER A PROPERTY OF THE RELATIONSHIPS OF ONE TYPE, as a statement seeks by it:
//! the relationships that may hold a value, or one of a range, by their ids.
//!
//! WHAT IT GIVES ARE CANDIDATES. One too many costs a read; one too few would be a wrong answer.
//! Who asks reads each through [`Graph::rel`], as the transaction and the session see it, and asks it
//! the pattern's and the WHERE's own conditions.
//!
//! It is held in memory alone, made by the first statement that seeks by it and carried forward from
//! the log of what changed of the relationships' properties, as the other indexes over them are.
//! A type and a label are numbered apart, so it is kept apart from the labels' indexes too.
//!
//! A TRANSACTION'S VIEW OF ITS SNAPSHOT asks its graph's index, which says what is committed now. What a
//! value was at the snapshot and is no more is not found under it, so every relationship whose property
//! has changed since is a candidate besides, whatever it held ([`Graph::rels_by_value`]).
//!
//! It is the index's first property that is held: an index over several gives candidates by it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::Value;
use engram_observe::counted;
use engram_store::record::{PropertyId, get_property};
use engram_store::{IndexDef, IndexKey, RangeIndex};

use crate::build_budget::{self, ScanStop};
use crate::derived::{Slot, Snapshot, slot_in};
use crate::seek_builds::{Wanted, is_due, is_folded_by_this_thread};
use crate::{ACTIVE_TXN, Graph, GraphError, P_TYPE, TXN_TOUCHED, decode_prop_opt};

/// The type's number and the property's.
pub(crate) type RelIndexKey = (u32, u32);

/// The indexes over relationships a graph holds.
pub(crate) type RelIndexCache = BTreeMap<RelIndexKey, Arc<Slot<RelIndex>>>;

/// How many are held at once: past it the one asked for least recently is let go of.
const REL_INDEXES_MOST: usize = 64;

/// The most relationships changed since a transaction's snapshot that are candidates besides.
const CHANGED_SINCE_MOST: usize = 1_024;

/// The changes a property's log holds before those every index has are dropped from it: a transaction
/// begun before the last catch-up still finds what changed since its snapshot.
const LOG_KEPT: usize = 4_096;

/// What an entry holds in memory besides its key's heap: the key, and the relationship's id beside it.
const ENTRY_BYTES: u64 = 64;

/// How much more room a build asks for at a time.
const BUILD_STEP: u64 = 16 << 20;

/// An index over a property of the relationships of one type.
#[derive(Debug)]
pub(crate) struct RelIndex {
    index: RangeIndex,
    /// The clock from which the property's log says every change: when this one's build began.
    known_from: u64,
}

/// How many rows of a column are walked at the cost of one record read by its id: a bound that is
/// reckoned, a column's blocks being read whole and a record alone.
pub(crate) const ROWS_TO_A_RECORD: u64 = 32;

/// The entries of an index as they are gathered.
#[derive(Default)]
struct Gathered {
    entries: Vec<(IndexKey, Vec<u8>)>,
    /// Those that have the property and a value under no key.
    left_out: u64,
    /// About what `entries` holds.
    bytes: u64,
}

impl Gathered {
    fn take(&mut self, body: &[u8], tagged: &[u8]) {
        let Some(key) = IndexKey::from_tagged(tagged) else {
            self.left_out += 1;
            return;
        };
        let heap = if let IndexKey::Str(s) = &key { s.len() as u64 } else { 0 };
        self.bytes += ENTRY_BYTES + heap;
        self.entries.push((key, body.to_vec()));
    }
}

/// The room a build has reserved, and its stop.
pub(crate) struct BuildHold {
    room: build_budget::Reservation,
    stop: ScanStop,
    no_room: bool,
}

impl BuildHold {
    /// The first of a build's room; `None` where there is none.
    pub(crate) fn begun() -> Option<BuildHold> {
        let room = build_budget::reserve(build_budget::small_build_bytes(), 0).ok()?;
        Some(BuildHold { room, stop: ScanStop::build(), no_room: false })
    }

    /// Whether the build goes on, told what its entries hold and what its read holds: its room grown
    /// past both.
    pub(crate) fn goes_on(&mut self, entries: u64, read: u64) -> bool {
        // The entries are sorted into the index beside those gathered.
        let held = entries.saturating_mul(2).saturating_add(read);
        self.room.measured(held);
        while !self.no_room && held > self.room.bytes() {
            self.no_room = !self.room.extend(BUILD_STEP);
        }
        !self.no_room && self.stop.look(held)
    }
}

/// The keys from the first to before the second.
pub(crate) type KeyRange = (IndexKey, IndexKey);

/// What the thread's transaction reads at, if one is open.
fn snapshot() -> Option<u64> {
    ACTIVE_TXN.with(|t| t.borrow().as_ref().map(engram_store::Transaction::snapshot_ts))
}

/// Whether `record` is a relationship's of the type `ty`.
fn is_of(record: &[u8], ty: u32) -> bool {
    let of = get_property(record, P_TYPE).as_deref().and_then(decode_prop_opt);
    matches!(of, Some(Value::Int(t)) if t == i64::from(ty))
}

/// What `snap` holds, and whether nothing has it but its slot and the caller.
fn held_alone(snap: &Arc<Snapshot<RelIndex>>) -> (u64, bool) {
    let alone = Arc::strong_count(snap) <= 2 && Arc::strong_count(&snap.value) == 1;
    (snap.value.index.approx_bytes() as u64, alone)
}

/// An id's bytes, as the relationships' records and the log name it.
fn id_of(body: &[u8]) -> Option<u64> {
    <[u8; 8]>::try_from(body).ok().map(u64::from_be_bytes)
}

impl Graph {
    /// The relationships of type `ty` that may have a `prop` in one of `ranges`, by their ids,
    /// ascending and each once. `None` where no index says, or it names more than `most`.
    /// `by_a_digest`, where a range is of values with no order: not asked of an index that left one out.
    pub(crate) fn rels_by_value(
        &self,
        ty: &str,
        prop: &str,
        ranges: &[KeyRange],
        by_a_digest: bool,
        most: usize,
    ) -> Result<Option<Vec<u64>>, GraphError> {
        let Some(at) = self.view_ts() else {
            return self.rels_by_value_since(ty, prop, ranges, by_a_digest, most, snapshot());
        };
        // One declared at the snapshot and dropped since is not made again.
        let of = self.view_parent.get().and_then(std::sync::Weak::upgrade).filter(|graph| {
            graph.relationship_indexes_enabled() && graph.hint_catalogue().is_ok_and(|c| c.is_over_relationships(ty, prop))
        });
        match of {
            Some(graph) => graph.rels_by_value_since(ty, prop, ranges, by_a_digest, most, Some(at)),
            None => Ok(None),
        }
    }

    /// [`Graph::rels_by_value`] by this graph's own index; `since`, the clock what is asked for is read
    /// at, where that is not now.
    fn rels_by_value_since(
        &self,
        ty: &str,
        prop: &str,
        ranges: &[KeyRange],
        by_a_digest: bool,
        most: usize,
        since: Option<u64>,
    ) -> Result<Option<Vec<u64>>, GraphError> {
        // A view at an earlier point has no log of its own: it reads as without an index.
        if self.view_ts().is_some() || self.is_encrypted_property(prop) {
            return Ok(None);
        }
        let (Some(t), Some(p)) = (self.token_peek("typ:", &self.types, ty), self.token_peek("prop:", &self.props, prop)) else {
            return Ok(None);
        };
        let Some(held) = self.rel_index(t, p, ty, prop, true)? else {
            return Ok(None);
        };
        let index = &held.value.index;
        if by_a_digest && index.unindexable() > 0 {
            counted!("graph.relationship index not asked for a value with no order: it left one out");
            return Ok(None);
        }
        let mut named = 0usize;
        for (lo, hi) in ranges {
            named = named.saturating_add(index.range_count_capped(lo, hi, most));
            if named > most {
                counted!("graph.relationship index names more than a seek is worth");
                return Ok(None);
            }
        }
        let mut ids: Vec<u64> = ranges.iter().flat_map(|(lo, hi)| index.range(lo, hi).bodies).filter_map(|b| id_of(&b)).collect();
        if let Some(at) = since {
            let Some(changed) = self.rels_changed_since(p, at, held.value.known_from) else {
                counted!("graph.relationship index not asked: it is not known what changed since the transaction began");
                return Ok(None);
            };
            ids.extend(changed);
        }
        ids.sort_unstable();
        ids.dedup();
        counted!("graph.relationship index probed");
        Ok(Some(ids))
    }

    /// The relationships whose property `p` changed after `at`, or that the thread's transaction
    /// wrote. `None` where the log doesn't say every one, or there are more than are worth it.
    fn rels_changed_since(&self, p: u32, at: u64, known_from: u64) -> Option<BTreeSet<u64>> {
        // A commit the index was carried over may be visible and not in the log yet.
        if at < known_from || !self.settle_writers_visible_now() {
            return None;
        }
        let mut changed = self.txn_touched_rel_ids(p);
        let logs = self.rel_prop_log.borrow();
        let log = logs.get(&p).filter(|log| log.covers(at))?;
        for (_, (body, _)) in log.since(at) {
            changed.extend(id_of(body));
            if changed.len() > CHANGED_SINCE_MOST {
                return None;
            }
        }
        Some(changed)
    }

    /// The index over `ty`'s `prop`, current: held, carried forward or, where that `is_worth_it` to the
    /// statement, made. `None` where it is not, where there is no room to make it, and where it is left
    /// to the build thread, which is asked for one that is not worth it too.
    pub(crate) fn rel_index(&self, t: u32, p: u32, ty: &str, prop: &str, is_worth_it: bool) -> Result<Option<Arc<Snapshot<RelIndex>>>, GraphError> {
        // A commit whose rows a reader has seen has said so in the log.
        if !self.settle_writers_visible_now() {
            return Ok(None);
        }
        let slot = slot_in(&self.rel_index_cache, &(t, p), REL_INDEXES_MOST);
        slot.touch_for_statement();
        if let Some(held) = self.rel_index_current(&slot, (t, p), ty, prop)? {
            return Ok(Some(held));
        }
        let room = build_budget::room_epoch();
        if slot.declined_for(room) {
            return Ok(None);
        }
        // Without the type's relationships by their ids, which a transaction that has written is not
        // given, a build asks more records than its walk.
        if self.in_txn_with_writes() {
            counted!("graph.relationship index not made by a transaction that has written");
            return Ok(None);
        }
        let wanted = || Wanted::OfRelationships { ty: ty.to_string(), prop: prop.to_string() };
        if self.leaves_to_the_thread(self.rel_index_cost(t), wanted) || !is_worth_it {
            return Ok(None);
        }
        let Some(_building) = slot.enter_build_unless(&crate::cancel::cancel_requested) else {
            return Err(GraphError::Cancelled);
        };
        // Another worker may have made it meanwhile.
        if let Some(held) = self.rel_index_current(&slot, (t, p), ty, prop)? {
            return Ok(Some(held));
        }
        self.index_build_seam();
        let Some(made) = self.rel_index_built(t, p, ty)? else {
            slot.note_declined(Some(room));
            build_budget::note_build_stopped(&|| format!("the index over ()-[:{ty}]-() ({prop})"));
            return Ok(None);
        };
        if !self.may_keep_build_over([p]) {
            return Ok(None);
        }
        slot.publish_snapshot(Arc::clone(&made));
        Ok(Some(made))
    }

    /// About as many records as making the index over a property of the relationships of type `t` costs
    /// to read ([`Graph::rel_index_built`]): hardly more than the type has, which the walk of them reads.
    fn rel_index_cost(&self, t: u32) -> u64 {
        let (own, all) = (self.type_edge_count(&Some(vec![t])), self.count_all_rels());
        if own.saturating_mul(ROWS_TO_A_RECORD) <= all { own } else { own.saturating_add(all) / ROWS_TO_A_RECORD }
    }

    /// Whether the relationships of each of `types` can be sought by `prop` now: an index is held, or was
    /// made here for it, which it is where that `is_worth_it`.
    pub(crate) fn is_sought_by_an_index(&self, types: &[String], prop: &str, is_worth_it: bool) -> Result<bool, GraphError> {
        if self.is_encrypted_property(prop) || self.view_ts().is_some() {
            return Ok(false);
        }
        let Some(p) = self.token_peek("prop:", &self.props, prop) else {
            return Ok(false);
        };
        for ty in types {
            let Some(t) = self.token_peek("typ:", &self.types, ty) else {
                return Ok(false);
            };
            if self.rel_index(t, p, ty, prop, is_worth_it)?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// What `slot` holds, carried over what changed since. `None` where it has to be made.
    fn rel_index_current(&self, slot: &Slot<RelIndex>, (t, p): RelIndexKey, ty: &str, prop: &str) -> Result<Option<Arc<Snapshot<RelIndex>>>, GraphError> {
        let Some(held) = slot.load() else {
            return Ok(None);
        };
        if held.at >= self.rel_prop_epoch(p) && !is_folded_by_this_thread(&held.value.index) {
            return Ok(Some(held));
        }
        let mut changed: BTreeSet<u64> = BTreeSet::new();
        // The stamp is below every writer in flight, read in the section the changes are.
        let (delta, at) = {
            let logs = self.rel_prop_log.borrow();
            let Some(log) = logs.get(&p).filter(|log| log.covers(held.at)) else {
                return Ok(None);
            };
            (log.delta_since(held.at), self.fenced(log.epoch()))
        };
        for (_, (body, _)) in delta.iter() {
            changed.extend(id_of(body));
        }
        let mut changes: BTreeMap<Vec<u8>, Option<IndexKey>> = BTreeMap::new();
        let mut left_out = 0u64;
        for (i, id) in changed.into_iter().enumerate() {
            if crate::cancel::every(i as u32) && crate::cancel::cancel_requested() {
                return Err(GraphError::Cancelled);
            }
            let body = id.to_be_bytes().to_vec();
            let record = self.store.get(&self.rels, &body).filter(|record| is_of(record, t));
            let value = record.as_deref().and_then(|record| get_property(record, PropertyId(p)));
            let key = value.as_deref().and_then(IndexKey::from_tagged);
            left_out += u64::from(value.is_some() && key.is_none());
            changes.insert(body, key);
        }
        let at = at.max(held.at);
        let Some(index) = held.value.index.with_changes_folding_at(&changes, at, usize::MAX) else {
            return Ok(None);
        };
        counted!("graph.relationship index carried forward");
        let mut index = index.having_met(left_out);
        // One at a time folds (`crate::seek_builds`).
        let due = is_due(&index);
        let turn = if due { slot.try_enter_build() } else { None };
        let wanted = || Wanted::OfRelationships { ty: ty.to_string(), prop: prop.to_string() };
        if turn.is_some() && !self.leaves_to_the_thread(index.len_at_most() as u64 / ROWS_TO_A_RECORD, wanted) {
            index = self.folded(index);
        }
        let value = Arc::new(RelIndex { index, known_from: held.value.known_from });
        let next = Arc::new(Snapshot { at, value });
        if due && turn.is_none() {
            return Ok(Some(next));
        }
        slot.publish_snapshot_outranking(Arc::clone(&next), &|new, old| new.index.overlay_len() < old.index.overlay_len());
        let long = self.rel_prop_log.borrow().get(&p).is_some_and(|log| log.len() > LOG_KEPT);
        if long {
            self.prune_rel_prop_log(p);
        }
        Ok(Some(next))
    }

    /// The index over the property `p` of the relationships of type `t`, read from the store. `None`
    /// where its room would pass the memory builds may take.
    ///
    /// WHICH RELATIONSHIPS ARE THE TYPE'S is had by their ids from the adjacency, which says a
    /// relationship's type and reads no record. A type that is small beside the graph is then read by
    /// its own records, and any other by the property's column over every relationship, those that are
    /// not among the ids passed over. Only where the ids are not to be had, a type past what an
    /// adjacency table may hold, is the record of each relationship with the property asked for its type.
    fn rel_index_built(&self, t: u32, p: u32, ty: &str) -> Result<Option<Arc<Snapshot<RelIndex>>>, GraphError> {
        // The log before the clock and the clock before the read: what is written after is in the log.
        self.rel_prop_log.borrow_mut().entry(p).or_insert_with(|| self.new_rel_prop_log());
        let at = self.store.now_ts();
        let Some(mut hold) = BuildHold::begun() else {
            return Ok(None);
        };
        // Those there at the clock, and any made or taken away since: a commit at or below it has said
        // what it made.
        let own = if self.settle_writers_visible_now() { self.rel_members(&[ty.to_string()])?.map(|(ids, _, _)| ids) } else { None };
        let gathered = match &own {
            Some(ids) if (ids.len() as u64).saturating_mul(ROWS_TO_A_RECORD) <= self.count_all_rels() => {
                self.rel_entries_by_the_type(ids, p, at, &mut hold)
            }
            _ => self.rel_entries_by_the_property(t, own.as_ref().map(|ids| ids.as_slice()), p, at, &mut hold),
        };
        let Some(Gathered { entries, left_out, .. }) = gathered else {
            // A statement stopped ends; a build stopped for room is done without.
            return if crate::cancel::cancel_requested() { Err(GraphError::Cancelled) } else { Ok(None) };
        };
        counted!("graph.relationship index built");
        self.widen_rel_prop_log(p, entries.len());
        let index = RangeIndex::from_entries(IndexDef::new(p, PropertyId(p)), at, entries, left_out);
        let at_or_below = self.fenced(at);
        Ok(Some(Arc::new(Snapshot { at: at_or_below, value: Arc::new(RelIndex { index, known_from: at }) })))
    }

    /// The entries of the relationships `ids`, by their records. `None` where the build was stopped.
    fn rel_entries_by_the_type(&self, ids: &[u64], p: u32, at: u64, hold: &mut BuildHold) -> Option<Gathered> {
        let mut gathered = Gathered::default();
        for (i, id) in ids.iter().enumerate() {
            if crate::cancel::every(i as u32) && !hold.goes_on(gathered.bytes, 0) {
                return None;
            }
            counted!("graph.relationship records read to make an index");
            let body = id.to_be_bytes();
            let record = self.store.get_at(&self.rels, &body, at);
            if let Some(tagged) = record.as_deref().and_then(|record| get_property(record, PropertyId(p))) {
                gathered.take(&body, &tagged);
            }
        }
        hold.goes_on(gathered.bytes, 0).then_some(gathered)
    }

    /// The entries of type `t` by the property's column: `own`, the type's relationships by their ids,
    /// ascending, or without them the record of each asked. `None` where the build was stopped.
    fn rel_entries_by_the_property(&self, t: u32, own: Option<&[u64]>, p: u32, at: u64, hold: &mut BuildHold) -> Option<Gathered> {
        let bytes = std::cell::Cell::new(0u64);
        let mut gathered = Gathered::default();
        let whole = self.store.scan_column_each(
            &self.rels,
            &[],
            p,
            at,
            &mut |read| hold.goes_on(bytes.get(), read),
            &mut |body, tagged| {
                let is_own = match own {
                    Some(ids) => id_of(body).is_some_and(|id| ids.binary_search(&id).is_ok()),
                    None => {
                        counted!("graph.relationship records read to make an index");
                        self.store.get_at(&self.rels, body, at).is_some_and(|record| is_of(&record, t))
                    }
                };
                if is_own {
                    gathered.take(body, tagged);
                    bytes.set(gathered.bytes);
                }
            },
        );
        (whole && hold.goes_on(gathered.bytes, 0)).then_some(gathered)
    }

    /// REGISTER THE RELATIONSHIPS OF `types` WHOLE for the commit of a transaction that validates what
    /// it reads: each of them as read, and their types' ranges. The walk of a type reads every one, and
    /// so notices a value set or taken away beside it; a seek reads its candidates, and one that comes
    /// to hold the value sought is none. Once a transaction for each type. `false` where the
    /// relationships are not at hand to be registered: the walk is to answer.
    pub(crate) fn note_rels_whole(&self, types: &[String]) -> Result<bool, GraphError> {
        let tokens: Vec<u32> = types.iter().filter_map(|ty| self.token_peek("typ:", &self.types, ty)).collect();
        let noted = TXN_TOUCHED.with(|cell| cell.borrow().as_ref().is_some_and(|t| tokens.iter().all(|ty| t.rel_types_read.contains(ty))));
        if noted {
            return Ok(true);
        }
        let Some((ids, _, _)) = self.rel_members(types)? else {
            return Ok(false);
        };
        if self.records_hop_reads() {
            self.note_hop_type_read(types);
        }
        for (i, &id) in ids.iter().enumerate() {
            if crate::cancel::every(i as u32) && crate::cancel::cancel_requested() {
                return Err(GraphError::Cancelled);
            }
            self.note_rel_read(id);
        }
        TXN_TOUCHED.with(|cell| {
            if let Some(touched) = cell.borrow_mut().as_mut() {
                touched.rel_types_read.extend(tokens);
            }
        });
        counted!("graph.a transaction registered a type's relationships whole");
        Ok(true)
    }

    /// The oldest stamp an index over the relationships' property `p` stands at, which its log is kept from.
    pub(crate) fn rel_index_log_floor(&self, p: u32) -> Option<u64> {
        let cache = self.rel_index_cache.load();
        cache.iter().filter(|((_, of), _)| *of == p).filter_map(|(_, slot)| slot.load().map(|held| held.at)).min()
    }

    /// Let go of what every index over relationships holds: their log is not to be believed.
    pub(crate) fn retract_rel_indexes(&self) {
        for slot in self.rel_index_cache.load().values() {
            slot.retract();
        }
    }

    /// Let go of the indexes over relationships that are not `kept`: the property was encrypted, or no
    /// index over it is declared any more. One being made publishes into a slot nothing finds.
    pub(crate) fn let_go_of_rel_indexes(&self, kept: &dyn Fn(u32, u32) -> bool) {
        self.rel_index_cache.rcu(|cache| {
            let mut next = (**cache).clone();
            next.retain(|(t, p), _| kept(*t, *p));
            next
        });
    }

    /// Let go of the indexes over relationships that no declaration names now.
    pub(crate) fn let_go_of_undeclared_rel_indexes(&self) {
        if self.rel_index_cache.load().is_empty() {
            return;
        }
        let Ok(declared) = self.hint_catalogue() else {
            self.rel_index_cache.store(Arc::default());
            return;
        };
        let still: BTreeSet<RelIndexKey> = declared
            .over_relationships()
            .filter_map(|(ty, prop)| Some((self.token_peek("typ:", &self.types, ty)?, self.token_peek("prop:", &self.props, prop)?)))
            .collect();
        self.let_go_of_rel_indexes(&|t, p| still.contains(&(t, p)));
    }

    /// The indexes over relationships that no statement holds and no build is making, each with what
    /// it holds and its hot stamp: what the memory reclaim may let go of.
    pub(crate) fn rel_indexes_alone(&self) -> Vec<(RelIndexKey, u64, u64)> {
        let mut alone = Vec::new();
        for (key, slot) in self.rel_index_cache.load().iter() {
            if slot.try_enter_build().is_none() {
                continue;
            }
            if let Some((held, true)) = slot.load().map(|snap| held_alone(&snap)) {
                alone.push((*key, held, slot.hot_stamp()));
            }
        }
        alone
    }

    /// Let go of the index `key` for the memory reclaim, if no statement took it and no build began
    /// since it was picked: what it held. The next seek of it makes it again, where there is room.
    pub(crate) fn let_go_of_rel_index(&self, key: RelIndexKey) -> Option<u64> {
        let slot = self.rel_index_cache.load().get(&key).cloned()?;
        let _build = slot.try_enter_build()?;
        let snap = slot.load()?;
        let (held, alone) = held_alone(&snap);
        if !alone {
            counted!("graph.relationship index kept: a statement took it after it was picked under memory pressure");
            return None;
        }
        if !slot.retract_if(&snap) {
            return None;
        }
        counted!("graph.relationship index let go of under memory pressure");
        let nth = crate::counters::DECLARED_INDEXES_LET_GO_UNDER_PRESSURE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if nth <= 10 || nth.is_multiple_of(1000) {
            engram_observe::log_warn!(
                "[engram-graph] let go of the index over ()-[:{}]-() ({}) ({} MB) in realm {} namespace {} under memory \
                 pressure (#{nth}): its next seek makes it again where there is room",
                self.known_name("typ:", key.0),
                self.known_name("prop:", key.1),
                held >> 20,
                self.realm().0,
                self.namespace().0
            );
        }
        Some(held)
    }

    /// How many indexes over relationships are held, and about how many bytes they are.
    pub(crate) fn rel_indexes_held(&self) -> (usize, usize) {
        let cache = self.rel_index_cache.load();
        let held = cache.values().filter_map(|slot| slot.load()).map(|held| held.value.index.approx_bytes());
        held.fold((0, 0), |(n, bytes), one| (n + 1, bytes + one))
    }
}
