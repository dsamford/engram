//! A POINT INDEX: the nodes whose property is a point, by where the point is, as a statement seeks by
//! it: those that may lie in a box.
//!
//! WHAT IT GIVES ARE CANDIDATES. One too many costs a read; one too few would be a wrong answer. Who
//! asks reads each as the transaction and the session see it and asks it the statement's own condition.
//!
//! THE KEY IS ONE NUMBER: the coordinate system, then x and y woven bit by bit, so that a box is a few
//! ranges of it ([`cover`]). Each coordinate is first taken down to one of 2^31 steps ([`Extent`]): of
//! two coordinates the lesser is never at the later step, so what lies in a box lies in the box of the
//! steps. That is what the index stands on. The steps are laid evenly, over the Earth, or in a plane
//! over where nearly all the points were as the index was made and ten times as far about
//! ([`Extent::over`]); what lies outside of that is at the first step or the last, and where much has
//! come to lie there the index is made again. The third coordinate is asked of the candidates.
//!
//! A NODE THAT HAS NO POINT THERE, nothing or another value, is not in it: what is asked of a distance or
//! a box is null of such a node, and null keeps no row. So it is asked for a condition that every row has
//! to satisfy, and for none that stands under an OR, a NOT, an `IS NULL` or in another function.
//!
//! IT IS OVER A PROPERTY AND NOT OVER A LABEL: every node's that has it, so that nothing but a write of
//! the property makes it older, and a node given the label is found. The label is asked of the
//! candidates too; which labels are declared says what may be sought.
//!
//! It is held in memory alone, made by the first statement that seeks by it and carried forward from the
//! property's log, as the index over relationships is ([`crate::rel_index`]), whose rule for a
//! transaction it follows.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use engram_cypher::{PointValue, Srid, Value};
use engram_observe::counted;
use engram_store::record::{PropertyId, get_property};
use engram_store::{IndexDef, IndexKey, RangeIndex};

use crate::derived::{Slot, Snapshot, slot_in};
use crate::rel_index::{BuildHold, ROWS_TO_A_RECORD};
use crate::seek_builds::{Wanted, is_due, is_folded_by_this_thread};
use crate::{ACTIVE_TXN, Graph, GraphError, build_budget, decode_prop_opt};

/// The point indexes a graph holds, by their property's number.
pub(crate) type PointIndexCache = BTreeMap<u32, Arc<Slot<PointIndex>>>;

/// A point index: its entries, and the steps their keys were laid on, of each coordinate system.
#[derive(Debug)]
pub(crate) struct PointIndex {
    index: RangeIndex,
    laid: Laid,
    /// How many points outside of what the steps are laid over came since it was made.
    outside: usize,
}

/// As many points outside of that are never worth making it again.
const FEW_OUTSIDE: usize = 1_024;

impl PointIndex {
    /// Whether it is to be made again: more than an eighth of it came to lie where the steps don't tell
    /// one place from another.
    fn is_worn(&self) -> bool {
        self.outside > FEW_OUTSIDE && self.outside > self.index.len_at_most() / 8
    }
}

/// How many are held at once: past it the one asked for least recently is let go of.
const POINT_INDEXES_MOST: usize = 32;

/// The most nodes changed since a transaction's snapshot that are candidates besides.
const CHANGED_SINCE_MOST: usize = 1_024;

/// About the most ranges a box is covered by. Fewer cover more that is not in it.
const RANGES_MOST: usize = 64;

/// What an entry holds in memory: the key, and the node's id beside it.
const ENTRY_BYTES: u64 = 64;

/// A box of one coordinate system: every point of it whose x and y are from the first to the last of
/// each, both included.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Area {
    pub(crate) of: Srid,
    pub(crate) x: (f64, f64),
    pub(crate) y: (f64, f64),
}

/// How many bits of a key say how far along a coordinate is.
const BITS: u32 = 31;

/// The last step.
const LAST: u32 = (1 << BITS) - 1;

/// What the steps of a coordinate are laid over.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Extent {
    from: f64,
    to: f64,
}

impl Extent {
    /// The step `c` is at: never an earlier one than that of a lesser number, since each of what is done
    /// here to a number keeps the order of two. A width past every number leaves the first step and the last.
    fn step(self, c: f64) -> u32 {
        if c <= self.from {
            return 0;
        }
        if c >= self.to {
            return LAST;
        }
        (((c - self.from) / (self.to - self.from) * f64::from(LAST)) as u32).min(LAST)
    }

    /// Of the points at `x` and `y`: each over where [`Extent::most_of`] says, and ten times as far to
    /// either side, where more may come. Points along a line, that differ in one of the two alone, have as
    /// much room in the other: laid over the line's own breadth, every box would be as high as the steps
    /// go, and a few squares cover none such closely. Whatever it gives, a lesser number is at no later step.
    fn over(x: Vec<f64>, y: Vec<f64>) -> (Extent, Extent) {
        const ABOUT: f64 = 10.0;
        let (x, y) = (Extent::most_of(x), Extent::most_of(y));
        let laid = |(low, high): (f64, f64), other: (f64, f64)| {
            let apart = if high > low { high - low } else { other.1 - other.0 };
            // Of points in one place, some room as well.
            let wide = apart.max(low.abs().max(high.abs()) * 1e-6).max(1e-9);
            let far = f64::MAX / 4.0;
            Extent { from: (low - ABOUT * wide).max(-far), to: (high + ABOUT * wide).min(far) }
        };
        (laid(x, y), laid(y, x))
    }

    /// From where to where `all` are, but for the hundredth of them that is least and the hundredth that
    /// is greatest, which may be anywhere. Of none, nought.
    fn most_of(mut all: Vec<f64>) -> (f64, f64) {
        let Some(last) = all.len().checked_sub(1) else {
            return (0.0, 0.0);
        };
        let few = last / 100;
        let low = *all.select_nth_unstable_by(few, f64::total_cmp).1;
        let high = *all.select_nth_unstable_by(last - few, f64::total_cmp).1;
        (low, high)
    }

    fn holds(self, c: f64) -> bool {
        (self.from..=self.to).contains(&c)
    }
}

/// The extents of x and y in each coordinate system, in the systems' order.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Laid([(Extent, Extent); 4]);

/// A coordinate system's place among the four.
fn number_of(srid: Srid) -> usize {
    match srid {
        Srid::Wgs84 => 0,
        Srid::Wgs84In3d => 1,
        Srid::Cartesian => 2,
        Srid::CartesianIn3d => 3,
    }
}

impl Laid {
    /// Over the Earth, and in a plane over where `points` are ([`Extent::over`]).
    fn over<'p>(points: impl Iterator<Item = &'p PointValue>) -> Laid {
        let earth = (Extent { from: -180.0, to: 180.0 }, Extent { from: -90.0, to: 90.0 });
        let (mut plane, mut space) = ((Vec::new(), Vec::new()), (Vec::new(), Vec::new()));
        for p in points {
            let of = match p.srid() {
                Srid::Cartesian => &mut plane,
                Srid::CartesianIn3d => &mut space,
                Srid::Wgs84 | Srid::Wgs84In3d => continue,
            };
            of.0.push(p.x());
            of.1.push(p.y());
        }
        Laid([earth, earth, Extent::over(plane.0, plane.1), Extent::over(space.0, space.1)])
    }

    /// Whether `p` is where the steps tell one place from another.
    fn holds(&self, p: &PointValue) -> bool {
        let (across, up) = self.0[number_of(p.srid())];
        across.holds(p.x()) && up.holds(p.y())
    }

    /// Where `p` is, as a key has it.
    fn place(&self, p: &PointValue) -> u64 {
        let n = number_of(p.srid());
        let (across, up) = self.0[n];
        ((n as u64) << (2 * BITS)) | woven(across.step(p.x()), up.step(p.y()))
    }
}

/// The bits of `c` at every other place, the last at the last.
fn spread(c: u32) -> u64 {
    let mut v = u64::from(c);
    for (by, mask) in [
        (16, 0x0000_FFFF_0000_FFFF_u64),
        (8, 0x00FF_00FF_00FF_00FF),
        (4, 0x0F0F_0F0F_0F0F_0F0F),
        (2, 0x3333_3333_3333_3333),
        (1, 0x5555_5555_5555_5555),
    ] {
        v = (v | (v << by)) & mask;
    }
    v
}

fn woven(x: u32, y: u32) -> u64 {
    (spread(x) << 1) | spread(y)
}

/// A woven number as an index has it, in its order.
fn key(woven: u64) -> IndexKey {
    IndexKey::Int((woven ^ (1 << 63)) as i64)
}

/// The ranges of keys, first and last, that hold every point of `area`, and as little more as some
/// [`RANGES_MOST`] of them can. The square of all steps is cut in four, and each that lies partly in the
/// area in four again, until all lie in it or there are enough.
fn cover(laid: &Laid, area: &Area) -> Vec<(u64, u64)> {
    let n = number_of(area.of);
    let (across, up) = laid.0[n];
    let (x, y) = ((across.step(area.x.0), across.step(area.x.1)), (up.step(area.y.0), up.step(area.y.1)));
    let system = (n as u64) << (2 * BITS);
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    // A square by its least corner and how many bits of each number are free in it.
    let mut open: VecDeque<(u32, u32, u32)> = VecDeque::from([(0, 0, BITS)]);
    while let Some((left, low, free)) = open.pop_front() {
        let side = (1_u32 << free) - 1;
        let (right, high) = (left | side, low | side);
        if left > x.1 || right < x.0 || low > y.1 || high < y.0 {
            continue;
        }
        let within = left >= x.0 && right <= x.1 && low >= y.0 && high <= y.1;
        if within || free == 0 || ranges.len() + open.len() >= RANGES_MOST {
            ranges.push((system | woven(left, low), system | woven(right, high)));
            continue;
        }
        let half = 1_u32 << (free - 1);
        for (left, low) in [(left, low), (left, low | half), (left | half, low), (left | half, low | half)] {
            open.push_back((left, low, free - 1));
        }
    }
    ranges.sort_unstable();
    // Neighbours are one.
    let mut joined: Vec<(u64, u64)> = Vec::new();
    for (from, to) in ranges {
        match joined.last_mut() {
            Some((_, end)) if end.checked_add(1) == Some(from) => *end = to,
            _ => joined.push((from, to)),
        }
    }
    joined
}

/// The boxes that hold every point `point.withinBBox(.., low, high)` is true of. `None` for corners of
/// two systems, of which it is null.
pub(crate) fn of_a_box(low: &PointValue, high: &PointValue) -> Option<Vec<Area>> {
    if low.srid() != high.srid() {
        return None;
    }
    let y = (low.y(), high.y());
    if y.0 > y.1 {
        return Some(Vec::new());
    }
    let (from, to) = (low.x(), high.x());
    if !low.srid().is_geographic() {
        return Some(if from > to { Vec::new() } else { vec![Area { of: low.srid(), x: (from, to), y }] });
    }
    // One whose western border is east of its eastern one crosses the 180th meridian.
    let across = if from > to { vec![(from, 180.0), (-180.0, to)] } else { vec![(from, to)] };
    Some(on_the_earth(low.srid(), across, y))
}

/// The boxes of `across`, each from west to east, at the latitudes `y`: a point on the 180th meridian
/// stands under either of its two numbers.
fn on_the_earth(of: Srid, mut across: Vec<(f64, f64)>, y: (f64, f64)) -> Vec<Area> {
    let holds = |x: f64| across.iter().any(|(from, to)| (*from..=*to).contains(&x));
    let (west, east) = (holds(-180.0), holds(180.0));
    if west && !east {
        across.push((180.0, 180.0));
    }
    if east && !west {
        across.push((-180.0, -180.0));
    }
    across.into_iter().map(|x| Area { of, x, y }).collect()
}

/// The boxes that hold every point no further than `reach` from `at`, as [`PointValue::distance`]
/// measures. `None` where no box says: a reach that is no number or less than nothing, one of a quarter
/// of the Earth, and one on the Earth with heights, whose arc is taken along a sphere of its own.
pub(crate) fn of_a_reach(at: &PointValue, reach: f64) -> Option<Vec<Area>> {
    /// What the measuring may be out by: so much of what is measured, and so many degrees.
    const OUT_BY: f64 = 1e-9;
    if !reach.is_finite() || reach < 0.0 {
        return None;
    }
    if !at.srid().is_geographic() {
        let reach = reach * (1.0 + OUT_BY) + PointValue::LOST_IN_A_SQUARE;
        let about = |c: f64| ((c - reach).next_down().next_down(), (c + reach).next_up().next_up());
        return Some(vec![Area { of: at.srid(), x: about(at.x()), y: about(at.y()) }]);
    }
    if at.srid() == Srid::Wgs84In3d {
        return None;
    }
    let angle = (reach / PointValue::EARTH_RADIUS_METRES) * (1.0 + OUT_BY) + 1e-12;
    if angle >= 1.5 {
        return None;
    }
    let degrees = angle.to_degrees();
    let (south, north) = ((at.y() - degrees).next_down(), (at.y() + degrees).next_up());
    // How far east and west it reaches; all round where a pole is near.
    let aside = if south.abs().max(north.abs()) >= 89.9999 {
        180.0
    } else {
        (angle.sin() / at.y().to_radians().cos()).min(1.0).asin().to_degrees() * (1.0 + OUT_BY) + OUT_BY
    };
    let (west, east) = (at.x() - aside, at.x() + aside);
    let across = if aside >= 180.0 {
        vec![(-180.0, 180.0)]
    } else if west < -180.0 {
        vec![(west + 360.0 - OUT_BY, 180.0), (-180.0, east)]
    } else if east > 180.0 {
        vec![(west, 180.0), (-180.0, east - 360.0 + OUT_BY)]
    } else {
        vec![(west, east)]
    };
    Some(on_the_earth(at.srid(), across, (south, north)))
}

/// What `snap` holds, and whether nothing has it but its slot and the caller.
fn held_alone(snap: &Arc<Snapshot<PointIndex>>) -> (u64, bool) {
    let alone = Arc::strong_count(snap) <= 2 && Arc::strong_count(&snap.value) == 1;
    (snap.value.index.approx_bytes() as u64, alone)
}

/// The point a stored value is; `None` for another.
fn point_of(tagged: &[u8]) -> Option<PointValue> {
    match decode_prop_opt(tagged) {
        Some(Value::Point(p)) => Some(p),
        _ => None,
    }
}

impl Graph {
    /// The nodes whose `prop` may be a point of one of `areas`, by their ids, ascending and each once.
    /// `None` where no index says or it names more than `most`.
    ///
    /// A transaction's view of its snapshot asks its graph's index ([`crate::rel_index`]).
    pub(crate) fn nodes_in(&self, prop: &str, areas: &[Area], most: usize) -> Result<Option<Vec<u64>>, GraphError> {
        let Some(at) = self.view_ts() else {
            let since = ACTIVE_TXN.with(|t| t.borrow().as_ref().map(engram_store::Transaction::snapshot_ts));
            return self.nodes_in_since(prop, areas, most, since);
        };
        // One declared at the snapshot and dropped since is not made again.
        let of = self.view_parent.get().and_then(std::sync::Weak::upgrade).filter(|graph| graph.declares_points(prop));
        match of {
            Some(graph) => graph.nodes_in_since(prop, areas, most, Some(at)),
            None => Ok(None),
        }
    }

    /// Whether a point index over `prop` is declared, on whatever label.
    fn declares_points(&self, prop: &str) -> bool {
        self.hint_catalogue().is_ok_and(|c| c.points().any(|(_, at)| at == prop))
    }

    /// Whether the point index over `prop` is there, or was made here for it. A view's is its graph's.
    pub(crate) fn has_a_point_index(&self, prop: &str) -> Result<bool, GraphError> {
        let parent = self.view_parent.get().and_then(std::sync::Weak::upgrade);
        let graph = parent.as_deref().unwrap_or(self);
        if graph.view_ts().is_some() || graph.is_encrypted_property(prop) || !graph.declares_points(prop) {
            return Ok(false);
        }
        let Some(p) = graph.token_peek("prop:", &graph.props, prop) else {
            return Ok(false);
        };
        Ok(graph.point_index(p, prop)?.is_some())
    }

    /// [`Graph::nodes_in`] by this graph's own index; `since`, the clock what is asked for is read at,
    /// where that is not now.
    fn nodes_in_since(&self, prop: &str, areas: &[Area], most: usize, since: Option<u64>) -> Result<Option<Vec<u64>>, GraphError> {
        // A view at an earlier point has no log of its own: it reads as without an index.
        if self.view_ts().is_some() || self.is_encrypted_property(prop) {
            return Ok(None);
        }
        let Some(p) = self.token_peek("prop:", &self.props, prop) else {
            return Ok(None);
        };
        let Some(held) = self.point_index(p, prop)? else {
            return Ok(None);
        };
        let PointIndex { index, laid, .. } = held.value.as_ref();
        let ranges: Vec<(IndexKey, IndexKey)> =
            areas.iter().flat_map(|area| cover(laid, area)).map(|(from, to)| (key(from), Self::key_after(&key(to)))).collect();
        let mut named = 0usize;
        for (lo, hi) in &ranges {
            named = named.saturating_add(index.range_count_capped(lo, hi, most));
            if named > most {
                counted!("graph.point index names more than a seek is worth");
                return Ok(None);
            }
        }
        let bodies = ranges.iter().flat_map(|(lo, hi)| index.range(lo, hi).bodies);
        let mut ids: BTreeSet<u64> = bodies.filter_map(|b| <[u8; 8]>::try_from(b.as_slice()).ok()).map(u64::from_be_bytes).collect();
        // A transaction reads at its snapshot, and the index says what is committed now: whatever has
        // changed since is a candidate besides.
        if let Some(at) = since {
            let Some(changed) = self.points_changed_since(p, at) else {
                counted!("graph.point index not asked: it is not known what changed since the transaction began");
                return Ok(None);
            };
            ids.extend(changed);
        }
        counted!("graph.point index probed");
        Ok(Some(ids.into_iter().collect()))
    }


    /// The nodes whose property `p` changed after `at`, or that the thread's transaction wrote. `None`
    /// where the log doesn't say every one, or there are more than are worth it.
    fn points_changed_since(&self, p: u32, at: u64) -> Option<BTreeSet<u64>> {
        // A commit the index was carried over may be visible and not in the log yet.
        if !self.settle_writers_visible_now() {
            return None;
        }
        let mut changed = self.txn_touched_ids(&[p], &[]);
        let logs = self.prop_log.borrow();
        let log = logs.get(&p).filter(|log| log.covers(at) && log.born() <= at)?;
        for (_, change) in log.since(at) {
            changed.insert(change.id);
            if changed.len() > CHANGED_SINCE_MOST {
                return None;
            }
        }
        Some(changed)
    }

    /// The point index over `prop`, current: held, carried forward or made. `None` where there is no
    /// room to make it.
    fn point_index(&self, p: u32, prop: &str) -> Result<Option<Arc<Snapshot<PointIndex>>>, GraphError> {
        // A commit whose rows a reader has seen has said so in the log.
        if !self.settle_writers_visible_now() {
            return Ok(None);
        }
        let slot = slot_in(&self.point_index_cache, &p, POINT_INDEXES_MOST);
        slot.touch_for_statement();
        let held = self.point_index_current(&slot, p, prop)?;
        let is_worn = held.as_ref().is_some_and(|held| held.value.is_worn());
        if held.is_some() && !is_worn {
            return Ok(held);
        }
        // A worn one answers rightly, and serves until another is made: nobody waits for that.
        let room = build_budget::room_epoch();
        if slot.declined_for(room) {
            return Ok(held);
        }
        if self.leaves_to_the_thread(self.count_all_nodes() / ROWS_TO_A_RECORD, || Wanted::OfPoints { prop: prop.to_string() }) {
            return Ok(held);
        }
        let building = if is_worn { slot.try_enter_build() } else { slot.enter_build_unless(&crate::cancel::cancel_requested) };
        let Some(_building) = building else {
            return if is_worn { Ok(held) } else { Err(GraphError::Cancelled) };
        };
        // Another worker may have made it meanwhile.
        if let Some(another) = self.point_index_current(&slot, p, prop)?.filter(|another| !another.value.is_worn()) {
            return Ok(Some(another));
        }
        let Some(made) = self.point_index_built(p)? else {
            slot.note_declined(Some(room));
            build_budget::note_build_stopped(&|| format!("the point index over .{prop}"));
            return Ok(held);
        };
        if !self.may_keep_build_over([p]) {
            return Ok(None);
        }
        slot.publish_snapshot_outranking(Arc::clone(&made), &|new, old| old.is_worn() && !new.is_worn());
        Ok(Some(made))
    }

    /// What `slot` holds, carried over what changed since. `None` where it has to be made.
    fn point_index_current(&self, slot: &Slot<PointIndex>, p: u32, prop: &str) -> Result<Option<Arc<Snapshot<PointIndex>>>, GraphError> {
        let Some(held) = slot.load() else {
            return Ok(None);
        };
        if held.at >= self.prop_epoch(p) && !is_folded_by_this_thread(&held.value.index) {
            return Ok(Some(held));
        }
        // The stamp is below every writer in flight, read in the section the changes are.
        let (delta, at) = {
            let logs = self.prop_log.borrow();
            let Some(log) = logs.get(&p).filter(|log| log.covers(held.at)) else {
                return Ok(None);
            };
            (log.delta_since(held.at), self.fenced(log.epoch()))
        };
        let laid = held.value.laid;
        let changed: BTreeSet<u64> = delta.iter().map(|(_, change)| change.id).collect();
        let mut changes: BTreeMap<Vec<u8>, Option<IndexKey>> = BTreeMap::new();
        let mut outside = held.value.outside;
        for (i, id) in changed.into_iter().enumerate() {
            if crate::cancel::every(i as u32) && crate::cancel::cancel_requested() {
                return Err(GraphError::Cancelled);
            }
            let body = id.to_be_bytes().to_vec();
            let value = self.store.get(&self.nodes, &body).and_then(|record| get_property(&record, PropertyId(p)));
            let point = value.as_deref().and_then(point_of);
            outside += usize::from(point.is_some_and(|p| !laid.holds(&p)));
            changes.insert(body, point.map(|p| key(laid.place(&p))));
        }
        let at = at.max(held.at);
        let Some(mut index) = held.value.index.with_changes_folding_at(&changes, at, usize::MAX) else {
            return Ok(None);
        };
        counted!("graph.point index carried forward");
        // One at a time folds (`crate::seek_builds`).
        let due = is_due(&index);
        let turn = if due { slot.try_enter_build() } else { None };
        let wanted = || Wanted::OfPoints { prop: prop.to_string() };
        if turn.is_some() && !self.leaves_to_the_thread(index.len_at_most() as u64 / ROWS_TO_A_RECORD, wanted) {
            index = self.folded(index);
        }
        let next = Arc::new(Snapshot { at, value: Arc::new(PointIndex { index, laid, outside }) });
        if due && turn.is_none() {
            return Ok(Some(next));
        }
        slot.publish_snapshot_outranking(Arc::clone(&next), &|new, old| new.index.overlay_len() < old.index.overlay_len());
        Ok(Some(next))
    }

    /// The point index over the property `p`, read from its column over every node. `None` where its
    /// room would pass the memory builds may take.
    fn point_index_built(&self, p: u32) -> Result<Option<Arc<Snapshot<PointIndex>>>, GraphError> {
        // The log before the clock and the clock before the read: what is written after is in the log.
        self.prop_log.borrow_mut().entry(p).or_insert_with(|| self.new_prop_log());
        let at = self.store.now_ts();
        let Some(mut hold) = BuildHold::begun() else {
            return Ok(None);
        };
        let rows = std::cell::Cell::new(0u64);
        let mut points: Vec<(PointValue, Vec<u8>)> = Vec::new();
        let whole = self.store.scan_column_each(
            &self.nodes,
            &[],
            p,
            at,
            &mut |read| hold.goes_on(rows.get() * ENTRY_BYTES, read),
            &mut |body, tagged| {
                points.extend(point_of(tagged).map(|p| (p, body.to_vec())));
                rows.set(points.len() as u64);
            },
        );
        if !(whole && hold.goes_on(rows.get() * ENTRY_BYTES, 0)) {
            // A statement stopped ends; a build stopped for room is done without.
            return if crate::cancel::cancel_requested() { Err(GraphError::Cancelled) } else { Ok(None) };
        }
        counted!("graph.point index built");
        self.widen_prop_log(p, points.len());
        let laid = Laid::over(points.iter().map(|(p, _)| p));
        let entries = points.into_iter().map(|(p, body)| (key(laid.place(&p)), body)).collect();
        let index = RangeIndex::from_entries(IndexDef::new(p, PropertyId(p)), at, entries, 0);
        let made = PointIndex { index, laid, outside: 0 };
        Ok(Some(Arc::new(Snapshot { at: self.fenced(at), value: Arc::new(made) })))
    }

    /// The stamp the point index over the property `p` stands at, which its log is kept from.
    pub(crate) fn point_index_log_floor(&self, p: u32) -> Option<u64> {
        self.point_index_cache.load().get(&p).and_then(|slot| slot.load()).map(|held| held.at)
    }

    /// Let go of what every point index holds: a log is not to be believed.
    pub(crate) fn retract_point_indexes(&self) {
        for slot in self.point_index_cache.load().values() {
            slot.retract();
        }
    }

    /// Let go of the point indexes that are not `kept`: the property was encrypted, or no point index
    /// over it is declared any more. One being made publishes into a slot nothing finds.
    pub(crate) fn let_go_of_point_indexes(&self, kept: &dyn Fn(u32) -> bool) {
        self.point_index_cache.rcu(|cache| {
            let mut next = (**cache).clone();
            next.retain(|p, _| kept(*p));
            next
        });
    }

    /// Let go of the point indexes that no declaration names now.
    pub(crate) fn let_go_of_undeclared_point_indexes(&self) {
        if self.point_index_cache.load().is_empty() {
            return;
        }
        let still: BTreeSet<u32> = match self.hint_catalogue() {
            Ok(declared) => declared.points().filter_map(|(_, prop)| self.token_peek("prop:", &self.props, prop)).collect(),
            Err(_) => BTreeSet::new(),
        };
        self.let_go_of_point_indexes(&|p| still.contains(&p));
    }

    /// The point indexes that no statement holds and no build is making, each with what it holds and
    /// its hot stamp: what the memory reclaim may let go of.
    pub(crate) fn point_indexes_alone(&self) -> Vec<(u32, u64, u64)> {
        let mut alone = Vec::new();
        for (p, slot) in self.point_index_cache.load().iter() {
            if slot.try_enter_build().is_none() {
                continue;
            }
            if let Some((held, true)) = slot.load().map(|snap| held_alone(&snap)) {
                alone.push((*p, held, slot.hot_stamp()));
            }
        }
        alone
    }

    /// Let go of the point index over the property `p` for the memory reclaim, if no statement took it
    /// and no build began since it was picked: what it held. The next seek makes it again.
    pub(crate) fn let_go_of_point_index(&self, p: u32) -> Option<u64> {
        let slot = self.point_index_cache.load().get(&p).cloned()?;
        let _build = slot.try_enter_build()?;
        let snap = slot.load()?;
        let (held, alone) = held_alone(&snap);
        if !alone || !slot.retract_if(&snap) {
            return None;
        }
        counted!("graph.point index let go of under memory pressure");
        crate::counters::DECLARED_INDEXES_LET_GO_UNDER_PRESSURE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(held)
    }

    /// How many point indexes are held, and about how many bytes they are.
    pub(crate) fn point_indexes_held(&self) -> (usize, usize) {
        let cache = self.point_index_cache.load();
        let held = cache.values().filter_map(|slot| slot.load()).map(|held| held.value.index.approx_bytes());
        held.fold((0, 0), |(n, bytes), one| (n + 1, bytes + one))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A number from nought to one from a seed, the same each time.
    fn next(seed: &mut u64) -> f64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        (*seed >> 11) as f64 / (1u64 << 53) as f64
    }

    /// `areas` as an index of `laid` has them.
    fn ranges(laid: &Laid, areas: &[Area]) -> Vec<(u64, u64)> {
        areas.iter().flat_map(|area| cover(laid, area)).collect()
    }

    fn is_covered(laid: &Laid, p: &PointValue, by: &[(u64, u64)]) -> bool {
        by.iter().any(|(from, to)| (*from..=*to).contains(&laid.place(p)))
    }

    /// OF TWO COORDINATES THE LESSER IS NEVER AT THE LATER STEP, whatever the steps are laid over:
    /// across nought, through every size of number and past the ends; and a key is woven from the
    /// bits of both, each at its place, behind the system's.
    #[test]
    fn a_lesser_coordinate_is_never_at_a_later_step() {
        let sizes = [0.0, f64::MIN_POSITIVE, 1e-300, 1e-9, 0.1, 1.0, 1.0 + f64::EPSILON, 4.35, 180.0, 1e9, 1e300, f64::MAX];
        let beside = |c: &f64| [*c, -*c, c.next_up(), c.next_down()];
        let mut all: Vec<f64> = sizes.iter().flat_map(beside).filter(|c| c.is_finite()).collect();
        all.sort_by(f64::total_cmp);
        for (from, to) in [(-180.0, 180.0), (0.0, 0.0), (0.0, 1e-300), (-1.0, 4.35), (1.0, 1.0 + f64::EPSILON), (-f64::MAX, f64::MAX)] {
            let laid = Extent { from, to };
            assert!(all.windows(2).all(|two| laid.step(two[0]) <= laid.step(two[1])), "a lesser number is at a later step of {laid:?}");
            assert_eq!((laid.step(from), laid.step(to.next_up())), (0, LAST), "{laid:?}");
        }
        assert_eq!((woven(1, 0), woven(0, 1), woven(LAST, 0), woven(LAST, LAST)), (2, 1, 0x2AAA_AAAA_AAAA_AAAA, (1 << 62) - 1));
        assert!(key(0) < key(1) && key((1 << 63) - 1) < key(1 << 63) && key(1 << 63) < key(u64::MAX));
    }

    /// WHAT THE STATEMENT'S OWN CONDITION IS TRUE OF IS COVERED: ten thousand boxes and as many places
    /// reached from, each asked of points about it, at its very edge and a step of a number to either
    /// side, on a plane and on the Earth, at the poles, across the 180th meridian and on it.
    #[test]
    fn every_point_a_box_or_a_reach_holds_is_covered() {
        let mut seed = 0x9E37_79B9_7F4A_7C15;
        let (mut held, mut out) = (0u64, 0u64);
        // Laid as over a plane whose points went further than these to one side, and less far to the other.
        let mut laid = Laid::over(std::iter::empty());
        laid.0[number_of(Srid::Cartesian)] = (Extent { from: -400.0, to: 90.0 }, Extent { from: -20.0, to: 60.0 });
        let laid = &laid;
        for n in 0..10_000_usize {
            let srid = if n % 2 == 0 { Srid::Wgs84 } else { Srid::Cartesian };
            let mut one = |around: Option<(f64, f64)>, wide: f64| {
                let (across, up) = (next(&mut seed) - 0.5, next(&mut seed) - 0.5);
                let (mut x, mut y) = around.map_or((across * 360.0, up * 180.0), |(x, y)| (x + across * wide, y + up * wide));
                match (n % 11, across > 0.1) {
                    (1, true) => x = 180.0,
                    (2, true) => x = -180.0,
                    (3, true) => y = 90.0,
                    (4, _) => x = 180.0 - up.abs() * 1e-6,
                    (5, _) => y = -90.0 + up.abs() * 1e-4,
                    (6, _) => (x, y) = (x * 1e-9, y * 1e-9),
                    _ => {}
                }
                PointValue::new(srid, &[x, y.clamp(-90.0, 90.0)]).expect("a point")
            };
            let wide = [1e-7, 1e-3, 0.5, 20.0, 170.0][n % 5];
            let middle = one(None, 0.0);
            let about = Some((middle.x(), middle.y()));
            let asked: Vec<PointValue> = (0..4).map(|_| one(about, wide)).chain([middle]).collect();
            let (low, high) = (asked[0], asked[1]);
            let by = ranges(laid, &of_a_box(&low, &high).expect("one system"));
            for p in &asked {
                let is = p.within(&low, &high) == Some(true);
                assert!(!is || is_covered(laid, p, &by), "{} is from {} to {} and is not covered", p.render(), low.render(), high.render());
                (held, out) = (held + u64::from(is), out + u64::from(!is));
            }
            // The very distance of a point is the reach, and one step of a number more and less.
            let far = middle.distance(&asked[2]).expect("one system");
            for reach in [far, far.next_up(), far.next_down().max(0.0)] {
                let Some(areas) = of_a_reach(&middle, reach) else {
                    continue;
                };
                let by = ranges(laid, &areas);
                for p in &asked {
                    let is = middle.distance(p).is_some_and(|d| d <= reach);
                    assert!(!is || is_covered(laid, p, &by), "{} is within {reach} of {} and is not covered", p.render(), middle.render());
                    (held, out) = (held + u64::from(is), out + u64::from(!is));
                }
            }
        }
        assert!(held > 20_000 && out > 20_000, "the premise: {held} held and {out} not");
    }

    /// AT THE VERY REACH, on a plane and in space: a distance is rounded, up or down, and is nought between
    /// two points so near that a square of theirs is less than any number. Whatever it says is no further
    /// than the reach lies in the box, straight to a side of it too, where the box is as wide as the reach.
    #[test]
    fn a_reach_holds_what_is_measured_at_it() {
        let mut seed = 0x9E37_79B9_7F4A_7C15;
        for n in 0..20_000_i32 {
            // Every size there is, from what no square can hold to what none can again.
            let size = 10f64.powi(n % 331 - 170);
            let mut one = || (next(&mut seed) - 0.5) * size;
            let middle = [[0.0; 3], [one(), one(), one()]][usize::from(n % 3 == 0)];
            let aside = [[size, 0.0, 0.0], [0.0, -size, 0.0], [one(), one(), 0.0], [one(), one(), one()]][(n % 4) as usize];
            for srid in [Srid::Cartesian, Srid::CartesianIn3d] {
                let at = |c: [f64; 3]| PointValue::new(srid, &c[..srid.dimensions()]).expect("a point");
                let (from, to) = (at(middle), at([middle[0] + aside[0], middle[1] + aside[1], middle[2] + aside[2]]));
                let far = from.distance(&to).expect("one system");
                let Some(areas) = of_a_reach(&from, far) else {
                    assert!(far.is_infinite(), "no box for a reach of {far}");
                    continue;
                };
                let is_in = |a: &Area| (a.x.0..=a.x.1).contains(&to.x()) && (a.y.0..=a.y.1).contains(&to.y());
                assert!(areas.iter().any(is_in), "{} is {far} from {} and in no box of that reach", to.render(), from.render());
            }
        }
    }

    /// SOME POINTS AT THE END OF THE WORLD don't take the steps from the others: laid over ten thousand
    /// in a town and fifty past every number, a street of it is covered closely, and so is one in a town
    /// seven times as far as the first is wide. Of any extent a lesser number is at no later step.
    #[test]
    fn a_few_points_far_away_leave_the_others_their_places() {
        let at = |x: f64, y: f64| PointValue::new(Srid::Cartesian, &[x, y]).expect("a point");
        let mut seed = 0x9E37_79B9_7F4A_7C15;
        let mut town: Vec<PointValue> = (0..10_000).map(|_| at(500_000.0 + next(&mut seed) * 9_000.0, 4_000_000.0 + next(&mut seed) * 9_000.0)).collect();
        let far = (0..50).map(|n| at(if n % 2 == 0 { 1e300 } else { -f64::MAX }, 1e18));
        let laid = &Laid::over(town.iter().chain(&far.collect::<Vec<_>>()));
        town.extend((0..10_000).map(|_| at(563_000.0 + next(&mut seed) * 9_000.0, 4_000_000.0 + next(&mut seed) * 9_000.0)));
        for west in [504_000.0, 567_000.0] {
            let by = ranges(laid, &of_a_box(&at(west, 4_004_000.0), &at(west + 300.0, 4_004_300.0)).expect("one system"));
            let covered = town.iter().filter(|p| is_covered(laid, p, &by)).count();
            assert!((1..100).contains(&covered), "{covered} of twenty thousand are covered, where about eleven are in the box");
        }
        for all in [vec![1e308], vec![5.0; 300], vec![-f64::MAX, f64::MAX], vec![0.0, 1e-300]] {
            let laid = Extent::over(all.clone(), all).0;
            let steps = [-f64::MAX, -1e308, -1.0, 0.0, 1e-300, 4.999, 5.0, 5.001, 1e307, 1e308, f64::MAX].map(|c| laid.step(c));
            assert!(steps.is_sorted(), "a lesser number is at a later step of {laid:?}: {steps:?}");
        }
    }


    /// POINTS ALONG A LINE are told apart along it, lie it east and west or south and north.
    #[test]
    fn a_box_on_a_line_of_points_is_covered_closely() {
        let at = |x: f64, y: f64| PointValue::new(Srid::Cartesian, &[x, y]).expect("a point");
        for upright in [false, true] {
            let place = |along: f64, aside: f64| if upright { at(aside, along) } else { at(along, aside) };
            let line: Vec<PointValue> = (0..1_000).map(|n| place(f64::from(n), 7.0)).collect();
            let laid = &Laid::over(line.iter());
            let by = ranges(laid, &of_a_box(&place(499.5, 6.0), &place(501.5, 8.0)).expect("one system"));
            let covered = line.iter().filter(|p| is_covered(laid, p, &by)).count();
            assert!((2..10).contains(&covered), "{covered} of a thousand are covered, where two are in the box");
        }
    }

    /// A SMALL BOX IS COVERED CLOSELY, across nought too: a town's on the meridian of Greenwich leaves
    /// out most points of its country.
    #[test]
    fn a_small_box_is_covered_closely() {
        let laid = &Laid::over(std::iter::empty());
        let at = |x: f64, y: f64| PointValue::new(Srid::Wgs84, &[x, y]).expect("a point");
        let by = ranges(laid, &of_a_box(&at(-0.13, 51.49), &at(0.01, 51.51)).expect("one system"));
        assert!(by.len() <= 2 * RANGES_MOST, "{} ranges", by.len());
        let mut seed = 0x2545_F491_4F6C_DD1D;
        let country = (0..20_000).map(|_| at(next(&mut seed) * 8.0 - 6.0, 50.0 + next(&mut seed) * 8.0));
        let covered = country.filter(|p| is_covered(laid, p, &by)).count();
        assert!(covered <= 40, "{covered} of twenty thousand are covered, where about one is in the box");
        assert_eq!(of_a_reach(&at(4.35, 50.85), f64::NAN), None);
        assert_eq!(of_a_reach(&at(4.35, 50.85), 15_000_000.0), None, "most of the Earth");
    }
}
