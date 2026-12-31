//! A gathering of columns its statement would be refused for gives up instead
//! (ledger L-2636). A walk over a label gathered every member's value of each
//! column it read, charged to its statement, before it folded or filtered
//! one: past its share with the pool full, a statement whose own answer fits
//! — a `max`, a filter that keeps nothing — was refused for the gathering
//! alone, and on every run after, as a refused walk kept nothing.
//!
//! 2,000 Crates, each with a text: 12 KiB (about 24 MiB of column), or a
//! tenth of that, the 16 members the graph's width sample reads — every
//! 125th, the sample spread over the label — set apart where a test misleads
//! the sample. Every run is under a ceiling and a pool with a share floor of
//! its size, set against the column by numbers: within the room, the column
//! is gathered and kept as before, and the next run is served from the
//! cache; past it, the aggregate walk takes the label in batches the room
//! holds, and a sample that misled its estimate either way, or a room that
//! shrank as the column was read, ends in batches, never in a refusal. Its
//! batches measure what they gathered, and the next run's estimate is the
//! measure: a column the sample put past the room that the room holds is
//! walked whole on the next run and kept, and served from the cache after;
//! a measure a write outgrew ends in batches, never in a refusal. Where a
//! label's wide texts lie together, a batch its estimate sized holds more
//! than its share among them, gives up past it and is halved. The
//! other roads give up at their share and leave the statement to the
//! general path, never by an estimate: the general path may hold more than
//! they would. Counted by the release series the server publishes; a gather
//! still refused — a walk of relationships, which has no batches — is
//! counted too.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{
    AGGREGATE_WALKS_BATCHED_FOR_ROOM, COLUMN_GATHERS_REFUSED, GATHER_ROADS, GATHERINGS_DECLINED_BY_NOTE,
    GATHERINGS_GIVEN_UP_AT_SHARE, GATHERS_HELD_BYTES, STATEMENT_BYTES, STATEMENT_POOL, STATEMENT_SHARE_FLOOR,
};
use engram_graph::{Graph, MergeRaceHook, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The ceiling, the pool and the counts are process-wide: the tests here run
/// one at a time.
static LOCK: Mutex<()> = Mutex::new(());

const CRATES: i64 = 2_000;
const WIDE: usize = 12 * 1024;
const NARROW: usize = WIDE / 10;
/// What a walk holds of an entry beside its value's bytes: its id and the
/// value's place.
const ENTRY: u64 = 80;
/// The graph's width sample reads 16 members spread over the label
/// (`build_budget::RANGE_BUILD_KEY_SAMPLE`): of 2,000, every 125th from the
/// first.
const SAMPLED_EVERY: i64 = CRATES / 16;

const WHOLE: &str = "interp.columnar aggregate walked whole to keep its columns";
const PAST: &str = "interp.columnar aggregate walked in batches its room holds: its columns were estimated past it";
const BACKSTOP: &str = "interp.columnar aggregate's whole walk gave up past its room: walked in batches";
const BATCHED: &str = "interp.columnar aggregate batched";
const CACHE: &str = "interp.columnar column read served from the property-column cache";
const GATHERED: &str = "graph.column entries gathered";
const HALVED: &str = "interp.columnar aggregate batch gave up past its room: halved";

const MAX: &str = "MATCH (c:Crate) RETURN max(size(c.fill)) AS m";
const MAX_K: &str = "MATCH (c:Crate) RETURN max(c.k) AS m";
const COUNT: &str = "MATCH (c:Crate) RETURN count(c.fill) AS n";
const HOP: &str = "MATCH (h:Hub)-[:HAS]->(c:Crate) RETURN h.id AS h, max(size(c.fill)) AS m";
const FILTER: &str = "MATCH (c:Crate) WHERE size(c.fill) > 100000 RETURN c.k AS k";
const RELS: &str = "MATCH ()-[r:HAS]->() RETURN max(size(r.note)) AS m";

/// Which texts the Crates hold.
#[derive(Clone, Copy)]
enum Fill {
    /// Every one wide.
    Wide,
    /// Wide, but narrow where the sample reads: the estimate a tenth of the
    /// column.
    NarrowInTheSample,
    /// Narrow, but wide where the sample reads: the estimate ten times the
    /// column.
    WideInTheSample,
    /// Wide, but half as wide again where the sample reads: the estimate
    /// about one and a half times the column.
    AHalfWiderInTheSample,
}

impl Fill {
    /// The text every Crate holds, and the one the sampled members hold.
    fn widths(self) -> (usize, usize) {
        match self {
            Fill::Wide => (WIDE, WIDE),
            Fill::NarrowInTheSample => (WIDE, NARROW),
            Fill::WideInTheSample => (NARROW, WIDE),
            Fill::AHalfWiderInTheSample => (WIDE, WIDE * 3 / 2),
        }
    }
    /// What the column of texts holds, read whole.
    fn column(self) -> u64 {
        let (all, sampled) = self.widths();
        let sampled_n = (CRATES / SAMPLED_EVERY) as u64;
        let rest = CRATES as u64 - sampled_n;
        rest * (all as u64 + ENTRY) + sampled_n * (sampled as u64 + ENTRY)
    }
    /// What the graph's estimate puts the column at, less what each value's
    /// stored form adds: every member at the width its sample read.
    fn estimate(self) -> u64 {
        CRATES as u64 * (self.widths().1 as u64 + ENTRY)
    }
}

fn ddl(g: &Graph, q: &str, params: BTreeMap<String, Value>) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, params).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

fn text(n: usize) -> BTreeMap<String, Value> {
    let mut params = BTreeMap::new();
    params.insert("t".to_string(), Value::Str("n".repeat(n)));
    params
}

/// The Crates, each with its text, and one Hub with a HAS to every Crate,
/// each HAS with a note of 12 KiB where `notes`.
fn world(realm: u32, fill: Fill, notes: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(realm), Namespace(1));
    let (all, sampled) = fill.widths();
    ddl(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Crate {{k: i, fill: $t}})", CRATES - 1), text(all));
    if sampled != all {
        ddl(&g, &format!("MATCH (c:Crate) WHERE c.k % {SAMPLED_EVERY} = 0 SET c.fill = $t"), text(sampled));
    }
    ddl(&g, "CREATE (:Hub {id: 0})", BTreeMap::new());
    if notes {
        ddl(&g, "MATCH (h:Hub), (c:Crate) CREATE (h)-[:HAS {note: $t}]->(c)", text(WIDE));
    } else {
        ddl(&g, "MATCH (h:Hub), (c:Crate) CREATE (h)-[:HAS]->(c)", BTreeMap::new());
    }
    g.set_columnar_scans(true);
    g
}

/// The texts of a label whose wide ones lie together: 1,500 Crates of 64
/// bytes, then 500 of 96 KiB. The graph's width sample reads 12 narrow
/// members and 4 wide ones, so its estimate is about the column's own, and
/// a batch it sizes to half the room holds twice the room where it falls
/// among the wide ones.
const TOGETHER_NARROW: usize = 64;
const TOGETHER_WIDE: usize = 96 * 1024;
const TOGETHER_FROM: i64 = 1_500;

/// The Crates of [`TOGETHER_NARROW`] and [`TOGETHER_WIDE`] texts, the wide
/// ones from [`TOGETHER_FROM`] on.
fn wide_together(realm: u32) -> Graph {
    let g = Graph::new(Store::new(), Realm(realm), Namespace(1));
    ddl(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Crate {{k: i, fill: $t}})", CRATES - 1), text(TOGETHER_NARROW));
    ddl(&g, &format!("MATCH (c:Crate) WHERE c.k >= {TOGETHER_FROM} SET c.fill = $t"), text(TOGETHER_WIDE));
    g.set_columnar_scans(true);
    g
}

/// A ceiling, and a pool with a share floor of its size, put back as it
/// drops.
struct Governed(u64, u64, u64);

impl Governed {
    fn with_pool(pool: u64) -> Governed {
        Governed(
            MEMORY_MAX_MB.swap(4_000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(pool, Relaxed),
        )
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0, Relaxed);
        STATEMENT_POOL.store(self.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
    }
}

/// The release series, read at once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Counts {
    for_room: u64,
    at_share: [u64; 6],
    declined: [u64; 6],
    refused: u64,
}

fn counts() -> Counts {
    Counts {
        for_room: AGGREGATE_WALKS_BATCHED_FOR_ROOM.load(Relaxed),
        at_share: GATHERINGS_GIVEN_UP_AT_SHARE.each_ref().map(|n| n.load(Relaxed)),
        declined: GATHERINGS_DECLINED_BY_NOTE.each_ref().map(|n| n.load(Relaxed)),
        refused: COLUMN_GATHERS_REFUSED.load(Relaxed),
    }
}

fn road(name: &str) -> usize {
    GATHER_ROADS.iter().position(|r| *r == name).unwrap_or_else(|| panic!("no road {name}"))
}

/// One run under a pool of `pool` bytes: its rows or its error, its trace
/// counters, and how the release series moved.
struct Ran {
    rows: Result<Vec<Vec<Value>>, String>,
    counters: BTreeMap<String, u64>,
    before: Counts,
    after: Counts,
}

impl Ran {
    fn moved(&self, counter: &str) -> bool {
        self.counters.get(counter).copied().unwrap_or(0) > 0
    }
    fn counted(&self, counter: &str) -> u64 {
        self.counters.get(counter).copied().unwrap_or(0)
    }
    fn refused(&self) -> bool {
        self.rows.as_ref().is_err_and(|e| e.contains("StatementMemory"))
    }
    /// Aggregate walks batched for their room by their estimate.
    fn for_room(&self) -> u64 {
        self.after.for_room - self.before.for_room
    }
    fn at_share(&self, road: usize) -> u64 {
        self.after.at_share[road] - self.before.at_share[road]
    }
    fn at_share_anywhere(&self) -> u64 {
        (0..6).map(|r| self.at_share(r)).sum()
    }
    /// Gatherings declined by their statement's note, on any road.
    fn declined_anywhere(&self) -> u64 {
        (0..6).map(|r| self.after.declined[r] - self.before.declined[r]).sum()
    }
    fn refusals(&self) -> u64 {
        self.after.refused - self.before.refused
    }
    /// The one row's last value, a number.
    fn answer(&self) -> Option<i64> {
        match self.rows.as_ref().ok()?.as_slice() {
            [row] => match row.last() {
                Some(Value::Int(n)) => Some(*n),
                _ => None,
            },
            _ => None,
        }
    }
}

fn once(g: &Graph, q: &str, pool: u64) -> Ran {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let before = counts();
    let (rows, t) = {
        let _ceiling = Governed::with_pool(pool);
        engram_observe::with_trace(|| run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}")))
    };
    Ran {
        rows,
        counters: t.counters().clone(),
        before,
        after: counts(),
    }
}

/// A CONDITION ASKED BEFORE THE HOP THAT CUTS ITS ROWS is not refused for the
/// column it reads: a wide text on each of 2,000 Crates, two of which lead on.
/// Asked after that hop it reads the two; asked before it, the label, past its
/// statement's room, and gives up there. The rows are the same.
#[test]
fn a_condition_asked_before_a_rare_hop_gives_up_past_its_room_and_the_rows_are_the_same() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_690, Fill::Wide, false);
    ddl(&g, "MATCH (h:Hub) CREATE (:Stock {id: 0})-[:LISTS]->(h)", BTreeMap::new());
    ddl(&g, "MATCH (c:Crate) WHERE c.k IN [3, 700] CREATE (c)-[:BEARS]->(:Mark {k: c.k})", BTreeMap::new());
    let q = "MATCH (s:Stock)-[:LISTS]->(h:Hub) WITH DISTINCT h MATCH (h)-[:HAS]->(c:Crate)-[:BEARS]->(m:Mark) \
             WHERE c.fill <> 'x' RETURN c.k AS k, m.k AS n ORDER BY k LIMIT 9";
    let stages = "interp.dispatch run_multistage";
    let pool = Fill::Wide.column() / 2;
    let row = |k: i64| vec![Value::Int(k), Value::Int(k)];
    g.set_stage_conditions_early(false);
    let late = once(&g, q, pool);
    assert!(late.moved(stages), "the premise, that the stages' road takes it: {:?}", late.counters);
    assert_eq!(late.rows, Ok(vec![row(3), row(700)]), "the premise: asked after the hop it reads two texts");
    assert_eq!(late.at_share(road("pipeline")), 0, "the premise: and gives nothing up");
    g.set_stage_conditions_early(true);
    for run in 1..=2 {
        let early = once(&g, q, pool);
        assert!(!early.refused(), "run {run}: a condition asked early was refused for its columns: {:?}", early.rows);
        assert_eq!(early.rows, late.rows, "run {run}: asked early, the rows are apart");
        assert!(early.at_share(road("pipeline")) >= 1, "run {run}: the premise, that it met its room: {:?}", early.counters);
    }
    // With room, the column is read whole, as before.
    let roomy = once(&g, q, Fill::Wide.column() * 4);
    assert_eq!(roomy.rows, late.rows);
    assert_eq!(roomy.at_share_anywhere(), 0, "a condition within its room gave up: {:?}", roomy.counters);
}

/// A NARROW COLUMN IS GATHERED AND KEPT AS BEFORE: on its first run walked
/// whole to keep its column, nothing given up; on its second served from the
/// cache.
#[test]
fn a_narrow_column_is_gathered_and_kept_on_its_first_run_and_served_from_the_cache_on_its_second() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_650, Fill::Wide, false);
    let first = once(&g, MAX_K, 8 << 20);
    assert_eq!(first.answer(), Some(CRATES - 1), "a narrow column's max was not answered: {:?}", first.rows);
    assert!(first.moved(WHOLE), "a narrow column was not walked whole to keep it on its first run: {:?}", first.counters);
    assert!(!first.moved(PAST) && !first.moved(BATCHED), "a narrow column was walked in batches: {:?}", first.counters);
    assert_eq!(first.after, first.before, "a narrow column's gathering was given up or refused");
    let second = once(&g, MAX_K, 8 << 20);
    assert_eq!(second.answer(), Some(CRATES - 1));
    assert!(second.moved(CACHE) && !second.moved(BATCHED), "a narrow column kept was not served from the cache: {:?}", second.counters);
}

/// A WIDE COLUMN WITHIN ITS ROOM IS GATHERED AND KEPT AS BEFORE: the room a
/// quarter more than the column, the estimate under it — on one side of the
/// line — the column walked whole and kept on the first run, served from the
/// cache on the second.
#[test]
fn a_wide_column_within_its_room_is_gathered_and_kept_as_before() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_651, Fill::Wide, false);
    let pool = Fill::Wide.column() * 5 / 4;
    let first = once(&g, MAX, pool);
    assert_eq!(first.answer(), Some(WIDE as i64), "a column within its room was not answered: {:?}", first.rows);
    assert!(first.moved(WHOLE), "a column within its room was not walked whole to keep it: {:?}", first.counters);
    assert!(
        !first.moved(PAST) && !first.moved(BATCHED) && first.for_room() == 0 && first.at_share_anywhere() == 0,
        "a column within its room was given up: {:?}",
        first.counters
    );
    let second = once(&g, MAX, pool);
    assert_eq!(second.answer(), Some(WIDE as i64));
    assert!(second.moved(CACHE) && !second.moved(BATCHED), "a column kept was not served from the cache: {:?}", second.counters);
}

/// A WIDE COLUMN PAST ITS ROOM IS WALKED IN THE BATCHES ITS ROOM HOLDS: the
/// room a fifth less than the column — the other side of the line — the
/// walk given up before it begins, counted, the label walked in batches each
/// within the room — none giving up, none reading the label whole first, so
/// no member gathered twice — and answered, on every run.
#[test]
fn a_wide_column_past_its_room_is_walked_in_the_batches_its_room_holds() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_652, Fill::Wide, false);
    let pool = Fill::Wide.column() * 4 / 5;
    for run in 1..=2 {
        let r = once(&g, MAX, pool);
        assert!(!r.refused(), "run {run}: a column past its room was refused: {:?}", r.rows);
        assert_eq!(r.answer(), Some(WIDE as i64), "run {run}: not answered: {:?}", r.rows);
        assert!(
            r.moved(PAST) && r.moved(BATCHED) && !r.moved(WHOLE),
            "run {run}: a column past its room was not walked in the batches its room holds: {:?}",
            r.counters
        );
        assert_eq!(r.for_room(), 1, "run {run}: the walk batched for its room was not counted");
        assert!(
            r.counted(GATHERED) <= CRATES as u64,
            "run {run}: the batches gathered {} entries for {CRATES} members: a batch read more than its own",
            r.counted(GATHERED)
        );
        assert_eq!(r.at_share_anywhere(), 0, "run {run}: a batch sized by the room gave up past its share");
        assert_eq!(r.refusals(), 0, "run {run}: a gather was refused");
    }
}

/// A SAMPLE NARROW WHERE THE REST IS WIDE ENDS IN THE BACKSTOP'S BATCHES,
/// NEVER IN A REFUSAL: the estimate a tenth of the column, under the room of
/// a third of the column; the whole walk passes its share as it reads, gives
/// up there, and the label is walked in batches, a batch past the room
/// halved until it fits.
#[test]
fn a_sample_narrow_where_the_rest_is_wide_ends_in_the_backstops_batches_never_in_a_refusal() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_653, Fill::NarrowInTheSample, false);
    let pool = Fill::NarrowInTheSample.column() / 3;
    let first = once(&g, MAX, pool);
    assert!(!first.refused(), "a wrong sample ended in a refusal: {:?}", first.rows);
    assert_eq!(first.answer(), Some(WIDE as i64), "not answered: {:?}", first.rows);
    assert!(!first.moved(PAST), "the fixture: the sample was not misled, the estimate past the room: {:?}", first.counters);
    assert!(first.moved(BACKSTOP) && first.moved(BATCHED), "the whole walk did not give up to batches: {:?}", first.counters);
    assert!(first.at_share(road("aggregate")) >= 1, "the backstop's give-up was not counted by road");
    assert_eq!(first.refusals(), 0, "a gather was refused");
    assert!(
        first.counted(GATHERED) <= 3 * CRATES as u64,
        "the walk gathered {} entries for {CRATES} members: past the whole walk that gave up, its batches read more \
         than their own",
        first.counted(GATHERED)
    );
    let second = once(&g, MAX, pool);
    assert!(!second.refused(), "a wrong sample ended in a refusal on its second run: {:?}", second.rows);
    assert_eq!(second.answer(), Some(WIDE as i64));
}

/// A COUNT OF THE PROPERTY PAST ITS ROOM IS WALKED IN BATCHES AND ANSWERED:
/// `count(c.fill)` reads the texts as a `max` of their sizes does, and is
/// walked in the batches the room holds, each member gathered once.
#[test]
fn a_count_of_a_property_past_its_room_is_walked_in_batches_and_answered() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_660, Fill::Wide, false);
    let r = once(&g, COUNT, Fill::Wide.column() * 4 / 5);
    assert!(!r.refused(), "a count of a property past its room was refused: {:?}", r.rows);
    assert_eq!(r.answer(), Some(CRATES), "not answered: {:?}", r.rows);
    assert!(r.moved(PAST) && r.moved(BATCHED), "a count past its room was not walked in batches: {:?}", r.counters);
    assert!(r.counted(GATHERED) <= CRATES as u64, "the batches gathered {} entries for {CRATES} members", r.counted(GATHERED));
    assert_eq!(r.refusals(), 0, "a gather was refused");
}

/// A SAMPLE WIDE WHERE THE REST IS NARROW IS WALKED IN BATCHES AND ANSWERED:
/// the estimate ten times the column, past a room the column fits; the label
/// walked in batches, keeping nothing — the price of a sample that misled it
/// — and answered.
#[test]
fn a_sample_wide_where_the_rest_is_narrow_is_walked_in_batches_and_answered() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_654, Fill::WideInTheSample, false);
    let pool = Fill::WideInTheSample.column() * 3;
    assert!(pool < Fill::Wide.column(), "the fixture: the room is not under the estimate");
    let r = once(&g, MAX, pool);
    assert!(!r.refused(), "a sample wide where the rest is narrow ended in a refusal: {:?}", r.rows);
    assert_eq!(r.answer(), Some(WIDE as i64), "not answered: {:?}", r.rows);
    assert!(r.moved(PAST) && r.moved(BATCHED), "the fixture: the estimate was not past the room: {:?}", r.counters);
    assert_eq!(r.refusals(), 0);
}

/// A ROOM THAT SHRINKS AS THE COLUMN IS GATHERED ENDS IN BATCHES, NEVER IN
/// A REFUSAL: the room twice the column as the walk begins; before its first
/// read the pool is published at half the column, as the governor publishes
/// a smaller pool while other statements grow; the walk gives up past its
/// share, and the label is walked in batches the room then holds.
#[test]
fn a_room_that_shrinks_as_the_column_is_gathered_ends_in_batches_never_in_a_refusal() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_655, Fill::Wide, false);
    let shrunk = Fill::Wide.column() / 2;
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        STATEMENT_POOL.store(shrunk, Relaxed);
        STATEMENT_SHARE_FLOOR.store(shrunk, Relaxed);
    });
    g.set_column_gather_hook_for_test(false, Some(hook));
    let r = once(&g, MAX, Fill::Wide.column() * 2);
    g.set_column_gather_hook_for_test(false, None);
    assert!(!r.refused(), "a room that shrank as the column was read ended in a refusal: {:?}", r.rows);
    assert_eq!(r.answer(), Some(WIDE as i64), "not answered: {:?}", r.rows);
    assert!(!r.moved(PAST), "the fixture: the estimate was past the room before the pool shrank: {:?}", r.counters);
    assert!(r.moved(BACKSTOP) && r.moved(BATCHED), "the whole walk did not give up to batches: {:?}", r.counters);
    assert!(r.at_share(road("aggregate")) >= 1, "the backstop's give-up was not counted by road");
    assert_eq!(r.refusals(), 0, "a gather was refused");
}

/// THE PIPELINE'S COLUMNS PAST THEIR SHARE ARE LEFT TO THE GENERAL ROAD:
/// the hop's ends' texts, read by the pipeline from their label's column,
/// past a room of four fifths of them: read until the share, given up there
/// and counted, not before they began, and answered by a road that drives
/// its rows a window at a time.
#[test]
fn a_pipelines_columns_past_their_share_are_left_to_the_general_road() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_656, Fill::Wide, false);
    let r = once(&g, HOP, Fill::Wide.column() * 4 / 5);
    assert!(!r.refused(), "the pipeline's columns past their share were refused: {:?}", r.rows);
    assert_eq!(r.answer(), Some(WIDE as i64), "not answered: {:?}", r.rows);
    assert!(r.at_share_anywhere() >= 1, "the pipeline's columns past their share did not give up there");
    assert!(
        r.declined_anywhere() >= 1,
        "after the give-up, a later read of the same column over as many members read it again"
    );
    assert_eq!(r.for_room(), 0, "a road gave up by its estimate before it began");
    assert_eq!(r.refusals(), 0, "a gather was refused");
}

/// A PROJECTION'S PREDICATE PAST ITS SHARE IS LEFT TO THE GENERAL ROAD: a
/// filter that keeps nothing over the texts, past a room of four fifths of
/// them, its predicate's walk given up at its share and counted by its road,
/// and answered with no row.
#[test]
fn a_projections_predicate_past_its_share_is_left_to_the_general_road() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_657, Fill::Wide, false);
    let r = once(&g, FILTER, Fill::Wide.column() * 4 / 5);
    assert!(!r.refused(), "a projection's predicate past its share was refused: {:?}", r.rows);
    assert_eq!(r.rows.as_ref().map(Vec::len), Ok(0), "a filter that keeps nothing answered rows: {:?}", r.rows.as_ref().map(Vec::len));
    assert!(r.at_share(road("projection")) >= 1, "a projection's predicate past its share did not give up there");
    assert_eq!(r.for_room(), 0, "a road gave up by its estimate before it began");
    assert_eq!(r.refusals(), 0, "a gather was refused");
}

/// A STATEMENT THAT NEVER GIVES UP READS WHAT IT READ BEFORE: within its
/// room, a column of texts is gathered once for each member, and nothing is
/// given up or declined by a note.
#[test]
fn a_statement_that_never_gives_up_reads_what_it_read_before() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_661, Fill::Wide, false);
    for q in [MAX, HOP, FILTER] {
        let r = once(&g, q, Fill::Wide.column() * 3);
        assert!(r.rows.is_ok(), "`{q}` within its room: {:?}", r.rows);
        assert_eq!(r.at_share_anywhere() + r.declined_anywhere() + r.for_room(), 0, "`{q}` gave up or declined within its room");
    }
}

/// A GATHER STILL REFUSED IS COUNTED: a walk of relationships has no
/// batches, and their notes past a room of four fifths of them are refused
/// with the statement — counted, so the server shows how often.
#[test]
fn a_gather_still_refused_with_its_statement_is_counted() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_659, Fill::Wide, true);
    let r = once(&g, RELS, Fill::Wide.column() * 4 / 5);
    assert!(r.refused(), "the fixture: a walk of relationships past its room was not refused: {:?}", r.rows.as_ref().map(Vec::len));
    assert!(r.refusals() >= 1, "a refused gather was not counted");
}

/// A COLUMN ITS ROOM HOLDS THAT ITS SAMPLE PUT PAST IT IS KEPT ON ITS NEXT
/// RUN, AND SERVED FROM THE CACHE AFTER: the estimate about one and a half
/// times the column, the room a quarter more than the column, between the
/// two, the same statement five times with the columns' cache on. The
/// first run is walked in batches by the sample's estimate, keeping
/// nothing, and its batches measure what they gathered; by the measure,
/// the second is walked whole and keeps the column, nothing given up; the
/// third, fourth and fifth are served from the cache, as every run after
/// one that kept it is.
#[test]
fn a_column_its_room_holds_that_its_sample_put_past_it_is_kept_on_its_next_run() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fill = Fill::AHalfWiderInTheSample;
    let g = world(2_662, fill, false);
    let pool = fill.column() * 5 / 4;
    assert!(
        pool < fill.estimate() && fill.estimate() * 10 >= fill.column() * 14,
        "the fixture: the estimate is not about one and a half times the column, past the room"
    );
    let answer = Some((WIDE * 3 / 2) as i64);
    for run in 1..=5 {
        let r = once(&g, MAX, pool);
        assert!(!r.refused(), "run {run}: a column its room holds was refused: {:?}", r.rows);
        assert_eq!(r.answer(), answer, "run {run}: not answered: {:?}", r.rows);
        assert_eq!(
            r.at_share_anywhere() + r.refusals(),
            0,
            "run {run}: a gathering gave up or was refused: {:?}",
            r.counters
        );
        match run {
            1 => assert!(
                r.moved(PAST) && r.moved(BATCHED) && !r.moved(WHOLE) && r.for_room() == 1,
                "the fixture: the first run was not walked in batches by the sample's estimate: {:?}",
                r.counters
            ),
            2 => assert!(
                r.moved(WHOLE) && !r.moved(PAST) && !r.moved(BATCHED) && r.for_room() == 0,
                "run 2: a column its room holds, measured by the batches before it, was walked in batches \
                 again by the sample's estimate, and is never kept: {:?}",
                r.counters
            ),
            _ => assert!(
                r.moved(CACHE) && !r.moved(WHOLE) && !r.moved(PAST) && !r.moved(BATCHED) && r.for_room() == 0,
                "run {run}: a column kept was not served from the cache: {:?}",
                r.counters
            ),
        }
    }
}

/// A MEASURE A WRITE OUTGREW ENDS IN BATCHES, NEVER IN A REFUSAL, AND IS
/// MEASURED AGAIN: the column measured by its batches as in the test
/// before, then every text rewritten twice as wide, the label's members as
/// many. The next run walks whole by the measure, passes its share as it
/// reads, gives up there and walks the label in batches, answered and
/// nothing refused; its batches measure the column again, and the run after
/// is walked in batches before it begins.
#[test]
fn a_measure_a_write_outgrew_ends_in_batches_never_in_a_refusal_and_is_measured_again() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fill = Fill::AHalfWiderInTheSample;
    let g = world(2_663, fill, false);
    let pool = fill.column() * 5 / 4;
    let first = once(&g, MAX, pool);
    assert!(
        first.moved(PAST) && first.moved(BATCHED) && first.answer() == Some((WIDE * 3 / 2) as i64),
        "the fixture: the first run was not walked in batches by the sample's estimate: {:?}",
        first.counters
    );
    ddl(&g, "MATCH (c:Crate) SET c.fill = $t", text(WIDE * 2));
    let wide = Some((WIDE * 2) as i64);
    let second = once(&g, MAX, pool);
    assert!(!second.refused(), "a measure a write outgrew ended in a refusal: {:?}", second.rows);
    assert_eq!(second.answer(), wide, "not answered: {:?}", second.rows);
    assert!(
        second.moved(WHOLE) && !second.moved(PAST),
        "the measure did not let the next run walk whole: {:?}",
        second.counters
    );
    assert!(
        second.moved(BACKSTOP) && second.moved(BATCHED),
        "the whole walk past its room did not give up to batches: {:?}",
        second.counters
    );
    assert!(second.at_share(road("aggregate")) >= 1, "the give-up was not counted by road");
    assert_eq!(second.refusals(), 0, "a gather was refused");
    let third = once(&g, MAX, pool);
    assert!(!third.refused(), "the column measured again was refused: {:?}", third.rows);
    assert_eq!(third.answer(), wide, "not answered: {:?}", third.rows);
    assert!(
        third.moved(PAST) && third.moved(BATCHED) && !third.moved(BACKSTOP) && third.for_room() == 1,
        "the column measured again past its room was not walked in batches before it began: {:?}",
        third.counters
    );
    assert_eq!(third.at_share_anywhere() + third.refusals(), 0, "a batch gave up or a gather was refused");
}

/// A BATCH PAST ITS ROOM IS HALVED, NEVER REFUSED: the label's wide texts
/// lie together at its end ([`wide_together`]), the estimate about the
/// column's own and past a room of 8 MiB, so the walk is batched by it
/// before it begins, each batch sized to hold half the room at the mean
/// width. Among the wide texts a batch holds twice the room: it gives up
/// past its share, counted, and is halved until it fits, and the statement
/// is answered, no gather refused.
#[test]
fn a_batch_past_its_room_among_wide_texts_lying_together_is_halved_never_refused() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = wide_together(2_664);
    let r = once(&g, MAX, 8 << 20);
    assert!(!r.refused(), "a batch past its room was refused: {:?}", r.rows.as_ref().map(Vec::len));
    assert_eq!(r.answer(), Some(TOGETHER_WIDE as i64), "not answered: {:?}", r.rows.as_ref().map(Vec::len));
    assert!(
        r.moved(PAST) && !r.moved(BACKSTOP),
        "the fixture: the walk was not batched by its estimate before it began: {:?}",
        r.counters
    );
    assert!(r.moved(HALVED), "the fixture: no batch was halved, every one fitted its room: {:?}", r.counters);
    assert!(r.at_share(road("aggregate")) >= 1, "a halved batch's give-up was not counted by road");
    assert_eq!(r.refusals(), 0, "a gather was refused");
}

/// A LABEL WHOSE NODES LIE APART, between others: its columns are gathered member by member,
/// where those of one that lies together are read in one walk.
fn scattered(realm: u32) -> Graph {
    let g = Graph::new(Store::new(), Realm(realm), Namespace(1));
    for from in (0..CRATES).step_by(100) {
        ddl(&g, &format!("UNWIND range({from}, {}) AS i CREATE (:Crate {{k: i, fill: $t}})", from + 99), text(1_024));
        ddl(&g, "UNWIND range(1, 2000) AS i CREATE (:Filler {f: i})", BTreeMap::new());
    }
    g.set_columnar_scans(true);
    g
}

/// WHAT A WALK GATHERED IS CHARGED WHILE IT WAITS TO BE KEPT: read to its end and not yet the
/// cache's, the column is on its statement's meter, once.
#[test]
fn a_column_read_and_not_yet_kept_is_on_its_statements_meter() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = scattered(2_671);
    let column = CRATES as u64 * (1_024 + ENTRY);
    let seen = Arc::new(Mutex::new(None));
    let tells = Arc::clone(&seen);
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        *tells.lock().unwrap_or_else(|e| e.into_inner()) = Some((GATHERS_HELD_BYTES.load(Relaxed), STATEMENT_BYTES.load(Relaxed)));
    });
    // Once its last value is read, and before a column is kept.
    g.set_column_gather_hook_for_test(true, Some(hook));
    let r = once(&g, MAX, column * 4);
    assert_eq!(r.answer(), Some(1_024), "{:?}", r.rows);
    assert!(r.counted(GATHERED) == CRATES as u64, "the fixture: the column was not gathered: {:?}", r.counters);
    let (gathers, statements) = seen.lock().unwrap_or_else(|e| e.into_inner()).expect("the fixture: the walk kept no column");
    assert!(gathers >= column, "a column read and not yet kept stood on no meter: {gathers} of {column} bytes");
    assert!(
        (column..column * 3 / 2).contains(&statements),
        "a column that waits to be kept is not charged once: {statements} bytes for {column}"
    );
    assert_eq!(GATHERS_HELD_BYTES.load(Relaxed), 0, "a gather's charge stood past its statement");
}
