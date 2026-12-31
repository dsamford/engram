//! The property working set across a start (ledger L-2657): what the stats
//! cycle writes of the default graph's property columns, and what a start
//! warms of it once it listens, what is asked for first.
//!
//! Two files beside the store. `warmset.tsv` names the columns the cache
//! holds at the write that a statement asked for, three fields a line (label,
//! property, presence), as it always has. `warmset-carried.tsv` names the
//! rest: the columns this process's statements asked for that the cache did
//! not hold at the write — retired by a write between their reads, or let go
//! of for room — and what a start before it carried that no statement has
//! asked for since, five fields a line (label, property, presence, bytes,
//! starts unasked). A start warms the columns of both once it listens, on a
//! thread of its own ([`warm_after_listening`]). A build that reads only the
//! first file reads what it always read.
//!
//! The file of the columns held at the write lost, at just that instant, the
//! columns of the labels written most: a write retires a label's columns, and
//! the next read builds them again. A start then built them on its first
//! statements' time, a minute for a label of half a million.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use engram_graph::{Graph, ListedColumn};

/// The warms after listening that run in this process.
static WARMING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One of them, from before its thread starts to its end, however it ends.
struct Warming;

impl Warming {
    fn begun() -> Warming {
        WARMING.fetch_add(1, Relaxed);
        Warming
    }
}

impl Drop for Warming {
    fn drop(&mut self) {
        WARMING.fetch_sub(1, Relaxed);
    }
}

/// Whether a start still warms what it left until it listened.
pub(crate) fn is_warming() -> bool {
    WARMING.load(Relaxed) > 0
}

/// The carried list's file, beside `warmset.tsv`.
pub(crate) const CARRIED_FILE: &str = "warmset-carried.tsv";

/// The carried list's name, as its seal binds it.
pub(crate) const CARRIED_NAME: &[u8] = b"warmset-carried.tsv";

/// A column's name in the working set: its label, its property, whether it
/// is a presence column.
pub(crate) type Key = (String, String, bool);

/// What a start was given of the working set, by column: its bytes as last
/// written (0 where the file did not say) and the starts in a row it was
/// listed with no statement asking for it.
pub(crate) type Given = BTreeMap<Key, (u64, u32)>;

/// An entry of the carried list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Carried {
    /// The column.
    pub(crate) key: Key,
    /// What it held at its last keep, as the cache charged it.
    pub(crate) bytes: u64,
    /// The starts in a row it was listed with no statement asking for it.
    pub(crate) unasked: u32,
}

/// The starts in a row with no statement asking for a column after which the
/// working set lets it go: two. One start no statement asked it in may be a
/// process that lived for minutes; two in a row say nothing reads it.
pub(crate) const UNASKED_STARTS_LET_GO: u32 = 2;

/// The two lists one write names (ledger L-2657), from `now`, what the graph
/// names now ([`Graph::prop_columns_to_list`]); `asked`, every column a
/// statement of this process asked for, with its bytes, which this call adds
/// `now`'s to; `given`, what the start was given; `budget`, the column
/// cache's. The first list: the columns held now that a statement asked for,
/// for the next start to warm first. The second, carried: the
/// columns a statement of this process asked for that are not held now;
/// then those no statement of this process asked for — held now by its warm,
/// or given at its start — that fewer than [`UNASKED_STARTS_LET_GO`] starts in
/// a row have listed unasked, fewest first. Cut, in that order, where the
/// bytes summed with the first list's pass `budget`: an entry falls off only
/// where newer ones push it past what the cache could hold.
pub(crate) fn lists(
    now: &[ListedColumn],
    asked: &mut BTreeMap<Key, u64>,
    given: &Given,
    budget: u64,
) -> (Vec<Key>, Vec<Carried>) {
    let key = |c: &ListedColumn| (c.label.clone(), c.prop.clone(), c.presence);
    for c in now.iter().filter(|c| c.asked) {
        asked.insert(key(c), c.bytes);
    }
    let held: BTreeMap<Key, u64> = now.iter().filter(|c| c.held).map(|c| (key(c), c.bytes)).collect();
    let mut total = 0u64;
    let mut first = Vec::new();
    for (k, bytes) in &held {
        if asked.contains_key(k) {
            first.push(k.clone());
            total = total.saturating_add(*bytes);
        }
    }
    let mut order: Vec<Carried> = asked
        .iter()
        .filter(|(k, _)| !held.contains_key(*k))
        .map(|(k, bytes)| Carried { key: k.clone(), bytes: *bytes, unasked: 0 })
        .collect();
    let mut unasked: Vec<Carried> = Vec::new();
    let mut named: BTreeSet<&Key> = BTreeSet::new();
    for (k, bytes) in &held {
        if !asked.contains_key(k) {
            let starts = given.get(k).map_or(1, |(_, n)| n.saturating_add(1));
            unasked.push(Carried { key: k.clone(), bytes: *bytes, unasked: starts });
            named.insert(k);
        }
    }
    for (k, (bytes, n)) in given {
        if !asked.contains_key(k) && !named.contains(k) {
            unasked.push(Carried { key: k.clone(), bytes: *bytes, unasked: n.saturating_add(1) });
        }
    }
    unasked.retain(|c| c.unasked < UNASKED_STARTS_LET_GO);
    unasked.sort_by(|a, b| a.unasked.cmp(&b.unasked).then_with(|| a.key.cmp(&b.key)));
    order.extend(unasked);
    let mut carried = Vec::with_capacity(order.len());
    for c in order {
        if total.saturating_add(c.bytes) > budget {
            break;
        }
        total = total.saturating_add(c.bytes);
        carried.push(c);
    }
    (first, carried)
}

/// `warmset.tsv`'s text for `held`: a line a column, label, property and
/// presence (`1` or `0`) by tabs, as it has always been written.
pub(crate) fn held_body(held: &[Key]) -> String {
    held.iter().map(|(l, p, pres)| format!("{l}\t{p}\t{}\n", u8::from(*pres))).collect()
}

/// [`CARRIED_FILE`]'s text for `carried`: a line a column, label, property,
/// presence (`1` or `0`), bytes and starts unasked by tabs.
pub(crate) fn carried_body(carried: &[Carried]) -> String {
    carried
        .iter()
        .map(|c| format!("{}\t{}\t{}\t{}\t{}\n", c.key.0, c.key.1, u8::from(c.key.2), c.bytes, c.unasked))
        .collect()
}

/// The carried list in `text`, [`carried_body`]'s form: a line of other
/// fields, or with an empty name, is passed over.
pub(crate) fn parse_carried(text: &str) -> Vec<Carried> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let label = f.next()?.to_string();
            let prop = f.next()?.to_string();
            let presence = match f.next()? {
                "1" => true,
                "0" => false,
                _ => return None,
            };
            let bytes = f.next()?.parse().ok()?;
            let unasked = f.next()?.parse().ok()?;
            (f.next().is_none() && !label.is_empty() && !prop.is_empty()).then_some(Carried {
                key: (label, prop, presence),
                bytes,
                unasked,
            })
        })
        .collect()
}

/// Whether the server has begun serving statements: its first listener's
/// accept loop, or its first in-process connection
/// ([`engram_graph::note_serving_began`]).
fn serving_began() -> bool {
    let since = engram_graph::SERVING_SINCE.load(Relaxed);
    since != 0 && since != engram_graph::SERVING_NOT_YET
}

/// The working set's columns as a start rebuilds them once it listens, one
/// queue (ledger L-2657): `carried`, as its file names them, and each column
/// of `held` (`warmset.tsv`'s) it does not name, whose bytes that file does
/// not say. Each column once; the fewest starts unasked first, so the columns
/// the last process's statements asked for come before those a start before
/// it carried, and of as many the smallest first, so a column of many bytes
/// comes after those that bring as much for less. The carried file names the
/// held columns' bytes too ([`with_held`]); one whose bytes neither file
/// names is ordered by a figure at hand on the warm's thread
/// ([`in_warm_order`]).
pub(crate) fn to_warm(held: &[Key], carried: Vec<Carried>) -> Vec<Carried> {
    let mut out = carried;
    for k in held {
        if !out.iter().any(|c| &c.key == k) {
            out.push(Carried { key: k.clone(), bytes: 0, unasked: 0 });
        }
    }
    let mut seen: BTreeSet<Key> = BTreeSet::new();
    out.retain(|c| seen.insert(c.key.clone()));
    out.sort_by(|a, b| a.unasked.cmp(&b.unasked).then(a.bytes.cmp(&b.bytes)));
    out
}

/// The carried file's entries (ledger L-2657): each column of `held` first,
/// with its bytes as the graph names them in `now` and no start unasked,
/// then `carried`'s entries `held` does not name. A start after this one
/// knows the held columns' bytes, which `warmset.tsv` does not say, to order
/// them by; a build before this one drops from the carried list what
/// `warmset.tsv` names, and reads the carried list it read before.
pub(crate) fn with_held(held: &[Key], now: &[ListedColumn], carried: &[Carried]) -> Vec<Carried> {
    let mut out: Vec<Carried> = held
        .iter()
        .map(|k| Carried {
            key: k.clone(),
            bytes: now
                .iter()
                .find(|c| c.label == k.0 && c.prop == k.1 && c.presence == k.2)
                .map_or(0, |c| c.bytes),
            unasked: 0,
        })
        .collect();
    out.extend(carried.iter().filter(|c| !held.contains(&c.key)).cloned());
    out
}

/// The working set's columns in the order the warm rebuilds them (ledger
/// L-2657): the fewest starts unasked first, and of as many the smallest
/// first, by the bytes the files name or by `at_hand`'s figure for one they
/// name none for, so that the largest comes after the columns that bring as
/// much for less, and the room is theirs first.
pub(crate) fn in_warm_order(columns: &mut [Carried], at_hand: impl Fn(&Key) -> u64) {
    columns.sort_by_cached_key(|c| (c.unasked, if c.bytes > 0 { c.bytes } else { at_hand(&c.key) }));
}

/// A label of the working set, and its columns in the order they have the
/// column cache's room in.
pub(crate) type LabelColumns = (String, Vec<Carried>);

/// The working set by label, as the warm reads it (ledger L-2701): `columns`
/// in their order ([`in_warm_order`]), those of a label together, since one
/// reading of its records brings them all. The labels with a column of the
/// fewest starts unasked first, and of as many the label with the fewest
/// `members` to read for each such column, so that a column asked for waits
/// as little as an order can have it wait on average. Neither file says how
/// often a column was asked for.
///
/// A label's columns no statement of the last process asked for come with
/// those one did, where the bytes the files name for the whole set fit
/// `room`; where they do not, they are a reading of their own after every
/// asked one, which the room is for first.
pub(crate) fn by_label(columns: Vec<Carried>, room: u64, members: impl Fn(&str) -> u64) -> Vec<LabelColumns> {
    let all_fit = columns.iter().fold(0u64, |a, c| a.saturating_add(c.bytes)) <= room;
    let mut labels: BTreeMap<(u32, String), Vec<Carried>> = BTreeMap::new();
    for c in columns {
        let apart = if all_fit { 0 } else { c.unasked };
        labels.entry((apart, c.key.0.clone())).or_default().push(c);
    }
    // Each with its fewest starts unasked, how many columns have that, and
    // its members.
    let mut out: Vec<(u32, u128, u128, LabelColumns)> = labels
        .into_iter()
        .map(|((_, label), columns)| {
            let unasked = columns.iter().map(|c| c.unasked).min().unwrap_or(0);
            let n = columns.iter().filter(|c| c.unasked == unasked).count().max(1);
            (unasked, u128::from(members(&label)), n as u128, (label, columns))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| (a.1 * b.2).cmp(&(b.1 * a.2))));
    out.into_iter().map(|(.., label)| label).collect()
}

/// THE START'S WARM ONCE IT LISTENS (ledger L-2657), on a thread of its own,
/// once the server has begun serving and `persisted` says the start's derived
/// bases are written: the fulltext indexes the warm left (ledger L-2664),
/// one at a time, then the working set's `columns` ([`to_warm`]), a label at
/// a time ([`by_label`]), its records read once for all of them (ledger
/// L-2701). It ends when the server is asked to stop, between the two too.
///
/// WHAT IS ASKED FOR COMES FIRST. A label statements have asked for cold
/// columns of within the last minute ([`Graph::labels_wanted`]) is read next,
/// the most asked first ([`next_label`]), and before each fulltext index as
/// well. In the files' own order the label with the most members comes last,
/// and after a start with every client back at once it is the one they wait
/// for longest.
///
/// Each column is rebuilt only into the room the column cache has beside the
/// columns it holds ([`Graph::warm_label_columns_within_room`]): one whose
/// bytes when last measured pass that room is left out, so the warm lets no
/// column go, a statement's or one warmed before it, and one the cache holds
/// current, or a statement is gathering, is not gathered again. A label is
/// read on this thread alone, never split over the statements' workers,
/// and none past the process's build line; while it is read, a statement
/// that wants one of its columns reads its rows, or with `--gathers-in-turn`
/// waits for it (ledger L-2708), unless half the workers wait already. After a
/// label beside which other work read from disk the warm gives way as long as
/// the label took, but not while a label left to read is asked for
/// ([`give_way`]). One line once the set is through: how many columns and bytes were rebuilt,
/// how many were left out and why, and the time since the boot ended, when
/// the server goes on to listen. The time beside a column it names is its
/// label's reading, which brought the label's other columns too.
pub(crate) fn warm_after_listening(
    ctl: &Arc<crate::control::Control>,
    graph: Arc<Graph>,
    columns: Vec<Carried>,
    persisted: Box<dyn Fn() -> bool + Send>,
) {
    let boot_ended = crate::mono_ms();
    let stop = Arc::clone(ctl);
    let warming = Warming::begun();
    ctl.must_spawn("warm-after-listening", None, move || {
        let _warming = warming;
        while !(serving_began() && persisted()) {
            if stop.wait(stop.stop_poll()) {
                return;
            }
        }
        let asked = columns.len();
        let mut rebuild = Rebuild::of(&graph, &stop, columns);
        // Under the server's stop, which is read before each index and every
        // 1,024 documents of a build.
        crate::fulltext_after::build_owed(&stop, &graph, &mut || rebuild.read_what_is_wanted());
        if stop.stopping() || asked == 0 {
            return;
        }
        rebuild.read_the_rest();
        rebuild.say(asked, boot_ended);
    });
}

/// The most a pause sleeps before it looks whether a label is asked for.
const PAUSE_LOOKS_MS: u64 = 50;

/// Which of the labels `left` is read next, by how many statements asked for
/// each lately (`wanted`): the most asked, and of as many, or where none was,
/// the first. Only among those whose columns were listed unasked for as few
/// starts as the first's: the column cache's room is theirs before the others'.
fn next_label(left: &[LabelColumns], wanted: &[u64]) -> usize {
    let unasked = |l: &LabelColumns| l.1.iter().map(|c| c.unasked).min().unwrap_or(0);
    let first = left.first().map_or(0, unasked);
    let mut next = 0;
    for (at, (label, asked)) in left.iter().zip(wanted).enumerate() {
        if unasked(label) == first && *asked > wanted[next] {
            next = at;
        }
    }
    next
}

/// Give way to other work for `took` milliseconds, or until `wanted` says that
/// somebody asks for what is left to read. `true`: the server stops.
fn give_way(stop: &crate::control::Control, took: u64, wanted: &dyn Fn() -> bool) -> bool {
    let mut left = took;
    while left > 0 && !wanted() {
        let sleeps = left.min(PAUSE_LOOKS_MS);
        if stop.wait(Duration::from_millis(sleeps)) {
            return true;
        }
        left -= sleeps;
    }
    stop.stopping()
}

/// The working set's rebuild: the labels left to read, and what came of those
/// read.
struct Rebuild<'a> {
    graph: &'a Graph,
    stop: &'a crate::control::Control,
    left: Vec<LabelColumns>,
    reading: u64,
    kept: usize,
    kept_bytes: u64,
    held: usize,
    no_room: usize,
    not_kept: usize,
    /// Labels read before their place, as they were asked for.
    wanted_first: usize,
    named: Vec<String>,
    ended: Option<&'static str>,
}

impl<'a> Rebuild<'a> {
    fn of(graph: &'a Graph, stop: &'a crate::control::Control, mut columns: Vec<Carried>) -> Rebuild<'a> {
        in_warm_order(&mut columns, |k| graph.prop_column_bytes_at_hand(&k.0, &k.1, k.2));
        let left = by_label(columns, graph.prop_column_budget() as u64, |l| {
            graph.under_maintenance_view(|| graph.count_label_nodes(l)).unwrap_or(u64::MAX)
        });
        Rebuild {
            graph,
            stop,
            left,
            reading: 0,
            kept: 0,
            kept_bytes: 0,
            held: 0,
            no_room: 0,
            not_kept: 0,
            wanted_first: 0,
            named: Vec::new(),
            ended: None,
        }
    }

    /// How many statements asked lately for each label left.
    fn wanted(&self) -> Vec<u64> {
        let labels: Vec<&str> = self.left.iter().map(|(label, _)| label.as_str()).collect();
        self.graph.labels_wanted(&labels)
    }

    /// Read every label left that is asked for, the most asked first, and no
    /// other.
    fn read_what_is_wanted(&mut self) {
        loop {
            let wanted = self.wanted();
            let next = next_label(&self.left, &wanted);
            if self.ended.is_some() || wanted.get(next).is_none_or(|n| *n == 0) {
                return;
            }
            self.read(next);
        }
    }

    /// Read every label left, giving way after each.
    fn read_the_rest(&mut self) {
        while self.ended.is_none() && !self.left.is_empty() {
            let next = next_label(&self.left, &self.wanted());
            let (took, others) = self.read(next);
            let wanted = || self.wanted().iter().any(|n| *n > 0);
            if others && give_way(self.stop, took, &wanted) {
                self.ended = Some("the server is stopping");
            }
        }
    }

    /// Read the label at `at`: how long that took, and whether other work read
    /// from disk meanwhile.
    fn read(&mut self, at: usize) -> (u64, bool) {
        if self.stop.stopping() {
            self.ended = Some("the server is stopping");
            return (0, false);
        }
        if engram_graph::build_budget::past_the_build_line() {
            self.ended = Some("the process is past its build line");
            return (0, false);
        }
        self.wanted_first += usize::from(at > 0);
        let (label, columns) = self.left.remove(at);
        let (graph, stop) = (self.graph, self.stop);
        let before = engram_store::PAGED_PREADS.load(Relaxed);
        let began = crate::mono_ms();
        // Its own block reads counted on its thread; the process's from
        // the store's count.
        let (warmed, counters) = engram_observe::with_counters(|| {
            let wants: Vec<(String, bool, u64)> = columns.iter().map(|c| (c.key.1.clone(), c.key.2, c.bytes)).collect();
            graph.warm_label_columns_within_room(&label, &wants, &|| stop.stopping())
        });
        let took = crate::mono_ms().saturating_sub(began);
        self.reading = self.reading.saturating_add(took);
        let own = counters.get("paged.pread").copied().unwrap_or(0);
        let others = engram_store::PAGED_PREADS.load(Relaxed).saturating_sub(before).saturating_sub(own);
        for (c, warmed) in columns.iter().zip(warmed) {
            match warmed {
                engram_graph::WarmedColumn::Kept(bytes) => {
                    self.kept += 1;
                    self.kept_bytes = self.kept_bytes.saturating_add(bytes);
                    if self.named.len() < crate::KEPT_COLUMNS_IN_A_LINE {
                        self.named.push(format!(
                            "{}.{} {} MB in {} ms",
                            engram_observe::escape_for_log(&c.key.0),
                            engram_observe::escape_for_log(&c.key.1),
                            bytes >> 20,
                            took
                        ));
                    }
                }
                engram_graph::WarmedColumn::Held => self.held += 1,
                engram_graph::WarmedColumn::NoRoom => self.no_room += 1,
                engram_graph::WarmedColumn::NotKept => self.not_kept += 1,
            }
        }
        (took, others > 0)
    }

    /// The set's one line, of `asked` columns.
    fn say(&self, asked: usize, boot_ended: u64) {
        engram_observe::log_line!(
            "[engram-server] property working set after listening: {} of {asked} column(s) rebuilt, {} MB; {} \
             held current already; {} left out, their bytes past the room the column cache had beside the \
             columns it held; {} not kept, grown past that room as gathered, past the build line, stopped \
             or refused by the cache; {} label(s) read before their place, as statements asked for them; {} ms \
             since the boot ended, reading {} ms; {}; ended: {}",
            self.kept,
            self.kept_bytes >> 20,
            self.held,
            self.no_room,
            self.not_kept,
            self.wanted_first,
            crate::mono_ms().saturating_sub(boot_ended),
            self.reading,
            if self.named.is_empty() { "none".to_string() } else { self.named.join(", ") },
            self.ended.unwrap_or("every column was read")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// THE MOST ASKED FOR NEXT, else the first: and never one no statement of
    /// the last process asked for before one it did, whose room it would take.
    #[test]
    fn a_label_asked_for_is_read_before_its_place() {
        let of = |l: &str, unasked| (l.to_string(), vec![Carried { key: key(l, "a"), bytes: 1, unasked }]);
        let left = [of("Few", 0), of("Some", 0), of("Many", 0), of("Old", 1)];
        assert_eq!(next_label(&left, &[0, 0, 0, 0]), 0, "with nobody asking the order is the files'");
        assert_eq!(next_label(&left, &[1, 3, 9, 0]), 2, "the label most asked for was not read next");
        assert_eq!(next_label(&left, &[2, 2, 0, 0]), 0, "of two asked for as often the first");
        assert_eq!(next_label(&left, &[0, 0, 0, 50]), 0, "a label of an earlier start took the room of the last one's");
        assert_eq!(next_label(&[], &[]), 0);
    }

    /// NO PAUSE WHILE SOMEBODY ASKS for what is left, and the whole of it where
    /// nobody does.
    #[test]
    fn the_warm_gives_way_only_while_nobody_asks_for_what_is_left() {
        let stop = crate::control::Control::new();
        let began = std::time::Instant::now();
        assert!(!give_way(&stop, 60_000, &|| true));
        assert!(began.elapsed() < Duration::from_secs(10), "the warm paused while a label was asked for");
        let looks = std::cell::Cell::new(0);
        let third = || {
            looks.set(looks.get() + 1);
            looks.get() == 3
        };
        assert!(!give_way(&stop, 60_000, &third), "it goes on as somebody begins to ask");
        assert!(began.elapsed() < Duration::from_secs(20) && looks.get() == 3);
        let began = std::time::Instant::now();
        assert!(!give_way(&stop, 120, &|| false));
        assert!(began.elapsed() >= Duration::from_millis(120), "the warm gave no way to other work");
    }

    /// THE LABEL A STATEMENT WANTS A COLUMN OF, though it has the most members and
    /// so comes last: read before the first fulltext index, with every column the
    /// files name of it; and the others not until the indexes are built.
    #[test]
    fn a_label_asked_for_is_read_before_the_fulltext_indexes() {
        // Its statements may hold more than a share the reclaim's tests set.
        let _figures = crate::memory_reclaim::MEMORY_FIGURES_SET.lock().unwrap_or_else(|e| e.into_inner());
        let g = Graph::new(engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1));
        g.set_gathers_in_turn(true);
        g.set_columnar_scans(true);
        let run = |q: &str| {
            let s = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            engram_graph::run_stmt(&g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}"));
        };
        run("CREATE FULLTEXT INDEX notes FOR (n:Note) ON EACH [n.text]");
        run("UNWIND range(1, 20) AS i CREATE (:Note {text: 'a lantern ' + toString(i)})");
        run("UNWIND range(1, 1100) AS i CREATE (:Few {a: i})");
        run("UNWIND range(1, 3000) AS i CREATE (:Many {a: i, b: i, c: i})");
        g.set_fulltext_after_listening(true);
        let column = |l: &str, p: &str| Carried { key: key(l, p), bytes: 1, unasked: 0 };
        let columns = vec![column("Few", "a"), column("Many", "b"), column("Many", "c")];
        let stop = crate::control::Control::new();
        let mut rebuild = Rebuild::of(&g, &stop, columns);
        let order = |r: &Rebuild<'_>| -> Vec<String> { r.left.iter().map(|(l, _)| l.clone()).collect() };
        assert_eq!(order(&rebuild), ["Few", "Many"], "the premise: the label of the most members comes last");
        // A statement asks for a column of it no file names, and gathers that itself.
        run("MATCH (n:Many) RETURN max(n.a) AS m");
        crate::fulltext_after::build_owed(&stop, &g, &mut || {
            rebuild.read_what_is_wanted();
        });
        assert!(g.fulltext_index_stats("notes").is_some(), "the premise: the index was built");
        assert_eq!(order(&rebuild), ["Few"], "what a statement asked for was not read before the fulltext indexes");
        assert_eq!((rebuild.kept, rebuild.wanted_first), (2, 1), "the label's columns were read together and kept");
        rebuild.read_the_rest();
        assert_eq!((order(&rebuild).len(), rebuild.kept, rebuild.ended), (0, 3, None));
    }

    fn col(label: &str, prop: &str, bytes: u64, held: bool, asked: bool) -> ListedColumn {
        ListedColumn { label: label.to_string(), prop: prop.to_string(), presence: false, bytes, held, asked }
    }

    fn key(label: &str, prop: &str) -> Key {
        (label.to_string(), prop.to_string(), false)
    }

    /// A COLUMN ASKED FOR AND ABSENT AT THE WRITE IS LISTED: a statement kept
    /// `A.x` and a write retired it before the next cycle, so the cache does
    /// not hold it then. It is carried, asked, and so is one kept and retired
    /// within a cycle, which the graph names unheld.
    #[test]
    fn a_column_asked_for_and_absent_at_the_write_is_carried() {
        let mut asked = BTreeMap::new();
        let given = Given::new();
        let (held, carried) = lists(&[col("A", "x", 100, true, true)], &mut asked, &given, 1 << 30);
        assert_eq!(held, vec![key("A", "x")], "a column held and asked for was not listed held");
        assert!(carried.is_empty());
        let (held, carried) = lists(&[col("B", "y", 50, false, true)], &mut asked, &given, 1 << 30);
        assert!(held.is_empty(), "a column not held was listed held: {held:?}");
        let names: Vec<&Key> = carried.iter().map(|c| &c.key).collect();
        assert_eq!(
            names,
            vec![&key("A", "x"), &key("B", "y")],
            "a column asked for and retired before the write was not carried"
        );
        assert!(carried.iter().all(|c| c.unasked == 0), "a column asked for counts no start unasked: {carried:?}");
    }

    /// THE ORDER: held and asked first, in the held list; then carried, the
    /// asked ones, then the unasked fewest starts first; one unasked for
    /// [`UNASKED_STARTS_LET_GO`] starts in a row is let go of.
    #[test]
    fn the_lists_order_and_an_unasked_column_is_let_go_of_after_two_starts() {
        let mut asked = BTreeMap::new();
        let mut given = Given::new();
        given.insert(key("G", "old"), (10, 1));
        given.insert(key("G", "once"), (10, 0));
        given.insert(key("H", "warmed"), (10, 0));
        let now = [
            col("H", "warmed", 20, true, false),
            col("H", "read", 30, true, true),
            col("K", "kept", 40, false, true),
        ];
        let (held, carried) = lists(&now, &mut asked, &given, 1 << 30);
        assert_eq!(held, vec![key("H", "read")]);
        let order: Vec<(&Key, u32)> = carried.iter().map(|c| (&c.key, c.unasked)).collect();
        assert_eq!(
            order,
            vec![(&key("K", "kept"), 0), (&key("G", "once"), 1), (&key("H", "warmed"), 1)],
            "the carried list's order, or a column unasked two starts in a row kept"
        );
    }

    /// THE CUT: the held list's bytes first, then the carried in order, cut
    /// where the sum passes the budget; nothing after the cut.
    #[test]
    fn the_carried_list_is_cut_where_it_passes_the_budget() {
        let mut asked = BTreeMap::new();
        let given = Given::new();
        let now = [
            col("A", "held", 60, true, true),
            col("B", "a", 30, false, true),
            col("C", "b", 20, false, true),
            col("D", "c", 5, false, true),
        ];
        let (held, carried) = lists(&now, &mut asked, &given, 100);
        assert_eq!(held, vec![key("A", "held")]);
        let names: Vec<&Key> = carried.iter().map(|c| &c.key).collect();
        assert_eq!(names, vec![&key("B", "a")], "the cut: 60 + 30 fit 100, and 20 more pass it, and what follows is cut");
        let (_, none) = lists(&now, &mut BTreeMap::new(), &given, 0);
        assert!(none.is_empty(), "a column cache of no budget carried columns: {none:?}");
    }

    /// THE HELD COLUMNS' BYTES, in the carried file: each held column first,
    /// with its bytes as the graph names them and no start unasked, then the
    /// carried entries it does not name. A build before this one, which
    /// drops from the carried list what `warmset.tsv` names, reads the
    /// carried list it read before.
    #[test]
    fn the_carried_file_names_the_held_columns_bytes_and_a_build_before_reads_what_it_read() {
        let held = vec![key("H", "a")];
        let carried = vec![Carried { key: key("K", "k"), bytes: 5, unasked: 0 }];
        let file = with_held(&held, &[col("H", "a", 77, true, true)], &carried);
        assert_eq!(
            file,
            vec![Carried { key: key("H", "a"), bytes: 77, unasked: 0 }, carried[0].clone()],
            "the carried file did not name the held column first, with its bytes"
        );
        // What a build before this one keeps of it (`carried_columns` at its
        // start): the entries `warmset.tsv` does not name.
        let read_before: Vec<Carried> =
            parse_carried(&carried_body(&file)).into_iter().filter(|c| !held.contains(&c.key)).collect();
        assert_eq!(read_before, carried, "a build before this one read another carried list");
    }

    /// THE LARGEST LAST: of the columns the last process asked for, the
    /// smallest first by the bytes the files name, or by a figure at hand
    /// where they name none, which is asked for no other column; then those
    /// a start before carried unasked.
    #[test]
    fn the_largest_column_is_rebuilt_last_by_a_figure_at_hand_where_no_file_names_its_bytes() {
        let mut columns = vec![
            Carried { key: key("Big", "text"), bytes: 0, unasked: 0 },
            Carried { key: key("Unasked", "x"), bytes: 1, unasked: 1 },
            Carried { key: key("Mid", "x"), bytes: 5_000, unasked: 0 },
            Carried { key: key("Small", "x"), bytes: 0, unasked: 0 },
        ];
        in_warm_order(&mut columns, |k| match k.0.as_str() {
            "Big" => 1 << 33,
            "Small" => 100,
            _ => panic!("a figure at hand was asked for a column whose bytes a file names: {k:?}"),
        });
        let order: Vec<&str> = columns.iter().map(|c| c.key.0.as_str()).collect();
        assert_eq!(order, vec!["Small", "Mid", "Big", "Unasked"], "the largest column was not rebuilt last");
    }

    /// A LABEL ONCE, with all its columns in their order; the label with the
    /// fewest members to read for each asked column first, and one no
    /// statement asked a column of last, whatever it costs (ledger L-2701).
    #[test]
    fn a_label_is_read_once_and_the_one_that_brings_its_columns_soonest_first() {
        let c = |l: &str, p: &str, bytes, unasked| Carried { key: key(l, p), bytes, unasked };
        let queue = || {
            let mut q = vec![
                c("Many", "a", 1, 0),
                c("One", "a", 2, 0),
                c("Many", "b", 3, 0),
                c("Many", "c", 4, 0),
                c("Tiny", "a", 5, 1),
                c("One", "b", 6, 1),
            ];
            in_warm_order(&mut q, |_| 0);
            q
        };
        // 100 members a column of three, against 200 of one.
        let members = |l: &str| match l {
            "Many" => 300,
            "One" => 200,
            _ => 1,
        };
        let named = |room| -> Vec<(String, Vec<String>)> {
            by_label(queue(), room, members)
                .into_iter()
                .map(|(l, cs)| (l, cs.into_iter().map(|c| c.key.1).collect()))
                .collect()
        };
        let label = |l: &str, ps: &[&str]| (l.to_string(), ps.iter().map(|p| p.to_string()).collect::<Vec<_>>());
        assert_eq!(
            named(1 << 30),
            vec![label("Many", &["a", "b", "c"]), label("One", &["a", "b"]), label("Tiny", &["a"])],
            "a label read twice, or not in the order that serves its columns soonest"
        );
        // Not enough room for all: what nobody asked for goes last, apart.
        assert_eq!(
            named(20),
            vec![label("Many", &["a", "b", "c"]), label("One", &["a"]), label("Tiny", &["a"]), label("One", &["b"])],
            "a column nobody asked for took the room before one asked for"
        );
    }

    /// ONE QUEUE ONCE A START LISTENS: every column once, the held list's
    /// beside the carried file's, the fewest starts unasked first and of as
    /// many the smallest first, a held column, whose bytes are not known,
    /// before them.
    #[test]
    fn one_queue_holds_every_column_once_the_most_asked_and_smallest_first() {
        let held = vec![key("H", "a"), key("C", "big")];
        let carried = vec![
            Carried { key: key("C", "big"), bytes: 900, unasked: 0 },
            Carried { key: key("U", "once"), bytes: 1, unasked: 1 },
            Carried { key: key("C", "small"), bytes: 10, unasked: 0 },
        ];
        let order: Vec<(Key, u64, u32)> =
            to_warm(&held, carried).into_iter().map(|c| (c.key, c.bytes, c.unasked)).collect();
        assert_eq!(
            order,
            vec![
                (key("H", "a"), 0, 0),
                (key("C", "small"), 10, 0),
                (key("C", "big"), 900, 0),
                (key("U", "once"), 1, 1),
            ],
            "the queue's order, or a column in it twice"
        );
    }

    /// THE HELD FILE IS WRITTEN AS IT ALWAYS WAS, and read by the reader of
    /// a build before this one (main's, kept here as it reads): three fields a
    /// line. The carried file reads back as written, and a line of the held
    /// file's form, or a malformed one, is not taken for a carried entry.
    #[test]
    fn the_held_file_keeps_its_form_and_the_carried_file_reads_back() {
        let held = vec![key("A", "x"), ("B".to_string(), "y".to_string(), true)];
        let body = held_body(&held);
        assert_eq!(body, "A\tx\t0\nB\ty\t1\n", "the held file's form changed");
        // What a build before this one reads of it.
        let read_before: Vec<(String, String, bool)> = body
            .lines()
            .filter_map(|l| {
                let mut f = l.split('\t');
                let label = f.next()?.to_string();
                let prop = f.next()?.to_string();
                let presence = f.next()? == "1";
                (!label.is_empty() && !prop.is_empty()).then_some((label, prop, presence))
            })
            .collect();
        assert_eq!(read_before, held, "a build before this one read the held file otherwise");
        let carried = vec![
            Carried { key: key("C", "z"), bytes: 4_200_000, unasked: 0 },
            Carried { key: ("D".to_string(), "w".to_string(), true), bytes: 8, unasked: 1 },
        ];
        assert_eq!(parse_carried(&carried_body(&carried)), carried, "the carried file did not read back");
        assert!(parse_carried(&body).is_empty(), "a held line was taken for a carried one");
        assert!(parse_carried("E\tv\t2\t1\t0\nF\tu\t0\tx\t0\n\tq\t0\t1\t0\n").is_empty(), "a malformed line was taken");
    }
}
