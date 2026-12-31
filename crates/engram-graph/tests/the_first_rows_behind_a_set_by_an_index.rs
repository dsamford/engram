//! THE FIRST ROWS BEHIND A SET OF NODES BY AN INDEX over what they are ordered by, walked from the page's
//! end of it: the rows that are cut from all there are, in their order, equal ones too, wherever a walk can
//! answer; and taken where it costs less than every end gathered, which it may spend no more than. No index is
//! built within a statement for it: the gathers pay for one, and the build thread makes it.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::explain::describe;
use engram_graph::pipeline::always_walk_for_the_first_rows_for_test;
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, set_statement_read_race_hook_for_test, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Counts = BTreeMap<String, u64>;

const BY_THE_INDEX: &str = "interp.pipeline first rows behind a set by an index";
const GATHERED: &str = "interp.pipeline first rows behind a set gathered";
const GAVE_UP: &str = "interp.pipeline first rows: the walk was given up, every end is gathered";
const MOVED: &str = "interp.pipeline first rows: an end moved as the index was walked, every end is gathered";
const PAID: &str = "interp.pipeline first rows: an index was asked for, the gathers having paid for it";
const A_GATHER: &str = "interp.pipeline first rows: a gather of every end was reckoned at, in entries";
const A_WALK: &str = "interp.pipeline first rows: a walk of the index was reckoned at, in entries";
const BUILT: &str = "graph.range index builds";
const BUILT_WITHIN: &str = "interp.pipeline index-ordered topk had its index built within its statement";

/// The rows as they are printed, for a NaN is no NaN's equal; or that it was refused.
fn answer(g: &Graph, src: &str) -> Result<Vec<String>, String> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows.iter().map(|row| format!("{row:?}")).collect()).map_err(|e| e.to_string())
}

fn run(g: &Graph, src: &str) {
    answer(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn of(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A graph whose adjacency tables are built at the first hop that asks.
fn new_graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    g
}

/// Have the build thread's turn make the index over `prop`, of `label` or of every node.
fn index(g: &Graph, label: Option<&str>, prop: &str) {
    g.set_index_build_on_thread(true);
    g.ask_for_range_index(label, prop);
    g.build_asked_range_indexes(&|| false);
    g.set_index_build_on_thread(false);
}

/// `src` as it is answered, held to what is cut from all the rows, in its order; and where its order leaves
/// nothing open, to the general plan.
fn asked(g: &Graph, src: &str, is_total: bool, when: &str) -> (Result<Vec<String>, String>, Counts) {
    g.set_ordered_page_behind(false);
    let whole = answer(g, src);
    g.set_ordered_page_behind(true);
    let (rows, c) = engram_observe::with_counters(|| answer(g, src));
    assert_eq!(rows.is_err(), whole.is_err(), "{when}: refused by one road alone: `{src}`: {rows:?} and {whole:?}");
    if rows.is_ok() {
        assert_eq!(rows, whole, "{when}: not the rows, in their order, that are cut from all: `{src}`");
    }
    if is_total {
        g.set_columnar_scans(false);
        let general = answer(g, src);
        g.set_columnar_scans(true);
        assert_eq!(rows.is_err(), general.is_err(), "{when}: refused by one road alone: `{src}`: {rows:?} and {general:?}");
        if rows.is_ok() {
            assert_eq!(rows, general, "{when}: not the general plan's: `{src}`");
        }
    }
    (rows, c)
}

#[derive(Clone, Copy)]
struct Names {
    who: &'static str,
    knows: &'static str,
    by: &'static str,
    note: &'static str,
    day: &'static str,
}

const SCHEMAS: [Names; 2] = [
    Names { who: "Person", knows: "KNOWS", by: "HAS_CREATOR", note: "Message", day: "creationDate" },
    Names { who: "Sailor", knows: "BERTHS_BESIDE", by: "SCRAWLED_BY", note: "Entry", day: "tide" },
];

struct Draws(u64);

impl Draws {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }
}

/// A value of `lot`: few of them, so that many are equal. The last lots have some with none, and every kind.
fn a_day(d: &mut Draws, lot: u64) -> Option<Value> {
    let n = d.below(8) as i64;
    match lot % 7 {
        0 | 1 => Some(Value::Int(n)),
        2 => Some(Value::Float([-0.0, 0.0, 0.5, 6.0, 6.5, 7.25, -1.5, 3.0][n as usize])),
        3 => Some(Value::Str(format!("day {n}").as_str().into())),
        4 => Some(Value::DateTime { epoch_seconds: 1_000 + n / 2, nanos: 0, offset_seconds: 3_600 * (n % 2) as i32, zone: None }),
        5 => (n > 1).then_some(Value::Int(n)),
        _ => [Some(Value::Int(n)), Some(Value::Float(n as f64 + 0.5)), Some(Value::Bool(n > 3)), Some(Value::List(vec![Value::Int(n)].into())), None][d.below(5)].clone(),
    }
}

/// People who know each other, twice and themselves among them, each with a day of their own; and notes with one
/// writer, two or none, one person's twice; a note under the notes' label, under another beside it, or under none.
fn drawn(seed: u64, names: Names) -> Graph {
    let (g, mut d) = (new_graph(), Draws(seed.wrapping_mul(7_919) + 1));
    let none = BTreeMap::new();
    let of_a_day = |d: &mut Draws, no: i64| {
        let mut p = BTreeMap::from([("no".to_string(), Value::Int(no))]);
        p.extend(a_day(d, seed).map(|day| (names.day.to_string(), day)));
        p
    };
    let people: Vec<u64> =
        (0..3 + d.below(12) as i64).map(|i| g.create_node(&[names.who.into()], &of_a_day(&mut d, i)).expect("a person")).collect();
    for _ in 0..people.len() * 2 {
        let (a, b) = (people[d.below(people.len())], people[d.below(people.len())]);
        g.create_rel(a, names.knows, b, &none).expect("knows");
    }
    for i in 0..20 + d.below(80) as i64 {
        let labels = [vec![names.note], vec![names.note, "Kept"], vec!["Kept"], Vec::new()][d.below(6).saturating_sub(2)].clone();
        let labels: Vec<String> = labels.iter().map(|l| l.to_string()).collect();
        let note = g.create_node(&labels, &of_a_day(&mut d, 1_000 + i * 37 % 211)).expect("a note");
        for _ in 0..[0, 1, 1, 1, 2][d.below(5)] {
            g.create_rel(note, names.by, people[d.below(people.len())], &none).expect("by");
        }
    }
    for label in [Some(names.note), None] {
        index(&g, label, names.day);
        index(&g, label, "no");
    }
    g
}

/// One statement drawn, and whether its order leaves nothing open. No column has the name of a node: `f.no AS f`
/// would have ORDER BY's `f.no` read the number, which is refused.
fn a_statement(d: &mut Draws, names: Names, lot: u64) -> (String, bool) {
    let Names { who, knows, by, note, day } = names;
    let start = ["{no: 1}", "{no: 0}", ""][d.below(3)];
    let first = [format!("(p:{who} {start})-[:{knows}]-(f:{who})"), format!("(p:{who} {start})-[:{knows}]->(f)"), format!("(f:{who} {start})")][d.below(3)].clone();
    let end = [format!("(m:{note})"), "(m)".to_string(), format!("(m:{note}:Kept)")][d.below(3)].clone();
    // By either type the last hop may go back to where the first came from, by another relationship; and one of no type
    // is no road's but the general plan's.
    let last = [format!("<-[:{by}]-"), format!("-[:{knows}|{by}]-"), format!("<-[b:{by}]-"), "--".to_string()][d.below(4)].clone();
    let (low, high) = match lot % 7 {
        3 => ("'day 2'", "'day 5'"),
        4 => ("datetime({epochSeconds: 1001})", "datetime({epochSeconds: 1003})"),
        _ => ("1", "6"),
    };
    let conditions = [
        String::new(),
        format!("WHERE m.{day} IS NOT NULL"),
        format!("WHERE m.{day} <= {high}"),
        format!("WHERE m.{day} < {high}"),
        format!("WHERE m.{day} > {low} AND m.{day} <= {high}"),
        format!("WHERE {high} >= m.{day}"),
        format!("WHERE m.{day} >= {low}"),
    ];
    let condition = &conditions[d.below(conditions.len())];
    let way = ["", " DESC"][d.below(2)];
    let is_total = d.below(2) == 0;
    let more = if is_total { [", m.no, f.no", ", f.no DESC, i", ", toInteger(m.no) DESC, f.no"][d.below(3)] } else { ["", ", f.no"][d.below(2)] };
    let page = ["LIMIT 3", "LIMIT 1", "SKIP 2 LIMIT 5", "LIMIT 0", "LIMIT 500"][d.below(5)];
    let returned = format!("RETURN f.no AS whose, m.no AS i, m.{day} AS d ORDER BY d{way}{more} {page}");
    if d.below(3) == 0 {
        // The same in a stage of its own, each source once or as often as it was reached.
        let once = ["DISTINCT ", ""][d.below(2)];
        return (format!("MATCH {first} WITH {once}f MATCH (f){last}{end} {condition} {returned}"), is_total);
    }
    // As one path, or as two of one pattern.
    let between = ["", ", (f)"][d.below(2)];
    (format!("MATCH {first}{between}{last}{end} {condition} {returned}"), is_total)
}

/// WHEREVER A WALK CAN ANSWER it gives the rows that are cut from all, and by the same road whatever the names are.
#[test]
fn drawn_statements_are_answered_as_from_all_the_rows() {
    let (mut taken, mut by_either) = ([0; 2], 0);
    always_walk_for_the_first_rows_for_test(true);
    for seed in 0..63 {
        let graphs = SCHEMAS.map(|names| drawn(seed, names));
        for at in 0..16 {
            let both = SCHEMAS.iter().zip(&graphs).map(|(names, g)| {
                let (src, is_total) = a_statement(&mut Draws(seed * 100 + at + 1), *names, seed);
                let (rows, c) = asked(g, &src, is_total, &format!("graph {seed}"));
                assert!(rows.is_ok(), "the premise: every statement drawn is answered: `{src}`: {rows:?}");
                (rows.ok(), [BY_THE_INDEX, GATHERED].map(|k| of(&c, k)), src.contains('|'))
            });
            let both: Vec<_> = both.collect();
            assert_eq!(both[0], both[1], "the names of the schema decided: graph {seed}, statement {at}");
            taken[0] += both[0].1[0];
            taken[1] += both[0].1[1];
            by_either += if both[0].2 { both[0].1[0] } else { 0 };
        }
    }
    always_walk_for_the_first_rows_for_test(false);
    assert!(taken[0] > 150, "the premise: many by the index, and some gathered: {taken:?}");
    assert!(by_either > 40, "the premise: some by the index over a hop that may go back: {by_either}");
}

/// Two thousand sailors with thirty entries each, no two of one tide; the first hundred's are the lowest. `index`ed
/// or not, and asked once each way round, so that the hop's tables are held.
fn logbooks(is_indexed: bool) -> Graph {
    let g = new_graph();
    run(&g, "UNWIND range(0, 1999) AS i CREATE (:Sailor {no: i, crew: i / 100})");
    run(&g, "MATCH (s:Sailor) UNWIND range(0, 29) AS j WITH s, s.no * 30 + j AS e CREATE (s)-[:SIGNED]->(:Entry {no: e, tide: CASE WHEN e < 3000 THEN e ELSE 3000 + (e - 3000) * 7919 % 57000 END})");
    if is_indexed {
        index(&g, Some("Entry"), "tide");
        index(&g, Some("Entry"), "no");
    }
    for hop in ["(s:Sailor {no: 7})-[:SIGNED]->(e)", "(e:Entry {no: 7})<-[:SIGNED]-(s)"] {
        run(&g, &format!("MATCH {hop} RETURN count(*) AS n"));
        run(&g, &format!("MATCH {hop} RETURN s.no AS s, e.no AS e"));
    }
    g
}

fn newest_of(sailors: &str) -> String {
    format!("MATCH (s:Sailor{sailors})-[:SIGNED]->(e:Entry) WHERE e.tide < 59000 RETURN s.no AS s, e.no AS no ORDER BY e.tide DESC, toInteger(e.no) LIMIT 20")
}

/// BY WHAT IT COSTS: a set with all the entries by the index, one sailor with thirty by a gather; and what each was
/// reckoned at is told.
#[test]
fn a_set_with_most_ends_walks_the_index_and_one_with_few_gathers() {
    let g = logbooks(true);
    for (sailors, is_walked) in [("", true), (" {no: 1500}", false)] {
        let src = newest_of(sailors);
        let (rows, c) = asked(&g, &src, true, "by cost");
        assert_eq!(rows.expect("answered").len(), 20, "the premise: a full page: `{src}`");
        assert_eq!((of(&c, BY_THE_INDEX) > 0, of(&c, GATHERED) > 0), (is_walked, !is_walked), "the dearer road was taken: `{src}`: {c:?}");
        assert!(of(&c, A_GATHER) > 0 && of(&c, A_WALK) > 0, "what each road was reckoned at isn't told: `{src}`");
        assert_eq!(of(&c, A_WALK) < of(&c, A_GATHER), is_walked, "the dearer road was taken: `{src}`: {c:?}");
    }
}

/// WHERE THE RECKONING IS WRONG the walk ends at its allowance: a hundred sailors whose entries are the lowest of all.
#[test]
fn a_walk_that_finds_nothing_gives_up_and_the_answer_stands() {
    let g = logbooks(true);
    let src = "MATCH (s:Sailor)-[:SIGNED]->(e:Entry) WHERE s.crew = 0 RETURN s.no AS s, e.no AS no ORDER BY e.tide DESC, e.no LIMIT 20";
    let (rows, c) = asked(&g, src, true, "all low");
    assert_eq!(rows.expect("answered").len(), 20, "the premise: a full page");
    assert_eq!((of(&c, BY_THE_INDEX), of(&c, GAVE_UP), of(&c, GATHERED)), (0, 1, 1), "the premise: begun by the index and given up: {c:?}");
}

/// A KEY BEHIND THE FIRST that can't be told of an end off the page fails the statement by either road.
#[test]
fn a_key_that_fails_for_an_end_off_the_page_fails_the_statement() {
    let g = logbooks(true);
    let src = newest_of("");
    let (_, c) = asked(&g, &src, true, "each has a number");
    assert_eq!(of(&c, BY_THE_INDEX), 1, "the premise: by the index");
    run(&g, "MATCH (e:Entry {tide: 1}) SET e.no = ['no number']");
    let (rows, _) = asked(&g, &src, true, "one of the lowest has a list");
    assert!(rows.is_err(), "answered though a key of one end can't be told: {rows:?}");
}

/// AN END THAT MOVES as the index is walked is on no page by what it was.
#[test]
fn an_end_that_moved_as_the_index_was_walked_is_not_on_the_page_by_its_old_key() {
    let g = logbooks(true);
    let src = "MATCH (s:Sailor)-[:SIGNED]->(e:Entry) RETURN e.no AS no, e.tide AS tide ORDER BY e.tide DESC, e.no LIMIT 20";
    let (_, c) = asked(&g, src, true, "quiet");
    assert_eq!(of(&c, BY_THE_INDEX), 1, "the premise: by the index");
    let moved = Arc::new(AtomicBool::new(false));
    let told = Arc::clone(&moved);
    // The first read of a column is the walk's own, of the keys of the ends it found.
    set_statement_read_race_hook_for_test(Some(Box::new(move |g: &Graph| {
        std::thread::scope(|on| {
            on.spawn(|| run(g, "MATCH (e:Entry) WHERE e.tide > 59990 SET e.tide = 0 - e.tide"));
        });
        told.store(true, Ordering::SeqCst);
    })));
    let (rows, c) = engram_observe::with_counters(|| answer(&g, src));
    set_statement_read_race_hook_for_test(None);
    assert!(moved.load(Ordering::SeqCst), "the premise: they moved meanwhile");
    assert_eq!(rows, answer(&g, src), "a page holds ends by keys they no longer have, and lacks those behind them");
    assert_eq!(of(&c, MOVED), 1, "the premise: found out by the walk");
}

/// NO INDEX IS BUILT WITHIN A STATEMENT where there is a thread to build it: the gathers pay for it, it is asked for
/// once they have, and the next statement has it. Without the thread none is asked for.
#[test]
fn the_gathers_pay_for_an_index_and_none_waits_for_it() {
    let src = newest_of("");
    let g = logbooks(false);
    // The second key's, by which it is known that none can fail.
    index(&g, Some("Entry"), "no");
    for _ in 0..6 {
        let (_, c) = engram_observe::with_counters(|| answer(&g, &src));
        assert_eq!((of(&c, PAID), of(&c, BUILT), of(&c, GATHERED)), (0, 0, 1), "asked for an index nobody builds: {c:?}");
    }
    g.set_index_build_on_thread(true);
    let mut asks = 0;
    for _ in 0..12 {
        let (_, c) = engram_observe::with_counters(|| answer(&g, &src));
        assert_eq!((of(&c, BUILT), of(&c, GATHERED)), (0, 1), "a statement built an index, or waited for one: {c:?}");
        asks += of(&c, PAID);
    }
    assert!(asks > 0, "the gathers paid for no index");
    assert!(g.build_asked_range_indexes(&|| false) > 0, "the premise: it was asked for");
    let (_, c) = asked(&g, &src, true, "once it is there");
    assert_eq!(of(&c, BY_THE_INDEX), 1, "the index the gathers paid for is not used: {c:?}");
}

/// THE NEWEST BEHIND A CARRIED SET builds its index within the statement only where no thread would: `PROFILE` tells
/// of it, and with the thread every end is gathered until it is there.
#[test]
fn a_later_stage_builds_no_large_index_beside_a_build_thread() {
    let src = "MATCH (s:Sailor) WHERE s.crew > 3 WITH DISTINCT s MATCH (s)-[:SIGNED]->(e:Entry) WHERE e.tide < 59000 \
               RETURN s.no AS s, e.no AS no ORDER BY e.tide DESC, e.no ASC LIMIT 20";
    let g = logbooks(false);
    let told = |g: &Graph| {
        let plan = describe(g, &parse_any(src).expect("parse"), &BTreeMap::new()).expect("explained");
        format!("{plan:?}").contains("an index over every node's `tide` built within it first")
    };
    g.set_index_build_on_thread(true);
    assert!(!told(&g), "a build is told of that the statement leaves to the thread");
    let (gathered, c) = engram_observe::with_counters(|| answer(&g, src));
    assert_eq!((of(&c, BUILT), of(&c, BUILT_WITHIN)), (0, 0), "an index over sixty thousand nodes was built within a statement: {c:?}");
    g.set_index_build_on_thread(false);
    assert!(told(&g), "EXPLAIN doesn't tell that an index is built within the statement");
    let (built, c) = engram_observe::with_counters(|| answer(&g, src));
    assert!(of(&c, BUILT) > 0 && of(&c, BUILT_WITHIN) == 1, "an index was built within a statement and nothing tells of it: {c:?}");
    assert_eq!(gathered.expect("answered").len(), 20, "the premise: a full page");
    assert_eq!(built, asked(&g, src, true, "once it is there").0, "by the index it built");
    assert!(!told(&g), "a build is told of that is done");
}

/// AN END HIDDEN FROM A READER takes no place where every walk that can answer is taken: the page is of the next ones.
#[test]
fn a_hidden_end_takes_no_place_where_an_index_is_walked() {
    let g = logbooks(true);
    run(&g, "MATCH (e:Entry) WHERE e.tide IN [59999, 59997] SET e:Sealed");
    let scope = Arc::new(AccessScope { labels: Visibility { only: None, hidden: ["Sealed".to_string()].into_iter().collect() }, ..AccessScope::default() });
    let tides = |ns: [i64; 3]| -> Result<Vec<String>, String> { Ok(ns.map(|n| format!("{:?}", vec![Value::Int(n)])).to_vec()) };
    always_walk_for_the_first_rows_for_test(true);
    for end in ["(e:Entry)", "(e)"] {
        let src = format!("MATCH (s:Sailor)-[:SIGNED]->{end} WHERE e.tide > 3 RETURN e.tide AS t ORDER BY e.tide DESC LIMIT 3");
        assert_eq!(answer(&g, &src), tides([59999, 59998, 59997]), "the premise: to one who may see all: `{src}`");
        let seen = with_access(Some(Arc::clone(&scope)), || answer(&g, &src));
        assert_eq!(seen, tides([59998, 59996, 59995]), "a hidden end took a place, or was shown: `{src}`");
    }
    always_walk_for_the_first_rows_for_test(false);
}

/// A READER WHO IS NOT SHOWN EVERYTHING has every end gathered, wherever a walk could answer, and is told by EXPLAIN
/// of no choice: with the newest end hidden, with a relationship to it hidden, and with nothing on the page hidden;
/// behind the first part of a pattern and behind a carried set.
#[test]
fn a_reader_who_is_not_shown_everything_walks_no_index() {
    let g = logbooks(true);
    run(&g, "MATCH (e:Entry) WHERE e.tide = 59999 SET e:Sealed");
    run(&g, "MATCH (s:Sailor {no: 0}), (e:Entry) WHERE e.tide = 59998 CREATE (s)-[:SCRAWLED]->(e)");
    let named = |names: &[&str]| names.iter().map(|n| n.to_string()).collect();
    let hides = |names: &[&str]| Visibility { only: None, hidden: named(names) };
    let shows = |names: &[&str]| Visibility { only: Some(named(names)), ..Visibility::default() };
    let tides = |ns: [i64; 3]| -> Result<Vec<String>, String> { Ok(ns.map(|n| format!("{:?}", vec![Value::Int(n)])).to_vec()) };
    let scopes = [
        ("the newest end", AccessScope { labels: hides(&["Sealed"]), ..AccessScope::default() }, tides([59998, 59998, 59997])),
        ("a relationship", AccessScope { types: hides(&["SCRAWLED"]), ..AccessScope::default() }, tides([59999, 59998, 59997])),
        ("other labels", AccessScope { labels: shows(&["Sailor", "Entry"]), ..AccessScope::default() }, tides([59999, 59998, 59998])),
    ];
    let told = |src: &str| {
        let plan = describe(&g, &parse_any(src).expect("parse"), &BTreeMap::new()).expect("explained");
        format!("{plan:?}").contains("every end gathered or an index walked in the page's order, whichever costs less")
    };
    always_walk_for_the_first_rows_for_test(true);
    for first in ["MATCH (s:Sailor)", "MATCH (s:Sailor) WHERE s.no < 5000 WITH DISTINCT s MATCH (s)"] {
        let src = format!("{first}-[:SIGNED|SCRAWLED]->(e:Entry) RETURN e.tide AS t ORDER BY e.tide DESC LIMIT 3");
        let (rows, c) = engram_observe::with_counters(|| answer(&g, &src));
        assert_eq!(rows, tides([59999, 59998, 59998]), "the premise: to one who may see all: `{src}`");
        assert_eq!(of(&c, BY_THE_INDEX), 1, "the premise: by the index: `{src}`");
        assert!(told(&src), "EXPLAIN doesn't say that the side is chosen by cost: `{src}`");
        for (hidden, scope, page) in &scopes {
            let scope = Arc::new(scope.clone());
            let (rows, c) = engram_observe::with_counters(|| with_access(Some(Arc::clone(&scope)), || answer(&g, &src)));
            assert_eq!(rows, *page, "{hidden} hidden, and it took a place, or was shown: `{src}`");
            assert_eq!(of(&c, BY_THE_INDEX), 0, "{hidden} hidden, and the index was walked: `{src}`");
            assert!(!with_access(Some(scope), || told(&src)), "{hidden} hidden, and EXPLAIN tells of an index: `{src}`");
        }
    }
    always_walk_for_the_first_rows_for_test(false);
}
