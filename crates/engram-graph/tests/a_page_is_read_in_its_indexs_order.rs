#![allow(clippy::disallowed_methods)]
//! THE FIRST PAGE OF ONE OWNER'S NODES IS READ IN A DECLARED COMPOSITE'S ORDER
//! (ledger L-2780) and is the page ORDER BY gives.
//!
//! `MATCH (n:Item) WHERE n.owner = $x RETURN .. ORDER BY n.time DESC LIMIT 200`
//! over an index on `(owner, time)`, the times strings: read from the end of the
//! owner's range, a record for each row. Each question here is asked three times:
//! with the page on, with it off, and with its sort key in a `coalesce`, which no
//! index can order. All give one answer. What is read is counted, not timed.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, Visibility, run_stmt,
    set_node_read_hook_for_test, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const CLAIMED: &str = "interp.recogniser claimed: a page in its index's order";
const READ: &str = "interp.records read for a page in its index's order";
const MAY_LACK: &str = "interp.a page in its index's order was not taken: its index may lack a node of the range";
const TOO_FEW_PASS: &str = "interp.a page in its index's order was given up: too few of its nodes pass its condition";
const AGAIN: &str = "interp.a page in its index's order was begun again: a node it read had moved";

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

fn run(g: &Graph, src: &str) -> Rows {
    run_with(g, src, &BTreeMap::new())
}

fn run_with(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Rows {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, params.clone()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn count(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

/// A node's further labels, its owner, its time and its kind.
type Item<'a> = (&'a [&'a str], &'a str, Option<Value>, Option<&'a str>);

/// The items, `k` their number, under a composite over `keys`, in one commit; and
/// the composite made, as any seek by all its keys makes it.
fn graph(keys: &[&str], items: &[Item<'_>]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    fill(&g, keys, items);
    g
}

fn fill(g: &Graph, keys: &[&str], items: &[Item<'_>]) {
    let on: Vec<String> = keys.iter().map(|k| format!("n.{k}")).collect();
    run(g, &format!("CREATE INDEX item_page FOR (n:Item) ON ({})", on.join(", ")));
    g.begin_txn().expect("begin");
    for (k, (labels, owner, time, kind)) in items.iter().enumerate() {
        let labels: Vec<String> = std::iter::once(&"Item").chain(*labels).map(|l| (*l).to_string()).collect();
        let mut props = BTreeMap::from([("k".to_string(), Value::Int(k as i64)), ("owner".to_string(), text(owner))]);
        props.extend(time.iter().map(|t| ("time".to_string(), t.clone())));
        props.extend(kind.iter().map(|t| ("kind".to_string(), text(t))));
        g.create_node(&labels, &props).expect("an item");
    }
    g.commit_txn().expect("commit");
    let all: Vec<String> = keys.iter().map(|k| format!("{k}: 'none'")).collect();
    for _ in 0..2 {
        run(g, &format!("MATCH (n:Item {{{}}}) RETURN n.k", all.join(", ")));
    }
}

/// `n` times in no order, each of them three items'.
fn times(n: usize) -> Vec<Value> {
    (0..n).map(|i| text(&format!("2026-01-01T{:05}", (i * 7_919) % n / 3))).collect()
}

/// Two thousand items of `a`, and three hundred of `b`.
fn two_owners() -> Vec<Item<'static>> {
    let mut items: Vec<Item<'static>> = times(2_000).into_iter().map(|t| -> Item<'static> { (&[], "a", Some(t), Some("x")) }).collect();
    items.extend(times(300).into_iter().map(|t| -> Item<'static> { (&[], "b", Some(t), Some("x")) }));
    items
}

/// `src`'s rows and counts, with the page on; the same rows with it off, and by no
/// index's order.
fn asked(g: &Graph, src: &str) -> (Rows, Counts) {
    g.set_index_order_page(false);
    let off = run(g, src);
    let unordered =
        src.replace("n.time DESC", "coalesce(n.time, null) DESC").replace("ORDER BY n.time ", "ORDER BY coalesce(n.time, null) ");
    assert_eq!(run(g, &unordered), off, "the premise: one answer without the page: `{src}`");
    g.set_index_order_page(true);
    let (on, c) = engram_observe::with_counters(|| run(g, src));
    assert_eq!(on, off, "the page is not what ORDER BY gives: `{src}`: {c:?}");
    (on, c)
}

/// As [`asked`], the page taken and `read` records read for it.
fn paged(g: &Graph, src: &str, read: u64) -> Rows {
    let (rows, c) = asked(g, src);
    assert_eq!(count(&c, CLAIMED), 1, "no page was read in the index's order: `{src}`: {c:?}");
    assert_eq!(count(&c, READ), read, "records read for the page: `{src}`");
    rows
}

/// As [`asked`], the page not taken.
fn ordinary(g: &Graph, src: &str) -> (Rows, Counts) {
    let (rows, c) = asked(g, src);
    assert_eq!(count(&c, CLAIMED), 0, "a page was read in the index's order: `{src}`");
    (rows, c)
}

/// A RECORD FOR A ROW, whichever way the question is put: ties by their ids, a page
/// further on, an alias, a WITH and what follows it, the whole node.
#[test]
fn the_newest_of_one_owner_are_read_and_no_others() {
    let g = graph(&["owner", "time"], &two_owners());
    let mine = "MATCH (n:Item) WHERE n.owner = 'a'";
    let rows = paged(&g, &format!("{mine} RETURN n.k, n.time ORDER BY n.time DESC LIMIT 200"), 200);
    assert_eq!(rows.len(), 200);
    assert!(rows.windows(2).any(|w| w[0][1] == w[1][1]), "the premise: some share a time");
    for (src, read) in [
        ("MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 10", 10),
        ("MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC SKIP 7 LIMIT 10", 17),
        ("MATCH (n:Item {owner: 'a'}) RETURN n ORDER BY n.time DESC LIMIT 10", 10),
        ("MATCH (n:Item {owner: 'a'}) RETURN n.k AS k, n.time AS t ORDER BY t DESC LIMIT 10", 10),
        ("MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.owner, n.time DESC LIMIT 10", 10),
        ("MATCH (n:Item {owner: 'a'}) RETURN n.k + 1 AS after, labels(n) AS named ORDER BY n.time DESC LIMIT 1000", 1_000),
        ("MATCH (n:Item) WHERE n.owner = 'a' AND n.time IS NOT NULL RETURN n.k ORDER BY n.time DESC LIMIT 10", 10),
        ("MATCH (n:Item) WHERE n.owner = 'a' AND n.time < '2026-01-01T00400' RETURN n.k ORDER BY n.time DESC LIMIT 10", 10),
        ("MATCH (n:Item) WHERE n.owner = 'a' AND '2026-01-01T00400' >= n.time RETURN n.k ORDER BY n.time DESC LIMIT 10", 10),
        ("MATCH (n:Item) WHERE n.owner = 'a' AND n.time > '2026-01-01T00600' RETURN n.k ORDER BY n.time DESC LIMIT 10", 10),
        ("MATCH (n:Item) WHERE n.owner = 'a' WITH n ORDER BY n.time DESC LIMIT 10 OPTIONAL MATCH (n)-[:HOLDS]->(s) RETURN n.k, s", 10),
        ("MATCH (n:Item) WHERE n.owner = 'a' WITH n.k AS k ORDER BY n.time DESC LIMIT 10 WHERE k > 900 RETURN sum(k) AS s", 10),
        ("MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time LIMIT 10", 10),
        ("MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time SKIP 7 LIMIT 10", 17),
        ("MATCH (n:Item) WHERE n.owner = 'a' AND n.time > '2026-01-01T00600' RETURN n.k ORDER BY n.time LIMIT 10", 10),
    ] {
        paged(&g, src, read);
    }
    // Its whole range asked for, an owner unknown, no LIMIT, a key that is none of
    // the index's: the ordinary road's.
    for src in [
        "MATCH (n:Item {owner: 'b'}) RETURN n.k ORDER BY n.time DESC LIMIT 300",
        "MATCH (n:Item {owner: 'nobody'}) RETURN n.k ORDER BY n.time DESC LIMIT 10",
        "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC",
        "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.k DESC LIMIT 10",
        "MATCH (n:Item {owner: 'a'}) RETURN DISTINCT n.time AS t ORDER BY t DESC LIMIT 10",
        "MATCH (n:Item {owner: 'a'}) RETURN n.time AS t, count(*) AS c ORDER BY t DESC LIMIT 10",
    ] {
        ordinary(&g, src);
    }
}

/// `g` with its index made again of every kind or of strings alone, and at hand.
fn of_strings_alone(g: &Graph, alone: bool) {
    g.set_composites_of_every_kind(!alone);
    for _ in 0..2 {
        run(g, "MATCH (n:Item {owner: 'none', time: 'none'}) RETURN n.k");
    }
}

/// `src` read in the index's order where it holds every kind; where it holds strings
/// alone, the ordinary road's, for the index lacks a node.
fn where_every_kind_is(g: &Graph, alone: bool, src: &str) -> Rows {
    if !alone {
        return paged(g, src, 20);
    }
    let (rows, c) = ordinary(g, src);
    assert_eq!(count(&c, MAY_LACK), 1, "{c:?}");
    rows
}

/// A NODE THE INDEX LEAVES OUT IS NOT MISSED. Greatest first one without a time
/// comes before all, and one whose time is a number after the strings. An index of
/// every kind has them where they stand. Of one of strings alone the owner
/// who has one is asked the ordinary way, and any other in the index's order;
/// and he too where the WHERE leaves that node out itself.
#[test]
fn a_node_without_the_key_or_with_a_number_in_it_is_on_its_page() {
    for alone in [false, true] {
        a_node_the_index_may_leave_out(alone);
    }
}

fn a_node_the_index_may_leave_out(alone: bool) {
    let page = |owner: &str, more: &str| format!("MATCH (n:Item) WHERE n.owner = '{owner}'{more} RETURN n.k, n.time ORDER BY n.time DESC LIMIT 20");
    let mut items = two_owners();
    items.push((&[], "b", None, Some("x")));
    let g = graph(&["owner", "time"], &items);
    of_strings_alone(&g, alone);
    paged(&g, &page("a", ""), 20);
    let rows = where_every_kind_is(&g, alone, &page("b", ""));
    assert_eq!(rows[0], vec![Value::Int(2_300), Value::Null], "the node without a time comes first");
    paged(&g, &page("b", " AND n.time IS NOT NULL"), 20);
    paged(&g, &page("b", " AND n.time < '2026-01-01T00090'"), 20);

    // A number is not null, and no string: a bound by a string alone leaves it out.
    let mut items = two_owners();
    items.push((&[], "b", Some(Value::Int(5)), Some("x")));
    let g = graph(&["owner", "time"], &items);
    of_strings_alone(&g, alone);
    paged(&g, &page("a", ""), 20);
    paged(&g, &page("b", " AND n.time < '2026-01-01T00090'"), 20);
    let all = |more: &str| format!("MATCH (n:Item) WHERE n.owner = 'b'{more} RETURN n.k ORDER BY n.time DESC SKIP 290 LIMIT 11");
    for more in ["", " AND n.time IS NOT NULL"] {
        where_every_kind_is(&g, alone, &page("b", more));
        // All there are, so the ordinary road's whatever the index holds.
        let (rows, _) = ordinary(&g, &all(more));
        assert_eq!(rows.last(), Some(&vec![Value::Int(2_300)]), "a number comes after every string");
    }
}

/// `IS NOT NULL` WHERE THE LABEL HOLDS A DATE says nothing of it: it is not null, it
/// is in no index of strings alone, and greatest first it comes before every string.
#[test]
fn is_not_null_says_nothing_of_a_date() {
    let mut items = two_owners();
    items.extend((0..30).map(|i| -> Item<'static> { (&[], "c", Some(if i < 25 { text("t") } else { Value::Date(20_000 + i) }), Some("x")) }));
    let g = graph(&["owner", "time"], &items);
    let src = "MATCH (n:Item) WHERE n.owner = 'c' AND n.time IS NOT NULL RETURN n.k ORDER BY n.time DESC LIMIT 20";
    for alone in [false, true] {
        of_strings_alone(&g, alone);
        let rows = where_every_kind_is(&g, alone, src);
        assert_eq!(rows[0], vec![Value::Int(2_329)], "the premise: the latest date comes first");
    }
}

/// TIMES AS TEXT IN MIXED FORMS sort as text, by ORDER BY and by the index alike:
/// one instant written four ways is four strings. And strings that try the
/// index's own marks: empty, a zero byte, one the beginning of another.
#[test]
fn mixed_forms_of_one_time_stand_as_order_by_has_them() {
    let forms = [
        "2026-12-25T09:00Z",
        "2026-12-25T09:00:00.000Z",
        "2026-12-25T09:00:00Z",
        "2026-12-25T10:00+01:00",
        "2026-12-25T09:00",
        "2026-12-25",
        "",
        "2026-12-25T09:00\0",
        "2026-12-25T09:00\0Z",
        "\0",
        "\u{e9}t\u{e9}",
        "Z",
    ];
    let items: Vec<Item<'_>> = (0..1_200).map(|i| -> Item<'_> { (&[], "m", Some(text(forms[(i * 7) % 12])), Some("x")) }).collect();
    let g = graph(&["owner", "time"], &items);
    for (skip, limit) in [(0, 50), (0, 350), (90, 120), (640, 200), (1_000, 150)] {
        let src = format!("MATCH (n:Item {{owner: 'm'}}) RETURN n.k, n.time ORDER BY n.time DESC SKIP {skip} LIMIT {limit}");
        assert_eq!(paged(&g, &src, skip + limit).len() as u64, limit);
    }
    for form in ["2026-12-25T09:00:00Z", "2026-12-25T09:00", ""] {
        for op in ["<=", "<", ">", ">="] {
            let src = format!("MATCH (n:Item) WHERE n.owner = 'm' AND n.time {op} '{form}' RETURN n.k, n.time ORDER BY n.time DESC LIMIT 60");
            asked(&g, &src);
        }
    }
}

/// A ZERO BYTE IN THE OWNER AND IN THE TIME, the byte the index marks the end of a
/// value with: at its end, twice, before another, and alone. Every owner's page,
/// with every bound at every one of the times, is what a sort of the values
/// themselves gives; and is read in the index's order wherever its range holds
/// more than it.
#[test]
fn a_zero_byte_in_a_value_ends_no_range() {
    const OWNERS: [&str; 5] = ["o", "o\0", "o\0\0", "o\0p", "\0"];
    const TIMES: [&str; 6] = ["t", "t\0", "t\0\0", "t\0z", "\0", ""];
    // Thirty of each time for each owner, in no order.
    let all: Vec<(&str, &str)> = (0..900).map(|i| (i * 7) % 30).map(|at| (OWNERS[at % 5], TIMES[at / 5])).collect();
    let items: Vec<Item<'_>> = all.iter().map(|(owner, time)| -> Item<'_> { (&[], *owner, Some(text(time)), Some("x")) }).collect();
    let g = graph(&["owner", "time"], &items);
    let holds = |op: &str, time: &str, at: &str| match op {
        "<" => time < at,
        "<=" => time <= at,
        ">" => time > at,
        ">=" => time >= at,
        _ => true,
    };
    let mut pages = 0;
    for owner in OWNERS {
        for op in ["", "<", "<=", ">", ">="] {
            for at in if op.is_empty() { &TIMES[..1] } else { &TIMES[..] } {
                let bound = if op.is_empty() { String::new() } else { format!(" AND n.time {op} $at") };
                let mut want: Vec<(&str, i64)> = all
                    .iter()
                    .enumerate()
                    .filter(|(_, (o, t))| *o == owner && holds(op, t, at))
                    .map(|(k, (_, t))| (*t, k as i64))
                    .collect();
                want.sort_by(|a, b| b.0.cmp(a.0).then(a.1.cmp(&b.1)));
                let params = BTreeMap::from([("x".to_string(), text(owner)), ("at".to_string(), text(at))]);
                for limit in [10, 45] {
                    let src = format!("MATCH (n:Item) WHERE n.owner = $x{bound} RETURN n.k ORDER BY n.time DESC LIMIT {limit}");
                    let said = format!("owner {owner:?}, times {op} {at:?}, {limit} of {}", want.len());
                    let page: Rows = want.iter().take(limit).map(|(_, k)| vec![Value::Int(*k)]).collect();
                    g.set_index_order_page(false);
                    assert_eq!(run_with(&g, &src, &params), page, "the ordinary road: {said}");
                    g.set_index_order_page(true);
                    let (rows, c) = engram_observe::with_counters(|| run_with(&g, &src, &params));
                    assert_eq!(rows, page, "the page is not what ORDER BY gives: {said}");
                    assert_eq!(count(&c, CLAIMED), u64::from(want.len() > limit), "whether it was read in the index's order: {said}: {c:?}");
                    pages += count(&c, CLAIMED);
                }
            }
        }
    }
    assert!(pages > 100, "the premise: {pages} pages were read in the index's order");
}

/// TWO INDEXES FIT, AND THE BETTER IS NOT AT HAND: the page is read from the other,
/// its further condition asked of each node. Once the better one is held, from it,
/// a record for a row.
#[test]
fn a_page_is_read_from_the_index_at_hand_where_a_better_one_is_not() {
    const NOT_AT_HAND: &str = "interp.a page in its index's order was not taken: its index is not at hand";
    let items: Vec<Item<'_>> = times(2_000)
        .into_iter()
        .enumerate()
        .map(|(i, t)| -> Item<'_> { (&[], "a", Some(t), Some(if i % 2 == 0 { "x" } else { "y" })) })
        .collect();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX item_kind_page FOR (n:Item) ON (n.owner, n.kind, n.time)");
    fill(&g, &["owner", "time"], &items);
    let src = "MATCH (n:Item) WHERE n.owner = 'a' AND n.kind = 'x' RETURN n.k ORDER BY n.time DESC LIMIT 20";
    // The page first: the ordinary road would make the index it lacks.
    g.set_index_order_page(true);
    let (rows, c) = engram_observe::with_counters(|| run(&g, src));
    assert_eq!(count(&c, NOT_AT_HAND), 1, "the premise: the better index is not at hand: {c:?}");
    assert_eq!(count(&c, CLAIMED), 1, "the index at hand was not asked: {c:?}");
    assert!((21..=128).contains(&count(&c, READ)), "half of what it reads is of the kind, and it read {}", count(&c, READ));
    let (same, _) = asked(&g, src);
    assert_eq!(rows, same, "the page is not what ORDER BY gives, from the index at hand");
    for _ in 0..2 {
        run(&g, "MATCH (n:Item {owner: 'none', kind: 'none', time: 'none'}) RETURN n.k");
    }
    assert_eq!(paged(&g, src, 20), rows);
}

/// AN INDEX OF THREE KEYS, SORTED BY THE SECOND: the nodes of one time stand in the
/// index by the third, and on the page by their ids. A node that lacks the third
/// is in the index, and on the page where its time says; in an index of strings
/// alone it is not, and the page is the ordinary road's.
#[test]
fn equal_rows_stand_by_their_ids_where_the_index_has_a_key_more() {
    const KINDS: [&str; 7] = ["g", "f", "e", "d", "c", "b", "a"];
    let mut items: Vec<Item<'_>> =
        times(1_500).into_iter().enumerate().map(|(i, t)| -> Item<'_> { (&[], "a", Some(t), Some(KINDS[i % 7])) }).collect();
    let g = graph(&["owner", "time", "kind"], &items);
    paged(&g, "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 100", 100);
    paged(&g, "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC, n.kind DESC LIMIT 100", 100);
    ordinary(&g, "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC, n.kind LIMIT 100");
    items.push((&[], "a", Some(text("2027")), None));
    let g = graph(&["owner", "time", "kind"], &items);
    for more in ["", " AND n.time IS NOT NULL"] {
        let src = format!("MATCH (n:Item) WHERE n.owner = 'a'{more} RETURN n.k ORDER BY n.time DESC LIMIT 100");
        assert_eq!(paged(&g, &src, 100)[0], vec![Value::Int(1_500)], "the newest has no kind");
        g.set_composites_of_every_kind(false);
        run(&g, "MATCH (n:Item {owner: 'none', time: 'none', kind: 'none'}) RETURN n.k");
        assert_eq!(ordinary(&g, &src).0[0], vec![Value::Int(1_500)], "the newest has no kind");
        g.set_composites_of_every_kind(true);
    }
}

/// `n` more items of `a`, newer than all the others, that are `Secret` as well.
fn secrets(n: usize, year: u32, kind: Option<&'static str>) -> Vec<Item<'static>> {
    (0..n).map(|i| -> Item<'static> { (&["Secret"], "a", Some(text(&format!("{year}-{i:02}"))), kind) }).collect()
}

/// A session that may not see what is `Secret`.
fn hides() -> Arc<AccessScope> {
    Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: ["Secret".to_string()].into_iter().collect() },
        ..AccessScope::default()
    })
}

/// A SESSION'S HIDDEN NODES are read over, and a property it may not read orders
/// nothing for it: it sees every one as null, and the index's order would tell it.
///
/// What it may not see is a condition its statement is held to, asked of each node
/// as a WHERE is. So its page is read sixteen records at once, and not one for each
/// row: with five hidden among them, eleven are left for the ten.
#[test]
fn a_session_reads_past_what_it_may_not_see_and_by_nothing_it_may_not_read() {
    let mut items = two_owners();
    items.extend(secrets(5, 2027, Some("x")));
    let g = graph(&["owner", "time"], &items);
    let src = "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 10";
    let rows = with_access(Some(hides()), || paged(&g, src, 16));
    assert!(rows.iter().all(|r| !matches!(r[0], Value::Int(k) if k >= 2_300)), "a hidden node was shown");
    assert_eq!(paged(&g, src, 10)[0], vec![Value::Int(2_304)], "the premise: they are the newest");
    let denies = AccessScope { denied_props: ["time".to_string()].into_iter().collect(), ..AccessScope::default() };
    let stmt = parse_any(src).expect("parse");
    let (refused, c) =
        with_access(Some(Arc::new(denies)), || engram_observe::with_counters(|| run_stmt(&g, &stmt, BTreeMap::new())));
    let Err(refused) = refused else { panic!("an order by what the session may not read was answered") };
    let told = format!("{refused:?}");
    assert!(told.contains("Forbidden") && told.contains("`time` is not readable by this session"), "refused otherwise: {told}");
    assert_eq!(count(&c, READ), 0, "records were read in the order of what the session may not read: {c:?}");
    // A whole label's page, from either end of an index over the time alone.
    let g = graph(&["time"], &items);
    for way in ["", " DESC"] {
        let src = format!("MATCH (n:Item) RETURN n.k ORDER BY n.time{way} LIMIT 10");
        let rows = with_access(Some(hides()), || paged(&g, &src, 16));
        assert!(rows.iter().all(|r| !matches!(r[0], Value::Int(k) if k >= 2_300)), "a hidden node was shown: `{src}`");
    }
}

/// AN INDEX THE SESSION MAY NOT KNOW OF gives it no page and EXPLAIN no word of one:
/// one that holds a property it may not read, which the statement does not name,
/// and one on a label it could not see a node by alone. Read by the first, a page
/// would be one road for a range whose every node has the property and another
/// where one lacks it.
#[test]
fn an_index_the_session_may_not_know_of_gives_it_no_page() {
    let may_claim = |g: &Graph, src: &str| {
        let plan = engram_graph::explain::describe(g, &parse_any(src).expect("parse"), &BTreeMap::new()).expect("described");
        format!("{plan:?}").contains("a page in its index's order")
    };
    let kept_from = |g: &Graph, src: &str, scope: AccessScope| {
        paged(g, src, 10);
        assert!(may_claim(g, src), "the premise: EXPLAIN names it to who may know of it");
        with_access(Some(Arc::new(scope)), || {
            let (rows, c) = asked(g, src);
            assert_eq!(rows.len(), 10);
            assert_eq!(count(&c, READ), 0, "records were read by an index the session may not know of: {c:?}");
            assert_eq!(count(&c, CLAIMED), 0, "a page was read by an index the session may not know of: {c:?}");
            assert!(!may_claim(g, src), "EXPLAIN told of an index the session may not know of");
        });
    };

    let g = graph(&["owner", "time", "kind"], &two_owners());
    let denies = AccessScope { denied_props: ["kind".to_string()].into_iter().collect(), ..AccessScope::default() };
    kept_from(&g, "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 10", denies);

    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX extra_page FOR (n:Extra) ON (n.owner, n.time)");
    let items: Vec<Item<'_>> = times(2_000).into_iter().map(|t| -> Item<'_> { (&["Extra"], "a", Some(t), Some("x")) }).collect();
    fill(&g, &["owner", "kind"], &items);
    for _ in 0..2 {
        run(&g, "MATCH (n:Extra {owner: 'none', time: 'none'}) RETURN n.k");
    }
    let items_alone = AccessScope {
        labels: Visibility { only: Some(["Item".to_string()].into_iter().collect()), hidden: Default::default() },
        ..AccessScope::default()
    };
    kept_from(&g, "MATCH (n:Item:Extra {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 10", items_alone);
}

/// HOW MUCH IS READ TELLS HOW MANY HIDDEN NODES WERE PASSED, in sixteens, and
/// nothing of what they hold. And PROFILE tells the session neither: no read, no
/// decision, not that a page was read in an index's order at all.
#[test]
fn what_is_read_past_a_hidden_node_tells_nothing_of_it() {
    let src = "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 10";
    for (hidden, read) in [
        (secrets(5, 2027, Some("x")), 16),
        (secrets(5, 2099, Some("a kind of its own, and a long one")), 16),
        (secrets(5, 2027, None), 16),
        (secrets(12, 2027, Some("x")), 32),
    ] {
        let mut items = two_owners();
        items.extend(hidden);
        let g = graph(&["owner", "time"], &items);
        with_access(Some(hides()), || {
            paged(&g, src, read);
            let (_, c) = engram_observe::with_counters(|| run(&g, src));
            let ran = |restricted: bool| {
                let plan = engram_graph::explain::describe(&g, &parse_any(src).expect("parse"), &BTreeMap::new()).expect("described");
                engram_graph::explain::profile(plan, 10, 1, &c, restricted).root.ran.expect("what ran")
            };
            assert_eq!(ran(false).claimed, ["a page in its index's order"], "the premise: PROFILE tells it where nothing is hidden");
            let told = ran(true);
            assert_eq!((told.rows, told.time_ns, told.db_hits), (10, 1, 0), "a hidden node's read was told");
            assert_eq!((told.page_cache_hits, told.page_cache_misses), (0, 0), "a hidden node's blocks were told");
            assert!(told.decisions.is_empty() && told.claimed.is_empty(), "how the page was read was told: {told:?}");
        });
    }
}

/// AN EXISTS, A COUNT, A PATTERN OR A PATTERN'S LIST in what fixes or bounds a key,
/// or beside it, is no constant, whatever names stand outside it: the page is the
/// ordinary road's. In a column it is asked of the page's rows, as ever.
#[test]
fn a_value_with_a_subquery_in_it_fixes_no_key() {
    let g = graph(&["owner", "time"], &two_owners());
    run(&g, "MATCH (n:Item) WHERE n.k % 5 = 0 CREATE (n)-[:HOLDS]->(:Held {k: n.k})");
    // At hand again after these commits, as `fill` leaves it.
    for _ in 0..2 {
        run(&g, "MATCH (n:Item {owner: 'none', time: 'none'}) RETURN n.k");
    }
    let page = "RETURN n.k ORDER BY n.time DESC LIMIT 10";
    paged(&g, &format!("MATCH (n:Item) WHERE n.owner = 'a' AND n.time < 'z' {page}"), 10);
    for of_the_node in [
        "EXISTS { MATCH (n)-[:HOLDS]->() }",
        "COUNT { (n)-[:HOLDS]->() } > 0",
        "(n)-[:HOLDS]->()",
        "size([(n)-[:HOLDS]->(h) | h.k]) > 0",
    ] {
        let mine = "MATCH (n:Item) WHERE n.owner = 'a' AND";
        assert_eq!(ordinary(&g, &format!("{mine} {of_the_node} {page}")).0.len(), 10);
        assert_eq!(ordinary(&g, &format!("{mine} n.time < CASE WHEN {of_the_node} THEN 'z' ELSE '' END {page}")).0.len(), 10);
    }
    for of_none in [
        "EXISTS { MATCH (:Item)-[:HOLDS]->(:Held) }",
        "COUNT { (:Item)-[:HOLDS]->(:Held) } > 0",
        "size([(:Item)-[:HOLDS]->(h:Held) | h.k]) > 0",
    ] {
        let src = format!("MATCH (n:Item {{owner: CASE WHEN {of_none} THEN 'a' ELSE 'b' END}}) {page}");
        assert_eq!(ordinary(&g, &src).0.len(), 10);
    }
    let held = "MATCH (n:Item {owner: 'a'}) RETURN n.k, COUNT { (n)-[:HOLDS]->() } AS held ORDER BY n.time DESC LIMIT 10";
    for row in paged(&g, held, 10) {
        let Value::Int(k) = row[0] else { panic!("{row:?}") };
        assert_eq!(row[1], Value::Int(i64::from(k % 5 == 0)), "{row:?}");
    }
}

/// A graph with an index on the owner and the time of its items, the property
/// `encrypted` encrypted, and twelve hundred items of `a`.
fn with_encrypted(encrypted: &str, mode: Mode, may: &ColumnGrants) -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    run(&g, "CREATE INDEX item_page FOR (n:Item) ON (n.owner, n.time)");
    let mut cat = ColumnCatalog::default();
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(encrypted.into(), ColumnDef { mode, keys: vec![key], audit_reads: false, state: ColumnPhase::Active });
    g.set_columns(cat).expect("columns");
    g.with_columns(may, || {
        run(&g, "UNWIND range(0, 1199) AS i CREATE (:Item {k: i, owner: 'a', time: 't' + toString(1000 + (i * 7) % 1200)})");
    })
    .expect("keys");
    g
}

/// AN ENCRYPTED KEY is in no index. As the owner, which a SEARCHABLE one may be
/// asked for, it leaves the page to the ordinary road. As the time it orders
/// nothing for anybody, in either mode and whether pages are read by an index or
/// not: an order over it is refused, to who may read it as well.
#[test]
fn an_encrypted_key_orders_no_page() {
    let may = |p: &str| ColumnGrants { decrypt: [p.to_string()].into_iter().collect(), search: Default::default() };
    let g = with_encrypted("owner", Mode::Searchable, &may("owner"));
    g.with_columns(&may("owner"), || {
        let (rows, _) = ordinary(&g, "MATCH (n:Item) WHERE n.owner = 'a' RETURN n.time ORDER BY n.time DESC LIMIT 3");
        assert_eq!(rows, vec![vec![text("t2199")], vec![text("t2198")], vec![text("t2197")]]);
    })
    .expect("keys");

    for mode in [Mode::Randomized, Mode::Searchable] {
        let g = with_encrypted("time", mode, &may("time"));
        let src = "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 3";
        for on in [false, true] {
            g.set_index_order_page(on);
            g.with_columns(&may("time"), || {
                let refusal = run_stmt(&g, &parse_any(src).expect("parse"), BTreeMap::new()).map(|r| r.rows).expect_err(src).to_string();
                assert!(refusal.contains("ORDER BY on `time` is refused"), "pages by an index {on}: {refusal}");
            })
            .expect("keys");
        }
    }
}

/// BESIDE OTHERS. A commit just before the question is in its page, one gone is
/// not, and a node that moves while the page is read has it begun again.
#[test]
fn what_others_commit_is_on_the_page_as_it_stands() {
    let g = graph(&["owner", "time"], &two_owners());
    let src = "MATCH (n:Item {owner: 'a'}) RETURN n.k, n.time ORDER BY n.time DESC LIMIT 10";
    let first = paged(&g, src, 10);
    run(&g, "CREATE (:Item {k: 9000, owner: 'a', time: '2027'})");
    assert_eq!(paged(&g, src, 10)[0], vec![Value::Int(9_000), text("2027")], "the node just made");
    run(&g, "MATCH (n:Item {k: 9000}) DELETE n");
    assert_eq!(paged(&g, src, 10), first);
    // The third of the page goes to the end of all as the first is read.
    let Value::Int(third) = first[2][0] else { panic!("{first:?}") };
    let moved = Cell::new(false);
    set_node_read_hook_for_test(Some(Box::new(move |g: &Graph, _| {
        if !moved.replace(true) {
            std::thread::scope(|s| {
                s.spawn(|| {
                    run(g, &format!("MATCH (n:Item {{k: {third}}}) SET n.time = '2000'"));
                });
            });
        }
    })));
    let (rows, c) = engram_observe::with_counters(|| run(&g, src));
    set_node_read_hook_for_test(None);
    assert_eq!((count(&c, AGAIN), count(&c, CLAIMED)), (1, 1), "the page was not begun again: {c:?}");
    assert_eq!(rows, paged(&g, src, 10), "a node that had moved stayed on its page");
    assert!(rows.iter().all(|r| r[0] != Value::Int(third)));
}

/// IN A TRANSACTION THAT CAN WRITE the page is the ordinary road's, which sees its
/// own nodes and notes what it read: another session's node that belongs on the
/// page refuses its commit, and so does a node of the page that is deleted or given
/// to another owner. The first is seen by the statement's own restriction, noted
/// before any road is taken; a node that LEAVES only by the read of its record,
/// which a page by the index notes for none.
#[test]
fn a_transaction_sees_its_own_nodes_and_is_held_to_the_page_it_read() {
    let g = graph(&["owner", "time"], &two_owners());
    g.set_precision_locking(true);
    g.set_index_order_page(true);
    let src = "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 10";
    let (_, rows) = g.with_txn(g.open_txn(), || {
        run(&g, "CREATE (:Item {k: 9001, owner: 'a', time: '2028'})");
        run(&g, src)
    });
    assert_eq!(rows[0], vec![Value::Int(9_001)], "its own node is the newest");
    for (beside, refuses) in [
        ("CREATE (:Item {k: 9002, owner: 'a', time: '2029'})", true),
        ("CREATE (:Item {k: 9003, owner: 'b', time: '2029'})", false),
    ] {
        let (txn, page) = g.with_txn(g.open_txn(), || {
            let page = run(&g, src);
            run(&g, "CREATE (:Kept)");
            page
        });
        assert_eq!(page.len(), 10);
        run(&g, beside);
        let refused = matches!(g.commit_owned(txn), Err(GraphError::TxnConflict));
        assert_eq!(refused, refuses, "a page read, and beside it `{beside}`");
    }
    let by_where = "MATCH (n:Item) WHERE n.owner = 'a' RETURN n.k ORDER BY n.time DESC LIMIT 10";
    for src in [src, by_where] {
        for leaves in ["DETACH DELETE n", "SET n.owner = 'b'"] {
            // The page on and its index at hand: the transaction alone keeps from it.
            paged(&g, src, 10);
            let (txn, page) = g.with_txn(g.open_txn(), || {
                let page = run(&g, src);
                run(&g, "CREATE (:Kept)");
                page
            });
            let Value::Int(first) = page[0][0] else { panic!("{page:?}") };
            let beside = format!("MATCH (n:Item {{k: {first}}}) {leaves}");
            run(&g, &beside);
            let refused = matches!(g.commit_owned(txn), Err(GraphError::TxnConflict));
            assert!(refused, "a page read, and beside it `{beside}`: committed on a page that no longer stands: `{src}`");
        }
    }
}

/// A TRANSACTION STAYS AT ITS SNAPSHOT: once its graph has moved on, its page is
/// read on a view of the graph as it stood, as the server reads it, and is what it
/// was: not the newer node, and the one since moved where it stood.
#[test]
fn a_transactions_page_stays_at_its_snapshot() {
    let g = Arc::new(graph(&["owner", "time"], &two_owners()));
    let src = "MATCH (n:Item {owner: 'a'}) RETURN n.k, n.time ORDER BY n.time DESC LIMIT 10";
    let first = paged(&g, src, 10);
    let (txn, at) = g.open_txn_at();
    let Value::Int(third) = first[2][0] else { panic!("{first:?}") };
    run(&g, "CREATE (:Item {k: 9000, owner: 'a', time: '2027'})");
    run(&g, &format!("MATCH (n:Item {{k: {third}}}) SET n.time = '2000'"));
    assert!(!g.stands_at(&at), "the premise: the graph has moved on");
    let (view, _hold) = g.view_at_snapshot(&at).expect("a view at the snapshot");
    view.set_index_order_page(true);
    let (_txn, rows) = g.with_txn(txn, || run(&view, src));
    assert_eq!(rows, first, "the page left its transaction's snapshot");
    let now = paged(&g, src, 10);
    assert_eq!(now[0][0], Value::Int(9_000));
    assert!(now.iter().all(|r| r[0] != Value::Int(third)));
}

/// A FURTHER CONDITION is asked of each node as it comes, and where hardly any
/// passes the ordinary road takes over, an eighth of the range read.
#[test]
fn a_condition_most_nodes_fail_is_left_to_the_ordinary_road() {
    let g = graph(&["owner", "time"], &two_owners());
    let page = |more: &str| format!("MATCH (n:Item) WHERE n.owner = 'a' AND {more} RETURN n.k ORDER BY n.time DESC LIMIT 20");
    for half in ["n.k % 2 = 0", "(n.kind = 'y' OR n.k > 1000)"] {
        let (rows, c) = asked(&g, &page(half));
        assert_eq!((rows.len(), count(&c, CLAIMED)), (20, 1), "`{half}`: {c:?}");
        assert!(count(&c, READ) <= 128, "`{half}` read {} records for 20 rows", count(&c, READ));
    }
    for (few, rows) in [("n.k < 0", 0), ("n.k = 77", 1), ("n.kind = 'y'", 0)] {
        let (got, c) = ordinary(&g, &page(few));
        assert_eq!((got.len(), count(&c, TOO_FEW_PASS)), (rows, 1), "`{few}`: {c:?}");
        assert!(count(&c, READ) <= 2_000 / 2 + 256, "`{few}` read {} records before it gave up", count(&c, READ));
    }
}

/// FOUR THOUSAND AND NINETY-SIX ROWS ARE THE MOST A PAGE KEEPS, those SKIP passes
/// over among them: one more, by LIMIT alone or in the sum, is the ordinary road's.
#[test]
fn a_page_past_its_most_rows_is_the_ordinary_roads() {
    let items: Vec<Item<'_>> = times(5_000).into_iter().map(|t| -> Item<'_> { (&[], "a", Some(t), Some("x")) }).collect();
    let g = graph(&["owner", "time"], &items);
    let src = |page: &str| format!("MATCH (n:Item {{owner: 'a'}}) RETURN n.k ORDER BY n.time DESC {page}");
    let whole = paged(&g, &src("LIMIT 4096"), 4_096);
    let (one_more, _) = ordinary(&g, &src("LIMIT 4097"));
    assert_eq!((whole.len(), one_more.len()), (4_096, 4_097));
    assert_eq!(one_more[..4_096], whole[..]);
    let page = paged(&g, &src("SKIP 96 LIMIT 4000"), 4_096);
    let (one_on, _) = ordinary(&g, &src("SKIP 97 LIMIT 4000"));
    assert_eq!(page[..], one_more[96..4_096]);
    assert_eq!(one_on[..], one_more[97..]);
}

/// THE SENTENCE EXPLAIN PRINTS, whole, with the page on, and not a word of it off.
#[test]
fn explain_says_a_page_may_be_read_in_its_indexs_order() {
    let g = graph(&["owner", "time"], &two_owners());
    let src = "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 10";
    let said = || {
        fn below(p: &engram_graph::explain::PlanOperator, out: &mut Vec<String>) {
            out.extend(p.details.clone());
            p.children.iter().for_each(|c| below(c, out));
        }
        let plan = engram_graph::explain::describe(&g, &parse_any(src).expect("parse"), &BTreeMap::new()).expect("described");
        let mut out = Vec::new();
        below(&plan.root, &mut out);
        out
    };
    let on = said();
    g.set_index_order_page(false);
    let off = said();
    assert!(!off.iter().any(|d| d.contains("in its index's order")), "said with the page off: {off:?}");
    let whole = "may be answered by a page in its index's order, decided at execution";
    let told = on.iter().filter(|d| *d == whole || d.ends_with(&format!("; {whole}"))).count();
    assert_eq!(told, 1, "the sentence, once: {on:?}");
}

/// ON UNLESS TURNED OFF, and EXPLAIN says which: by its shape, as of every
/// recogniser. A view of the graph as it stood reads as its graph does.
#[test]
fn explain_names_the_page_where_it_may_be_read() {
    let g = graph(&["owner", "time"], &two_owners());
    let g = Arc::new(g);
    let named = |src: &str| engram_graph::interp::may_claim_for_test(&g, src).expect("named");
    let src = "MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time DESC LIMIT 10";
    assert_eq!(named(src), Some(CLAIMED), "off without being turned off");
    assert_eq!(named("MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time LIMIT 10"), Some(CLAIMED));
    assert_ne!(named("MATCH (n:Item {owner: 'a'}) RETURN n.k ORDER BY n.time"), Some(CLAIMED));
    g.set_index_order_page(false);
    assert_ne!(named(src), Some(CLAIMED), "turned off, and named");
    let (_txn, at) = g.open_txn_at();
    run(&g, "CREATE (:Item {k: 9000, owner: 'a', time: '2027'})");
    let (view, _hold) = g.view_at_snapshot(&at).expect("a view at the snapshot");
    assert_ne!(engram_graph::interp::may_claim_for_test(&view, src).expect("named"), Some(CLAIMED), "a view reads by what its graph turned off");
}
