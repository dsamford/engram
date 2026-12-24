//! A LIMIT over a filter with one wide column judges its narrow conjuncts
//! before it reads the wide one (ledger L-2299).
//!
//! A capped filter whose columns are too wide to read whole is streamed a
//! window of members at a time, and read each window's columns, the wide
//! one among them, before it judged a member. An application's weakness
//! projector asks for the CVEs whose JSON of weaknesses is not `[]` and is
//! newer than its projection, with a LIMIT: where nearly all are projected
//! it read every member's kilobytes of JSON to learn, from two integers,
//! that almost none was wanted (1.3 to 15 s a run on a loaded server).
//!
//! Once a chunk of the label has not filled the limit, the conjuncts that
//! read no wide column by value are judged first, from their own columns
//! read over the label whole, and the windows read the wide column for the
//! members those leave.
//!
//! Held here against two oracles. THE GENERAL PATH (the columnar scans
//! off), for the rows and for what is refused. And THE SAME STATEMENT WITH
//! ITS NARROW CONJUNCT MADE WIDE (`.. OR c.wide = 'never'` beside it, which
//! is true of no member): it has no narrow conjunct, takes the stream as it
//! was, visits the chunks in the same order, and so finds the same rows
//! under a LIMIT that stops it, where the general path, which walks from
//! the label's first member, need not.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

const STREAMED: &str = "interp.columnar projection streamed its capped filter a window at a time";
const NARROW_FIRST: &str = "interp.columnar projection judged its narrow conjuncts before a window's wide columns";
const COLUMN_SCANS: &str = "store.column scans";

const MEMBERS: i64 = 10_000;

/// What a member's wide property holds, by its place: `[]` for one in
/// twenty, a kilobyte of text for the rest.
fn wide_of(i: i64) -> String {
    if i % 20 == 0 { "[]".to_string() } else { format!("[{}:{i}]", "w".repeat(1_000)) }
}

/// Whether the member at `i` is stale: its projection older than its
/// update. Eleven of the ten thousand, in every chunk of the label; the one
/// at 1,000 holds `[]`.
fn stale(i: i64) -> bool {
    i % 997 == 3
}

/// Ten thousand CVEs: an id, a wide property, an `updatedAt` and a
/// `projectedAt` after it but for the stale. `odd` changes one member, in
/// the label's middle chunk, after the rest are made.
fn estate(odd: Option<(i64, BTreeMap<String, Value>)>) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for i in 0..MEMBERS {
        let mut props = BTreeMap::from([
            ("chestnutTide".to_string(), Value::Str(format!("CVE-{i:05}"))),
            ("wide".to_string(), Value::Str(wide_of(i))),
            ("updatedAt".to_string(), Value::Int(1_000_000 + i)),
            ("projectedAt".to_string(), Value::Int(1_000_000 + i + if stale(i) { -5 } else { 5 })),
        ]);
        if let Some((at, with)) = &odd {
            if *at == i {
                props = with.clone();
            }
        }
        g.create_node(&["Cowslip".to_string()], &props).expect("a CVE");
    }
    g.shared_store().seal();
    // A property-column cache that keeps the narrow columns and not the
    // wide one: ten megabytes of text against a megabyte and a half of
    // integers and ids.
    g.set_prop_column_budget(4 << 20);
    g
}

fn limit(n: i64) -> BTreeMap<String, Value> {
    BTreeMap::from([("limit".to_string(), Value::Int(n))])
}

type Outcome = Result<Vec<Vec<Value>>, String>;

fn ask(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Outcome, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, t) = with_trace(|| run_query(g, &q, params));
    (r.map(|r| r.rows).map_err(|e| e.to_string()), t.counters().clone())
}

/// The statement on the general path.
fn general(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Outcome {
    g.set_columnar_scans(false);
    let (r, _) = ask(g, src, params);
    g.set_columnar_scans(true);
    r
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn ids(rows: &[Vec<Value>]) -> Vec<String> {
    rows.iter()
        .map(|r| match &r[0] {
            Value::Str(s) => s.to_string(),
            other => panic!("a chestnutTide: {other:?}"),
        })
        .collect()
}

/// As an application sends it.
const SENT: &str = "MATCH (c:Cowslip) WHERE c.wide IS NOT NULL AND c.wide <> '[]' \
     AND (c.projectedAt IS NULL OR c.projectedAt < c.updatedAt) \
     RETURN c.chestnutTide AS chestnutTide, c.wide AS wide LIMIT toInteger($limit)";
/// Its two conjuncts over values, the narrow one last.
const NARROW: &str = "MATCH (c:Cowslip) WHERE c.wide <> '[]' \
     AND (c.projectedAt IS NULL OR c.projectedAt < c.updatedAt) \
     RETURN c.chestnutTide AS chestnutTide, c.wide AS wide LIMIT toInteger($limit)";
/// The same rows with no narrow conjunct: the stream as it was.
const ALL_WIDE: &str = "MATCH (c:Cowslip) WHERE c.wide <> '[]' \
     AND ((c.projectedAt IS NULL OR c.projectedAt < c.updatedAt) OR c.wide = 'never') \
     RETURN c.chestnutTide AS chestnutTide, c.wide AS wide LIMIT toInteger($limit)";

/// The stale members that do not hold `[]`, in id order.
fn wanted() -> Vec<String> {
    (0..MEMBERS).filter(|i| stale(*i) && i % 20 != 0).map(|i| format!("CVE-{i:05}")).collect()
}

#[test]
fn a_limit_it_does_not_fill_reads_the_wide_column_for_what_the_narrow_conjuncts_leave() {
    let g = estate(None);
    assert_eq!(wanted().len(), 10);
    let want = general(&g, SENT, limit(500)).expect("the general path");
    assert_eq!(ids(&want), wanted());

    // The stream as it was: every window's wide column.
    let (old, c_old) = ask(&g, ALL_WIDE, limit(500));
    assert_eq!(old.expect("answered"), want);
    assert_eq!(count(&c_old, STREAMED), 1, "{c_old:#?}");
    assert_eq!(count(&c_old, NARROW_FIRST), 0, "no conjunct of it is narrow: {c_old:#?}");

    for src in [NARROW, SENT] {
        let (got, c) = ask(&g, src, limit(500));
        assert_eq!(got.expect("answered"), want, "{src}");
        assert_eq!(count(&c, STREAMED), 1, "{src}: {c:#?}");
        assert_eq!(count(&c, NARROW_FIRST), 1, "{src}: {c:#?}");
        // The label is three chunks. As it was, each is read in windows;
        // now the first is, and the other two are read for the few members
        // their narrow conjunct leaves.
        assert!(
            count(&c, COLUMN_SCANS) < count(&c_old, COLUMN_SCANS),
            "{src}: {} column scans against {} as it was: {c:#?}",
            count(&c, COLUMN_SCANS),
            count(&c_old, COLUMN_SCANS)
        );
    }
    // The first of those askings read the narrow columns whole and kept
    // them; the second found them in the cache and judged the narrow
    // conjuncts from the label's first chunk. Asked again, the statement
    // scans one column once, the wide one for the sixteen members of the
    // window the stream sizes itself by: the cache serves the narrow
    // ones, and the wide one is gathered for the ten members they leave.
    let (got, c) = ask(&g, NARROW, limit(500));
    assert_eq!(got.expect("answered"), want);
    assert_eq!(count(&c, NARROW_FIRST), 1, "{c:#?}");
    assert!(count(&c, COLUMN_SCANS) <= 1, "{c:#?}");
    assert!(count(&c, "store.gets") <= 16 + 10, "the wide column was read past what the narrow conjuncts left: {c:#?}");
}

#[test]
fn a_limit_that_stops_it_finds_the_rows_the_stream_found() {
    let g = estate(None);
    // Asked cold, a limit the first chunk fills reads no column whole:
    // every chunk of the label holds two of the wanted.
    let (old_two, _) = ask(&g, ALL_WIDE, limit(2));
    let old_two = old_two.expect("answered");
    assert_eq!(old_two.len(), 2);
    let (got, c) = ask(&g, NARROW, limit(2));
    assert_eq!(got.expect("answered"), old_two);
    assert_eq!(count(&c, STREAMED), 1, "{c:#?}");
    assert_eq!(count(&c, NARROW_FIRST), 0, "the first chunk filled the limit: {c:#?}");
    // No chunk of the label holds six of the wanted: the limit is reached
    // after the narrow conjuncts are judged first.
    let (old, _) = ask(&g, ALL_WIDE, limit(6));
    let old = old.expect("answered");
    assert_eq!(old.len(), 6);
    let (got, c) = ask(&g, NARROW, limit(6));
    assert_eq!(got.expect("answered"), old);
    assert_eq!(count(&c, NARROW_FIRST), 1, "{c:#?}");
    for row in &old {
        assert!(wanted().contains(&ids(std::slice::from_ref(row))[0]), "{row:?}");
    }
    // That asking kept the narrow columns. With them current in the cache
    // the conjuncts are judged from the first chunk, and the limit the
    // first chunk fills finds the two rows it found cold.
    let (got, c) = ask(&g, NARROW, limit(2));
    assert_eq!(got.expect("answered"), old_two);
    assert_eq!(count(&c, NARROW_FIRST), 1, "their columns are in the cache: {c:#?}");
}

/// A conjunct over the wide column that raises an error of value for a
/// member whose wide property is empty.
const RAISER: &str = "MATCH (c:Cowslip) WHERE 10 / size(c.wide) >= 0 \
     AND (c.projectedAt IS NULL OR c.projectedAt < c.updatedAt) \
     RETURN c.chestnutTide AS chestnutTide, c.wide AS wide LIMIT toInteger($limit)";
const RAISER_ALL_WIDE: &str = "MATCH (c:Cowslip) WHERE 10 / size(c.wide) >= 0 \
     AND ((c.projectedAt IS NULL OR c.projectedAt < c.updatedAt) OR c.wide = 'never') \
     RETURN c.chestnutTide AS chestnutTide, c.wide AS wide LIMIT toInteger($limit)";

/// The member at 5,000, in the label's middle chunk, with an empty wide
/// property and the times given.
fn odd(updated: Option<i64>, projected: i64) -> Option<(i64, BTreeMap<String, Value>)> {
    let mut props = BTreeMap::from([
        ("chestnutTide".to_string(), Value::Str("CVE-05000".to_string())),
        ("wide".to_string(), Value::Str(String::new())),
        ("projectedAt".to_string(), Value::Int(projected)),
    ]);
    if let Some(u) = updated {
        props.insert("updatedAt".to_string(), Value::Int(u));
    }
    Some((5_000, props))
}

#[test]
fn what_is_refused_is_what_the_where_refuses() {
    let all_stale: Vec<String> = (0..MEMBERS).filter(|i| stale(*i)).map(|i| format!("CVE-{i:05}")).collect();

    // The narrow conjunct is False of the member the wide one raises for:
    // the AND drops it, on every road.
    let g = estate(odd(Some(1_005_000), 1_005_005));
    let want = general(&g, RAISER, limit(500)).expect("a False conjunct hides the error on the general path");
    assert_eq!(ids(&want), all_stale);
    let (old, _) = ask(&g, RAISER_ALL_WIDE, limit(500));
    assert_eq!(old.expect("and on the stream as it was"), want);
    let (got, c) = ask(&g, RAISER, limit(500));
    assert_eq!(got.expect("and with the narrow conjunct first"), want);
    assert_eq!(count(&c, NARROW_FIRST), 1, "{c:#?}");

    // The narrow conjunct is True of it: nothing hides the error.
    let g = estate(odd(Some(1_005_000), 1_004_995));
    for (road, outcome) in [
        ("the general path", general(&g, RAISER, limit(500))),
        ("the stream as it was", ask(&g, RAISER_ALL_WIDE, limit(500)).0),
        ("the narrow conjunct first", ask(&g, RAISER, limit(500)).0),
    ] {
        assert!(
            outcome.as_ref().is_err_and(|e| e.to_lowercase().contains("zero")),
            "{road}: a division by zero no conjunct hides was not raised: {outcome:?}"
        );
    }

    // The narrow conjunct is UNKNOWN of it (no `updatedAt`): it is kept
    // for the full WHERE, which answers or refuses as it does on the
    // general path.
    let g = estate(odd(None, 1_004_995));
    let want = general(&g, RAISER, limit(500));
    let (old, _) = ask(&g, RAISER_ALL_WIDE, limit(500));
    let (got, c) = ask(&g, RAISER, limit(500));
    assert_eq!(count(&c, NARROW_FIRST), 1, "{c:#?}");
    assert_eq!(got.is_err(), want.is_err(), "the narrow conjunct first: {got:?}; the general path: {want:?}");
    assert_eq!(old.is_err(), want.is_err(), "the stream as it was: {old:?}; the general path: {want:?}");
    if let (Ok(got), Ok(want)) = (&got, &want) {
        assert_eq!(got, want);
    }
}
