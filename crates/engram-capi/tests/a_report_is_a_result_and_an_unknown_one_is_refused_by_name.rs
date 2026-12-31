//! Each of a database's reports comes back as a result — columns and rows,
//! read like a statement's — and a name that is no report is refused with
//! the list of the ones there are.
//!
//! # What this guards
//!
//! Reports are how an embedding program sees what a server's operator sees:
//! the settings in force, the counters, what the store holds, which threads
//! are running. Through C they share one function and a name, so that a new
//! report is not a new symbol — which makes the name a string, and a string
//! can be wrong.
//!
//! * A name that is none of them is refused, and the refusal LISTS them: a
//!   program that asked for `setting` learns it meant `settings` from the
//!   error, not from the source.
//! * Each report has the columns the header says it has. A binding indexes
//!   them by position.
//! * A report reports. The settings are the ones the database was opened
//!   with; the store's numbers move when something is written; the graphs
//!   are the ones sessions were opened on. A report that returned a
//!   plausible constant would pass a test that only checked its shape.

#![allow(unsafe_code)]

mod common;

use common::*;
use engram_cypher::Value;

fn report(db: u64, name: &str) -> Result<u64, Failure> {
    let mut result = 0u64;
    // SAFETY: the name is a live `&str`, and `result` is a local.
    checked(|e| unsafe { engram_database_report(db, name.as_ptr(), name.len(), &mut result, e) }).map(|()| result)
}

/// A report's columns and rows.
fn table(db: u64, name: &str) -> (Vec<String>, Vec<Vec<Value>>) {
    let result = report(db, name).unwrap_or_else(|e| panic!("the `{name}` report: {e:?}"));
    (columns(result), rows(result))
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

#[test]
fn a_report_is_a_result_and_an_unknown_one_is_refused_by_name() {
    let db = open(&[("workers", "3"), ("statement_cache", "0")]).expect("a database");
    let s = session(db).expect("a session");

    // A name that is none: refused, with the list.
    let refused = report(db, "setting").expect_err("no such report");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument));
    for name in ["settings", "counters", "metrics", "store", "memory", "threads", "graphs", "open_report"] {
        assert!(
            refused.message.contains(name),
            "the refusal lists `{name}`: {}",
            refused.message
        );
    }
    assert!(refused.message.contains("`setting`"), "and names what was asked for: {}", refused.message);
    assert_eq!(report(db, "").expect_err("no name at all").code, code(ErrorCode::InvalidArgument));

    // settings: every setting, its value, and what was asked for.
    let (cols, settings) = table(db, "settings");
    assert_eq!(cols, ["name", "value", "asked"]);
    assert!(settings.len() >= 60, "the table is the engine's whole: {}", settings.len());
    let setting = |name: &str| {
        settings
            .iter()
            .find(|row| row[0] == text(name))
            .unwrap_or_else(|| panic!("no setting `{name}`"))
            .clone()
    };
    assert_eq!(setting("workers")[1..], [text("3"), text("3")]);
    assert_eq!(setting("statement_cache")[1..], [text("0"), text("0")]);
    assert_eq!(setting("group_commit")[2], Value::Null, "a setting nobody asked for says so");

    // threads: the three workers that were asked for are running.
    let (cols, threads) = table(db, "threads");
    assert_eq!(cols, ["name"]);
    let engines = threads
        .iter()
        .filter(|row| matches!(&row[0], Value::Str(name) if name.starts_with("engine-")))
        .count();
    assert_eq!(engines, 3, "{threads:?}");

    // store: its numbers move when something is written.
    let (cols, before) = table(db, "store");
    assert_eq!(cols, ["segments", "tail_versions", "durable_seq"]);
    exec(s, "UNWIND range(1, 50) AS i CREATE (:Row {i: i})").expect("a write");
    let (_, after) = table(db, "store");
    assert_eq!((before.len(), after.len()), (1, 1), "one row");
    let (Value::Int(versions_before), Value::Int(versions_after)) = (&before[0][1], &after[0][1]) else {
        panic!("the store's numbers are integers: {before:?} {after:?}");
    };
    assert!(versions_after > versions_before, "fifty nodes were written and the store holds no more than before");

    // graphs: the default one, and one a session was opened on.
    let mut other = 0u64;
    // SAFETY: `other` is a local.
    checked(|e| unsafe { engram_session_open_on(db, 4, 9, &mut other, e) }).expect("a session on another graph");
    let (cols, graphs) = table(db, "graphs");
    assert_eq!(cols, ["realm", "namespace"]);
    assert!(graphs.contains(&vec![Value::Int(1), Value::Int(1)]), "{graphs:?}");
    assert!(graphs.contains(&vec![Value::Int(4), Value::Int(9)]), "{graphs:?}");

    // memory: one row of ten counts, the last two the index builds in
    // flight and what they have reserved (ledger L-1998).
    let (cols, memory) = table(db, "memory");
    assert_eq!(cols.len(), 10);
    assert_eq!(cols[0], "adjacency_tables");
    assert_eq!(cols[8..], ["builds_in_flight", "build_bytes_reserved"]);
    assert!(matches!(memory.as_slice(), [row] if row.iter().all(|v| matches!(v, Value::Int(n) if *n >= 0))));

    // counters: names and numbers, and a statement run is a statement
    // counted.
    let (cols, counters) = table(db, "counters");
    assert_eq!(cols, ["name", "value"]);
    assert!(counters.len() > 10, "{}", counters.len());
    assert!(counters.iter().all(|row| matches!((&row[0], &row[1]), (Value::Str(_), Value::Float(_)))));

    // metrics: one text of all of them, a labelled one among them.
    let (cols, metrics) = table(db, "metrics");
    assert_eq!(cols, ["text"]);
    let [row] = metrics.as_slice() else { panic!("one row: {}", metrics.len()) };
    let Value::Str(all) = &row[0] else { panic!("a text: {row:?}") };
    let Value::Str(one) = &counters[0][0] else { panic!("a name: {counters:?}") };
    assert!(all.lines().any(|l| l.starts_with(one.as_str())), "the text lacks `{one}`");
    assert!(all.lines().any(|l| !l.starts_with('#') && l.contains('{')), "no labelled counter is in the text");

    // open_report: what the open said, each line with its kind.
    let (cols, opened) = table(db, "open_report");
    assert_eq!(cols, ["kind", "text"]);
    assert!(
        opened.iter().any(|row| row[0] == text("notice") && matches!(&row[1], Value::Str(t) if t.contains("in memory"))),
        "{opened:?}"
    );

    // A report is read by cursor like any result.
    let result = report(db, "store").expect("the store");
    assert!(next_row(result).expect("a row"));
    assert!(read_int(result).expect("segments") >= 0);
    free_result(result);

    // Health, while it is open.
    let mut health = -1i32;
    // SAFETY: `health` is a local.
    checked(|e| unsafe { engram_database_health(db, &mut health, e) }).expect("health");
    assert_eq!(health, ENGRAM_HEALTH_READY);

    assert_eq!(close_session(s), 0);
    assert_eq!(close_session(other), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
