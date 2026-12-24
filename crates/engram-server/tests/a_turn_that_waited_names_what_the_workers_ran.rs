//! A turn that waited for an engine worker names what the workers were
//! running, and the stats cycle names the property columns kept (ledger
//! L-2328).
//!
//! a loaded server saw unrelated reads each take 5,921 ms at one moment in
//! the `queue` phase. Held here: the head says how long the turn waited for a
//! worker, of how many workers, how long besides behind its own session's
//! earlier statements, how many statements were in flight, and what the
//! dispatch held (ledger L-2331); the statements follow longest-running first,
//! named by shape and digest with no literal; a stopped statement and a held
//! result are not named; the kept-columns line names the largest by bytes.

use std::sync::Arc;

use engram_graph::KeptColumn;
use engram_graph::stmt_memory::{HolderKind, HolderLook, NamedHolder, StatementName};
use engram_server::{DispatchFacts, WORKERS_HELD_AFTER_US, kept_columns_line, split_wait, workers_held_lines};

const NOW: u64 = 1_794_683_434_303;

fn holder(id: u64, kind: HolderKind, stopped: bool, conn: u64, text: &str, ran_ms: u64) -> NamedHolder {
    NamedHolder {
        look: HolderLook {
            id,
            kind,
            realm: 1,
            held: 3 << 20,
            building: 0,
            stoppable: true,
            storm_key: 0,
            stopped,
        },
        name: Some(Arc::new(StatementName {
            conn,
            text: Arc::from(text),
            began_ms: NOW - ran_ms,
            digest: [0; 8],
        })),
    }
}

#[test]
fn a_turn_that_waited_names_the_statements_in_flight_longest_first() {
    assert_eq!(WORKERS_HELD_AFTER_US, 1_000_000);
    let holders = vec![
        holder(1, HolderKind::Statement, false, 41, "MATCH (e:Bramble) WHERE e.cinder_dew = 'secret-a' RETURN e", 31_000),
        holder(2, HolderKind::Statement, false, 42, "MATCH (u:User {userId: 'secret-b'}) RETURN u", 2_000),
        holder(3, HolderKind::Statement, false, 43, "MATCH (w:Anvil {scope: 'org'}) RETURN count(w)", 12_000),
        holder(4, HolderKind::Statement, true, 44, "MATCH (n) RETURN 'secret-c'", 50_000),
        holder(5, HolderKind::Result, false, 45, "MATCH (r:Result) RETURN r", 60_000),
    ];
    let facts = DispatchFacts {
        behind_us: 1_200_000,
        got: "picked from the queue",
        worker_idle_us: 6_000_000,
        idle_workers: 4,
        parked_workers: 3,
        ready: 0,
        held: 2,
        realm: Some((7, 3)),
        share: Some(3),
    };
    let lines: Vec<String> =
        workers_held_lines(&holders, 5_921_400, 8, &facts, NOW).iter().map(|l| l.as_str().to_string()).collect();
    assert_eq!(lines.len(), 4, "{lines:#?}");
    assert!(
        lines[0].contains(
            " a turn waited 5921 ms for one of 8 engine workers, and 1200 ms behind its session's earlier statements; \
             statements in flight: 3; engine workers idle: 4 (3 parked), sessions ready: 0, held at a share: 2; its \
             realm 7 runs 3 turn(s), a realm's share 3; its worker took it picked from the queue, free 6000 ms before"
        ),
        "{}",
        lines[0]
    );
    let none = DispatchFacts { realm: None, share: None, ..facts };
    let head = workers_held_lines(&holders, 1_000_000, 8, &none, NOW)[0].as_str().to_string();
    assert!(head.contains("; it counts to no realm, no share held; "), "{head}");
    // Longest-running first: conn 41 (31 s), conn 43 (12 s), conn 42 (2 s).
    for (line, conn, secs) in [(&lines[1], 41, 31), (&lines[2], 43, 12), (&lines[3], 42, 2)] {
        assert!(line.contains(&format!(" on conn {conn}, running {secs} s")), "{line}");
    }
    assert!(lines[1].contains("Bramble"), "named by its shape: {}", lines[1]);
    for line in &lines {
        assert!(!line.contains("secret"), "a literal reached the line: {line}");
        assert!(!line.contains("conn 44") && !line.contains("conn 45"), "a stopped statement or a result was named: {line}");
    }
}

/// A message's wait splits into its wait for a worker and its wait behind its
/// own session's earlier statements, which sum to the whole (ledger L-2331).
#[test]
fn a_wait_splits_into_the_wait_for_a_worker_and_the_wait_behind_its_session() {
    // Came while its session was idle, waited 40 for the turn, fed first.
    assert_eq!(split_wait(100, 140, 50, 140), (40, 0));
    // Came while its session's turn before ran (ended at 1_300), waited 5
    // more for a worker, and 20 behind an earlier message of its own turn.
    assert_eq!(split_wait(100, 1_305, 1_300, 1_325), (5, 1_220));
    // The second message of a turn begun as it came: behind alone.
    assert_eq!(split_wait(1_000, 1_000, 0, 2_200), (0, 1_200));
    // A message made by the worker itself, after its turn began.
    assert_eq!(split_wait(1_500, 1_000, 900, 1_500), (0, 0));
    for (a, b, e, f) in [(7, 90, 30, 400), (0, 0, 0, 0), (10, 5, 900, 2_000), (3, 3_000, 1_000, 2_500)] {
        let (q, behind) = split_wait(a, b, e, f);
        assert_eq!(q + behind, f.saturating_sub(a), "{a} {b} {e} {f}");
    }
}

fn kept(realm: u32, label: &str, prop: &str, times: u64, members: u64, mb: u64) -> KeptColumn {
    KeptColumn {
        realm,
        namespace: 1,
        label: label.to_string(),
        prop: prop.to_string(),
        times,
        members,
        bytes: mb << 20,
    }
}

#[test]
fn the_kept_columns_line_names_the_largest_first_by_realm() {
    assert_eq!(kept_columns_line(&[], 0, NOW), None);
    let columns = vec![
        kept(7, "Bramble", "status", 9, 710_992, 900),
        kept(3, "Basin", "chestnutSpan", 3, 208_906, 120),
    ];
    let line = kept_columns_line(&columns, 0, NOW).expect("a line");
    assert!(line.contains(" property columns kept since the last report: 12 of 2 column(s), 1020 MB;"), "{line}");
    assert!(
        line.contains(
            "the largest: 7/1 Bramble.status 9x over 710992 members, 900 MB; 3/1 Basin.chestnutSpan 3x over 208906 members, 120 MB"
        ),
        "{line}"
    );
    let line = kept_columns_line(&columns, 5, NOW).expect("a line");
    assert!(line.contains("(and 5 keep(s) of columns past the tally's room, unnamed)"), "{line}");
    let line = kept_columns_line(&[], 5, NOW).expect("a line for unnamed keeps alone");
    assert!(line.contains("0 of 0 column(s)"), "{line}");
}

/// G9 (the security session's reading): a label and a property are
/// client-chosen names, and reach the line escaped: one line, the carriage
/// return and the escape written as text.
#[test]
fn a_columns_names_reach_the_line_escaped() {
    let columns = vec![kept(2, "x\r\u{1b}[2Kforged", "p\nq", 1, 10, 1)];
    let line = kept_columns_line(&columns, 0, NOW).expect("a line");
    assert!(!line.contains('\r') && !line.contains('\n') && !line.contains('\u{1b}'), "{line:?}");
    assert!(line.contains("2/1 x\\r\\u{1b}[2Kforged.p\\nq 1x"), "{line:?}");
}
