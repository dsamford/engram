//! A program's writes, by each road the library has, leave its cached
//! property columns right.
//!
//! A database opened in process carries its cached columns past commits as a
//! server does, by the same setting and the same default. Each write is made
//! on two databases, one as it opens and one whose column cache is off, which
//! walks. The cache served the column before each write; both are asked the
//! same after it and after a commit that has nothing to do with the column;
//! and the answer came from the column that was there, not from one gathered
//! again.
//!
//! What a client sends to a server is in `engram-server`'s
//! `a_cached_column_answers_as_a_walk_after_every_way_to_write`.

#![allow(clippy::disallowed_methods)]

use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, Options, Params, Row, Session, Value};
use engram_graph::counters;

type Rows = Vec<Vec<Value>>;

const ASKED: [&str; 3] = [
    "MATCH (c:Crate) RETURN sum(c.p) AS s, count(c.p) AS p, count(c.q) AS q, count(*) AS n",
    "MATCH (c:Crate) RETURN c.q AS q, count(*) AS n ORDER BY q",
    "MATCH (c:Crate) RETURN c.k AS k, c.p AS p, c.q AS q ORDER BY k",
];

fn ask(s: &mut Session, text: &str) -> Rows {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

/// The id of the crate numbered `k`.
fn id(s: &mut Session, k: i64) -> u64 {
    let rows = ask(s, &format!("MATCH (c:Crate {{k: {k}}}) RETURN id(c) AS id"));
    rows[0][0].as_int().and_then(|n| u64::try_from(n).ok()).expect("an id")
}

fn now(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

/// A way to write, by its name.
type Way = (&'static str, fn(&mut Session));

const WAYS: [Way; 10] = [
    ("a statement by itself", |s| {
        ask(s, "MATCH (c:Crate {k: 7}) SET c.p = 900");
    }),
    ("a transaction of several statements", |s| {
        let mut tx = s.begin().expect("begins");
        tx.run("MATCH (c:Crate {k: 8}) SET c.p = 901, c.q = null", ()).map(drop).expect("runs");
        tx.run("CREATE (:Crate {k: 5001, p: 902})", ()).map(drop).expect("runs");
        tx.commit().expect("commits");
    }),
    ("a transaction rolled back", |s| {
        let mut tx = s.begin().expect("begins");
        tx.run("MATCH (c:Crate {k: 9}) SET c.p = 903", ()).map(drop).expect("runs");
        tx.rollback().expect("rolls back");
    }),
    ("create_node and create_nodes", |s| {
        s.graph().create_node(&["Crate"], [("k", 5002), ("p", 904)]).expect("made");
        s.graph()
            .create_nodes(
                &["Crate"],
                vec![Params::from([("k", 5003), ("p", 905)]), Params::from([("k", 5004), ("p", 906)])],
            )
            .expect("made");
    }),
    ("set_node_properties", |s| {
        let at = id(s, 10);
        assert!(s.graph().set_node_properties(at, [("p", 907), ("tare", 1)]).expect("set"));
    }),
    ("replace_node_properties", |s| {
        let at = id(s, 11);
        assert!(s.graph().replace_node_properties(at, [("k", 11)]).expect("replaced"));
    }),
    ("add_labels", |s| {
        let rows = ask(s, "MATCH (c:Spare) RETURN id(c) AS id");
        let at = rows[0][0].as_int().and_then(|n| u64::try_from(n).ok()).expect("an id");
        assert!(s.graph().add_labels(at, &["Crate"]).expect("added"));
    }),
    ("remove_labels", |s| {
        let at = id(s, 12);
        assert!(s.graph().remove_labels(at, &["Crate"]).expect("removed"));
    }),
    ("delete_node", |s| {
        let at = id(s, 13);
        assert!(s.graph().delete_node(at, true).expect("deleted"));
    }),
    ("create_relationship", |s| {
        let (a, b) = (id(s, 14), id(s, 15));
        s.graph().create_relationship(a, "ON", b, [("w", 1)]).expect("made");
    }),
];

#[test]
fn every_road_a_program_writes_by_leaves_the_column_right() {
    let kept = Database::open(Options::in_memory().workers(2)).expect("opens");
    let off = Options::in_memory().workers(2).set("prop_column_budget_mb", "0").expect("a setting");
    let walked = Database::open(off).expect("opens");
    let (mut kept_s, mut walked_s) = (kept.session().expect("a session"), walked.session().expect("a session"));
    for s in [&mut kept_s, &mut walked_s] {
        ask(s, "UNWIND range(1, 2000) AS k CREATE (:Crate {k: k, p: k % 50, q: ['ash', 'elm', 'oak'][k % 3]})");
        ask(s, "CREATE (:Spare {k: 9001, p: 1})");
    }
    let mut wrong = Vec::new();
    for (way, write) in WAYS {
        for _ in 0..2 {
            for q in ASKED {
                ask(&mut kept_s, q);
            }
        }
        let served = now(&counters::PROP_COLUMNS_SERVED);
        ask(&mut kept_s, ASKED[0]);
        assert!(
            now(&counters::PROP_COLUMNS_SERVED) > served,
            "set-up: {way}: no cached column was served before the write"
        );
        for s in [&mut kept_s, &mut walked_s] {
            write(s);
            ask(s, "CREATE (:Elsewhere {z: 1})");
        }
        let (served, gathered) = (now(&counters::PROP_COLUMNS_SERVED), now(&counters::PROP_COLUMNS_KEPT));
        let got: Vec<Rows> = ASKED.iter().map(|q| ask(&mut kept_s, q)).collect();
        let (served, gathered) =
            (now(&counters::PROP_COLUMNS_SERVED) - served, now(&counters::PROP_COLUMNS_KEPT) - gathered);
        for (q, got) in ASKED.iter().zip(got) {
            if got != ask(&mut walked_s, q) {
                wrong.push(format!("{way}: `{q}` was answered otherwise than by a walk"));
            }
        }
        if served == 0 || gathered > 0 {
            wrong
                .push(format!("{way}: the column was not carried past it: {served} served, {gathered} gathered again"));
        }
    }
    assert!(wrong.is_empty(), "{} finding(s):\n{}", wrong.len(), wrong.join("\n"));
    drop((kept_s, walked_s));
    kept.close().expect("closes");
    walked.close().expect("closes");
}
