#![allow(clippy::disallowed_methods)]
//! A graph the database closed because nothing was using it, and opened
//! again for the next session that names it, tells that session nothing it
//! did not already know: its bookmark is the one it had.
//!
//! # What this guards
//!
//! A bookmark names the point a graph's own commits have reached, so that
//! nothing another graph's sessions do moves it. The point is counted in
//! memory, in the graph, and the database holds only so many idle graphs
//! open (`resident_graphs`). A graph opened again started at the store's
//! clock, which every graph's commits move: a session's next bookmark then
//! counted everything committed anywhere since. The database keeps the point
//! of a graph it closes, and a graph nothing has committed to since the
//! database opened goes on from the point the database opened at — at its
//! first open, however late, and at every one after.
//!
//! In-process, because the library's sessions resolve their graphs through
//! the same holder a Bolt session's do; the server's own test of this is
//! `a_graph_evicted_and_reopened_keeps_its_commit_point_and_sequence`.

use std::time::{Duration, Instant};

use engram::{Database, Error, Options};

fn dropped(db: &Database) -> f64 {
    db.admin()
        .counters()
        .get("engram_server_graphs_dropped_total")
        .copied()
        .unwrap_or(0.0)
}

/// The bookmark a read of graph `(realm, 1)` ends on, and what it counted.
fn read(db: &Database, realm: u32) -> Result<(String, i64), Error> {
    let mut s = db.session_on(realm, 1)?;
    let n = s.run("MATCH (n) RETURN count(n)", ())?.single().and_then(|v| v.as_int());
    let bookmark = s.last_bookmark().expect("a read ends on a bookmark").to_string();
    Ok((bookmark, n.expect("a count")))
}

/// Other graphs are written to, each by a session of its own, from realm
/// `from` on, until `drops` more graphs have been closed: with room for one
/// idle graph, the least recently used goes whenever another is opened —
/// once its session's end has been served, which is the database's business.
fn others_commit_until_closed(db: &Database, from: u32, drops: f64) -> Result<(), Error> {
    let target = dropped(db) + drops;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut realm = from;
    while dropped(db) < target {
        assert!(
            Instant::now() < deadline,
            "other graphs were written to for twenty seconds and {drops} graphs were not closed, so this \
             proves nothing: {:?}",
            db.admin().graphs()
        );
        let mut s = db.session_on(realm, 1)?;
        s.run("CREATE (:Elsewhere)", ())?;
        drop(s);
        realm += 1;
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

#[test]
fn a_graph_closed_and_opened_again_tells_its_sessions_nothing_new() -> Result<(), Error> {
    let db = Database::open(Options::in_memory().workers(2).set("resident_graphs", "1")?)?;

    // Graph 4 is read before anything is committed: its bookmark names the
    // point the database opened at.
    let (at_start, _) = read(&db, 4)?;

    // Graph 5 commits twice.
    let mut five = db.session_on(5, 1)?;
    five.run("CREATE (:N)-[:R]->(:N)", ())?;
    five.run("CREATE (:N)-[:R]->(:N)", ())?;
    drop(five);
    let (five_before, n) = read(&db, 5)?;
    assert_eq!(n, 4);
    assert_ne!(five_before, at_start, "graph 5's commits did not move its bookmark, so this proves nothing");

    // Graph 6 is first named only now, and commits nothing: opened late, and
    // at the point the database opened at all the same.
    let (six_before, _) = read(&db, 6)?;
    assert_eq!(
        six_before, at_start,
        "a graph nothing was committed to was opened at the store's clock: its first bookmark counts what \
         other graphs' sessions committed before it was named"
    );

    // Graphs 5 and 6 are the least recently used, so the first closed once
    // nothing is using them.
    others_commit_until_closed(&db, 100, 4.0)?;
    let open = db.admin().graphs();
    assert!(
        !open.contains(&(5, 1)) && !open.contains(&(6, 1)),
        "graphs 5 and 6 were not closed, so this proves nothing: {open:?}"
    );
    // What the database holds for a realm beside its graphs goes with them:
    // a realm's share of the threads a statement may run on was kept for
    // every realm ever named. One realm to a graph here, so as a graph is
    // opened at most three realms hold one: the default graph's, the idle
    // one's and its own — and more only while a session's end has yet to be
    // served, which opening another graph waits out. (None hold one on a
    // machine of one core.)
    let shares = |db: &Database| {
        db.admin()
            .counters()
            .get("engram_server_realm_shares_held")
            .copied()
            .expect("the share gauge is exported")
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut fresh = 500;
    while shares(&db) > 3.0 && Instant::now() < deadline {
        let mut s = db.session_on(fresh, 1)?;
        s.run("RETURN 1", ())?;
        drop(s);
        fresh += 1;
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        shares(&db) <= 3.0,
        "{} realms hold a share of the query-parallelism budget, with {:?} open",
        shares(&db),
        db.admin().graphs()
    );

    let (five_after, n) = read(&db, 5)?;
    assert_eq!(n, 4, "a closed graph lost what it held");
    assert_eq!(five_after, five_before, "graph 5's bookmark moved across a reopen it did not commit through");
    let (six_after, _) = read(&db, 6)?;
    assert_eq!(
        six_after, six_before,
        "graph 6 committed nothing, and its bookmark moved across a reopen: it counts other graphs' commits"
    );
    db.close()?;
    Ok(())
}
