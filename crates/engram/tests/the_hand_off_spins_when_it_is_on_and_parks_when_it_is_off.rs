//! A session's hand-off to an engine thread spins before it parks when the
//! spin is on, parks at once when it is off — and answers the same either
//! way.
//!
//! # What this guards
//!
//! A statement run in-process is handed to an engine worker, and its caller
//! waits for the reply. A park and a wake cost more than a small statement
//! does, so by default each side looks for its message a bounded number of
//! times first. That is a lever with a real off position
//! (`Options::handoff_spin(0)`), and a lever whose two positions do the
//! same thing is the failure this tree has paid for more than once: an A/B
//! that measures nothing, quoted as if it had.
//!
//! So the counters are read in BOTH directions. With the spin off, no reply
//! may be found by spinning, and no session handed to the worker that served
//! it last, which only a spinning worker is; with it on, some must be, at one
//! client and at eight. One test, in a process of its own, because the
//! counters are the process's.

use std::sync::atomic::Ordering;

use engram::{Database, Error, Options};
use engram_server::counters::{
    INPROCESS_REPLIES_BY_PARK, INPROCESS_REPLIES_BY_SPIN, TURNS_HANDED_TO_THEIR_PARKED_WORKER,
    TURNS_HANDED_TO_THEIR_WORKER, WORKER_WAKES_BY_SPIN,
};

/// Replies found by spinning, replies parked for, turns a spinning worker
/// found — in the queue or handed to it — and of those the turns handed.
fn counters() -> (u64, u64, u64, u64) {
    let handed = TURNS_HANDED_TO_THEIR_WORKER.load(Ordering::Relaxed);
    (
        INPROCESS_REPLIES_BY_SPIN.load(Ordering::Relaxed),
        INPROCESS_REPLIES_BY_PARK.load(Ordering::Relaxed),
        WORKER_WAKES_BY_SPIN.load(Ordering::Relaxed) + handed,
        handed,
    )
}

/// Eight sessions at once, each running a few small statements: the sum of
/// their answers.
fn eight_at_once(db: &Database) -> Result<i64, Error> {
    std::thread::scope(|scope| {
        let each: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| -> Result<i64, Error> {
                    let mut s = db.session()?;
                    let mut total = 0;
                    for i in 0..100 {
                        total += s.run("RETURN $i AS i", [("i", i)])?.single().and_then(|v| v.as_int()).unwrap_or(-1_000_000);
                    }
                    Ok(total)
                })
            })
            .collect();
        each.into_iter().map(|t| t.join().expect("a session's thread")).sum()
    })
}

/// Run a few hundred statements and return their sum, so the two arms can be
/// held to the same answer.
fn work(db: &Database) -> Result<i64, Error> {
    let mut s = db.session()?;
    s.run("UNWIND range(1, 50) AS i CREATE (:N {i: i})", ())?;
    let mut total = 0;
    for i in 0..300 {
        let v = s.run("MATCH (n:N) WHERE n.i > $i RETURN count(n)", [("i", i % 50)])?.single();
        total += v.and_then(|v| v.as_int()).unwrap_or(-1_000_000);
    }
    let mut tx = s.begin()?;
    tx.run("CREATE (:N {i: 51})", ())?;
    tx.commit()?;
    total += s.run("MATCH (n:N) RETURN count(n)", ())?.single().and_then(|v| v.as_int()).unwrap_or(-1_000_000);
    Ok(total)
}

#[test]
fn the_spin_is_on_when_it_is_asked_for_off_when_it_is_not_and_the_answers_agree() -> Result<(), Error> {
    // OFF: every reply is parked for, and none is found by spinning.
    let (spin0, park0, worker0, handed0) = counters();
    let off = Database::open(Options::in_memory().workers(2).handoff_spin(0))?;
    let answer_off = work(&off)?;
    off.close()?;
    let woken0 = TURNS_HANDED_TO_THEIR_PARKED_WORKER.load(Ordering::Relaxed);
    let off = Database::open(Options::in_memory().workers(8).handoff_spin(0))?;
    let eight_off = eight_at_once(&off)?;
    off.close()?;
    let (spin1, park1, worker1, handed1) = counters();
    // Parked, a worker is still the one its session goes back to, woken for
    // it rather than another.
    assert!(
        TURNS_HANDED_TO_THEIR_PARKED_WORKER.load(Ordering::Relaxed) > woken0,
        "the spin is off, eight sessions ran, and none was handed to the parked worker that served it last"
    );
    assert_eq!(spin1 - spin0, 0, "the spin is off and a reply was found by spinning");
    assert_eq!(worker1 - worker0, 0, "the spin is off and a worker found a turn by spinning");
    assert_eq!(
        handed1 - handed0,
        0,
        "the spin is off and a session was handed to the worker that served it last"
    );
    assert!(park1 - park0 >= 300, "with the spin off every reply is parked for: {}", park1 - park0);
    if engram_server::available_cpus() < 2 {
        // One core: nothing spins here whatever is asked, because the
        // thread being waited for cannot run while this one spins. The
        // server's count, which the lever reads: on Windows it reads an
        // affinity mask the standard library's does not.
        return Ok(());
    }

    // ON, and long enough that a small statement is always answered inside
    // it: replies are found by spinning.
    let on = Database::open(Options::in_memory().workers(2).handoff_spin(50_000_000))?;
    let answer_on = work(&on)?;
    on.close()?;
    let (spin2, park2, worker2, handed2) = counters();
    assert!(
        spin2 - spin1 >= 300,
        "the spin is on and only {} replies were found by spinning",
        spin2 - spin1
    );
    // And they were not ALSO parked for. A reply that is already there when
    // it is asked for counts as neither, so this is the count of waits that
    // outlasted a spin long enough for any statement here.
    assert!(
        park2 - park1 <= 3,
        "the spin is on, and long, and {} replies were parked for",
        park2 - park1
    );
    assert!(worker2 - worker1 > 0, "the spin is on and no worker found a turn by spinning");
    assert!(
        handed2 - handed1 > 0,
        "the spin is on and no session was handed to the worker that served it last"
    );

    // Eight at once: each session is handed to a worker of its own while
    // the spin is on, as one alone is.
    let on = Database::open(Options::in_memory().workers(8).handoff_spin(4_000))?;
    let eight_on = eight_at_once(&on)?;
    on.close()?;
    let (_, _, _, handed3) = counters();
    // Callers and workers spin on at most half the cores between them: with
    // fewer than four, sixteen threads may share one or two permits, and a
    // run in which no worker held one when its session came back is not a
    // failure.
    if engram_server::available_cpus() >= 4 {
        assert!(
            handed3 - handed2 > 0,
            "the spin is on, eight sessions ran at once, and none was handed to the worker that served it last"
        );
    }

    // The lever changes how the wait is spent, and nothing else.
    assert_eq!(answer_off, answer_on);
    assert_eq!(eight_off, eight_on);
    Ok(())
}
