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
//!
//! A reply that is there already when it is asked for is counted by neither
//! counter, and how many are is the machine's: a quick worker answers before
//! its caller looks. So the replies asked for are known by number, and what
//! neither counter has is told from them ([`Replies`]). One count judges both
//! arms: nearly every reply with the spin on, and fewer than half with it off,
//! come without a park.
//!
//! At most half the cores spin at once, callers and workers together. The arm
//! that spins runs two workers and one caller, three; a standby worker, called
//! when a turn runs long, is a fourth, and while it spins the caller may find
//! no place and park, as it should. So that arm is judged by a run in which no
//! standby worker was called, and is run again until there is one ([`RUNS`]).

use std::io::Write;
use std::sync::atomic::Ordering;

use engram::{Database, Error, Options};
use engram_server::counters::{
    INPROCESS_REPLIES_BY_PARK, INPROCESS_REPLIES_BY_SPIN, STANDBY_CALLS, TURNS_HANDED_TO_THEIR_PARKED_WORKER,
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

/// What [`work`] asks for, each message with one reply but a statement, which
/// has two: the version, HELLO and LOGON that open the session, three hundred
/// and three statements, BEGIN and COMMIT.
const FIRST_REPLIES: i64 = 3 + STATEMENTS + 2;
/// A statement's second reply, which carries its rows, is released with its
/// first: there already, whether the first was spun or parked for.
const SECOND_REPLIES: i64 = STATEMENTS;
const STATEMENTS: i64 = 1 + 300 + 1 + 1;

/// How often the arm that spins is run for one in which no standby worker was
/// called. Each run says whether one was; when every run had one the test
/// fails, since it has shown nothing.
const RUNS: usize = 20;

/// How the replies of one [`work`] were come by.
struct Replies {
    spun: i64,
    parked: i64,
    /// Neither: there when they were asked for.
    already: i64,
}

impl Replies {
    /// Those since the counters stood at `spun` and `parked`, told on the
    /// standard output of every run, one that passes too.
    fn since(arm: &str, spun: u64, parked: u64) -> Replies {
        let (spun_now, parked_now, _, _) = counters();
        let (spun, parked) = ((spun_now - spun) as i64, (parked_now - parked) as i64);
        let asked = FIRST_REPLIES + SECOND_REPLIES;
        let already = asked - spun - parked;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(
            out,
            "the spin {arm}: {asked} replies asked for, {spun} spun for, {parked} parked for, {already} there already \
             ({SECOND_REPLIES} of them a statement's second)"
        );
        assert!(already >= 0, "more replies were waited for than `work` asks for: count again what it asks");
        Replies { spun, parked, already }
    }

    /// The first replies that came without a park: spun for or there already.
    /// The second ones are left out, or they would make up the number by
    /// themselves with the spin off.
    fn without_a_park(&self) -> i64 {
        self.spun + self.already - SECOND_REPLIES
    }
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
    let off_replies = Replies::since("off", spin0, park0);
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
    // What the arm below is judged by has to fail here, and by far, or it
    // tells nothing of a spin that is on.
    assert!(
        off_replies.without_a_park() < FIRST_REPLIES / 2,
        "this run shows nothing: with the spin off {} of {FIRST_REPLIES} first replies came without a park, so that a \
         spin that is on cannot be told from a worker that answers before it is asked",
        off_replies.without_a_park()
    );
    if engram_server::available_cpus() < 2 {
        // One core: nothing spins here whatever is asked, because the
        // thread being waited for cannot run while this one spins. The
        // server's count, which the lever reads: on Windows it reads an
        // affinity mask the standard library's does not.
        return Ok(());
    }

    // ON, and long enough that a small statement is always answered inside
    // it: replies are found by spinning.
    let mut judged = None;
    for run in 1..=RUNS {
        let (spin1, park1, worker1, handed1) = counters();
        let called = STANDBY_CALLS.load(Ordering::Relaxed);
        let on = Database::open(Options::in_memory().workers(2).handoff_spin(50_000_000))?;
        let answer = work(&on)?;
        let replies = Replies::since("on", spin1, park1);
        on.close()?;
        // The answers agree in every run, whoever served it.
        assert_eq!(answer_off, answer, "run {run}: the answers differ with the spin on");
        let (_, _, worker2, handed2) = counters();
        let called = STANDBY_CALLS.load(Ordering::Relaxed) - called;
        if called == 0 {
            judged = Some((replies, worker2 - worker1, handed2 - handed1));
            break;
        }
        let _ = writeln!(std::io::stdout().lock(), "run {run}: {called} standby worker(s) called, not judged");
    }
    let (on_replies, worker_spun, handed_spun) =
        judged.expect("this test shows nothing: a standby worker was called in every run with the spin on");
    let handed2 = counters().3;
    assert!(on_replies.spun > 0, "the spin is on and no reply was found by spinning");
    assert!(
        on_replies.without_a_park() >= 300,
        "the spin is on and only {} of {FIRST_REPLIES} first replies came without a park",
        on_replies.without_a_park()
    );
    // The waits that outlasted a spin long enough for any statement here.
    assert!(
        on_replies.parked <= 3,
        "the spin is on, and long, and {} replies were parked for",
        on_replies.parked
    );
    assert!(worker_spun > 0, "the spin is on and no worker found a turn by spinning");
    assert!(
        handed_spun > 0,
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
    assert_eq!(eight_off, eight_on);
    Ok(())
}
