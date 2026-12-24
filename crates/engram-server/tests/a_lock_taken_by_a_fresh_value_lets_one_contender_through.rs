#![allow(clippy::disallowed_methods)]
//! A lock taken by writing a fresh value lets one contender through (ledger
//! L-2674).
//!
//! `MATCH (n {id}) SET n.g = randomUUID() WITH n WHERE n.s = 'open' SET n.s =
//! 'taken', n.by = $me RETURN n.by`: on Neo4j the first SET takes the node's
//! write lock, so a second statement waits, then reads the state the first
//! left and its guard fails. Here nobody waits. Both write `n.g`, so the
//! second to commit is refused, and run again, on a snapshot that holds the
//! first's commit, its guard fails there. An autocommit statement is run
//! again by the server, a managed transaction by its driver, and one
//! committed by hand is told so.
//!
//! The value has to be fresh: a SET of the value already there writes
//! nothing where no uniqueness or key constraint names the property, and is
//! then no lock. Where one does, the SET is written, and is.

use std::net::TcpListener;
use std::num::NonZeroU32;
use std::sync::{Arc, Barrier};

use engram_bolt::client::failure_code;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{Client, pki};

const OUTDATED: &str = "Neo.TransientError.Transaction.Outdated";
const CONTENDERS: usize = 8;
const ROUNDS: usize = 40;

/// A server on four engine workers, over the harness's TLS.
fn start() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 4,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = engram_server::run_server_with_config(listener, move || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

fn connect(addr: &str) -> Client {
    for _ in 0..50 {
        if let Ok(c) = engram_test_tls::connect(addr) {
            return c;
        }
    }
    panic!("server never became reachable");
}

/// The guarded write of contender `me` on the node of `round`.
fn take(round: usize, me: usize) -> String {
    format!(
        "MATCH (n:A {{id: {round}}}) SET n.g = randomUUID() WITH n WHERE n.s = 'open' \
         SET n.s = 'taken', n.by = {me}, n.wins = n.wins + 1 RETURN n.by"
    )
}

/// How many of the nodes hold `wins` = 1 and are taken.
fn taken_once(c: &mut Client) -> usize {
    c.query("MATCH (n:A) WHERE n.s = 'taken' AND n.wins = 1 RETURN n.id").expect("the nodes").len()
}

fn estate(addr: &str) -> Client {
    let mut c = connect(addr);
    c.query("CREATE CONSTRAINT a_id FOR (n:A) REQUIRE n.id IS UNIQUE").expect("the constraint");
    c.query(&format!("UNWIND range(0, {}) AS i CREATE (:A {{id: i, s: 'open', wins: 0}})", ROUNDS - 1)).expect("seed");
    c
}

/// Every contender at each node at once, by `run`, which answers how many
/// rows its guarded write returned.
fn race(addr: &str, run: fn(&mut Client, &str) -> usize) -> Vec<usize> {
    let gate = Arc::new(Barrier::new(CONTENDERS));
    let threads: Vec<_> = (0..CONTENDERS)
        .map(|me| {
            let (addr, gate) = (addr.to_string(), Arc::clone(&gate));
            std::thread::spawn(move || {
                let mut c = connect(&addr);
                (0..ROUNDS)
                    .map(|round| {
                        gate.wait();
                        run(&mut c, &take(round, me))
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let rows: Vec<Vec<usize>> = threads.into_iter().map(|t| t.join().expect("a contender")).collect();
    (0..ROUNDS).map(|round| rows.iter().map(|r| r[round]).sum()).collect()
}

/// AUTOCOMMIT: of eight statements at once on one node one gets the row, and
/// every other, run again by the server, none.
#[test]
fn of_autocommit_contenders_one_gets_the_row() {
    let addr = start();
    let mut c = estate(&addr);
    let winners = race(&addr, |c, q| c.query(q).expect("an autocommit statement is run again, not refused").len());
    assert_eq!(winners, vec![1; ROUNDS], "autocommit: the winners of each node");
    assert_eq!(taken_once(&mut c), ROUNDS, "autocommit: a node was taken twice, or not at all");
}

/// MANAGED TRANSACTIONS: the same, each run again by its driver.
#[test]
fn of_managed_contenders_one_gets_the_row() {
    let addr = start();
    let mut c = estate(&addr);
    let winners = race(&addr, |c, q| {
        c.execute_write(NonZeroU32::new(1_000).expect("a thousand"), |c, _| c.query(q))
            .expect("a managed transaction commits in the end")
            .value
            .len()
    });
    assert_eq!(winners, vec![1; ROUNDS], "managed: the winners of each node");
    assert_eq!(taken_once(&mut c), ROUNDS, "managed: a node was taken twice, or not at all");
}

/// BY HAND, step by step: both hold the row before either commits; the second
/// COMMIT is refused with a code a driver retries; and the second's work run
/// again, on its new snapshot, finds the node taken and returns no row.
#[test]
fn a_second_commit_by_hand_is_refused_and_run_again_finds_it_taken() {
    let addr = start();
    let mut c = estate(&addr);
    let (mut a, mut b) = (connect(&addr), connect(&addr));
    a.begin().expect("BEGIN a");
    b.begin().expect("BEGIN b");
    assert_eq!(a.query(&take(0, 1)).expect("a's write").len(), 1, "the premise: a sees the node open");
    assert_eq!(b.query(&take(0, 2)).expect("b's write").len(), 1, "the premise: b, beside it, sees it open too");
    a.commit().expect("a commits");
    let refused = b.commit().expect_err("two contenders both committed the guarded write");
    assert_eq!(failure_code(&refused), Some(OUTDATED), "{refused}");
    b.begin().expect("BEGIN b again");
    assert_eq!(b.query(&take(0, 2)).expect("b's write again").len(), 0, "run again, b's guard saw the node as open");
    b.commit().expect("b's second attempt commits, its guard having held");
    assert_eq!(taken_once(&mut c), 1);
    let by = c.query("MATCH (n:A {id: 0}) WHERE n.by = 1 RETURN n.id").expect("the holder").len();
    assert_eq!(by, 1, "the first to commit holds the node");
}

/// A LOCK LET GO OF IN ITS OWN TRANSACTION IS STILL A LOCK. A property set
/// first and removed last leaves the node as it was, and the node is written
/// all the same: beside another transaction that does so, the second COMMIT
/// is refused. A SET of the value already there is a write only where a
/// constraint names the property: over the constrained `id` the second COMMIT
/// is refused, over `s`, which none names, both commit.
#[test]
fn a_property_set_first_and_removed_last_still_refuses_the_second_commit() {
    let addr = start();
    let mut c = estate(&addr);
    let (mut a, mut b) = (connect(&addr), connect(&addr));
    let locked = |s: &mut Client, me: usize| {
        s.begin().expect("BEGIN");
        s.query(&format!("MATCH (n:A {{id: 1}}) SET n.lock = 'by {me}' RETURN n.id")).expect("the lock");
        s.query(&format!("CREATE (:Work {{by: {me}}})")).expect("the work");
        s.query("MATCH (n:A {id: 1}) REMOVE n.lock RETURN n.id").expect("the lock let go of");
    };
    locked(&mut a, 1);
    locked(&mut b, 2);
    a.commit().expect("a commits");
    let refused = b.commit().expect_err("both transactions that set and removed the lock committed");
    assert_eq!(failure_code(&refused), Some(OUTDATED), "{refused}");
    assert_eq!(c.query("MATCH (w:Work) RETURN w.by").expect("the work").len(), 1, "the refused one's work was published");
    assert_eq!(c.query("MATCH (n:A {id: 1}) WHERE n.lock IS NULL RETURN n.id").expect("the node").len(), 1);

    for (key, node, is_a_lock) in [("id", 2, true), ("s", 3, false)] {
        for s in [&mut a, &mut b] {
            s.begin().expect("BEGIN");
            let q = format!("MATCH (n:A {{id: {node}}}) SET n.{key} = n.{key} RETURN n.id");
            assert_eq!(s.query(&q).expect("the same value").len(), 1);
        }
        a.commit().expect("a commits");
        match b.commit() {
            Ok(()) => assert!(!is_a_lock, "SET n.{key} = n.{key} under a constraint was no write"),
            Err(refused) => {
                assert!(is_a_lock, "SET n.{key} = n.{key}, which no constraint names, was a write: {refused}");
                assert_eq!(failure_code(&refused), Some(OUTDATED), "{refused}");
            }
        }
    }
}
