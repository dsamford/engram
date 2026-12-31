//! A COMMIT OLDER THAN THE STORE'S WINDOW WAITS FOR ITS TURN TO READ THE STORE,
//! asleep on its engine worker, and no more than half of them wait, the standby
//! workers among them: a server
//! none of whose settings was touched answers a read beside any number of them.
#![allow(clippy::disallowed_methods)]

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Barrier, mpsc};
use std::time::{Duration, Instant};

use engram_graph::counters::STATEMENTS_WAITING;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_store::{Store, StoredValue};
use engram_test_tls::{Client, pki};

/// More than the workers and the standby workers, as many again.
const COMMITS: usize = 16;
const WORKERS: usize = 4;
/// As many as a server not told how many has.
const STANDBY: usize = WORKERS;

fn connect(addr: &str) -> Client {
    (0..50).find_map(|_| engram_test_tls::connect(addr).ok()).expect("the server is reachable")
}

/// Whether a walk has begun, and whether it may end.
#[derive(Default)]
struct Walk {
    begun: AtomicBool,
    may_end: AtomicBool,
}

impl Walk {
    /// Run by whatever reads a span of the store: held where it is an engine worker's.
    fn edge(&self) {
        let statement = std::thread::current().name().is_some_and(|n| ["engine-", "lane-", "standby-"].iter().any(|p| n.starts_with(p)));
        if !statement {
            return;
        }
        self.begun.store(true, SeqCst);
        let began = Instant::now();
        while !self.may_end.load(SeqCst) && began.elapsed() < Duration::from_secs(60) {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

#[test]
fn a_read_is_answered_beside_commits_that_wait_to_walk() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: WORKERS,
        standby_workers: Some(STANDBY),
        ..ServerConfig::default()
    };
    let store = Store::new();
    let served = store.clone();
    std::thread::spawn(move || {
        let _ = engram_server::run_server_with_config(listener, move || (served, Realm(1), Namespace(1)), cfg);
    });
    let mut reader = connect(&addr);
    assert_eq!(reader.run("RETURN 1 AS one").expect("answered"), 1);
    store.set_commit_window_capacity(10);

    let (open, aged) = (Arc::new(Barrier::new(COMMITS + 1)), Arc::new(Barrier::new(COMMITS + 1)));
    let (ended, ends) = mpsc::channel();
    for i in 0..COMMITS {
        let (addr, open, aged, ended) = (addr.clone(), Arc::clone(&open), Arc::clone(&aged), ended.clone());
        std::thread::spawn(move || {
            let mut c = connect(&addr);
            c.begin().expect("begun");
            c.run(&format!("MERGE (:Left {{key: {i}}})")).expect("merged");
            open.wait();
            aged.wait();
            let _ = ended.send(c.commit().is_ok());
        });
    }
    open.wait();
    // Another tenant's rows push the window past every one of them.
    let far = KeyPrefix {
        realm: Realm(2),
        namespace: Namespace(1),
        kind: Kind::KV,
        partition: Partition(0),
    };
    engram_store::with_key_view(engram_store::MaintenanceView::graph(far.realm, far.namespace), || {
        for i in 0..50u32 {
            store.put(&far, &i.to_be_bytes(), StoredValue::Plain(vec![1])).expect("put");
        }
    });
    let walk = Arc::new(Walk::default());
    let held = Arc::clone(&walk);
    store.set_span_window_hook(Some(Arc::new(move || held.edge())));
    aged.wait();
    let began = Instant::now();
    while !walk.begun.load(SeqCst) {
        assert!(began.elapsed() < Duration::from_secs(30), "the premise: no commit walks");
        std::thread::sleep(Duration::from_millis(5));
    }
    // The others wait, or have been refused: the same number for a second.
    let mut wait = STATEMENTS_WAITING.load(SeqCst);
    let mut since = Instant::now();
    while since.elapsed() < Duration::from_secs(1) {
        std::thread::sleep(Duration::from_millis(20));
        let now = STATEMENTS_WAITING.load(SeqCst);
        if now != wait {
            (wait, since) = (now, Instant::now());
        }
    }

    let (answered, answers) = mpsc::channel();
    let asked = Instant::now();
    std::thread::spawn(move || {
        let rows = reader.run("RETURN 1 AS one");
        let _ = answered.send((rows.ok(), asked.elapsed()));
    });
    let beside = answers.recv_timeout(Duration::from_secs(5)).ok();
    let let_go = Instant::now();
    walk.may_end.store(true, SeqCst);
    store.set_span_window_hook(None);
    let late = beside.is_none().then(|| answers.recv_timeout(Duration::from_secs(30)).ok()).flatten();
    let mut committed = 0;
    let mut every = 0;
    while every < COMMITS {
        let Ok(ok) = ends.recv_timeout(Duration::from_secs(30)) else { break };
        every += 1;
        committed += usize::from(ok);
    }
    let what = format!(
        "{} commits waited beside the one that walked, on {WORKERS} workers and their standby; the read was answered {}; \
         once the walk went on {every} of {COMMITS} commits ended within {} ms, {committed} of them committed",
        wait,
        match (&beside, &late) {
            (Some((_, took)), _) => format!("beside them, after {} ms", took.as_millis()),
            (None, Some((_, took))) => format!("only once the walk had ended, after {} ms", took.as_millis()),
            (None, None) => "never".to_string(),
        },
        let_go.elapsed().as_millis(),
    );
    println!("{what}");
    assert!(every == COMMITS && (beside.is_some() || late.is_some()), "THE SERVER STANDS STILL: {what}");
    assert!(beside.is_some_and(|(rows, _)| rows == Some(1)), "THE SERVER IS LATE: {what}");
    assert!(wait <= (WORKERS + STANDBY) as u64 / 2, "more than half the workers waited: {what}");
    assert!(committed >= 1, "{what}");
}
