//! What the threads spend on a CPU and waiting for one is counted by pool,
//! and what the process spends in all: `engram_thread_cpu_micros_total`,
//! `engram_thread_runqueue_wait_micros_total` and
//! `engram_process_cpu_micros_total`.
//!
//! A read the engine runs on its threads raises the statement threads' CPU
//! and the process's. With every CPU the process may use kept busy beside
//! it, the statement threads wait on a run queue too: that test loads every
//! CPU, so it is left out of the parallel run and run alone by
//! `cargo xtask serial-tests`, after it. And a scrape with about a hundred
//! threads to read says what it cost. The figures are read from `/proc` on
//! Linux; elsewhere they read 0 beside `engram_thread_cpu_stat_readable` 0,
//! and that is what is asserted there.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_server::metrics::render;
use engram_store::Store;
use engram_test_tls::{Client, pki};

const CPU: &str = "engram_thread_cpu_micros_total";
const WAIT: &str = "engram_thread_runqueue_wait_micros_total";
const PROCESS: &str = "engram_process_cpu_micros_total";
const READABLE: &str = "engram_thread_cpu_stat_readable";

/// The pools of the threads that run statements, and of their helpers.
const STATEMENT_POOLS: [&str; 4] = ["engine", "standby", "lane", "helper"];

/// The figures are the process's: the tests take turns.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A server of two engine workers, stopped when it is dropped:
/// authentication off and the harness's TLS, as a deployment's.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    fn start() -> Served {
        let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
        let cfg = ServerConfig {
            security: Some(Arc::new(sec)),
            workers: 2,
            ..ServerConfig::default()
        };
        let host = Host::start(
            move || (Store::new(), Realm(1), Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
        )
        .expect("the server boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = host.serve(listener).expect("serve");
        Served { host, handle, port }
    }

    fn connect(&self) -> Client {
        engram_test_tls::connect(format!("127.0.0.1:{}", self.port)).expect("connect")
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

/// The sample of `series` (a name, and its labels if it has any) in the
/// metrics `text`.
fn sample(text: &str, series: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' ')?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no series {series} in the metrics"))
}

/// `metric` summed over the statement threads' pools.
fn statement_pools(text: &str, metric: &str) -> u64 {
    STATEMENT_POOLS.iter().map(|pool| sample(text, &format!("{metric}{{threads=\"{pool}\"}}"))).sum()
}

/// A read that runs on its worker, and nothing else, for as long as `n`
/// rows take.
fn long_read(n: u64) -> String {
    format!("UNWIND range(1, {n}) AS i WITH i WHERE i = -1 RETURN count(i)")
}

/// Off Linux nothing is read: every pool's figure, and the process's, is 0.
fn says_unreadable(text: &str) -> bool {
    if sample(text, READABLE) == 1 {
        return false;
    }
    for pool in ["engine", "standby", "lane", "helper", "maintenance", "other"] {
        for metric in [CPU, WAIT] {
            assert_eq!(sample(text, &format!("{metric}{{threads=\"{pool}\"}}")), 0, "{metric} of {pool}");
        }
    }
    eprintln!("the threads' scheduler statistics cannot be read here: the figures read 0, as asserted");
    true
}

#[test]
fn a_busy_statement_raises_its_threads_cpu_and_the_processs() {
    let _serial = serial();
    let server = Served::start();
    let mut c = server.connect();
    let before = render(None);
    if says_unreadable(&before) {
        return;
    }
    let (threads_before, process_before) = (statement_pools(&before, CPU), sample(&before, PROCESS));
    let deadline = Instant::now() + Duration::from_secs(120);
    // Busy reads until the statement threads have spent 200 ms more on a
    // CPU, however fast this build is.
    let (threads, process) = loop {
        c.run(&long_read(1_000_000)).expect("the busy read");
        let now = render(None);
        let threads = statement_pools(&now, CPU).saturating_sub(threads_before);
        if threads >= 200_000 || Instant::now() >= deadline {
            break (threads, sample(&now, PROCESS).saturating_sub(process_before));
        }
    };
    assert!(threads >= 200_000, "busy reads for two minutes raised the statement threads' CPU by {threads} us");
    // The process's time counts every thread, to the clock tick.
    assert!(
        process + 50_000 >= threads,
        "the process's CPU rose {process} us while its statement threads' rose {threads} us"
    );
}

#[test]
#[ignore = "loads every CPU: run serially by `cargo xtask serial-tests`"]
fn a_statement_beside_every_cpu_kept_busy_waits_on_a_run_queue() {
    let _serial = serial();
    let server = Served::start();
    let mut c = server.connect();
    let before = render(None);
    if says_unreadable(&before) {
        return;
    }
    let waited_before = statement_pools(&before, WAIT);
    // A thread of the test's own on every CPU the process may use, so a
    // statement's thread finds none free for some of its time.
    let stop = Arc::new(AtomicBool::new(false));
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get).min(64);
    let spinners: Vec<_> = (0..cpus)
        .map(|_| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut x = 1u64;
                while !stop.load(Ordering::Relaxed) {
                    x = std::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
                }
                x
            })
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(120);
    let waited = loop {
        c.run(&long_read(1_000_000)).expect("the busy read");
        let waited = statement_pools(&render(None), WAIT).saturating_sub(waited_before);
        if waited >= 10_000 || Instant::now() >= deadline {
            break waited;
        }
    };
    stop.store(true, Ordering::Relaxed);
    for spinner in spinners {
        spinner.join().expect("a spinner");
    }
    println!("RUNQUEUE-WAIT beside {cpus} busy threads the statement threads waited {waited} us on a run queue");
    assert!(
        waited >= 10_000,
        "busy reads beside {cpus} busy threads for two minutes waited {waited} us on a run queue"
    );
}

/// What one scrape costs with about a hundred threads to read: printed, as
/// `scrape with N threads: X us`, and again once they have ended, so the
/// difference is theirs; held only to a bound no healthy host comes near.
/// The scrapes timed follow a first, which finds the cgroup.
#[test]
fn a_scrape_reads_every_thread_and_says_what_it_cost() {
    let _serial = serial();
    if says_unreadable(&render(None)) {
        return;
    }
    // A hundred threads of the test's own, parked until the scrapes are done.
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let parked = Arc::new(Mutex::new(parked));
    let threads: Vec<_> = (0..100)
        .map(|_| {
            let parked = Arc::clone(&parked);
            std::thread::spawn(move || {
                let _ = parked.lock().map(|rx| rx.recv());
            })
        })
        .collect();
    let live = || std::fs::read_dir("/proc/self/task").map_or(0, |d| d.count());
    let deadline = Instant::now() + Duration::from_secs(30);
    while live() < 100 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let n = live();
    let t = Instant::now();
    let text = render(None);
    let took = t.elapsed();
    let other = sample(&text, &format!("{CPU}{{threads=\"other\"}}"));
    drop(release);
    for thread in threads {
        thread.join().expect("a parked thread");
    }
    // The same scrape once they have ended: the difference is what the
    // hundred threads cost it, apart from the rest of the metrics.
    while live() > n.saturating_sub(100) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let fewer = live();
    let t = Instant::now();
    let _ = render(None);
    let took_fewer = t.elapsed();
    println!("scrape with {n} threads: {} us", took.as_micros());
    println!("scrape with {fewer} threads: {} us", took_fewer.as_micros());
    assert!(n >= 100, "only {n} threads were live to read");
    assert!(other > 0, "the test's own threads, in the other pool, read no CPU time");
    assert!(took < Duration::from_secs(5), "one scrape of {n} threads took {took:?}");
}
