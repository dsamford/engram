#![allow(clippy::disallowed_methods)]
//! What per-turn batching costs group commit (remediation plan V12; the
//! posture review's H11 follow-up). The dispatch-time scheduler made a
//! worker's turn one session's queued messages, where a worker once took its
//! whole inbox as one batch and paid one fsync for it. Since then the
//! workers hand a write's replies to the flusher, and group commit coalesces
//! there: the flusher drains every hand-off queued, from every worker, and
//! pays one `sync_pending` for them all. This measures how far that
//! coalescing reaches under a write-heavy load of many clients.
//!
//! One binary, two durable servers in the process (each its own write-ahead
//! log, group commit on), arms interleaved — their order alternating by
//! round, a first round dropped — and medians of seven with ranges:
//!
//! - **one**: `workers: 1` — one worker takes every session's turns;
//! - **default**: `workers` at its default, one per CPU the process may use
//!   (at least two) — a session's turn is handed to the worker that served
//!   it last, and otherwise taken by whichever worker is idle.
//!
//! Two shapes: 16 and 64 clients, each on its own connection, released
//! together, each autocommitting `CLIENT_STATEMENTS` small `CREATE`s of one
//! node, one after another. A sample reports the fsyncs per commit (the
//! store's count of real write-ahead-log fsyncs, `engram_store::FSYNCS`,
//! over the sample's statements), the commits each fsync covered, the p50
//! and p99 of a statement's round trip as its client saw it, and the
//! commits a second. A client has one statement in flight, so one fsync can
//! cover at most as many commits as there are clients.
//!
//! Arm identity is checked both ways, once per arm before the samples, by
//! what a second worker is for: with a neighbour's statement that does not
//! end holding a worker, a `RETURN 1` is answered on another in the
//! default arm, and not until the neighbour goes in the one arm. And on
//! every sample of the one arm the server's counter of turns a worker took
//! from the queue while another stood idle
//! (`counters::TURNS_TAKEN_WITH_A_WORKER_IDLE`) does not move, as there is
//! no other worker. That counter does not tell the default arm by itself:
//! a session's turn is handed to the worker that served it last, parked
//! or spinning, past the queue it counts, and where the workers are at
//! least as many as the clients every turn can be (ledger L-383: 16
//! clients on 32 workers moved it in no sample). Nor do the hand-offs,
//! which a one-worker server makes too: its one worker is every session's
//! last, and parks while the flusher syncs. Both are printed for each arm.
//! The counters are process-wide, and the arm not being sampled is idle:
//! its connections send nothing between its samples.
//!
//! Every sample also asserts that its statements cost at least one fsync,
//! and that its fsyncs covered at most as many commits each as there are
//! clients, the bound above; at the end each arm counts the nodes it was
//! sent. A run in which commits were acknowledged faster than the fsyncs
//! could cover them, or were not made at all, fails rather than reading as
//! a saving. That every reply waits for its fsync is the crash tests' to
//! prove; the bound catches only a breach large enough to outrun it.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! On a pod, the same comparison is `--workers 1` against the default.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::counters::{
    TURNS_HANDED_TO_THEIR_PARKED_WORKER, TURNS_HANDED_TO_THEIR_WORKER, TURNS_TAKEN_WITH_A_WORKER_IDLE,
};
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{FSYNCS, Store};
use engram_test_tls::{Client, Stream, pki};

const ROUNDS: usize = 7;
/// The clients of each shape.
const SHAPES: [usize; 2] = [16, 64];
/// The statements each client autocommits in one sample.
const CLIENT_STATEMENTS: usize = 50;
/// The small write: one node and two properties, its own transaction.
const CREATE: &str = "CREATE (:Event {id: $id, client: $client})";

/// A directory for the arms' write-ahead logs, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A durable server of `workers` engine workers, its write-ahead log in
/// `dir`, group commit on, with authentication off and the harness's TLS, as
/// a deployment's is configured.
fn serve(workers: usize, dir: &Path) -> SocketAddr {
    std::fs::create_dir_all(dir).expect("a directory for the log");
    let wal = dir.join("engram.wal");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers,
        group_commit: true,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(
            listener,
            move || {
                let s = Store::open_wal(&wal).expect("open the log");
                (s, Realm(1), Namespace(1))
            },
            cfg,
        );
    });
    addr
}

fn connect(addr: SocketAddr) -> Client {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match engram_test_tls::connect(addr) {
            Ok(c) => return c,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    }
}

// ─── Arm identity, by behaviour ─────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()))
}

/// The next message's tag.
fn read_tag(sock: &mut Stream) -> u8 {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a reply");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return tag;
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A raw session, logged on with scheme `none`, as the arms' servers
/// authenticate nobody.
fn raw_session(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_nodelay(true).expect("nodelay");
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), 0x70, "HELLO");
    sock.write_all(&msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]))
        .expect("logon");
    assert_eq!(read_tag(&mut sock), 0x70, "LOGON");
    sock
}

/// `query`, RUN and PULL in one write, as a driver sends an autocommit
/// statement.
fn run_pull(query: &str) -> Vec<u8> {
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// A statement that streams for longer than any probe waits: 2.7 × 10¹⁰
/// rows of a product of three lists, none of which satisfies its filter, so
/// it holds its worker until its client goes away.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// Arm identity, by behaviour (as RP9's measurement proves its arms): whether
/// a `RETURN 1` is answered while a neighbour's statement that does not end
/// holds a worker — on another worker, which only an arm of more than one
/// has. The neighbour then goes, its statement with it, and the round trip
/// is read to its end either way.
fn answered_beside_a_neighbour(addr: SocketAddr) -> bool {
    let mut neighbour = raw_session(addr);
    let mut sock = raw_session(addr);
    neighbour.write_all(&run_pull(SLOW)).expect("the neighbour's statement");
    std::thread::sleep(Duration::from_millis(300));
    sock.write_all(&run_pull("RETURN 1 AS n")).expect("run");
    // What came is kept for the reads below.
    let answered = sock.answered_within(Duration::from_millis(500)).is_ok_and(|a| a);
    drop(neighbour);
    assert_eq!(read_tag(&mut sock), 0x70, "RUN");
    assert_eq!(read_tag(&mut sock), 0x71, "RECORD");
    assert_eq!(read_tag(&mut sock), 0x70, "PULL");
    answered
}

/// Turns handed to the worker that served their session last, spinning or
/// parked: past the dispatch queue.
fn handed() -> u64 {
    TURNS_HANDED_TO_THEIR_WORKER.load(Ordering::Relaxed) + TURNS_HANDED_TO_THEIR_PARKED_WORKER.load(Ordering::Relaxed)
}

/// What one sample measured.
struct Sample {
    commits: u64,
    fsyncs: u64,
    idle_turns: u64,
    handed: u64,
    p50_us: f64,
    p99_us: f64,
    per_second: f64,
}

/// Every client in `clients` autocommits `CLIENT_STATEMENTS` CREATEs, the
/// clients released together; the ids start at `*next`.
fn sample(clients: &mut [Client], next: &mut i64) -> Sample {
    let first = *next;
    let commits = clients.len() * CLIENT_STATEMENTS;
    *next += commits as i64;
    let start = Barrier::new(clients.len() + 1);
    let (mut us, fsyncs, idle_turns, handed_turns, wall) = std::thread::scope(|s| {
        let handles: Vec<_> = clients
            .iter_mut()
            .enumerate()
            .map(|(c, client)| {
                let start = &start;
                s.spawn(move || {
                    start.wait();
                    (0..CLIENT_STATEMENTS)
                        .map(|i| {
                            let id = first + (c * CLIENT_STATEMENTS + i) as i64;
                            let params: BTreeMap<String, Value> = [
                                ("id".to_string(), Value::Int(id)),
                                ("client".to_string(), Value::Int(c as i64)),
                            ]
                            .into_iter()
                            .collect();
                            let t = Instant::now();
                            client.query_with(CREATE, params).expect("a CREATE");
                            t.elapsed().as_secs_f64() * 1e6
                        })
                        .collect::<Vec<f64>>()
                })
            })
            .collect();
        let fsyncs = FSYNCS.load(Ordering::Relaxed);
        let turns = TURNS_TAKEN_WITH_A_WORKER_IDLE.load(Ordering::Relaxed);
        let handed_before = handed();
        start.wait();
        let started = Instant::now();
        let us: Vec<f64> = handles
            .into_iter()
            .flat_map(|h| h.join().expect("a client"))
            .collect();
        let wall = started.elapsed();
        (
            us,
            FSYNCS.load(Ordering::Relaxed) - fsyncs,
            TURNS_TAKEN_WITH_A_WORKER_IDLE.load(Ordering::Relaxed) - turns,
            handed() - handed_before,
            wall,
        )
    });
    us.sort_by(|a, b| a.total_cmp(b));
    let p99 = us[(us.len() * 99 / 100).min(us.len() - 1)];
    Sample {
        commits: commits as u64,
        fsyncs,
        idle_turns,
        handed: handed_turns,
        p50_us: us[us.len() / 2],
        p99_us: p99,
        per_second: commits as f64 / wall.as_secs_f64(),
    }
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// `median [low .. high]` to `places` decimals.
fn spread(v: &[f64], places: usize) -> String {
    let (m, lo, hi) = median(v.to_vec());
    format!("{m:.places$} [{lo:.places$} .. {hi:.places$}]")
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_per_turn_scheduler_costs_group_commit() {
    let scratch = Scratch(std::env::temp_dir().join(format!("engram-v12-gc-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&scratch.0);
    let default = ServerConfig::default().workers.max(2);
    let arms = [
        ("one", 1usize, serve(1, &scratch.0.join("one"))),
        ("default", default, serve(default, &scratch.0.join("default"))),
    ];
    // Arm identity, both ways: a second worker answers beside a neighbour's
    // statement, and one worker does not.
    for (name, workers, addr) in &arms {
        assert_eq!(
            answered_beside_a_neighbour(*addr),
            *workers > 1,
            "arm {name} ({workers} worker(s)): a RETURN 1 beside a neighbour's statement"
        );
    }
    // Each arm's clients, per shape, connected once and kept.
    let mut clients: Vec<Vec<Vec<Client>>> = arms
        .iter()
        .map(|(_, _, addr)| {
            SHAPES
                .iter()
                .map(|n| (0..*n).map(|_| connect(*addr)).collect())
                .collect()
        })
        .collect();
    let mut next = [0i64; 2];
    // samples[shape][arm]
    let mut samples: Vec<[Vec<Sample>; 2]> = SHAPES.iter().map(|_| [Vec::new(), Vec::new()]).collect();
    for round in 0..=ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for (shape, n) in SHAPES.iter().enumerate() {
            for arm in order {
                let (name, workers, _) = arms[arm];
                let got = sample(&mut clients[arm][shape], &mut next[arm]);
                // No turn of a one sample found another worker idle: there
                // is none. The default arm was told apart above.
                if arm == 0 {
                    assert_eq!(
                        got.idle_turns, 0,
                        "round {round}, {n} clients, arm {name} (workers {workers}): {} turns found a \
                         worker idle",
                        got.idle_turns
                    );
                }
                assert!(
                    got.fsyncs > 0,
                    "round {round}, {n} clients, arm {name}: {} durable commits cost no fsync at all",
                    got.commits
                );
                // A client sends its next statement only once the fsync
                // covering its last has returned, so an fsync covers at most
                // one commit a client. An fsync from elsewhere in the
                // process only adds to the count.
                assert!(
                    got.commits <= got.fsyncs * *n as u64,
                    "round {round}, {n} clients, arm {name}: {} commits over {} fsyncs is more than {n} an \
                     fsync: commits were acknowledged before they were synced",
                    got.commits,
                    got.fsyncs
                );
                // The first round warms both arms and is dropped.
                if round > 0 {
                    samples[shape][arm].push(got);
                }
            }
        }
    }
    // Every CREATE an arm was sent is there.
    for (arm, (name, _, addr)) in arms.iter().enumerate() {
        let rows = connect(*addr)
            .query("MATCH (e:Event) RETURN count(e)")
            .expect("count the nodes");
        let count = match rows.as_slice() {
            [Value::List(columns)] => columns.first().cloned(),
            _ => None,
        };
        assert_eq!(
            count,
            Some(Value::Int(next[arm])),
            "arm {name}: the nodes made are not the nodes it was sent"
        );
    }
    println!(
        "V12 — group commit after the per-turn scheduler: {CLIENT_STATEMENTS} autocommit CREATEs a \
         client a sample, median of {ROUNDS} [range]; one = workers 1, default = workers {default}:"
    );
    for (shape, n) in SHAPES.iter().enumerate() {
        for (arm, (name, workers, _)) in arms.iter().enumerate() {
            let s = &samples[shape][arm];
            let per_commit: Vec<f64> = s.iter().map(|x| x.fsyncs as f64 / x.commits as f64).collect();
            let covered: Vec<f64> = s.iter().map(|x| x.commits as f64 / x.fsyncs as f64).collect();
            let idle: Vec<f64> = s.iter().map(|x| x.idle_turns as f64).collect();
            let handed: Vec<f64> = s.iter().map(|x| x.handed as f64).collect();
            println!(
                "  {n:>2} clients, {name:<7} (workers {workers}): fsyncs a commit {}, commits an fsync {} \
                 (at most {n}), p50 {} us, p99 {} us, commits a second {}, turns with a worker idle {}, \
                 turns handed to their worker {}",
                spread(&per_commit, 3),
                spread(&covered, 1),
                spread(&s.iter().map(|x| x.p50_us).collect::<Vec<_>>(), 0),
                spread(&s.iter().map(|x| x.p99_us).collect::<Vec<_>>(), 0),
                spread(&s.iter().map(|x| x.per_second).collect::<Vec<_>>(), 0),
                spread(&idle, 0),
                spread(&handed, 0),
            );
        }
        let [one, many] = &samples[shape];
        let ratio = |f: fn(&Sample) -> f64| -> String {
            let r: Vec<f64> = many.iter().zip(one).map(|(m, o)| (f(m) / f(o) - 1.0) * 100.0).collect();
            let (m, lo, hi) = median(r);
            format!("{m:+.1}% [{lo:+.1} .. {hi:+.1}]")
        };
        println!(
            "  {n:>2} clients, default / one - 1, per round: commits an fsync {}, p50 {}, p99 {}, \
             commits a second {}",
            ratio(|x| x.commits as f64 / x.fsyncs as f64),
            ratio(|x| x.p50_us),
            ratio(|x| x.p99_us),
            ratio(|x| x.per_second),
        );
    }
}
