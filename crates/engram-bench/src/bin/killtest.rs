#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `killtest` — what a restart under full load costs, and whether it loses a
//! write: a server given by its path is loaded, driven by sixty clients,
//! killed in the middle of that load, started again over its directory with
//! the same clients knocking from the first second, and measured until its
//! caches are warm; then the same with a clean stop.
//!
//! ```text
//! killtest --server PATH --dir DIR [--ends kill,stop] [--scale F] [--seed S]
//!          [--clients N] [--rate N] [--warm-minutes M] [--after-minutes M]
//!          [--memory-mb N] [--cache-mb N] [--large-filters N]
//!          [--server-arg X]...
//! ```
//!
//! Built for the server's target, whose allocator it shares:
//!
//! ```text
//! cargo build --release --target x86_64-unknown-linux-musl -p engram-bench --bin killtest
//! ```
//!
//! It reaches the server over Bolt and its metrics page alone, and links
//! nothing of its store: ANY server binary may be given, an earlier version's
//! too, and the store it is measured over is one it wrote itself. Linux only:
//! it reads `/proc` and stops the server with a signal.
//!
//! # The store
//!
//! `DIR` must be empty or absent; nothing is ever removed from it. The server
//! keeps its paged store in `DIR/store`, encrypted at rest as a fresh
//! directory is by default, and its output in `DIR/server-<n>.log`. Made-up
//! data, a function of `--scale` alone but for the wide text (`--seed`):
//!
//! - 60 labels `K00` to `K59` of 1,000 to 1,000,000 nodes, most of them small
//!   and a few large, 3.8 million in all at `--scale 1`;
//! - on each node `k`, its number in its label; `f`, `k % 100`; `p`, `k / 10`;
//!   `u`, `'u' + k`; `v`, a number unique in the label, which writes move; and
//!   40 bytes of text. The nodes of `K40` to `K44` carry 8 to 40 KB of text
//!   more;
//! - 150 declared range indexes: `k` and `p` on every label, `v` on every
//!   second. `u` is declared on none;
//! - a relationship from each node of a label of at most 200,000 to another
//!   of it.
//!
//! The server is then asked for a checkpoint and left alone until it has
//! written a file for each declared index, or five minutes, as one at rest.
//!
//! # The load
//!
//! `--clients` (60) connections send `--rate` (400) statements a second
//! between them, each client one at a time: 40% reads by `k`, 5% of a node's
//! relationship, 10% seeks of `v`, 6% of the undeclared `u`, 4% filters over a
//! whole label, and 35% writes. Of those one in twenty makes a node, and one
//! in twenty makes three, of three labels, and a relationship between two of
//! them, in one statement; the rest set two properties of a node. A write goes
//! to a label with a weight of its size to the power 0.7, a read to any label
//! alike. A client gives a statement up after 30 s, as a driver's does,
//! closes its connection and opens another.
//!
//! `--large-filters N` (1) sends the statements over a whole one of the three
//! largest labels N times as often, 10 being 2% of all. They read longest, so
//! what the store does beside them, a seal of its tail or a compaction, lands
//! inside one. One in four of those added is a write: it sets a property of
//! every node its client wrote there, and says how many.
//!
//! # Every answer is checked
//!
//! A node is written by one client alone, and read by it alone, which knows
//! what it wrote: a value acknowledged and not there, or older than the one
//! acknowledged, is a LOST WRITE; any other difference is a WRONG ANSWER. A
//! write whose answer never came, the server killed or its client's 30 s
//! passed, may or may not be there: either is right, and the node is not
//! written again until a read, or the next server, has said which.
//!
//! It is there whole or not at all: a statement of three nodes and a
//! relationship of which a part is there, or a node with one of the two
//! properties a write sets, is HALF A WRITE. In the last second before each
//! end every client sends such statements one behind another, so that many are
//! unanswered as it comes; the next server is asked for each client's last one
//! first of all, and the table says how many went unanswered, and how many of
//! them were there. After each
//! round the clients pause, and every node ever written and the count of every
//! label is compared with what the clients know. A write by a filter must have
//! changed as many nodes as its client knows it wrote.
//!
//! Each such line says when, in seconds since the load began and as the
//! server's log writes the time (`t=`). All are counted from the first
//! statement of the load to the end of the last comparison: each round has
//! those before its end, since the round before it, and those after, and any
//! fails it. So does a statement refused for want of memory by a server that
//! had opened; one a server refuses as it stops is not counted.
//!
//! # What it says
//!
//! One table, a column for each end, then the rules, each `PASS` or `FAIL`.
//! The exit status is 0 when every rule passed, 1 when one did not, and 2 for
//! a run that could not be made. A round is the end, the start and
//! `--after-minutes` (12) of load, after `--warm-minutes` (20) of it: more
//! than ten, since a server writes no index file beside its writes in the
//! first ten minutes after a start.
//!
//! A figure is `-` where the server exports no such metric, as an earlier
//! version does not; a rule about it is then `n/a` and fails nothing.

// The allocator the server runs on; musl's own is one arena, which sixty
// client threads would wait for. As in the other harnesses.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use engram_bolt::client::{Client, Logon, failure_code};
use engram_cypher::Value;

/// The labels, and the declared indexes over them.
const LABELS: usize = 60;
/// The labels whose nodes carry wide text.
const WIDE: std::ops::RangeInclusive<usize> = 40..=44;
/// The most nodes of a label that has relationships.
const HOPS_UP_TO: i64 = 200_000;
/// A client gives a statement up after this long.
const GIVEN_UP: Duration = Duration::from_secs(30);
/// The numbers of the nodes the load makes start here.
const MADE_FROM: i64 = 1 << 40;

// The pass figures.
const LISTENING_WITHIN_S: f64 = 90.0;
const NONE_OVER_MS: f64 = 10_000.0;
const NONE_OVER_FROM_THE_THIRD_MINUTE_MS: f64 = 5_000.0;
const ADOPTED_AT_LEAST: f64 = 0.9;

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(why) => {
            eprintln!("killtest: {why}");
            ExitCode::from(2)
        }
    }
}

// ── The command line ────────────────────────────────────────────────────────

struct Opts {
    server: PathBuf,
    dir: PathBuf,
    ends: Vec<End>,
    scale: f64,
    seed: u64,
    clients: usize,
    rate: f64,
    warm: Duration,
    after: Duration,
    memory_mb: u64,
    cache_mb: u64,
    large_filters: f64,
    server_args: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum End {
    Kill,
    Stop,
}

fn opts() -> Result<Opts, String> {
    let mut o = Opts {
        server: PathBuf::new(),
        dir: PathBuf::new(),
        ends: vec![End::Kill, End::Stop],
        scale: 1.0,
        seed: 1,
        clients: 60,
        rate: 400.0,
        warm: Duration::from_secs(20 * 60),
        after: Duration::from_secs(12 * 60),
        memory_mb: 4096,
        cache_mb: 0,
        large_filters: 1.0,
        server_args: Vec::new(),
    };
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let v = args.next().ok_or_else(|| format!("{flag} takes a value"))?;
        let number = |v: &str| v.parse::<f64>().ok().filter(|n| *n > 0.0).ok_or_else(|| format!("{flag} takes a number above 0"));
        let minutes = |v: &str| number(v).map(|m| Duration::from_secs_f64(m * 60.0));
        match flag.as_str() {
            "--server" => o.server = PathBuf::from(&v),
            "--dir" => o.dir = PathBuf::from(&v),
            "--ends" => {
                o.ends = v
                    .split(',')
                    .map(|e| match e {
                        "kill" => Ok(End::Kill),
                        "stop" => Ok(End::Stop),
                        other => Err(format!("--ends names {other:?}: kill or stop")),
                    })
                    .collect::<Result<_, _>>()?;
            }
            "--scale" => o.scale = number(&v)?,
            "--seed" => o.seed = v.parse().map_err(|_| "--seed takes a whole number".to_string())?,
            "--clients" => o.clients = number(&v)? as usize,
            "--rate" => o.rate = number(&v)?,
            "--warm-minutes" => o.warm = minutes(&v)?,
            "--after-minutes" => o.after = minutes(&v)?,
            "--memory-mb" => o.memory_mb = number(&v)? as u64,
            "--cache-mb" => o.cache_mb = number(&v)? as u64,
            "--large-filters" => o.large_filters = number(&v)?,
            "--server-arg" => o.server_args.push(v),
            _ => return Err(format!("unknown option {flag:?}")),
        }
    }
    if o.server.as_os_str().is_empty() || o.dir.as_os_str().is_empty() {
        return Err("--server PATH and --dir DIR are required".into());
    }
    // Each node of the smallest label is one client's.
    if !(1..=100).contains(&o.clients) {
        return Err("--clients takes 1 to 100".into());
    }
    if !(1.0..=100.0).contains(&o.large_filters) {
        return Err("--large-filters takes 1 to 100".into());
    }
    if o.cache_mb == 0 {
        o.cache_mb = (o.memory_mb / 3).max(64);
    }
    Ok(o)
}

// ── The data ────────────────────────────────────────────────────────────────

/// SplitMix64, seeded.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// The nodes each label is loaded with.
fn sizes(scale: f64) -> Vec<i64> {
    (0..LABELS)
        .map(|i| {
            let at = i as f64 / (LABELS - 1) as f64;
            ((1000.0 * 1000f64.powf(at.powi(3)) * scale).round() as i64).max(100)
        })
        .collect()
}

fn name(label: usize) -> String {
    format!("K{label:02}")
}

/// Every second label's `v` is indexed.
fn v_indexed(label: usize) -> bool {
    label.is_multiple_of(2)
}

fn declarations() -> Vec<String> {
    let mut out = Vec::new();
    for l in 0..LABELS {
        let of = |p: &str| format!("CREATE INDEX kt_{}_{p} FOR (n:{}) ON (n.{p})", name(l).to_lowercase(), name(l));
        out.push(of("k"));
        out.push(of("p"));
        if v_indexed(l) {
            out.push(of("v"));
        }
    }
    out
}

/// The `v` a loaded node carries until it is written.
fn loaded_v(k: i64) -> i64 {
    -1 - k
}

fn wide_text(rng: &mut Rng) -> String {
    const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz 23456";
    let n = 8_192 + rng.below(32_768) as usize;
    let mut out = String::with_capacity(n);
    while out.len() < n {
        let x = rng.next();
        for i in 0..12 {
            out.push(char::from(LETTERS[((x >> (i * 5)) & 31) as usize]));
        }
    }
    out
}

fn params<const N: usize>(kv: [(&str, Value); N]) -> BTreeMap<String, Value> {
    kv.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

// ── The server ──────────────────────────────────────────────────────────────

struct Server {
    child: Child,
    log: PathBuf,
}

struct Place {
    bolt: SocketAddr,
    metrics: SocketAddr,
    starts: usize,
}

fn free_port() -> Result<SocketAddr, String> {
    TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map_err(|e| format!("no free port: {e}"))
}

fn start(o: &Opts, place: &mut Place) -> Result<Server, String> {
    place.starts += 1;
    let log = o.dir.join(format!("server-{}.log", place.starts));
    let out = std::fs::File::create(&log).map_err(|e| format!("{}: {e}", log.display()))?;
    let err = out.try_clone().map_err(|e| format!("{}: {e}", log.display()))?;
    let child = Command::new(&o.server)
        .arg(place.bolt.to_string())
        .arg("--paged-dir")
        .arg(o.dir.join("store"))
        .arg("--config")
        .arg(o.dir.join("killtest.toml"))
        .args(["--metrics-addr", &place.metrics.to_string()])
        .args(["--memory-max-mb", &o.memory_mb.to_string()])
        .args(["--paged-cache-mb", &o.cache_mb.to_string()])
        .args(&o.server_args)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err)
        .spawn()
        .map_err(|e| format!("{}: {e}", o.server.display()))?;
    Ok(Server { child, log })
}

impl Server {
    fn alive(&mut self) -> Result<(), String> {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(s)) => Err(format!("the server ended by itself ({s}): see {}", self.log.display())),
            Err(e) => Err(format!("the server cannot be asked for: {e}")),
        }
    }

    /// End it, and how long it took to be gone.
    fn end(&mut self, how: End) -> Result<Duration, String> {
        let t = Instant::now();
        match how {
            // SIGKILL.
            End::Kill => self.child.kill().map_err(|e| format!("the kill: {e}"))?,
            End::Stop => {
                let sent = Command::new("sh")
                    .arg("-c")
                    .arg(format!("kill -TERM {}", self.child.id()))
                    .status()
                    .map_err(|e| format!("the stop's signal: {e}"))?;
                if !sent.success() {
                    return Err(format!("the stop's signal was not sent ({sent})"));
                }
            }
        }
        self.child.wait().map_err(|e| format!("waiting for the server's end: {e}"))?;
        Ok(t.elapsed())
    }

    /// Its resident memory now, and its highest, in MB.
    fn rss(&self) -> (u64, u64) {
        let text = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).unwrap_or_default();
        let of = |what: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(what))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|n| n.parse::<u64>().ok())
                .map_or(0, |kb| kb / 1024)
        };
        (of("VmRSS:"), of("VmHWM:"))
    }
}

impl Drop for Server {
    /// Never left behind by a run that failed: this process's own child.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The server's metrics by name, those with labels left out; empty where the
/// page does not answer.
fn metrics(at: SocketAddr) -> BTreeMap<String, f64> {
    let read = || -> std::io::Result<String> {
        let mut s = TcpStream::connect_timeout(&at, Duration::from_secs(2))?;
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut body = String::new();
        s.read_to_string(&mut body)?;
        Ok(body)
    };
    read()
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("engram_"))
        .filter_map(|l| {
            let (name, v) = l.rsplit_once(' ')?;
            (!name.contains('{')).then_some((name.to_string(), v.parse().ok()?))
        })
        .collect()
}

/// A session, its reads bounded by `patience`.
fn connect(at: SocketAddr, patience: Duration) -> std::io::Result<Client> {
    let s = TcpStream::connect_timeout(&at, Duration::from_secs(5))?;
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(patience))?;
    s.set_write_timeout(Some(patience))?;
    Client::over(s, Logon::None)
}

/// Wait until the server answers a logon, a `wait` at most.
fn wait_for(at: SocketAddr, server: &mut Server, wait: Duration) -> Result<Client, String> {
    let t = Instant::now();
    loop {
        // A listener bound before the boot is done lets a connection in and
        // answers it once it is: the logon's answer is the first moment a
        // client is served.
        match connect(at, Duration::from_secs(5)) {
            Ok(mut c) => {
                c.query("RETURN 1").map_err(|e| format!("the first statement: {e}"))?;
                return Ok(c);
            }
            Err(_) if t.elapsed() < wait => {
                server.alive()?;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("no answer within {} s: {e}", wait.as_secs())),
        }
    }
}

// ── The load of the store ───────────────────────────────────────────────────

/// A statement and the values it is bound with.
type Bound = (String, BTreeMap<String, Value>);

/// Run the statement `made` makes of each of `jobs`, over `threads`
/// connections, each tried again where the server says to. Made as it is
/// sent: the wide text would be held whole here otherwise.
fn fill<J: Sync>(
    at: SocketAddr,
    what: &str,
    jobs: &[J],
    threads: usize,
    made: &(dyn Fn(&J) -> Bound + Sync),
) -> Result<(), String> {
    let next = AtomicUsize::new(0);
    let failed: Mutex<Option<String>> = Mutex::new(None);
    let t = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let work = || -> Result<(), String> {
                    let mut c = connect(at, Duration::from_secs(600)).map_err(|e| e.to_string())?;
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(job) = jobs.get(i) else { return Ok(()) };
                        if lock(&failed).is_some() {
                            return Ok(());
                        }
                        let (text, bound) = made(job);
                        let mut tries = 0u64;
                        while let Err(e) = c.query_with(&text, bound.clone()) {
                            tries += 1;
                            let again = failure_code(&e).is_some_and(|c| c.contains("TransientError"));
                            if !again || tries > 50 {
                                return Err(format!("`{text}`: {e}"));
                            }
                            std::thread::sleep(Duration::from_millis(20 * tries));
                        }
                    }
                };
                if let Err(e) = work() {
                    let mut first = lock(&failed);
                    if first.is_none() {
                        *first = Some(e);
                    }
                }
            });
        }
    });
    let failed = lock(&failed).take();
    match failed {
        Some(e) => Err(format!("{what}: {e}")),
        None => {
            println!("killtest: {what}: {} statements in {:.0} s", jobs.len(), t.elapsed().as_secs_f64());
            Ok(())
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn load(o: &Opts, at: SocketAddr, sizes: &[i64], c: &mut Client) -> Result<(), String> {
    // A label, and the first and last of its nodes a statement makes.
    let parts = |of: &dyn Fn(usize) -> bool, each: i64| -> Vec<(usize, i64, i64)> {
        sizes
            .iter()
            .enumerate()
            .filter(|(l, _)| of(*l))
            .flat_map(|(l, &n)| (0..n).step_by(each as usize).map(move |from| (l, from, (from + each).min(n) - 1)))
            .collect()
    };
    let nodes = |l: usize, from: &str, more: &str| {
        format!(
            "{from} CREATE (:{} {{k: i, v: -1 - i, f: i % 100, p: i / 10, u: 'u' + toString(i), \
             t: 'some text of a node, forty bytes or so ' + toString(i){more}}})",
            name(l)
        )
    };
    fill(at, "the nodes", &parts(&|l| !WIDE.contains(&l), 5_000), 8, &|&(l, from, to)| {
        (nodes(l, &format!("UNWIND range({from}, {to}) AS i"), ""), BTreeMap::new())
    })?;
    fill(at, "the wide nodes", &parts(&|l| WIDE.contains(&l), 50), 4, &|&(l, from, to)| {
        let mut rng = Rng(o.seed ^ ((l as u64) << 32) ^ from as u64);
        let rows: Vec<Value> = (from..=to)
            .map(|i| Value::Map(params([("i", Value::Int(i)), ("wide", Value::Str(wide_text(&mut rng)))])))
            .collect();
        (nodes(l, "UNWIND $rows AS r WITH r.i AS i, r.wide AS wide", ", wide: wide"), params([("rows", Value::List(rows.into()))]))
    })?;
    fill(at, "the index declarations", &declarations(), 1, &|d| (d.clone(), BTreeMap::new()))?;
    fill(at, "the relationships", &parts(&|l| sizes[l] <= HOPS_UP_TO, 2_000), 4, &|&(l, from, to)| {
        let text = format!(
            "UNWIND range({from}, {to}) AS i MATCH (a:{0} {{k: i}}) MATCH (b:{0} {{k: (i * 7 + 1) % {1}}}) \
             CREATE (a)-[:NEXT]->(b)",
            name(l),
            sizes[l]
        );
        (text, BTreeMap::new())
    })?;
    for (l, &n) in sizes.iter().enumerate() {
        let held = one_int(&c.query(&format!("MATCH (n:{}) RETURN count(n)", name(l))).map_err(|e| e.to_string())?);
        if held != Some(n) {
            return Err(format!("the load left {held:?} nodes of {} and not {n}", name(l)));
        }
    }
    let t = Instant::now();
    c.query("CALL engram.checkpoint()").map_err(|e| format!("the checkpoint: {e}"))?;
    println!("killtest: the checkpoint in {:.0} s", t.elapsed().as_secs_f64());
    Ok(())
}

fn index_files(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("store")).map_or(0, |rd| {
        rd.flatten()
            .filter(|e| {
                let n = e.file_name();
                let n = n.to_string_lossy();
                n.starts_with("idx-") && n.ends_with(".idx")
            })
            .count()
    })
}

fn bytes_under(p: &Path) -> u64 {
    std::fs::read_dir(p).map_or(0, |rd| {
        rd.flatten()
            .map(|e| match e.metadata() {
                Ok(m) if m.is_dir() => bytes_under(&e.path()),
                Ok(m) => m.len(),
                Err(_) => 0,
            })
            .sum()
    })
}

fn one_int(rows: &[Value]) -> Option<i64> {
    match rows {
        [Value::List(cols)] => match cols.first() {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

/// The rows' columns as integers, a null as `None`.
fn ints(rows: &[Value]) -> Vec<Vec<Option<i64>>> {
    rows.iter()
        .map(|r| match r {
            Value::List(cols) => cols
                .iter()
                .map(|c| match c {
                    Value::Int(n) => Some(*n),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

// ── What a client knows ─────────────────────────────────────────────────────

/// One node this client wrote.
#[derive(Clone, Copy, Debug)]
struct Known {
    /// The `v` the server acknowledged last; `None` for a node whose making
    /// it has not.
    acked: Option<i64>,
    /// The `v` it held before, which no seek may find it by.
    before: Option<i64>,
    /// A `v` sent whose answer never came, and to which server.
    maybe: Option<(i64, usize)>,
}

type Nodes = BTreeMap<(usize, i64), Known>;

/// Compare the `v` a read by server `life` found (`None`: no such node) with
/// what is known, and settle what it settles: `Some(why)` where it is wrong.
fn check(known: &mut Known, found: Option<i64>, life: usize) -> Option<String> {
    if let Some((v, sent_to)) = known.maybe {
        if found == Some(v) {
            // It took effect after all.
            *known = Known { acked: Some(v), before: known.acked, maybe: None };
            return None;
        }
        if sent_to != life && found == known.acked {
            // The server it was sent to is gone, and it with it.
            known.maybe = None;
        }
    }
    if found == known.acked {
        return None;
    }
    let lost = match (known.acked, found) {
        (Some(_), None) => true,
        (Some(acked), Some(found)) => found < acked,
        (None, _) => false,
    };
    let what = if lost { LOST } else { WRONG };
    Some(format!("{what}: {known:?} and found {found:?}"))
}

/// Whether the node `k` carries its client's mark, as every write leaves it;
/// `None` where only a write whose answer never came would have.
fn marked(k: i64, known: &Known) -> Option<bool> {
    let written = known.acked.is_some_and(|v| k >= MADE_FROM || v != loaded_v(k));
    match (written, known.maybe) {
        (true, _) => Some(true),
        (false, None) => Some(false),
        (false, Some(_)) => None,
    }
}

const LOST: &str = "LOST WRITE";
const WRONG: &str = "WRONG ANSWER";
const HALF: &str = "HALF A WRITE";

/// Three nodes and a relationship from the first to the second, made by one
/// statement, each of its own label and with the same `k` and `v`.
#[derive(Clone, Copy, Debug)]
struct Three {
    labels: [usize; 3],
    k: i64,
    v: i64,
    /// Whether the server said it was made.
    heard: bool,
    /// The server it was sent to.
    life: usize,
    /// Whether a later server has been asked for it.
    asked: bool,
}

/// How much of a [`Three`] is there, by the `v` found of each node and of the
/// relationship: all of it, none, or a part.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum There {
    Whole,
    Absent,
    Half,
}

fn there(v: i64, found: &[Option<i64>; 4]) -> There {
    if found.iter().all(|f| *f == Some(v)) {
        There::Whole
    } else if found.iter().all(Option::is_none) {
        There::Absent
    } else {
        There::Half
    }
}

// ── The clients ─────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
enum Kind {
    ByKey,
    Hop,
    ByV,
    Undeclared,
    Filter,
    Write,
    Three,
    SetByFilter,
}

impl Kind {
    const ALL: [Kind; 8] = [
        Kind::ByKey,
        Kind::Hop,
        Kind::ByV,
        Kind::Undeclared,
        Kind::Filter,
        Kind::Write,
        Kind::Three,
        Kind::SetByFilter,
    ];

    fn says(self) -> &'static str {
        match self {
            Kind::ByKey => "read by key",
            Kind::Hop => "one relationship",
            Kind::ByV => "seek of a written value",
            Kind::Undeclared => "seek by an undeclared key",
            Kind::Filter => "filter over a label",
            Kind::Write => "write",
            Kind::Three => "write of three nodes",
            Kind::SetByFilter => "write by a filter",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Came {
    Answered,
    Refused,
    /// Its client's 30 s passed.
    GivenUp,
    /// The connection went: the server's end.
    Cut,
}

struct Done {
    at: Instant,
    ms: f64,
    kind: Kind,
    came: Came,
    life: usize,
}

struct Shared<'a> {
    at: SocketAddr,
    sizes: &'a [i64],
    /// The writes' weights, summed.
    weights: Vec<f64>,
    clients: usize,
    seed: u64,
    each: Duration,
    /// How much of all are the statements `--large-filters` adds.
    large: f64,
    /// When the load began.
    begun: Instant,
    /// The server listens, and is not being ended.
    open: AtomicBool,
    /// Which start of the server this is.
    life: AtomicUsize,
    /// Every client sends writes of three nodes one behind another: the
    /// second before an end.
    burst: AtomicBool,
    pause: AtomicBool,
    paused: AtomicUsize,
    stop: AtomicBool,
    nodes: Vec<Mutex<Nodes>>,
    threes: Vec<Mutex<Vec<Three>>>,
    done: Mutex<Vec<Done>>,
    refused: Mutex<BTreeMap<String, u64>>,
    wrong: Mutex<Vec<String>>,
    wrongs: AtomicU64,
    lost: AtomicU64,
    halves: AtomicU64,
    /// Statements refused for want of memory by a server that had opened.
    no_room: AtomicU64,
}

/// What fails a run wherever it is seen, counted.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Faults {
    lost: u64,
    wrong: u64,
    halves: u64,
    no_room: u64,
}

impl Faults {
    /// Those since `from`, which becomes these: none is left out between two
    /// calls, nor before the first.
    fn since(self, from: &mut Faults) -> Faults {
        let of = std::mem::replace(from, self);
        Faults {
            lost: self.lost - of.lost,
            wrong: self.wrong - of.wrong,
            halves: self.halves - of.halves,
            no_room: self.no_room - of.no_room,
        }
    }
}

/// How much of all statements `--large-filters` `n` adds: a whole label is read
/// by 4 in 100 of them, one of the three largest by 3 in 60 of those.
fn large_share(n: f64) -> f64 {
    0.04 * 3.0 / LABELS as f64 * (n - 1.0)
}

impl Shared<'_> {
    fn faults(&self) -> Faults {
        Faults {
            lost: self.lost.load(Ordering::Relaxed),
            wrong: self.wrongs.load(Ordering::Relaxed),
            halves: self.halves.load(Ordering::Relaxed),
            no_room: self.no_room.load(Ordering::Relaxed),
        }
    }

    fn note_wrong(&self, why: String) {
        let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
        let why = format!("{why}, {:.1} s into the load, t={unix}", self.begun.elapsed().as_secs_f64());
        let count = if why.starts_with(LOST) {
            &self.lost
        } else if why.starts_with(HALF) {
            &self.halves
        } else {
            &self.wrongs
        };
        count.fetch_add(1, Ordering::Relaxed);
        let mut all = lock(&self.wrong);
        if all.len() < 50 {
            eprintln!("killtest: {why}");
            all.push(why);
        }
    }
}

/// One client, from its first connection to the run's end.
fn client(sh: &Shared<'_>, me: usize) {
    let mut rng = Rng(sh.seed.wrapping_mul(1_000_003) ^ (me as u64 + 1));
    let mut session: Option<Client> = None;
    let mut writes = 0i64;
    let mut made = 0i64;
    let mut due = Instant::now() + sh.each.mul_f64(rng.unit());
    while !sh.stop.load(Ordering::Acquire) {
        if sh.pause.load(Ordering::Acquire) {
            sh.paused.fetch_add(1, Ordering::AcqRel);
            while sh.pause.load(Ordering::Acquire) && !sh.stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(20));
            }
            sh.paused.fetch_sub(1, Ordering::AcqRel);
            due = Instant::now() + sh.each.mul_f64(rng.unit());
            continue;
        }
        let Some(c) = session.as_mut() else {
            match connect(sh.at, GIVEN_UP) {
                Ok(c) => session = Some(c),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
            continue;
        };
        let now = Instant::now();
        let burst = sh.burst.load(Ordering::Acquire);
        let open = sh.open.load(Ordering::Acquire);
        if due > now && !burst {
            std::thread::sleep((due - now).min(Duration::from_millis(200)));
            continue;
        }
        // A client behind its time sends its next at once, and is not owed
        // the ones it missed.
        due = (due + sh.each).max(now);
        let life = sh.life.load(Ordering::Acquire);
        let mut nodes = lock(&sh.nodes[me]);
        let mut threes = lock(&sh.threes[me]);
        let mut turn = Turn { sh, me, life, rng: &mut rng, nodes: &mut nodes, threes: &mut threes, c };
        let (kind, at, outcome) = turn.take(burst, &mut writes, &mut made);
        drop((nodes, threes));
        let took = at.elapsed();
        let came = match &outcome {
            Ok(()) => Came::Answered,
            Err(e) => match failure_code(e) {
                Some(code) => {
                    *lock(&sh.refused).entry(format!("{} on a {}", code, kind.says())).or_default() += 1;
                    if open && code.contains("OutOfMemory") {
                        sh.no_room.fetch_add(1, Ordering::Relaxed);
                    }
                    Came::Refused
                }
                None if took + Duration::from_millis(500) >= GIVEN_UP => Came::GivenUp,
                None => Came::Cut,
            },
        };
        if matches!(came, Came::GivenUp | Came::Cut) {
            session = None;
        } else if burst && came == Came::Refused {
            // A server that stops refuses at once: not asked in a tight loop.
            std::thread::sleep(Duration::from_millis(10));
        }
        lock(&sh.done).push(Done { at, ms: took.as_secs_f64() * 1e3, kind, came, life });
    }
}

struct Turn<'a, 'b> {
    sh: &'a Shared<'b>,
    me: usize,
    life: usize,
    rng: &'a mut Rng,
    nodes: &'a mut Nodes,
    threes: &'a mut Vec<Three>,
    c: &'a mut Client,
}

impl Turn<'_, '_> {
    /// Send one statement and check its answer: its kind, when it was sent,
    /// and how it came back.
    fn take(&mut self, burst: bool, writes: &mut i64, made: &mut i64) -> (Kind, Instant, std::io::Result<()>) {
        // The last write of three nodes the server before this one never
        // answered is asked for before anything else.
        if let Some(last) = self.threes.last().copied().filter(|t| !t.heard && !t.asked && t.life != self.life) {
            let at = Instant::now();
            return (Kind::Hop, at, self.whole(last));
        }
        // One added by `--large-filters`, over one of the three largest.
        let large = (!burst && self.sh.large > 0.0 && self.rng.unit() < self.sh.large)
            .then(|| LABELS - 1 - self.rng.below(3) as usize);
        let kind = match self.rng.below(100) {
            _ if burst => Kind::Three,
            of if large.is_some() => {
                if of < 25 {
                    Kind::SetByFilter
                } else {
                    Kind::Filter
                }
            }
            0..=39 => Kind::ByKey,
            40..=44 => Kind::Hop,
            45..=54 => Kind::ByV,
            55..=60 => Kind::Undeclared,
            61..=64 => Kind::Filter,
            _ => match self.rng.below(20) {
                0 => Kind::Three,
                _ => Kind::Write,
            },
        };
        let at = Instant::now();
        let outcome = match kind {
            Kind::ByKey => self.by_key("k"),
            Kind::Undeclared => self.by_key("u"),
            Kind::Hop => self.hop(),
            Kind::ByV => self.by_v(),
            Kind::Filter => self.filter(large),
            Kind::SetByFilter => self.set_by_filter(large.unwrap_or(LABELS - 1)),
            Kind::Write => {
                *writes += 1;
                // Unique to the client and the write, and above every one
                // before it.
                let v = *writes * self.sh.clients as i64 + self.me as i64;
                if self.rng.below(19) == 0 {
                    *made += 1;
                    self.make(v, *made)
                } else {
                    self.write(v)
                }
            }
            Kind::Three => {
                *writes += 1;
                *made += 1;
                self.make_three(*writes * self.sh.clients as i64 + self.me as i64, *made)
            }
        };
        (kind, at, outcome)
    }

    fn ask(&mut self, text: &str, bound: BTreeMap<String, Value>) -> std::io::Result<Vec<Value>> {
        self.c.query_with(text, bound)
    }

    /// One of `label`'s loaded nodes that is this client's.
    fn mine(&mut self, label: usize) -> i64 {
        let (n, step) = (self.sh.sizes[label], self.sh.clients as i64);
        let first = self.me as i64 % n;
        first + self.rng.below(((n - 1 - first) / step + 1) as u64) as i64 * step
    }

    /// One of the nodes this client wrote, where it wrote any that `like`
    /// takes: from a random place on, the first, whether one of the load's
    /// or one it made.
    fn written(&mut self, like: impl Fn(&(usize, i64), &Known) -> bool) -> Option<((usize, i64), Known)> {
        let label = self.rng.below(LABELS as u64) as usize;
        let k = match self.rng.below(4) {
            0 => MADE_FROM,
            _ => self.rng.below(self.sh.sizes[label] as u64) as i64,
        };
        let from = (label, k);
        self.nodes.range(from..).chain(self.nodes.range(..from)).find(|(key, known)| like(key, known)).map(|(k, v)| (*k, *v))
    }

    /// A node to read: one written before, half the time.
    fn pick(&mut self) -> (usize, i64) {
        if self.rng.below(2) == 0 {
            if let Some((key, _)) = self.written(|_, _| true) {
                return key;
            }
        }
        let label = self.rng.below(LABELS as u64) as usize;
        (label, self.mine(label))
    }

    fn see(&mut self, key: (usize, i64), found: Option<i64>, how: &str) {
        let wrong = match self.nodes.get_mut(&key) {
            Some(known) => check(known, found, self.life),
            None if found == Some(loaded_v(key.1)) => None,
            None => Some(format!("{WRONG}: a node never written has {found:?}")),
        };
        if let Some(why) = wrong {
            self.sh.note_wrong(format!("{why}, {} {} {how}, start {}", name(key.0), key.1, self.life));
        }
    }

    /// A read by `k`, or by the undeclared `u`.
    fn by_key(&mut self, prop: &str) -> std::io::Result<()> {
        let key = self.pick();
        let value = if prop == "k" { Value::Int(key.1) } else { Value::Str(format!("u{}", key.1)) };
        let text = format!("MATCH (n:{} {{{prop}: $x}}) RETURN n.k, n.v", name(key.0));
        let rows = ints(&self.ask(&text, params([("x", value)]))?);
        let found = match rows.as_slice() {
            [] => None,
            [row] if row.first() == Some(&Some(key.1)) => row.get(1).copied().flatten(),
            _ => {
                self.sh.note_wrong(format!("{WRONG}: {} {} by {prop} answered {rows:?}", name(key.0), key.1));
                return Ok(());
            }
        };
        self.see(key, found, &format!("by {prop}"));
        Ok(())
    }

    /// Whether a write of three nodes is there whole or not at all, all of it
    /// read by one statement.
    fn whole(&mut self, three: Three) -> std::io::Result<()> {
        let [a, b, c] = three.labels.map(name);
        let text = format!(
            "OPTIONAL MATCH (a:{a} {{k: $k}}) OPTIONAL MATCH (b:{b} {{k: $k}}) OPTIONAL MATCH (c:{c} {{k: $k}}) \
             OPTIONAL MATCH (a)-[r:MADE]->(b) RETURN a.v, b.v, c.v, r.v"
        );
        let rows = ints(&self.ask(&text, params([("k", Value::Int(three.k))]))?);
        let found: Option<[Option<i64>; 4]> = match rows.as_slice() {
            [row] => row.as_slice().try_into().ok(),
            _ => None,
        };
        let wrong = match found.map(|f| there(three.v, &f)) {
            None => Some(WRONG),
            Some(There::Half) => Some(HALF),
            Some(There::Absent) if three.heard => Some(LOST),
            Some(_) => None,
        };
        if let Some(what) = wrong {
            self.sh.note_wrong(format!("{what}: {three:?} answered {rows:?}, start {}", self.life));
        }
        if let Some(t) = self.threes.iter_mut().rev().find(|t| t.k == three.k) {
            t.asked = true;
        }
        Ok(())
    }

    fn hop(&mut self) -> std::io::Result<()> {
        // One in three is a write of three nodes, where the server it was sent
        // to answered it or is gone: one it may commit yet can be read half.
        if self.rng.below(3) == 0 && !self.threes.is_empty() {
            let three = self.threes[self.rng.below(self.threes.len() as u64) as usize];
            if three.heard || three.life != self.life {
                return self.whole(three);
            }
        }
        let linked = self.sh.sizes.iter().filter(|n| **n <= HOPS_UP_TO).count();
        let label = self.rng.below(linked as u64) as usize;
        let k = self.mine(label);
        let text = format!("MATCH (n:{} {{k: $k}})-[:NEXT]->(m) RETURN m.k", name(label));
        let rows = ints(&self.ask(&text, params([("k", Value::Int(k))]))?);
        let to = (k * 7 + 1) % self.sh.sizes[label];
        if rows != vec![vec![Some(to)]] {
            self.sh.note_wrong(format!("{WRONG}: {} {k} leads to {rows:?} and not {to}", name(label)));
        }
        Ok(())
    }

    /// A seek of a value a write left, which finds its node alone, or of the
    /// one it replaced, which finds none.
    fn by_v(&mut self) -> std::io::Result<()> {
        let old = self.rng.below(3) == 0;
        let settled = |known: &Known| known.maybe.is_none() && known.acked.is_some();
        let picked = self.written(|(l, _), known| v_indexed(*l) && settled(known) && (!old || known.before.is_some()));
        let ((label, k), v, expect) = match picked {
            Some((key, known)) if old => (key, known.before.unwrap_or(0), Vec::new()),
            Some((key, known)) => (key, known.acked.unwrap_or(0), vec![vec![Some(key.1)]]),
            None => {
                let label = self.rng.below(LABELS as u64 / 2) as usize * 2;
                let k = self.mine(label);
                if self.nodes.contains_key(&(label, k)) {
                    return self.by_key("k");
                }
                ((label, k), loaded_v(k), vec![vec![Some(k)]])
            }
        };
        let text = format!("MATCH (n:{} {{v: $v}}) RETURN n.k", name(label));
        let rows = ints(&self.ask(&text, params([("v", Value::Int(v))]))?);
        if rows != expect {
            let what = if rows.is_empty() && !old { LOST } else { WRONG };
            self.sh.note_wrong(format!("{what}: {} {k} sought by v {v} answered {rows:?}, start {}", name(label), self.life));
        }
        Ok(())
    }

    /// A write to every node of `label` this client wrote, found by its mark,
    /// which no index is declared on: it changes them all.
    fn set_by_filter(&mut self, label: usize) -> std::io::Result<()> {
        let of = self.nodes.range((label, i64::MIN)..=(label, i64::MAX)).map(|((_, k), known)| marked(*k, known));
        let (mut sure, mut may) = (0i64, 0i64);
        for is in of {
            match is {
                Some(true) => sure += 1,
                Some(false) => {}
                None => may += 1,
            }
        }
        let text = format!("MATCH (n:{}) WHERE n.w = $w SET n.s = $s RETURN count(n)", name(label));
        let s = (self.rng.next() >> 2) as i64;
        let rows = self.ask(&text, params([("w", Value::Int(self.me as i64)), ("s", Value::Int(s))]))?;
        let changed = one_int(&rows);
        if !changed.is_some_and(|n| (sure..=sure + may).contains(&n)) {
            self.sh.note_wrong(format!(
                "{WRONG}: a write by a filter over {} changed {changed:?} nodes and not {sure} to {}, start {}",
                name(label),
                sure + may,
                self.life
            ));
        }
        Ok(())
    }

    /// Over a whole label, `of` or any: the loaded nodes of one `f`, which
    /// nothing moves, or every node this client wrote.
    fn filter(&mut self, of: Option<usize>) -> std::io::Result<()> {
        let label = of.unwrap_or_else(|| self.rng.below(LABELS as u64) as usize);
        if self.rng.below(2) == 0 {
            let (n, f) = (self.sh.sizes[label], self.rng.below(100) as i64);
            let text = format!("MATCH (n:{}) WHERE n.f = $f RETURN count(n), sum(n.k)", name(label));
            let rows = ints(&self.ask(&text, params([("f", Value::Int(f))]))?);
            let count = (n - f + 99) / 100;
            let sum = f * count + 100 * (count * (count - 1) / 2);
            if rows != vec![vec![Some(count), Some(sum)]] {
                self.sh.note_wrong(format!("{WRONG}: {} with f {f} answered {rows:?} and not {count}, {sum}", name(label)));
            }
            return Ok(());
        }
        let text = format!("MATCH (n:{}) WHERE n.w = $w RETURN n.k, n.v", name(label));
        let rows = ints(&self.ask(&text, params([("w", Value::Int(self.me as i64))]))?);
        let mut found: BTreeMap<i64, i64> = BTreeMap::new();
        for row in &rows {
            if let [Some(k), Some(v)] = row.as_slice() {
                found.insert(*k, *v);
            }
        }
        let keys: Vec<i64> = self.nodes.range((label, i64::MIN)..=(label, i64::MAX)).map(|((_, k), _)| *k).collect();
        for k in keys {
            let mut v = found.remove(&k);
            // A loaded node whose first write has not been heard of is not
            // among the written: it is there, as it was loaded.
            if v.is_none() && k < MADE_FROM && self.nodes.get(&(label, k)).is_some_and(|n| n.acked == Some(loaded_v(k))) {
                v = Some(loaded_v(k));
            }
            self.see((label, k), v, "in a filter over its label");
        }
        if let Some((k, v)) = found.into_iter().next() {
            self.sh.note_wrong(format!("{WRONG}: {} {k} has v {v} and this client's mark, and it never wrote it", name(label)));
        }
        Ok(())
    }

    /// Note a write sent; what comes back is noted by [`Turn::heard`].
    fn heard(&mut self, key: (usize, i64), v: i64, before: Option<i64>, came: &std::io::Result<Vec<Value>>) {
        let known = match came {
            Ok(_) => Known { acked: Some(v), before, maybe: None },
            Err(_) => Known {
                acked: before,
                before: self.nodes.get(&key).and_then(|k| k.before),
                maybe: Some((v, self.life)),
            },
        };
        self.nodes.insert(key, known);
    }

    /// A label, by its weight.
    fn weighed(&mut self) -> usize {
        let at = self.rng.unit() * self.sh.weights.last().copied().unwrap_or(1.0);
        self.sh.weights.partition_point(|w| *w <= at).min(LABELS - 1)
    }

    /// Three nodes, of a label and the two before it, and a relationship.
    fn make_three(&mut self, v: i64, nth: i64) -> std::io::Result<()> {
        let last = self.weighed().max(2);
        let labels = [last - 2, last - 1, last];
        let k = MADE_FROM | (self.me as i64) << 28 | nth;
        let node = |label: usize, var: &str| {
            format!("({var}:{} {{k: $k, v: $v, w: $w, f: -1, p: -1, u: $u, t: 'one of three nodes'}})", name(label))
        };
        let text = format!(
            "CREATE {}, {}, {}, (a)-[:MADE {{v: $v}}]->(b) RETURN a.k",
            node(labels[0], "a"),
            node(labels[1], "b"),
            node(labels[2], "c")
        );
        let bound = params([
            ("k", Value::Int(k)),
            ("v", Value::Int(v)),
            ("w", Value::Int(self.me as i64)),
            ("u", Value::Str(format!("u{k}"))),
        ]);
        let came = self.ask(&text, bound);
        for label in labels {
            self.heard((label, k), v, None, &came);
        }
        self.threes.push(Three { labels, k, v, heard: came.is_ok(), life: self.life, asked: false });
        came.map(|_| ())
    }

    fn write(&mut self, v: i64) -> std::io::Result<()> {
        // A node whose last write is settled.
        let label = self.weighed();
        let k = self.mine(label);
        let before = match self.nodes.get(&(label, k)) {
            Some(known) if known.maybe.is_some() => return self.by_key("k"),
            Some(known) => known.acked,
            None => Some(loaded_v(k)),
        };
        let text = format!("MATCH (n:{} {{k: $k}}) SET n.v = $v, n.w = $w RETURN n.k", name(label));
        let bound = params([("k", Value::Int(k)), ("v", Value::Int(v)), ("w", Value::Int(self.me as i64))]);
        let came = self.ask(&text, bound);
        if let Ok(rows) = &came {
            if one_int(rows) != Some(k) {
                self.sh.note_wrong(format!("{WRONG}: a write of {} {k} answered {rows:?}, start {}", name(label), self.life));
                return Ok(());
            }
        }
        self.heard((label, k), v, before, &came);
        came.map(|_| ())
    }

    fn make(&mut self, v: i64, nth: i64) -> std::io::Result<()> {
        let label = self.weighed();
        let k = MADE_FROM | (self.me as i64) << 28 | nth;
        let text = format!(
            "CREATE (n:{} {{k: $k, v: $v, w: $w, f: -1, p: -1, u: $u, t: 'a node made while it ran'}}) RETURN n.k",
            name(label)
        );
        let bound = params([
            ("k", Value::Int(k)),
            ("v", Value::Int(v)),
            ("w", Value::Int(self.me as i64)),
            ("u", Value::Str(format!("u{k}"))),
        ]);
        let came = self.ask(&text, bound);
        self.heard((label, k), v, None, &came);
        came.map(|_| ())
    }
}

/// With the clients paused, every node written and every label's count
/// against what they know: how many nodes were compared; and of the writes of
/// three nodes the server before never acknowledged, unanswered or refused, how
/// many are there whole, not at all, and in part.
fn compare_all(sh: &Shared<'_>) -> Result<(usize, [usize; 3]), String> {
    sh.pause.store(true, Ordering::Release);
    let t = Instant::now();
    while sh.paused.load(Ordering::Acquire) < sh.clients {
        if t.elapsed() > Duration::from_secs(120) {
            return Err("the clients did not pause".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let life = sh.life.load(Ordering::Acquire);
    let mut c = connect(sh.at, Duration::from_secs(600)).map_err(|e| format!("the comparison: {e}"))?;
    let mut compared = 0usize;
    // Of each write of three nodes, by its client and `k`: the `v` of its
    // relationship.
    let mut related: BTreeMap<(i64, i64), i64> = BTreeMap::new();
    let mut whole_nodes: BTreeMap<(i64, i64, usize), i64> = BTreeMap::new();
    for label in 0..LABELS {
        let text = format!("MATCH (a:{})-[r:MADE]->(b) RETURN a.w, a.k, r.v", name(label));
        for row in ints(&c.query(&text).map_err(|e| format!("the relationships of {}: {e}", name(label)))?) {
            if let [Some(w), Some(k), Some(v)] = row.as_slice() {
                if related.insert((*w, *k), *v).is_some() {
                    sh.note_wrong(format!("{WRONG}: {} {k} has two relationships, and one was made", name(label)));
                }
            }
        }
        // A write sets both, `v` above every one the load gave.
        let text = format!("MATCH (n:{}) WHERE n.w IS NOT NULL OR n.v >= 0 RETURN n.k, n.v, n.w", name(label));
        let rows = c.query(&text).map_err(|e| format!("the comparison of {}: {e}", name(label)))?;
        let mut found: BTreeMap<(i64, i64), i64> = BTreeMap::new();
        for row in ints(&rows) {
            if let [Some(k), Some(v), Some(w)] = row.as_slice() {
                found.insert((*w, *k), *v);
                if *k >= MADE_FROM {
                    whole_nodes.insert((*w, *k, label), *v);
                }
            } else {
                sh.note_wrong(format!("{HALF}: a node of {} has k, v and w {row:?}", name(label)));
            }
        }
        let mut made = 0i64;
        for (me, nodes) in sh.nodes.iter().enumerate() {
            for ((_, k), known) in lock(nodes).range_mut((label, i64::MIN)..=(label, i64::MAX)) {
                compared += 1;
                let mut v = found.remove(&(me as i64, *k));
                if v.is_none() && *k < MADE_FROM && known.acked == Some(loaded_v(*k)) {
                    v = Some(loaded_v(*k));
                }
                made += i64::from(*k >= MADE_FROM && v.is_some());
                if let Some(why) = check(known, v, life) {
                    sh.note_wrong(format!("{why}, {} {k} in the comparison, start {life}", name(label)));
                }
            }
        }
        if let Some(((w, k), v)) = found.into_iter().next() {
            sh.note_wrong(format!("{WRONG}: {} {k} has v {v} and client {w}'s mark, and no client wrote it", name(label)));
        }
        let held = one_int(&c.query(&format!("MATCH (n:{}) RETURN count(n)", name(label))).map_err(|e| e.to_string())?);
        if held != Some(sh.sizes[label] + made) {
            sh.note_wrong(format!("{WRONG}: {} counts {held:?} and not {}", name(label), sh.sizes[label] + made));
        }
    }
    let mut unanswered = [0usize; 3];
    for (me, threes) in sh.threes.iter().enumerate() {
        let me = me as i64;
        // One this server never answered may be committed yet.
        for t in lock(threes).iter().filter(|t| t.heard || t.life != life) {
            let node = |label: usize| whole_nodes.get(&(me, t.k, label)).copied();
            let [a, b, c] = t.labels;
            let found = [node(a), node(b), node(c), related.get(&(me, t.k)).copied()];
            let is = there(t.v, &found);
            if is == There::Half {
                sh.note_wrong(format!("{HALF}: {t:?} found {found:?} in the comparison, start {life}"));
            }
            if !t.heard && t.life + 1 == life {
                unanswered[is as usize] += 1;
            }
        }
    }
    sh.pause.store(false, Ordering::Release);
    Ok((compared, unanswered))
}

// ── One round ───────────────────────────────────────────────────────────────

/// What a moment's look at the server says.
#[derive(Default, Clone)]
struct Look {
    rss: u64,
    peak: u64,
    metrics: BTreeMap<String, f64>,
}

impl Look {
    fn at(server: &Server, place: &Place) -> Look {
        let (rss, peak) = server.rss();
        Look { rss, peak, metrics: metrics(place.metrics) }
    }

    fn get(&self, name: &str) -> Option<f64> {
        self.metrics.get(name).copied()
    }
}

struct Round {
    end: End,
    ended_in: Duration,
    opened: Duration,
    before: Look,
    at_open: Look,
    later: Look,
    /// Each minute from the opening: over 10 s, over 5 s, given up.
    minutes: Vec<[usize; 3]>,
    p50: f64,
    p99: f64,
    slowest: Vec<(f64, Kind, f64)>,
    p99s: Vec<(Kind, f64)>,
    asked: usize,
    refused: BTreeMap<String, u64>,
    cut: usize,
    compared: usize,
    unanswered: [usize; 3],
    /// What was seen before the end, since the round before it, and after.
    faults: [Faults; 2],
    said: Vec<String>,
}

impl Round {
    /// One of the faults, before the end and after.
    fn seen(&self, of: impl Fn(&Faults) -> u64) -> String {
        let [before, after] = &self.faults;
        format!("{} / {}", of(before), of(after))
    }

    fn none(&self, of: impl Fn(&Faults) -> u64) -> bool {
        self.faults.iter().all(|f| of(f) == 0)
    }
}

fn quantile(ms: &mut [f64], q: f64) -> f64 {
    if ms.is_empty() {
        return f64::NAN;
    }
    ms.sort_by(f64::total_cmp);
    ms[((q * (ms.len() - 1) as f64).round() as usize).min(ms.len() - 1)]
}

/// Wait `how_long`, asking each second that the server still runs.
fn watch(server: &mut Server, how_long: Duration) -> Result<(), String> {
    let t = Instant::now();
    while t.elapsed() < how_long {
        server.alive()?;
        std::thread::sleep(Duration::from_secs(1).min(how_long.saturating_sub(t.elapsed())));
    }
    Ok(())
}

fn round(
    o: &Opts,
    place: &mut Place,
    server: &mut Server,
    sh: &Shared<'_>,
    end: End,
    from: &mut Faults,
) -> Result<Round, String> {
    println!("killtest: {:.0} minutes of load before the {end:?}", o.warm.as_secs_f64() / 60.0);
    watch(server, o.warm)?;
    let before = Look::at(server, place);
    sh.burst.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_secs(1));
    let before_the_end = sh.faults().since(from);
    sh.open.store(false, Ordering::Release);
    let ended_in = server.end(end)?;
    let life = sh.life.fetch_add(1, Ordering::AcqRel) + 1;
    sh.burst.store(false, Ordering::Release);
    // What the server refused as it stopped is its own.
    lock(&sh.refused).clear();
    let started = Instant::now();
    *server = start(o, place)?;
    drop(wait_for(place.bolt, server, Duration::from_secs(1800))?);
    let opened = started.elapsed();
    let open_at = Instant::now();
    sh.open.store(true, Ordering::Release);
    let at_open = Look::at(server, place);
    println!("killtest: {end:?}: gone in {:.1} s, listening after {:.1} s", ended_in.as_secs_f64(), opened.as_secs_f64());
    let ten = Duration::from_secs(600).min(o.after);
    watch(server, ten)?;
    let later = Look::at(server, place);
    watch(server, o.after.saturating_sub(ten))?;
    let until = Instant::now();
    let refused = lock(&sh.refused).clone();
    let (compared, unanswered) = compare_all(sh)?;

    // Counted from the moment each was SENT; one still unanswered as the
    // server ended was sent to the one before, and is counted cut.
    let done = lock(&sh.done);
    let count = (o.after.as_secs().div_ceil(60)).max(1) as usize;
    let mut minutes = vec![[0usize; 3]; count];
    let (mut first_five, mut slowest) = (Vec::new(), Vec::new());
    let mut by_kind: BTreeMap<Kind, Vec<f64>> = BTreeMap::new();
    let (mut asked, mut cut) = (0usize, 0usize);
    for d in done.iter() {
        if d.life + 1 == life && matches!(d.came, Came::Cut) {
            cut += 1;
        }
        if d.life != life || d.at > until {
            continue;
        }
        asked += 1;
        let since = d.at.saturating_duration_since(open_at).as_secs_f64();
        let m = &mut minutes[((since / 60.0) as usize).min(count - 1)];
        m[0] += usize::from(d.ms > NONE_OVER_MS);
        m[1] += usize::from(d.ms > NONE_OVER_FROM_THE_THIRD_MINUTE_MS);
        // A connection that went from a server nobody ended is one its
        // client got nothing from.
        m[2] += usize::from(matches!(d.came, Came::GivenUp | Came::Cut));
        if since < 300.0 {
            first_five.push(d.ms);
            by_kind.entry(d.kind).or_default().push(d.ms);
        }
        slowest.push((d.ms, d.kind, since));
    }
    drop(done);
    slowest.sort_by(|a, b| b.0.total_cmp(&a.0));
    slowest.truncate(10);
    let said = std::fs::read_to_string(&server.log)
        .unwrap_or_default()
        .lines()
        .filter(|l| ["range-index sidecars at the open", "range-index files:", "warmed in", "listening on"].iter().any(|w| l.contains(*w)))
        .map(str::to_string)
        .collect();
    Ok(Round {
        end,
        ended_in,
        opened,
        before,
        at_open,
        later,
        minutes,
        p50: quantile(&mut first_five, 0.5),
        p99: quantile(&mut first_five, 0.99),
        slowest,
        p99s: by_kind.into_iter().map(|(k, mut ms)| (k, quantile(&mut ms, 0.99))).collect(),
        asked,
        refused,
        cut,
        compared,
        unanswered,
        faults: [before_the_end, sh.faults().since(from)],
        said,
    })
}

// ── What it says ────────────────────────────────────────────────────────────

const UNATTRIBUTED: &str = "engram_memory_unattributed_bytes";
const ADOPTED: &str = "engram_range_sidecars_adopted_total";
const THROWN_AWAY: &str = "engram_undeclared_index_builds_thrown_away_total";

fn figure(v: Option<f64>) -> String {
    v.map_or_else(|| "-".to_string(), |v| format!("{v:.0}"))
}

fn table(rounds: &[Round]) -> String {
    let mut rows: Vec<(String, Vec<String>)> = Vec::new();
    let mut row = |what: &str, of: &dyn Fn(&Round) -> String| rows.push((what.to_string(), rounds.iter().map(of).collect()));
    row("ended by", &|r| format!("{:?}", r.end));
    row("s to be gone", &|r| format!("{:.1}", r.ended_in.as_secs_f64()));
    row("s from start to listening", &|r| format!("{:.1}", r.opened.as_secs_f64()));
    row("range-index files adopted", &|r| figure(r.at_open.get(ADOPTED)));
    for (says, name) in [
        ("  of them of an older set", "engram_range_sidecars_adopted_older_total"),
        ("refused: past a build's cost", "engram_range_sidecars_refused_catch_up_past_cost_total"),
        ("refused: their set gone", "engram_range_sidecars_refused_older_set_gone_total"),
        ("refused: set moved", "engram_range_sidecars_refused_set_moved_total"),
        ("refused: compacted", "engram_range_sidecars_refused_compacted_total"),
        ("refused: store behind", "engram_range_sidecars_refused_store_behind_stamp_total"),
        ("refused: vintage", "engram_range_sidecars_refused_vintage_total"),
        ("refused: tail", "engram_range_sidecars_refused_tail_total"),
        ("refused: unorderable", "engram_range_sidecars_refused_unorderable_total"),
        ("refused: members unread", "engram_range_sidecars_refused_members_unread_total"),
        ("no room", "engram_range_sidecars_no_room_total"),
        ("let go of unasked", "engram_range_sidecars_let_go_unasked_total"),
        ("range indexes built with no file", "engram_range_indexes_built_with_no_file_total"),
    ] {
        row(says, &|r| figure(r.at_open.get(name)));
    }
    let longest = rounds.iter().map(|r| r.minutes.len()).max().unwrap_or(0);
    for m in 0..longest {
        row(&format!("minute {}: over 10 s / over 5 s / given up", m + 1), &|r| {
            r.minutes.get(m).map_or_else(|| "-".into(), |[ten, five, up]| format!("{ten} / {five} / {up}"))
        });
    }
    row("p50 of the first five minutes, ms", &|r| format!("{:.1}", r.p50));
    row("p99 of the first five minutes, ms", &|r| format!("{:.1}", r.p99));
    for kind in Kind::ALL {
        row(&format!("  p99, {}", kind.says()), &|r| {
            r.p99s.iter().find(|(k, _)| *k == kind).map_or_else(|| "-".into(), |(_, ms)| format!("{ms:.1}"))
        });
    }
    row("rss before the end, MB", &|r| r.before.rss.to_string());
    row("rss at the opening, MB", &|r| r.at_open.rss.to_string());
    row("rss ten minutes on, MB", &|r| r.later.rss.to_string());
    row("highest rss in those ten minutes, MB", &|r| r.later.peak.to_string());
    let mb = |v: Option<f64>| figure(v.map(|b| b / 1048576.0));
    row("unattributed before, MB", &|r| mb(r.before.get(UNATTRIBUTED)));
    row("unattributed at the opening, MB", &|r| mb(r.at_open.get(UNATTRIBUTED)));
    row("unattributed ten minutes on, MB", &|r| mb(r.later.get(UNATTRIBUTED)));
    row("most statements waiting at once / may wait", &|r| {
        let of = |name: &str| figure(r.later.get(name));
        format!("{} / {}", of("engram_statements_waiting_max"), of("engram_statements_may_wait"))
    });
    row("undeclared builds begun", &|r| figure(r.later.get("engram_undeclared_index_builds_begun_total")));
    row("undeclared builds finished", &|r| figure(r.later.get("engram_undeclared_index_builds_finished_total")));
    row("undeclared builds handed over", &|r| figure(r.later.get("engram_undeclared_index_builds_handed_over_total")));
    row("undeclared builds thrown away", &|r| figure(r.later.get(THROWN_AWAY)));
    row("labels the warm read for columns", &|r| figure(r.later.get("engram_warm_label_reads_total")));
    row("index files written beside writes, before", &|r| {
        figure(r.before.get("engram_range_sidecars_written_beside_writes_total"))
    });
    row("statements after the start", &|r| r.asked.to_string());
    row("statements refused", &|r| r.refused.values().sum::<u64>().to_string());
    row("statements the end cut", &|r| r.cut.to_string());
    row("written nodes compared", &|r| r.compared.to_string());
    row("three-node writes not acknowledged before the end", &|r| r.unanswered.iter().sum::<usize>().to_string());
    row("  of them there whole / not at all / half", &|r| {
        let [whole, absent, half] = r.unanswered;
        format!("{whole} / {absent} / {half}")
    });
    row("HALF WRITES, before the end / after", &|r| r.seen(|f| f.halves));
    row("LOST WRITES, before the end / after", &|r| r.seen(|f| f.lost));
    row("WRONG ANSWERS, before the end / after", &|r| r.seen(|f| f.wrong));
    row("refused for memory, before the end / after", &|r| r.seen(|f| f.no_room));

    let first = rows.iter().map(|(w, _)| w.len()).max().unwrap_or(0);
    let mut out = String::new();
    for (what, cells) in rows {
        let _ = write!(out, "{what:<first$}");
        for c in cells {
            let _ = write!(out, "  {c:>14}");
        }
        out.push('\n');
    }
    out
}

/// Each rule for each round, printed; whether none failed.
fn rules(rounds: &[Round]) -> bool {
    let mut all = true;
    let mut rule = |r: &Round, what: String, holds: Option<bool>| {
        let says = match holds {
            Some(true) => "PASS",
            Some(false) => {
                all = false;
                "FAIL"
            }
            None => "n/a ",
        };
        println!("{says} {:?}: {what}", r.end);
    };
    for r in rounds {
        let sum = |from: usize, at: usize| r.minutes.iter().skip(from).map(|m| m[at]).sum::<usize>();
        rule(r, format!("listening within {LISTENING_WITHIN_S:.0} s"), Some(r.opened.as_secs_f64() <= LISTENING_WITHIN_S));
        let declared = declarations().len() as f64;
        rule(
            r,
            format!("nine in ten of {declared} index files adopted"),
            r.at_open.get(ADOPTED).map(|n| n >= declared * ADOPTED_AT_LEAST),
        );
        rule(r, "no statement over 10 s from the opening on".into(), Some(sum(0, 0) == 0));
        rule(r, "no statement over 5 s from the third minute on".into(), Some(sum(2, 1) == 0));
        rule(r, "no statement given up by its client".into(), Some(sum(0, 2) == 0));
        rule(r, "no undeclared index build thrown away".into(), r.later.get(THROWN_AWAY).map(|n| n == 0.0));
        rule(r, "no acknowledged write lost, before the end or after".into(), Some(r.none(|f| f.lost)));
        rule(r, "no wrong answer, before the end or after".into(), Some(r.none(|f| f.wrong)));
        rule(r, "no statement refused for memory by a server that had opened".into(), Some(r.none(|f| f.no_room)));
        // With none unacknowledged the end came between two writes, and
        // proves nothing of them.
        let unanswered: usize = r.unanswered.iter().sum();
        rule(
            r,
            format!("no write there in part ({unanswered} of three nodes were not acknowledged before the end)"),
            (!r.none(|f| f.halves) || unanswered > 0).then_some(r.none(|f| f.halves)),
        );
    }
    all
}

fn run() -> Result<bool, String> {
    let o = opts()?;
    let used = std::fs::read_dir(&o.dir).is_ok_and(|mut rd| rd.next().is_some());
    if used {
        return Err(format!("{} is not empty: a run makes a store of its own", o.dir.display()));
    }
    std::fs::create_dir_all(&o.dir).map_err(|e| format!("{}: {e}", o.dir.display()))?;
    let config = o.dir.join("killtest.toml");
    std::fs::write(&config, "[auth]\nmode = \"off\"\n").map_err(|e| format!("{}: {e}", config.display()))?;
    let sizes = sizes(o.scale);
    let mut place = Place { bolt: free_port()?, metrics: free_port()?, starts: 0 };
    let mut server = start(&o, &mut place)?;
    drop(wait_for(place.bolt, &mut server, Duration::from_secs(300))?);
    // The load's own, its checkpoint among them, may take minutes.
    let mut c = connect(place.bolt, Duration::from_secs(1800)).map_err(|e| format!("the load's connection: {e}"))?;
    println!(
        "killtest: {} ({}): {} nodes of {LABELS} labels, {} declared indexes, a ceiling of {} MB and {} MB of block cache",
        o.server.display(),
        c.build_id().unwrap_or("no build id"),
        sizes.iter().sum::<i64>(),
        declarations().len(),
        o.memory_mb,
        o.cache_mb
    );
    load(&o, place.bolt, &sizes, &mut c)?;
    drop(c);
    let t = Instant::now();
    while index_files(&o.dir) < declarations().len() && t.elapsed() < Duration::from_secs(300) {
        watch(&mut server, Duration::from_secs(2))?;
    }
    println!(
        "killtest: at rest for {:.0} s: {} index files, {} MB in the directory",
        t.elapsed().as_secs_f64(),
        index_files(&o.dir),
        bytes_under(&o.dir) >> 20
    );

    let mut weights = Vec::with_capacity(LABELS);
    let mut sum = 0.0;
    for n in &sizes {
        sum += (*n as f64).powf(0.7);
        weights.push(sum);
    }
    let sh = Shared {
        at: place.bolt,
        sizes: &sizes,
        weights,
        clients: o.clients,
        seed: o.seed,
        each: Duration::from_secs_f64(o.clients as f64 / o.rate),
        large: large_share(o.large_filters),
        begun: Instant::now(),
        open: AtomicBool::new(true),
        life: AtomicUsize::new(1),
        burst: AtomicBool::new(false),
        pause: AtomicBool::new(false),
        paused: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
        nodes: (0..o.clients).map(|_| Mutex::new(Nodes::new())).collect(),
        threes: (0..o.clients).map(|_| Mutex::new(Vec::new())).collect(),
        done: Mutex::new(Vec::new()),
        refused: Mutex::new(BTreeMap::new()),
        wrong: Mutex::new(Vec::new()),
        wrongs: AtomicU64::new(0),
        lost: AtomicU64::new(0),
        halves: AtomicU64::new(0),
        no_room: AtomicU64::new(0),
    };
    let rounds = std::thread::scope(|s| {
        for me in 0..o.clients {
            let sh = &sh;
            s.spawn(move || client(sh, me));
        }
        let mut from = Faults::default();
        let rounds: Result<Vec<Round>, String> =
            o.ends.iter().map(|end| round(&o, &mut place, &mut server, &sh, *end, &mut from)).collect();
        sh.stop.store(true, Ordering::Release);
        rounds
    })?;
    let _ = server.end(End::Stop);

    println!("\n{}", table(&rounds));
    for r in &rounds {
        println!("{:?}: the slowest statements (ms, kind, seconds after the opening):", r.end);
        for (ms, kind, since) in &r.slowest {
            println!("  {ms:>9.0}  {:<26} {since:>6.1}", kind.says());
        }
        for (code, n) in &r.refused {
            println!("  refused {n}: {code}");
        }
        for l in &r.said {
            println!("  {l}");
        }
    }
    println!();
    let passed = rules(&rounds);
    println!("killtest: {}; the store and the servers' logs are left in {}", if passed { "PASSED" } else { "FAILED" }, o.dir.display());
    Ok(passed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAST: Known = Known { acked: Some(50), before: Some(-4), maybe: None };

    /// A read is right where it finds what was acknowledged last, or a write
    /// whose answer never came; anything else is lost, or wrong.
    #[test]
    fn a_read_is_held_to_what_was_acknowledged() {
        let says = |mut known: Known, found, life| (check(&mut known, found, life), known.acked, known.maybe);
        assert_eq!(says(LAST, Some(50), 1), (None, Some(50), None));
        for found in [None, Some(-4)] {
            let (why, _, _) = says(LAST, found, 1);
            assert!(why.is_some_and(|w| w.starts_with(LOST)), "an acknowledged write not found passed: {found:?}");
        }
        let (why, _, _) = says(LAST, Some(51), 1);
        assert!(why.is_some_and(|w| w.starts_with(WRONG)), "a value nobody wrote passed");
        // Sent to start 1, its answer never came.
        let unheard = Known { maybe: Some((60, 1)), ..LAST };
        assert_eq!(says(unheard, Some(60), 1), (None, Some(60), None), "it took effect");
        assert_eq!(says(unheard, Some(50), 1), (None, Some(50), Some((60, 1))), "the same server may commit it yet");
        assert_eq!(says(unheard, Some(50), 2), (None, Some(50), None), "the next server never will");
        let (why, _, _) = says(unheard, Some(-4), 2);
        assert!(why.is_some_and(|w| w.starts_with(LOST)), "an older value passed for a write unheard of");
        // A node whose making was never acknowledged may be absent.
        let made = Known { acked: None, before: None, maybe: Some((7, 1)) };
        assert_eq!(says(made, None, 2), (None, None, None));
        assert_eq!(says(made, Some(7), 2), (None, Some(7), None));
    }

    /// What was seen in the load before the first end is counted, and nothing
    /// twice: 38 lost writes were seen there once and the run passed.
    #[test]
    fn a_fault_before_the_first_end_is_counted() {
        let mut from = Faults::default();
        let seen = Faults { lost: 38, no_room: 2, ..Faults::default() };
        assert_eq!(seen.since(&mut from), seen);
        assert_eq!(seen.since(&mut from), Faults::default());
        let more = Faults { wrong: 1, ..seen };
        assert_eq!(more.since(&mut from), Faults { wrong: 1, ..Faults::default() });
    }

    /// A write by a filter is held to the nodes its client knows it wrote.
    #[test]
    fn a_node_carries_its_mark_from_its_first_write_on() {
        let unheard = Some((70, 1));
        assert_eq!(marked(3, &LAST), Some(true));
        assert_eq!(marked(3, &Known { maybe: unheard, ..LAST }), Some(true), "an earlier write left the mark");
        let loaded = Known { acked: Some(loaded_v(3)), before: None, maybe: None };
        assert_eq!(marked(3, &loaded), Some(false));
        assert_eq!(marked(3, &Known { maybe: unheard, ..loaded }), None);
        assert_eq!(marked(MADE_FROM, &Known { acked: None, before: None, maybe: unheard }), None);
        assert!(large_share(1.0).abs() < 1e-9 && (large_share(10.0) - 0.018).abs() < 1e-9);
    }

    /// Three nodes and their relationship are there whole, or not at all; with
    /// any one of the four missing, or alone, a part is.
    #[test]
    fn a_part_of_a_write_is_told_from_the_whole_and_from_none() {
        assert_eq!(there(7, &[Some(7); 4]), There::Whole);
        assert_eq!(there(7, &[None; 4]), There::Absent);
        for i in 0..4 {
            let (mut missing, mut alone) = ([Some(7); 4], [None; 4]);
            missing[i] = None;
            alone[i] = Some(7);
            assert_eq!(there(7, &missing), There::Half, "without the {i}th");
            assert_eq!(there(7, &alone), There::Half, "the {i}th alone");
        }
        assert_eq!(there(7, &[Some(7), Some(7), Some(8), Some(7)]), There::Half, "another's value");
    }

    /// The store has the labels and the indexes its documentation says.
    #[test]
    fn the_store_is_the_one_described() {
        let sizes = sizes(1.0);
        assert_eq!((sizes.len(), sizes[0], sizes[LABELS - 1]), (60, 1_000, 1_000_000));
        assert!((3_500_000..4_000_000).contains(&sizes.iter().sum::<i64>()), "{}", sizes.iter().sum::<i64>());
        assert_eq!(declarations().len(), 150);
        assert!(WIDE.clone().all(|l| sizes[l] <= HOPS_UP_TO));
    }

    #[test]
    fn the_quantiles_are_of_the_sorted_figures() {
        let mut ms: Vec<f64> = (0..=100).rev().map(f64::from).collect();
        assert_eq!((quantile(&mut ms, 0.5), quantile(&mut ms, 0.99)), (50.0, 99.0));
        assert!(quantile(&mut [], 0.5).is_nan());
    }
}
