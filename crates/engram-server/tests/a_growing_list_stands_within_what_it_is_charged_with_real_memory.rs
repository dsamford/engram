//! What a statement's growing list really holds, with real memory (ledger
//! L-2622). A vector that grows copies its values into a buffer of twice its
//! capacity and lets the old one go, and the allocator gives that back only
//! some time later: grown value by value and charged by its length, a list of
//! 2^21 + 1 values stood at 2.6 times its charge, past the server's ceiling.
//!
//! The server binary is booted with a ceiling governed, over TLS, and asked
//! for two lists just past a power of two. `range()`, whose length is known,
//! is built in one buffer: the process rises by about its charge, and it is
//! answered. A `collect` whose length nothing knows grows, its old buffers
//! charged as it grows, at a ceiling its doublings would pass: it is refused
//! as the share's refusal, and the process never reaches the ceiling. What
//! the process stood at is its high-water mark, reset before each statement.
//!
//! Six million values unwound at a ceiling of 3 GiB are answered, handed to
//! the UNWIND alone and fed to a `collect`: a list handed over is no new
//! charge the process does not show. And a list just past 2^22, its capacity
//! nearly twice its length, kept alive through 36 million rows: the process's
//! highest rise stays within the highest charge read beside it and the noise
//! of the same scene at exactly 2^22, where nothing stands past the length.
// The shipped binary on the server's allocator (musl, mimalloc), with REAL
// memory: what the process stood at is read from the kernel.
#![cfg(all(target_os = "linux", target_env = "musl"))]
#![allow(clippy::disallowed_methods)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;

/// What one value of a list holds.
const VALUE: u64 = 72;

/// A server binary booted over `dir` with a ceiling of `ceiling_mb`.
struct Server {
    child: Child,
    addr: SocketAddr,
    /// Its metrics listener, plaintext on loopback, where it was booted with one.
    metrics: Option<SocketAddr>,
    _dir: tempdir::Dir,
}

/// What a run says: its rows as printed or why it was refused, what the
/// process stood at before it, the most it stood at, and the highest charge
/// read beside it.
type Ran = (Result<String, String>, u64, u64, u64);

/// A port free on loopback when asked.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr").port()
}

/// What the statements running hold by their meters, as the metrics listener
/// at `addr` says it now, if it answers.
fn statement_bytes(addr: SocketAddr) -> Option<u64> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").ok()?;
    let mut page = String::new();
    let _ = s.read_to_string(&mut page);
    page.lines()
        .find_map(|l| l.strip_prefix("engram_memory_statement_bytes").and_then(|rest| rest.strip_prefix(' ')))
        .and_then(|v| v.trim().parse::<f64>().ok())
        .map(|v| v as u64)
}

mod tempdir {
    /// A directory removed when dropped.
    pub struct Dir(pub std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

impl Server {
    fn boot(ceiling_mb: u64, tag: &str) -> Server {
        Server::boot_with(ceiling_mb, tag, false)
    }

    /// [`Server::boot`], with a metrics listener on loopback where `metrics`.
    fn boot_with(ceiling_mb: u64, tag: &str, metrics: bool) -> Server {
        Server::boot_args(ceiling_mb, tag, metrics, &[])
    }

    /// [`Server::boot_with`], the server given `extra` arguments besides.
    fn boot_args(ceiling_mb: u64, tag: &str, metrics: bool, extra: &[&str]) -> Server {
        let dir = std::env::temp_dir().join(format!("engram-l2622-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("data")).expect("the data directory");
        let config = dir.join("engram.toml");
        std::fs::write(&config, pki().unauthenticated_config()).expect("the configuration");
        let metrics_addr: Option<SocketAddr> =
            metrics.then(|| format!("127.0.0.1:{}", free_port()).parse().expect("a loopback address"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(dir.join("data"))
            .arg("--config")
            .arg(&config)
            .args(["--memory-max-mb", &ceiling_mb.to_string(), "--row-budget", "2000000000"])
            .args(metrics_addr.map(|a| ["--metrics-addr".to_string(), a.to_string()]).into_iter().flatten())
            .args(extra)
            .env("MIMALLOC_ALLOW_THP", "0")
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines): (_, Receiver<String>) = channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut said = Vec::new();
        let addr: SocketAddr = loop {
            match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(l) => {
                    said.push(l.clone());
                    if l.contains("listening on") {
                        break l.rsplit("://").next().expect("an address").trim().parse().expect("the address");
                    }
                }
                Err(_) => {
                    let _ = child.kill();
                    panic!("the server never listened:\n{}", said.join("\n"));
                }
            }
        };
        std::thread::spawn(move || while lines.recv().is_ok() {});
        Server { child, addr, metrics: metrics_addr, _dir: tempdir::Dir(dir) }
    }

    fn status(&self, field: &str) -> u64 {
        let text = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).expect("the server's status");
        let kb: u64 = text
            .lines()
            .find_map(|l| l.strip_prefix(field))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap_or_else(|| panic!("no {field} in the server's status"));
        kb * 1024
    }

    /// Run `text`, the high-water mark reset before it: its rows as printed
    /// or why it was refused, what the process stood at before, and the most
    /// it stood at.
    fn run(&self, text: &str) -> (Result<String, String>, u64, u64) {
        let (answer, before, peak, _) = self.run_read(text, false);
        (answer, before, peak)
    }

    /// [`Server::run`], and where `read`, the statements' charge read from
    /// the metrics listener every 10 ms as it runs: the highest read is the
    /// fourth figure.
    fn run_read(&self, text: &str, read: bool) -> Ran {
        let mut c = engram_test_tls::connect(self.addr).expect("connect");
        std::thread::sleep(Duration::from_secs(2));
        std::fs::write(format!("/proc/{}/clear_refs", self.child.id()), "5").expect("reset the high-water mark");
        let before = self.status("VmRSS:");
        let done = Arc::new(AtomicBool::new(false));
        let reader = read.then(|| {
            let (addr, done) = (self.metrics.expect("booted with a metrics listener"), Arc::clone(&done));
            std::thread::spawn(move || {
                let mut most = 0u64;
                while !done.load(Ordering::Acquire) {
                    most = most.max(statement_bytes(addr).unwrap_or(0));
                    std::thread::sleep(Duration::from_millis(10));
                }
                most
            })
        });
        let answer = c.query(text).map(|rows| format!("{rows:?}")).map_err(|e| e.to_string());
        done.store(true, Ordering::Release);
        let most = reader.map_or(0, |r| r.join().expect("the reader"));
        let peak = self.status("VmHWM:");
        (answer, before, peak, most)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `range()` JUST PAST A POWER OF TWO STANDS AT ITS CHARGE: 2^22 + 1 values,
/// 302 MB charged, at a ceiling of 1 GiB: answered, the process risen by no
/// more than the charge and a twentieth, and 32 MiB of what else moves.
#[test]
fn a_range_just_past_a_power_of_two_stands_at_its_charge() {
    let n: u64 = (1 << 22) + 1;
    let server = Server::boot(1024, "range");
    let (answer, before, peak) = server.run(&format!("RETURN size(range(1, {n})) AS n"));
    let charge = n * VALUE;
    let rose = peak.saturating_sub(before);
    println!("range of {n}: charged {} MiB, the process rose {} MiB to {} MiB: {answer:?}", charge / MIB, rose / MIB, peak / MIB);
    assert!(answer.is_ok(), "range(1, {n}) was refused at a ceiling of 1 GiB: {answer:?}");
    assert!(
        rose <= charge + charge / 20 + 32 * MIB,
        "range(1, {n}) raised the process by {} MiB for a charge of {} MiB",
        rose / MIB,
        charge / MIB
    );
}

/// A `collect` WHOSE DOUBLINGS WOULD PASS THE CEILING IS REFUSED BEFORE THEY
/// DO: 2,049 × 2,048 rows, just past 2^22, collected at a ceiling of 512
/// MiB. Charged by its length alone, it fitted the pool, and its buffers,
/// the new beside the old and those let go of before it, took the process
/// past the ceiling. Its old buffers charged as it grows, it is refused as
/// the share's refusal, and the process stays under the ceiling.
#[test]
fn a_collect_whose_doublings_would_pass_the_ceiling_is_refused_before_they_do() {
    let server = Server::boot(512, "collect");
    let (answer, before, peak) =
        server.run("UNWIND range(1, 2049) AS a UNWIND range(1, 2048) AS b RETURN size(collect(a)) AS n");
    println!("collect of 2049 x 2048: the process from {} MiB to {} MiB: {answer:?}", before / MIB, peak / MIB);
    let refused = answer.as_ref().err().is_some_and(|e| e.contains("MemoryPoolOutOfMemoryError") || e.contains("memory"));
    assert!(refused, "a collect whose doublings would pass the ceiling was not refused: {answer:?}");
    assert!(peak < 512 * MIB, "the process stood at {} MiB, past its ceiling of 512 MiB", peak / MIB);
}

/// SIX MILLION VALUES UNWOUND ARE ANSWERED AT A CEILING OF 3 GiB: the list
/// handed to the UNWIND alone, and fed on to a `collect`. A list handed over
/// is no new charge the process does not show yet: counted as one, the
/// hand-over took 412 MiB more than stood for the governor's reading, and the
/// statement was refused.
#[test]
fn six_million_values_unwound_are_answered_at_a_ceiling_of_3_gib() {
    for (arm, text) in [
        ("handed-over", "UNWIND range(1, 6000000) AS x RETURN count(x) AS n"),
        ("collected", "UNWIND range(1, 6000000) AS x RETURN size(collect(x)) AS n"),
    ] {
        let server = Server::boot(3072, &format!("unwind-{arm}"));
        let (answer, before, peak) = server.run(text);
        println!("{arm}: the process from {} MiB to {} MiB: {answer:?}", before / MIB, peak / MIB);
        assert!(
            answer.as_ref().is_ok_and(|rows| rows.contains("6000000")),
            "six million values unwound ({arm}) were not answered at a ceiling of 3 GiB: {answer:?}"
        );
        assert!(peak < 3072 * MIB, "the process stood at {} MiB, past its ceiling of 3 GiB ({arm})", peak / MIB);
    }
}

/// A COLLECT OF A LABEL'S TEXTS ON THE BATCH WALK IS CHARGED ONCE FOR WHAT
/// IT HOLDS (ledger L-2647). With the property-column cache off the walk
/// owns the column it gathers and moves each text out of it as its fold
/// binds it, the list keeping a copy: what the process holds is about one
/// copy of the texts, and the walk's charge for the column stood whole
/// beside the list's. A thousand texts of 64 KiB collected, at a ceiling of
/// 2 GiB, the statements' charge read every 10 ms: the highest charge within
/// 8 MiB of the highest charge of a `count` of the same texts, on a server
/// of its own, which reads the same column and keeps nothing, so the move is
/// charged for nothing twice (the column's READING is charged near twice
/// what the process rises by, with a list or without one); and the process's
/// rise within the highest charge and 32 MiB, never holding what was not
/// charged. The same texts' `min` by a
/// unique key keeps a text a group, which the walk's charge stands for: it
/// never holds what was not charged.
#[test]
fn a_collect_of_texts_on_the_batch_walk_is_charged_once_for_what_it_holds() {
    let with_docs = |name: &str| {
        let server = Server::boot_args(2048, name, true, &["--prop-column-budget-mb", "0"]);
        let (made, _, _) = server.run(
            "WITH reduce(s = '', i IN range(1, 1024) | s + 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx') AS t \
             UNWIND range(1, 1000) AS i CREATE (:Doc {i: i, t: t + toString(i)}) RETURN count(*) AS n",
        );
        assert!(made.is_ok(), "the Docs: {made:?}");
        server
    };
    let (read, _, _, read_most) =
        with_docs("texts-read").run_read("MATCH (d:Doc) WHERE d.i >= 0 WITH count(d.t) AS n RETURN n", true);
    assert!(read.is_ok(), "the count of 1,000 texts was refused at a ceiling of 2 GiB: {read:?}");
    let server = with_docs("texts");
    let (answer, before, peak, most) =
        server.run_read("MATCH (d:Doc) WHERE d.i >= 0 WITH collect(d.t) AS ts RETURN size(ts) AS n", true);
    let rise = peak.saturating_sub(before);
    println!(
        "1,000 texts of 64 KiB collected: rose {} MiB, highest charge {} MiB, their reading's {} MiB: {answer:?}",
        rise / MIB,
        most / MIB,
        read_most / MIB
    );
    assert!(answer.is_ok(), "the collect of 1,000 texts was refused at a ceiling of 2 GiB: {answer:?}");
    assert!(
        most <= read_most + 8 * MIB,
        "the collect of 1,000 texts was charged {} MiB at most, their reading alone {} MiB: the column it moved them \
         out of was charged beside them",
        most / MIB,
        read_most / MIB
    );
    assert!(
        rise <= most + 32 * MIB,
        "the process rose by {} MiB for a collect charged {} MiB at most: it held what was not charged",
        rise / MIB,
        most / MIB
    );
    let (answer, before, peak, most) =
        server.run_read("MATCH (d:Doc) WITH d.i AS k, min(d.t) AS m RETURN count(m) AS n", true);
    let rise = peak.saturating_sub(before);
    println!("1,000 texts' min by a unique key: rose {} MiB, highest charge {} MiB: {answer:?}", rise / MIB, most / MIB);
    assert!(answer.is_ok(), "the min of 1,000 texts by a unique key was refused at a ceiling of 2 GiB: {answer:?}");
    assert!(
        rise <= most + 32 * MIB,
        "the process rose by {} MiB for a min by a unique key charged {} MiB at most: it held what was not charged",
        rise / MIB,
        most / MIB
    );
}

/// The growth scene: `first` × 2,048 values collected, the list kept alive
/// through 36 million rows two small UNWINDs make and a WHERE drops, and
/// nothing after it grows past 6,000 values.
fn growth_scene(first: u64) -> String {
    format!(
        "UNWIND range(1, {first}) AS a UNWIND range(1, 2048) AS b WITH collect(a) AS l \
         UNWIND range(1, 6000) AS x UNWIND range(1, 6000) AS y WITH l, x, y WHERE x + y < 0 RETURN size(l) AS n"
    )
}

/// A LIST JUST PAST A POWER OF TWO STANDS WITHIN ITS HIGHEST CHARGE (ledger
/// L-2622, growth-term.md's measurement). At 2^22 + 2,048 values its
/// capacity is nearly twice its length; at exactly 2^22, the control, it is
/// its length. Five runs of each, alternating, a fresh server of a 2 GiB
/// ceiling each, the statements' charge read every 10 ms. The control's
/// noise `N` is its largest rise past its highest charge; each run past 2^22
/// may rise past its highest charge by no more than `N` and the larger of
/// 16 MiB and 2% of that charge. Past that, the new buffer's room past the
/// length stood uncharged. The same scene on a build holding no old buffer
/// is the kit's (growth-control.sh): it must fail this line.
#[test]
fn a_list_just_past_a_power_of_two_stands_within_its_highest_charge() {
    let (mut control, mut past) = (Vec::new(), Vec::new());
    for round in 0..5 {
        for (first, into) in [(2_048u64, &mut control), (2_049u64, &mut past)] {
            let server = Server::boot_with(2048, &format!("growth-{round}-{first}"), true);
            let (answer, before, peak, most) = server.run_read(&growth_scene(first), true);
            let want = first * 2_048;
            assert!(
                // Its WHERE drops every row the two UNWINDs make.
                answer.as_ref().is_ok_and(|rows| rows == "[]"),
                "the growth scene of {want} values was not answered: {answer:?}"
            );
            let rise = peak.saturating_sub(before);
            println!("{want} values: rose {} MiB, highest charge {} MiB", rise / MIB, most / MIB);
            into.push((rise as i64 - most as i64, most, rise));
        }
    }
    let noise = control.iter().map(|r| r.0).max().expect("five control runs");
    println!("the control's noise: {} MiB", noise / MIB as i64);
    for (excess, most, rise) in &past {
        let line = noise + (16 * MIB).max(most / 50) as i64;
        assert!(
            *excess <= line,
            "a list just past 2^22 rose {} MiB against a highest charge of {} MiB: {} MiB past it, more than the \
             control's noise of {} MiB and its margin: the new buffer's room stood uncharged",
            rise / MIB,
            most / MIB,
            excess / MIB as i64,
            noise / MIB as i64
        );
    }
}
