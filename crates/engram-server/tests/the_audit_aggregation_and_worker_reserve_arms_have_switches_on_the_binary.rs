// Real sockets, processes, threads and a real clock: whether a realm's
// sessions wait for its share of the workers, and what the audit trail
// counts, is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! Audit aggregation off (`audit_aggregation = false`, remediation plan M28)
//! and the reserve-based share of the engine workers
//! (`realm_worker_reserve`, ledger L-1367) are measurement levers that a
//! program set by name, through the library or the C library, and the server
//! binary had no switch for (ledger L-1686): a comparison run on the binary
//! could neither take audit aggregation out nor switch the reserve on. Now
//! `--no-audit-aggregation` and `--realm-worker-reserve N` are those levers
//! on its command line.
//!
//! Each arm is told apart from the default by what it does, read off the
//! binary's counters line: a principal's repeated denial is counted into one
//! record with aggregation on and is a record each time with it off; and a
//! lone busy tenant among three on four workers is held to one worker under
//! the uniform share and runs on two under the reserve. Each is said at boot
//! as the weakened default it is. A reserve that keeps no worker for anyone
//! (`0`, or beside `--no-realm-worker-share`) is refused before the data
//! directory is locked and the port bound, under any profile; the production
//! profile refuses both arms the same way (`the_configuration_file.rs`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_cypher::Value;
use engram_test_tls::pki;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The engine workers: with three tenants' realms served, the uniform share
/// holds one realm to max(1, ⌊3/2⌋) = 1 of them, and the reserve lets a lone
/// busy one run on 4 − (3 − 1) = 2.
const WORKERS: usize = 4;

/// Realm 1's sessions, each running [`BOUNDED`] [`RUNS`] times at once: as
/// many as the reserve lets a lone busy tenant run on, one more than the
/// uniform share.
const SESSIONS: usize = 2;
const RUNS: usize = 2;

/// A product of two lists none of which passes its filter: long enough that
/// the sessions' statements meet each other, bounded so each ends.
const BOUNDED: &str =
    "UNWIND range(1, 900) AS a UNWIND range(1, 900) AS b WITH a, b WHERE a + b < 0 RETURN count(*) AS n";

/// A write, which a reader of the graph is denied.
const DENIED: &str = "CREATE (:Junk)";

/// A server's directories — its configuration, verifiers, keystore, trail
/// and beacons — removed on drop.
struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-binary-arms-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    /// `rel` as a TOML literal string, its separators forward.
    fn lit(&self, rel: &str) -> String {
        format!("'{}'", self.p(rel).display()).replace('\\', "/")
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Three tenants — realm 1, the default coordinate, read by `alice`, and
/// realms 2 and 3, declared, read by `bob` and `carol` — each reader denied
/// every write; an audit trail kept, under a keystore unlocked by a file; and
/// the harness's TLS. Written to `conf/engram.toml`, whose path is returned.
fn configuration(d: &Dirs) -> PathBuf {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let mut text = format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n\n{}\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n[[namespace]]\nrealm = 3\nnamespace = 1\n\n",
        d.lit("conf/keystore"),
        d.lit("conf/unlock"),
        d.lit("audit"),
        d.lit("beacons/beacons"),
        pki().tls_section(),
    );
    for (who, realm) in [("alice", 1), ("bob", 2), ("carol", 3)] {
        text.push_str(&format!(
            "[[auth.role]]\nname = \"reader{realm}\"\n\
             [[auth.grant]]\nrole = \"reader{realm}\"\naction = \"read\"\nresource = \"realm:{realm}\"\n\
             [[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = [{realm}]\nroles = [\"reader{realm}\"]\n",
            d.p("secrets/pw.phc").display().to_string().replace('\\', "/"),
        ));
    }
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, text).expect("write the configuration");
    config
}

/// The shipped binary serving [`configuration`] over TLS on [`WORKERS`]
/// workers, with `flags`, printing its counters line every second; killed on
/// drop.
struct Binary {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    said: Vec<String>,
}

impl Binary {
    fn start(d: &Dirs, flags: &[&str]) -> Binary {
        use std::io::BufRead;
        let config = configuration(d);
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--config")
            .arg(&config)
            .args(["--workers", &WORKERS.to_string(), "--read-timeout-secs", "120"])
            .args(flags)
            .env("ENGRAM_STATS_SECS", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("run the server");
        let (tx, lines) = std::sync::mpsc::channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Binary {
            child,
            lines,
            said: Vec::new(),
        }
    }

    /// The address `listening on` names, once the binary says it.
    fn listening(&mut self) -> SocketAddr {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            match self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(l) => {
                    let at = l.contains("listening on").then(|| l.rsplit("://").next().and_then(|a| a.trim().parse().ok()));
                    self.said.push(l);
                    if let Some(addr) = at {
                        return addr.expect("`listening on` names an address");
                    }
                }
                Err(_) => panic!("the server never listened:\n{}", self.said.join("\n")),
            }
        }
    }

    /// The most `counter` any counters line said, over the lines said from
    /// the boot to `window` from now: a count only grows, and the line is
    /// said within a second of a change, so the most is the count the
    /// statements left.
    fn counted(&mut self, counter: &str, window: Duration) -> u64 {
        let key = format!("{counter}=");
        let mut most = 0u64;
        let mut seen = false;
        let mut read = |l: &str| {
            if let Some((_, body)) = l.split_once(" counters: ") {
                if let Some(n) = body.split_whitespace().find_map(|kv| kv.strip_prefix(key.as_str())).and_then(|n| n.parse::<u64>().ok()) {
                    most = most.max(n);
                    seen = true;
                }
            }
        };
        for l in &self.said {
            read(l);
        }
        let until = Instant::now() + window;
        while let Ok(l) = self.lines.recv_timeout(until.saturating_duration_since(Instant::now())) {
            read(&l);
            self.said.push(l);
        }
        assert!(seen, "no counters line named {counter}:\n{}", self.said.join("\n"));
        most
    }

    /// How many times the boot said `line` as a weakened default.
    fn said_weakened(&self, line: &str) -> usize {
        self.said.iter().filter(|l| l.contains(&format!("WEAKENED DEFAULT: {line}"))).count()
    }
}

impl Drop for Binary {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A session logged on as `who`, over TLS through the harness.
fn session(addr: SocketAddr, who: &str) -> engram_test_tls::Client {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match engram_test_tls::connect_with_credentials(addr, who, "pw") {
            Ok(c) => return c,
            Err(e) if Instant::now() >= deadline => panic!("{who} could not log on: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Realm 1's [`SESSIONS`] sessions each run [`BOUNDED`] [`RUNS`] times, all
/// at once, while realms 2 and 3 are logged on and idle: every answer.
fn one_realm_runs(addr: SocketAddr) -> Vec<Vec<Value>> {
    let idle: Vec<engram_test_tls::Client> = [("bob", 2), ("carol", 3)]
        .into_iter()
        .map(|(who, _)| {
            let mut c = session(addr, who);
            assert_eq!(c.query("RETURN 1 AS n").expect(who), vec![Value::List(vec![Value::Int(1)].into())]);
            c
        })
        .collect();
    let sessions: Vec<engram_test_tls::Client> = (0..SESSIONS).map(|_| session(addr, "alice")).collect();
    let barrier = std::sync::Barrier::new(SESSIONS);
    let answers = std::thread::scope(|s| {
        let runs: Vec<_> = sessions
            .into_iter()
            .map(|mut a| {
                let barrier = &barrier;
                s.spawn(move || {
                    barrier.wait();
                    (0..RUNS).flat_map(|_| a.query(BOUNDED).expect("alice's statement")).collect::<Vec<Value>>()
                })
            })
            .collect();
        runs.into_iter().map(|r| r.join().expect("a session")).collect()
    });
    drop(idle);
    answers
}

/// THE RESERVE HAS A SWITCH. Started with `--realm-worker-reserve 2`, the
/// binary runs a lone busy tenant among three on the two workers its idle
/// neighbours leave, holding none of its turns; started without it, the
/// uniform share holds the same statements to one worker, which proves they
/// met. The reserve is said at boot as the weakened default it is.
#[test]
fn a_binary_started_with_a_worker_reserve_runs_a_lone_busy_tenant_on_the_workers_its_neighbours_leave() {
    let zero = vec![Value::List(vec![Value::Int(0)].into()); RUNS];
    let mut arms = Vec::new();
    for flags in [&[][..], &["--realm-worker-reserve", "2"][..]] {
        let d = Dirs::new("reserve");
        let mut server = Binary::start(&d, flags);
        let addr = server.listening();
        let answered = one_realm_runs(addr);
        assert!(answered.iter().all(|a| *a == zero), "{flags:?}: {answered:?}");
        let held = server.counted("turns_held_at_share", Duration::from_secs(3));
        arms.push((held, server.said_weakened("realm_worker_reserve = 2"), server.said.join("\n")));
    }
    let (uniform, reserve) = (&arms[0], &arms[1]);
    assert!(
        uniform.0 > 0,
        "under the uniform share none of realm 1's {SESSIONS} sessions' turns was held at its share of one \
         worker: the statements never met, so this proves nothing"
    );
    assert_eq!(
        reserve.0, 0,
        "the binary started with --realm-worker-reserve 2 held {} turn(s) of the lone busy realm at its share (the \
         uniform share held {}):\n{}",
        reserve.0, uniform.0, reserve.2
    );
    assert_eq!(uniform.1, 0, "the binary without the reserve said it as a weakened default:\n{}", uniform.2);
    assert_eq!(reserve.1, 1, "the binary with the reserve did not say it once, as a weakened default:\n{}", reserve.2);
}

/// AUDIT AGGREGATION HAS A SWITCH. Started with `--no-audit-aggregation`,
/// the binary's trail takes each of a principal's repeated denials as a
/// record of its own and counts none into an interval's; started without it,
/// the same denials are counted, which proves they repeated. The arm is said
/// at boot as the weakened default it is.
#[test]
fn a_binary_started_without_audit_aggregation_counts_no_repeated_refusal() {
    const DENIALS: usize = 4;
    let mut arms = Vec::new();
    for flags in [&[][..], &["--no-audit-aggregation"][..]] {
        let d = Dirs::new("aggregation");
        let mut server = Binary::start(&d, flags);
        let addr = server.listening();
        let mut alice = session(addr, "alice");
        for _ in 0..DENIALS {
            let e = alice.query(DENIED).expect_err("a reader's write is denied");
            assert!(e.to_string().contains("Forbidden"), "{flags:?}: the write was refused, but not denied: {e}");
        }
        drop(alice);
        let repeats = server.counted("audit_repeats_counted", Duration::from_secs(3));
        arms.push((repeats, server.said_weakened("audit_aggregation = false"), server.said.join("\n")));
    }
    let (on, off) = (&arms[0], &arms[1]);
    assert!(
        on.0 + 1 >= DENIALS as u64,
        "with aggregation on, {} of alice's {DENIALS} repeated denials were counted:\n{}",
        on.0,
        on.2
    );
    assert_eq!(off.0, 0, "the binary started with --no-audit-aggregation counted {} repeated denial(s):\n{}", off.0, off.2);
    assert_eq!(on.1, 0, "the binary with aggregation on said audit_aggregation = false:\n{}", on.2);
    assert_eq!(off.1, 1, "the binary with aggregation off did not say it once, as a weakened default:\n{}", off.2);
}

/// The binary run with `args` until it exits, or for at most 60 s: its exit
/// status and everything it said. A binary that says it is listening is
/// killed, and `None` is its status.
fn exited(args: &[&std::ffi::OsStr]) -> (Option<i32>, String) {
    use std::io::BufRead;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run the server");
    let mut said = Vec::new();
    let err = child.stderr.take().expect("stderr");
    let (tx, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in std::io::BufReader::new(err).lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(l) => {
                let listening = l.contains("listening on");
                said.push(l);
                if listening {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (None, said.join("\n"));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return (child.wait().expect("status").code(), said.join("\n"));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                panic!("the binary neither exited nor listened within 60 s:\n{}", said.join("\n"));
            }
        }
    }
}

/// A reserve that keeps no worker for anyone — `0`, or any number beside
/// `--no-realm-worker-share`, under which no realm is counted for it to
/// weigh — is refused under any profile with exit status 2, naming the
/// setting, before the data directory is locked and the port bound.
#[test]
fn a_binary_refuses_a_reserve_that_keeps_no_worker_before_its_lock_and_its_port() {
    let cases: &[(&[&str], &[&str])] = &[
        (&["--realm-worker-reserve", "0"], &["realm_worker_reserve = 0"]),
        (
            &["--realm-worker-reserve", "2", "--no-realm-worker-share"],
            &["realm_worker_reserve = 2", "realm_worker_share = false"],
        ),
    ];
    for (flags, named) in cases {
        let d = Dirs::new("refused");
        let config = d.p("conf/engram.toml");
        std::fs::write(&config, pki().unauthenticated_config()).expect("write the configuration");
        let data = d.p("data");
        let mut args: Vec<&std::ffi::OsStr> =
            vec!["127.0.0.1:0".as_ref(), "--config".as_ref(), config.as_os_str(), "--data-dir".as_ref(), data.as_os_str()];
        args.extend(flags.iter().map(std::ffi::OsStr::new));
        let (status, said) = exited(&args);
        assert_eq!(status, Some(2), "{flags:?}: the binary was not refused with exit status 2:\n{said}");
        for n in *named {
            assert!(said.contains(n), "{flags:?}: the refusal does not name {n}:\n{said}");
        }
        assert!(!data.exists(), "{flags:?}: the data directory was made before the refusal");
        assert!(!Path::new(&d.p("data.audit")).exists(), "{flags:?}: the trail was opened before the refusal");
    }
}

/// The refusal of `--realm-worker-reserve 0` gives a remedy the binary
/// takes. It said "or `none` for the uniform share", and the binary refuses
/// `--realm-worker-reserve none`, a number that does not parse: `none` is
/// the setting's value only where it is set by name, in the library and the
/// C library. One refusal serves every surface, so it says what holds on
/// each: leave the setting out, which on the binary is leaving the flag out.
#[test]
fn the_refusal_of_a_reserve_of_none_gives_a_remedy_the_binary_takes() {
    let d = Dirs::new("remedy");
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, pki().unauthenticated_config()).expect("write the configuration");
    let line = |reserve: &str| -> Vec<std::ffi::OsString> {
        vec![
            "127.0.0.1:0".into(),
            "--config".into(),
            config.clone().into(),
            "--realm-worker-reserve".into(),
            reserve.into(),
        ]
    };
    let run = |args: Vec<std::ffi::OsString>| exited(&args.iter().map(|a| a.as_os_str()).collect::<Vec<_>>());
    let (status, said) = run(line("0"));
    assert_eq!(status, Some(2), "a reserve of 0 was not refused with exit status 2:\n{said}");
    assert!(said.contains("realm_worker_reserve = 0"), "the refusal does not name the reserve of 0:\n{said}");
    // The binary takes no `none` after the flag: an advice to give it there
    // is advice the binary refuses.
    let (none, none_said) = run(line("none"));
    assert_eq!(none, Some(2), "the binary took `--realm-worker-reserve none`:\n{none_said}");
    assert!(
        said.contains("leave the setting out"),
        "the refusal of a reserve of 0 does not say how a binary's user has the uniform share:\n{said}"
    );
    assert!(
        said.matches("`none`").count() == said.matches("`none`, where it is set by name").count(),
        "the refusal of a reserve of 0 offers `none` as a value without saying it is taken only by name, and the \
         binary refuses it after --realm-worker-reserve:\n{said}"
    );
}
