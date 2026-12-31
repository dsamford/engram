#![allow(clippy::disallowed_methods)]
//! No statement text reaches a log line (remediation gate G9; the posture
//! review's finding that statement text reached stderr for any client).
//!
//! A statement is the client's text. Its literals are user data — a
//! password, a list of ids — and a control character in it is a forged log
//! line: a `\r` rewrites the line an operator's terminal shows, an escape
//! sequence recolours or clears it. So every diagnostic that names a
//! statement writes its SHAPE: each literal a placeholder, each control
//! character escaped. The text itself is written only when the configuration
//! file says so by name, a weakened default.
//!
//! And the diagnostics are the configuration's: under a configuration file
//! the `ENGRAM_TRACE_*` environment variables are ignored, and said to be.
//!
//! Each test runs the shipped binary and reads everything it prints.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_test_tls::{Stream, pki};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-no-text-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("dir");
        Scratch(root)
    }
    fn write(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::write(&p, text).expect("write");
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The shipped binary, in memory, under `config`, with `env` set — and every
/// line it prints on stderr.
struct Server {
    child: Child,
    lines: Receiver<String>,
    said: Vec<String>,
    addr: SocketAddr,
}

impl Server {
    fn start(config: &Path, env: &[(&str, &str)]) -> Server {
        Server::start_with(config, env, &[])
    }

    /// [`Server::start`], with `args` on its command line too.
    fn start_with(config: &Path, env: &[(&str, &str)], args: &[&str]) -> Server {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        cmd.arg("127.0.0.1:0")
            .arg("--config")
            .arg(config)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // Whatever the environment running the tests carries, only what this
        // test sets is set.
        for v in ["ENGRAM_TRACE_STATEMENTS", "ENGRAM_TRACE_COUNTERS", "ENGRAM_TRACE_PLAN", "ENGRAM_TRACE_MARKER"] {
            cmd.env_remove(v);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn the server");
        let (tx, lines) = channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let mut s = Server {
            child,
            lines,
            said: Vec::new(),
            addr: "127.0.0.1:1".parse().expect("addr"),
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        let line = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match s.lines.recv_timeout(left) {
                Ok(l) => {
                    s.said.push(l.clone());
                    if l.contains("listening on") {
                        break l;
                    }
                }
                Err(_) => {
                    let _ = s.child.kill();
                    panic!("the server never listened:\n{}", s.said.join("\n"));
                }
            }
        };
        s.addr = line.rsplit("://").next().expect("an address").trim().parse().expect("the address");
        s
    }

    /// Stop the server and return everything it said.
    fn stop(mut self) -> Vec<String> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        while let Ok(l) = self.lines.recv_timeout(Duration::from_millis(500)) {
            self.said.push(l);
        }
        std::mem::take(&mut self.said)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ─── Wire ───────────────────────────────────────────────────────────────────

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
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

/// The next message's tag; `None` when the connection closes first.
fn read_tag(sock: &mut impl Read) -> Option<u8> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some(tag);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// Say HELLO to a server with authentication off, run `query` and pull every
/// row: the tags of the replies, up to the PULL's SUCCESS or the connection's
/// close.
fn run(addr: SocketAddr, query: &str) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), Some(0x70), "HELLO is answered");
    sock.write_all(&msg(0x6A, vec![map(&[])])).expect("logon");
    assert_eq!(read_tag(&mut sock), Some(0x70), "LOGON is answered");
    let mut b = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let mut tags = Vec::new();
    while let Some(t) = read_tag(&mut sock) {
        tags.push(t);
        if tags.len() > 1 && t != 0x71 {
            break;
        }
    }
    tags
}

/// Authentication off, and the harness's `[tls]`: the server is served as a
/// deployment is, and these tests' subject is what it logs.
fn off() -> String {
    pki().unauthenticated_config()
}

/// The literals the statements below carry, none of which may reach a line.
const PLANTED: [&str; 4] = ["hunter2-planted", "hunter2-in-a-comment", "424242", "31337"];

/// A statement carrying a secret literal, a number, a list of numbers, a
/// secret in a comment, a `\r` between its tokens, and an identifier holding
/// a carriage return and the escape sequence that clears a terminal line.
const HOSTILE: &str = "/* engram:trace */ /* hunter2-in-a-comment */ RETURN 'hunter2-planted' AS secret,\r \
                       424242 AS pin, [31337, 27182] AS ids, 1 AS `x\r\u{1b}[2Kforged`";

/// What the log may say of [`HOSTILE`]: its shape.
const HOSTILE_SHAPE: &str = "RETURN ? AS secret, ? AS pin, [?×2] AS ids, ? AS `x\\r\\u{1b}[2Kforged`";

/// A pattern for [`AGGREGATE`] to find.
const SEED: &str = "CREATE (:P {name: 1})-[:R]->(:Q)";

/// A counted hop, which the engine plans as a count fold — a statement the
/// plan dump writes a `[fold]` line for, as it writes none for [`HOSTILE`].
const AGGREGATE: &str = "MATCH (a:P)-[:R]->(b:Q) RETURN a.name, count(b)";

/// [`AGGREGATE`] binding a name that holds a carriage return and the escape
/// sequence that clears a terminal line: the name the `[fold]` line prints.
const HOSTILE_AGGREGATE: &str = "MATCH (`a\r\u{1b}[2Kx`:P)-[:R]->(b:Q) RETURN `a\r\u{1b}[2Kx`.name, count(b)";

/// A `P` with two `R`s out to `Q`s, for [`PEAK`] to find.
const SEED_PATHS: &str = "CREATE (a:P {name: 2})-[:R]->(:Q), (a)-[:R]->(:Q)";

/// Two paths from one start, counted: a statement the engine plans by
/// searching the orderings of its paths — the one the plan dump writes its
/// `[plan]` lines for, as it writes none for [`AGGREGATE`].
const PEAK: &str = "MATCH (a:P)-[:R]->(b:Q), (a)-[:R]->(c:Q) RETURN count(*)";

/// [`PEAK`] with its start named by a carriage return and the escape sequence
/// that clears a terminal line: the name the `[plan]` lines print.
const HOSTILE_PEAK: &str = "MATCH (`a\r\u{1b}[2Kx`:P)-[:R]->(b:Q), (`a\r\u{1b}[2Kx`)-[:R]->(c:Q) RETURN count(*)";

/// Every line holding a planted literal or a raw control character.
fn leaks(said: &[String]) -> Vec<&String> {
    said.iter()
        .filter(|l| PLANTED.iter().any(|p| l.contains(p)) || l.chars().any(char::is_control))
        .collect()
}

#[test]
fn a_traced_statement_is_logged_as_its_shape_with_control_characters_escaped() {
    let d = Scratch::new("shape");
    let config = d.write(
        "engram.toml",
        &format!("{}\n[trace]\nmarker = true\n\n[diagnostics]\ntrace_statements = true\ntrace_plan = true\n", off()),
    );
    let server = Server::start(&config, &[]);
    let tags = run(server.addr, HOSTILE);
    let seeded = run(server.addr, SEED);
    let counted = run(server.addr, HOSTILE_AGGREGATE);
    let said = server.stop();
    let log = said.join("\n");
    assert_eq!(tags, [0x70, 0x71, 0x70], "the statement ran and streamed its row:\n{log}");
    assert_eq!(seeded, [0x70, 0x70], "the seed ran:\n{log}");
    assert_eq!(counted, [0x70, 0x71, 0x70], "the aggregate ran and streamed its row:\n{log}");

    let leaked = leaks(&said);
    assert!(leaked.is_empty(), "statement text reached the log: {leaked:#?}");
    // The statement is named — every diagnostic that was asked for wrote its
    // line — by its shape.
    let received = said
        .iter()
        .find(|l| l.starts_with("[bolt] conn ") && l.contains(" RUN "))
        .unwrap_or_else(|| panic!("trace_statements wrote no line for the statement:\n{log}"));
    assert!(received.ends_with(&format!(" RUN {HOSTILE_SHAPE}")), "{received:?}");
    let header = said
        .iter()
        .find(|l| l.starts_with("[trace-counters] conn "))
        .unwrap_or_else(|| panic!("the marked statement was not traced:\n{log}"));
    assert!(header.ends_with(&format!(": {HOSTILE_SHAPE}")), "{header:?}");
    // The plan dump prints the names the statement binds, escaped.
    let fold = said
        .iter()
        .find(|l| l.starts_with("[fold] "))
        .unwrap_or_else(|| panic!("trace_plan wrote no [fold] line for the aggregate:\n{log}"));
    assert!(fold.contains("a\\r\\u{1b}[2Kx-[R]->b"), "{fold:?}");
    // And the boot said what it was running with.
    assert!(
        said.iter().any(|l| l.contains("WEAKENED DEFAULT: diagnostics.trace_statements")),
        "the diagnostic is not reported as a weakened default:\n{log}"
    );
}

/// With no configuration file the variables still switch their diagnostics
/// on — an operator's shell is theirs — but never the text, and each one on
/// is a weakened default, printed at boot and in the configuration's audit
/// record and digest. Under a file, the file decides and each set variable is
/// named in a notice.
#[test]
fn the_trace_diagnostic_variables_count_only_without_a_configuration_file_and_are_reported() {
    let addr: SocketAddr = "127.0.0.1:7687".parse().expect("addr");
    let mut defaults = engram_server::config::SecurityConfig::default();
    let untouched = defaults.digest();
    let notices = defaults.adopt_diagnostic_variables(|v| v == "ENGRAM_TRACE_STATEMENTS");
    assert!(notices.is_empty(), "{notices:?}");
    let d = defaults.diagnostics;
    assert!(d.trace_statements && !d.trace_counters && !d.trace_plan && !d.trace_statement_text, "{d:?}");
    assert!(
        defaults
            .weakened(addr)
            .iter()
            .any(|w| w.starts_with("diagnostics.trace_statements (by ENGRAM_TRACE_STATEMENTS")),
        "{:?}",
        defaults.weakened(addr)
    );
    assert_ne!(defaults.digest(), untouched, "the digest covers the diagnostics");

    let mut filed = engram_server::config::SecurityConfig::parse("[diagnostics]\ntrace_statement_text = true\n")
        .expect("parses");
    filed.source = Some(PathBuf::from("engram.toml"));
    let notices = filed.adopt_diagnostic_variables(|_| true);
    assert_eq!(notices.len(), 3, "{notices:?}");
    let d = filed.diagnostics;
    assert!(!d.trace_statements && !d.trace_counters && !d.trace_plan && d.trace_statement_text, "{d:?}");
    assert!(
        filed.weakened(addr).iter().any(|w| w.starts_with("diagnostics.trace_statement_text:")),
        "{:?}",
        filed.weakened(addr)
    );
    assert!(
        engram_server::config::SecurityConfig::parse("[diagnostics]\ntrace_statment_text = true\n").is_err(),
        "a misspelt diagnostic refuses the boot"
    );
}

#[test]
fn the_trace_diagnostic_variables_are_ignored_under_a_configuration_file() {
    let d = Scratch::new("env");
    let config = d.write("engram.toml", &off());
    let vars = ["ENGRAM_TRACE_STATEMENTS", "ENGRAM_TRACE_COUNTERS", "ENGRAM_TRACE_PLAN"];
    let server = Server::start(&config, &vars.map(|v| (v, "1")));
    let tags = run(server.addr, HOSTILE);
    // HOSTILE never reaches the planner's dumps, so two statements that do:
    // with the variable honoured, the first writes a `[fold]` line and the
    // second, which the ordering search plans, `[plan]` lines.
    let seeded = run(server.addr, SEED);
    let counted = run(server.addr, AGGREGATE);
    let seeded_paths = run(server.addr, SEED_PATHS);
    let searched = run(server.addr, PEAK);
    let said = server.stop();
    let log = said.join("\n");
    assert_eq!(tags, [0x70, 0x71, 0x70], "the statement ran and streamed its row:\n{log}");
    assert_eq!(seeded, [0x70, 0x70], "the seed ran:\n{log}");
    assert_eq!(counted, [0x70, 0x71, 0x70], "the aggregate ran and streamed its row:\n{log}");
    assert_eq!(seeded_paths, [0x70, 0x70], "the second seed ran:\n{log}");
    assert_eq!(searched, [0x70, 0x71, 0x70], "the searched count ran and streamed its row:\n{log}");

    let traced: Vec<&String> = said
        .iter()
        .filter(|l| {
            (l.starts_with("[bolt] conn ") && l.contains(" RUN "))
                || l.starts_with("[trace-counters]")
                || l.starts_with("[trace-events]")
                || l.starts_with("[plan]")
                || l.starts_with("[fold]")
        })
        .collect();
    assert!(
        traced.is_empty(),
        "an ENGRAM_TRACE_* variable switched a diagnostic on under a configuration file: {traced:#?}"
    );
    let leaked = leaks(&said);
    assert!(leaked.is_empty(), "statement text reached the log: {leaked:#?}");
    // Ignored, and said to be: an operator who set one is owed the reason
    // their diagnostics stopped.
    for v in vars {
        assert!(
            said.iter().any(|l| l.contains(v) && l.contains("IGNORED") && l.contains("[diagnostics]")),
            "the boot did not say {v} is ignored, or where the switch now is:\n{log}"
        );
    }
}

/// The lines a plan dump wrote for the ordering a search chose.
fn plan_lines(said: &[String]) -> Vec<&String> {
    said.iter().filter(|l| l.starts_with("[plan]")).collect()
}

/// The ordering search's dump is a diagnostic like the others: written when
/// the configuration's `trace_plan` says so, and not when only the
/// environment does under a configuration file. Both halves run a statement
/// the search plans, so the second cannot pass by running none.
#[test]
fn the_ordering_search_is_dumped_only_when_trace_plan_is_on() {
    let d = Scratch::new("plan-on");
    let on = d.write("on.toml", &format!("{}\n[diagnostics]\ntrace_plan = true\n", off()));
    let server = Server::start(&on, &[]);
    let seeded = run(server.addr, SEED_PATHS);
    let counted = run(server.addr, PEAK);
    let said = server.stop();
    let log = said.join("\n");
    assert_eq!(seeded, [0x70, 0x70], "the seed ran:\n{log}");
    assert_eq!(counted, [0x70, 0x71, 0x70], "the count ran and streamed its row:\n{log}");
    assert!(
        said.iter().any(|l| l.starts_with("[plan] seed=")),
        "trace_plan wrote no [plan] line for the statement the search planned:\n{log}"
    );

    let off = d.write("off.toml", &off());
    let server = Server::start(&off, &[("ENGRAM_TRACE_PLAN", "1")]);
    let seeded = run(server.addr, SEED_PATHS);
    let counted = run(server.addr, PEAK);
    let said = server.stop();
    let log = said.join("\n");
    assert_eq!(seeded, [0x70, 0x70], "the seed ran:\n{log}");
    assert_eq!(counted, [0x70, 0x71, 0x70], "the count ran and streamed its row:\n{log}");
    let planned = plan_lines(&said);
    assert!(
        planned.is_empty(),
        "ENGRAM_TRACE_PLAN dumped the ordering search under a configuration file: {planned:#?}"
    );
}

/// What the dump writes is the ordering the search chose — its seed and each
/// path in turn — by the names the statement binds, escaped: a name holding
/// a carriage return and an escape sequence reaches the line as escapes.
#[test]
fn trace_plan_writes_the_ordering_the_search_chose() {
    let d = Scratch::new("plan-names");
    let config = d.write("engram.toml", &format!("{}\n[diagnostics]\ntrace_plan = true\n", off()));
    let server = Server::start(&config, &[]);
    let seeded = run(server.addr, SEED_PATHS);
    let counted = run(server.addr, HOSTILE_PEAK);
    let said = server.stop();
    let log = said.join("\n");
    assert_eq!(seeded, [0x70, 0x70], "the seed ran:\n{log}");
    assert_eq!(counted, [0x70, 0x71, 0x70], "the count ran and streamed its row:\n{log}");

    let leaked = leaks(&said);
    assert!(leaked.is_empty(), "statement text reached the log: {leaked:#?}");
    let chosen = said
        .iter()
        .find(|l| l.starts_with("[plan] seed="))
        .unwrap_or_else(|| panic!("trace_plan wrote no [plan] line for the statement the search planned:\n{log}"));
    assert!(chosen.starts_with("[plan] seed=a\\r\\u{1b}[2Kx rows=1 paths=2 "), "{chosen:?}");
    let paths: Vec<&String> = plan_lines(&said).into_iter().filter(|l| l.starts_with("[plan]   ")).collect();
    assert_eq!(paths.len(), 2, "one line per path of the ordering: {paths:#?}");
    for (i, l) in paths.iter().enumerate() {
        assert!(l.starts_with(&format!("[plan]   {i}: a\\r\\u{{1b}}[2Kx-[R]->")), "{l:?}");
    }
}

/// `[diagnostics] trace_counters` traces every statement — no marker asks
/// for it — and writes the counters it records: on, a plain statement's
/// trace is in the log, under its shape; off, the same statement leaves
/// none.
#[test]
fn trace_counters_traces_every_statement_with_its_counters() {
    let d = Scratch::new("counters");
    for (on, config) in [
        (true, d.write("on.toml", &format!("{}\n[diagnostics]\ntrace_counters = true\n", off()))),
        (false, d.write("off.toml", &off())),
    ] {
        let server = Server::start(&config, &[]);
        let tags = run(server.addr, "RETURN 1 AS one");
        let said = server.stop();
        let log = said.join("\n");
        assert_eq!(tags, [0x70, 0x71, 0x70], "the statement ran and streamed its row:\n{log}");
        let traced: Vec<&String> = said.iter().filter(|l| l.starts_with("[trace-counters] conn ")).collect();
        if on {
            assert!(
                traced.iter().any(|l| l.ends_with(": RETURN ? AS one")),
                "trace_counters traced no statement, or not under its shape:\n{log}"
            );
        } else {
            assert!(traced.is_empty(), "a statement was traced with trace_counters off: {traced:#?}");
        }
    }
}

/// `[diagnostics] trace_statement_text` writes a traced statement's text in
/// place of its shape: with it, the line `trace_statements` writes carries
/// the literal the client sent; without it, the same statement's line
/// carries its shape and the literal reaches no line.
#[test]
fn trace_statement_text_writes_a_traced_statements_text_instead_of_its_shape() {
    const SENT: &str = "RETURN 'shown-literal-7781' AS v";
    let d = Scratch::new("text");
    for (text, name) in [(true, "text.toml"), (false, "shape.toml")] {
        let extra = if text { "trace_statement_text = true\n" } else { "" };
        let config = d.write(name, &format!("{}\n[diagnostics]\ntrace_statements = true\n{extra}", off()));
        let server = Server::start(&config, &[]);
        let tags = run(server.addr, SENT);
        let said = server.stop();
        let log = said.join("\n");
        assert_eq!(tags, [0x70, 0x71, 0x70], "the statement ran and streamed its row:\n{log}");
        let received = said
            .iter()
            .find(|l| l.starts_with("[bolt] conn ") && l.contains(" RUN "))
            .unwrap_or_else(|| panic!("trace_statements wrote no line for the statement:\n{log}"));
        if text {
            assert!(received.ends_with(&format!(" RUN {SENT}")), "the statement's text was not written: {received:?}");
        } else {
            assert!(received.ends_with(" RUN RETURN ? AS v"), "the statement's shape was not written: {received:?}");
            assert!(!log.contains("shown-literal-7781"), "the literal reached the log without trace_statement_text:\n{log}");
        }
    }
}

// ─── A client's text other than a statement ─────────────────────────────────

/// A carriage return, a line feed and the escape sequence that clears a
/// terminal line: what a client puts in a principal's name, a driver's user
/// agent or a name its statement chooses, to forge the log's next line.
const FORGED: &str = "t\r\n\u{1b}[2Kforged";

/// [`FORGED`] as a line may carry it.
const FORGED_ESCAPED: &str = "t\\r\\n\\u{1b}[2Kforged";

/// The password of the local account named [`FORGED`].
const FORGED_PASSWORD: &str = "pw-of-the-forged-account";

/// An authenticating server whose one local account is named [`FORGED`], a
/// reader of realm 1, serving the embedding provider `provider` (an
/// `--embed-provider` spec) — and the scratch directory it keeps its keys,
/// audit trail and data in.
fn forged_account_server(tag: &str, provider: &str) -> (Server, Scratch) {
    let d = Scratch::new(tag);
    for dir in ["data", "keys", "audit", "beacons"] {
        std::fs::create_dir_all(d.0.join(dir)).expect("dir");
    }
    let phc = engram_authz::hash_password(FORGED_PASSWORD, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
        .expect("hash");
    let verifier = d.write("forged.phc", &format!("{phc}\n"));
    let lit = |rel: &str| format!("'{}'", d.0.join(rel).display());
    let config = d.write(
        "engram.toml",
        &format!(
            "[auth]\nbootstrap_minutes = 0\n\n\
             [[auth.local]]\nsubject = \"t\\r\\n\\u001B[2Kforged\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"reader\"]\n\n\
             [[auth.role]]\nname = \"reader\"\n\n\
             [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n\
             [keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n\
             [encryption]\nat_rest = false\n\n\
             [audit]\ndir = {}\nbeacons = {}\n\n{}",
            verifier.display(),
            lit("keys/keystore"),
            lit("keys/unlock"),
            lit("audit"),
            lit("beacons/beacons"),
            pki().tls_section(),
        ),
    );
    let data = d.0.join("data");
    let server = Server::start_with(
        &config,
        &[],
        &["--data-dir", &data.to_string_lossy(), "--embed-provider", provider],
    );
    (server, d)
}

/// A loopback port nothing listens on: a provider there is down.
fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr").port()
}

/// A connection that says HELLO with a user agent of [`FORGED`], then LOGON
/// with the basic scheme as `principal`: the socket, and the LOGON's reply.
fn forged_logon(addr: SocketAddr, principal: &str, password: &str) -> (Stream, Option<u8>) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[("user_agent", Value::Str(FORGED.into()))])]))
        .expect("hello");
    assert_eq!(read_tag(&mut sock), Some(0x70), "HELLO is answered");
    let logon = map(&[
        ("scheme", Value::Str("basic".into())),
        ("principal", Value::Str(principal.into())),
        ("credentials", Value::Str(password.into())),
    ]);
    sock.write_all(&msg(0x6A, vec![logon])).expect("logon");
    let answer = read_tag(&mut sock);
    (sock, answer)
}

/// RUN `query` with `params` and PULL every row on `sock`: the tags of the
/// replies, up to the PULL's answer.
fn run_on(sock: &mut Stream, query: &str, params: &[(&str, Value)]) -> Vec<u8> {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(params), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let mut tags = Vec::new();
    while let Some(t) = read_tag(sock) {
        tags.push(t);
        if tags.len() > 1 && t != 0x71 {
            break;
        }
    }
    tags
}

/// A stand-in embedding provider on a loopback port that answers every
/// request with one two-coordinate vector, until the test ends.
fn answering_provider() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in l.incoming() {
            let Ok(stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 {
                    break;
                }
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; len];
            let _ = reader.read_exact(&mut body);
            let answer = "{\"data\": [{\"index\": 0, \"embedding\": [1.0, 0.5]}]}";
            let mut w = stream;
            let _ = write!(
                w,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    port
}

/// A principal's name is the client's text: a LOGON chose it, as a token's
/// issuer lets its users choose theirs. A statement that asks a provider
/// that is down names its principal on the line of the failure and on the
/// line of the refusal, escaped; the user agent the HELLO carried, and a
/// refused LOGON's principal, reach no line raw.
#[test]
fn a_forged_subject_and_user_agent_reach_the_log_only_escaped() {
    let provider = format!("name=down,url=http://127.0.0.1:{}/v1,space=s@1,model=m", closed_port());
    let (server, _d) = forged_account_server("forged-down", &provider);
    let (mut sock, answer) = forged_logon(server.addr, FORGED, FORGED_PASSWORD);
    let tags = run_on(&mut sock, "RETURN ai.text.embed('x', 'down') AS v", &[]);
    let (_refused_sock, refused) = forged_logon(server.addr, FORGED, "not-the-password");
    let said = server.stop();
    let log = said.join("\n");
    assert_eq!(answer, Some(0x70), "the account named with control characters logs on:\n{log}");
    assert_eq!(tags.first(), Some(&0x7F), "the provider is down, so the statement fails:\n{log}");
    assert_eq!(refused, Some(0x7F), "a wrong password is refused:\n{log}");

    let leaked = leaks(&said);
    assert!(leaked.is_empty(), "a client's text reached the log raw: {leaked:#?}");
    let principal = format!("principal={FORGED_ESCAPED}@local ");
    for what in ["[engram-server] embed failed: ", "[engram-server] embed not answered: "] {
        assert!(
            said.iter().any(|l| l.starts_with(what) && l.contains(&principal)),
            "no `{what}` line names the principal, escaped:\n{log}"
        );
    }
}

/// The provider's audit line names who asked on every call that succeeds,
/// so the principal it names is escaped there too.
#[test]
fn a_forged_subject_and_user_agent_reach_stderr_escaped_never_raw() {
    let provider = format!("name=pod,url=http://127.0.0.1:{}/v1,space=s@1,model=m", answering_provider());
    let (server, _d) = forged_account_server("forged-pod", &provider);
    let (mut sock, answer) = forged_logon(server.addr, FORGED, FORGED_PASSWORD);
    let tags = run_on(&mut sock, "RETURN ai.text.embed('x', 'pod') AS v", &[]);
    let said = server.stop();
    let log = said.join("\n");
    assert_eq!(answer, Some(0x70), "the account named with control characters logs on:\n{log}");
    assert_eq!(tags, [0x70, 0x71, 0x70], "the provider answered and the row streamed:\n{log}");

    let leaked = leaks(&said);
    assert!(leaked.is_empty(), "a client's text reached the log raw: {leaked:#?}");
    let audit = said
        .iter()
        .find(|l| l.starts_with("[engram-server] embed: "))
        .unwrap_or_else(|| panic!("the call wrote no audit line:\n{log}"));
    assert!(audit.contains(&format!("principal={FORGED_ESCAPED}@local ")), "{audit:?}");
}

/// A refusal can carry what the statement asked for — a space the provider
/// does not serve — beside the principal who asked: both are the client's,
/// and both reach the line escaped.
#[test]
fn a_forged_subject_or_user_agent_reaches_the_log_escaped() {
    let provider = format!("name=down,url=http://127.0.0.1:{}/v1,space=s@1,model=m", closed_port());
    let (server, _d) = forged_account_server("forged-space", &provider);
    let (mut sock, answer) = forged_logon(server.addr, FORGED, FORGED_PASSWORD);
    let tags = run_on(
        &mut sock,
        "RETURN ai.text.embed('x', 'down', {space: $space}) AS v",
        &[("space", Value::Str(FORGED.into()))],
    );
    let said = server.stop();
    let log = said.join("\n");
    assert_eq!(answer, Some(0x70), "the account named with control characters logs on:\n{log}");
    assert_eq!(tags.first(), Some(&0x7F), "a space the provider does not serve is refused:\n{log}");

    let leaked = leaks(&said);
    assert!(leaked.is_empty(), "a client's text reached the log raw: {leaked:#?}");
    let refusal = said
        .iter()
        .find(|l| l.starts_with("[engram-server] embed not answered: ") && l.contains("serves `s@1`"))
        .unwrap_or_else(|| panic!("the refusal wrote no line:\n{log}"));
    assert!(refusal.contains(&format!("principal={FORGED_ESCAPED}@local ")), "{refusal:?}");
    assert!(refusal.contains(&format!("not `{FORGED_ESCAPED}`")), "{refusal:?}");
}

/// The password of the exporting account.
const EXPORTER_PASSWORD: &str = "pw-of-the-exporter";

/// A server under `profile = "production"` with an export directory, its
/// keystore opened by two of three shares, and one local account,
/// `exporter`, holding READ and EXPORT on realm 1 — and the scratch
/// directory it keeps its keys, audit trail and exports in, and the one on
/// another filesystem it keeps its beacons in. `None`, said as a skip, on a
/// machine with no second filesystem, since the production profile refuses
/// beacons on the audit chain's own, and on a platform where the server
/// cannot read the memory the platform holds against it, since it refuses a
/// memory ceiling the server cannot enforce.
fn production_exporter_server(tag: &str) -> Option<(Server, Scratch, Scratch)> {
    // The production profile refuses a memory ceiling the process cannot
    // enforce. Linux, Windows and macOS each have a reader; on a platform
    // with none, no production server boots.
    if !engram_server::memory_ceiling_enforceable() {
        eprintln!(
            "SKIP: this platform gives the server no reading of its memory, so the production profile refuses \
             every boot"
        );
        return None;
    }
    let d = Scratch::new(tag);
    // Not the export directory: the server makes that, its owner's alone,
    // and refuses one already there that others may open.
    for dir in ["keys", "audit"] {
        std::fs::create_dir_all(d.0.join(dir)).expect("dir");
    }
    // The production profile refuses beacons on the audit chain's own
    // filesystem: they are kept on another, where this machine has one.
    let Some(beacons) = another_filesystem(&d.0, tag) else {
        eprintln!("SKIP: no second filesystem for the production profile's beacons");
        return None;
    };
    // The production profile refuses an unlock file kept beside the data,
    // so the keystore is split, by its ceremony.
    let opts = engram_keystore::CreateOptions {
        split: (2, 3),
        ..engram_keystore::CreateOptions::default()
    };
    engram_keystore::Keystore::create_split(
        &d.0.join("keys/keystore"),
        &d.0.join("shares"),
        &engram_crypto::SystemKeyRng::new(),
        opts,
    )
    .expect("the split ceremony");
    let phc = engram_authz::hash_password(EXPORTER_PASSWORD, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
        .expect("hash");
    let verifier = d.write("exporter.phc", &format!("{phc}\n"));
    let lit = |rel: &str| format!("'{}'", d.0.join(rel).display());
    let beacons_at = format!("'{}'", beacons.join("beacons").display());
    let config = d.write(
        "engram.toml",
        &format!(
            "profile = \"production\"\n\n\
             [auth]\nbootstrap_minutes = 0\n\n\
             [[auth.local]]\nsubject = \"exporter\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"exporters\"]\n\n\
             [[auth.role]]\nname = \"exporters\"\n\n\
             [[auth.grant]]\nrole = \"exporters\"\naction = \"read\"\nresource = \"realm:1\"\n\n\
             [[auth.grant]]\nrole = \"exporters\"\naction = \"export\"\nresource = \"realm:1\"\n\n\
             [keys]\nkeystore = {}\nunlock_shares = ['file:{}', 'file:{}']\n\n\
             [audit]\ndir = {}\nbeacons = {}\n\n\
             [export]\ndir = {}\n\n{}",
            verifier.display(),
            lit("keys/keystore"),
            d.0.join("shares/share-1").display(),
            d.0.join("shares/share-3").display(),
            lit("audit"),
            beacons_at,
            lit("exports"),
            pki().tls_section(),
        ),
    );
    let server = Server::start(&config, &[]);
    Some((server, d, Scratch(beacons)))
}

/// A fresh directory on another filesystem from `from`, for the beacons a
/// production server keeps off its audit chain's: under the directory
/// `ENGRAM_TEST_OTHER_FILESYSTEM` names, when it is set, else under this
/// build's scratch directory or, on Unix, `/dev/shm` — the first of them on
/// another filesystem. A filesystem is told by its device on Unix and by its
/// drive elsewhere, apart from the server's own comparison. `None` on a
/// machine where none of them is on another filesystem. A variable that
/// names no directory on another filesystem fails the test: it would turn
/// the positive control it was set for into a skip.
fn another_filesystem(from: &Path, tag: &str) -> Option<PathBuf> {
    fn device(p: &Path) -> Option<String> {
        #[cfg(unix)]
        let d = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(p).ok().map(|m| m.dev().to_string())
        };
        #[cfg(not(unix))]
        let d = std::fs::canonicalize(p)
            .ok()
            .and_then(|c| c.components().next().map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase()));
        d
    }
    let here = device(from)?;
    let named: Option<PathBuf> = std::env::var_os("ENGRAM_TEST_OTHER_FILESYSTEM").map(Into::into);
    if let Some(n) = &named {
        assert!(
            n.is_dir() && device(n).is_some_and(|d| d != here),
            "ENGRAM_TEST_OTHER_FILESYSTEM {} is not a directory on another filesystem from {}",
            n.display(),
            from.display()
        );
    }
    let mut candidates: Vec<PathBuf> = named.into_iter().collect();
    candidates.push(env!("CARGO_TARGET_TMPDIR").into());
    if cfg!(unix) {
        candidates.push("/dev/shm".into());
    }
    let other = candidates
        .into_iter()
        .find(|c| c.is_dir() && device(c).is_some_and(|d| d != here))?;
    let dir = other.join(format!("engram-no-text-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// The label a file export reads is the client's text: the first argument of
/// `engram.export.file`, any string a statement or its parameter carries. A
/// cleartext export under the production profile is a weakened default the
/// log names, label and all, so the label reaches that line escaped.
#[test]
fn a_forged_export_label_reaches_the_log_only_escaped() {
    let Some((server, d, _beacons)) = production_exporter_server("forged-label") else {
        return;
    };
    let (mut sock, answer) = forged_logon(server.addr, "exporter", EXPORTER_PASSWORD);
    let tags = run_on(
        &mut sock,
        "CALL engram.export.file($label, 'forged.jsonl', {cleartext: true}) YIELD rows RETURN rows",
        &[("label", Value::Str(FORGED.into()))],
    );
    let said = server.stop();
    let log = said.join("\n");
    assert_eq!(answer, Some(0x70), "the exporter logs on:\n{log}");
    assert_eq!(tags, [0x70, 0x71, 0x70], "the export ran and answered its row:\n{log}");
    assert!(d.0.join("exports/1/1/forged.jsonl").is_file(), "the export wrote no file:\n{log}");

    let leaked = leaks(&said);
    assert!(leaked.is_empty(), "a client's text reached the log raw: {leaked:#?}");
    let weakened = said
        .iter()
        .find(|l| l.starts_with("[engram-server] WEAKENED: a cleartext export of graph "))
        .unwrap_or_else(|| panic!("the cleartext export wrote no WEAKENED line:\n{log}"));
    assert!(weakened.contains(&format!(" label `{FORGED_ESCAPED}` is written to ")), "{weakened:?}");
}
