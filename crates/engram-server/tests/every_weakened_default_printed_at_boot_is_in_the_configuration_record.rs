#![allow(clippy::disallowed_methods)]
//! Every weakened default a boot prints is on its configuration's audit
//! record, and nothing is on the record that the boot did not print
//! (remediation plan M33).
//!
//! # What this guards
//!
//! The boot's `WEAKENED DEFAULT` lines and the `weakened` list of the first
//! record on the audit chain are the two places an operator, and later an
//! auditor, learns what a node ran with. They were assembled in several
//! places that could drift: the binary printed the configuration's list and
//! the encryption-at-rest keystore lines itself, the boot printed its own,
//! and the record was built from a third list — so a keystore generated
//! beside the data was said at boot and recorded nowhere. Here the shipped
//! binary is booted with every weakening it can be given at once, its
//! stderr's lines and the decrypted record are compared, and they must be the
//! same lines in the same order, and not none.
//!
//! The weakenings that exclude each other — a keystore generated for the
//! audit trail alone (encryption at rest off), one generated for encryption
//! at rest, one generated for a paged store whose write-ahead log is kept
//! apart (`--wal-dir`), a keystore of the operator's, and one unlocked from an
//! environment variable — take one boot each. The paged store's log is put on
//! another filesystem from its data where the host has one — the system's
//! temporary directory and the build's — and the keys' line, printed and
//! recorded, must name the log directory and say whether the unlock file
//! shares its filesystem. Plaintext and a metrics
//! listener off loopback are driven on Unix only: on Windows a bind to every
//! interface asks a developer's firewall for an inbound rule. There both
//! listeners are on loopback, and what is checked in their place is that the
//! metrics listener is bound only after the boot has said what it weakens.
//! That boot serves plaintext on purpose, and is reached in the clear; every
//! other serves TLS, as a deployment does, and is reached through the
//! harness.
//!
//! A database booted with no listener — an embedding — is reported as one on
//! loopback; a listener it is served on later says and records what serving
//! there weakens, as a boot at that address would have.
//!
//! The canary: the comparison is run once more with one recorded line taken
//! away — a weakening printed but not recorded — and must fail, naming it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_audit::{AuditEvent, KeyRingCipher, open_entry};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::{KeySettings, SecurityConfig};
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

const PREFIX: &str = "[engram-server] WEAKENED DEFAULT: ";

/// Where the boot that drives every weakening listens: every interface on
/// Unix, where plaintext off loopback is driven, and loopback elsewhere (see
/// the module documentation).
const PUBLIC: &str = if cfg!(unix) { "0.0.0.0:0" } else { "127.0.0.1:0" };
const LOOPBACK: &str = "127.0.0.1:0";

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        Scratch::under(&std::env::temp_dir(), tag)
    }
    /// A scratch directory of this test's own under `base`.
    fn under(base: &Path, tag: &str) -> Scratch {
        let root = base.join(format!("engram-weakened-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("conf")).expect("dir");
        Scratch(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn lit(&self, rel: &str) -> String {
        format!("'{}'", self.p(rel).display())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// How a boot's serving is proved: whether the listener at the address
/// negotiates a Bolt version.
type Serves<'a> = &'a dyn Fn(SocketAddr) -> bool;

/// Bolt's preamble, offering 5.4.
const PREAMBLE: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Whether the peer on `s` answers Bolt's preamble with the version it
/// chose, under the socket's read timeout.
fn negotiates(mut s: impl Read + Write) -> bool {
    let mut v = [0u8; 4];
    s.write_all(&PREAMBLE).is_ok() && s.read_exact(&mut v).is_ok()
}

/// A boot's serving proved over TLS, through the harness: how every boot but
/// the one that serves plaintext on purpose is reached.
fn over_tls(addr: SocketAddr) -> bool {
    engram_test_tls::stream(addr)
        .is_ok_and(|s| s.set_read_timeout(Some(Duration::from_secs(60))).is_ok() && negotiates(s))
}

/// Boot the shipped binary on `bind` over `data`, served as `store` says
/// (`--data-dir`, or `--paged-dir`), with `config`, `flags` and the variables
/// `env`, wait until it serves — its accept loop runs only once the boot, the
/// configuration's record included, is done, and `serves` proves it — stop
/// it, and return everything it said.
fn boot(
    config: &Path,
    data: &Path,
    store: &str,
    bind: &str,
    flags: &[&str],
    env: &[(&str, &str)],
    serves: Serves<'_>,
) -> Vec<String> {
    let mut child: Child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg(bind)
        .arg(store)
        .arg(data)
        .arg("--config")
        .arg(config)
        .args(flags)
        .envs(env.iter().copied())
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
    let mut said = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(90);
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
    // A listener on every interface is reached on loopback.
    let addr = if addr.ip().is_unspecified() {
        SocketAddr::from(([127, 0, 0, 1], addr.port()))
    } else {
        addr
    };
    let served = serves(addr);
    let _ = child.kill();
    let _ = child.wait();
    while let Ok(l) = lines.recv_timeout(Duration::from_millis(500)) {
        said.push(l);
    }
    assert!(served, "the server never served:\n{}", said.join("\n"));
    said
}

/// The weakened defaults a boot printed, in the order it printed them.
fn printed(said: &[String]) -> Vec<String> {
    said.iter()
        .filter_map(|l| l.split_once(PREFIX).map(|(_, w)| w.to_string()))
        .collect()
}

/// Every configuration record on the chain in `audit_dir`, in its order —
/// where each says it came from, and its `weakened` list — opened under the
/// audit key of `keys`.
fn configs(audit_dir: &Path, keys: &KeySettings) -> Vec<(String, Vec<String>)> {
    let ring = engram_server::audit::open_ring(keys, None).expect("the keystore opens");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&audit_dir.join("audit.wal")).expect("read the chain");
    entries
        .iter()
        .filter_map(|e| match open_entry(&cipher, e).expect("a record opens under the audit key").event {
            AuditEvent::Config { source, weakened, .. } => Some((source, weakened)),
            _ => None,
        })
        .collect()
}

/// The `weakened` list of the configuration record on the chain in
/// `audit_dir`, opened under the audit key of `keys`.
fn recorded(audit_dir: &Path, keys: &KeySettings) -> Vec<String> {
    let ring = engram_server::audit::open_ring(keys, None).expect("the keystore opens");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&audit_dir.join("audit.wal")).expect("read the chain");
    entries
        .iter()
        .find_map(|e| match open_entry(&cipher, e).expect("a record opens under the audit key").event {
            AuditEvent::Config { weakened, .. } => Some(weakened),
            _ => None,
        })
        .expect("the chain holds the boot's configuration record")
}

/// The boot's lines and the record's list: the same lines, in the same
/// order, and at least one. `Err` says what differs.
fn the_same(printed: &[String], recorded: &[String]) -> Result<(), String> {
    if printed.is_empty() {
        return Err("the boot printed no weakened default".into());
    }
    let only_printed: Vec<&String> = printed.iter().filter(|w| !recorded.contains(w)).collect();
    let only_recorded: Vec<&String> = recorded.iter().filter(|w| !printed.contains(w)).collect();
    if !only_printed.is_empty() || !only_recorded.is_empty() {
        return Err(format!(
            "printed at boot and not recorded: {only_printed:#?}\nrecorded and not printed at boot: {only_recorded:#?}"
        ));
    }
    if printed != recorded {
        return Err(format!(
            "the same lines, in another order or number:\nprinted: {printed:#?}\nrecorded: {recorded:#?}"
        ));
    }
    Ok(())
}

/// What a boot `said` of `line` is one line, its weakened default: a
/// weakening is said in the boot's one list, and a copy said apart from it —
/// as a `NOTICE`, say — fails here by name. Matched whatever the case, since
/// a copy said apart is worded apart: the notice the boot once gave for a
/// directory served in plaintext read "encryption at rest is OFF for".
fn said_once_as_weakened(said: &[String], line: &str, case: &str) {
    let line = line.to_ascii_lowercase();
    let found: Vec<&String> = said.iter().filter(|l| l.to_ascii_lowercase().contains(&line)).collect();
    assert!(
        found.len() == 1 && found[0].contains(PREFIX),
        "{case}: the boot said {line:?} other than once, as a weakened default: {found:#?}\n\nthe boot said:\n{}",
        said.join("\n")
    );
}

/// One boot of the binary: what it is given, how its serving is proved, and
/// the weakenings (a prefix each) it must report.
struct Case<'a> {
    name: &'a str,
    config: &'a str,
    /// How the data directory is served: `--data-dir`, or `--paged-dir`.
    store: &'a str,
    bind: &'a str,
    flags: &'a [&'a str],
    env: &'a [(&'a str, &'a str)],
    serves: Serves<'a>,
    expected: &'a [&'a str],
}

impl Default for Case<'_> {
    fn default() -> Self {
        Case {
            name: "",
            config: "",
            store: "--data-dir",
            bind: LOOPBACK,
            flags: &[],
            env: &[],
            serves: &over_tls,
            expected: &[],
        }
    }
}

impl Case<'_> {
    /// Boot in `d`, compare the boot's lines with the list `read` finds on
    /// the record, and check every expected line is among them. Returns what
    /// the boot said, and the list.
    fn run(&self, d: &Scratch, read: impl FnOnce() -> Vec<String>) -> (Vec<String>, Vec<String>) {
        let path = d.p("conf/engram.toml");
        std::fs::write(&path, self.config).expect("write the configuration");
        let said = boot(&path, &d.p("data"), self.store, self.bind, self.flags, self.env, self.serves);
        let printed = printed(&said);
        let recorded = read();
        if let Err(e) = the_same(&printed, &recorded) {
            panic!("{}: {e}\n\nthe boot said:\n{}", self.name, said.join("\n"));
        }
        let missing: Vec<&&str> = self
            .expected
            .iter()
            .filter(|x| !recorded.iter().any(|w| w.starts_with(**x)))
            .collect();
        assert!(
            missing.is_empty(),
            "{}: these weakenings are neither printed nor recorded: {missing:#?}\n\nthe list: {recorded:#?}",
            self.name
        );
        (said, recorded)
    }

    /// [`Case::run`], the record read under the audit key of `keys`.
    fn compared(&self, d: &Scratch, keys: &KeySettings) -> (Vec<String>, Vec<String>) {
        self.run(d, || recorded(&d.p("data.audit"), keys))
    }
}

#[test]
fn every_weakened_default_printed_at_boot_is_in_the_configuration_record() {
    // ── Everything a file and the command line can weaken, with the trail
    // sealed under a keystore generated for it alone. ──
    let d = Scratch::new("all");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("conf/alice.phc"), format!("{phc}\n")).expect("write");
    let config = format!(
        "[transport]\nallow_plaintext = true\n\n[trace]\nmarker = true\n\n\
         [diagnostics]\ntrace_statements = true\ntrace_counters = true\ntrace_plan = true\n\
         trace_statement_text = true\n\n\
         [auth]\nadmin_step_up = false\ndual_control = false\nlockout_minutes = 0\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = 'file:{}'\nrealms = [1]\n\n\
         [encryption]\nat_rest = false\n\n\
         [limits]\nstatements_per_second = 0\nrows_per_second = 0\nconcurrent_statements = 0\n\
         realm_statements_per_second = 0\nrealm_rows_per_second = 0\nrealm_concurrent_statements = 0\n\
         connections_per_principal = 0\nunpulled_results_mb = 0\nrealm_connection_percent = 100\n\
         realm_parallel_percent = 100\nstatement_timeout_seconds = 0\nlist_values = 0\n\n\
         [audit]\nfull_policy = \"fail_open\"\nbeacon_interval_secs = 3600\n\n\
         [[audit.export]]\nkind = \"syslog\"\naddress = \"siem.invalid:6514\"\n",
        d.p("conf/alice.phc").display()
    );
    let mut expected = vec![
        "transport.allow_plaintext",
        "trace.marker",
        "diagnostics.trace_statements",
        "diagnostics.trace_counters",
        "diagnostics.trace_plan",
        "diagnostics.trace_statement_text",
        "auth.admin_step_up = false",
        "auth.dual_control = false",
        "auth.local \"alice\"",
        "auth.lockout_minutes = 0",
        "encryption.at_rest = false",
        "limits.statements_per_second = 0",
        "limits.rows_per_second = 0",
        "limits.concurrent_statements = 0",
        "limits.realm_statements_per_second = 0",
        "limits.realm_rows_per_second = 0",
        "limits.realm_concurrent_statements = 0",
        "limits.connections_per_principal = 0",
        "limits.unpulled_results_mb = 0",
        "limits.realm_connection_percent = 100",
        "limits.realm_parallel_percent = 100",
        "limits.statement_timeout_seconds = 0",
        "limits.list_values = 0",
        "audit.full_policy = fail_open",
        "audit.beacon_interval_secs = 3600",
        "audit.export syslog siem.invalid:6514",
        "row budget: unlimited",
        "memory ceiling: unlimited",
        "read_timeout = none",
        "auth_threads = 0",
        "realm_worker_share = false",
        "keys: no [keys] configured — the audit trail is sealed under a keystore generated beside the data",
        "audit.beacons",
    ];
    if cfg!(unix) {
        expected.extend(["transport.allow_plaintext: serving plaintext on 0.0.0.0", "metrics_addr 0.0.0.0:0"]);
    } else {
        expected.push("transport.allow_plaintext is set (inert while bound to loopback)");
    }
    let metrics = if cfg!(unix) { "0.0.0.0:0" } else { "127.0.0.1:0" };
    // The one boot that serves plaintext on purpose — its plaintext serving
    // is among what it must print and record — so it is reached in the
    // clear.
    let in_the_clear = |addr: SocketAddr| {
        TcpStream::connect_timeout(&addr, Duration::from_secs(30))
            .is_ok_and(|s| s.set_read_timeout(Some(Duration::from_secs(60))).is_ok() && negotiates(s))
    };
    let (said, all) = Case {
        name: "every weakening at once",
        config: &config,
        bind: PUBLIC,
        serves: &in_the_clear,
        flags: &[
            "--row-budget",
            "0",
            "--read-timeout-secs",
            "0",
            "--auth-threads",
            "0",
            "--memory-max-mb",
            "0",
            "--no-realm-worker-share",
            "--metrics-addr",
            metrics,
        ],
        expected: &expected,
        ..Case::default()
    }
    .compared(&d, &engram_server::at_rest::default_keys(&d.p("data")));

    // Nothing is served before what it weakens is said: the metrics listener
    // — plaintext, unauthenticated — is bound after the boot's list.
    let metrics_on = said
        .iter()
        .position(|l| l.contains("metrics on http://"))
        .unwrap_or_else(|| panic!("the metrics listener never said where it is:\n{}", said.join("\n")));
    let last_said = said.iter().rposition(|l| l.contains(PREFIX)).expect("the boot's list");
    assert!(
        metrics_on > last_said,
        "the metrics listener was served before the boot said what it weakens:\n{}",
        said.join("\n")
    );

    // The canary: a weakening printed but not recorded is caught, by name.
    let mut short = all.clone();
    let dropped = short.remove(short.len() / 2);
    let caught = the_same(&all, &short).expect_err("a weakening printed and not recorded passed the comparison");
    assert!(caught.contains(&dropped), "the comparison did not name what was not recorded: {caught}");
    assert!(the_same(&[], &[]).is_err(), "a boot that printed nothing passed the comparison");

    // ── A keystore generated beside the data for encryption at rest. ──
    let d = Scratch::new("at-rest");
    let config = pki().unauthenticated_config();
    let generated_keys = "keys: no [keys] configured — the data is encrypted at rest";
    let (said, generated) = Case {
        name: "a keystore generated for encryption at rest",
        config: &config,
        expected: &[
            "auth.mode = off",
            "keys: no [keys] configured — the data is encrypted at rest under a keystore generated beside it",
            "audit.beacons",
        ],
        ..Case::default()
    }
    .compared(&d, &engram_server::at_rest::default_keys(&d.p("data")));
    said_once_as_weakened(&said, generated_keys, "a keystore generated for encryption at rest");
    // The default memory ceiling is weakened only where this process cannot
    // enforce it, which a test of its own holds the boot to saying.
    let enforced = engram_server::memory_ceiling_enforceable();
    assert!(
        !generated.iter().any(|w| w.starts_with("read_timeout")
            || w.starts_with("row budget")
            || (w.starts_with("memory ceiling") && (enforced || !w.starts_with("memory ceiling: not enforced")))),
        "the default read timeout, row budget and memory ceiling are reported as weakened: {generated:#?}"
    );

    // ── A keystore generated beside a paged store's data, whose write-ahead
    // log is kept apart (`--wal-dir`): on another filesystem where the host
    // has one. The generated keystore allows unlock material on the log's
    // filesystem, so the keys' line says whether its unlock file is there,
    // and says it on the record as at boot. ──
    let d = Scratch::new("paged");
    let build = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&build).expect("the build's temporary directory");
    let apart = !engram_keystore::same_filesystem(&std::env::temp_dir(), &build).expect("compare the two filesystems");
    let log = if apart {
        Scratch::under(&build, "paged-log")
    } else {
        Scratch::new("paged-log")
    };
    let wal = log.p("wal");
    let wal_flag = wal.display().to_string();
    let (said, paged) = Case {
        name: "a keystore generated for a paged store whose log is kept apart",
        config: &config,
        store: "--paged-dir",
        flags: &["--wal-dir", &wal_flag],
        expected: &[
            "auth.mode = off",
            "keys: no [keys] configured — the data is encrypted at rest under a keystore generated beside it",
            "audit.beacons",
        ],
        ..Case::default()
    }
    .compared(&d, &engram_server::at_rest::default_keys(&d.p("data")));
    // Said once, in the one list: the binary prints the encryption
    // decision's notices itself, so a keys' line among them would be said a
    // second time, as a `NOTICE`.
    said_once_as_weakened(&said, generated_keys, "a keystore generated for a paged store whose log is kept apart");
    let keys = paged
        .iter()
        .find(|w| w.starts_with("keys: no [keys] configured"))
        .expect("the keys' line");
    assert!(
        keys.contains(&format!("kept apart in {wal_flag}")),
        "the recorded keys' line does not name the log directory kept apart, {wal_flag}: {keys}"
    );
    let (says, kind) = if apart {
        ("not that of its write-ahead log", "another filesystem")
    } else {
        ("and that of its write-ahead log", "the same filesystem")
    };
    assert!(keys.contains(says), "the recorded keys' line does not say the log is on {kind}: {keys}");

    // ── A keystore of the operator's, whose backup nobody has verified. ──
    let d = Scratch::new("keys");
    std::fs::create_dir_all(d.p("conf/keys")).expect("dir");
    let config = format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n{}",
        d.lit("conf/keys/keystore"),
        d.lit("conf/keys/unlock"),
        pki().tls_section(),
    );
    let keys = SecurityConfig::parse(&config).expect("parses").keys.expect("[keys]");
    Case {
        name: "a keystore of the operator's",
        config: &config,
        expected: &["auth.mode = off", "keys.allow_colocated_unlock", "keys: no backup of", "audit.beacons"],
        ..Case::default()
    }
    .compared(&d, &keys);
}

/// `[keys] unlock_env` reads the keystore's unlock key from an environment
/// variable, where every child process inherits it: a weakened default, said
/// at boot and on the configuration's record with the rest. Setting a
/// variable needs `unsafe` in this edition, which the workspace denies, so
/// the record is read back by this test run again as a child process with
/// the variable set — as the server is.
#[test]
fn an_unlock_key_in_an_environment_variable_is_on_the_configuration_record() {
    const NAME: &str = "an_unlock_key_in_an_environment_variable_is_on_the_configuration_record";
    const VAR: &str = "ENGRAM_TEST_WEAKENED_UNLOCK";
    const READ: &str = "ENGRAM_TEST_WEAKENED_READ_RECORD";
    if let Ok(root) = std::env::var(READ) {
        // The child: the record, read under the variable's key, handed to
        // the parent one line each.
        let root = PathBuf::from(root);
        let config = std::fs::read_to_string(root.join("conf/engram.toml")).expect("the configuration");
        let keys = SecurityConfig::parse(&config).expect("parses").keys.expect("[keys]");
        let list = recorded(&root.join("data.audit"), &keys);
        std::fs::write(root.join("recorded.txt"), list.join("\n")).expect("hand the list over");
        return;
    }
    let d = Scratch::new("env");
    std::fs::create_dir_all(d.p("conf/keys")).expect("dir");
    let key = engram_keystore::UnlockKey::generate(&engram_crypto::SystemKeyRng::new()).expect("unlock material");
    let hex = key.expose_hex();
    let config = format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_env = \"{VAR}\"\n\n{}",
        d.lit("conf/keys/keystore"),
        pki().tls_section(),
    );
    let (_, list) = Case {
        name: "an unlock key in an environment variable",
        config: &config,
        env: &[(VAR, hex.as_str())],
        expected: &["auth.mode = off", "keys.unlock_env", "keys: no backup of", "audit.beacons"],
        ..Case::default()
    }
    .run(&d, || {
        let status = Command::new(std::env::current_exe().expect("this test"))
            .args(["--exact", NAME, "--quiet"])
            .env(VAR, hex.as_str())
            .env(READ, &d.0)
            .stdout(Stdio::null())
            .status()
            .expect("run the reader");
        assert!(status.success(), "the record could not be read back under the variable's key");
        let text = std::fs::read_to_string(d.p("recorded.txt")).expect("the list it read");
        text.lines().map(str::to_string).collect()
    });
    let env = list.iter().find(|w| w.starts_with("keys.unlock_env")).expect("the line");
    assert!(env.contains("environment variable"), "the line says where the key is: {env}");
}

/// `[auth] lockout_minutes = 0` turns the local accounts' lockout off — a
/// lock that ends the moment it begins — and `--read-timeout-secs 0` the
/// reaping of a connection that sends nothing. Each is a weakened default,
/// printed at boot and on the configuration's record; the defaults are not.
#[test]
fn a_lockout_of_zero_minutes_and_no_read_timeout_are_reported_weakenings() {
    let defaults = SecurityConfig::parse("[[auth.local]]\nsubject = \"a\"\nverifier = 'file:/nowhere'\n").expect("parses");
    let loopback: SocketAddr = "127.0.0.1:7687".parse().expect("addr");
    assert!(
        !defaults.weakened(loopback).iter().any(|w| w.contains("lockout")),
        "the default lockout is reported as weakened: {:?}",
        defaults.weakened(loopback)
    );

    let d = Scratch::new("lockout");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), engram_authz::authn::LOCAL_KDF)
        .expect("hash");
    std::fs::write(d.p("conf/alice.phc"), format!("{phc}\n")).expect("write");
    let config = format!(
        "[auth]\nlockout_minutes = 0\n\n[[auth.local]]\nsubject = \"alice\"\nverifier = 'file:{}'\nrealms = [1]\n\n{}",
        d.p("conf/alice.phc").display(),
        pki().tls_section(),
    );
    let (_, list) = Case {
        name: "a lockout of zero minutes and no read timeout",
        config: &config,
        flags: &["--read-timeout-secs", "0"],
        expected: &["auth.lockout_minutes = 0", "read_timeout = none"],
        ..Case::default()
    }
    .compared(&d, &engram_server::at_rest::default_keys(&d.p("data")));
    let lockout = list.iter().find(|w| w.starts_with("auth.lockout_minutes")).expect("the lockout line");
    assert!(lockout.contains("never locked"), "the line says what the setting does: {lockout}");
    let timeout = list.iter().find(|w| w.starts_with("read_timeout")).expect("the read timeout line");
    assert!(timeout.contains("--read-timeout-secs 0"), "the line names the flag: {timeout}");
}

/// A database booted with no listener — an embedding, as the library opens
/// one — is reported as served on loopback, at port 0. A listener it is
/// served on later is checked against the configuration as the binary's is,
/// and what serving THERE weakens beyond the boot's report is said and put on
/// the audit trail before it accepts anything (remediation plan M33): with
/// authentication off, the record names the address that reaches it, and on
/// Unix, plaintext served to other machines is named as served.
#[test]
fn a_listener_served_after_the_boot_says_and_records_what_it_weakens() {
    let d = Scratch::new("listener");
    let mut sec = SecurityConfig::parse(
        "[auth]\nmode = \"off\"\nallow_off_loopback = true\n\n[transport]\nallow_plaintext = true\n",
    )
    .expect("parses");
    sec.data_dir = Some(d.p("data"));
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            security: Some(Arc::new(sec)),
            ..ServerConfig::default()
        },
        HostOptions::default(),
    )
    .expect("the database boots");
    let booted = host.weakened().to_vec();
    assert!(
        booted.iter().any(|w| w.starts_with("auth.mode = off") && w.contains("127.0.0.1:0")),
        "the boot did not report the loopback it assumed: {booted:#?}"
    );
    let mut served = vec![host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("served on loopback")];
    if cfg!(unix) {
        served.push(host.serve(TcpListener::bind("0.0.0.0:0").expect("bind")).expect("served off loopback"));
    }
    let closed = host.shutdown(Duration::from_secs(10));
    assert_eq!(closed.audit_beaconed, Some(true), "the trail was closed: {closed:?}");

    let records = configs(&d.p("data.audit"), &engram_server::at_rest::default_keys(&d.p("data")));
    assert_eq!(
        records.first().map(|(_, w)| w),
        Some(&booted),
        "the boot's record is not the list the boot reported: {records:#?}"
    );
    for s in &served {
        let at = s.local_addr().to_string();
        let (_, list) = records
            .iter()
            .find(|(source, _)| source.contains(&at))
            .unwrap_or_else(|| panic!("no record names the listener on {at}: {records:#?}"));
        assert!(
            list.iter().any(|w| w.starts_with("auth.mode = off") && w.contains(&at)),
            "the listener's record does not name {at} as reached with authentication off: {list:#?}"
        );
        if s.local_addr().ip().is_unspecified() {
            let plaintext = format!("transport.allow_plaintext: serving plaintext on {at}");
            assert!(
                list.iter().any(|w| w.starts_with(&plaintext)),
                "the listener's record does not name the plaintext it serves: {list:#?}"
            );
        }
        assert!(
            list.iter().all(|w| !booted.contains(w)),
            "the listener's record repeats the boot's: {list:#?}"
        );
        assert_eq!(list, s.weakened(), "the listener's handle names other lines than its record");
    }
}

/// A data directory that already holds plaintext, served with `at_rest` left
/// unset, stays in the clear: its values are readable on disk, and every new
/// write is made beside them in the clear. That is a weakened default — the
/// production profile refuses it — so the boot says it in its one list, once,
/// and the configuration's record carries it.
#[test]
fn a_data_directory_served_in_plaintext_is_on_the_configuration_record() {
    let d = Scratch::new("plaintext");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("dir");
    {
        let s = Store::open_wal(&data.join("engram.wal")).expect("open");
        let px = engram_key::KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: engram_key::Kind::NODE,
            partition: engram_key::Partition(1),
        };
        s.put(&px, b"old", engram_store::StoredValue::Plain(b"from before".to_vec())).expect("put");
    }
    let config = pki().unauthenticated_config();
    let (said, _) = Case {
        name: "a data directory served in plaintext",
        config: &config,
        expected: &["auth.mode = off", "encryption at rest is off for", "audit.beacons"],
        ..Case::default()
    }
    .compared(&d, &engram_server::at_rest::default_keys(&data));
    said_once_as_weakened(&said, "encryption at rest is off for", "a data directory served in plaintext");
}

/// The canary of [`said_once_as_weakened`]: the notice a directory served in
/// plaintext was once given — "encryption at rest is OFF for …" — said
/// beside that directory's weakened default is a second saying of it, and is
/// caught whatever its case. The weakened default said alone passes.
#[test]
fn a_weakening_said_again_apart_from_the_one_list_is_caught_whatever_its_case() {
    let dir = Path::new("/srv/engram/data");
    let weakened = format!("{PREFIX}{}", engram_server::at_rest::plaintext_weakened(Some(dir)));
    let notice = format!(
        "[engram-server] NOTICE: encryption at rest is OFF for {}: it already holds plaintext",
        dir.display()
    );
    let said = vec![weakened.clone(), notice];
    let caught = std::panic::catch_unwind(|| {
        said_once_as_weakened(&said, "encryption at rest is off for", "the canary");
    });
    assert!(
        caught.is_err(),
        "a weakening said again as a NOTICE, in capitals, passed as said once: {said:#?}"
    );
    said_once_as_weakened(&[weakened], "encryption at rest is off for", "the weakened default alone");
}

/// A memory ceiling the process cannot enforce is no ceiling: the governor
/// reads the memory the platform holds against the process, and where that
/// cannot be read nothing refuses a statement as the process grows, so the
/// OOM killer is the process's only limit, as with `--memory-max-mb 0`. That
/// is a weakened default, said once in the boot's one list and on the
/// configuration's record. Where it can be read — Linux, Windows and macOS
/// each have a reader — the ceiling the boot derives is enforced and nothing
/// is said of it.
#[test]
fn a_memory_ceiling_this_process_cannot_enforce_is_on_the_configuration_record() {
    let d = Scratch::new("unenforced-ceiling");
    let config = pki().unauthenticated_config();
    let enforceable = engram_server::memory_ceiling_enforceable();
    const UNENFORCED: &str = "memory ceiling: not enforced";
    let expected: &[&str] = if enforceable {
        &["auth.mode = off", "keys: no [keys] configured", "audit.beacons"]
    } else {
        &["auth.mode = off", "keys: no [keys] configured", "audit.beacons", UNENFORCED]
    };
    let (said, list) = Case {
        name: "a memory ceiling this process cannot enforce",
        config: &config,
        expected,
        ..Case::default()
    }
    .compared(&d, &engram_server::at_rest::default_keys(&d.p("data")));
    if enforceable {
        assert!(
            !list.iter().any(|w| w.starts_with("memory ceiling")),
            "an enforced memory ceiling is reported as weakened: {list:#?}"
        );
    } else {
        said_once_as_weakened(&said, UNENFORCED, "a memory ceiling this process cannot enforce");
        assert!(
            !said.iter().any(|l| l.contains("--memory-max-mb 0 to say so")),
            "the boot still tells the operator to pass a flag the production profile refuses:\n{}",
            said.join("\n")
        );
    }
}

/// `[keys] verify_backup_within_days` is how long a keystore may go with no
/// verified backup before the boot reminds the operator: at seven days the
/// boot's line names seven, printed and on the configuration's record, and
/// at zero there is no reminder.
#[test]
fn the_backup_reminder_is_as_old_as_the_file_says() {
    for (tag, days, reminded) in [
        ("backup-7", "verify_backup_within_days = 7\n", Some("in the last 7 day(s)")),
        ("backup-0", "verify_backup_within_days = 0\n", None),
    ] {
        let d = Scratch::new(tag);
        std::fs::create_dir_all(d.p("conf/keys")).expect("dir");
        let config = format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n{days}\n{}",
            d.lit("conf/keys/keystore"),
            d.lit("conf/keys/unlock"),
            pki().tls_section(),
        );
        let keys = SecurityConfig::parse(&config).expect("parses").keys.expect("[keys]");
        let (_, list) = Case {
            name: tag,
            config: &config,
            expected: &["auth.mode = off", "keys.allow_colocated_unlock"],
            ..Case::default()
        }
        .compared(&d, &keys);
        let reminder: Vec<&String> = list.iter().filter(|w| w.starts_with("keys: no backup of")).collect();
        match reminded {
            Some(n) => assert!(
                reminder.len() == 1 && reminder[0].contains(n),
                "{tag}: the reminder does not name the file's days: {list:#?}"
            ),
            None => assert!(reminder.is_empty(), "{tag}: a reminder of no days was said: {list:#?}"),
        }
    }
}
