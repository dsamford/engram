//! `harness stress` pointed at a secured server connects each of its clients,
//! logged on, one at a time, before its level's clock starts (ledger
//! L-1755).
//!
//! Its clients made their connections from their own threads, all at once,
//! after the level's clock had started. A secured server holds each source to
//! eight connections that have not logged on yet (`[auth]
//! unauthenticated_per_source`, which the floor's secured arm keeps at its
//! default, as a deployment does), and every client comes from one address:
//! past eight, the connections refused were counted as transport errors, "the
//! server dropped connections", and retried inside the window, and every
//! client's handshake and logon was timed into the level. `boltfloor` and
//! `engram_bench::floor::round` connect theirs one at a time before the clock
//! (ledger L-1636), and the stress lane now does the same.
//!
//! The server is the floor's secured arm, in this process: TLS with the test
//! authority's certificate, which `harness` verifies against the CA it is
//! given, and two tenants' accounts; `harness` logs on as the first. The rig
//! and fairness stamps are this host's, not a bench's, so the run is let
//! through them, and its one short level is marked not quotable: what is
//! read here is the level's errors and what the harness says it did first.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use engram_bench::floor::{Arm, ArmSpec, Login, Tenants};
use engram_cypher::Value;
use engram_test_tls::pki;

/// More clients than a source may hold connections not yet logged on.
const CLIENTS: usize = 16;

/// A scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        let d = std::env::temp_dir().join(format!("engram-stress-lane-connects-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("the scratch directory");
        Scratch(d)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn said(out: &Output) -> String {
    format!(
        "status {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The field `key` of a JSON object read with engram's own reader.
fn field<'v>(m: &'v Value, key: &str) -> Option<&'v Value> {
    match m {
        Value::Map(m) => m.get(key),
        _ => None,
    }
}

fn int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    }
}

/// `harness stress <addr> read-only <clients> 2` as `principal`, over TLS,
/// its document at `doc`.
fn stress(addr: &str, principal: &str, password_file: &Path, doc: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_harness"))
        .args(["stress", addr, "read-only", &CLIENTS.to_string(), "2", "--writes", "multi"])
        .args(["--rig", "main-pod-6cpu", "--thread-cap", "1", "--cache-mb", "1", "--keys", "200"])
        .args(["--allow-rig-mismatch", "--allow-fairness-mismatch", "--allow-short-levels", "--json"])
        .arg(doc)
        .arg("--auth")
        .arg(format!("basic:{principal}:{}", password_file.display()))
        .arg("--tls")
        .arg(pki().ca_file())
        .output()
        .expect("harness runs")
}

#[test]
fn the_stress_lane_connects_more_clients_than_a_source_may_hold_unauthenticated_before_its_clock() {
    let arm = Arm::boot(ArmSpec::SECURED, 50).expect("the secured arm boots");
    let target = arm.target(Tenants::First);
    assert!(target.tls.is_some(), "the secured arm serves TLS");
    let Some(Login::Basic { principal, password }) = target.logins.first().cloned() else {
        panic!("the secured arm's first tenant logs on with a password");
    };
    let scratch = Scratch::new();
    let password_file = scratch.p(&format!("{principal}.password"));
    std::fs::write(&password_file, format!("{password}\n")).expect("the password file");
    let doc = scratch.p("stress.json");

    let run = stress(&target.addr, &principal, &password_file, &doc);
    let report = std::fs::read_to_string(&doc).unwrap_or_else(|e| panic!("harness wrote no report ({e}): {}", said(&run)));
    let report = engram_cypher::json::from_json(&report).unwrap_or_else(|e| panic!("the report is not JSON ({e:?}): {report}"));
    let Some(Value::List(levels)) = field(&report, "levels") else {
        panic!("the report holds no levels: {}", said(&run));
    };
    assert_eq!(levels.len(), 1, "one level was run: {}", said(&run));
    let level = &levels[0];
    assert_eq!(int(field(level, "clients")), Some(CLIENTS as i64), "the level ran {CLIENTS} clients: {}", said(&run));
    assert_eq!(
        int(field(level, "errors")),
        Some(0),
        "{CLIENTS} clients against a secured server: connections the server refused were counted as transport \
         errors inside the level's window: {}",
        said(&run)
    );
    let reads = int(field(level, "read_ops")).unwrap_or(0);
    assert!(reads > 0, "the level timed its clients' reads: {}", said(&run));
    let failures = format!("{:?}", field(&report, "failures"));
    assert!(!failures.contains("transport error"), "the run failed for transport errors: {failures}\n{}", said(&run));

    // Every client was connected and logged on before the clock started:
    // the harness says so before it says the level started.
    let stderr = String::from_utf8_lossy(&run.stderr);
    let connected = stderr
        .find(&format!("{CLIENTS} client(s) connected and logged on, one at a time"))
        .unwrap_or_else(|| panic!("the harness did not say its clients connected before the clock: {}", said(&run)));
    let started = stderr
        .find(&format!("level read-only@{CLIENTS} started"))
        .unwrap_or_else(|| panic!("the harness did not say the level started: {}", said(&run)));
    assert!(connected < started, "the clients connected after the level's clock started: {}", said(&run));
    assert!(!said(&run).contains(&password), "harness repeated the password: {}", said(&run));
}
