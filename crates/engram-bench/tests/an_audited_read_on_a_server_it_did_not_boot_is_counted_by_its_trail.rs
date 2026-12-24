//! `boltfloor --audited-reads` measures `AUDIT READS` as the owner restated
//! its budget (2026-10-17, item 8; ledger L-1178, L-1469) on a server it did
//! not boot: throughput at N concurrent audited sessions, and the audit
//! trail's disk syncs per audited statement, read from the server's own
//! counters on its metrics endpoint. It is the reading the benchmark machine's one
//! production-posture run can make (the owner's direction of 2026-10-18: the
//! newest build, once, in one posture, with no A/B), so it has no arm to tell
//! itself from: a sample is quoted only if every statement it timed was an
//! audited read whose record the trail made durable, and only on a trail that
//! refused nothing while it ran. The trail's syncs it counts are each pass's
//! sync of the chain (`engram_audit_batches_total`) and each beacon's sync of
//! the beacons file (`engram_audit_beacons_total`): an audited reply waits on
//! its pass's, and on a beacon's too when its pass reaches `beacon_every`
//! records, since that pass publishes one before its replies go out.
//!
//! Each test boots a secured arm in this process — keys, an audit trail,
//! realm 1's `Person.firstName` encrypted for its tenant — and serves its
//! metrics on loopback, as `metrics_addr` serves a deployment's; the binary,
//! a process of its own, reaches the arm over TLS, trusting this binary's
//! test authority (`engram_test_tls::pki`), and the metrics over the
//! listener's plaintext HTTP, which is that listener's own rule.
//!
//! The counters are the process's, so the tests here take turns.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Mutex;

use engram_bench::floor::{Arm, ArmSpec, Login, Tenants};
use engram_test_tls::pki;

/// One test at a time: the trail's counters the binary reads are this
/// process's.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const PEOPLE: u64 = 200;

/// The statement every session runs: one person's encrypted first name, a
/// value of the column the audited arm reads under `AUDIT READS`.
const READ: &str = "MATCH (p:Person {id: {}}) RETURN p.firstName";

/// When the arm's trail publishes its beacons.
#[derive(Clone, Copy)]
enum Beacons {
    /// As a deployment's does by default: after every hundred records, and
    /// a minute after the chain advanced.
    Default,
    /// None while a test runs: not by count, and not by the clock within
    /// five minutes. Every sync the trail makes is then a pass's sync of the
    /// chain.
    NoneDue,
    /// At every sync: each pass syncs the chain and then the beacons file,
    /// before its replies go out.
    EverySync,
}

/// A secured arm whose realm 1 encrypts `firstName`, which its tenant may
/// decrypt, with an audit trail publishing its beacons as `beacons` says;
/// `audited` puts the column under `AUDIT READS`. Its metrics are served on
/// a loopback port of its own.
fn arm(audited: bool, beacons: Beacons) -> (Arm, std::net::SocketAddr) {
    let (audit_beacon_every, audit_beacon_interval_secs) = match beacons {
        Beacons::Default => (None, None),
        Beacons::NoneDue => (Some(1_000_000), Some(300)),
        Beacons::EverySync => (Some(1), None),
    };
    let spec = ArmSpec {
        keys: true,
        audit: true,
        encrypt_first_name: true,
        audit_beacon_every,
        audit_beacon_interval_secs,
        ..ArmSpec::SECURED
    };
    let arm = Arm::boot(spec, PEOPLE).expect("the arm boots");
    if audited {
        arm.administer(&["ALTER PROPERTY firstName ON GRAPH 1/1 AUDIT READS"])
            .expect("the column is put under AUDIT READS");
    }
    let metrics = arm.serve_metrics().expect("the arm's metrics are served");
    (arm, metrics)
}

/// A password file for `--auth`, removed with its directory on drop.
struct PasswordFile(PathBuf);

impl PasswordFile {
    /// `--auth basic:alice:<a file holding the floor's password>`: realm 1's
    /// tenant, who may decrypt the column.
    fn alice(arm: &Arm, tag: &str) -> (PasswordFile, [String; 2]) {
        let password = match &arm.target(Tenants::First).logins[0] {
            Login::Basic { password, .. } => password.clone(),
            Login::None => panic!("a secured arm's tenants log on with passwords"),
        };
        let d = std::env::temp_dir().join(format!("engram-auditreads-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("the password directory");
        let f = d.join("alice");
        std::fs::write(&f, format!("{password}\n")).expect("the password file");
        (PasswordFile(d), ["--auth".to_string(), format!("basic:alice:{}", f.display())])
    }
}

impl Drop for PasswordFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `boltfloor <addr> --audited-reads READ --metrics <metrics> [args] --tls
/// <the test authority>`, with `--space` the persons seeded unless `args`
/// name another.
fn audited_reads(addr: &str, metrics: &str, args: &[String]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_boltfloor"));
    cmd.arg(addr).arg("--audited-reads").arg(READ).arg("--metrics").arg(metrics);
    if !args.iter().any(|a| a == "--space") {
        cmd.arg("--space").arg(PEOPLE.to_string());
    }
    cmd.args(args).arg("--tls").arg(pki().ca_file()).output().expect("boltfloor runs")
}

/// The number after `"<key>":` in a JSON line, or the first of the three a
/// `[median, lo, hi]` holds.
fn number(line: &str, key: &str) -> Vec<f64> {
    let at = line.find(&format!("\"{key}\":")).unwrap_or_else(|| panic!("no {key} in {line}")) + key.len() + 3;
    let rest = &line[at..];
    let text = if let Some(list) = rest.strip_prefix('[') {
        &list[..list.find(']').expect("a closed list")]
    } else {
        &rest[..rest.find([',', '}']).expect("a number's end")]
    };
    text.split(',').map(|n| n.trim().parse().unwrap_or_else(|_| panic!("{key}: `{n}` in {line}"))).collect()
}

#[test]
fn boltfloor_counts_at_most_one_trail_sync_for_each_audited_read_at_n_sessions() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // No beacon falls due while it runs, so every sync counted is a pass's
    // sync of the chain, which a pass makes once for all its records: the
    // trail's grouping. A beacon's sync is the next test's.
    let (arm, metrics) = arm(true, Beacons::NoneDue);
    let (_file, alice) = PasswordFile::alice(&arm, "audited");
    let mut args = alice.to_vec();
    args.extend(["--sessions", "1,4", "--per-session", "10", "--rounds", "2"].map(String::from));
    let out = audited_reads(&arm.target(Tenants::First).addr, &metrics.to_string(), &args);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "every sample was quoted\nstdout: {stdout}\nstderr: {stderr}");

    // Each sample: every statement answered was an audited read with its
    // record made durable, and the trail synced its chain at most once a
    // record and published no beacon.
    let samples: Vec<&str> = stdout.lines().filter(|l| l.contains("\"audited_reads_sample\"")).collect();
    assert_eq!(samples.len(), 4, "two rounds at each of N = 1 and 4: {stdout}");
    for s in &samples {
        let (n, statements) = (number(s, "sessions")[0], number(s, "statements")[0]);
        assert_eq!(statements, n * 10.0, "N sessions of ten statements each: {s}");
        assert!(number(s, "records")[0] >= statements, "a record made durable for every audited read: {s}");
        let chain = number(s, "chain_syncs")[0];
        assert!((1.0..=number(s, "records")[0]).contains(&chain), "the trail synced its chain, at most once a record: {s}");
        assert_eq!(number(s, "beacon_syncs")[0], 0.0, "no beacon was due: {s}");
        assert_eq!(number(s, "syncs")[0], chain, "every sync counted is the chain's: {s}");
        assert!(number(s, "per_s")[0] > 0.0, "{s}");
    }

    // Each N: the throughput, the syncs per audited statement and the records
    // each chain sync carried, medians with their ranges, and whether every
    // round stayed within one trail sync per audited statement.
    let at: Vec<&str> = stdout.lines().filter(|l| l.contains("\"audited_reads\"")).collect();
    assert_eq!(at.len(), 2, "one summary for each N: {stdout}");
    for (line, n) in at.iter().zip([1.0, 4.0]) {
        assert_eq!(number(line, "sessions")[0], n, "{line}");
        let syncs = number(line, "syncs_per_statement");
        assert_eq!(syncs.len(), 3, "a median and its range: {line}");
        assert!(syncs[2] <= 1.0, "no round paid more than one trail sync per audited statement: {line}");
        assert!(number(line, "chain_syncs_per_statement")[2] <= 1.0, "{line}");
        assert_eq!(number(line, "beacon_syncs_per_statement"), vec![0.0; 3], "no beacon was due: {line}");
        assert!(line.contains("\"within_one_sync_a_statement\":true"), "{line}");
        assert!(line.contains("\"beacons_within_the_acceptance\":true"), "{line}");
        assert_eq!(number(line, "per_s").len(), 3, "{line}");
        assert_eq!(number(line, "records_per_chain_sync").len(), 3, "{line}");
    }
}

#[test]
fn a_beacons_fsync_is_counted_among_the_trails_syncs_beside_the_chains() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // A beacon at every sync: at one session each audited read has a pass of
    // its own, which syncs the chain and then publishes a beacon, an fsync of
    // the beacons file, before the reply goes out. The reply waited on two
    // fsyncs, and the reading says so: two syncs an audited statement, past
    // the budget's one.
    let (arm, metrics) = arm(true, Beacons::EverySync);
    let (_file, alice) = PasswordFile::alice(&arm, "beacons");
    let mut args = alice.to_vec();
    args.extend(["--sessions", "1", "--per-session", "10", "--rounds", "2"].map(String::from));
    let out = audited_reads(&arm.target(Tenants::First).addr, &metrics.to_string(), &args);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "every sample was quoted\nstdout: {stdout}\nstderr: {stderr}");

    let at: Vec<&str> = stdout.lines().filter(|l| l.contains("\"audited_reads\"")).collect();
    assert_eq!(at.len(), 1, "one summary, for N = 1: {stdout}");
    let syncs = number(at[0], "syncs_per_statement");
    assert!(
        syncs[1] >= 2.0,
        "every round paid a sync of the chain and one of the beacons file for each audited read: {}",
        at[0]
    );
    // The chain's syncs are within one a statement; the beacons' are judged
    // apart, and a beacon at every sync is past the owner's acceptance.
    assert!(at[0].contains("\"within_one_sync_a_statement\":true"), "{}", at[0]);
    assert!(at[0].contains("\"beacons_within_the_acceptance\":false"), "{}", at[0]);
    assert!(number(at[0], "beacon_syncs_per_statement")[1] >= 1.0, "{}", at[0]);
    assert!(
        stderr.contains("N=1") && stderr.contains("breached by its beacons") && stderr.contains("L-1668"),
        "the breach is said, and whose acceptance it is past: {stderr}"
    );

    let samples: Vec<&str> = stdout.lines().filter(|l| l.contains("\"audited_reads_sample\"")).collect();
    assert_eq!(samples.len(), 2, "two rounds at N = 1: {stdout}");
    for s in &samples {
        let statements = number(s, "statements")[0];
        let (chain, beacons) = (number(s, "chain_syncs")[0], number(s, "beacon_syncs")[0]);
        assert!(chain >= statements, "a pass, and so a sync of the chain, for each read at one session: {s}");
        assert!(beacons >= statements, "a beacon after each of those syncs: {s}");
        assert_eq!(number(s, "syncs")[0], chain + beacons, "the chain's syncs and the beacons', together: {s}");
    }
}

#[test]
fn a_run_refused_after_samples_were_taken_prints_none_of_their_figures() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (arm, metrics) = arm(true, Beacons::Default);
    let (_file, alice) = PasswordFile::alice(&arm, "late");
    // Ids below twice the persons seeded, one session of a hundred
    // statements a round: rounds 0 and 1 read persons 0 to 199, a row each,
    // and are taken; round 2's first statement reads person 200, which is not
    // there, and refuses the run.
    let mut args = alice.to_vec();
    let space = (2 * PEOPLE).to_string();
    args.extend(["--sessions", "1", "--per-session", "100", "--rounds", "3", "--space", space.as_str()].map(String::from));
    let out = audited_reads(&arm.target(Tenants::First).addr, &metrics.to_string(), &args);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(2), "boltfloor exits 2\nstdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains("N=1, round 2") && stderr.contains("returned no row") && stderr.contains("nothing was quoted"),
        "the refusal names the round and the read that returned nothing: {stderr}"
    );
    assert!(
        !stderr.contains("audited reads/s") && !stderr.contains("round 0:") && !stderr.contains("round 1:"),
        "no figure of the rounds taken before the refusal is printed: {stderr}"
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.len() == 1 && lines[0].starts_with("# boltfloor audited-reads"),
        "stdout carries the run's header line alone: {stdout}"
    );
}

#[test]
fn a_read_of_a_column_not_under_audit_reads_is_never_quoted_as_an_audited_read() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // The same column, encrypted and decrypted alike, but not audited: its
    // reads make no record, so they are no measure of the trail.
    let (arm, metrics) = arm(false, Beacons::Default);
    let (_file, alice) = PasswordFile::alice(&arm, "plain");
    let mut args = alice.to_vec();
    args.extend(["--sessions", "1", "--per-session", "20", "--rounds", "1"].map(String::from));
    let out = audited_reads(&arm.target(Tenants::First).addr, &metrics.to_string(), &args);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(2), "boltfloor exits 2\nstdout: {stdout}\nstderr: {stderr}");
    assert!(!stdout.contains("\"audited_reads\""), "no N is reported: {stdout}");
    assert!(!stdout.contains("\"audited_reads_sample\""), "no sample is quoted: {stdout}");
    assert!(
        stderr.contains("AUDIT READS") && stderr.contains("made no record") && stderr.contains("nothing was quoted"),
        "the refusal names the reads that made no record: {stderr}"
    );
}

#[test]
fn the_audited_read_floor_times_nothing_when_it_cannot_read_the_servers_trail() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (arm, _) = arm(true, Beacons::Default);
    let (_file, alice) = PasswordFile::alice(&arm, "nometrics");
    // A loopback port nothing listens on any more.
    let gone = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr")
    };
    let mut args = alice.to_vec();
    args.extend(["--sessions", "1", "--per-session", "5", "--rounds", "1"].map(String::from));
    let out = audited_reads(&arm.target(Tenants::First).addr, &gone.to_string(), &args);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(2), "boltfloor exits 2\nstdout: {stdout}\nstderr: {stderr}");
    assert!(!stdout.contains("audited_reads"), "nothing was timed: {stdout}");
    assert!(
        stderr.contains("metrics") && stderr.contains(&gone.to_string()) && stderr.contains("nothing was timed"),
        "the refusal names the metrics endpoint it could not read: {stderr}"
    );
}
