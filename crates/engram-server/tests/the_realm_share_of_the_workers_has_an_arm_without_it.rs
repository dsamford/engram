// Real sockets, threads and a real clock: whether a realm's sessions wait
// for its share of the workers is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! The realm share of the engine workers (remediation plan H11, decision
//! D7) has an arm without it, for a same-binary A/B (ledger L-1042, the
//! REVIEW's G4 note: "no arm without the realm share").
//!
//! With two tenants' realms served on two workers, a realm runs on at most
//! one at once: a second statement of its sessions waits, held, until the
//! first ends, and the server counts each such turn
//! (`TURNS_HELD_AT_A_REALMS_SHARE`). The tenancy measurement's neighbour
//! could switch only the realm share of the parallel workers
//! (`realm_parallel_percent`), and read that counter with the worker share
//! on in both of its arms. `realm_worker_share = false`, set by name as the
//! library and the C library set it, takes the share away: the workers take
//! sessions by arrival alone, as a server of one tenant does. The arms are
//! told apart by the counter, both ways: the same statements, run the same
//! way at once by one realm's sessions, are held at the share on the default
//! server and never on the other, and both servers answer them alike.
//!
//! The arm is a measurement's alone: it is said at boot as a weakened
//! default, and on the audit trail's configuration record, and the production
//! profile refuses it by name before the trail is opened.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_audit::{AuditEvent, KeyRingCipher, open_entry};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::{KeySettings, Profile, SecurityConfig};
use engram_server::counters::TURNS_HELD_AT_A_REALMS_SHARE as HELD;
use engram_server::host::{Host, HostOptions};
use engram_server::ServerConfig;
use engram_store::Store;
use engram_test_tls::pki;

/// Each arm's server, stopped as its arm ends.
#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

/// The weakened default's line begins so.
const ARM: &str = "realm_worker_share = false";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The engine workers: with two tenants' realms served, one realm's share
/// is one of them.
const WORKERS: usize = 2;

/// Realm 1's sessions running [`BOUNDED`] at once, and how often each runs
/// it: more sessions than the realm's share of the workers.
const SESSIONS: usize = 3;
const RUNS: usize = 2;

/// A product of two lists none of which passes its filter: long enough that
/// the sessions' statements meet each other, bounded so each ends.
const BOUNDED: &str =
    "UNWIND range(1, 900) AS a UNWIND range(1, 900) AS b WITH a, b WHERE a + b < 0 RETURN count(*) AS n";

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-worker-share-arm-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }

    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let p = self.0.join(format!("{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("file:{}", p.display()).replace('\\', "/")
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    /// `rel` as a TOML literal string, its separators forward.
    fn lit(&self, rel: &str) -> String {
        format!("'{}'", self.p(rel).display()).replace('\\', "/")
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Two tenants: realm 1, the default coordinate, read by `alice`, and realm
/// 2, declared, read by `bob`.
fn security(secrets: &Secrets) -> SecurityConfig {
    SecurityConfig::parse(&security_text(secrets)).expect("the test configuration parses")
}

/// [`security`]'s configuration file.
fn security_text(secrets: &Secrets) -> String {
    let mut text = format!("{}\n[[namespace]]\nrealm = 2\nnamespace = 1\n\n", pki().tls_section());
    for (who, realm) in [("alice", 1), ("bob", 2)] {
        text.push_str(&format!(
            "[[auth.role]]\nname = \"reader{realm}\"\n\
             [[auth.grant]]\nrole = \"reader{realm}\"\naction = \"read\"\nresource = \"realm:{realm}\"\n\
             [[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [{realm}]\nroles = [\"reader{realm}\"]\n",
            secrets.verifier(who)
        ));
    }
    text
}

/// Serve [`security`] over TLS on [`WORKERS`] workers, the realm share of
/// the workers set by name to `share`.
fn serve(secrets: &Secrets, share: &str) -> Served {
    let mut cfg = ServerConfig {
        workers: WORKERS,
        security: Some(Arc::new(security(secrets))),
        read_timeout: Some(Duration::from_secs(120)),
        ..ServerConfig::default()
    };
    engram_server::levers::set(&mut cfg, "realm_worker_share", share).expect("realm_worker_share is a lever by name");
    serve_until_dropped(|| (Store::new(), Realm(1), Namespace(1)), cfg)
}

/// A session logged on as `who`, over TLS through the harness, once the
/// server listens.
fn session(addr: SocketAddr, who: &str) -> engram_test_tls::Client {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        match engram_test_tls::connect_with_credentials(addr, who, "pw") {
            Ok(c) => return c,
            Err(e) if std::time::Instant::now() >= deadline => panic!("{who} could not log on: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Realm 1's [`SESSIONS`] sessions each run [`BOUNDED`] [`RUNS`] times, all
/// at once, on the server at `addr`: the turns held at the realm's share
/// meanwhile, and every answer.
fn held_while_one_realm_runs(addr: SocketAddr) -> (u64, Vec<Vec<Value>>) {
    // A second tenant logged on, as the share counts realms served, not
    // realms busy; it runs nothing while realm 1's sessions run.
    let mut bob = session(addr, "bob");
    assert_eq!(bob.query("RETURN 1 AS n").expect("bob"), vec![Value::List(vec![Value::Int(1)].into())]);
    let sessions: Vec<engram_test_tls::Client> = (0..SESSIONS).map(|_| session(addr, "alice")).collect();
    let before = HELD.load(Ordering::Relaxed);
    let barrier = std::sync::Barrier::new(SESSIONS);
    let answers: Vec<Vec<Value>> = std::thread::scope(|s| {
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
    (HELD.load(Ordering::Relaxed) - before, answers)
}

#[test]
fn a_server_with_the_worker_share_off_holds_no_turn_at_a_realms_share() {
    // One server at a time, each stopped as its arm ends: the counter is the
    // process's (ledger L-1730).
    let secrets = Secrets::new();
    let (on, answered_on) = held_while_one_realm_runs(serve(&secrets, "true").addr);
    let (off, answered_off) = held_while_one_realm_runs(serve(&secrets, "false").addr);
    let zero = vec![Value::List(vec![Value::Int(0)].into()); RUNS];
    assert!(answered_on.iter().chain(&answered_off).all(|a| *a == zero), "{answered_on:?} / {answered_off:?}");
    assert!(
        on > 0,
        "with the share on, none of realm 1's {SESSIONS} sessions' turns was held at its share of one worker: \
         the statements never met, so this proves nothing"
    );
    assert_eq!(
        off, 0,
        "with realm_worker_share = false, {off} turn(s) of realm 1's sessions were held at a realm's share \
         (the share on held {on})"
    );
}

/// The shipped binary serving [`security_text`] over TLS on [`WORKERS`]
/// workers, with `flags`, printing its counters line every second; killed on
/// drop.
struct Binary {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    said: Vec<String>,
}

impl Binary {
    fn start(secrets: &Secrets, flags: &[&str]) -> Binary {
        use std::io::BufRead;
        let config = secrets.p("engram.toml");
        std::fs::write(&config, security_text(secrets)).expect("write the configuration");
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
        let deadline = std::time::Instant::now() + Duration::from_secs(90);
        loop {
            match self.lines.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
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

    /// The most turns held at a realm's share any counters line said, over
    /// the lines said from the boot to `window` after the statements ended: a
    /// count only grows, and the line is said within a second of a change,
    /// so the most is the count the statements left.
    fn turns_held(&mut self, window: Duration) -> u64 {
        let mut held = 0u64;
        let mut seen = false;
        let until = std::time::Instant::now() + window;
        while let Ok(l) = self.lines.recv_timeout(until.saturating_duration_since(std::time::Instant::now())) {
            if let Some((_, body)) = l.split_once(" counters: ") {
                if let Some(n) = body
                    .split_whitespace()
                    .find_map(|kv| kv.strip_prefix("turns_held_at_share="))
                    .and_then(|n| n.parse::<u64>().ok())
                {
                    held = held.max(n);
                    seen = true;
                }
            }
            self.said.push(l);
        }
        assert!(seen, "no counters line named turns_held_at_share:\n{}", self.said.join("\n"));
        held
    }
}

impl Drop for Binary {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// THE BINARY HAS THE SWITCH THE LEVER IS (ledger L-1473). Started with
/// `--no-realm-worker-share`, the server binary serves one realm's sessions
/// on every worker, holding none of their turns at the realm's share, and
/// says the arm at boot as the weakened default it is; started without it,
/// the same statements are held at the share, which proves they met. A
/// multi-realm comparison run on the binary (the release candidate's arm T)
/// could not take the share out before.
#[test]
fn a_binary_started_without_the_worker_share_holds_no_turn_at_a_realms_share() {
    let secrets = Secrets::new();
    // One server at a time, each its own process: the turns held, and
    // whether its boot said the arm as a weakened default.
    let mut arms = Vec::new();
    for flags in [&[][..], &["--no-realm-worker-share"][..]] {
        let mut server = Binary::start(&secrets, flags);
        let addr = server.listening();
        let (_, answered) = held_while_one_realm_runs(addr);
        let zero = vec![Value::List(vec![Value::Int(0)].into()); RUNS];
        assert!(answered.iter().all(|a| *a == zero), "{flags:?}: {answered:?}");
        let held = server.turns_held(Duration::from_secs(3));
        let said = server.said.iter().filter(|l| l.contains(&format!("WEAKENED DEFAULT: {ARM}"))).count();
        arms.push((held, said, server.said.join("\n")));
    }
    let (on, off) = (&arms[0], &arms[1]);
    assert!(
        on.0 > 0,
        "the binary with the share on held none of realm 1's {SESSIONS} sessions' turns at its share of one \
         worker: the statements never met, so this proves nothing"
    );
    assert_eq!(
        off.0, 0,
        "the binary started with --no-realm-worker-share held {} turn(s) of realm 1's sessions at a realm's share \
         (the share on held {})",
        off.0, on.0
    );
    assert_eq!(on.1, 0, "the binary with the share on said {ARM} as a weakened default:\n{}", on.2);
    assert_eq!(off.1, 1, "the binary with the share off did not say {ARM} once, as a weakened default:\n{}", off.2);
}

/// The arm is said as a weakened default wherever it is set, and the
/// production profile refuses it by its setting's name; with the share on,
/// neither.
#[test]
fn the_arm_without_the_worker_share_is_a_weakened_default_and_production_refuses_it() {
    let said = engram_server::realm_worker_share_weakened(false).expect("the arm is said");
    assert!(said.starts_with("realm_worker_share = false"), "{said}");
    assert_eq!(engram_server::realm_worker_share_weakened(true), None);
    let secrets = Secrets::new();
    let mut sec = security(&secrets);
    assert!(engram_server::realm_worker_share_under_the_profile(&sec, false).is_ok(), "the default profile");
    sec.profile = Profile::Production;
    let refused = engram_server::realm_worker_share_under_the_profile(&sec, false)
        .expect_err("a production profile refuses the arm")
        .to_string();
    assert!(refused.contains("realm_worker_share = false"), "the refusal does not name the setting: {refused}");
    assert!(engram_server::realm_worker_share_under_the_profile(&sec, true).is_ok(), "the share on is no weakening");
}

/// `cfg` with the realm share of the workers set by name, as the library's
/// `Options::set`, its environment and the C library set it.
fn worker_share(mut cfg: ServerConfig, on: &str) -> ServerConfig {
    engram_server::levers::set(&mut cfg, "realm_worker_share", on).expect("realm_worker_share is a lever by name");
    cfg
}

fn boot(cfg: ServerConfig) -> std::io::Result<Host> {
    Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default())
}

/// The `weakened` list of every configuration record on the chain in
/// `audit_dir`, opened under the audit key of `keys`.
fn recorded(audit_dir: &Path, keys: &KeySettings) -> Vec<Vec<String>> {
    let ring = engram_server::audit::open_ring(keys, None).expect("the keystore opens");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&audit_dir.join("audit.wal")).expect("read the chain");
    entries
        .iter()
        .filter_map(|e| match open_entry(&cipher, e).expect("a record opens under the audit key").event {
            AuditEvent::Config { weakened, .. } => Some(weakened),
            _ => None,
        })
        .collect()
}

/// The production profile's boot refuses the arm by the setting's name, set
/// by name beside the file, before its audit trail is opened: the boot's own
/// refusal, not the library's, which a program's `Database::open` asks
/// before it. With the share on, the same configuration is not refused for
/// it: it boots, or is refused for what this machine lacks (its beacons on
/// another filesystem from its chain).
#[test]
fn a_production_boot_refuses_the_arm_by_name_before_its_trail_is_opened() {
    let secrets = Secrets::new();
    let opts = engram_keystore::CreateOptions {
        split: (2, 3),
        ..engram_keystore::CreateOptions::default()
    };
    std::fs::create_dir_all(secrets.p("conf")).expect("the configuration's directory");
    engram_keystore::Keystore::create_split(
        &secrets.p("conf/keystore"),
        &secrets.p("shares"),
        &engram_crypto::SystemKeyRng::new(),
        opts,
    )
    .expect("the split ceremony");
    let sec = Arc::new(
        SecurityConfig::parse(&format!(
            "profile = \"production\"\n[auth]\nbootstrap_minutes = 0\n\n\
             [keys]\nkeystore = {}\nunlock_shares = ['file:{}', 'file:{}']\n\n\
             [audit]\ndir = {}\nbeacons = {}\n\n{}",
            secrets.lit("conf/keystore"),
            secrets.p("shares/share-1").display().to_string().replace('\\', "/"),
            secrets.p("shares/share-3").display().to_string().replace('\\', "/"),
            secrets.lit("audit"),
            secrets.lit("beacons/beacons"),
            pki().tls_section(),
        ))
        .expect("a production configuration with split unlock parses"),
    );
    let production = || ServerConfig {
        security: Some(Arc::clone(&sec)),
        ..ServerConfig::default()
    };
    let refused = match boot(worker_share(production(), "false")) {
        Ok(host) => {
            host.shutdown(Duration::from_secs(10));
            panic!("a production server booted with the realm share of the workers off");
        }
        Err(e) => e.to_string(),
    };
    assert!(
        refused.contains(&format!("profile = \"production\" refuses {ARM}")),
        "the refusal does not name {ARM}: {refused}"
    );
    assert!(!secrets.p("audit/audit.wal").exists(), "the trail was opened before {ARM} was refused");
    match boot(worker_share(production(), "true")) {
        Ok(host) => {
            host.shutdown(Duration::from_secs(10));
        }
        Err(e) => assert!(
            !e.to_string().contains("realm_worker_share"),
            "a production boot with the share on was refused for it: {e}"
        ),
    }
}

/// Set by name under the default profile, the arm boots, and the boot says
/// it as the weakened default it is; the trail's configuration record
/// carries the same line. A boot with the share on says nothing of it.
#[test]
fn the_arm_set_by_name_is_said_at_boot_and_on_the_trails_configuration_record() {
    for on in ["true", "false"] {
        let secrets = Secrets::new();
        let mut text = security_text(&secrets);
        text.push_str(&format!(
            "\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n",
            secrets.lit("keystore"),
            secrets.lit("unlock"),
            secrets.lit("audit"),
            secrets.lit("beacons/beacons"),
        ));
        std::fs::create_dir_all(secrets.p("audit")).expect("the trail's directory");
        std::fs::create_dir_all(secrets.p("beacons")).expect("the beacons' directory");
        let sec = SecurityConfig::parse(&text).expect("the configuration with a trail parses");
        let keys = sec.keys.clone().expect("keys");
        let cfg = ServerConfig {
            workers: WORKERS,
            security: Some(Arc::new(sec)),
            ..ServerConfig::default()
        };
        let host = boot(worker_share(cfg, on)).expect("the server boots");
        let said: Vec<String> = host.weakened().iter().filter(|w| w.starts_with(ARM)).cloned().collect();
        let closed = host.shutdown(Duration::from_secs(10));
        assert_eq!(closed.audit_beaconed, Some(true), "the trail was closed: {closed:?}");
        let boot_record: Vec<String> = recorded(&secrets.p("audit"), &keys)
            .first()
            .expect("the chain holds the boot's configuration record")
            .iter()
            .filter(|w| w.starts_with(ARM))
            .cloned()
            .collect();
        if on == "true" {
            assert!(said.is_empty(), "a boot with the share on said {said:#?}");
            assert!(boot_record.is_empty(), "a boot with the share on recorded {boot_record:#?}");
        } else {
            assert_eq!(said.len(), 1, "the boot did not say {ARM}");
            assert!(said[0].contains("arrival alone"), "the line says what it weakens: {}", said[0]);
            assert_eq!(boot_record, said, "the trail's configuration record is not what the boot said");
        }
    }
}

/// The reserve-based share of the workers (ledger L-1367; the owner's
/// decision of 2026-10-17, item 55) is set by name, as the share is, and is
/// under measurement: said as a weakened default, refused by the production
/// profile, and — keeping no worker for anyone at a bound of `0` — refused
/// at boot under any profile, by its setting's name.
#[test]
fn the_reserve_based_share_is_a_lever_under_measurement() {
    let mut cfg = ServerConfig::default();
    assert_eq!(cfg.realm_worker_reserve, None, "the reserve is on by default");
    engram_server::levers::set(&mut cfg, "realm_worker_reserve", "4").expect("realm_worker_reserve is a lever by name");
    assert_eq!(cfg.realm_worker_reserve, Some(4));
    engram_server::levers::set(&mut cfg, "realm_worker_reserve", "none").expect("none is the uniform share");
    assert_eq!(cfg.realm_worker_reserve, None);
    let said = engram_server::realm_worker_reserve_weakened(Some(4)).expect("the reserve is said");
    assert!(said.starts_with("realm_worker_reserve = 4"), "{said}");
    assert_eq!(engram_server::realm_worker_reserve_weakened(None), None);
    let secrets = Secrets::new();
    let mut sec = security(&secrets);
    assert!(engram_server::realm_worker_reserve_under_the_profile(&sec, Some(4)).is_ok(), "the default profile");
    sec.profile = Profile::Production;
    let refused = engram_server::realm_worker_reserve_under_the_profile(&sec, Some(4))
        .expect_err("a production profile refuses the reserve under measurement")
        .to_string();
    assert!(refused.contains("realm_worker_reserve"), "the refusal does not name the setting: {refused}");
    assert!(engram_server::realm_worker_reserve_under_the_profile(&sec, None).is_ok(), "the uniform share");
    // Nothing kept for anyone is refused at boot, under any profile.
    let mut nothing = ServerConfig::default();
    engram_server::levers::set(&mut nothing, "realm_worker_reserve", "0").expect("a number");
    let refused = boot(nothing).map(|_| ()).expect_err("a reserve of nothing booted").to_string();
    assert!(refused.contains("realm_worker_reserve = 0"), "the refusal does not name the setting: {refused}");
}

/// The reserve weighs the tenants' realms the dispatch counts, and with the
/// realm share off it counts none: a reserve set beside it would keep no
/// worker for anyone while the boot said the reserve was in force, so a
/// measurement arm configured so would time arrival order under the
/// reserve's name. Refused at boot, under any profile, naming both settings.
#[test]
fn a_reserve_with_the_realm_share_off_is_refused_at_boot_by_name() {
    let mut cfg = ServerConfig::default();
    engram_server::levers::set(&mut cfg, "realm_worker_share", "false").expect("a lever");
    engram_server::levers::set(&mut cfg, "realm_worker_reserve", "4").expect("a lever");
    let refused = boot(cfg).map(|_| ()).expect_err("a reserve with the realm share off booted").to_string();
    assert!(
        refused.contains("realm_worker_reserve") && refused.contains("realm_worker_share = false"),
        "the refusal does not name both settings: {refused}"
    );
    // Each alone still boots: the share's arm, and the reserve beside the share.
    for (name, value) in [("realm_worker_share", "false"), ("realm_worker_reserve", "4")] {
        let mut cfg = ServerConfig::default();
        engram_server::levers::set(&mut cfg, name, value).expect("a lever");
        let host = boot(cfg).unwrap_or_else(|e| panic!("{name} = {value} alone was refused: {e}"));
        let _ = host.shutdown(Duration::from_secs(10));
    }
}
