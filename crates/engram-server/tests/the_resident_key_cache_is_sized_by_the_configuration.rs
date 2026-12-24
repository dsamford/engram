#![allow(clippy::disallowed_methods)]
//! How many keys the server holds unwrapped at once is a setting
//! (`[keys] max_resident_keys`), not a constant: past it a key of the realm
//! holding the most is let go. A deployment whose tenants, namespaces and
//! column keys outgrow the default re-unwraps the excess at every
//! statement's start — a round trip each, under a remote custodian — with no
//! way to say otherwise; one that wants less of a memory dump to yield could
//! not ask for fewer (the M26 follow-up, handed to R3-ops).

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use engram_key::Realm;
use engram_server::config::SecurityConfig;

struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &std::path::Path, extra: &str) -> Result<SecurityConfig, String> {
    SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = '{}'\nunlock_file = '{}'\nallow_colocated_unlock = true\n{extra}",
        dir.join("keystore").display(),
        dir.join("unlock").display()
    ))
    .map_err(|e| e.to_string())
}

#[test]
fn the_resident_key_cache_is_sized_by_the_configuration() {
    let d = Dir(std::env::temp_dir().join(format!("engram-resident-keys-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&d.0);
    std::fs::create_dir_all(&d.0).expect("dir");
    let sec = config(&d.0, "max_resident_keys = 64\n").expect("the setting is taken");
    let keys = sec.keys.expect("[keys]");
    assert_eq!(keys.max_resident_keys, 64);
    let ring = engram_server::audit::open_ring(&keys, None).expect("the ring opens");
    for r in 1..=200u32 {
        let id = ring.provision(Realm(r), 1).expect("a tenant key");
        // Used, so held unwrapped.
        ring.key(id).expect("the key unwraps");
    }
    let held = ring.resident().len();
    assert!(held <= 64, "the ring holds {held} keys unwrapped, past the 64 the configuration allows");
    assert!(held >= 32, "the ring let go of more than it had to: {held} of 64 held");
    drop(ring);
    // The default, said by name; and a size the server's own keys do not fit.
    let default = config(&d.0, "").expect("parses").keys.expect("[keys]");
    assert_eq!(default.max_resident_keys, engram_server::config::DEFAULT_MAX_RESIDENT_KEYS);
    let e = config(&d.0, "max_resident_keys = 8\n").expect_err("too few to hold the server's own keys");
    assert!(e.contains("max_resident_keys"), "{e}");
}

/// The namespaces of realm 7 a served server is asked to write in: each a
/// key of its own, more than the smallest cache holds beside the server's
/// own keys.
const NAMESPACES: u32 = 80;

/// The first namespaces, written in again once every one has been.
const REVISITED: u32 = 10;

/// The configuration file of a server over `d` holding `cap` keys unwrapped
/// at most (the default where `None`), sealed at rest under the keystore it
/// names, with authentication on — `alice` reads and writes realm 7, in any
/// namespace it serves, and `sam` administers the server — an audit trail
/// exporting JSON Lines, and the harness's `[tls]`. Realm 7 serves namespace
/// 1 from the file.
fn configure(d: &Path, cap: Option<usize>) -> PathBuf {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.join("alice.phc"), format!("{phc}\n")).expect("write the verifier");
    let lit = |name: &str| format!("'{}'", d.join(name).display());
    let cap = cap.map_or(String::new(), |n| format!("max_resident_keys = {n}\n"));
    let text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         [keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n{cap}\n\
         [encryption]\nat_rest = true\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n{}\n\
         [[namespace]]\nrealm = 7\nnamespace = 1\n\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:7\"\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = 'file:{verifier}'\nrealms = [7]\nroles = [\"writer\"]\n\
         [[auth.local]]\nsubject = \"sam\"\nverifier = 'file:{verifier}'\nrealms = []\nroles = [\"server_admin\"]\n",
        lit("keystore"),
        lit("unlock"),
        lit("audit"),
        lit("beacons"),
        lit("audit.jsonl"),
        engram_test_tls::pki().tls_section(),
        verifier = d.join("alice.phc").display(),
    );
    // Read here as the binary reads it, so a slip in the test's own file
    // fails by name rather than as a server that never listens.
    SecurityConfig::parse(&text).expect("the test configuration parses");
    let p = d.join("engram.toml");
    std::fs::write(&p, text).expect("write the configuration");
    p
}

/// The shipped binary over `data`, configured by `config`, once it says
/// where it listens. It holds eight graphs open that no session uses
/// (`--resident-graphs 8`): a graph holds its namespace's key while it is
/// open, so a namespace written in again asks the ring for its key only once
/// its graph was let go and is opened again. The binary opens and sizes its
/// key ring itself, from the file, as a deployment's does.
struct Served {
    child: Child,
    addr: SocketAddr,
}

impl Served {
    fn start(config: &Path, data: &Path) -> Served {
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--config")
            .arg(config)
            .arg("--data-dir")
            .arg(data)
            .args(["--resident-graphs", "8"])
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = std::sync::mpsc::channel();
        let err = child.stderr.take().expect("stderr");
        // Read for as long as the server writes, after it listens too, so its
        // stderr never fills; what it says once it listens is let go.
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        });
        let mut said = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        let line = loop {
            match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(l) if l.contains("listening on") => break l,
                Ok(l) => said.push(l),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("the server never listened:\n{}", said.join("\n"));
                }
            }
        };
        let addr = line.rsplit("://").next().expect("an address").trim().parse().expect("the address");
        Served { child, addr }
    }
}

impl Drop for Served {
    /// A failing test never leaves a server running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The export's records of realm 7's namespace keys unwrapped, by
/// namespace, and how many LOGONs it holds.
fn exported(d: &Path) -> (Vec<u64>, usize) {
    let text = std::fs::read_to_string(d.join("audit.jsonl")).unwrap_or_default();
    let records: Vec<serde_json::Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let unwrapped = records
        .iter()
        .filter(|r| r["event"] == "key" && r["op"] == "unwrap" && r["key_realm"] == 7)
        .filter_map(|r| r["namespace"].as_u64())
        .collect();
    let logons = records.iter().filter(|r| r["event"] == "auth_succeeded").count();
    (unwrapped, logons)
}

/// A write in namespace `ns` of realm 7, on a session of alice's of its own,
/// over TLS.
fn write_in(addr: SocketAddr, ns: u32) {
    let alice = engram_bolt::client::Logon::Basic {
        principal: "alice",
        password: "pw",
    };
    let mut c = engram_test_tls::connect_in(addr, alice, ns).unwrap_or_else(|e| panic!("alice in namespace {ns}: {e}"));
    c.run("CREATE (:K {v: 1})").unwrap_or_else(|e| panic!("a write in namespace {ns}: {e}"));
}

/// The unwrap records of each of the first [`REVISITED`] namespaces, once
/// the export holds `logons` LOGONs: a write's key is unwrapped before the
/// LOGON after it, so the export holds the writes' records by then.
fn unwraps_once(d: &Path, logons: usize) -> Vec<usize> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (unwrapped, seen) = exported(d);
        if seen >= logons {
            return (1..=u64::from(REVISITED)).map(|ns| unwrapped.iter().filter(|n| **n == ns).count()).collect();
        }
        assert!(Instant::now() < deadline, "the export holds {seen} of the {logons} LOGONs");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The cache's size at work in the shipped binary, through its sessions and
/// its audit trail (ledger L-1722): the binary reads `[keys]
/// max_resident_keys` from its file and opens its key ring with it, sealing
/// its data directory at rest. Sessions over TLS write in more namespaces
/// than the smallest cache holds keys for, each namespace a key of its own,
/// and then in the first ones again. Held to 64, the server let the first
/// namespaces' keys go to hold the later ones, and writing there again
/// unwraps their keys again, on the trail's record; held to the default, it
/// held them all and unwraps none of them again.
#[test]
fn a_served_server_unwraps_again_only_the_keys_its_cache_had_no_room_for() {
    for (cap, again) in [(Some(64), true), (None, false)] {
        let d = std::env::temp_dir().join(format!("engram-served-resident-keys-{}-{cap:?}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let d = Dir(d);
        let served = Served::start(&configure(&d.0, cap), &d.0.join("data"));
        let addr = served.addr;
        // Realm 7's namespaces past its first, each declared by statement as
        // an operator declares one: the server serves it from then on.
        let mut sam = engram_test_tls::connect_with_credentials(addr, "sam", "pw").expect("sam logs on");
        for ns in 2..=NAMESPACES {
            sam.run(&format!("CREATE NAMESPACE {ns} AS OVERLAY FOR REALM 7"))
                .unwrap_or_else(|e| panic!("namespace {ns} declared: {e}"));
        }
        drop(sam);
        for ns in 1..=NAMESPACES {
            write_in(addr, ns);
        }
        // A write in the last namespace, whose key is held: its LOGON marks
        // where the first pass's records end on the export.
        write_in(addr, NAMESPACES);
        let first = unwraps_once(&d.0, NAMESPACES as usize + 1);
        assert!(first.iter().all(|n| *n > 0), "a namespace's first write unwrapped no key of its: {first:?}");
        for ns in 1..=REVISITED {
            write_in(addr, ns);
        }
        write_in(addr, NAMESPACES);
        let after = unwraps_once(&d.0, (NAMESPACES + REVISITED) as usize + 2);
        let unwrapped_again = (0..REVISITED as usize).filter(|i| after[*i] > first[*i]).count();
        if again {
            assert!(
                unwrapped_again > 0,
                "held to 64 keys, a served server wrote in {NAMESPACES} namespaces and then the first {REVISITED} \
                 again, and unwrapped none of their keys again: {first:?} then {after:?}"
            );
        } else {
            assert_eq!(
                unwrapped_again, 0,
                "held to the default, a served server unwrapped keys again it had room to hold: {first:?} then \
                 {after:?}"
            );
        }
    }
}
