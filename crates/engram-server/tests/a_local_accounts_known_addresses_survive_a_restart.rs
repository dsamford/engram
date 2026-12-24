#![allow(clippy::disallowed_methods)]
//! A local account's known addresses survive a restart (the owner's decision
//! of 2026-10-17, item 64). A local account answers, at an address it has
//! logged on from, to its own failures there alone: a stranger who knows its
//! name can neither lock it out of that address nor hold back its logon
//! there (remediation plan M7). The addresses were held in memory only, so
//! after a restart, until the account logged on again, a stranger's failures
//! from anywhere locked it out everywhere — and local accounts are the
//! bootstrap and emergency path, which is when a restart is likely. The
//! server now keeps them beside its data, written as the account learns
//! them, and reads them back at its start.
//!
//! The server is booted in-process twice over one data directory, and its
//! clients reach it through a gateway that names the address each came from
//! (`Host::connect_forwarded`), so the account's address and the stranger's
//! are two addresses on any platform.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

/// Failures in a row that lock the account.
const LOCKOUT_FAILURES: usize = 3;

/// How long any one reply may take before the test calls it a stall.
const PATIENCE: Duration = Duration::from_secs(10);

/// Where the account logs on from, and where the stranger fails from.
const ITS_ADDRESS: &str = "10.1.1.1";
const STRANGERS_ADDRESS: &str = "10.9.9.9";

/// A second address the account logs on from.
const ITS_OTHER_ADDRESS: &str = "10.2.2.2";

/// Where a stranger guesses the account's password from, to lock it.
const SPRAYING_ADDRESS: &str = "10.8.8.8";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The server's directories, removed on drop.
struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-known-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets", "data"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A TOML literal string: no escaping, so a Windows path survives.
fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn file(p: &Path) -> String {
    format!("'file:{}'", p.display())
}

/// The configuration both boots read: TLS, as production is served, a local
/// account `root` that locks after [`LOCKOUT_FAILURES`] failures, and the
/// data directory `data`, beside which the server generates the keys its
/// audit trail is sealed under.
fn config(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = d.p("secrets/root.phc");
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let text = format!(
        "[auth]\nlockout_failures = {LOCKOUT_FAILURES}\nbootstrap_minutes = 0\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         {}\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.local]]\nsubject = \"root\"\nverifier = {}\nrealms = [1]\nroles = [\"reader\"]\n",
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        pki().tls_section(),
        file(&verifier),
    );
    let mut sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    sec.data_dir = Some(d.p("data"));
    sec
}

fn boot(d: &Dirs) -> Host {
    let cfg = ServerConfig {
        security: Some(Arc::new(config(d))),
        ..ServerConfig::default()
    };
    Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the server boots")
}

// ─── The wire ───────────────────────────────────────────────────────────────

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
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// One whole message from `bytes`: its tag, and its first field's `code`
/// and `message` where it is a map carrying them.
fn read_one(bytes: &[u8]) -> Option<(u8, String, String)> {
    let mut payload = Vec::new();
    let mut at = 0;
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            let text = |k: &str| match fields.first().cloned().map(Pack::into_value) {
                Some(Ok(Value::Map(m))) => match m.get(k) {
                    Some(Value::Str(v)) => v.clone(),
                    _ => String::new(),
                },
                _ => String::new(),
            };
            return Some((tag, text("code"), text("message")));
        }
        payload.extend_from_slice(bytes.get(at..at + size)?);
        at += size;
    }
    None
}

/// A LOGON as `root` with `password`, from `address`: `Ok` when it was
/// accepted, else the code and message it was refused with.
fn log_on_from(host: &Host, address: &str, password: &str) -> Result<(), String> {
    let c = host.connect_forwarded(address).map_err(|e| format!("a connection from {address}: {e}"))?;
    let reply = |what: &str| -> Result<(u8, String, String), String> {
        let bytes = c.recv_timeout(PATIENCE).map_err(|e| format!("{what}: {e}"))?;
        read_one(&bytes).ok_or_else(|| format!("{what}: no whole message"))
    };
    c.send(DRIVER_HANDSHAKE.to_vec()).map_err(|e| format!("the Bolt handshake: {e}"))?;
    let v = c.recv_timeout(PATIENCE).map_err(|e| format!("the Bolt version: {e}"))?;
    assert_eq!(v.len(), 4, "the Bolt version");
    c.send(msg(0x01, vec![map(&[("user_agent", s("known-addresses/1"))])]))
        .map_err(|e| format!("HELLO: {e}"))?;
    match reply("HELLO")? {
        (0x70, _, _) => {}
        other => return Err(format!("HELLO was answered {other:?}")),
    }
    let logon = [("scheme", s("basic")), ("principal", s("root")), ("credentials", s(password))];
    c.send(msg(0x6A, vec![map(&logon)])).map_err(|e| format!("LOGON: {e}"))?;
    match reply("LOGON")? {
        (0x70, _, _) => Ok(()),
        (_, code, message) => Err(format!("{code}: {message}")),
    }
}

/// After a restart, a stranger who knows the account's name fails from his
/// address until the account is locked there, and the account still logs on
/// from the address it logged on from before the restart. Before, the
/// restart had forgotten that address: the stranger's failures locked the
/// account out of every address.
#[test]
fn after_a_restart_a_strangers_failures_do_not_lock_an_account_out_from_its_known_address() {
    let d = Dirs::new();
    let host = boot(&d);
    log_on_from(&host, ITS_ADDRESS, "pw").expect("root logs on from its own address");
    host.shutdown(Duration::from_secs(10));
    drop(host);
    // Kept beside the data, sealed under the server's own key: neither the
    // account nor its address is on disk in the clear.
    let kept = std::fs::read(d.p("data").join(engram_server::auth::KNOWN_SOURCES_FILE))
        .expect("the addresses the account logged on from are kept in its data directory");
    for clear in [ITS_ADDRESS, "root"] {
        assert!(
            !kept.windows(clear.len()).any(|w| w == clear.as_bytes()),
            "the kept addresses name {clear:?} in the clear"
        );
    }

    let host = boot(&d);
    for i in 1..=LOCKOUT_FAILURES + 2 {
        assert!(
            log_on_from(&host, STRANGERS_ADDRESS, "a guess").is_err(),
            "the stranger's guess {i} was accepted"
        );
    }
    assert!(
        log_on_from(&host, STRANGERS_ADDRESS, "pw").is_err(),
        "the fixture: {} failures did not lock the account at the stranger's address",
        LOCKOUT_FAILURES + 2
    );
    if let Err(refused) = log_on_from(&host, ITS_ADDRESS, "pw") {
        panic!(
            "after a restart, a stranger's failures elsewhere locked the account out of the address it had \
             logged on from: {refused}"
        );
    }
    host.shutdown(Duration::from_secs(10));
}

/// The writer that keeps the known addresses holds no close up: the close
/// is over well inside the poll a reader blocked on a quiet socket looks for
/// a stop by. The writer waited for addresses to write on a condition of its
/// own, which a stop did not wake, so a close of a server with local
/// accounts and a data directory waited out that poll for it: half a second
/// under the default, and here, with the poll at a minute, more than the
/// close's whole grace (ledger L-1672).
#[test]
fn a_close_does_not_wait_out_a_quiet_sockets_poll_for_the_known_addresses_writer() {
    let d = Dirs::new();
    let cfg = ServerConfig {
        security: Some(Arc::new(config(&d))),
        ..ServerConfig::default()
    };
    let options = HostOptions {
        stop_poll: Duration::from_secs(60),
        ..HostOptions::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, options).expect("the server boots");
    log_on_from(&host, ITS_ADDRESS, "pw").expect("root logs on from its own address");
    let kept = d.p("data").join(engram_server::auth::KNOWN_SOURCES_FILE);
    wait_for(|| std::fs::read(&kept).ok(), "the address the account logged on from was not kept");
    let started = std::time::Instant::now();
    let report = host.shutdown(Duration::from_secs(10));
    let took = started.elapsed();
    assert!(report.complete(), "a thread outlived the close: {report:?}");
    assert!(
        took < Duration::from_secs(5),
        "the close took {took:?}: it waited for a thread's poll, not for its work"
    );
}

/// What `probe` gives once it gives anything, waited for up to
/// [`PATIENCE`]; `what` is the failure's message.
fn wait_for<T>(probe: impl Fn() -> Option<T>, what: &str) -> T {
    let until = std::time::Instant::now() + PATIENCE;
    loop {
        if let Some(found) = probe() {
            return found;
        }
        assert!(std::time::Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A logon from an address the account knows already, which only moves it
/// to the account's most recent, writes nothing while the logon waits: the
/// file is sealed, synced and renamed into place by a writer of its own,
/// never on the authentication threads every tenant's logons share, and a
/// move alone is written a while later, by the close at the latest. An
/// account used from two addresses in turn moves one at almost every logon,
/// and the rewrite each made, on a volume whose syncs can take seconds,
/// held one of the two authentication threads for every other tenant's
/// logons to queue behind. An address learned is written at once, still off
/// the logon; and the order the addresses were last used in, which decides
/// the one let go first, is not lost.
#[test]
fn a_logon_alternating_between_two_known_addresses_does_not_rewrite_them() {
    let d = Dirs::new();
    let kept = d.p("data").join(engram_server::auth::KNOWN_SOURCES_FILE);
    let read = || std::fs::read(&kept).ok();
    let host = boot(&d);
    log_on_from(&host, ITS_ADDRESS, "pw").expect("root logs on from its own address");
    let first = wait_for(read, "the address the account logged on from was not kept");
    log_on_from(&host, ITS_OTHER_ADDRESS, "pw").expect("root logs on from its other address");
    let learned = wait_for(
        || read().filter(|now| *now != first),
        "the second address the account logged on from was not kept",
    );
    for from in [ITS_ADDRESS, ITS_OTHER_ADDRESS, ITS_ADDRESS, ITS_OTHER_ADDRESS, ITS_ADDRESS] {
        log_on_from(&host, from, "pw").expect("root logs on from an address it knows");
        assert!(
            read().as_ref() == Some(&learned),
            "a logon from {from}, which only moved an address the account knows to its most recent, rewrote the \
             file the addresses are kept in"
        );
    }
    host.shutdown(Duration::from_secs(10));
    drop(host);
    assert!(
        read().is_some_and(|closed| closed != learned),
        "the order the account last used its addresses in was not kept by the close"
    );
}

/// Put a known-addresses file naming `address` as `root`'s in the data
/// directory, in the clear: as a server with no key ring writes it — no
/// audit trail and no encryption at rest — or as anyone who can write the
/// directory can. The address is named as the server counts one the gateway
/// names.
fn plant_in_the_clear(d: &Dirs, address: &str) {
    let source = engram_authz::forwarded_source(address);
    std::fs::write(
        d.p("data").join(engram_server::auth::KNOWN_SOURCES_FILE),
        format!("{{\"accounts\": {{\"root\": [\"{source}\"]}}}}"),
    )
    .expect("write");
}

/// Every file under `dir` whose bytes hold `text`.
fn files_naming(dir: &Path, text: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(at) = dirs.pop() {
        for entry in std::fs::read_dir(&at).expect("a directory").flatten() {
            let p = entry.path();
            if p.is_dir() {
                dirs.push(p);
            } else if std::fs::read(&p).is_ok_and(|b| b.windows(text.len()).any(|w| w == text.as_bytes())) {
                found.push(p);
            }
        }
    }
    found
}

/// A known-addresses file in the clear beside a server that keeps a key ring
/// — written before the directory had one, or put there by anyone who can
/// write it — is not left there: the server keeps the file sealed, so one in
/// the clear is removed at the start, and the data directory names no
/// account and no address. Before, it was read as it stood and stayed,
/// naming both, for as long as the account logged on only from addresses it
/// knew, which rewrites nothing.
#[test]
fn a_known_addresses_file_in_the_clear_is_not_left_beside_a_server_that_seals_it() {
    let d = Dirs::new();
    plant_in_the_clear(&d, ITS_ADDRESS);
    let host = boot(&d);
    let named = |when: &str| {
        for clear in [ITS_ADDRESS, "root"] {
            let naming = files_naming(&d.p("data"), clear);
            assert!(
                naming.is_empty(),
                "{when}, a server that seals its known addresses left {clear:?} in the clear in {naming:?}"
            );
        }
    };
    named("once it served");
    host.shutdown(Duration::from_secs(10));
    drop(host);
    named("once it closed");
}

/// An address that a known-addresses file in the clear names is not taken
/// for one the account knows by a server that seals the file: the file is
/// not its own, and nothing says who wrote it. At an address it knows, an
/// account answers to its failures there alone, so an address put in the
/// file by whoever can write the data directory is one where the account's
/// lock does not hold: once failures elsewhere have locked the account,
/// guesses from there are still tried, and the right one logs on. Untrusted,
/// it is an address like any other, where the lock holds.
#[test]
fn an_address_a_known_addresses_file_in_the_clear_names_is_not_one_the_account_knows() {
    let d = Dirs::new();
    plant_in_the_clear(&d, STRANGERS_ADDRESS);
    let host = boot(&d);
    for i in 1..=LOCKOUT_FAILURES + 2 {
        assert!(
            log_on_from(&host, SPRAYING_ADDRESS, "a guess").is_err(),
            "the guess {i} from {SPRAYING_ADDRESS} was accepted"
        );
    }
    assert!(
        log_on_from(&host, ITS_ADDRESS, "pw").is_err(),
        "the fixture: {} failures did not lock the account at an address it has not logged on from",
        LOCKOUT_FAILURES + 2
    );
    if log_on_from(&host, STRANGERS_ADDRESS, "pw").is_ok() {
        panic!(
            "a guess from the address a known-addresses file in the clear named logged on while the account was \
             locked: the address was taken for one the account knows"
        );
    }
    host.shutdown(Duration::from_secs(10));
}
