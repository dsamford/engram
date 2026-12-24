#![allow(clippy::disallowed_methods)]
//! The custodian's paths that `engram-bao`'s live test does not reach, against
//! a REAL OpenBao: a keystore backup proven through a live Transit key
//! (remediation plan M21), and a key miss while the path to OpenBao is cut
//! (remediation plan M26). The stand-in suites prove the same against an
//! in-process OpenBao (`verify_backup_proves_customer_held_rows`, in
//! `a_keystore_backup_is_verified_without_starting_a_server.rs`) and an
//! in-process custodian (`a_key_miss_never_waits_under_a_store_lock`, in
//! `engram-store`'s `a_key_miss_never_waits_under_a_store_lock.rs`); this one
//! proves them against the server those stand in for.
//!
//! It runs when `ENGRAM_TEST_BAO_ADDR` names one, with the variables
//! `engram-bao/tests/live_openbao.rs` reads: `ENGRAM_TEST_BAO_TOKEN` (a token
//! allowed to create, read, use and delete `transit/keys/engram-live-*`, and
//! to list the mount's keys), `ENGRAM_TEST_BAO_CA` for https (a PEM file),
//! and optionally `ENGRAM_TEST_BAO_NAMESPACE` and `ENGRAM_TEST_BAO_TRANSIT`
//! (the Transit mount, `transit` by default). Otherwise it says SKIP, loudly:
//! a live test that passes silently by not running is the failure this
//! project is organised against. Every Transit key it makes is deleted when
//! it ends, however it ends, by `engram-bao`'s `support/live_bao.rs` guard:
//! the keys a test names by name, then any other under its prefix that the
//! mount's list shows. Without `list` on the mount's keys the guard says it
//! could not sweep, naming the mount. The server it configures reads the
//! token from the same variable, so the live credential is in the process
//! environment and in no file.
//!
//! The key miss cuts the path to OpenBao with a relay on loopback, so it needs
//! an address on loopback: a development server, or a port-forward to the
//! cluster's. Given another, it says SKIP and why. The harness's own tests —
//! of that path, and of how the token reaches the server, by its variable —
//! need no OpenBao, and run without one.

#[path = "../../engram-bao/tests/support/live_bao.rs"]
mod live_bao;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use engram_bao::{BaoAuth, BaoClient, BaoSettings, TransitCustodian, TransitKey};
use engram_crypto::{Custodian, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::at_rest::{prepare, verify_backup};
use engram_server::config::SecurityConfig;
use engram_store::{AtRest, AtRestError, KeyView, Store, StoreError, StoredValue, with_key_view};
use live_bao::Leftovers;
use serde_json::json;
use zeroize::Zeroizing;

// ─── The live OpenBao ───────────────────────────────────────────────────────

/// The variable that holds the live token, for this test and for the server
/// it configures.
const TOKEN_VAR: &str = "ENGRAM_TEST_BAO_TOKEN";

/// Where the live OpenBao is, and how this test reaches it.
struct Live {
    address: String,
    token: String,
    ca: Option<PathBuf>,
    namespace: Option<String>,
    mount: String,
}

fn live() -> Option<Live> {
    let Ok(address) = std::env::var("ENGRAM_TEST_BAO_ADDR") else {
        eprintln!("SKIP: ENGRAM_TEST_BAO_ADDR is not set, so no live OpenBao was exercised");
        return None;
    };
    Some(Live {
        address: address.trim_end_matches('/').to_string(),
        token: std::env::var(TOKEN_VAR).expect("ENGRAM_TEST_BAO_TOKEN with ENGRAM_TEST_BAO_ADDR"),
        ca: std::env::var("ENGRAM_TEST_BAO_CA").ok().map(PathBuf::from),
        namespace: std::env::var("ENGRAM_TEST_BAO_NAMESPACE").ok(),
        mount: std::env::var("ENGRAM_TEST_BAO_TRANSIT").unwrap_or_else(|_| "transit".into()),
    })
}

impl Live {
    /// A client of the live OpenBao at `address` — its own, or a path to it —
    /// whose requests give up after `timeout`.
    fn client(&self, address: &str, timeout: Duration) -> Arc<BaoClient> {
        BaoClient::connect(BaoSettings {
            address: address.to_string(),
            namespace: self.namespace.clone(),
            ca_pem: self.ca.as_ref().map(|p| std::fs::read(p).expect("ENGRAM_TEST_BAO_CA")),
            auth: BaoAuth::Token(Zeroizing::new(self.token.clone())),
            timeout,
        })
        .expect("connect to the live OpenBao")
    }

    /// The `[bao]` section that connects a server to it. The token is named
    /// by its variable, which the server reads as this test does: a real
    /// token, which creates, deletes and uses this run's Transit keys, is
    /// written to no file.
    fn section(&self) -> String {
        let mut t = format!("[bao]\naddress = \"{}\"\n", self.address);
        if let Some(ns) = &self.namespace {
            t.push_str(&format!("namespace = \"{ns}\"\n"));
        }
        if let Some(ca) = &self.ca {
            t.push_str(&format!("ca = {}\n", lit(ca)));
        }
        t.push_str(&format!("[bao.auth]\nmethod = \"token\"\ntoken = 'env:{TOKEN_VAR}'\n"));
        t
    }
}

/// This run's Transit keys on the live mount, `engram-live-<pid>-<tag>-<realm>`
/// and its namespace's `…-<realm>-ns-1`, deleted when it ends however it
/// ends — through a client of the server's own address, so a path this test
/// cut does not keep them. A namespace's own key has a Transit key of its
/// own, which a realm's key going does not take, so each is named: the
/// key-miss case left its namespace's on the mount when only the realm's
/// went and the mount's list, which the guard sweeps too, was not readable.
struct LiveKeys {
    transit: TransitCustodian,
    prefix: String,
    // Last: its keys are deleted once nothing here asks for them.
    _leftovers: Leftovers,
}

impl LiveKeys {
    fn new(live: &Live, tag: &str, realms: &[u32]) -> LiveKeys {
        let prefix = format!("engram-live-{}-{tag}-", std::process::id());
        let client = live.client(&live.address, Duration::from_secs(10));
        let named: Vec<String> = realms
            .iter()
            .flat_map(|r| [format!("{prefix}{r}"), format!("{prefix}{r}-ns-1")])
            .collect();
        LiveKeys {
            transit: TransitCustodian::new(
                Arc::clone(&client),
                "bao",
                live.mount.clone(),
                TransitKey::PerRealm { prefix: prefix.clone() },
            ),
            _leftovers: Leftovers::new(client, &live.mount, &prefix, &named),
            prefix,
        }
    }

    /// The Transit key of `realm`'s name.
    fn name(&self, realm: u32) -> String {
        format!("{}{realm}", self.prefix)
    }

    /// Delete `realm`'s key, as its shred does.
    fn delete(&self, realm: u32) {
        self.transit
            .destroy_realm(Realm(realm))
            .unwrap_or_else(|e| panic!("delete {} on the live OpenBao: {e:?}", self.name(realm)));
    }
}

// ─── Scratch ────────────────────────────────────────────────────────────────

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("engram-live-bao-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for s in ["conf", "data", "backup"] {
            std::fs::create_dir_all(d.join(s)).expect("dir");
        }
        Dir(d)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn px(realm: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

// ─── A keystore backup, proven through the live OpenBao ─────────────────────

/// Copy the live keystore and its key table to `backup/`.
fn back_up(d: &Dir) {
    for f in ["keystore", "keystore.table"] {
        std::fs::copy(d.p("conf").join(f), d.p("backup").join(f)).expect("back the keystore up");
    }
}

/// A realm under a customer-held key in a live OpenBao: its rows are
/// OpenBao's to unwrap, so a backup is proven by asking the live Transit key
/// for each of them, through the key the configuration names (remediation
/// plan M21). A backup taken before the realm's key was rotated lacks a live
/// generation, and does not verify, naming it; a backup taken after it does.
/// And with the customer's key gone from OpenBao, nothing it wrapped is
/// proven.
#[test]
fn verify_backup_proves_customer_held_rows_through_a_live_openbao() {
    let Some(live) = live() else {
        return;
    };
    let d = Dir::new("backup");
    let keys = LiveKeys::new(&live, "backup", &[7]);
    // The customer's key: made on the live mount, as a tenant makes its own.
    let made = live.client(&live.address, Duration::from_secs(10)).request(
        "POST",
        &format!("{}/keys/{}", live.mount, keys.name(7)),
        Some(json!({ "type": "aes256-gcm96" })),
    );
    if let Err(e) = made {
        panic!("make {} on the live OpenBao: {e}", keys.name(7));
    }
    let config = d.p("conf/engram.toml");
    std::fs::write(
        &config,
        format!(
            // One disk on a test machine: the colocation refusal is tested
            // where it is the subject.
            "[auth]\nmode = \"off\"\n\n{}\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\
             [[keys.tenant]]\nname = \"acme\"\nkey = \"{}\"\nrealm = 7\nmount = \"{}\"\n",
            live.section(),
            lit(&d.p("conf/keystore")),
            lit(&d.p("conf/unlock")),
            keys.name(7),
            live.mount,
        ),
    )
    .expect("write config");
    let sec = SecurityConfig::load(&config).expect("loads");
    let settings = sec.keys.as_ref().expect("keys");

    // Realm 1 under the keystore, realm 7 under the customer's live key.
    {
        let at_rest = prepare(&sec, &d.p("data")).expect("prepare").at_rest.expect("on");
        let store = Store::with_at_rest(Arc::clone(&at_rest));
        let ring = at_rest.ring();
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(7), acme);
        for realm in [1, 7] {
            store
                .put(&px(realm), b"k", StoredValue::Plain(b"v".to_vec()))
                .expect("put");
        }
        back_up(&d);
    }
    let table = std::fs::read(d.p("conf/keystore.table")).expect("the key table");
    assert!(
        table.windows(7).any(|w| w == b"vault:v"),
        "no row of the key table is a Transit ciphertext: realm 7's key was not wrapped by the live OpenBao"
    );
    let first = verify_backup(&d.p("backup/keystore"), settings).expect("a backup of a realm under a live customer-held key verifies");
    assert!(first.remote >= 1, "no row was proven through the live OpenBao: {first:?}");

    // Since the backup: realm 7's key rotated, its new generation wrapped by
    // the live key. The backup lacks it.
    {
        let at_rest = prepare(&sec, &d.p("data")).expect("prepare").at_rest.expect("on");
        at_rest.rotate(Realm(7)).expect("realm 7 rotates under its live key");
    }
    let e = verify_backup(&d.p("backup/keystore"), settings).expect_err("a backup missing a live generation verified");
    assert!(e.contains("realm 7 epoch 2"), "the refusal names the generation the backup lacks: {e}");
    back_up(&d);
    let now = verify_backup(&d.p("backup/keystore"), settings).expect("a backup taken now verifies");
    assert!(now.remote > first.remote, "the new generation was not proven through the live OpenBao: {now:?}");

    // The customer's key gone from OpenBao: a backup of what it wrapped is
    // not proven, and the refusal names the realm.
    keys.delete(7);
    let e = verify_backup(&d.p("backup/keystore"), settings).expect_err("a row whose live key is gone was proven");
    assert!(e.contains("realm 7"), "the refusal names the realm whose key did not unwrap: {e}");
}

// ─── A key miss while the path to the live OpenBao is cut ──────────────────

/// How long the custodian's client waits for an answer before it gives up:
/// longer than any wait the test allows another session.
const OUTAGE: Duration = Duration::from_secs(6);

/// How long another session's read or write may take while the path is cut:
/// far more than either needs, far less than the outage.
const PROMPT: Duration = Duration::from_secs(3);

/// A path to the live OpenBao that this test can cut, as a network fails: a
/// loopback listener relaying each connection to the server. Cut, it relays
/// nothing either way and holds every connection open — no refusal and no
/// answer, until the client's own timeout — and notes each connection a
/// request waits on; restored, it relays again from where it stopped.
struct CutPath {
    /// The live address, through the relay.
    address: String,
    state: Arc<PathState>,
}

#[derive(Default)]
struct PathState {
    cut: AtomicBool,
    /// Connections a request waits on at the cut, now.
    waiting: AtomicUsize,
    /// Connections a request waited on at the cut, since it was first cut.
    asked_while_cut: AtomicU64,
}

impl CutPath {
    /// A path to `address`, or `None` when it is not on loopback: the relay
    /// listens on loopback, and an https server's name must still be the one
    /// its certificate names.
    fn to(address: &str) -> Option<CutPath> {
        let (scheme, rest) = address.split_once("://")?;
        let authority = rest.split('/').next().unwrap_or("");
        let default = if scheme == "https" { 443 } else { 80 };
        let (host, port) = match authority.strip_prefix('[') {
            Some(v6) => {
                let (h, after) = v6.split_once(']')?;
                (h, after.strip_prefix(':').map_or(Some(default), |p| p.parse().ok())?)
            }
            None => match authority.rsplit_once(':') {
                Some((h, p)) => (h, p.parse().ok()?),
                None => (authority, default),
            },
        };
        let loopback = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !loopback {
            return None;
        }
        // A name can resolve to more than one loopback address — `localhost`
        // to `::1` first on many machines — where a server listens on one
        // alone: `bao server -dev` on 127.0.0.1. The relay forwards to the
        // address that accepts, and listens on the one a client of the name
        // tries first.
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map(|a| a.filter(|a| a.ip().is_loopback()).collect())
            .unwrap_or_default();
        let upstream = addrs
            .iter()
            .copied()
            .find(|a| TcpStream::connect_timeout(a, Duration::from_secs(1)).is_ok())
            .unwrap_or_else(|| {
                panic!(
                    "none of the loopback addresses {address} resolves to ({addrs:?}) accepts a connection: is the \
                     live OpenBao, or the port-forward to it, up?"
                )
            });
        let listener = addrs
            .iter()
            .find_map(|a| TcpListener::bind((a.ip(), 0)).ok())
            .expect("bind the relay");
        let relay = listener.local_addr().expect("the relay's address");
        let state = Arc::new(PathState::default());
        let st = Arc::clone(&state);
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let st = Arc::clone(&st);
                std::thread::spawn(move || relay_one(client, upstream, &st));
            }
        });
        // An https server keeps its name, which its certificate names; plain
        // http is reached at the relay's own address.
        let named = match (scheme, relay) {
            ("https", _) if host == "localhost" => host.to_string(),
            (_, SocketAddr::V6(a)) => format!("[{}]", a.ip()),
            (_, SocketAddr::V4(a)) => a.ip().to_string(),
        };
        Some(CutPath {
            address: format!("{scheme}://{named}:{}", relay.port()),
            state,
        })
    }

    fn cut(&self) {
        self.state.cut.store(true, Ordering::Release);
    }

    fn restore(&self) {
        self.state.cut.store(false, Ordering::Release);
    }

    fn asked_while_cut(&self) -> u64 {
        self.state.asked_while_cut.load(Ordering::Acquire)
    }

    /// Until a request waits at the cut, or `done` is set, for `within` at
    /// most: whether one waits.
    fn wait_for_a_waiter(&self, done: &AtomicBool, within: Duration) -> bool {
        let until = Instant::now() + within;
        while self.state.waiting.load(Ordering::Acquire) == 0 && !done.load(Ordering::Acquire) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.state.waiting.load(Ordering::Acquire) > 0
    }
}

/// Whether a read that found nothing yet should simply be tried again.
fn idle(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted)
}

/// Hold `client` while the path is cut, noting whether it has a request
/// waiting. False when the client went away meanwhile.
fn hold_while_cut(client: &TcpStream, st: &PathState) -> bool {
    let mut noted = false;
    let mut gone = false;
    while st.cut.load(Ordering::Acquire) && !gone {
        let mut b = [0u8; 1];
        match client.peek(&mut b) {
            Ok(0) => gone = true,
            Ok(_) => {
                if !noted {
                    noted = true;
                    st.waiting.fetch_add(1, Ordering::AcqRel);
                    st.asked_while_cut.fetch_add(1, Ordering::AcqRel);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) if idle(&e) => {}
            Err(_) => gone = true,
        }
    }
    if noted {
        st.waiting.fetch_sub(1, Ordering::AcqRel);
    }
    !gone
}

/// Relay one connection, `client` to `upstream` and back. Not even the
/// connection reaches the server while the path is cut.
fn relay_one(client: TcpStream, upstream: SocketAddr, st: &PathState) {
    let _ = client.set_read_timeout(Some(Duration::from_millis(50)));
    if !hold_while_cut(&client, st) {
        return;
    }
    let Ok(server) = TcpStream::connect(upstream) else {
        return;
    };
    let _ = server.set_read_timeout(Some(Duration::from_millis(50)));
    let (Ok(client_back), Ok(server_back)) = (client.try_clone(), server.try_clone()) else {
        return;
    };
    std::thread::scope(|scope| {
        scope.spawn(|| pump(&client, &server, st, true));
        pump(&server_back, &client_back, st, false);
    });
}

/// Copy `from` to `to` while the path is open; hold while it is cut.
/// `outbound` is the client's side, whose waiting requests are noted.
fn pump(mut from: &TcpStream, mut to: &TcpStream, st: &PathState, outbound: bool) {
    let mut buf = vec![0u8; 16 << 10];
    loop {
        if outbound {
            if !hold_while_cut(from, st) {
                break;
            }
        } else {
            while st.cut.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if idle(&e) => {}
            Err(_) => break,
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

fn pfx(realm: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::KV,
        partition: Partition(1),
    }
}

const ROWS: u32 = 40;

struct Rig {
    store: Store,
    at_rest: Arc<AtRest>,
    ring: Arc<KeyRing>,
    path: CutPath,
    dir: PathBuf,
    // Last: its keys are deleted once nothing here asks for them.
    _keys: LiveKeys,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.path.restore();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Realm 1, whose keys the live OpenBao's Transit wraps through a path this
/// test can cut, and realm 2, under a local custodian, each with [`ROWS`]
/// values sealed at rest in segment files; one more of realm 2's in the tail,
/// so a span read takes the tail's latches (the copy-out is off, as for a
/// span over its row cap); and realm 1's keys gone from the ring.
fn rig(live: &Live, path: CutPath) -> Rig {
    let keys = LiveKeys::new(live, "miss", &[1]);
    let transit: Arc<dyn Custodian> = Arc::new(TransitCustodian::new(
        live.client(&path.address, OUTAGE),
        "bao",
        live.mount.clone(),
        TransitKey::PerRealm {
            prefix: keys.prefix.clone(),
        },
    ));
    let rng = Arc::new(SystemKeyRng::new());
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        table,
        rng,
        KeyRingConfig::default(),
    ));
    ring.register(Arc::clone(&transit));
    ring.bind_realm(Realm(1), transit);
    let at_rest = AtRest::new(Arc::clone(&ring), Arc::new(|| 1));
    let store = Store::with_at_rest(Arc::clone(&at_rest));
    for realm in [1, 2] {
        for i in 0..ROWS {
            let mut body = b"r".to_vec();
            body.extend_from_slice(&i.to_be_bytes());
            store
                .put(&pfx(realm), &body, StoredValue::Plain(format!("realm {realm} value {i}").into_bytes()))
                .expect("put");
        }
    }
    let dir = std::env::temp_dir().join(format!("engram-live-bao-miss-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    store.into_paged(&dir, 64 << 10).expect("into paged");
    store.set_tail_span_copyout(false);
    store.put(&pfx(2), b"tail", StoredValue::Plain(b"in the tail".to_vec())).expect("a tail row");
    ring.evict(Realm(1));
    Rig {
        store,
        at_rest,
        ring,
        path,
        dir,
        _keys: keys,
    }
}

/// A span read of `realm`'s values under a statement's key view: the values
/// it was answered, and what the view refused.
fn read(store: &Store, view: Arc<KeyView>, realm: u32) -> (usize, Option<StoreError>) {
    let mut n = 0usize;
    with_key_view(Arc::clone(&view), || {
        store.for_each_span(&pfx(realm), b"", u64::MAX, &mut |_, _| {
            n += 1;
            true
        });
    });
    (n, view.refusal())
}

fn statement(realm: u32) -> Arc<KeyView> {
    KeyView::statement((Realm(realm), Namespace(1)), &[])
}

/// While the path to realm 1's custodian is cut, another tenant's write and
/// read on the same store each complete in [`PROMPT`]: nothing waits on the
/// custodian under the latches they need.
fn others_complete_meanwhile(rig: &Rig, during: &str) {
    let (store_w, store_r) = (rig.store.clone(), rig.store.clone());
    let (wrote, write_done) = channel();
    let (read_tx, read_done) = channel();
    let writer = std::thread::spawn(move || {
        store_w.put(&pfx(2), b"meanwhile", StoredValue::Plain(b"written".to_vec())).expect("put");
        let _ = wrote.send(());
    });
    // The writer first: once it waits on a latch, a reader asking for the
    // same latch waits behind it.
    std::thread::sleep(Duration::from_millis(200));
    let reader = std::thread::spawn(move || {
        let r = read(&store_r, statement(2), 2);
        let _ = read_tx.send(r);
    });
    let asked = Instant::now();
    let w = write_done.recv_timeout(PROMPT);
    let r = read_done.recv_timeout(PROMPT.saturating_sub(asked.elapsed()));
    assert!(
        w.is_ok(),
        "another tenant's write waited {:?} on realm 1's live custodian {during}",
        asked.elapsed()
    );
    let (n, refused) = r.unwrap_or_else(|_| {
        panic!("another tenant's read waited {:?} on realm 1's live custodian {during}", asked.elapsed())
    });
    let _ = writer.join();
    let _ = reader.join();
    assert_eq!((n, refused), (ROWS as usize + 2, None), "realm 2 reads every one of its values");
}

/// A key miss with the live custodian out of reach (remediation plan M26):
/// realm 1's keys, which the live OpenBao's Transit wraps, are out of the
/// ring, and the path to OpenBao is cut. Realm 1's read inside a statement
/// asks OpenBao nothing and waits on nothing — it is refused as pending, at
/// once, never answered with a value missing — and another tenant's write
/// and read on the same store complete meanwhile. Its next statement asks
/// OpenBao at its start, with no latch held: it fails there, by name, once
/// its client gives up, and nobody else waits with it. With the path
/// restored, the same statement resolves its keys and reads every value.
#[test]
fn a_key_miss_against_a_live_openbao_never_waits_under_a_store_lock() {
    let Some(live) = live() else {
        return;
    };
    let Some(path) = CutPath::to(&live.address) else {
        eprintln!(
            "SKIP: {} is not on loopback, so this test cannot cut the path to it; run it through a \
             loopback address (a port-forward to the server)",
            live.address
        );
        return;
    };
    let rig = rig(&live, path);

    // Inside a statement: refused as pending, at once, and OpenBao is not
    // asked.
    rig.path.cut();
    let before = rig.path.asked_while_cut();
    let done = Arc::new(AtomicBool::new(false));
    let (store, flag) = (rig.store.clone(), Arc::clone(&done));
    let asked = Instant::now();
    let statement_a = std::thread::spawn(move || {
        let r = read(&store, statement(1), 1);
        flag.store(true, Ordering::Release);
        r
    });
    let waited_inside = rig.path.wait_for_a_waiter(&done, Duration::from_secs(2));
    others_complete_meanwhile(&rig, "under the store's latches");
    let (n, refused) = statement_a.join().expect("realm 1's statement");
    assert!(
        !waited_inside && rig.path.asked_while_cut() == before,
        "realm 1's read asked the live OpenBao inside the statement"
    );
    assert!(
        asked.elapsed() < PROMPT,
        "realm 1's statement took {:?}: it waited on its live custodian",
        asked.elapsed()
    );
    match refused {
        Some(StoreError::ReadRefused(AtRestError::Unavailable(why))) => {
            assert!(why.contains("pending"), "refused as a key not resolved at the statement's start: {why}");
        }
        other => panic!("realm 1's read of a key out of the ring was not refused as unavailable: {other:?}"),
    }
    assert_eq!(n, 0, "a value of a refused read was answered");

    // The next statement asks OpenBao at its start, before it touches the
    // store: it waits there, under no latch, while the other tenant's work
    // goes on, and fails once its client gives up.
    let done = Arc::new(AtomicBool::new(false));
    let (at_rest, flag) = (Arc::clone(&rig.at_rest), Arc::clone(&done));
    let statement_b = std::thread::spawn(move || {
        let r = at_rest.resolve(&statement(1));
        flag.store(true, Ordering::Release);
        r
    });
    assert!(
        rig.path.wait_for_a_waiter(&done, Duration::from_secs(2)),
        "the next statement did not ask the live OpenBao at its start"
    );
    others_complete_meanwhile(&rig, "while the next statement's start waits on it");
    match statement_b.join().expect("realm 1's next statement") {
        Err(AtRestError::Unavailable(why)) => {
            assert!(why.contains("unreachable"), "the cut path is the cause: {why}");
        }
        other => panic!("a start whose custodian could not be reached was {other:?}"),
    }
    assert_eq!(
        read(&rig.store, statement(2), 2),
        (ROWS as usize + 2, None),
        "the store goes on serving"
    );

    // Restored: the live OpenBao answers, and every value is read.
    rig.path.restore();
    let view = statement(1);
    rig.at_rest.resolve(&view).expect("the live OpenBao answers again");
    assert_eq!(read(&rig.store, view, 1), (ROWS as usize, None), "once it answers, every value is read");
    assert!(
        rig.ring.resident().iter().any(|id| id.realm == Realm(1)),
        "the keys resolved at the statement's start stay resident"
    );
}

// ─── The harness, without a live OpenBao ────────────────────────────────────

/// The path the key miss cuts reaches a server that listens on one loopback
/// address alone, as `bao server -dev` listens on 127.0.0.1, when it is
/// named `localhost` — which many machines resolve to `::1` first. Otherwise
/// a live run given `http://localhost:8200` fails at its first wrap, for a
/// reason that is not a finding. An echo server stands in for OpenBao, so
/// this runs everywhere.
#[test]
fn a_path_to_localhost_reaches_a_server_on_one_loopback_address() {
    let server = TcpListener::bind("127.0.0.1:0").expect("bind the stand-in");
    let port = server.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for mut c in server.incoming().flatten() {
            std::thread::spawn(move || {
                let mut b = [0u8; 64];
                while let Ok(n @ 1..) = c.read(&mut b) {
                    if c.write_all(&b[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    let path = CutPath::to(&format!("http://localhost:{port}")).expect("localhost is on loopback");
    let relay = path.address.strip_prefix("http://").expect("plain http is reached by address");
    let mut c = TcpStream::connect(relay).expect("connect to the relay");
    c.set_read_timeout(Some(Duration::from_secs(10))).expect("a read timeout");
    c.write_all(b"ping").expect("write through the relay");
    let mut back = [0u8; 4];
    let answered = c.read_exact(&mut back);
    assert!(
        answered.is_ok() && &back == b"ping",
        "a path to localhost:{port} relayed nothing back from a server on 127.0.0.1 alone ({answered:?}); \
         localhost resolves to {:?}",
        ("localhost", port).to_socket_addrs().map(|a| a.collect::<Vec<_>>())
    );
}

/// Every file under `dir`, recursively.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// The live token reaches the server the way it reaches this test, by its
/// variable: the `[bao]` section names `env:ENGRAM_TEST_BAO_TOKEN`, the
/// configuration the server reads takes it so, and no file the test writes
/// holds the token. The token creates, deletes and uses this run's Transit
/// keys, and the test's directory is under the shared temporary one, so a
/// live run's credential stays in the process environment and in no file.
#[test]
fn the_live_token_reaches_the_server_by_its_variable_and_no_file_holds_it() {
    let live = Live {
        address: "http://127.0.0.1:8200".into(),
        token: "not a live token".into(),
        ca: None,
        namespace: None,
        mount: "transit".into(),
    };
    let d = Dir::new("token");
    let section = live.section();
    assert!(
        section.contains(&format!("token = 'env:{TOKEN_VAR}'")),
        "the section names the token's variable: {section}"
    );
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, &section).expect("write config");
    SecurityConfig::load(&config).expect("a configuration naming the token's variable loads");
    let holding: Vec<PathBuf> = files(&d.0)
        .into_iter()
        .filter(|p| std::fs::read(p).is_ok_and(|b| b.windows(live.token.len()).any(|w| w == live.token.as_bytes())))
        .collect();
    assert!(holding.is_empty(), "the live token is in a file: {holding:?}");
}
