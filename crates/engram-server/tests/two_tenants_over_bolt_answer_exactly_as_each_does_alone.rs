#![allow(clippy::disallowed_methods)]
//! The tenant-isolation differential over Bolt (remediation plan V1): two
//! tenants on one server answer exactly as each does on a server of its own.
//!
//! `two_tenants_on_one_store_answer_exactly_as_each_does_alone` holds the
//! graph layer to this; here the whole server is held to it, as production
//! runs it: Bolt over TLS, sessions that authenticate with local accounts
//! and are bound to their graph by what the account was granted, values
//! sealed at rest under each namespace's own key, the audit trail on, a paged
//! store with its write-ahead log, and a maintenance thread that seals,
//! spills, compacts and persists sidecars as it ticks. The tenants collide
//! wherever a per-graph structure could be confused for another graph's: the
//! same node ids, the same label, type and property names, the same
//! property-token numbers for different names (`support/isolation_corpora.rs`
//! of the graph layer builds the networks) — but for one label, one type and
//! one property each tenant has alone, so a catalogue answered from the
//! store's names rather than the graph's changes an answer.
//!
//! Each tenant builds its network, and then asks every LSQB statement and
//! SNB Interactive read the benchmark sends, the catalogue procedures with
//! their YIELD columns — `db.labels`, `db.propertyKeys`,
//! `db.relationshipTypes` — a full-text query, algorithms with theirs, and
//! `SHOW INDEXES`. What a tenant is sent — each statement's column names and
//! records, decoded, or its failure — must equal what it is sent by a server
//! holding it alone, configured the same way but for the other tenant's
//! graph. Then a write in one tenant moves its answers exactly as it moves
//! its own server's, and none of the other's. Twice over: two realms, and two
//! namespaces of one realm. And once more for two realms across the server's
//! real maintenance and a restart: the server's own maintenance thread
//! persists both tenants' index and derived sidecars into one directory after
//! the last write, the server is stopped and started again over it and adopts
//! each tenant's range-index sidecars, and each tenant answers as its own
//! server does after its own maintenance and restart — which answers what it
//! did before the restart, but for an algorithm's `asOf`. And for two realms
//! across the maintenance and a restart again, with the graph layer's
//! hand-written network and battery in place of the benchmark's: index
//! seeks and ranges, string predicates, OPTIONAL MATCH and a full-text
//! index of its own, over a property whose token number is the other
//! tenant's for another property — asserted on the shared server's store
//! after the build, as the graph layer asserts it.
//!
//! After the shared server's last stop, its directories beside its data —
//! its audit trail with its subject table, its keystore with the key table
//! and the unlock file, and its beacons — are searched as its data directory
//! is (below), in every cell: none of them holds a string or a schema name
//! the tenants wrote, a role the grants created, or a principal that logged
//! on, as written. The trail is sealed in a plain cell too, so its control
//! is its own: its records, opened under the audit key, name each role and
//! hold none of the tenants' strings and names, and its subject table,
//! opened under that key, holds each principal.
//!
//! The same differential is the isolation matrix's Bolt column (remediation
//! plan V1): the graph layer's cells, a whole server in each.
//!
//! - **plain, or sealed**: a sealed server seals every value at rest under
//!   its namespace's own key and keys each namespace's schema dictionary
//!   under that key, as production serves; a plain one is told
//!   `at_rest = false` under `[encryption]`, a weakened default the
//!   production profile refuses, and keeps its dictionary unkeyed. The arm is
//!   asserted in both directions, on the shared server, against the schema
//!   names of five bytes or more each tenant's build writes. While it serves,
//!   its store is read under each tenant's key view: each tenant's dictionary
//!   has as many rows as on the tenant's own server; sealed, no row holds one
//!   of those names and no row is in both tenants' dictionaries, while plain,
//!   each of those names is a row as written and each name both networks
//!   write is the same row in both. After its last stop, its data directory
//!   is searched for those names, and for every string of twelve bytes or
//!   more, beginning as its tenant's strings do — with its tag, or in the
//!   hand-written network with its own word — that a tenant was answered on
//!   its own server, and for that word itself, a term of its full-text
//!   index: a sealed server's holds none of them as written, and a plain
//!   one's holds every one;
//! - **serial, or six wide**: every server here installs its own morsel
//!   executor six wide, as `--query-parallelism 6` does. A serial cell takes
//!   it away again, as `--query-parallelism 1` serves; a six-wide cell lowers
//!   the floors below which nothing is split, so these small networks take
//!   the morsel paths. Each cell's servers trace every statement
//!   (`trace_counters`), and the counters their log names show the arm is
//!   what it says: a quarter of a six-wide battery or more handed a stage to
//!   the executor, and nothing of a serial one did.
//!
//! Every cell runs both pairs of tenants through every phase, the restart
//! included, and each tenant alone answers the same in every cell.
//! `the_isolation_matrix_reduced` runs a fixed subset of the corpora;
//! `the_isolation_matrix_in_full`, ignored by default and run by name in the
//! scheduled lane, runs every corpus statement on larger networks, and the
//! hand-written battery, as the graph layer's full matrix runs both.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::log::{Level, LogSink};
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_server::{ConfigureGraph, ServerConfig};
use engram_store::{AtRest, KeyView, Store, with_key_view};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

// The graph layer's differential reads all of it; this one the networks and
// their statements.
#[allow(dead_code)]
#[path = "../../engram-graph/tests/support/isolation_corpora.rs"]
mod corpora;

use corpora::{Flavour, HAND_A, HAND_B, HAND_BATTERY, Hand, PARALLEL, SCHEMA_NAMES, SUBSET, Social, own_schema_names};

// ─── The cells ──────────────────────────────────────────────────────────────

/// How a server keeps its values at rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keys {
    /// In the clear: `at_rest = false` under `[encryption]`, its store
    /// opened with no keys.
    Plain,
    /// Sealed at rest, each namespace under its own key, its dictionary
    /// keyed: as production serves.
    Sealed,
}

/// How wide a statement runs, on the executor every server here installs
/// [`WIDTH`] wide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    /// As the server ships at that width: the executor, and the engine's
    /// floors below which nothing is split, so these small networks run
    /// mostly on one thread.
    Shipped,
    /// No executor, as `--query-parallelism 1` serves.
    Serial,
    /// The executor, with the floors lowered — from 256 rows and from an
    /// algorithm projection's 65,536 vertices to 2 — as the graph layer's
    /// six-wide cells lower them.
    Six,
}

/// One configuration the differential runs in.
#[derive(Clone, Copy, Debug)]
struct Cell {
    keys: Keys,
    width: Width,
}

/// The server as it ships: sealed, at its installed width.
const SHIPPED: Cell = Cell { keys: Keys::Sealed, width: Width::Shipped };
const PLAIN: Cell = Cell { keys: Keys::Plain, width: Width::Serial };
const SEALED: Cell = Cell { keys: Keys::Sealed, width: Width::Serial };
const PLAIN_SIX: Cell = Cell { keys: Keys::Plain, width: Width::Six };
const SEALED_SIX: Cell = Cell { keys: Keys::Sealed, width: Width::Six };

/// Every cell of the matrix's Bolt column.
const CELLS: [Cell; 4] = [PLAIN, SEALED, PLAIN_SIX, SEALED_SIX];

/// The morsel width every server in this file installs.
const WIDTH: usize = 6;

impl Cell {
    fn name(self) -> String {
        let keys = match self.keys {
            Keys::Plain => "plain",
            Keys::Sealed => "sealed",
        };
        let width = match self.width {
            Width::Shipped => "as shipped",
            Width::Serial => "serial",
            Width::Six => "six wide",
        };
        format!("{keys}, {width}")
    }

    /// Whether its servers trace every statement, so its width arm can be
    /// read from the counters they log.
    fn traced(self) -> bool {
        self.width != Width::Shipped
    }

    /// What the cell does to every graph its servers open, after the server
    /// has armed it at its installed width (`ServerConfig::configure_graph`).
    fn configure(self) -> Option<ConfigureGraph> {
        match self.width {
            Width::Shipped => None,
            // What a server at width 1 leaves a graph: no executor, and none
            // of the parallel lanes the width arms.
            Width::Serial => Some(Arc::new(|g: &Graph| {
                g.set_exec(None);
                g.set_parallel_expand(false);
                g.set_algo_parallel(false);
                g.set_parallel_fold(false);
            })),
            Width::Six => Some(Arc::new(|g: &Graph| {
                g.set_parallel_min_rows(2);
                g.set_algo_min_vertices(2);
            })),
        }
    }
}

/// Pin the width this process's servers install to [`WIDTH`] before any of
/// them boots. The width is the process's (`--query-parallelism`), read as
/// each graph is opened, and with nothing set it is every CPU the machine
/// has: a six-wide cell would be as wide as the machine that ran it, and a
/// server opening graphs before the pin and after it two widths at once.
fn pin_width() {
    engram_server::set_query_parallelism(WIDTH);
    assert_eq!(engram_server::installed_query_parallelism(), WIDTH, "the process's query parallelism is pinned");
}

// ─── What a traced statement recorded ───────────────────────────────────────

/// One traced statement's counters, as a server with `trace_counters` on
/// writes them to its log after the statement runs: a `[trace-counters]`
/// header, then a line per counter, largest first.
#[derive(Debug, Default)]
struct Traced {
    /// How many distinct counters the statement recorded.
    distinct: usize,
    /// Those its log names: at most 128 (`engram-bolt`'s
    /// `TRACE_COUNTERS_NAMED`).
    counters: BTreeMap<String, u64>,
}

impl Traced {
    /// Whether a stage of the statement ran on the morsel executor.
    fn parallel(&self) -> bool {
        PARALLEL.iter().any(|k| self.counters.get(*k).is_some_and(|n| *n > 0))
    }
}

/// The process's log while this binary runs: each traced statement's
/// counters, in the order they were written, and every other line on
/// stderr, as with no sink. A traced statement's lines are written one after
/// another by the worker that ran it, and only a matrix cell traces — one at
/// a time ([`TRACING`]), each statement answered before the next is sent —
/// so a counter line is the latest header's.
struct TraceLog(Mutex<Vec<Traced>>);

impl LogSink for TraceLog {
    fn log(&self, _: Level, line: &str) {
        // What a traced statement writes besides its counters: its events,
        // and its round trip.
        if line.starts_with("[trace-events]") || line.starts_with("[trace-bolt]") {
            return;
        }
        let Some(rest) = line.strip_prefix("[trace-counters] ") else {
            eprintln!("{line}");
            return;
        };
        let mut traced = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(head) = rest.strip_prefix("conn ") {
            // `conn <id> — <n> distinct, <ms> ms (wall…): <statement's shape>`
            let distinct = head
                .split_once(" — ")
                .and_then(|(_, r)| r.split_once(" distinct"))
                .and_then(|(n, _)| n.parse().ok())
                .unwrap_or(usize::MAX);
            traced.push(Traced {
                distinct,
                counters: BTreeMap::new(),
            });
        } else if let (Some(t), Some((n, k))) = (traced.last_mut(), rest.trim_start().split_once("  ")) {
            t.counters.insert(k.trim().to_string(), n.parse().unwrap_or(0));
        }
    }
}

/// The log, installed for the whole process the first time a cell traces.
fn trace_log() -> &'static TraceLog {
    static LOG: OnceLock<Arc<TraceLog>> = OnceLock::new();
    LOG.get_or_init(|| {
        let log = Arc::new(TraceLog(Mutex::new(Vec::new())));
        engram_observe::log::set_sink(Some(Arc::clone(&log) as Arc<dyn LogSink>));
        engram_observe::log::set_min_level(Level::Debug);
        log
    })
}

/// Held by a cell whose servers trace, so the statements traced while it
/// runs are its own.
static TRACING: Mutex<()> = Mutex::new(());

/// What the servers traced since this was last asked.
fn traced() -> Vec<Traced> {
    std::mem::take(&mut *trace_log().0.lock().unwrap_or_else(|e| e.into_inner()))
}

// ─── Directories and certificates ───────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

/// One server's directories: its configuration, keys, audit trail, beacons,
/// verifiers and data. Removed when dropped.
struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-v1-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets", "data", "tls"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.p(&format!("secrets/{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A certificate authority minted for one test, and a certificate it signed
/// for every server the test starts: `(authority pem, chain pem, key pem)`.
fn pki() -> (String, String, String) {
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    p.distinguished_name.push(DnType::CommonName, "engram v1 test ca");
    let ca = CertifiedIssuer::self_signed(p, KeyPair::generate().expect("key")).expect("ca");
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    p.subject_alt_names.push(SanType::IpAddress("127.0.0.1".parse().expect("ip")));
    p.distinguished_name.push(DnType::CommonName, "engram v1 server");
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = p.signed_by(&key, &ca).expect("sign");
    (ca.pem(), cert.pem(), key.serialize_pem())
}

// ─── The tenants ────────────────────────────────────────────────────────────

/// One tenant: its graph, the administrator who grants on it, the user who
/// builds and asks, and what its networks hold: the benchmark's
/// (`flavour`) and the hand-written one (`hand`).
#[derive(Clone, Copy, Debug)]
struct Tenant {
    coord: (u32, u32),
    admin: &'static str,
    user: &'static str,
    role: &'static str,
    flavour: Flavour,
    hand: Hand,
}

const FLAVOUR_A: Flavour = Flavour {
    tag: "a",
    seed: 11,
    hops: [1, 2, 3],
    reversed: false,
};

const FLAVOUR_B: Flavour = Flavour {
    tag: "b",
    seed: 29,
    hops: [1, 3, 4],
    reversed: true,
};

/// The local accounts every server here has: realm 1's administrator, realm
/// 2's, and a user of each tenant. Each name is long enough to search a
/// directory's bytes for, as a tenant's strings are: a principal that logs
/// on is kept in the audit trail's subject table, sealed, and in no file
/// beside the data as written ([`assert_nothing_beside_the_data`]).
const ADA: &str = "ada-admin-of-realm-one";
const BEN: &str = "ben-admin-of-realm-two";
const ANN: &str = "ann-of-realm-one";
const BEA: &str = "bea-of-realm-two";
const NIA: &str = "nia-of-namespace-two";

/// Two realms: realm 1's administrator and user, and realm 2's.
const REALMS: [Tenant; 2] = [
    Tenant {
        coord: (1, 1),
        admin: ADA,
        user: ANN,
        role: "staff_a",
        flavour: FLAVOUR_A,
        hand: HAND_A,
    },
    Tenant {
        coord: (2, 1),
        admin: BEN,
        user: BEA,
        role: "staff_b",
        flavour: FLAVOUR_B,
        hand: HAND_B,
    },
];

/// Two namespaces of realm 1, one administrator, a user of each.
const NAMESPACES: [Tenant; 2] = [
    Tenant {
        coord: (1, 1),
        admin: ADA,
        user: ANN,
        role: "staff_a",
        flavour: FLAVOUR_A,
        hand: HAND_A,
    },
    Tenant {
        coord: (1, 2),
        admin: ADA,
        user: NIA,
        role: "staff_n",
        flavour: FLAVOUR_B,
        hand: HAND_B,
    },
];

/// The persons in each tenant's network, and in the full matrix's.
const PERSONS: usize = 24;
const PERSONS_IN_FULL: usize = 64;

/// Every server's configuration: TLS, authentication with the same local
/// accounts, the same kind of keystore, the audit trail, the cell's
/// encryption at rest and, in a cell whose width is read from the log, every
/// statement traced — and, beyond the default coordinate, the graphs
/// `declared`. Only what is served differs between a shared server and a
/// tenant's own.
fn config(d: &Dirs, declared: &[(u32, u32)], cell: Cell) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         [tls]\ncertificate = 'file:{}'\nprivate_key = 'file:{}'\n\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n",
        d.p("tls/server.pem").display(),
        d.p("tls/server.key").display(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
    );
    if cell.keys == Keys::Plain {
        text.push_str("[encryption]\nat_rest = false\n\n");
    }
    if cell.traced() {
        text.push_str("[diagnostics]\ntrace_counters = true\n\n");
    }
    for (realm, ns) in declared {
        text.push_str(&format!("[[namespace]]\nrealm = {realm}\nnamespace = {ns}\n\n"));
    }
    for (who, realms, roles) in [
        (ADA, "[1]", "[\"tenant_admin:1\"]"),
        (BEN, "[2]", "[\"tenant_admin:2\"]"),
        (ANN, "[1]", "[]"),
        (BEA, "[2]", "[]"),
        (NIA, "[1]", "[]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

// ─── A server ───────────────────────────────────────────────────────────────

/// A running server: booted through a [`Host`] so it can be stopped and
/// started again over the same directory.
struct Server {
    host: Host,
    handle: ServerHandle,
    addr: SocketAddr,
    /// The store it serves, as its open left it: what a restart adopted
    /// from the directory is asked of it.
    store: Store,
}

impl Server {
    /// Serve `d`'s data directory — paged, with its write-ahead log, its
    /// maintenance ticking fast, in a sealed cell sealed at rest under the
    /// keys `sec` names — at the default coordinate `default`, every graph
    /// as the cell runs it.
    fn start(d: &Dirs, sec: SecurityConfig, default: (u32, u32), cell: Cell) -> Server {
        let data = d.p("data");
        let at_rest = (cell.keys == Keys::Sealed).then(|| {
            let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
            AtRest::new(ring, Arc::new(engram_server::unix_ms))
        });
        let (store, cache) = Store::open_paged_dir_with_wal_with(&data, 4 << 20, &data.join("engram.wal"), at_rest)
            .expect("open paged");
        let cfg = ServerConfig {
            security: Some(Arc::new(sec)),
            read_timeout: Some(Duration::from_secs(30)),
            seal_after_versions: 64,
            compact_after_segments: 2,
            paged_dir: Some(data),
            paged_spill_cache: Some(cache),
            maintenance_tick: Duration::from_millis(150),
            configure_graph: cell.configure(),
            ..ServerConfig::default()
        };
        let served = store.clone();
        let host = Host::start(
            move || (store, Realm(default.0), Namespace(default.1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
        )
        .expect("the server boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = host.serve(listener).expect("serve");
        Server {
            host,
            handle,
            addr,
            store: served,
        }
    }

    fn stop(self) {
        self.handle.shutdown(Duration::from_secs(10));
        let report = self.host.shutdown(Duration::from_secs(10));
        assert!(report.still_running.is_empty(), "{report:?}");
    }
}

/// One server's directories, with its certificate in place.
fn dirs(tag: &str, chain: &str, key: &str) -> Dirs {
    let d = Dirs::new(tag);
    std::fs::write(d.p("tls/server.pem"), chain).expect("write");
    std::fs::write(d.p("tls/server.key"), key).expect("write");
    d
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const RESET: u8 = 0x0F;
const GOODBYE: u8 = 0x02;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const IGNORED: u8 = 0x7E;

type Tls = engram_test_tls::Stream;

fn client_config(ca_pem: &str) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(c.expect("ca pem")).expect("root");
    }
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = Vec::with_capacity(payload.len() + 8);
    for chunk in payload.chunks(usize::from(u16::MAX)) {
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// What the server has counted, so far, of the ways it closes a connection
/// under a client that is owed an answer, for a read that met such a close.
/// A reply whose audit record was not durable within the server's hold is
/// withheld and its connection closed, under `fail_closed` the default, and
/// a host whose disk stalls an fsync past the hold closes a session so
/// (ledger L-1602): this test once met `UnexpectedEof` with no word of why.
fn closes_counted() -> String {
    use engram_server::counters;
    use std::sync::atomic::Ordering::Relaxed;
    format!(
        "the server has withheld {} replies whose audit records were not durable within its hold ({} holds timed \
         out), and counted {} session panics and {} wire refusals",
        counters::AUDIT_WITHHELD.load(Relaxed),
        counters::AUDIT_HOLD_TIMEOUTS.load(Relaxed),
        counters::CONNECTION_PANICS.load(Relaxed),
        counters::CONNECTION_WIRE_REFUSALS.load(Relaxed),
    )
}

fn read_one(sock: &mut impl Read) -> (u8, Vec<Value>) {
    try_read_one(sock).unwrap_or_else(|e| panic!("chunk header: {e:?}; {}", closes_counted()))
}

/// The next message, or what reading a chunk header met instead: most often
/// the connection's close.
fn try_read_one(sock: &mut impl Read) -> std::io::Result<(u8, Vec<Value>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h)?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Ok((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn meta(fields: &[Value]) -> BTreeMap<String, Value> {
    match fields.first() {
        Some(Value::Map(m)) => m.clone(),
        _ => BTreeMap::new(),
    }
}

/// A session of `who` over TLS, bound to `coord` by its HELLO; `None` for
/// one that names no graph.
///
/// A LOGON's answer waits for its audit record, and under `fail_closed`, the
/// default, one whose record is not durable within the server's hold is
/// withheld and its connection closed: a host whose disk stalls an fsync
/// past the hold closes a session so, which this test met as `chunk header:
/// UnexpectedEof` with no word of why (ledger L-1602). A LOGON withheld so
/// is made again, on a new connection; a connection closed with no reply
/// withheld still fails the test, naming the server's close counts. The
/// count is `server`'s own ([`Host::audit_withheld`]): judged by the
/// process's, a close met while another test's server withheld a reply was
/// made again too (ledger L-1732).
fn session(server: &Server, tls: &Arc<rustls::ClientConfig>, who: &str, coord: Option<(u32, u32)>) -> Tls {
    let addr = server.addr;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let withheld = server.host.audit_withheld();
        let connecting = Instant::now() + Duration::from_secs(10);
        let mut c = loop {
            match engram_test_tls::stream_with((addr, "localhost"), Arc::clone(tls)) {
                Ok(s) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused && Instant::now() < connecting => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(e) => panic!("connect: {e}"),
            }
        };
        c.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
        c.write_all(&DRIVER_HANDSHAKE).expect("handshake");
        let mut v = [0u8; 4];
        c.read_exact(&mut v).expect("version");
        let hello: Vec<(&str, Value)> = coord.map_or_else(Vec::new, |(r, n)| {
            vec![("realm", Value::Int(i64::from(r))), ("namespace", Value::Int(i64::from(n)))]
        });
        c.write_all(&msg(HELLO, vec![map(&hello)])).expect("hello");
        let (tag, f) = read_one(&mut c);
        assert_eq!(tag, SUCCESS, "HELLO: {f:?}");
        c.write_all(&msg(
            LOGON,
            vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
        ))
        .expect("logon");
        match try_read_one(&mut c) {
            Ok((tag, f)) => {
                assert_eq!(tag, SUCCESS, "{who} logs on to {coord:?}: {f:?}");
                return c;
            }
            Err(e) if server.host.audit_withheld() > withheld && Instant::now() < deadline => {
                eprintln!(
                    "{who}'s LOGON to {coord:?} was withheld, its audit record late, and is made again: {e:?}; {}",
                    closes_counted()
                );
            }
            Err(e) => panic!("{who}'s LOGON to {coord:?}: chunk header: {e:?}; {}", closes_counted()),
        }
    }
}

/// What a tenant was sent for one statement: its column names and its
/// records, decoded, or its failure.
#[derive(Debug, Clone, PartialEq)]
enum Answer {
    Rows { columns: Value, rows: Vec<Value> },
    Failed { code: String, message: String },
}

/// RUN `q` and PULL everything.
fn ask(c: &mut Tls, q: &str) -> Answer {
    let mut b = msg(RUN, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    c.write_all(&b).expect("run");
    let (tag, f) = read_one(c);
    if tag != SUCCESS {
        let m = meta(&f);
        let text = |k: &str| match m.get(k) {
            Some(Value::Str(v)) => v.clone(),
            _ => String::new(),
        };
        let (code, message) = (text("code"), text("message"));
        assert_eq!(read_one(c).0, IGNORED, "PULL after a failure is IGNORED: {q}");
        c.write_all(&msg(RESET, vec![])).expect("reset");
        assert_eq!(read_one(c).0, SUCCESS, "RESET");
        return Answer::Failed { code, message };
    }
    let columns = meta(&f).get("fields").cloned().unwrap_or(Value::Null);
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_one(c);
        match tag {
            RECORD => rows.push(f.into_iter().next().unwrap_or(Value::Null)),
            SUCCESS => return Answer::Rows { columns, rows },
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

/// RUN `q`, which must succeed.
fn ok(c: &mut Tls, q: &str) {
    if let Answer::Failed { code, message } = ask(c, q) {
        panic!("{q}: {code}: {message}");
    }
}

fn goodbye(mut c: Tls) {
    let _ = c.write_all(&msg(GOODBYE, vec![]));
}

// ─── What each tenant builds and asks ───────────────────────────────────────

/// The catalogue procedures and algorithms, each with the YIELD columns a
/// client reads, and the indexes a tenant declared: what every battery asks,
/// whichever network it is asked of.
const PROCEDURES: &[(&str, &str)] = &[
    ("db.labels", "CALL db.labels() YIELD label RETURN label ORDER BY label"),
    (
        "db.propertyKeys",
        "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey ORDER BY propertyKey",
    ),
    (
        "db.relationshipTypes",
        "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType ORDER BY relationshipType",
    ),
    (
        "wcc.stream",
        "CALL engram.algo.wcc.stream({nodeLabels: ['Person'], relationshipTypes: ['KNOWS']}) \
         YIELD nodeId, componentId, asOf RETURN nodeId, componentId, asOf ORDER BY nodeId",
    ),
    (
        "pagerank.stream",
        "CALL engram.algo.pagerank.stream({nodeLabels: ['Person'], relationshipTypes: ['KNOWS']}) \
         YIELD nodeId, score, asOf RETURN nodeId, score, asOf ORDER BY nodeId",
    ),
    (
        "degree.stats",
        "CALL engram.algo.degree.stats({nodeLabels: ['Person'], relationshipTypes: ['KNOWS']}) \
         YIELD nodeCount, relationshipCount, asOf RETURN nodeCount, relationshipCount, asOf",
    ),
    ("SHOW INDEXES", "SHOW INDEXES"),
];

/// What the benchmark's network is asked besides: a full-text query with
/// the score a client reads, its node ids, and what its posts say — strings
/// long enough to search a data directory for, whichever of the corpus
/// statements a battery asks.
const BENCHMARK_PROCEDURES: &[(&str, &str)] = &[
    (
        "a full-text query",
        "CALL db.index.fulltext.queryNodes('message_text', 'reply') YIELD node, score \
         RETURN node.id AS id, score ORDER BY id LIMIT 20",
    ),
    ("node ids", "MATCH (p:Person) RETURN id(p) AS node, p.id AS id ORDER BY node LIMIT 12"),
    (
        "posts",
        "MATCH (m:Post) WHERE m.content IS NOT NULL RETURN m.id AS id, m.content AS content ORDER BY id LIMIT 24",
    ),
];

/// What the hand-written network is asked besides its battery, which asks
/// for its node ids itself: its `posts` index with the score, and every
/// post's text, read through the person who wrote it, which begins with the
/// tenant's own word.
const HAND_PROCEDURES: &[(&str, &str)] = &[
    (
        "a full-text query",
        "CALL db.index.fulltext.queryNodes('posts', 'engine') YIELD node, score \
         RETURN node.body AS body, score ORDER BY body, score LIMIT 20",
    ),
    (
        "posts",
        "MATCH (:Person)-[:WROTE]->(d:Post) RETURN DISTINCT d.body AS body ORDER BY body",
    ),
];

/// What each tenant builds and asks.
#[derive(Clone, Copy, Debug)]
enum Corpus {
    /// The benchmark's social network of `persons` persons, asked every LSQB
    /// statement and SNB Interactive read, or those `subset` names.
    Benchmark {
        persons: usize,
        subset: Option<&'static [&'static str]>,
    },
    /// The graph layer's hand-written network and battery
    /// (`corpora::HAND_BATTERY`).
    Hand,
}

/// One run of the differential: the cell its servers run in, whether they
/// restart after the write, and what each tenant builds and asks.
#[derive(Clone, Copy, Debug)]
struct Arm {
    cell: Cell,
    restart: bool,
    corpus: Corpus,
}

/// The server as it ships, every corpus statement asked, no restart.
const AS_SHIPPED: Arm = Arm {
    cell: SHIPPED,
    restart: false,
    corpus: Corpus::Benchmark {
        persons: PERSONS,
        subset: None,
    },
};

/// One tenant's network: what it builds, what it asks, the write that moves
/// its answers, and what of it a data directory is searched for.
struct Load {
    build: Vec<String>,
    /// `(name, statement)`.
    battery: Vec<(String, String)>,
    late: String,
    /// The schema names of five bytes or more its build writes.
    names: Vec<String>,
    /// How its strings that are long enough to search bytes for begin.
    prefixes: Vec<String>,
    /// Words of its own its full-text index holds as terms, searched for as
    /// its strings are: no answer is one, and a term kept as written would
    /// be found by none of them.
    terms: Vec<String>,
    /// The statements of its battery, by name, that answer nothing on the
    /// tenant's own server by design; every other one must answer something
    /// there. The hand-written battery asks one thing that only the first
    /// tenant's network holds (`corpora::HAND_BATTERY`), so the second's
    /// names it ([`AGELESS`]); it must answer nothing on the second tenant's
    /// server, and something on the first's ([`assert_answered_elsewhere`]).
    empty_by_design: Vec<String>,
}

/// The hand-written battery's statement that counts the persons with no
/// age: the first tenant's seed, which has a name and no age, and nothing
/// of the second's, whose seed has an age and no name (`Hand::build`).
const AGELESS: &str = "MATCH (p:Person) WHERE p.age IS NULL RETURN count(p) AS n";

fn load(t: &Tenant, arm: Arm) -> Load {
    match arm.corpus {
        Corpus::Benchmark { persons, subset } => benchmark(t, persons, subset),
        Corpus::Hand => hand(t),
    }
}

/// The benchmark's network of `persons` persons in tenant `t`, and the
/// corpus statements `subset` names, or every one.
fn benchmark(t: &Tenant, persons: usize, subset: Option<&'static [&'static str]>) -> Load {
    let social = Social::generate(t.flavour, persons);
    // The build ends with a label, a relationship type and a property this
    // tenant alone has (`corpora::own_names`): every other name collides by
    // design, so a catalogue answered from every graph's names at once — the
    // store's, not the graph's — would answer each tenant what its own graph
    // holds, but for these.
    let mut build = social.build();
    build.push("CREATE FULLTEXT INDEX message_text FOR (m:Message) ON EACH [m.content]".into());
    let mut battery: Vec<(String, String)> = social
        .statements()
        .into_iter()
        .filter(|b| subset.is_none_or(|s| s.contains(&b.name.as_str())))
        .map(|b| (b.name, b.text))
        .collect();
    assert_eq!(
        battery.len(),
        subset.map_or_else(Social::catalogued, <[&str]>::len),
        "every corpus statement asked binds on the network"
    );
    battery.extend(PROCEDURES.iter().chain(BENCHMARK_PROCEDURES).map(|(n, q)| (n.to_string(), q.to_string())));
    let tag = t.flavour.tag;
    Load {
        build,
        battery,
        late: social.late_write(),
        names: SCHEMA_NAMES.iter().map(|n| (*n).to_string()).chain(own_schema_names(tag)).collect(),
        // `tag-…` names, `tag …` titles and posts, `http://tag.…` addresses.
        prefixes: vec![format!("{tag}-"), format!("{tag} "), format!("http://{tag}.")],
        // Its posts' words are the other tenant's too, and too short.
        terms: Vec::new(),
        empty_by_design: Vec::new(),
    }
}

/// The hand-written network in tenant `t`, and its battery: the graph
/// layer's, as it is sent there, then what every battery asks over Bolt.
fn hand(t: &Tenant) -> Load {
    let h = t.hand;
    assert!(HAND_BATTERY.contains(&AGELESS), "the hand-written battery counts the persons with no age");
    let battery = HAND_BATTERY
        .iter()
        .map(|q| (q.to_string(), q.to_string()))
        .chain(PROCEDURES.iter().chain(HAND_PROCEDURES).map(|(n, q)| (n.to_string(), q.to_string())))
        .collect();
    Load {
        build: h.build(),
        battery,
        late: h.late_write(),
        names: h.schema_names(),
        // Its names are too short to search bytes for; its posts are not.
        prefixes: vec![format!("{} ", h.word)],
        // The word each of its posts begins with: a term of its `posts`
        // index, six bytes, which no post of the other tenant's holds.
        terms: vec![h.word.to_string()],
        // A network that mints `age` first seeds a person with an age and no
        // name (`Hand::build`), so every person in it has an age.
        empty_by_design: if h.first == "name" {
            Vec::new()
        } else {
            vec![AGELESS.to_string()]
        },
    }
}

/// The administrator's grants: the tenant's user reads, writes, deletes and
/// declares indexes in the tenant's graph, and in no other.
fn grant(server: &Server, tls: &Arc<rustls::ClientConfig>, t: &Tenant) {
    let (realm, ns) = t.coord;
    let mut c = session(server, tls, t.admin, None);
    ok(&mut c, &format!("CREATE ROLE {} FOR REALM {realm}", t.role));
    for action in ["READ", "WRITE", "DELETE", "SCHEMA"] {
        ok(&mut c, &format!("GRANT {action} ON GRAPH {realm}/{ns} TO {}", t.role));
    }
    ok(&mut c, &format!("GRANT ROLE {} TO USER '{}'", t.role, t.user));
    goodbye(c);
}

/// Whether rows say anything: a statement that matched nothing answers no
/// row, or one row of zeros (a count) or of -1 (a missing path).
fn informative(a: &Answer) -> bool {
    match a {
        Answer::Rows { rows, .. } => {
            !rows.is_empty()
                && !rows.iter().all(|r| match r {
                    Value::List(vs) => vs.iter().all(|v| matches!(v, Value::Null | Value::Int(0 | -1))),
                    _ => false,
                })
        }
        Answer::Failed { .. } => false,
    }
}

/// Ask `load`'s battery. In a cell whose servers trace, each statement's
/// counters are read from the log as it is answered, and the cell's width
/// arm is held to what it says.
fn battery(phase: &str, t: &Tenant, c: &mut Tls, load: &Load, cell: Cell) -> Vec<Answer> {
    if !cell.traced() {
        return load.battery.iter().map(|(_, q)| ask(c, q)).collect();
    }
    // What the build and the grants traced.
    drop(traced());
    let mut answers = Vec::with_capacity(load.battery.len());
    let (mut parallel, mut once, mut whole) = (Vec::new(), 0, 0);
    for (name, q) in &load.battery {
        answers.push(ask(c, q));
        let ran = traced();
        // One statement, one trace: what the log said after it is its own.
        once += usize::from(ran.len() == 1);
        // And every counter it recorded named, so that none of the parallel
        // ones moved says that none did.
        whole += usize::from(ran.iter().all(|r| r.counters.len() >= r.distinct));
        if ran.iter().any(Traced::parallel) {
            parallel.push(name.clone());
        }
    }
    let n = load.battery.len();
    let tenant = t.coord;
    assert_eq!(
        once, n,
        "{phase}: only {once} of tenant {tenant:?}'s {n} statements were traced once each — the trace is not in \
         circuit, or a trace read as a statement's is not its own"
    );
    match cell.width {
        Width::Six => assert!(
            parallel.len() * 4 >= n && !parallel.is_empty(),
            "{phase}: only {} of tenant {tenant:?}'s {n} statements took a parallel path — the width arm is \
             vacuous: {parallel:?}",
            parallel.len()
        ),
        Width::Serial => {
            assert_eq!(parallel, Vec::<String>::new(), "{phase}: tenant {tenant:?}'s statements ran on the executor");
            assert_eq!(
                whole, n,
                "{phase}: the log named every counter of only {whole} of tenant {tenant:?}'s {n} statements — too \
                 little to say that none of them ran on the executor"
            );
        }
        Width::Shipped => unreachable!("a cell as shipped does not trace"),
    }
    answers
}

fn assert_same(phase: &str, t: &Tenant, load: &Load, got: &[Answer], alone: &[Answer]) {
    assert_eq!(got.len(), alone.len(), "{phase}: tenant {:?} ran another battery", t.coord);
    for (((name, q), got), alone) in load.battery.iter().zip(got).zip(alone) {
        assert_eq!(
            got, alone,
            "{phase}: tenant {:?} was answered differently on a shared server than on its own\n\
             statement {name}: {q}",
            t.coord
        );
    }
}

/// What a tenant was answered on a server of its own: before its late write,
/// after it when it `writes` one — as on the shared server only the second
/// tenant does — and, when the arm restarts, after its own maintenance and a
/// restart. Every statement answered something here, but one the tenant's
/// network answers nothing by design (`Load::empty_by_design`), which
/// answered nothing here and something on the other tenant's server
/// ([`assert_answered_elsewhere`]) — so an empty battery cannot pass as one
/// that agrees with itself; and the restart answered what the
/// server answered last before it, but for an algorithm's `asOf`, so a
/// restart that lost a write, a grant or a key on every server alike cannot
/// pass as one that agrees with itself either.
struct Alone {
    before: Vec<Answer>,
    after: Option<Vec<Answer>>,
    restarted: Option<Vec<Answer>>,
    /// The rows of its schema dictionary on its own server after its last
    /// write ([`dictionary`]).
    dictionary: usize,
}

fn alone(
    t: &Tenant,
    load: &Load,
    tls: &Arc<rustls::ClientConfig>,
    (chain, key): (&str, &str),
    writes: bool,
    arm: Arm,
) -> Alone {
    let tag = format!("tenant {:?} alone ({})", t.coord, arm.cell.name());
    let d = dirs("alone", chain, key);
    let server = Server::start(&d, config(&d, &[], arm.cell), t.coord, arm.cell);
    grant(&server, tls, t);
    let mut c = session(&server, tls, t.user, Some(t.coord));
    for q in &load.build {
        ok(&mut c, q);
    }
    // When the server's last write was answered: its maintenance must have
    // run since, for what it persisted to be what a restart opens.
    let mut wrote = SystemTime::now();
    let before = battery(&tag, t, &mut c, load, arm.cell);
    for ((name, q), a) in load.battery.iter().zip(&before) {
        if load.empty_by_design.contains(name) {
            assert!(
                !informative(a),
                "{tag}: {name} answered something, though the tenant's network holds nothing it asks by design: \
                 {a:?}\n{q}"
            );
        } else {
            assert!(informative(a), "{tag}: {name} answered nothing: {a:?}\n{q}");
        }
    }
    let after = writes.then(|| {
        ok(&mut c, &load.late);
        wrote = SystemTime::now();
        let after = battery(&format!("{tag}, after its write"), t, &mut c, load, arm.cell);
        assert_ne!(after, before, "{tag}: the late write moved no answer");
        after
    });
    goodbye(c);
    let dictionary = dictionary(&server.store, t.coord).len();
    let restarted = if arm.restart {
        let restarted = across_a_restart(&tag, &d, server, &[wrote], &[], t.coord, &[(t, load)], tls, arm.cell)
            .pop()
            .expect("one tenant's battery");
        let last = after.as_ref().unwrap_or(&before);
        for (((name, q), now), then) in load.battery.iter().zip(&restarted).zip(last) {
            assert!(
                informative(now) || load.empty_by_design.contains(name),
                "{tag}, restarted: {name} answered nothing: {now:?}\n{q}"
            );
            assert_eq!(
                without_as_of(now),
                without_as_of(then),
                "{tag}: the restart answered {name} otherwise than the server did before it\n{q}"
            );
        }
        Some(restarted)
    } else {
        server.stop();
        None
    };
    Alone {
        before,
        after,
        restarted,
        dictionary,
    }
}

/// `a` without its `asOf` column: an algorithm's `asOf` is its graph's
/// commits since the process started, which a restart moves, and nothing
/// else in an answer may.
fn without_as_of(a: &Answer) -> Answer {
    match a {
        Answer::Rows {
            columns: Value::List(names),
            rows,
        } => {
            let kept: Vec<bool> = names.iter().map(|n| *n != s("asOf")).collect();
            let keep = |vs: &[Value]| -> Value {
                let vs: Vec<Value> = vs.iter().zip(&kept).filter(|(_, k)| **k).map(|(v, _)| v.clone()).collect();
                Value::List(vs.into())
            };
            Answer::Rows {
                columns: keep(names),
                rows: rows
                    .iter()
                    .map(|r| match r {
                        Value::List(vs) => keep(vs),
                        other => other.clone(),
                    })
                    .collect(),
            }
        }
        other => other.clone(),
    }
}

/// When `path` was last written, if it is there.
fn written_at(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// The property token, and the label token of a label-scoped index, a
/// range-index sidecar's name carries: `idx-<coordinate>-<token>.idx`, or
/// `idx-<coordinate>-<token>-<label>.idx` for the declared label's index the
/// server persists (ledger L-1958).
fn sidecar_tokens(name: &str) -> (u32, Option<u32>) {
    let parsed = name.strip_suffix(".idx").and_then(|n| n.split_once('-')).and_then(|(_, rest)| {
        let (_, tokens) = rest.split_once('-')?;
        match tokens.split_once('-') {
            Some((t, l)) => Some((t.parse().ok()?, Some(l.parse().ok()?))),
            None => Some((tokens.parse().ok()?, None)),
        }
    });
    parsed.unwrap_or_else(|| panic!("{name} is not a range-index sidecar's name"))
}

/// Wait — bounded — until the server serving `data` has persisted every
/// tenant's sidecars there by its own maintenance since that tenant `wrote`
/// last (one time for each of `tenants`, in order), and return them, each
/// with when it was written.
///
/// A tenant's last write left the tail holding still, so a tick finds it
/// quiescent, seals it, and writes the range-index sidecars of every
/// declared index of that tenant's graph anew. Another tenant's write need
/// not: a compaction after it carries this tenant's files to the set it
/// leaves (ledger L-2131), so a tenant that wrote nothing since is held to
/// its own last write, not the server's. On
/// Windows the tick that wrote both tenants' files ran while the second
/// tenant's last write was being answered, and the compaction after it
/// carried the first tenant's. The wait is for each tenant's to have been
/// written after its own write — while the server serves, so by its
/// maintenance thread and not by its stop, and by this server, the files
/// being in its directory; that each is its graph's still is the restart's
/// adoption to show. The sealed sets then settle and each graph's derived
/// bases are persisted; those must be there, written at any time.
fn await_maintenance(
    tag: &str,
    data: &Path,
    wrote: &[SystemTime],
    tenants: &[(u32, u32)],
) -> Vec<BTreeMap<String, Option<SystemTime>>> {
    assert_eq!(wrote.len(), tenants.len(), "{tag}: one last write for each tenant");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let now = sidecars_written(data, tenants);
        let after_the_write = now.iter().zip(wrote).all(|(files, wrote)| {
            let idx: Vec<_> = files.iter().filter(|(f, _)| f.starts_with("idx-")).collect();
            idx.len() >= INDEXED_PROPERTIES
                && idx.iter().all(|(_, at)| at.is_some_and(|at| at > *wrote))
                && files.keys().any(|f| f.starts_with("derived-"))
        });
        if after_the_write {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "{tag}: the maintenance thread has not persisted each tenant's range-index sidecars since that tenant's \
             last write ({wrote:?}), nor its derived sidecars: {now:#?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Each of `tenants`' sidecars in `data`, with when it was last written.
fn sidecars_written(data: &Path, tenants: &[(u32, u32)]) -> Vec<BTreeMap<String, Option<SystemTime>>> {
    let written = |coord: &(u32, u32)| {
        sidecars_of(data, *coord)
            .into_iter()
            .map(|f| (f.clone(), written_at(&data.join(&f))))
            .collect()
    };
    tenants.iter().map(written).collect()
}

/// Stop `server` once its own maintenance has persisted every tenant's
/// sidecars since that tenant `wrote` last, start it again over its
/// directory with its keys opened again, and ask each tenant its battery:
/// what each was answered, in order.
///
/// The stop writes none of the range-index sidecars again. The maintenance
/// still ticks until the stop, and a tick that finds a graph's sealed set
/// moved past its files writes them again: so what changed between the
/// files' read and the end of the stop is held to what
/// the server's maintenance wrote meanwhile, by its own count
/// ([`Host::range_sidecars_persisted`]). Held to nothing, a tick's write in
/// that window was once blamed on the stop (ledger L-1734).
#[allow(clippy::too_many_arguments)]
fn across_a_restart(
    tag: &str,
    d: &Dirs,
    server: Server,
    wrote: &[SystemTime],
    declared: &[(u32, u32)],
    default: (u32, u32),
    tenants: &[(&Tenant, &Load)],
    tls: &Arc<rustls::ClientConfig>,
    cell: Cell,
) -> Vec<Vec<Answer>> {
    let data = d.p("data");
    let coords: Vec<(u32, u32)> = tenants.iter().map(|(t, _)| t.coord).collect();
    await_maintenance(tag, &data, wrote, &coords);
    // The maintenance's count, then the files: a write between the two is
    // in both, and changes nothing against the files read.
    let ticked = server.host.range_sidecars_persisted();
    let persisted = sidecars_written(&data, &coords);
    let range_indexes = |files: &BTreeMap<String, Option<SystemTime>>| -> Vec<(String, Option<SystemTime>)> {
        files.iter().filter(|(f, _)| f.starts_with("idx-")).map(|(f, at)| (f.clone(), *at)).collect()
    };
    let host = server.host.clone();
    server.stop();
    // The stop wrote none of them again: what the restart opens is what the
    // tick wrote.
    let by_the_tick = host.range_sidecars_persisted() - ticked;
    let mut changed = Vec::new();
    for ((t, _), files) in tenants.iter().zip(&persisted) {
        for (f, at) in range_indexes(files) {
            let now = written_at(&data.join(&f));
            assert!(now.is_some(), "{tag}: tenant {:?}'s sidecar {f} is gone after the stop", t.coord);
            if now != at {
                changed.push(format!("tenant {:?}'s {f}", t.coord));
            }
        }
    }
    assert!(
        changed.len() as u64 <= by_the_tick,
        "{tag}: {changed:?} written again by the stop: the server's maintenance wrote {by_the_tick} range-index \
         sidecar(s) after they were read, and {} changed",
        changed.len()
    );
    let server = Server::start(d, config(d, declared, cell), default, cell);
    // And the restart adopted it: its open read each under its graph's key
    // and name, and holds it for that graph — asked under a statement's key
    // view of the graph, as a reader asks.
    for ((t, _), files) in tenants.iter().zip(&persisted) {
        let (realm, ns) = (Realm(t.coord.0), Namespace(t.coord.1));
        for (f, _) in range_indexes(files) {
            let adopted = with_key_view(KeyView::statement((realm, ns), &[]), || match sidecar_tokens(&f) {
                (token, Some(label)) => server.store.persisted_scoped_index_with_set(realm, ns, label, token).is_some(),
                (token, None) => server.store.persisted_index(realm, ns, token).is_some(),
            });
            assert!(adopted, "{tag}: the restart did not adopt tenant {:?}'s sidecar {f}", t.coord);
        }
    }
    let mut answered = Vec::new();
    for (t, load) in tenants {
        let mut c = session(&server, tls, t.user, Some(t.coord));
        answered.push(battery(&format!("{tag}, restarted"), t, &mut c, load, cell));
        goodbye(c);
    }
    server.stop();
    answered
}

/// Both tenants on one server, built interleaved, each against what it was
/// answered alone: before the write in the second, and after it. When the
/// arm restarts, the server's maintenance thread then persists both
/// tenants' sidecars into its one directory, the server is stopped and
/// started again over it, and each tenant is held to what its own server
/// answered after its own maintenance and restart — an algorithm's `asOf` is
/// its graph's commits since the process started, so a restart moves it on
/// every server. Returns what each tenant was answered alone.
fn two_tenants_over_bolt(tag: &str, pair: [Tenant; 2], arm: Arm) -> [Alone; 2] {
    pin_width();
    // A cell that traces holds the log while it runs: the statements traced
    // meanwhile are its own.
    let _tracing = arm.cell.traced().then(|| {
        trace_log();
        TRACING.lock().unwrap_or_else(|e| e.into_inner())
    });
    let tag = &format!("{tag} ({})", arm.cell.name());
    let (authority, chain, key) = pki();
    let tls = client_config(&authority);
    let [a, b] = pair;
    let (load_a, load_b) = (load(&a, arm), load(&b, arm));
    let want_a = alone(&a, &load_a, &tls, (&chain, &key), false, arm);
    let want_b = alone(&b, &load_b, &tls, (&chain, &key), true, arm);
    assert_ne!(want_a.before, want_b.before, "{tag}: the tenants' networks must differ, or nothing is tested");
    assert_answered_elsewhere(tag, [&load_a, &load_b], [&want_a.before, &want_b.before]);

    let d = dirs("shared", &chain, &key);
    let sec = config(&d, &[b.coord], arm.cell);
    let keys = sec.keys.clone().expect("keys");
    let server = Server::start(&d, sec, a.coord, arm.cell);
    grant(&server, &tls, &a);
    grant(&server, &tls, &b);
    let mut sa = session(&server, &tls, a.user, Some(a.coord));
    let mut sb = session(&server, &tls, b.user, Some(b.coord));
    assert_eq!(load_a.build.len(), load_b.build.len(), "{tag}: the builds interleave step for step");
    // When A's last write was answered: A writes nothing after its build.
    let mut a_wrote = SystemTime::now();
    for (qa, qb) in load_a.build.iter().zip(&load_b.build) {
        ok(&mut sa, qa);
        a_wrote = SystemTime::now();
        ok(&mut sb, qb);
    }
    if let Corpus::Hand = arm.corpus {
        // The hand-written arm's premise, as the graph layer asserts it: its
        // index seeks and ranges run over a property whose token number the
        // other tenant uses for another property. Nothing but the build may
        // mint a property in either graph first — a server that minted one
        // in one graph at its boot or a grant would shift that tenant's
        // numbers off the other's, and this arm would test less than it says.
        let (first_a, first_b) = (a.hand.first, b.hand.first);
        let token = |t: &Tenant, name: &str| {
            prop_token(&server.store, t.coord, name)
                .unwrap_or_else(|| panic!("{tag}: the premise — tenant {:?}'s build minted `{name}`", t.coord))
        };
        assert_eq!(
            token(&a, first_a),
            token(&b, first_b),
            "{tag}: the premise — A's `{first_a}` and B's `{first_b}` share a token number on the shared server"
        );
        assert_ne!(
            token(&a, first_a),
            token(&b, first_a),
            "{tag}: the premise — and the same name `{first_a}` has different numbers in the two tenants"
        );
    }
    let phase = format!("{tag}/resident");
    assert_same(&phase, &a, &load_a, &battery(&phase, &a, &mut sa, &load_a, arm.cell), &want_a.before);
    assert_same(&phase, &b, &load_b, &battery(&phase, &b, &mut sb, &load_b, arm.cell), &want_b.before);

    // A write in B moves B's answers, exactly as it moves B's own server's,
    // and none of A's.
    ok(&mut sb, &load_b.late);
    let wrote = SystemTime::now();
    let phase = format!("{tag}/after B wrote");
    let want_b_after = want_b.after.as_ref().expect("B writes on its own server too");
    assert_same(&phase, &b, &load_b, &battery(&phase, &b, &mut sb, &load_b, arm.cell), want_b_after);
    assert_same(&phase, &a, &load_a, &battery(&phase, &a, &mut sa, &load_a, arm.cell), &want_a.before);
    goodbye(sa);
    goodbye(sb);
    assert_dictionaries(tag, arm.cell, &server.store, [(&a, &load_a, &want_a), (&b, &load_b, &want_b)]);
    if arm.restart {
        // ── The server's own maintenance, then a restart ────────────────────
        let phase = format!("{tag}/restarted after the maintenance tick");
        let tenants = [(&a, &load_a), (&b, &load_b)];
        let last_writes = [a_wrote, wrote];
        let got = across_a_restart(&phase, &d, server, &last_writes, &[b.coord], a.coord, &tenants, &tls, arm.cell);
        for (t, load, got, want) in [(&a, &load_a, &got[0], &want_a), (&b, &load_b, &got[1], &want_b)] {
            let want = want.restarted.as_ref().expect("the tenant's own server restarted too");
            assert_same(&phase, t, load, got, want);
        }
    } else {
        server.stop();
    }

    // A sealed server sealed what it was given: no tenant's string either
    // tenant was answered from its network, no term of its own its full-text
    // index holds, and no schema name either tenant's build wrote, is in the
    // data directory as written. A plain one, the control, wrote every one
    // of them as it is, so each is a string the sealed cells' search would
    // find if it were there. Then the directories beside the data, in every
    // cell.
    let mut held = BTreeSet::new();
    for (t, load, answers) in [(&a, &load_a, &want_a.before), (&b, &load_b, want_b_after)] {
        let before = held.len();
        answers.iter().for_each(|x| strings_of(x, &load.prefixes, &mut held));
        assert!(held.len() >= before + 10, "{tag}: the premise — tenant {:?} was answered its own strings", t.coord);
    }
    let names: BTreeSet<String> = [&load_a, &load_b].into_iter().flat_map(|l| l.names.iter().cloned()).collect();
    held.extend([&load_a, &load_b].into_iter().flat_map(|l| l.terms.iter().cloned()));
    let (strings, named) = (on_disk(&d.p("data"), &held), on_disk(&d.p("data"), &names));
    match arm.cell.keys {
        Keys::Sealed => {
            assert_eq!(strings, BTreeMap::new(), "{tag}: values the tenants wrote are on disk as written");
            assert_eq!(named, BTreeMap::new(), "{tag}: schema names the tenants wrote are on disk as written");
        }
        Keys::Plain => {
            let missing = |wanted: &BTreeSet<String>, found: &BTreeMap<String, PathBuf>| -> Vec<String> {
                wanted.iter().filter(|s| !found.contains_key(*s)).cloned().collect()
            };
            assert_eq!(
                missing(&held, &strings),
                Vec::<String>::new(),
                "{tag}: the control — a plain server's data directory lacks these of the {} strings the tenants \
                 were answered, as written, so the sealed cells' search for them proves nothing",
                held.len()
            );
            assert_eq!(
                missing(&names, &named),
                Vec::<String>::new(),
                "{tag}: the control — a plain server's data directory lacks these of the {} schema names the \
                 tenants wrote, as written, so the sealed cells' search for them proves nothing",
                names.len()
            );
        }
    }
    let wanted: BTreeSet<String> = held.union(&names).cloned().collect();
    assert_nothing_beside_the_data(tag, &d, &keys, &wanted, [&a, &b]);
    [want_a, want_b]
}

/// Every statement a tenant's network answers nothing by design
/// (`Load::empty_by_design`) answered something on the other tenant's own
/// server, `alone`: it asks what a network holds, not what none does.
fn assert_answered_elsewhere(tag: &str, loads: [&Load; 2], alone: [&[Answer]; 2]) {
    for (i, load) in loads.iter().enumerate() {
        let (other, answers) = (loads[1 - i], alone[1 - i]);
        for name in &load.empty_by_design {
            let at = other
                .battery
                .iter()
                .position(|(n, _)| n == name)
                .unwrap_or_else(|| panic!("{tag}: {name} is not in the other tenant's battery"));
            assert!(
                informative(&answers[at]),
                "{tag}: {name} answered nothing on either tenant's own server: {:?}",
                answers[at]
            );
        }
    }
}

/// The token number of the property `name` in the graph `coord` of `store`,
/// peeked as the graph layer peeks it, never minted. Read under a
/// statement's key view of the graph, as a reader asks: a sealed server
/// keys its dictionary under the namespace's key.
fn prop_token(store: &Store, (realm, ns): (u32, u32), name: &str) -> Option<u32> {
    let (realm, ns) = (Realm(realm), Namespace(ns));
    with_key_view(KeyView::statement((realm, ns), &[]), || {
        Graph::new(store.clone(), realm, ns).prop_token_peek(name)
    })
}

/// The directories a server writes beside its data in every cell: its
/// audit trail with its subject table, its keystore with the key table and
/// the unlock file beside it, and its beacons.
const BESIDE_THE_DATA: [&str; 3] = ["audit", "conf", "beacons"];

/// No string or schema name of `wanted`, no role the tenants' grants
/// created, and no principal that logged on — each tenant's administrator
/// and user — is in a directory [`BESIDE_THE_DATA`] of the shared server as
/// written: in every cell, plain as sealed. The audit trail seals every
/// record and its subject table under the audit key whether or not values
/// are sealed at rest, and the keystore, the key table and the beacons hold
/// keys and hashes.
///
/// So the data directory's control, a plain cell, is none here. The trail's
/// own records and table are the control, opened under the audit key from
/// the key table as the operator's `audit verify` opens them. The records,
/// written out as an export writes them, name each role the grants created,
/// which the sealed bytes must not, and hold none of `wanted`, since a
/// record carries a statement's digest and never its text. The subject
/// table holds each principal, which its sealed bytes must not.
fn assert_nothing_beside_the_data(
    tag: &str,
    d: &Dirs,
    keys: &engram_server::config::KeySettings,
    wanted: &BTreeSet<String>,
    tenants: [&Tenant; 2],
) {
    let roles: BTreeSet<String> = tenants.iter().map(|t| t.role.to_string()).collect();
    let principals: BTreeSet<String> = tenants.iter().flat_map(|t| [t.admin, t.user]).map(str::to_string).collect();
    for dir in BESIDE_THE_DATA {
        assert_eq!(
            on_disk(&d.p(dir), wanted),
            BTreeMap::new(),
            "{tag}: strings or schema names the tenants wrote are in the server's {dir} directory as written"
        );
        assert_eq!(
            on_disk(&d.p(dir), &roles),
            BTreeMap::new(),
            "{tag}: a role the tenants' grants created is in the server's {dir} directory as written"
        );
        assert_eq!(
            on_disk(&d.p(dir), &principals),
            BTreeMap::new(),
            "{tag}: a principal that logged on is in the server's {dir} directory as written"
        );
    }
    let cipher = the_audit_key(keys);
    let table = the_subject_table_opened(d, &cipher);
    // A local account's acts are recorded under its realm, or the system
    // realm's: the table is asked of every realm it could hold one under.
    let realms: BTreeSet<u32> = tenants.iter().map(|t| t.coord.0).chain([0]).collect();
    let absent: Vec<&String> = principals
        .iter()
        .filter(|p| !realms.iter().any(|r| table.acts_under(Realm(*r), "local", p)))
        .collect();
    assert_eq!(
        absent,
        Vec::<&String>::new(),
        "{tag}: the control — the audit trail's subject table, opened, does not hold these principals that \
         logged on, so the search of its sealed bytes for them proves nothing"
    );
    let opened = the_trail_opened(d, &cipher);
    let unnamed: Vec<&String> = roles.iter().filter(|r| !opened.iter().any(|l| l.contains(r.as_str()))).collect();
    assert_eq!(
        unnamed,
        Vec::<&String>::new(),
        "{tag}: the control — the audit trail's records, opened, do not name these roles the grants created, so \
         the search of its sealed bytes for them proves nothing: {opened:#?}"
    );
    let held: Vec<&String> = wanted.iter().filter(|w| opened.iter().any(|l| l.contains(w.as_str()))).collect();
    assert_eq!(
        held,
        Vec::<&String>::new(),
        "{tag}: the audit trail's records, opened, hold strings or schema names the tenants wrote"
    );
}

/// The audit key the shared server's key table holds. The ring is opened to
/// read, as a verifier opens it, writing nothing.
fn the_audit_key(keys: &engram_server::config::KeySettings) -> engram_audit::KeyRingCipher {
    let ring = engram_server::audit::existing_ring(keys, false).expect("the keys open to read");
    engram_audit::KeyRingCipher::existing(ring).expect("the audit key is in them")
}

/// The shared server's audit subject table, its segments in its trail's
/// directory, opened under the audit key as the trail opens it at its start.
fn the_subject_table_opened(d: &Dirs, cipher: &engram_audit::KeyRingCipher) -> engram_audit::Subjects {
    let table = engram_server::audit::read_subject_table(&d.p("audit"), cipher).expect("the subject table opens");
    assert!(!table.is_empty(), "the premise — the trail wrote its subject table");
    table
}

/// Every record of the shared server's audit chain, opened under the audit
/// key and written as an export writes it, subjects as their pseudonyms.
fn the_trail_opened(d: &Dirs, cipher: &engram_audit::KeyRingCipher) -> Vec<String> {
    let entries = engram_log::Wal::scan_file(&d.p("audit").join("audit.wal")).expect("the chain reads").entries;
    assert!(!entries.is_empty(), "the premise — the audit chain holds records");
    entries
        .iter()
        .map(|e| {
            let rec = engram_audit::open_entry(cipher, e).expect("a record opens");
            engram_audit::json_line(e, &rec, &|_| None, engram_audit::SubjectExport::Pseudonymous)
        })
        .collect()
}

/// Each of `wanted` found in a file under `dir` as written, with a file it
/// is in. A file that cannot be read fails the search: read as empty, it
/// would hide whatever it holds from a sealed cell's.
fn on_disk(dir: &Path, wanted: &BTreeSet<String>) -> BTreeMap<String, PathBuf> {
    let mut found = BTreeMap::new();
    let searched = files(dir);
    assert!(!searched.is_empty(), "the premise — the search finds files in {}", dir.display());
    for f in searched {
        let bytes = std::fs::read(&f).unwrap_or_else(|e| panic!("the search reads {}: {e}", f.display()));
        for s in wanted {
            if !found.contains_key(s) && contains(&bytes, s.as_bytes()) {
                found.insert(s.clone(), f.clone());
            }
        }
    }
    found
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The families of the schema dictionary's rows: a label's, a relationship
/// type's and a property's.
const FAMILIES: [&str; 3] = ["lbl:", "typ:", "prop:"];

/// The bodies of every row of the graph `coord`'s schema dictionary in
/// `store`: a family, then the name — or, in a keyed dictionary, its hash
/// under the namespace's key. Read under a statement's key view of the
/// graph, as a reader of it asks; the graph keeps its dictionary in its
/// key-value rows of partition 0.
fn dictionary(store: &Store, (realm, ns): (u32, u32)) -> BTreeSet<Vec<u8>> {
    let (realm, ns) = (Realm(realm), Namespace(ns));
    let kv = KeyPrefix {
        realm,
        namespace: ns,
        kind: Kind::KV,
        partition: Partition(0),
    };
    with_key_view(KeyView::statement((realm, ns), &[]), || {
        FAMILIES.iter().flat_map(|f| store.scan_bodies_prefix(&kv, f.as_bytes())).collect()
    })
}

/// The sealed arm's dictionary, read from the shared server's store while
/// it serves, in both directions, against the schema names each tenant's
/// build writes (`Load::names`). Each tenant's dictionary has as many rows
/// as on its own server, and at least as many as it has of those names. On
/// a sealed server no row holds one of them, and no row is in both tenants'
/// dictionaries: each namespace's names are keyed under its own key, so the
/// same name is a different row in each. On a plain one, the control, each
/// of them is a row as written, and a name both networks write is the same
/// row in both.
fn assert_dictionaries(tag: &str, cell: Cell, store: &Store, tenants: [(&Tenant, &Load, &Alone); 2]) {
    let dicts = tenants.map(|(t, load, alone)| {
        let rows = dictionary(store, t.coord);
        assert_eq!(
            rows.len(),
            alone.dictionary,
            "{tag}: tenant {:?}'s schema dictionary has other rows on the shared server than on its own",
            t.coord
        );
        assert!(
            rows.len() >= load.names.len(),
            "{tag}: the premise — tenant {:?}'s schema dictionary has a row for each of its names: {} rows",
            t.coord,
            rows.len()
        );
        rows
    });
    let in_both: BTreeSet<Vec<u8>> = dicts[0].intersection(&dicts[1]).cloned().collect();
    match cell.keys {
        Keys::Sealed => {
            for ((t, load, _), rows) in tenants.iter().zip(&dicts) {
                let named: Vec<&String> =
                    load.names.iter().filter(|n| rows.iter().any(|r| contains(r, n.as_bytes()))).collect();
                assert_eq!(
                    named,
                    Vec::<&String>::new(),
                    "{tag}: a sealed server keeps tenant {:?}'s schema names in its dictionary as written",
                    t.coord
                );
            }
            assert!(
                in_both.is_empty(),
                "{tag}: {} rows are in both tenants' schema dictionaries — one key hashed two namespaces' names",
                in_both.len()
            );
        }
        Keys::Plain => {
            let row = |f: &str, n: &str| format!("{f}{n}").into_bytes();
            for ((t, load, _), rows) in tenants.iter().zip(&dicts) {
                let unnamed: Vec<&String> =
                    load.names.iter().filter(|n| !FAMILIES.iter().any(|f| rows.contains(&row(f, n)))).collect();
                assert_eq!(
                    unnamed,
                    Vec::<&String>::new(),
                    "{tag}: the control — a plain server's dictionary keeps tenant {:?}'s schema names as written",
                    t.coord
                );
            }
            let [(_, first, _), (_, second, _)] = tenants;
            let apart: Vec<&String> = first
                .names
                .iter()
                .filter(|n| second.names.contains(n))
                .filter(|n| !FAMILIES.iter().any(|f| in_both.contains(&row(f, n))))
                .collect();
            assert_eq!(
                apart,
                Vec::<&String>::new(),
                "{tag}: the control — a plain server's dictionary keys a name both networks write by the same row \
                 in both tenants"
            );
        }
    }
}

/// Every string in `a` that begins with one of `prefixes` — how a tenant's
/// strings begin (`Load::prefixes`) — of twelve bytes or more, too long to
/// turn up by chance in sealed bytes.
fn strings_of(a: &Answer, prefixes: &[String], out: &mut BTreeSet<String>) {
    fn walk(v: &Value, prefixes: &[String], out: &mut BTreeSet<String>) {
        match v {
            Value::Str(s) if s.len() >= 12 && prefixes.iter().any(|p| s.starts_with(p.as_str())) => {
                out.insert(s.clone());
            }
            Value::List(vs) => vs.iter().for_each(|x| walk(x, prefixes, out)),
            Value::Map(m) => m.values().for_each(|x| walk(x, prefixes, out)),
            _ => {}
        }
    }
    if let Answer::Rows { rows, .. } = a {
        rows.iter().for_each(|r| walk(r, prefixes, out));
    }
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

/// The properties each network's declared range indexes cover: the
/// benchmark's `id` and `name`, under five indexes (`Social::build`), and the
/// hand-written network's `name` and `age` (`Hand::build`). A range-index
/// sidecar is a property's.
const INDEXED_PROPERTIES: usize = 2;

/// Every sidecar in `dir` named for the graph `coord`: its range-index,
/// derived and retrieval files — those in place, not one being written.
fn sidecars_of(dir: &Path, (realm, ns): (u32, u32)) -> Vec<String> {
    let coord = format!("{realm:08x}{ns:08x}");
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| !n.ends_with("tmp"))
        .filter(|n| {
            ["idx-", "derived-", "vec-", "rvec-"]
                .iter()
                .any(|k| n.strip_prefix(k).is_some_and(|rest| rest.starts_with(&coord)))
        })
        .collect();
    v.sort();
    v
}

#[test]
fn two_realms_over_bolt_answer_exactly_as_each_does_alone() {
    two_tenants_over_bolt("realms", REALMS, AS_SHIPPED);
}

/// Two namespaces of one realm, each a tenant with a user of its own: one
/// realm's catalogue, keyed and sealed per namespace.
#[test]
fn two_tenants_over_bolt_answer_exactly_as_each_does_alone() {
    two_tenants_over_bolt("namespaces", NAMESPACES, AS_SHIPPED);
}

#[test]
fn two_realms_over_bolt_answer_as_each_does_alone_after_the_maintenance_tick() {
    two_tenants_over_bolt("realms across the maintenance tick", REALMS, Arm { restart: true, ..AS_SHIPPED });
}

/// The graph layer's hand-written network and battery over Bolt, on the
/// server as it ships, across its maintenance and a restart: index seeks
/// and ranges on a property whose token number is the other tenant's for
/// another property (asserted, not assumed), string predicates and the
/// `posts` full-text index.
#[test]
fn two_realms_over_bolt_answer_the_hand_written_battery_as_each_does_alone() {
    let arm = Arm {
        restart: true,
        corpus: Corpus::Hand,
        ..AS_SHIPPED
    };
    two_tenants_over_bolt("realms, hand-written", REALMS, arm);
}

/// Every cell of the Bolt column, both pairs of tenants, every phase with
/// the restart. And a tenant alone answers alike in every cell — sealed as
/// plain, six wide as serial — so a cell whose own servers agree with each
/// other on a wrong answer is found as one that disagrees with the rest.
fn the_bolt_column(tag: &str, corpus: Corpus) {
    for (pair_tag, pair) in [("realms", REALMS), ("namespaces", NAMESPACES)] {
        let mut first: Option<(Cell, [Alone; 2])> = None;
        for cell in CELLS {
            let arm = Arm {
                cell,
                restart: true,
                corpus,
            };
            let got = two_tenants_over_bolt(&format!("{pair_tag}, {tag}"), pair, arm);
            let Some((cell0, want)) = &first else {
                first = Some((cell, got));
                continue;
            };
            for ((t, got), want) in pair.iter().zip(&got).zip(want) {
                let asked = load(t, arm).battery;
                let phases = [
                    ("before the write", Some(&got.before), Some(&want.before)),
                    ("after the write", got.after.as_ref(), want.after.as_ref()),
                    ("restarted", got.restarted.as_ref(), want.restarted.as_ref()),
                ];
                for (phase, got, want) in phases {
                    assert_eq!(got.is_some(), want.is_some(), "{pair_tag}, {tag}: {phase}: the cells ran other phases");
                    let (Some(got), Some(want)) = (got, want) else { continue };
                    assert_eq!(got.len(), want.len(), "{pair_tag}, {tag}: {phase}: the cells ran other batteries");
                    for (((name, q), got), want) in asked.iter().zip(got).zip(want) {
                        assert_eq!(
                            got,
                            want,
                            "{pair_tag}, {tag}: {phase}: tenant {:?} alone was answered otherwise in the cell ({}) \
                             than in the cell ({})\n\
                             statement {name}: {q}",
                            t.coord,
                            cell.name(),
                            cell0.name()
                        );
                    }
                }
            }
        }
    }
}

/// The matrix in the default run: every cell of the Bolt column, both pairs
/// of tenants, the subset of the corpora.
#[test]
fn the_isolation_matrix_reduced() {
    the_bolt_column(
        "reduced",
        Corpus::Benchmark {
            persons: PERSONS,
            subset: Some(SUBSET),
        },
    );
}

/// The full matrix, for the scheduled lane: every cell of the Bolt column,
/// both pairs of tenants, every corpus statement on larger networks, and the
/// hand-written battery, as the graph layer's full matrix runs both.
#[test]
#[ignore = "the full matrix: run by name in the scheduled lane"]
fn the_isolation_matrix_in_full() {
    the_bolt_column(
        "in full",
        Corpus::Benchmark {
            persons: PERSONS_IN_FULL,
            subset: None,
        },
    );
    the_bolt_column("hand-written", Corpus::Hand);
}
