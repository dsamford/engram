//! The tenancy sweep (security milestone §8.3; remediation plan V12): what
//! many tenants cost one server, and how far one tenant's load reaches
//! another tenant's latency.
//!
//! Single-tenant benchmarks surface none of this. Six measurements, each a
//! server (or a pair of them) booted in this process as a secured deployment
//! runs one — every tenant a local account logging on with a password into
//! its own realm, keys in a keystore, values sealed at rest, an audit trail,
//! Bolt over TLS with the tests' authority's certificate
//! (`engram_test_tls::pki`), which its clients verify — and reached over
//! loopback sockets, as a driver reaches it. Only the connection scale's
//! plaintext points serve in the clear. What a server's tenants are seeded
//! with is written by sessions in process, which cross no socket; what is
//! timed, and what a sweep reads back, goes over the server's socket:
//!
//! - **Realms resident** ([`point`], `tenancy --sweep`). One server for N
//!   realms, each with its keys, K namespaces and its rate-limit buckets:
//!   every realm logs on, writes a small graph into its first namespace and
//!   its mark into every one, opening them one at a time, and reads each
//!   back; then every realm reads every namespace again once all have been
//!   served, and must find its own answers there. The process's resident set
//!   is read before the boot, after it, after the realms are written and
//!   after the second pass, beside what the server holds per structure: the
//!   keys the key ring holds unwrapped, the graphs open and the most one
//!   realm holds, the graphs dropped and opened again, the realms holding a
//!   share of the parallel workers, the principals the statement limiter
//!   tracks, and the LOGON throttle's entries. The caps are measured, not
//!   assumed: a point is refused by name when its key ring held more keys
//!   than its cap, a realm stayed past its share of `resident_graphs` once
//!   it opened another graph with nothing else of it in use, the resolver
//!   dropped no graph where a realm opened more namespaces than its share,
//!   more realms held a share of the parallel workers than had a graph open,
//!   or the limiter or the throttle held more than its cap. Each point runs
//!   in a process of its own, so no point's memory is another's left behind.
//! - **An analytical neighbour** ([`neighbour_round`], `tenancy
//!   --neighbour`). Realm 1 runs a statement over its whole corpus, over and
//!   over, while realm 2 offers the short-query floor at a fixed rate and its
//!   latency is recorded. Two servers: one with the realm shares on, the
//!   share of the parallel workers (`realm_parallel_percent = 50`, the
//!   default) and of the engine workers (`realm_worker_share`, on by
//!   default); and one with both off (`100`, and `realm_worker_share =
//!   false`, the measurement arm, ledger L-1042), so the A/B has an arm with
//!   no realm share at all. A third arm is realm 2 alone on the first server,
//!   the neighbour idle. A realm's share of the engine workers is all of them
//!   but one with two realms served, so the worker share binds only on a
//!   neighbour of more connections than that: `--workers` boots both servers
//!   on fewer workers (`ServerConfig::workers`), and a share-on round whose
//!   neighbour is past its share is quoted only if a turn was held at it.
//! - **A write storm** ([`storm_round`], `tenancy --storm`). Realm 1 commits
//!   small writes as fast as a rate lets it, on a server whose every commit
//!   is synced to a write-ahead log on disk, while realm 2 reads. Two servers
//!   that differ in one setting: the per-realm statements limit
//!   (`realm_statements_per_second`, its burst two seconds of it as the
//!   default's is) on, and raised past anything the storm reaches. What a
//!   storm can commit is the host's disk's, so the limit is set from it
//!   unless one is given: one unpaced round on a limits-off server, not
//!   quoted, and the limit a quarter of what it committed
//!   ([`calibrate_storm`]). Several storm rates around the limit; the quiet
//!   tenant's read tail against the storm's achieved commit rate is the
//!   curve. Every limits-on round starts with its realm's bucket full.
//! - **Connection scale** ([`connection_point`], `tenancy --connections`).
//!   128, 256 and 512 sessions — 512 is the default `max_connections` — on a
//!   server over TLS and on one over plaintext. Each point boots its one
//!   server in a process of its own, and its sessions are held by another,
//!   so the resident set read is that one server's beside the harness that
//!   measures it, and no other point's. With the sessions held the server's
//!   threads (of them its connections') and resident set are read, one
//!   connection more is opened, one session's `RETURN 1` is timed while the
//!   rest idle, and then every session's at a fixed rate each. The
//!   connection past the held sessions must be served below the cap and
//!   refused at it.
//! - **Namespace keys and key-cache pressure** ([`keys_point`], `tenancy
//!   --keys`). R realms of K namespaces each, every value sealed under its
//!   namespace's key (remediation plan NEW-3), under a key ring that holds
//!   every live key and under one at the fewest keys the server takes. The
//!   server is paged and its store spilled to segment files once the
//!   namespaces are written, so a read opens the values it reads from a
//!   file's block under its namespace's key, which it fetches from the ring,
//!   as a deployed paged server's read does. Every namespace's key is looked
//!   up through the ring twice, under a trace (the probe); the ring's keys
//!   are counted per realm, which is the realm share of the cache (M26) at
//!   work; the tenants' short reads are timed — each a read of its graph's
//!   one node from the node's record, since a label's property columns, once
//!   a read has built them, answer from memory and open nothing — each
//!   client sending its statements to a session on each of its graphs in
//!   turn, so that the reads together reach more keys than the pressed ring
//!   holds; and each of
//!   those graphs is read once more, marked, for the values a read opens and
//!   the keys it fetches. Each point runs in a process of its own.
//! - **A lone busy tenant** ([`busy_round`], `tenancy --busy`). Realm 1 of
//!   three tenants or more runs [`ANALYTICAL`] on as many connections as the
//!   engine workers while the others are idle, on two servers: the uniform
//!   share of the engine workers, the default, and the reserve-based share
//!   (`realm_worker_reserve`, ledger L-1367), which keeps a free worker for
//!   each tenant with nothing running and lets a lone busy one run on the
//!   rest. Its statements a second, beside one arrival of each idle tenant,
//!   are the gain the reserve's admission (`boltfloor --ab reserve`) is
//!   priced against.
//!
//! # A quiet tenant's latency
//!
//! The quiet tenant OFFERS a fixed rate, its clients spread over it, and a
//! statement's latency is measured from when it was due when its client was
//! late for it — so a stall is charged to every statement it delayed, not
//! only to the one it held (coordinated omission) — and from when it was
//! sent otherwise. A client's own oversleep is never the server's: a
//! statement that fell due while its client was still asleep is charged
//! from when the client woke. A round reports the p50, p99, p99.9 and
//! slowest of its statements.
//!
//! # A round is quoted only if its arm fired
//!
//! Every arm is told apart by what its mechanism did, asserted both ways:
//!
//! - the neighbour's statements carry the trace marker, and the server's
//!   trace of each says whether a parallel grant of it was capped at its
//!   realm's share ("server.a parallel grant was capped at its realm's
//!   share"). A share-on round is quoted only if some grant was; a share-off
//!   round only if every neighbour statement was traced and none was; a
//!   round alone only if the neighbour ran nothing. A probe before anything
//!   is timed does the same for one statement on each server, and refuses
//!   the pair when it does not come out as the arms say.
//! - the storm's client counts the refusals that name its realm's statements
//!   limit. A limits-on round at a rate above the limit is quoted only if it
//!   was refused; a limits-off round only if it never was; and at a rate
//!   below the limit the arms are the same server behaviour, quoted only if
//!   neither was refused.
//! - a TLS connection point is quoted only if the server completed one
//!   handshake per session, and a plaintext one only if it completed none;
//!   either only if the server held a connection per session, and only if
//!   the connection past them was served — logged on and answered — below
//!   the cap, and at the cap refused by the server by name.
//! - a lone busy tenant's servers are each probed before anything is timed
//!   for the workers the tenant may hold at once, by what the dispatch runs
//!   ([`busy_allowance`]), and the run is refused unless each is its share's.
//!   A reserve round is quoted only if no turn was handed past the
//!   dispatch's queue, which under the reserve admits every turn; a uniform
//!   one only if, with more connections than its share, turns were held at
//!   the share; either only if every idle tenant's arrival was answered.
//! - a keys point is quoted only if its graphs were read from segment files
//!   and every marked read opened a value sealed at rest (`store.values
//!   opened at rest`). A roomy one only if the ring held every namespace's
//!   key and neither the probe's second pass nor the marked reads derived or
//!   evicted any; a pressed one only if the marked reads derived keys the
//!   ring had let go (`keyring.namespace keys derived`) and evicted others
//!   for them (`keyring.resident keys evicted`), the probe's second pass did
//!   too, and the ring held no more than its cap.
//! - nothing failed, in any round, but the refusals that are the arm.
//!
//! The process's counters are read beside: the turns a worker passed over
//! because a realm ran on its share of the engine workers (on in every arm
//! here but the neighbour's share-off server, `realm_worker_share = false`),
//! and the write-ahead log's fsyncs.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::client::Client;
use engram_crypto::SystemKeyRng;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::{AtRest, Store};

use crate::floor::{self, Login, Shape, Target};
use crate::report::Tail;

// ─── Memory ─────────────────────────────────────────────────────────────────

/// This process's memory in KiB, and the name of the figure: the one the
/// server's memory governor holds to its ceiling, read through the server's
/// own reader (`engram_server::process_memory_bytes`), so that a sweep
/// reports what a server governs by. The resident set on Linux (`statm`,
/// counted in the process's own page size), the private commit on Windows
/// (`private-commit`) and the physical footprint on macOS (`phys-footprint`).
/// A file read or one system call. `None` where the server reads none of
/// the process's memory, and then nothing is reported rather than a guess.
pub fn rss_kib() -> Option<(u64, &'static str)> {
    let (bytes, figure) = engram_server::process_memory_bytes()?;
    Some((u64::try_from(bytes).ok()? / 1024, figure))
}

// ─── A server of N tenants ──────────────────────────────────────────────────

/// The password every tenant's account logs on with. LOGON is not what is
/// measured here.
const PASSWORD: &str = "tenancy-password";

/// The account of realm `realm`'s tenant.
pub fn account(realm: u32) -> String {
    format!("t{realm}")
}

/// How one server is configured. Every server here keeps tenants apart: an
/// authenticated local account per realm, keys in a keystore, values sealed
/// at rest, an audit trail; and serves them over TLS unless it is told
/// otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerSpec {
    /// Tenants: realm `i`, for `i` in `1..=realms`, is [`account`]`(i)`'s,
    /// its sessions bound to namespace 1 unless they name another.
    pub realms: u32,
    /// The namespaces each realm declares, `1..=namespaces` (at least one).
    pub namespaces: u32,
    /// `[keys] max_resident_keys`; `None` keeps the default.
    pub max_resident_keys: Option<usize>,
    /// `ServerConfig::resident_graphs`; `None` keeps the default.
    pub resident_graphs: Option<usize>,
    /// `[limits] tracked_principals`; `None` keeps the default.
    pub tracked_principals: Option<usize>,
    /// `[limits] realm_parallel_percent`: the share of the parallel workers
    /// one realm may hold once two are served. `100` is no share.
    pub realm_parallel_percent: u8,
    /// `ServerConfig::realm_worker_share`: each realm on at most its share of
    /// the engine workers once two are served. `false` is the measurement
    /// arm, the workers taking sessions by arrival alone.
    pub realm_worker_share: bool,
    /// `[limits] realm_statements_per_second`, its burst
    /// [`REALM_BURST_SECS`] of it, as the default's is; `None` raises it past
    /// anything a run reaches. Every other rate limit is raised past reach,
    /// so a refusal is this one's.
    pub realm_statements_per_sec: Option<u64>,
    /// A write-ahead log on disk, each commit synced before it is answered
    /// (group commit on); otherwise the store is held in memory.
    pub wal: bool,
    /// The store paged, as `engram-server --paged` runs it, in `wal`'s
    /// place: what the tail holds goes to segment files, read through a
    /// block cache, with a write-ahead log fronting the tail. A block holds
    /// its values sealed at rest, as they are on disk, and a read opens the
    /// value it reads under its namespace's key, which it fetches from the
    /// key ring — where a store held in memory keeps every value in the
    /// clear and seals only what it logs. [`Server::spill`] moves the tail
    /// to segment files.
    pub paged: bool,
    /// Bolt over TLS, presenting the server certificate of the tests'
    /// authority (`engram_test_tls::pki`), which the clients verify. On by
    /// default; off only for the plaintext points of the connection scale
    /// ([`connection_spec`]).
    pub tls: bool,
    /// `[limits] connections_per_principal`, with `realm_connection_percent`
    /// at 100 — no realm's share of the connections — so the server's own
    /// `max_connections` is the cap that binds; `None` keeps both defaults.
    pub connections_per_principal: Option<u32>,
    /// `ServerConfig::max_connections`; `None` keeps the default.
    pub max_connections: Option<usize>,
    /// `ServerConfig::workers`, the engine workers; `None` keeps the
    /// default, one a CPU.
    pub workers: Option<usize>,
    /// `ServerConfig::realm_worker_reserve`: the reserve-based share of the
    /// engine workers (ledger L-1367), a free worker kept for each tenant's
    /// realm with nothing running, up to this bound, so a lone busy tenant
    /// among B runs on all but B − 1 of them; `None` keeps the uniform share.
    /// Under measurement: off by default, a weakened default when set, and
    /// refused by the production profile.
    pub worker_reserve: Option<usize>,
}

impl ServerSpec {
    /// `realms` tenants, every setting at its default and every rate limit
    /// raised past reach, the store in memory, over TLS.
    pub fn tenants(realms: u32) -> ServerSpec {
        ServerSpec {
            realms,
            namespaces: 1,
            max_resident_keys: None,
            resident_graphs: None,
            tracked_principals: None,
            realm_parallel_percent: engram_server::config::LimitSettings::default().realm_parallel_percent,
            realm_worker_share: true,
            realm_statements_per_sec: None,
            wal: false,
            paged: false,
            tls: true,
            connections_per_principal: None,
            max_connections: None,
            workers: None,
            worker_reserve: None,
        }
    }

    /// Two tenants, the realm share of the parallel workers at `percent`.
    pub fn pair(percent: u8) -> ServerSpec {
        ServerSpec {
            realm_parallel_percent: percent,
            ..ServerSpec::tenants(2)
        }
    }

    /// Two tenants with no realm share at all: none of the parallel workers
    /// (`realm_parallel_percent = 100`) and none of the engine workers
    /// (`realm_worker_share = false`). The neighbour's arm without the share.
    pub fn unshared() -> ServerSpec {
        ServerSpec {
            realm_worker_share: false,
            ..ServerSpec::pair(100)
        }
    }

    /// Two tenants on a write-ahead log, the per-realm statements limit at
    /// `limit` (`None`: raised past reach).
    pub fn storm(limit: Option<u64>) -> ServerSpec {
        ServerSpec {
            realm_statements_per_sec: limit,
            wal: true,
            ..ServerSpec::tenants(2)
        }
    }
}

/// The seconds of its rate a realm's statements burst holds, as the
/// default's does (`realm_statement_burst` is twice
/// `realm_statements_per_second`).
pub const REALM_BURST_SECS: u64 = 2;

/// A scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Result<Scratch, String> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-tenancy-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["secrets", "keys", "audit", "beacons", "wal", "paged"] {
            std::fs::create_dir_all(d.join(sub)).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        Ok(Scratch(d))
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

/// A TOML literal string: no escaping, so a Windows path survives.
fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// The security configuration of `spec`'s server: an account, a role and
/// its grants per realm, each realm's declared namespaces, the limits, the
/// keystore and the audit trail.
fn security_text(dir: &Scratch, spec: &ServerSpec) -> Result<String, String> {
    // One verifier for every account, at a test's cost: the PHC carries its
    // own parameters, and LOGON is not what this measures.
    let phc = engram_authz::hash_password(PASSWORD, &SystemKeyRng::new(), (64, 1, 1))
        .map_err(|e| format!("a verifier: {e:?}"))?;
    let file = dir.p("secrets/tenant.phc");
    std::fs::write(&file, format!("{phc}\n")).map_err(|e| format!("{}: {e}", file.display()))?;
    let verifier = format!("'file:{}'", file.display());
    let mut t = String::from("[auth]\nadmin_step_up = false\n\n");
    for i in 1..=spec.realms {
        t.push_str(&format!(
            "[[auth.local]]\nsubject = \"{}\"\nverifier = {verifier}\nrealms = [{i}]\nroles = [\"tenant{i}\"]\n\n",
            account(i)
        ));
    }
    for i in 1..=spec.realms {
        t.push_str(&format!("[[auth.role]]\nname = \"tenant{i}\"\n\n"));
        for action in ["read", "write", "schema_write"] {
            t.push_str(&format!(
                "[[auth.grant]]\nrole = \"tenant{i}\"\naction = \"{action}\"\nresource = \"realm:{i}\"\n\n"
            ));
        }
        // TRACE, so the neighbour's statements can say what the share did
        // to them; every tenant holds it, so every policy is the same size.
        t.push_str(&format!("[[auth.grant]]\nrole = \"tenant{i}\"\naction = \"trace\"\nresource = \"server\"\n\n"));
    }
    for i in 1..=spec.realms {
        // Realm 1's first namespace is the server's default coordinate,
        // declared by construction.
        let first = if i == 1 { 2 } else { 1 };
        for n in first..=spec.namespaces.max(1) {
            t.push_str(&format!("[[namespace]]\nrealm = {i}\nnamespace = {n}\n\n"));
        }
    }
    let big = 1_000_000_000_000u64;
    let (realm_rate, realm_burst) = match spec.realm_statements_per_sec {
        Some(l) => (l, l.saturating_mul(REALM_BURST_SECS)),
        None => (big, big),
    };
    t.push_str(&format!(
        "[limits]\nstatements_per_second = {big}\nstatement_burst = {big}\nrows_per_second = {big}\nrows_burst = {big}\n\
         realm_statements_per_second = {realm_rate}\nrealm_statement_burst = {realm_burst}\n\
         realm_rows_per_second = {big}\nrealm_rows_burst = {big}\nconcurrent_statements = 1000000\n\
         realm_concurrent_statements = 1000000\nrealm_parallel_percent = {}\n",
        spec.realm_parallel_percent
    ));
    if let Some(n) = spec.tracked_principals {
        t.push_str(&format!("tracked_principals = {n}\n"));
    }
    if let Some(n) = spec.connections_per_principal {
        t.push_str(&format!("connections_per_principal = {n}\nrealm_connection_percent = 100\n"));
    }
    t.push('\n');
    if spec.tls {
        t.push_str(&engram_test_tls::pki().tls_section());
        t.push('\n');
    }
    t.push_str(&format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n",
        lit(&dir.p("keys/keystore")),
        lit(&dir.p("keys/unlock"))
    ));
    if let Some(n) = spec.max_resident_keys {
        t.push_str(&format!("max_resident_keys = {n}\n"));
    }
    t.push_str(&format!(
        "\n[audit]\ndir = {}\nbeacons = {}\n",
        lit(&dir.p("audit")),
        lit(&dir.p("beacons/beacons"))
    ));
    Ok(t)
}

/// One server, booted in this process and served on loopback.
pub struct Server {
    /// How it is configured.
    pub spec: ServerSpec,
    addr: SocketAddr,
    /// TLS: the client configuration that verifies the server's certificate
    /// against the tests' authority, and the name it must carry.
    tls: Option<(Arc<rustls::ClientConfig>, String)>,
    at_rest: Arc<AtRest>,
    /// A paged server's directory and the block cache its store reads
    /// through.
    paged: Option<(PathBuf, Arc<engram_store::paged::BlockCache>)>,
    server: Option<ServerHandle>,
    host: Host,
    /// The most namespaces one realm held open while the session to the
    /// newest of them was still open ([`Server::touch`], ledger L-1978).
    most_held_open: std::sync::atomic::AtomicUsize,
    _dir: Scratch,
}

/// The name each of the server's maintenance pools gives its threads,
/// before the thread's index: they refresh and persist realms' derived
/// structures, run each realm's part of the two maintenance sweeps of the
/// graphs held, the range folds' and the adjacency builds', and build again,
/// or drop, the constraints a realm's graphs left building, one backfill at
/// a time; each started as a realm's job waits and kept until the database
/// closes ([`Server::threads`]). The sweeps' own threads, `range-fold`,
/// `adjacency-build` and `index-build`, start with the server and are counted.
pub const MAINTENANCE_POOLS: [&str; 6] = [
    "derived-refresh-",
    "derived-persist-",
    "range-fold-",
    "adjacency-build-",
    "index-build-",
    "constraint-build-",
];

/// The threads a start has that end by themselves, on an empty store within
/// moments: the one that says how far the warm is, which sees at its next
/// look, a tenth of a second at most, that the warm ended; the two that go on
/// with what a stop left, the graphs' unique-constraint markers and the
/// columns' and realms' own steps; the one that opens databases with files
/// left; and the one that builds the fulltext indexes and property columns
/// once the server listens (ledger L-2657, L-2664). One that still ran as the
/// idle threads were counted would be gone at the next count, and hide a
/// thread left behind.
const ENDS_BY_ITSELF: [&str; 5] =
    ["warm-progress", "marker-keying", "backfill-resume", "database-files", "warm-after-listening"];

/// The longest a boot waits for them all to end.
const ENDS_BY_ITSELF_WITHIN: Duration = Duration::from_secs(30);

impl Server {
    /// Boot a server as `spec` says. Nothing is written to it yet, and its
    /// start's warm has ended, so a count of its threads at rest does not
    /// meet the warm's or miss it by chance: one that has not ended in
    /// thirty seconds fails the boot by its name.
    pub fn boot(spec: ServerSpec) -> Result<Server, String> {
        if spec.realms == 0 {
            return Err("a tenancy server serves at least one realm".into());
        }
        if spec.paged && spec.wal {
            return Err("a paged server's write-ahead log is its directory's: give paged or wal, not both".into());
        }
        let dir = Scratch::new(if spec.paged {
            "paged"
        } else if spec.wal {
            "wal"
        } else {
            "mem"
        })?;
        let tls = spec.tls.then(|| (engram_test_tls::pki().client_config(), "localhost".to_string()));
        let text = security_text(&dir, &spec)?;
        let security =
            engram_server::config::SecurityConfig::parse(&text).map_err(|e| format!("the server's configuration: {e}"))?;
        let keys = security.keys.as_ref().ok_or("the server's configuration has no keystore")?;
        let ring = engram_server::audit::open_ring(keys, None)?;
        let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
        let mut paged = None;
        let store = if spec.paged {
            let at = dir.p("paged");
            let (store, cache) = floor::open_paged(&at, Some(Arc::clone(&at_rest)))?;
            paged = Some((at, cache));
            store
        } else if spec.wal {
            Store::open_wal_with(&dir.p("wal/engram.wal"), Some(Arc::clone(&at_rest)))
                .map_err(|e| format!("the write-ahead log: {e}"))?
        } else {
            Store::with_at_rest(Arc::clone(&at_rest))
        };
        let mut cfg = ServerConfig {
            security: Some(Arc::new(security)),
            group_commit: true,
            ..ServerConfig::default()
        };
        if let Some((at, cache)) = &paged {
            cfg.paged_dir = Some(at.clone());
            cfg.paged_spill_cache = Some(Arc::clone(cache));
        }
        if let Some(n) = spec.resident_graphs {
            cfg.resident_graphs = n;
        }
        if let Some(n) = spec.max_connections {
            cfg.max_connections = n;
        }
        if let Some(n) = spec.workers {
            cfg.workers = n;
        }
        cfg.realm_worker_share = spec.realm_worker_share;
        cfg.realm_worker_reserve = spec.worker_reserve;
        let host = Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default())
            .map_err(|e| format!("the server did not boot: {e}"))?;
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
        let server = host.serve(listener).map_err(|e| format!("serve: {e}"))?;
        let by = Instant::now() + ENDS_BY_ITSELF_WITHIN;
        for name in ENDS_BY_ITSELF {
            let runs = host.control().join_named(name, by.saturating_duration_since(Instant::now()));
            if !runs.is_empty() {
                return Err(format!("still running {ENDS_BY_ITSELF_WITHIN:?} after the server listened: {runs:?}"));
            }
        }
        Ok(Server {
            spec,
            addr: server.local_addr(),
            tls,
            at_rest,
            paged,
            server: Some(server),
            host,
            most_held_open: std::sync::atomic::AtomicUsize::new(0),
            _dir: dir,
        })
    }

    /// The engine workers one realm's sessions may run on at once, while
    /// every realm this server declares is served: all but one with two
    /// realms, fewer with more, at least one, as the server's dispatch
    /// shares them (`engram_server`'s `share_of`; remediation plan H11).
    /// `None` where there is no share: the arm with it off, one realm, or
    /// one worker.
    pub fn worker_share(&self) -> Option<usize> {
        let workers = self.spec.workers.unwrap_or_else(engram_server::default_workers);
        let realms = self.spec.realms as usize;
        (self.spec.realm_worker_share && workers > 1 && realms > 1).then(|| ((workers - 1) / (realms - 1)).max(1))
    }

    /// On a paged server, what its checkpoint does: seal what the tail holds,
    /// write every segment still in memory to a segment file, and checkpoint
    /// the write-ahead log behind them — so that every value a read finds is
    /// read from a file's block, sealed at rest until the read opens it.
    /// Returns the segments the store reads from; refused where a version is
    /// still in the tail or a segment still in memory afterwards, or on a
    /// server that is not paged.
    pub fn spill(&self) -> Result<usize, String> {
        let Some((at, cache)) = &self.paged else {
            return Err("only a paged server writes its tail to segment files".into());
        };
        floor::spill(self.host.store(), at, cache)
    }

    /// Where realm `realm`'s tenant connects, logging on as its account.
    pub fn target(&self, realm: u32) -> Target {
        Target {
            addr: self.addr.to_string(),
            tls: self.tls.clone(),
            logins: vec![Login::Basic {
                principal: account(realm),
                password: PASSWORD.to_string(),
            }],
        }
    }

    /// Its Bolt address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The certificate authority a TLS client trusts it by (PEM), on a
    /// server that serves TLS: the tests' authority.
    pub fn ca_pem(&self) -> Option<&str> {
        self.spec.tls.then(|| engram_test_tls::pki().ca_pem())
    }

    /// Its key ring.
    pub fn ring(&self) -> &Arc<engram_crypto::KeyRing> {
        self.at_rest.ring()
    }

    /// The threads it runs now, every one started through its control, and
    /// of them its connections' (named `conn-…`: a reader and a writer
    /// each). Asking joins those that have ended, which its control would
    /// otherwise keep listed until it next prunes its list.
    ///
    /// The maintenance pools' threads ([`MAINTENANCE_POOLS`]) are left out:
    /// a pool starts one when a realm's job waits and none of its threads is
    /// idle, and keeps it waiting for jobs until the database closes. One
    /// starts whenever the server's background work first finds a realm's
    /// derived structures to refresh or persist, or a sweep's next look
    /// (every 50 ms) first finds a realm's graph held, which a point's
    /// statements do not decide, so counted here it would read as a thread a
    /// point left behind. A sweep that had not yet found the default graph
    /// when an idle count was read had found it by the next point's: on
    /// Linux, two threads a point never started (ledger L-1667).
    pub fn threads(&self) -> (usize, usize) {
        let running = self.host.control().join_named("", Duration::ZERO);
        let running: Vec<&String> =
            running.iter().filter(|n| !MAINTENANCE_POOLS.iter().any(|pool| n.starts_with(pool))).collect();
        let conns = running.iter().filter(|n| n.starts_with("conn-")).count();
        (running.len(), conns)
    }

    /// The socket connections it holds.
    pub fn sessions(&self) -> usize {
        self.host.control().connections().len()
    }

    /// Close, from the server's side, the connection whose client's socket
    /// is at `peer`: ended as when its client goes, its statement stopped
    /// with it. `false` when none is open from there.
    fn close_from(&self, peer: SocketAddr) -> bool {
        let Some(h) = self.server.as_ref() else {
            return false;
        };
        // Every connection from there, not only the first.
        let mut closed = false;
        for (id, from) in h.connections() {
            if from == Some(peer) {
                closed |= h.close_connection(id);
            }
        }
        closed
    }

    /// Write realm `realm`'s graph into its namespace 1: `people` persons,
    /// each knowing five others, an index on their ids, and the realm's mark
    /// — and check that its tenant finds its own mark and no other's. Its
    /// session is in process, and crosses no socket.
    pub fn seed(&self, realm: u32, people: u64) -> Result<(), String> {
        let mut c = self.seeding(realm, 1)?;
        let run = |c: &mut Client, q: &str| c.run(q).map(|_| ()).map_err(|e| format!("realm {realm} ({q}): {e}"));
        run(&mut c, "CREATE INDEX person_id FOR (p:Person) ON (p.id)")?;
        let people = people.max(1);
        let mut at = 0u64;
        while at < people {
            let to = (at + 5_000).min(people);
            run(
                &mut c,
                &format!(
                    "UNWIND range({at}, {}) AS i \
                     CREATE (:Person {{id: i, firstName: 'f' + toString(i), lastName: 'l' + toString(i)}})",
                    to - 1
                ),
            )?;
            at = to;
        }
        let mut at = 0u64;
        while at < people {
            let to = (at + 2_000).min(people);
            run(
                &mut c,
                &format!(
                    "UNWIND range({at}, {}) AS i UNWIND range(1, 5) AS d \
                     MATCH (a:Person {{id: i}}), (b:Person {{id: (i + d) % {people}}}) \
                     CREATE (a)-[:KNOWS]->(b)",
                    to - 1
                ),
            )?;
            at = to;
        }
        run(&mut c, &format!("CREATE (:Tenant {{realm: {realm}, namespace: 1}})"))?;
        own_mark(&mut c, realm, 1)
    }

    /// Write realm `realm`'s mark into its namespace `ns`, on a session
    /// bound there, and check that its tenant finds that mark and no other.
    /// Its session is in process, and crosses no socket.
    pub fn seed_namespace(&self, realm: u32, ns: u32) -> Result<(), String> {
        let mut c = self.seeding(realm, ns)?;
        c.run(&format!("CREATE (:Tenant {{realm: {realm}, namespace: {ns}}})"))
            .map_err(|e| format!("realm {realm}'s namespace {ns} takes its mark: {e}"))?;
        own_mark(&mut c, realm, ns)
    }

    /// Realm `realm`'s tenant on a session in process, logged on with its
    /// password and bound to its namespace `ns`: what the seeding writes
    /// through. It crosses no socket, so a server's seeding makes no
    /// handshake, holds no connection and its threads, and on a plaintext
    /// server says nothing in the clear; the server holds it to its
    /// tenant's grants and limits as it does a socket's session.
    fn seeding(&self, realm: u32, ns: u32) -> Result<Client, String> {
        let principal = account(realm);
        let logon = engram_bolt::client::Logon::Basic {
            principal: &principal,
            password: PASSWORD,
        };
        floor::in_process(&self.host, logon, (ns != 1).then_some(ns))
            .map_err(|e| format!("realm {realm} logs on in process to its namespace {ns}: {e}"))
    }

    /// Realm `realm`'s tenant, on a session bound to its namespace `ns`.
    ///
    /// A connection the server closed without a word is said to be one the
    /// audit trail's hold closed, when the hold's count of records not made
    /// durable in time moved while it connected (L-1594): under
    /// `fail_closed` a LOGON's reply waits two seconds for its record, and
    /// one that waits longer is withheld and its connection closed. The
    /// 10,000-realm point failed so, "failed to fill whole buffer", and
    /// nothing said why.
    fn connect_in(&self, realm: u32, ns: u32) -> Result<Client, String> {
        let held = || engram_server::counters::AUDIT_HOLD_TIMEOUTS.load(Ordering::Relaxed);
        let before = held();
        let target = self.target(realm);
        let c = if ns == 1 { target.connect(0) } else { target.connect_in(0, ns) };
        c.map_err(|e| {
            let late = held().saturating_sub(before);
            let why = if late > 0 {
                format!(
                    "; meanwhile {late} record(s) a held reply waited on were not durable within the audit hold's 2 s \
                     (engram_server_audit_hold_timeouts_total), and under fail_closed each such reply is withheld \
                     and its connection closed"
                )
            } else {
                String::new()
            };
            format!("realm {realm} connects to its namespace {ns}: {e}{why}")
        })
    }

    /// Realm `realm`'s tenant logs on again to each of its first
    /// `namespaces` namespaces, one at a time as [`Server::settle`] waits,
    /// and must find what it wrote there: in namespace 1, person 1's names
    /// and the five persons it knows, among `people`; in every one, its own
    /// mark and no other. A key the ring let go of must be unwrapped again
    /// for this, and a graph the resolver dropped opened again, so a read
    /// that came back empty, or from another realm or namespace, is refused
    /// by name.
    pub fn touch(&self, realm: u32, namespaces: u32, people: u64) -> Result<(), String> {
        for ns in 1..=namespaces.max(1) {
            let mut c = self.connect_in(realm, ns)?;
            if ns == 1 {
                let q = "MATCH (p:Person {id: 1}) RETURN p.firstName, p.lastName";
                let names = c.query(q).map_err(|e| format!("realm {realm} ({q}): {e}"))?;
                let want = vec![Value::List(vec![Value::Str("f1".into()), Value::Str("l1".into())].into())];
                if names != want {
                    return Err(format!("realm {realm} read person 1 again as {names:?}, where it wrote {want:?}"));
                }
                let q = "MATCH (p:Person {id: 1})-[:KNOWS]->(f:Person) RETURN f.id";
                let mut known = c.query(q).map_err(|e| format!("realm {realm} ({q}): {e}"))?;
                known.sort_by_key(|v| format!("{v:?}"));
                let mut want: Vec<Value> = (1..=5i64)
                    .map(|d| Value::List(vec![Value::Int((1 + d) % people.max(1) as i64)].into()))
                    .collect();
                want.sort_by_key(|v| format!("{v:?}"));
                if known != want {
                    return Err(format!("realm {realm} found person 1 knowing {known:?}, where it wrote {want:?}"));
                }
            }
            own_mark(&mut c, realm, ns)?;
            // What the realm holds while this session holds its newest
            // graph: its share and this one. Read after the session ends, a
            // trim the sweep threads ask for every 50 ms may already have let
            // the newest go (ledger L-1978).
            let held = self.open_namespaces().get(&realm).map_or(0, BTreeSet::len);
            self.most_held_open.fetch_max(held, Ordering::Relaxed);
            drop(c);
            self.settle(realm)?;
        }
        Ok(())
    }

    /// The most namespaces one realm held open while the session to the
    /// newest of them was open, over every [`Server::touch`] so far.
    pub fn most_held_open(&self) -> usize {
        self.most_held_open.load(Ordering::Relaxed)
    }

    /// Wait until no session holds a graph of realm `realm` — its clients
    /// have closed, and the server has ended their sessions — but for the
    /// server's default coordinate's, which every engine worker holds. The
    /// next graph the realm opens then finds every other one idle, as the
    /// resolver counts them when it decides what to drop.
    pub fn settle(&self, realm: u32) -> Result<(), String> {
        let default = self.host.default_coordinate();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            // Held by the resolver and by this list alone: idle.
            let busy = self
                .host
                .graphs()
                .iter()
                .filter(|g| g.coordinate().0.0 == realm && g.coordinate() != default && Arc::strong_count(g) > 2)
                .count();
            if busy == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "{busy} of realm {realm}'s graphs were still held 10 s after its tenant's sessions closed"
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Each tenant realm's namespaces with a graph open, the server's
    /// default coordinate's not counted ([`Held::realm_graphs_max`]).
    pub fn open_namespaces(&self) -> BTreeMap<u32, BTreeSet<u32>> {
        let default = self.host.default_coordinate();
        let mut out: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for g in self.host.graphs() {
            let (r, n) = g.coordinate();
            if (1..=self.spec.realms).contains(&r.0) && (r, n) != default {
                out.entry(r.0).or_default().insert(n.0);
            }
        }
        out
    }

    /// Give realm `realm`, holding more than `most` graphs, up to `tries`
    /// more opens of its namespaces with no graph, one at a time with
    /// nothing else of it in use ([`Server::settle`]), and say whether it
    /// came back to `most`. The resolver drops a realm's idle graphs when the
    /// realm opens another, and when a maintenance pass ends, and never one
    /// that anything holds — a pass holds the graph it is working on — so a
    /// graph that pass held when its realm opened another leaves the realm
    /// past its share until the pass ends. A resolver that keeps them for
    /// good does not come back.
    pub fn retrim(&self, realm: u32, namespaces: u32, most: usize, tries: usize) -> Result<bool, String> {
        let default = self.host.default_coordinate();
        for _ in 0..tries {
            let open = self.open_namespaces().remove(&realm).unwrap_or_default();
            if open.len() <= most {
                return Ok(true);
            }
            let closed = (1..=namespaces.max(1))
                .find(|n| !open.contains(n) && (Realm(realm), Namespace(*n)) != default);
            let Some(ns) = closed else {
                // Every namespace open: nothing left to open, so nothing
                // left to drop the rest for.
                return Ok(false);
            };
            let mut c = self.connect_in(realm, ns)?;
            own_mark(&mut c, realm, ns)?;
            drop(c);
            self.settle(realm)?;
        }
        Ok(self.open_namespaces().get(&realm).map_or(0, BTreeSet::len) <= most)
    }

    /// What the server holds now, per structure.
    pub fn held(&self) -> Held {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        use engram_server::counters as k;
        let graphs = self.host.graphs();
        let tenants = 1..=self.spec.realms;
        let realms_open: BTreeSet<u32> = graphs.iter().map(|g| g.coordinate().0.0).collect();
        Held {
            keys_resident: self.at_rest.ring().resident().len(),
            tenant_graphs: graphs.iter().filter(|g| tenants.contains(&g.coordinate().0.0)).count(),
            realm_graphs_max: self.open_namespaces().values().map(BTreeSet::len).max().unwrap_or(0),
            realms_with_graphs: realms_open.len(),
            graphs_resident: load(&k::GRAPHS_RESIDENT),
            graphs_opened: load(&k::GRAPHS_OPENED),
            graphs_dropped: load(&k::GRAPHS_DROPPED),
            realm_shares_held: load(&k::REALM_SHARES_HELD),
            principals_tracked: self.host.limiter_tracked().unwrap_or(0),
            realms_tracked: self.host.limiter_realms_tracked().unwrap_or_default(),
            throttle_entries: self.host.throttle_sizes().unwrap_or_default(),
        }
    }
}

/// Check that `c`, a session of realm `realm` bound to its namespace `ns`,
/// finds that namespace's mark and no other: a realm and a namespace apart
/// from every other.
fn own_mark(c: &mut Client, realm: u32, ns: u32) -> Result<(), String> {
    let marks = c
        .query("MATCH (t:Tenant) RETURN t.realm, t.namespace")
        .map_err(|e| format!("realm {realm} reads its namespace {ns}'s mark: {e}"))?;
    let want = vec![Value::List(vec![Value::Int(i64::from(realm)), Value::Int(i64::from(ns))].into())];
    if marks != want {
        return Err(format!(
            "realm {realm}'s tenant found the marks {marks:?} in its namespace {ns}: it is not in its own namespace alone"
        ));
    }
    Ok(())
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.server.take());
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

/// What a server holds, per structure, as [`Server::held`] reads it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Held {
    /// Keys the key ring holds unwrapped, the server's own among them.
    pub keys_resident: usize,
    /// Graphs open of the tenants' realms.
    pub tenant_graphs: usize,
    /// The most graphs one tenant's realm holds open, the server's default
    /// coordinate's not counted: every engine worker holds that one, so it
    /// is never idle and never one the resolver may drop.
    pub realm_graphs_max: usize,
    /// Realms with a graph open, the server's own among them if it has one.
    pub realms_with_graphs: usize,
    /// Graphs open, the server's gauge (`GRAPHS_RESIDENT`).
    pub graphs_resident: u64,
    /// Graphs opened, the process's count.
    pub graphs_opened: u64,
    /// Graphs dropped past `resident_graphs`, the process's count.
    pub graphs_dropped: u64,
    /// Realms holding a share of the parallel workers.
    pub realm_shares_held: u64,
    /// Principals the statement limiter tracks ([`Host::limiter_tracked`]).
    pub principals_tracked: usize,
    /// Realms the statement limiter keeps tallies for, and the most it keeps
    /// while nothing runs ([`Host::limiter_realms_tracked`]).
    pub realms_tracked: (usize, usize),
    /// The LOGON throttle's entries: sources, principals, and principals at
    /// a source ([`Host::throttle_sizes`]).
    pub throttle_entries: [usize; 3],
}

// ─── Realms resident ────────────────────────────────────────────────────────

/// The caps a sweep point's server runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caps {
    /// The server's defaults.
    Default,
    /// The key ring at the smallest it may be (64 keys), 16 graphs, and 32
    /// principals tracked by the statement limiter, so each is passed
    /// within the sweep: the graphs' from 10 realms of four namespaces, the
    /// key ring's and the limiter's by 100 realms.
    Tight,
}

impl Caps {
    /// Its name on the command line and in a point's line.
    pub fn name(self) -> &'static str {
        match self {
            Caps::Default => "default",
            Caps::Tight => "tight",
        }
    }

    /// The caps named `name`.
    pub fn parse(name: &str) -> Option<Caps> {
        match name {
            "default" => Some(Caps::Default),
            "tight" => Some(Caps::Tight),
            _ => None,
        }
    }

    fn keys(self) -> usize {
        match self {
            Caps::Default => engram_server::config::DEFAULT_MAX_RESIDENT_KEYS,
            Caps::Tight => engram_server::config::MIN_RESIDENT_KEYS,
        }
    }

    fn graphs(self) -> usize {
        match self {
            Caps::Default => ServerConfig::default().resident_graphs,
            Caps::Tight => 16,
        }
    }

    /// `[limits] tracked_principals`: a whole number for each of the
    /// limiter's sixteen shards, so the cap is the number set.
    fn principals(self) -> usize {
        match self {
            Caps::Default => engram_authz::LimitConfig::default().tracked,
            Caps::Tight => 32,
        }
    }
}

/// One point of the sweep: a server of `realms` tenants, what it held and
/// the process's resident set at each step. Memory figures are `None` where
/// the platform gave none; counts of the process (graphs opened and dropped)
/// are over the point alone.
#[derive(Debug, Clone, PartialEq)]
pub struct Point {
    /// Tenants.
    pub realms: u32,
    /// The namespaces each realm declares, opens and reads.
    pub namespaces: u32,
    /// Persons each realm wrote into its first namespace.
    pub people: u64,
    /// The caps it ran under.
    pub caps: Caps,
    /// Which figure of the process's memory was read ([`rss_kib`]:
    /// `statm`, `private-commit` or `phys-footprint`), or `none`.
    pub rss_source: String,
    /// The resident set before the server booted, KiB.
    pub rss_start_kib: Option<u64>,
    /// After it booted, nothing written.
    pub rss_booted_kib: Option<u64>,
    /// After every realm logged on, wrote its graph and read it.
    pub rss_seeded_kib: Option<u64>,
    /// After every realm read again, once all had been served.
    pub rss_touched_kib: Option<u64>,
    /// Seconds the realms took to write their graphs.
    pub seed_secs: f64,
    /// The key ring's cap.
    pub keys_cap: usize,
    /// Keys held unwrapped once every realm had written.
    pub keys_resident: usize,
    /// And after the second pass.
    pub keys_resident_touched: usize,
    /// `resident_graphs`.
    pub graphs_cap: usize,
    /// A realm's share of it: the cap over the realms served, at least one.
    pub graphs_share: usize,
    /// The tenants' graphs open once every realm had written.
    pub tenant_graphs: usize,
    /// And after the second pass.
    pub tenant_graphs_touched: usize,
    /// The most graphs one realm held open once every realm had written,
    /// the server's default coordinate's not counted ([`Held`]).
    pub realm_graphs_max: usize,
    /// And in the second pass: the most one realm held while the session to
    /// its newest namespace was open, or after the pass, the larger
    /// ([`Server::most_held_open`]).
    pub realm_graphs_max_touched: usize,
    /// Realms holding more than their share and the graph they opened last,
    /// after the second pass: graphs a maintenance pass still running held
    /// when their realm opened another ([`Server::retrim`]).
    pub realms_past_share: usize,
    /// Of those, the realms still past it after three more opens each with
    /// nothing else of theirs in use: a cap that does not hold.
    pub realms_kept_past_share: usize,
    /// Graphs opened over the point.
    pub graphs_opened: u64,
    /// Graphs dropped over the point.
    pub graphs_dropped: u64,
    /// Realms holding a share of the parallel workers, after the second
    /// pass.
    pub realm_shares_held: u64,
    /// Realms with a graph open then.
    pub realms_with_graphs: usize,
    /// `[limits] tracked_principals`.
    pub principals_cap: usize,
    /// Principals the statement limiter tracked once every realm had
    /// written.
    pub principals_tracked: usize,
    /// And after the second pass.
    pub principals_tracked_touched: usize,
    /// The most realms the statement limiter keeps tallies for while nothing
    /// runs: its table's slots and its overflow map's cap, which is
    /// `tracked_principals`.
    pub realms_cap: usize,
    /// Realms it kept tallies for once every realm had written.
    pub realms_tracked: usize,
    /// And after the second pass.
    pub realms_tracked_touched: usize,
    /// The most entries of each kind the LOGON throttle keeps.
    pub throttle_cap: usize,
    /// Its sources, after the second pass.
    pub throttle_sources: usize,
    /// Its principals.
    pub throttle_principals: usize,
    /// Its principals at a source.
    pub throttle_pairs: usize,
}

/// Run one sweep point in this process: boot a server of `realms` tenants
/// of `namespaces` namespaces each under `caps`; have every realm write
/// `people` persons into its first namespace and its mark into every one,
/// opening them one at a time, and read them; then read every namespace
/// again once all have been served ([`Server::touch`]).
pub fn point(realms: u32, caps: Caps, people: u64, namespaces: u32) -> Result<Point, String> {
    if people < 2 {
        return Err("a sweep point's realms write at least two persons: the second pass reads person 1".into());
    }
    let namespaces = namespaces.max(1);
    use engram_server::counters as k;
    let opened0 = k::GRAPHS_OPENED.load(Ordering::Relaxed);
    let dropped0 = k::GRAPHS_DROPPED.load(Ordering::Relaxed);
    let start = rss_kib();
    let server = Server::boot(ServerSpec {
        namespaces,
        max_resident_keys: Some(caps.keys()),
        resident_graphs: Some(caps.graphs()),
        tracked_principals: Some(caps.principals()),
        ..ServerSpec::tenants(realms)
    })?;
    let booted = rss_kib();
    let t0 = Instant::now();
    for r in 1..=realms {
        // One namespace at a time, each session ended before the next opens.
        server.seed(r, people)?;
        server.settle(r)?;
        for ns in 2..=namespaces {
            server.seed_namespace(r, ns)?;
            server.settle(r)?;
        }
    }
    let seed_secs = t0.elapsed().as_secs_f64();
    let seeded = server.held();
    let rss_seeded = rss_kib();
    for r in 1..=realms {
        server.touch(r, namespaces, people)?;
    }
    let touched = server.held();
    let rss_touched = rss_kib();
    // After everything is read: a realm past its share is given the opens
    // that drop what a maintenance pass kept, and must come back.
    let graphs_share = (caps.graphs() / realms.max(1) as usize).max(1);
    let past: Vec<u32> = server
        .open_namespaces()
        .into_iter()
        .filter(|(_, open)| open.len() > graphs_share + 1)
        .map(|(r, _)| r)
        .collect();
    let mut kept = 0usize;
    for &r in &past {
        if !server.retrim(r, namespaces, graphs_share + 1, 3)? {
            kept += 1;
        }
    }
    Ok(Point {
        realms,
        namespaces,
        people,
        caps,
        rss_source: start.map_or("none", |(_, s)| s).to_string(),
        rss_start_kib: start.map(|(k, _)| k),
        rss_booted_kib: booted.map(|(k, _)| k),
        rss_seeded_kib: rss_seeded.map(|(k, _)| k),
        rss_touched_kib: rss_touched.map(|(k, _)| k),
        seed_secs,
        keys_cap: caps.keys(),
        keys_resident: seeded.keys_resident,
        keys_resident_touched: touched.keys_resident,
        graphs_cap: caps.graphs(),
        graphs_share,
        tenant_graphs: seeded.tenant_graphs,
        tenant_graphs_touched: touched.tenant_graphs,
        realm_graphs_max: seeded.realm_graphs_max,
        realm_graphs_max_touched: touched.realm_graphs_max.max(server.most_held_open()),
        realms_past_share: past.len(),
        realms_kept_past_share: kept,
        graphs_opened: touched.graphs_opened - opened0,
        graphs_dropped: touched.graphs_dropped - dropped0,
        realm_shares_held: touched.realm_shares_held,
        realms_with_graphs: touched.realms_with_graphs,
        principals_cap: caps.principals(),
        principals_tracked: seeded.principals_tracked,
        principals_tracked_touched: touched.principals_tracked,
        realms_cap: touched.realms_tracked.1,
        realms_tracked: seeded.realms_tracked.0,
        realms_tracked_touched: touched.realms_tracked.0,
        throttle_cap: engram_authz::ThrottleConfig::default().capacity,
        throttle_sources: touched.throttle_entries[0],
        throttle_principals: touched.throttle_entries[1],
        throttle_pairs: touched.throttle_entries[2],
    })
}

impl Point {
    /// Every cap the point found passed, in words; empty when each held.
    ///
    /// - the key ring holds at most its cap of keys unwrapped;
    /// - a realm comes back to its share of `resident_graphs` (the cap over
    ///   the realms served, at least one) and the graph it opened last, which
    ///   was in use when the resolver counted the rest, once it opens a graph
    ///   with nothing else of it in use. A graph that goes idle is dropped
    ///   when its realm next opens one, so a realm that opened past its share
    ///   holds one past it from then on; and a graph a maintenance pass held
    ///   when its realm opened another is dropped when that pass ends, so a
    ///   realm can be found past even that while a pass runs
    ///   ([`Point::realms_past_share`]). A realm that stays past it through
    ///   three more opens ([`Server::retrim`]) is a cap that does not hold;
    /// - where a realm opened more namespaces than that, the resolver dropped
    ///   some ([`Point::must_drop`]): a cap that never bound proves nothing;
    /// - no more realms hold a share of the parallel workers than have a
    ///   graph open;
    /// - the statement limiter tracks at most `tracked_principals`, and keeps
    ///   tallies for at most its realm table's slots and that many realms
    ///   past them; the LOGON throttle keeps at most its capacity of each
    ///   kind of entry. Nothing is running when they are read, so no entry is
    ///   held past the cap.
    pub fn caps_broken(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (when, keys) in [("written", self.keys_resident), ("read again", self.keys_resident_touched)] {
            if keys > self.keys_cap {
                out.push(format!(
                    "the key ring held {keys} keys unwrapped once every realm had {when}, past its cap of {}",
                    self.keys_cap
                ));
            }
        }
        if self.realms_kept_past_share > 0 {
            out.push(format!(
                "{} realm(s) held more graphs open than their share of {} under resident_graphs = {} for {} realms \
                 and the one they opened last, and kept them through three more opens with nothing else of theirs \
                 in use",
                self.realms_kept_past_share, self.graphs_share, self.graphs_cap, self.realms
            ));
        }
        if self.must_drop() && self.graphs_dropped == 0 {
            out.push(format!(
                "each realm opened {} namespaces, past its share of {} graphs and the one it opened last, and the \
                 resolver dropped none: its cap never bound",
                self.namespaces, self.graphs_share
            ));
        }
        if self.realm_shares_held > self.realms_with_graphs as u64 {
            out.push(format!(
                "{} realms held a share of the parallel workers, past the {} realms with a graph open",
                self.realm_shares_held, self.realms_with_graphs
            ));
        }
        for (when, n) in [("written", self.principals_tracked), ("read again", self.principals_tracked_touched)] {
            if n > self.principals_cap {
                out.push(format!(
                    "the statement limiter tracked {n} principals once every realm had {when}, past its cap of {}",
                    self.principals_cap
                ));
            }
        }
        for (when, n) in [("written", self.realms_tracked), ("read again", self.realms_tracked_touched)] {
            if n > self.realms_cap {
                out.push(format!(
                    "the statement limiter kept tallies for {n} realms once every realm had {when}, past its cap of {}",
                    self.realms_cap
                ));
            }
        }
        for (kind, n) in [
            ("sources", self.throttle_sources),
            ("principals", self.throttle_principals),
            ("principals at a source", self.throttle_pairs),
        ] {
            if n > self.throttle_cap {
                out.push(format!("the LOGON throttle held {n} {kind}, past its cap of {}", self.throttle_cap));
            }
        }
        out
    }

    /// Whether some realm opened more namespaces than its share of graphs
    /// and the one it holds open, so that the resolver must have dropped
    /// one. Realm 1's first namespace is the server's default coordinate,
    /// which is never idle, so realm 1 alone keeps one more.
    pub fn must_drop(&self) -> bool {
        let k = self.namespaces as usize;
        (self.realms >= 2 && k > self.graphs_share + 1) || k > self.graphs_share + 2
    }

    /// The point as one line of `key=value` words, which a sweep reads off
    /// the process that ran it ([`Point::from_line`]).
    pub fn to_line(&self) -> String {
        let opt = |v: Option<u64>| v.map_or("-".to_string(), |v| v.to_string());
        format!(
            "[tenancy-point] realms={} namespaces={} people={} caps={} rss_source={} rss_start_kib={} \
             rss_booted_kib={} rss_seeded_kib={} rss_touched_kib={} seed_secs={} keys_cap={} keys_resident={} \
             keys_resident_touched={} graphs_cap={} graphs_share={} tenant_graphs={} tenant_graphs_touched={} \
             realm_graphs_max={} realm_graphs_max_touched={} realms_past_share={} realms_kept_past_share={} \
             graphs_opened={} graphs_dropped={} \
             realm_shares_held={} realms_with_graphs={} principals_cap={} principals_tracked={} \
             principals_tracked_touched={} realms_cap={} realms_tracked={} realms_tracked_touched={} \
             throttle_cap={} throttle_sources={} throttle_principals={} throttle_pairs={}",
            self.realms,
            self.namespaces,
            self.people,
            self.caps.name(),
            self.rss_source,
            opt(self.rss_start_kib),
            opt(self.rss_booted_kib),
            opt(self.rss_seeded_kib),
            opt(self.rss_touched_kib),
            self.seed_secs,
            self.keys_cap,
            self.keys_resident,
            self.keys_resident_touched,
            self.graphs_cap,
            self.graphs_share,
            self.tenant_graphs,
            self.tenant_graphs_touched,
            self.realm_graphs_max,
            self.realm_graphs_max_touched,
            self.realms_past_share,
            self.realms_kept_past_share,
            self.graphs_opened,
            self.graphs_dropped,
            self.realm_shares_held,
            self.realms_with_graphs,
            self.principals_cap,
            self.principals_tracked,
            self.principals_tracked_touched,
            self.realms_cap,
            self.realms_tracked,
            self.realms_tracked_touched,
            self.throttle_cap,
            self.throttle_sources,
            self.throttle_principals,
            self.throttle_pairs,
        )
    }

    /// The point a line of [`Point::to_line`]'s holds; `None` for any other
    /// line.
    pub fn from_line(line: &str) -> Option<Point> {
        let rest = line.trim().strip_prefix("[tenancy-point]")?;
        let words: BTreeMap<&str, &str> = rest.split_whitespace().filter_map(|w| w.split_once('=')).collect();
        let get = |k: &str| words.get(k).copied();
        let num = |k: &str| get(k)?.parse::<u64>().ok();
        let size = |k: &str| usize::try_from(num(k)?).ok();
        let opt = |k: &str| -> Option<Option<u64>> {
            match get(k)? {
                "-" => Some(None),
                v => v.parse().ok().map(Some),
            }
        };
        Some(Point {
            realms: u32::try_from(num("realms")?).ok()?,
            namespaces: u32::try_from(num("namespaces")?).ok()?,
            people: num("people")?,
            caps: Caps::parse(get("caps")?)?,
            rss_source: get("rss_source")?.to_string(),
            rss_start_kib: opt("rss_start_kib")?,
            rss_booted_kib: opt("rss_booted_kib")?,
            rss_seeded_kib: opt("rss_seeded_kib")?,
            rss_touched_kib: opt("rss_touched_kib")?,
            seed_secs: get("seed_secs")?.parse().ok()?,
            keys_cap: size("keys_cap")?,
            keys_resident: size("keys_resident")?,
            keys_resident_touched: size("keys_resident_touched")?,
            graphs_cap: size("graphs_cap")?,
            graphs_share: size("graphs_share")?,
            tenant_graphs: size("tenant_graphs")?,
            tenant_graphs_touched: size("tenant_graphs_touched")?,
            realm_graphs_max: size("realm_graphs_max")?,
            realm_graphs_max_touched: size("realm_graphs_max_touched")?,
            realms_past_share: size("realms_past_share")?,
            realms_kept_past_share: size("realms_kept_past_share")?,
            graphs_opened: num("graphs_opened")?,
            graphs_dropped: num("graphs_dropped")?,
            realm_shares_held: num("realm_shares_held")?,
            realms_with_graphs: size("realms_with_graphs")?,
            principals_cap: size("principals_cap")?,
            principals_tracked: size("principals_tracked")?,
            principals_tracked_touched: size("principals_tracked_touched")?,
            realms_cap: size("realms_cap")?,
            realms_tracked: size("realms_tracked")?,
            realms_tracked_touched: size("realms_tracked_touched")?,
            throttle_cap: size("throttle_cap")?,
            throttle_sources: size("throttle_sources")?,
            throttle_principals: size("throttle_principals")?,
            throttle_pairs: size("throttle_pairs")?,
        })
    }
}

/// How [`run_sweep`] runs.
#[derive(Debug, Clone)]
pub struct SweepOptions {
    /// The realm counts, each a point.
    pub realms: Vec<u32>,
    /// The caps each point runs under, each in turn.
    pub caps: Vec<Caps>,
    /// Rounds; in each every point runs once, in an order that alternates.
    pub rounds: usize,
    /// Persons each realm writes.
    pub people: u64,
    /// The namespaces each realm declares, opens and reads.
    pub namespaces: u32,
}

/// Run the sweep, each point in a process of its own — `exe` with
/// `--point <realms> --caps <caps> --people <people> --namespaces <namespaces>`
/// — and print the table per caps. Returns how many points were refused (a
/// cap passed, or a point that did not run).
pub fn run_sweep(exe: &Path, opts: &SweepOptions) -> Result<usize, String> {
    let mut got: BTreeMap<(&'static str, u32), Vec<Point>> = BTreeMap::new();
    let mut refused = 0usize;
    println!(
        "# tenancy --sweep: realms {:?}, caps {:?}, {} round(s), {} persons and {} namespace(s) a realm; build={} \
         engram={}",
        opts.realms,
        opts.caps.iter().map(|c| c.name()).collect::<Vec<_>>(),
        opts.rounds,
        opts.people,
        opts.namespaces,
        if cfg!(debug_assertions) { "debug" } else { "release" },
        engram::VERSION,
    );
    for round in 0..opts.rounds {
        // Ascending in one round, descending in the next.
        let mut order: Vec<u32> = opts.realms.clone();
        if round % 2 == 1 {
            order.reverse();
        }
        for &caps in &opts.caps {
            for &n in &order {
                let out = std::process::Command::new(exe)
                    .args([
                        "--point",
                        &n.to_string(),
                        "--caps",
                        caps.name(),
                        "--people",
                        &opts.people.to_string(),
                        "--namespaces",
                        &opts.namespaces.to_string(),
                    ])
                    .stderr(std::process::Stdio::inherit())
                    .output()
                    .map_err(|e| format!("{}: {e}", exe.display()))?;
                let text = String::from_utf8_lossy(&out.stdout);
                let Some(p) = text.lines().find_map(Point::from_line) else {
                    refused += 1;
                    eprintln!(
                        "[tenancy] NOT QUOTED: {n} realms, {} caps, round {round}: the point's process ended {} \
                         with no point line",
                        caps.name(),
                        out.status
                    );
                    continue;
                };
                let broken = p.caps_broken();
                if !broken.is_empty() {
                    refused += 1;
                    eprintln!(
                        "[tenancy] NOT QUOTED: {n} realms, {} caps, round {round}: {}",
                        caps.name(),
                        broken.join("; ")
                    );
                    continue;
                }
                eprintln!("{}", p.to_line());
                got.entry((caps.name(), n)).or_default().push(p);
            }
        }
    }
    let mib = |k: u64| k as f64 / 1024.0;
    let spread = |v: &[f64], places: usize| {
        let (m, lo, hi) = floor::median_range(v);
        format!("{m:.places$} ({lo:.places$}–{hi:.places$})")
    };
    for &caps in &opts.caps {
        let source = got
            .iter()
            .find(|((c, _), _)| *c == caps.name())
            .and_then(|(_, ps)| ps.first())
            .map_or("none".to_string(), |p| p.rss_source.clone());
        println!();
        println!(
            "## {} caps: the key ring holds {} keys, the resolver {} graphs, the statement limiter {} principals, \
             the LOGON throttle {} entries of each kind; the process's memory read as {source}",
            caps.name(),
            caps.keys(),
            caps.graphs(),
            caps.principals(),
            engram_authz::ThrottleConfig::default().capacity,
        );
        println!(
            "| realms | points | seed s | booted MiB | written MiB | per realm KiB | read again MiB | keys resident (cap) \
             | after the second pass | tenants' graphs | most one realm held (its share + 1) | realms past it (kept) \
             | graphs opened / dropped \
             | realm shares (realms with a graph) | principals tracked (cap) | realms tracked (cap) \
             | throttle sources / principals / pairs |"
        );
        println!("|---:|---:|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
        for &n in &opts.realms {
            let Some(ps) = got.get(&(caps.name(), n)) else {
                println!("| {n} | 0 | not quoted | | | | | | | | | | | | | | |");
                continue;
            };
            let f = |pick: &dyn Fn(&Point) -> Option<f64>| -> Vec<f64> { ps.iter().filter_map(pick).collect() };
            let per_realm = f(&|p| {
                let (b, s) = (p.rss_booted_kib?, p.rss_seeded_kib?);
                Some((s as f64 - b as f64) / f64::from(p.realms))
            });
            let rss = |v: Vec<f64>| if v.is_empty() { "-".to_string() } else { spread(&v, 1) };
            let counts = |pick: &dyn Fn(&Point) -> f64| spread(&ps.iter().map(pick).collect::<Vec<_>>(), 0);
            println!(
                "| {n} | {} | {} | {} | {} | {} | {} | {} ({}) | {} | {} | {} ({}) | {} ({}) | {} / {} | {} ({}) | {} ({}) | {} ({}) | {} / {} / {} |",
                ps.len(),
                spread(&f(&|p| Some(p.seed_secs)), 1),
                rss(f(&|p| p.rss_booted_kib.map(mib))),
                rss(f(&|p| p.rss_seeded_kib.map(mib))),
                if per_realm.is_empty() { "-".to_string() } else { spread(&per_realm, 0) },
                rss(f(&|p| p.rss_touched_kib.map(mib))),
                counts(&|p| p.keys_resident as f64),
                caps.keys(),
                counts(&|p| p.keys_resident_touched as f64),
                counts(&|p| p.tenant_graphs_touched as f64),
                counts(&|p| p.realm_graphs_max_touched as f64),
                ps[0].graphs_share + 1,
                counts(&|p| p.realms_past_share as f64),
                counts(&|p| p.realms_kept_past_share as f64),
                counts(&|p| p.graphs_opened as f64),
                counts(&|p| p.graphs_dropped as f64),
                counts(&|p| p.realm_shares_held as f64),
                counts(&|p| p.realms_with_graphs as f64),
                counts(&|p| p.principals_tracked_touched as f64),
                caps.principals(),
                counts(&|p| p.realms_tracked_touched as f64),
                ps[0].realms_cap,
                counts(&|p| p.throttle_sources as f64),
                counts(&|p| p.throttle_principals as f64),
                counts(&|p| p.throttle_pairs as f64),
            );
        }
        // Where each cache turned over: the first point it held at its cap,
        // dropped something, or kept fewer than it was asked to.
        let first = |pressed: &dyn Fn(&Point) -> bool| {
            opts.realms
                .iter()
                .copied()
                .find(|n| got.get(&(caps.name(), *n)).is_some_and(|ps| ps.iter().any(pressed)))
        };
        match first(&|p| p.keys_resident >= p.keys_cap) {
            Some(n) => println!("# the key ring reached its cap of {} keys at {n} realms", caps.keys()),
            None => println!("# the key ring stayed under its cap of {} keys at every point", caps.keys()),
        }
        match first(&|p| p.graphs_dropped > 0) {
            Some(n) => println!("# the resolver first dropped a graph at {n} realms"),
            None => println!("# the resolver dropped no graph at any point"),
        }
        // Fewer than its cap can be kept: the cap is divided among the
        // limiter's shards, and a shard full of the principals that hash to
        // it forgets one while others are empty.
        match first(&|p| p.principals_tracked_touched < p.realms as usize) {
            Some(n) => println!(
                "# the statement limiter first kept fewer principals than there were realms at {n} realms, under a \
                 cap of {}",
                caps.principals()
            ),
            None => println!("# the statement limiter kept every realm's principal at every point"),
        }
        let quoted: Vec<&Point> = opts
            .realms
            .iter()
            .filter_map(|n| got.get(&(caps.name(), *n)))
            .flat_map(|ps| ps.iter())
            .collect();
        println!("{}", realm_tallies_note(&quoted, caps.principals()));
        let pairs = got
            .iter()
            .filter(|((c, _), _)| *c == caps.name())
            .flat_map(|(_, ps)| ps.iter().map(|p| p.throttle_pairs))
            .max()
            .unwrap_or(0);
        println!(
            "# the LOGON throttle held at most {pairs} principals at a source, under its cap of {}",
            engram_authz::ThrottleConfig::default().capacity
        );
    }
    let _ = std::io::stdout().flush();
    Ok(refused)
}

/// The sweep's note on the statement limiter's realm tallies, over the
/// points quoted under one caps, in the sweep's order of realm counts: the
/// first realm count at which it kept tallies for fewer realms than were
/// served, or that it kept every one. The realm table's slots are never
/// given back, so past them its overflow map turns over under a cap of
/// `cap`.
///
/// A realm's limits apply only while two realms or more are served
/// (`engram_authz::RealmsServed::divided`), and the limiter keeps a realm's
/// tally only for them: at one realm it keeps none, by design, so a
/// one-realm point says nothing about the table and is not read as one that
/// kept too few (ledger L-1646).
fn realm_tallies_note(points: &[&Point], cap: usize) -> String {
    let tallied: Vec<&&Point> = points.iter().filter(|p| p.realms >= 2).collect();
    match tallied.iter().find(|p| p.realms_tracked_touched < p.realms as usize) {
        Some(p) => format!(
            "# the statement limiter first kept tallies for fewer realms than were served at {} realms, its \
             overflow past the table's slots turning over under a cap of {cap}",
            p.realms
        ),
        None if tallied.is_empty() => "# the statement limiter keeps no realm's tally at one realm: a realm's limits \
                                       apply from two realms served"
            .to_string(),
        None => "# the statement limiter kept every realm's tally at every point of two realms or more (at one it \
                 keeps none: a realm's limits apply from two realms served)"
            .to_string(),
    }
}

// ─── The quiet tenant ───────────────────────────────────────────────────────

/// What the quiet tenant's statements did in one round.
#[derive(Debug, Clone, Default)]
pub struct Quiet {
    /// Each completed statement's latency, µs, sorted.
    pub latencies_us: Vec<u64>,
    /// Statements that failed; a client stops at its first.
    pub errors: u64,
    /// The first failure's words.
    pub first_error: Option<String>,
    /// The timed window, seconds.
    pub elapsed: f64,
    /// Statements a client started late, behind its schedule.
    pub late: u64,
}

impl Quiet {
    /// Statements completed.
    pub fn ops(&self) -> u64 {
        self.latencies_us.len() as u64
    }

    /// The round's tail.
    pub fn tail(&self) -> Tail {
        Tail::of(&self.latencies_us)
    }
}

/// Run `shape` from `clients` connections to `target`, offering `rate`
/// statements a second between them for `secs` — every connection made and
/// logged on before the clock starts — and record each statement's latency
/// (see the module docs). A connection that cannot be made refuses the
/// round, with nothing timed.
pub fn quiet(target: &Target, shape: &Shape, clients: usize, rate: f64, secs: f64, round_no: usize, space: u64) -> Result<Quiet, String> {
    let clients = clients.max(1);
    let mut conns = Vec::with_capacity(clients);
    for cid in 0..clients {
        conns.push(target.connect(cid).map_err(|e| format!("quiet client {cid} could not connect and log on: {e}"))?);
    }
    paced(conns, shape, rate, secs, round_no, space).map(|(q, _)| q)
}

/// [`quiet`] on connections already made and logged on, one client each,
/// handing them back for another round.
pub fn paced(conns: Vec<Client>, shape: &Shape, rate: f64, secs: f64, round_no: usize, space: u64) -> Result<(Quiet, Vec<Client>), String> {
    let (q, back) = rotating(conns.into_iter().map(|c| vec![c]).collect(), shape, rate, secs, round_no, space)?;
    Ok((q, back.into_iter().flatten().collect()))
}

/// [`paced`] with each client holding sessions of its own — `conns[c]` are
/// client `c`'s, at least one — and sending its statements to each in turn:
/// a client's statements then reach as many graphs as it holds sessions, at
/// the rate one client offers. The sessions are handed back as they were
/// given.
pub fn rotating(
    conns: Vec<Vec<Client>>,
    shape: &Shape,
    rate: f64,
    secs: f64,
    round_no: usize,
    space: u64,
) -> Result<(Quiet, Vec<Vec<Client>>), String> {
    if conns.iter().any(Vec::is_empty) {
        return Err("a paced client holds at least one session".into());
    }
    let clients = conns.len().max(1);
    // Each client's statements are `clients / rate` apart, the clients
    // staggered across that interval.
    let interval = Duration::from_secs_f64(clients as f64 / rate.max(1e-3));
    let window = Duration::from_secs_f64(secs);
    let t0 = Instant::now() + Duration::from_millis(20);
    let shape = *shape;
    let hs: Vec<_> = conns
        .into_iter()
        .enumerate()
        .map(|(cid, mut sessions)| {
            std::thread::spawn(move || -> (Quiet, Vec<Client>) {
                let mut out = Quiet::default();
                let mut due = t0 + interval.mul_f64(cid as f64 / clients as f64);
                let end = t0 + window;
                let mut seq = (cid as u64) << 24;
                // When this client last came back from a sleep of its own.
                let mut woke = Instant::now();
                // The session its next statement goes to.
                let mut turn = 0usize;
                while due < end {
                    let now = Instant::now();
                    let late = now > due;
                    if !late {
                        std::thread::sleep(due - now);
                        woke = Instant::now();
                    }
                    let from = charged_from(due, woke, late);
                    seq += 1;
                    let q = floor::render(shape.template, seq, space, cid, round_no);
                    let at = turn % sessions.len();
                    let c = &mut sessions[at];
                    turn += 1;
                    match c.run(&q) {
                        Ok(_) => out.latencies_us.push(from.elapsed().as_micros() as u64),
                        Err(e) => {
                            out.errors += 1;
                            out.first_error = Some(e.to_string());
                            break;
                        }
                    }
                    if late {
                        out.late += 1;
                    }
                    due += interval;
                }
                (out, sessions)
            })
        })
        .collect();
    let mut total = Quiet::default();
    let mut back = Vec::with_capacity(clients);
    for h in hs {
        let (r, sessions) = h.join().map_err(|_| "a quiet client panicked".to_string())?;
        back.push(sessions);
        total.latencies_us.extend(r.latencies_us);
        total.errors += r.errors;
        total.late += r.late;
        if total.first_error.is_none() {
            total.first_error = r.first_error;
        }
    }
    total.elapsed = t0.elapsed().as_secs_f64().max(0.0);
    total.latencies_us.sort_unstable();
    Ok((total, back))
}

/// When a quiet statement due at `due` is charged from. On time, from when
/// it was sent: when its client `woke` from its sleep, so the oversleep is
/// the client's. Late, from when it was due — its client was held by the
/// server's answer to the one before, and every statement a stall delayed is
/// charged for it (coordinated omission) — or from when the client last
/// woke, if that was later: statements that fell due while the client
/// overslept were delayed by the client, not the server.
fn charged_from(due: Instant, woke: Instant, late: bool) -> Instant {
    if late { due.max(woke) } else { woke }
}

// ─── The analytical neighbour ───────────────────────────────────────────────

/// The neighbour's statement: every two-hop path of its corpus, counted.
pub const ANALYTICAL: &str = "MATCH (a:Person)-[:KNOWS]->(b:Person)-[:KNOWS]->(c:Person) RETURN count(*) AS paths";

/// The server's trace counter that tells the share's arms apart.
pub const CAPPED: &str = "server.a parallel grant was capped at its realm's share";

/// Which arm a neighbour round runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighbourArm {
    /// The neighbour runs; the realm share of the parallel workers is on.
    ShareOn,
    /// The neighbour runs; there is no share.
    ShareOff,
    /// The quiet tenant alone, the neighbour idle.
    Alone,
}

impl NeighbourArm {
    /// What the report calls it.
    pub fn label(self) -> &'static str {
        match self {
            NeighbourArm::ShareOn => "share on",
            NeighbourArm::ShareOff => "share off",
            NeighbourArm::Alone => "alone",
        }
    }
}

/// How the neighbour measurement runs.
#[derive(Debug, Clone)]
pub struct NeighbourOptions {
    /// The quiet tenant's connections.
    pub clients: usize,
    /// The statements a second they offer between them.
    pub rate: f64,
    /// Each round's timed window, seconds.
    pub secs: f64,
    /// Rounds, the arms interleaved in each.
    pub rounds: usize,
    /// Persons in the neighbour's corpus.
    pub people: u64,
    /// Persons in the quiet tenant's graph.
    pub quiet_people: u64,
    /// The neighbour's connections, each running [`ANALYTICAL`] over and
    /// over: one or more, and none is refused ([`neighbour_round`]).
    pub neighbours: usize,
    /// The quiet tenant's shapes, by `floor` name.
    pub shapes: Vec<String>,
    /// Both servers' engine workers ([`ServerSpec::workers`]); `None` keeps
    /// the default. A realm's share of them binds only on a neighbour of more
    /// connections than it ([`Server::worker_share`]).
    pub workers: Option<usize>,
}

/// Where the server's trace lines go while a round reads them.
#[derive(Default)]
struct Capture(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Capture {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        if line.starts_with("[trace-counters]") {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
        }
    }
}

impl Capture {
    /// Statements traced, and the sum of `counter` over their traces.
    fn read(&self, counter: &str) -> (u64, u64) {
        let lines = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut traced = 0u64;
        let mut sum = 0u64;
        for line in lines.iter() {
            let rest = line.trim_start_matches("[trace-counters]").trim_start();
            if rest.starts_with("conn ") {
                traced += 1;
                continue;
            }
            if let Some((n, name)) = rest.split_once(char::is_whitespace) {
                if name.trim() == counter {
                    sum += n.parse::<u64>().unwrap_or(0);
                }
            }
        }
        (traced, sum)
    }
}

/// Run `f` with the server's log lines going to a fresh capture.
fn captured<T>(f: impl FnOnce() -> T) -> (T, Arc<Capture>) {
    let capture = Arc::new(Capture::default());
    let before = engram_observe::log::set_sink(Some(Arc::clone(&capture) as Arc<dyn engram_observe::log::LogSink>));
    let out = f();
    engram_observe::log::set_sink(before);
    (out, capture)
}

/// One traced statement of the neighbour's, on one server.
#[derive(Debug, Clone, PartialEq)]
pub struct Probe {
    /// Its grants capped at its realm's share.
    pub capped: u64,
    /// Statements whose trace was read: one, or the marker was ignored.
    pub traced: u64,
    /// What it answered.
    pub answer: Vec<Value>,
}

/// Run [`ANALYTICAL`] once as realm 1's tenant on `server`, traced.
pub fn share_probe(server: &Server) -> Result<Probe, String> {
    let mut c = server.target(1).connect(0).map_err(|e| format!("the probe: {e}"))?;
    let (rows, capture) = captured(|| c.query(&format!("{} {ANALYTICAL}", engram_bolt::TRACE_MARKER)));
    let answer = rows.map_err(|e| format!("the probe ({ANALYTICAL}): {e}"))?;
    let (traced, capped) = capture.read(CAPPED);
    Ok(Probe { capped, traced, answer })
}

/// Whether two probes come out as their arms say: the share-on server's
/// statement was traced and some grant of it capped, the share-off server's
/// traced and none capped, and both answered alike. `None` — they do;
/// otherwise why not.
pub fn refuted_probe(on: &Probe, off: &Probe) -> Option<String> {
    if on.traced != 1 || off.traced != 1 {
        return Some(format!(
            "the probe's statement was traced {} time(s) on the share-on server and {} on the share-off one, where \
             each must be once: a statement not traced says nothing about the share",
            on.traced, off.traced
        ));
    }
    if on.capped == 0 {
        return Some("no grant of the neighbour's statement was capped at its realm's share on the share-on server".into());
    }
    if off.capped > 0 {
        return Some(format!(
            "{} grant(s) of the neighbour's statement were capped at its realm's share on the server with no share",
            off.capped
        ));
    }
    if on.answer != off.answer {
        return Some(format!("the two servers answered {:?} and {:?}", on.answer, off.answer));
    }
    None
}

/// What one neighbour round did, and what it proved about its arm.
#[derive(Debug, Clone, Default)]
pub struct NeighbourRound {
    /// The quiet tenant's statements.
    pub quiet: Quiet,
    /// The neighbour's statements completed, the last one after the window.
    pub neighbour_done: u64,
    /// The neighbour's failures.
    pub neighbour_errors: u64,
    /// The first of them.
    pub neighbour_error: Option<String>,
    /// Each neighbour statement's wall, ms.
    pub neighbour_ms: Vec<f64>,
    /// Neighbour statements whose trace was read.
    pub traced: u64,
    /// Their grants capped at their realm's share.
    pub capped: u64,
    /// `TURNS_HELD_AT_A_REALMS_SHARE` across the round.
    pub turns_held: u64,
    /// The neighbour's connections in the round.
    pub neighbours: usize,
    /// The realm's share of the engine workers on the server the round ran
    /// on ([`Server::worker_share`]); `None` where it has none.
    pub worker_share: Option<usize>,
}

/// How long the neighbour runs before the quiet tenant's window opens.
const NEIGHBOUR_LEAD: Duration = Duration::from_millis(300);

/// Refuse a neighbour of no connections: the round without one is the
/// `Alone` arm. Any number more is measured. Overlapping neighbour
/// statements on the server with no share are counted as short of the slots
/// their realm's own statements hold, never as capped at its share (L-1066),
/// so the counter that tells the arms apart still tells them apart; before
/// the server counted the two apart, a neighbour ran on one connection.
fn one_neighbour(neighbours: usize) -> Result<(), String> {
    if neighbours >= 1 {
        return Ok(());
    }
    Err("a neighbour of no connections is refused: the round without one is the `alone` arm, and nothing was timed"
        .into())
}

/// Run one round of `arm` on `server`: the neighbour (unless `Alone`) running
/// [`ANALYTICAL`], traced, on each of its connections, and the quiet tenant
/// offering `shape` beside it. A neighbour of no connections is refused by
/// name ([`NeighbourOptions::neighbours`]).
pub fn neighbour_round(
    server: &Server,
    arm: NeighbourArm,
    shape: &Shape,
    opts: &NeighbourOptions,
    round_no: usize,
) -> Result<NeighbourRound, String> {
    one_neighbour(opts.neighbours)?;
    let held0 = engram_server::counters::TURNS_HELD_AT_A_REALMS_SHARE.load(Ordering::Relaxed);
    let neighbours = if arm == NeighbourArm::Alone { 0 } else { opts.neighbours };
    let mut conns = Vec::with_capacity(neighbours);
    for n in 0..neighbours {
        conns.push(server.target(1).connect(n).map_err(|e| format!("neighbour {n} could not connect: {e}"))?);
    }
    let marked = format!("{} {ANALYTICAL}", engram_bolt::TRACE_MARKER);
    let (out, capture) = captured(|| -> Result<NeighbourRound, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let hs: Vec<_> = conns
            .into_iter()
            .map(|mut c| {
                let (stop, marked) = (Arc::clone(&stop), marked.clone());
                std::thread::spawn(move || -> (Vec<f64>, u64, Option<String>) {
                    let (mut ms, mut errors, mut first) = (Vec::new(), 0u64, None);
                    while !stop.load(Ordering::Relaxed) {
                        let t = Instant::now();
                        match c.run(&marked) {
                            Ok(_) => ms.push(t.elapsed().as_secs_f64() * 1e3),
                            Err(e) => {
                                errors += 1;
                                first = Some(e.to_string());
                                break;
                            }
                        }
                    }
                    (ms, errors, first)
                })
            })
            .collect();
        if !hs.is_empty() {
            std::thread::sleep(NEIGHBOUR_LEAD);
        }
        let quiet = quiet(&server.target(2), shape, opts.clients, opts.rate, opts.secs, round_no, opts.quiet_people);
        stop.store(true, Ordering::Relaxed);
        let mut r = NeighbourRound::default();
        for h in hs {
            let (ms, errors, first) = h.join().map_err(|_| "a neighbour panicked".to_string())?;
            r.neighbour_done += ms.len() as u64;
            r.neighbour_ms.extend(ms);
            r.neighbour_errors += errors;
            if r.neighbour_error.is_none() {
                r.neighbour_error = first;
            }
        }
        r.quiet = quiet?;
        Ok(r)
    });
    let mut r = out?;
    (r.traced, r.capped) = capture.read(CAPPED);
    r.turns_held = engram_server::counters::TURNS_HELD_AT_A_REALMS_SHARE.load(Ordering::Relaxed) - held0;
    r.neighbours = neighbours;
    r.worker_share = server.worker_share();
    Ok(r)
}

/// What one round must show for `arm` to be the arm it is quoted for.
/// `None` — it is; otherwise why not.
pub fn refuted_neighbour(arm: NeighbourArm, r: &NeighbourRound) -> Option<String> {
    if r.quiet.errors > 0 {
        return Some(format!(
            "{} quiet statement(s) failed: {}",
            r.quiet.errors,
            r.quiet.first_error.as_deref().unwrap_or("")
        ));
    }
    if r.quiet.ops() == 0 {
        return Some("no quiet statement completed".into());
    }
    if r.neighbour_errors > 0 {
        return Some(format!(
            "{} neighbour statement(s) failed: {}",
            r.neighbour_errors,
            r.neighbour_error.as_deref().unwrap_or("")
        ));
    }
    match arm {
        NeighbourArm::Alone => {
            if r.neighbour_done > 0 || r.traced > 0 {
                return Some(format!(
                    "the neighbour ran {} statement(s) in the round it is idle for",
                    r.neighbour_done.max(r.traced)
                ));
            }
        }
        NeighbourArm::ShareOn | NeighbourArm::ShareOff => {
            if r.neighbour_done == 0 {
                return Some("the neighbour completed no statement".into());
            }
            // A zero is a count only when every statement was traced.
            if r.traced != r.neighbour_done {
                return Some(format!(
                    "{} of the neighbour's {} statement(s) were traced: the ones that were not say nothing about \
                     the share",
                    r.traced, r.neighbour_done
                ));
            }
            if arm == NeighbourArm::ShareOn && r.capped == 0 {
                return Some(format!(
                    "no grant of the neighbour's {} statement(s) was capped at its realm's share: the share did not bind",
                    r.neighbour_done
                ));
            }
            if arm == NeighbourArm::ShareOff && r.capped > 0 {
                return Some(format!(
                    "{} grant(s) of the neighbour's were capped at its realm's share on a server with no share",
                    r.capped
                ));
            }
            // The worker share's identity in its on direction: a neighbour
            // on more connections than its realm's share of the engine
            // workers has a turn held at it. One within its share is never
            // held, so for it the count is reported, not required.
            if arm == NeighbourArm::ShareOn {
                if let Some(share) = r.worker_share.filter(|s| r.neighbours > *s) {
                    if r.turns_held == 0 {
                        return Some(format!(
                            "the neighbour ran on {} connections, more than its realm's share of {share} engine \
                             workers, and no turn was held at the share: the worker share did not bind",
                            r.neighbours
                        ));
                    }
                }
            }
            // And in its off direction: no turn is held at a realm's share on
            // a server with none.
            if arm == NeighbourArm::ShareOff && r.turns_held > 0 {
                return Some(format!(
                    "{} turn(s) were held at a realm's share of the engine workers on a server with no share",
                    r.turns_held
                ));
            }
        }
    }
    None
}

/// The p50, p99, p99.9 and slowest of a set of rounds' tails, each as its
/// median with its range, µs.
fn tails_row(rounds: &[Quiet]) -> [String; 4] {
    let tails: Vec<Tail> = rounds.iter().map(Quiet::tail).collect();
    let col = |pick: fn(&Tail) -> u64| {
        let v: Vec<f64> = tails.iter().map(|t| pick(t) as f64).collect();
        let (m, lo, hi) = floor::median_range(&v);
        format!("{m:.0} ({lo:.0}–{hi:.0})")
    };
    [col(|t| t.p50), col(|t| t.p99), col(|t| t.p999), col(|t| t.max)]
}

/// Run the neighbour measurement and print its report. Returns how many
/// rounds were not quoted.
pub fn run_neighbour(opts: &NeighbourOptions) -> Result<usize, String> {
    one_neighbour(opts.neighbours)?;
    if opts.workers == Some(0) {
        return Err("a server of no engine workers is refused: it answers nothing, and nothing was timed".into());
    }
    if engram_server::available_cpus() < 2 {
        return Err("this host runs a statement on one thread: there is no parallel budget for a share to divide, \
                    and nothing was timed"
            .into());
    }
    let shapes: Vec<&'static Shape> = opts
        .shapes
        .iter()
        .map(|n| floor::shape(n).ok_or_else(|| format!("no shape `{n}`")))
        .collect::<Result<_, _>>()?;
    let on = Server::boot(ServerSpec {
        workers: opts.workers,
        ..ServerSpec::pair(50)
    })?;
    let off = Server::boot(ServerSpec {
        workers: opts.workers,
        ..ServerSpec::unshared()
    })?;
    for s in [&on, &off] {
        s.seed(1, opts.people)?;
        s.seed(2, opts.quiet_people)?;
    }
    println!(
        "# tenancy --neighbour: realm 1 runs `{ANALYTICAL}` over {} persons on {} connection(s); realm 2 offers {} \
         statements/s from {} client(s); {} round(s) of {} s, arms interleaved; parallel width {}; {} engine \
         workers, a realm's share {}; build={} engram={}",
        opts.people,
        opts.neighbours,
        opts.rate,
        opts.clients,
        opts.rounds,
        opts.secs,
        engram_server::available_cpus(),
        opts.workers.unwrap_or_else(engram_server::default_workers),
        on.worker_share().map_or_else(|| "none".to_string(), |n| n.to_string()),
        if cfg!(debug_assertions) { "debug" } else { "release" },
        engram::VERSION,
    );
    let p_on = share_probe(&on)?;
    let p_off = share_probe(&off)?;
    println!(
        "# probe: the neighbour's statement had {} grant(s) capped at its realm's share on the share-on server and \
         {} on the share-off one, traced {} and {} time(s), and answered {:?} and {:?}",
        p_on.capped, p_off.capped, p_on.traced, p_off.traced, p_on.answer, p_off.answer
    );
    if let Some(why) = refuted_probe(&p_on, &p_off) {
        return Err(format!("{why}: the run is refused, and nothing was timed"));
    }
    let arms = [NeighbourArm::ShareOn, NeighbourArm::ShareOff, NeighbourArm::Alone];
    let mut refused = 0usize;
    println!(
        "| shape | arm | rounds | quiet p50 µs | p99 µs | p99.9 µs | slowest µs | quiet late | neighbour statements \
         | neighbour ms each | capped grants | turns held at a realm's share |"
    );
    println!("|---|---|---:|---|---|---|---|---:|---:|---|---:|---:|");
    for shape in &shapes {
        let mut got: [Vec<NeighbourRound>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        for r in 0..opts.rounds {
            // The arm that goes first rotates round by round.
            for k in 0..arms.len() {
                let i = (k + r) % arms.len();
                let server = if arms[i] == NeighbourArm::ShareOff { &off } else { &on };
                let res = neighbour_round(server, arms[i], shape, opts, r * arms.len() + i)?;
                if let Some(why) = refuted_neighbour(arms[i], &res) {
                    refused += 1;
                    eprintln!("[tenancy] NOT QUOTED: {} {} round {r}: {why}", shape.name, arms[i].label());
                    continue;
                }
                got[i].push(res);
            }
        }
        for (i, arm) in arms.iter().enumerate() {
            let rounds = &got[i];
            if rounds.is_empty() {
                println!("| {} | {} | 0 | not quoted | | | | | | | | |", shape.name, arm.label());
                continue;
            }
            let quiets: Vec<Quiet> = rounds.iter().map(|r| r.quiet.clone()).collect();
            let [p50, p99, p999, max] = tails_row(&quiets);
            let each: Vec<f64> = rounds.iter().flat_map(|r| r.neighbour_ms.iter().copied()).collect();
            let each = if each.is_empty() {
                "-".to_string()
            } else {
                let (m, lo, hi) = floor::median_range(&each);
                format!("{m:.0} ({lo:.0}–{hi:.0})")
            };
            println!(
                "| {} | {} | {} | {p50} | {p99} | {p999} | {max} | {} | {} | {each} | {} | {} |",
                shape.name,
                arm.label(),
                rounds.len(),
                rounds.iter().map(|r| r.quiet.late).sum::<u64>(),
                rounds.iter().map(|r| r.neighbour_done).sum::<u64>(),
                rounds.iter().map(|r| r.capped).sum::<u64>(),
                rounds.iter().map(|r| r.turns_held).sum::<u64>(),
            );
        }
    }
    let _ = std::io::stdout().flush();
    Ok(refused)
}

// ─── A lone busy tenant ─────────────────────────────────────────────────────

/// Which share of the engine workers a lone-busy-tenant round runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareArm {
    /// The uniform share, the default: each tenant's realm on at most
    /// max(1, ⌊(W − 1)/(B − 1)⌋) of the W workers while B are served, its
    /// neighbours busy or idle.
    Uniform,
    /// The reserve-based share (`realm_worker_reserve`, ledger L-1367): a
    /// free worker kept for each tenant with nothing running, so a lone busy
    /// one runs on W − (B − 1).
    Reserve,
}

impl ShareArm {
    /// What the report calls it.
    pub fn label(self) -> &'static str {
        match self {
            ShareArm::Uniform => "uniform share",
            ShareArm::Reserve => "reserve",
        }
    }

    /// The engine workers a lone busy tenant may hold at once under this
    /// share, on `workers` workers with `tenants` tenants' realms served and
    /// every other one idle: the figure [`busy_allowance`] must find.
    pub fn lone_allowance(self, workers: usize, tenants: usize) -> usize {
        let others = tenants.saturating_sub(1).max(1);
        match self {
            ShareArm::Uniform => (workers.saturating_sub(1) / others).max(1),
            ShareArm::Reserve => workers.saturating_sub(others).max(1),
        }
    }
}

/// How the lone-busy-tenant measurement runs (`tenancy --busy`).
#[derive(Debug, Clone)]
pub struct BusyOptions {
    /// Tenants: realm 1 busy, every other realm idle. Three at least: with
    /// two the uniform share already leaves the busy one all workers but one,
    /// and the reserve the same.
    pub tenants: u32,
    /// Both servers' engine workers ([`ServerSpec::workers`]): at least the
    /// tenants, as the reserve weighs the realms only while they are no more
    /// than the workers.
    pub workers: usize,
    /// The busy tenant's connections, each running [`ANALYTICAL`] over and
    /// over; `0` is as many as the workers. `tenancy --busy-connections`.
    pub busy: usize,
    /// Each round's timed window, seconds.
    pub secs: f64,
    /// Rounds, the arms interleaved in each.
    pub rounds: usize,
    /// Persons in the busy tenant's corpus.
    pub people: u64,
}

/// A statement that holds its worker until its client goes away: 2.7 × 10¹⁰
/// rows of a product of three lists, none of which satisfies its filter.
const HOLDS_ITS_WORKER: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                                WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// How long the probe's `RETURN 1` is given to be answered when a worker it
/// may take is free: long past what it takes on a free worker, and much
/// shorter than any statement it could be waiting behind.
const PROBE_ANSWER: Duration = Duration::from_secs(2);

/// How long a statement that holds its worker is given to begin before the
/// next probe.
const PROBE_LEAD: Duration = Duration::from_millis(300);

/// A session of realm `realm`'s, and the address its socket has at the
/// server: what [`Server::close_from`] ends it by while its statement runs.
fn closable(server: &Server, realm: u32) -> Result<(Client, SocketAddr), String> {
    let sock = std::net::TcpStream::connect(server.addr()).map_err(|e| format!("realm {realm} connects: {e}"))?;
    let from = sock.local_addr().map_err(|e| format!("realm {realm}'s socket: {e}"))?;
    let c = server
        .target(realm)
        .connect_over(sock, 0)
        .map_err(|e| format!("realm {realm} logs on: {e}"))?;
    Ok((c, from))
}

/// Sessions each running one statement on a thread of its own. Dropped,
/// each is closed from the server's side, as when its client goes, which
/// stops its statement and ends the read its thread waits in, and every
/// thread is joined. A socket shut on this side does not end a read waiting
/// on it on every platform, and the server stops a statement once its
/// connection has ended.
struct Running<'s> {
    server: &'s Server,
    sessions: Vec<(SocketAddr, std::thread::JoinHandle<()>, std::sync::mpsc::Receiver<bool>)>,
}

impl<'s> Running<'s> {
    fn on(server: &'s Server) -> Running<'s> {
        Running {
            server,
            sessions: Vec::new(),
        }
    }

    /// A session of realm `realm`'s, made and logged on here, sends `q`; its
    /// answer comes on the receiver the last entry holds: whether it ran.
    fn start(&mut self, realm: u32, q: &'static str) -> Result<(), String> {
        let (mut c, from) = closable(self.server, realm)?;
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            let _ = tx.send(c.run(q).is_ok());
        });
        self.sessions.push((from, t, rx));
        Ok(())
    }

    /// Whether every statement is still running: none has answered.
    fn all_running(&self) -> bool {
        self.sessions
            .iter()
            .all(|(_, _, rx)| matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)))
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        for (from, _, _) in &self.sessions {
            self.server.close_from(*from);
        }
        for (_, t, _) in self.sessions.drain(..) {
            let _ = t.join();
        }
    }
}

/// The engine workers realm `realm`'s sessions may hold at once on `server`,
/// as its dispatch admits them, up to `most`: an exact count, read by what
/// the dispatch does. The realm's sessions start, one at a time, a statement
/// that holds its worker until its client goes, and before each the realm's
/// next statement, a `RETURN 1` on a session of its own, is asked for:
/// answered, a worker was free that the realm may take beside those it
/// holds; not answered within two seconds, the realm is at its allowance,
/// which is the count it holds. Every session it opened is closed from the
/// server's side before it returns, and with them their statements.
pub fn busy_allowance(server: &Server, realm: u32, most: usize) -> Result<usize, String> {
    let mut held = Running::on(server);
    for n in 0..most {
        if !held.all_running() {
            return Err(format!(
                "a statement that holds its worker ended with {n} of realm {realm}'s held: the count is not the \
                 dispatch's"
            ));
        }
        // The probe joins the held sessions: one not answered waits behind
        // them, so it is closed with them, before any thread is joined.
        held.start(realm, "RETURN 1")?;
        let answered = held.sessions.last().map(|(_, _, rx)| rx.recv_timeout(PROBE_ANSWER));
        match answered {
            Some(Ok(true)) => {}
            Some(Ok(false)) => return Err(format!("realm {realm}'s RETURN 1 beside {n} held statement(s) failed")),
            _ => return Ok(n),
        }
        if let Some((from, t, _)) = held.sessions.pop() {
            server.close_from(from);
            let _ = t.join();
        }
        held.start(realm, HOLDS_ITS_WORKER)?;
        std::thread::sleep(PROBE_LEAD);
    }
    Ok(most)
}

/// What one lone-busy-tenant round did, and what it proved about its arm.
#[derive(Debug, Clone, Default)]
pub struct BusyRound {
    /// The busy tenant's statements completed in the window.
    pub statements: u64,
    /// Its failures; a connection stops at its first.
    pub errors: u64,
    /// The first of them.
    pub first_error: Option<String>,
    /// The timed window, seconds.
    pub elapsed: f64,
    /// Each busy statement's round trip, ms.
    pub statement_ms: Vec<f64>,
    /// Each idle tenant's arrival: one `RETURN 1` sent mid-window on a
    /// session it logged on before the window, its round trip in ms; `None`
    /// where it failed.
    pub arrivals_ms: Vec<Option<f64>>,
    /// `TURNS_HELD_AT_A_REALMS_SHARE` across the round.
    pub held_at_share: u64,
    /// Turns handed past the dispatch's queue to the worker that served the
    /// session last, idle or parked, across the round.
    pub handed_past_the_queue: u64,
    /// The busy tenant's connections.
    pub busy: usize,
    /// The workers it may hold at once under the round's share.
    pub allowance: usize,
}

impl BusyRound {
    /// The busy tenant's statements a second.
    pub fn per_s(&self) -> f64 {
        if self.elapsed > 0.0 {
            self.statements as f64 / self.elapsed
        } else {
            0.0
        }
    }
}

/// The turns the process's servers handed past their dispatch's queue.
fn handed_past() -> u64 {
    engram_server::counters::TURNS_HANDED_TO_THEIR_WORKER.load(Ordering::Relaxed)
        + engram_server::counters::TURNS_HANDED_TO_THEIR_PARKED_WORKER.load(Ordering::Relaxed)
}

/// Run one round on `server` under `arm`: realm 1's tenant runs
/// [`ANALYTICAL`] on each of its connections for the window, every
/// connection made and logged on before the clock starts, and every other
/// tenant, idle, sends one `RETURN 1` halfway through it.
pub fn busy_round(server: &Server, arm: ShareArm, opts: &BusyOptions) -> Result<BusyRound, String> {
    let busy = if opts.busy == 0 { opts.workers } else { opts.busy };
    let mut conns = Vec::with_capacity(busy);
    for cid in 0..busy {
        conns.push(server.target(1).connect(cid).map_err(|e| format!("busy connection {cid}: {e}"))?);
    }
    let mut idle = Vec::new();
    for realm in 2..=opts.tenants {
        idle.push(server.target(realm).connect(0).map_err(|e| format!("idle realm {realm}: {e}"))?);
    }
    let held0 = engram_server::counters::TURNS_HELD_AT_A_REALMS_SHARE.load(Ordering::Relaxed);
    let handed0 = handed_past();
    let stop = Arc::new(AtomicBool::new(false));
    let t0 = Instant::now();
    let hs: Vec<_> = conns
        .into_iter()
        .map(|mut c| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || -> (Vec<f64>, u64, Option<String>) {
                let (mut ms, mut errors, mut first) = (Vec::new(), 0u64, None);
                while !stop.load(Ordering::Relaxed) {
                    let t = Instant::now();
                    match c.run(ANALYTICAL) {
                        Ok(_) => ms.push(t.elapsed().as_secs_f64() * 1e3),
                        Err(e) => {
                            errors += 1;
                            first = Some(e.to_string());
                            break;
                        }
                    }
                }
                (ms, errors, first)
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs_f64(opts.secs / 2.0));
    let arrivals_ms = idle
        .iter_mut()
        .map(|c| {
            let t = Instant::now();
            c.run("RETURN 1").ok().map(|_| t.elapsed().as_secs_f64() * 1e3)
        })
        .collect();
    let rest = Duration::from_secs_f64(opts.secs).saturating_sub(t0.elapsed());
    std::thread::sleep(rest);
    stop.store(true, Ordering::Relaxed);
    let mut r = BusyRound {
        arrivals_ms,
        busy,
        allowance: arm.lone_allowance(opts.workers, opts.tenants as usize),
        ..BusyRound::default()
    };
    for h in hs {
        let (ms, errors, first) = h.join().map_err(|_| "a busy client panicked".to_string())?;
        r.statements += ms.len() as u64;
        r.statement_ms.extend(ms);
        r.errors += errors;
        if r.first_error.is_none() {
            r.first_error = first;
        }
    }
    r.elapsed = t0.elapsed().as_secs_f64();
    r.held_at_share = engram_server::counters::TURNS_HELD_AT_A_REALMS_SHARE.load(Ordering::Relaxed) - held0;
    r.handed_past_the_queue = handed_past() - handed0;
    Ok(r)
}

/// What one round must show for `arm` to be the arm it is quoted for.
/// `None` — it is; otherwise why not. Under the reserve every turn is
/// admitted by the dispatch's queue, so a round that handed one past it ran
/// under the uniform share; under the uniform share a busy tenant of more
/// connections than its allowance has turns held at it.
pub fn refuted_busy(arm: ShareArm, r: &BusyRound) -> Option<String> {
    if r.errors > 0 {
        return Some(format!(
            "{} busy statement(s) failed: {}",
            r.errors,
            r.first_error.as_deref().unwrap_or("")
        ));
    }
    if r.statements == 0 {
        return Some("the busy tenant completed no statement".into());
    }
    if r.arrivals_ms.iter().any(Option::is_none) {
        return Some("an idle tenant's RETURN 1 was not answered beside the busy one".into());
    }
    match arm {
        ShareArm::Reserve if r.handed_past_the_queue > 0 => Some(format!(
            "{} turn(s) were handed past the dispatch's queue, which under the reserve admits every turn",
            r.handed_past_the_queue
        )),
        ShareArm::Uniform if r.busy > r.allowance && r.held_at_share == 0 => Some(format!(
            "the busy tenant ran on {} connections, more than its share of {}, and no turn was held at it",
            r.busy, r.allowance
        )),
        _ => None,
    }
}

/// Run the lone-busy-tenant measurement and print its report: the busy
/// tenant's throughput under the uniform share and under the reserve, each
/// arm's allowance found by [`busy_allowance`] before anything is timed and
/// required to be the one its share gives. Returns how many rounds were not
/// quoted.
pub fn run_busy(opts: &BusyOptions) -> Result<usize, String> {
    if opts.tenants < 3 {
        return Err("a lone busy tenant's gain needs three tenants at least, the others idle: with two, both shares \
                    leave it every worker but one, and nothing was timed"
            .into());
    }
    if opts.workers < opts.tenants as usize || opts.workers < 2 {
        return Err(format!(
            "{} workers for {} tenants: the reserve weighs the realms only while they are no more than the workers, \
             and nothing was timed",
            opts.workers, opts.tenants
        ));
    }
    let spec = ServerSpec {
        workers: Some(opts.workers),
        ..ServerSpec::tenants(opts.tenants)
    };
    let uniform = Server::boot(spec)?;
    let reserve = Server::boot(ServerSpec {
        worker_reserve: Some(opts.tenants as usize),
        ..spec
    })?;
    for s in [&uniform, &reserve] {
        s.seed(1, opts.people)?;
        for realm in 2..=opts.tenants {
            s.seed(realm, 2)?;
        }
    }
    let busy = if opts.busy == 0 { opts.workers } else { opts.busy };
    println!(
        "# tenancy --busy: realm 1 of {} tenants runs `{ANALYTICAL}` over {} persons on {busy} connection(s), the \
         others idle; {} engine workers; {} round(s) of {} s, arms interleaved; build={} engram={}",
        opts.tenants,
        opts.people,
        opts.workers,
        opts.rounds,
        opts.secs,
        if cfg!(debug_assertions) { "debug" } else { "release" },
        engram::VERSION,
    );
    let arms = [(ShareArm::Uniform, &uniform), (ShareArm::Reserve, &reserve)];
    for (arm, server) in arms {
        let want = arm.lone_allowance(opts.workers, opts.tenants as usize);
        // Twice: a statement of the first probe's still running after its
        // session closed would hold a worker of the second's, and of the
        // rounds after it.
        let found = busy_allowance(server, 1, opts.workers)?;
        let again = busy_allowance(server, 1, opts.workers)?;
        println!(
            "# probe, {}: the lone busy tenant held {found} of {} workers at once, and {again} again",
            arm.label(),
            opts.workers
        );
        if found != want || again != want {
            return Err(format!(
                "under the {} the lone busy tenant held {found} workers at once and then {again}, where its share \
                 gives it {want}: the run is refused, and nothing was timed",
                arm.label()
            ));
        }
    }
    println!(
        "| arm | rounds | busy statements/s | busy statement ms | idle arrival ms (slowest) | turns held at a realm's \
         share | turns handed past the queue |"
    );
    println!("|---|---:|---|---|---|---:|---:|");
    let mut got: [Vec<BusyRound>; 2] = [Vec::new(), Vec::new()];
    let mut refused = 0usize;
    for r in 0..opts.rounds {
        for k in 0..arms.len() {
            let i = (k + r) % arms.len();
            let (arm, server) = arms[i];
            let res = busy_round(server, arm, opts)?;
            if let Some(why) = refuted_busy(arm, &res) {
                refused += 1;
                eprintln!("[tenancy] NOT QUOTED: {} round {r}: {why}", arm.label());
                continue;
            }
            got[i].push(res);
        }
    }
    let spread = |v: &[f64], places: usize| {
        if v.is_empty() {
            return "-".to_string();
        }
        let (m, lo, hi) = floor::median_range(v);
        format!("{m:.places$} ({lo:.places$}–{hi:.places$})")
    };
    for (i, (arm, _)) in arms.iter().enumerate() {
        let rounds = &got[i];
        if rounds.is_empty() {
            println!("| {} | 0 | not quoted | | | | |", arm.label());
            continue;
        }
        let per_s: Vec<f64> = rounds.iter().map(BusyRound::per_s).collect();
        let each: Vec<f64> = rounds.iter().flat_map(|r| r.statement_ms.iter().copied()).collect();
        let arrival: Vec<f64> = rounds
            .iter()
            .map(|r| r.arrivals_ms.iter().flatten().copied().fold(0.0, f64::max))
            .collect();
        println!(
            "| {} | {} | {} | {} | {} | {} | {} |",
            arm.label(),
            rounds.len(),
            spread(&per_s, 1),
            spread(&each, 1),
            spread(&arrival, 1),
            rounds.iter().map(|r| r.held_at_share).sum::<u64>(),
            rounds.iter().map(|r| r.handed_past_the_queue).sum::<u64>(),
        );
    }
    let _ = std::io::stdout().flush();
    Ok(refused)
}

// ─── The write storm ────────────────────────────────────────────────────────

/// The storm's write: one node, its own transaction.
pub const STORM: &str = "CREATE (:Storm {id: $id})";

/// The words a refusal at a realm's statements limit carries.
pub const REALM_LIMIT_REFUSAL: &str = "the realm statements limit for this realm is reached";

/// Which arm a storm round runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StormArm {
    /// Every rate limit raised past what the storm reaches.
    LimitsOff,
    /// The per-realm statements limit at the run's `limit`.
    LimitsOn,
}

impl StormArm {
    /// What the report calls it.
    pub fn label(self) -> &'static str {
        match self {
            StormArm::LimitsOff => "limits off",
            StormArm::LimitsOn => "limits on",
        }
    }
}

/// How the storm measurement runs.
#[derive(Debug, Clone)]
pub struct StormOptions {
    /// The quiet tenant's connections.
    pub clients: usize,
    /// The statements a second they offer between them; below `limit`, so
    /// the quiet tenant is never refused at its own realm's
    /// ([`quiet_rate_under`]).
    pub rate: f64,
    /// Each round's timed window, seconds.
    pub secs: f64,
    /// Rounds, the arms interleaved in each.
    pub rounds: usize,
    /// The storm's rates, commits a second offered; `0` is as fast as its
    /// connections go ([`rates_around`]).
    pub rates: Vec<u64>,
    /// The per-realm statements limit of the limits-on arm, a second
    /// ([`Calibration::limit`]).
    pub limit: u64,
    /// The storm's connections.
    pub storm_clients: usize,
    /// Persons in the quiet tenant's graph.
    pub quiet_people: u64,
}

/// What one storm round did, and what it proved about its arm.
#[derive(Debug, Clone, Default)]
pub struct StormRound {
    /// The quiet tenant's reads.
    pub quiet: Quiet,
    /// The storm's commits.
    pub commits: u64,
    /// Its statements refused at its realm's statements limit.
    pub refused: u64,
    /// Its other failures.
    pub errors: u64,
    /// The first of them.
    pub error: Option<String>,
    /// How long the storm ran, seconds.
    pub storm_secs: f64,
    /// Write-ahead-log fsyncs across the round.
    pub fsyncs: u64,
    /// `TURNS_HELD_AT_A_REALMS_SHARE` across the round.
    pub turns_held: u64,
}

impl StormRound {
    /// The storm's commits a second.
    pub fn commit_rate(&self) -> f64 {
        if self.storm_secs > 0.0 { self.commits as f64 / self.storm_secs } else { 0.0 }
    }

    /// Its refusals a second.
    pub fn refusal_rate(&self) -> f64 {
        if self.storm_secs > 0.0 { self.refused as f64 / self.storm_secs } else { 0.0 }
    }
}

/// How long the storm runs before the quiet tenant's window opens.
const STORM_LEAD: Duration = Duration::from_millis(200);

/// What one unpaced storm round committed on a server with no limit: what
/// this host's disk lets the storm reach, and the limit a run sets from it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Calibration {
    /// Its commits a second.
    pub commit_rate: f64,
    /// Its write-ahead log's fsyncs a second.
    pub fsync_rate: f64,
}

impl Calibration {
    /// The limit a calibrated run sets: a quarter of what the storm
    /// committed unpaced, so that both the storm at twice the limit and the
    /// storm unpaced pass the limit and its burst within a round
    /// ([`run_storm`] refuses a run where they could not).
    pub fn limit(&self) -> u64 {
        ((self.commit_rate / 4.0) as u64).max(1)
    }
}

/// The rates a run offers around `limit`: half of it, the limit itself,
/// twice it, and as fast as the storm goes.
pub fn rates_around(limit: u64) -> Vec<u64> {
    vec![(limit / 2).max(1), limit, limit.saturating_mul(2), 0]
}

/// The quiet tenant's rate under `limit`, which it is held to in its own
/// realm as the storm is in its: a quarter of it.
pub fn quiet_rate_under(limit: u64) -> f64 {
    (limit as f64 / 4.0).max(1.0)
}

/// Run one unpaced storm round on a server with no limit, the quiet tenant
/// reading beside it at a token rate, and read what it committed. Nothing
/// of it is quoted.
pub fn calibrate_storm(opts: &StormOptions) -> Result<Calibration, String> {
    let server = Server::boot(ServerSpec::storm(None))?;
    server.seed(2, opts.quiet_people)?;
    let token = StormOptions {
        rate: 20.0,
        ..opts.clone()
    };
    let r = storm_round(&server, 0, &token, 0)?;
    if let Some(why) = refuted_storm(StormArm::LimitsOff, &r, 0, u64::MAX) {
        return Err(format!("the calibration round: {why}"));
    }
    Ok(Calibration {
        commit_rate: r.commit_rate(),
        fsync_rate: r.fsyncs as f64 / r.storm_secs.max(1e-9),
    })
}

/// Ids disjoint per round and storm client, so no two writes collide.
fn storm_id(round_no: usize, client: usize, seq: u64) -> i64 {
    (((round_no as u64) << 48) | ((client as u64) << 36) | seq) as i64
}

/// Run one storm round on `server` at `rate` commits a second (`0`: as fast
/// as the storm's connections go), the quiet tenant reading beside it.
pub fn storm_round(server: &Server, rate: u64, opts: &StormOptions, round_no: usize) -> Result<StormRound, String> {
    let shape = floor::shape("point-read").ok_or("the floor's point read")?;
    let clients = opts.storm_clients.max(1);
    let mut conns = Vec::with_capacity(clients);
    for n in 0..clients {
        conns.push(server.target(1).connect(n).map_err(|e| format!("storm client {n} could not connect: {e}"))?);
    }
    let held0 = engram_server::counters::TURNS_HELD_AT_A_REALMS_SHARE.load(Ordering::Relaxed);
    let fsyncs0 = engram_store::FSYNCS.load(Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    let interval = (rate > 0).then(|| Duration::from_secs_f64(clients as f64 / rate as f64));
    let t0 = Instant::now();
    let hs: Vec<_> = conns
        .into_iter()
        .enumerate()
        .map(|(cid, mut c)| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || -> StormRound {
                let mut out = StormRound::default();
                let mut due = t0 + interval.map_or(Duration::ZERO, |i| i.mul_f64(cid as f64 / clients as f64));
                let mut seq = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    if let Some(i) = interval {
                        let now = Instant::now();
                        if now < due {
                            std::thread::sleep(due - now);
                        } else if now - due > Duration::from_secs(1) {
                            // A storm a second behind its schedule is going
                            // as fast as it can; it does not burst to catch up.
                            due = now;
                        }
                        due += i;
                    }
                    seq += 1;
                    let params: BTreeMap<String, Value> =
                        [("id".to_string(), Value::Int(storm_id(round_no, cid, seq)))].into_iter().collect();
                    match c.query_with(STORM, params) {
                        Ok(_) => out.commits += 1,
                        Err(e) if e.to_string().contains(REALM_LIMIT_REFUSAL) => out.refused += 1,
                        Err(e) => {
                            out.errors += 1;
                            out.error = Some(e.to_string());
                            break;
                        }
                    }
                }
                out
            })
        })
        .collect();
    std::thread::sleep(STORM_LEAD);
    let quiet = quiet(&server.target(2), shape, opts.clients, opts.rate, opts.secs, round_no, opts.quiet_people);
    stop.store(true, Ordering::Relaxed);
    let mut r = StormRound::default();
    for h in hs {
        let s = h.join().map_err(|_| "a storm client panicked".to_string())?;
        r.commits += s.commits;
        r.refused += s.refused;
        r.errors += s.errors;
        if r.error.is_none() {
            r.error = s.error;
        }
    }
    r.storm_secs = t0.elapsed().as_secs_f64();
    r.fsyncs = engram_store::FSYNCS.load(Ordering::Relaxed) - fsyncs0;
    r.turns_held = engram_server::counters::TURNS_HELD_AT_A_REALMS_SHARE.load(Ordering::Relaxed) - held0;
    r.quiet = quiet?;
    Ok(r)
}

/// What one storm round at an offered `rate` must show for `arm`, whose
/// limit is `limit` a second, to be the arm it is quoted for. `None` — it
/// is; otherwise why not.
pub fn refuted_storm(arm: StormArm, r: &StormRound, rate: u64, limit: u64) -> Option<String> {
    if r.quiet.errors > 0 {
        return Some(format!(
            "{} quiet statement(s) failed: {}",
            r.quiet.errors,
            r.quiet.first_error.as_deref().unwrap_or("")
        ));
    }
    if r.quiet.ops() == 0 {
        return Some("no quiet statement completed".into());
    }
    if r.errors > 0 {
        return Some(format!("{} storm statement(s) failed: {}", r.errors, r.error.as_deref().unwrap_or("")));
    }
    if r.commits == 0 {
        return Some("the storm committed nothing".into());
    }
    // As fast as it goes is above any limit it is measured against.
    let above = rate == 0 || rate > limit;
    match (arm, above) {
        (StormArm::LimitsOn, true) if r.refused == 0 => Some(format!(
            "the storm at {} was never refused at its realm's limit of {limit}/s: the limit did not bind",
            if rate == 0 { "full speed".to_string() } else { format!("{rate}/s") }
        )),
        (StormArm::LimitsOn, false) if r.refused > 0 => Some(format!(
            "the storm at {rate}/s, under its realm's limit of {limit}/s, was refused {} time(s)",
            r.refused
        )),
        (StormArm::LimitsOff, _) if r.refused > 0 => Some(format!(
            "the storm was refused {} time(s) at its realm's statements limit on a server where none binds",
            r.refused
        )),
        _ => None,
    }
}

/// Run the storm measurement and print its report, `calibration` being what
/// set its limit if [`calibrate_storm`] did. Returns how many rounds were
/// not quoted.
///
/// A limits-on round is refused only once the storm has taken its realm's
/// whole burst and what the limit adds while the round runs: a rate above
/// the limit that cannot pass both within a round, or a storm that cannot
/// commit that fast here, could never be refused, and the run is refused
/// before anything is timed rather than each of its rounds after.
pub fn run_storm(opts: &StormOptions, calibration: Option<&Calibration>) -> Result<usize, String> {
    if opts.rate >= opts.limit as f64 {
        return Err(format!(
            "the quiet tenant offers {} statements/s, at or past the per-realm limit of {}/s it is held to as well: \
             nothing was timed",
            opts.rate, opts.limit
        ));
    }
    let burst = opts.limit.saturating_mul(REALM_BURST_SECS);
    let window = opts.secs + STORM_LEAD.as_secs_f64();
    // What a limits-on round admits at most: the burst, and the limit over
    // the round.
    let binds_above = opts.limit as f64 + burst as f64 / window.max(1e-9);
    for &rate in opts.rates.iter().filter(|r| **r == 0 || **r > opts.limit) {
        let reach = match (rate, calibration) {
            (0, None) => continue,
            (0, Some(c)) => c.commit_rate,
            (r, None) => r as f64,
            (r, Some(c)) => (r as f64).min(c.commit_rate),
        };
        if reach <= binds_above {
            return Err(format!(
                "the storm at {} reaches {reach:.0} commits/s, which cannot pass the limit of {}/s and its burst of \
                 {burst} within a {window:.1} s round (it must pass {binds_above:.0}/s): its limits-on rounds could \
                 never be refused, and nothing was timed",
                if rate == 0 { "full speed".to_string() } else { format!("{rate}/s") },
                opts.limit
            ));
        }
    }
    let off = Server::boot(ServerSpec::storm(None))?;
    let on = Server::boot(ServerSpec::storm(Some(opts.limit)))?;
    for s in [&off, &on] {
        s.seed(2, opts.quiet_people)?;
    }
    println!(
        "# tenancy --storm: realm 1 commits `{STORM}` from {} connection(s) at each of {:?} commits/s offered (0: \
         as fast as they go), every commit synced to a write-ahead log; realm 2 offers {} point reads/s from {} \
         client(s); limits on = realm_statements_per_second {} (burst {burst}){}; {} round(s) of {} s, arms \
         interleaved, each limits-on round after {REALM_BURST_SECS} s idle so that it starts with its bucket full; \
         build={} engram={}",
        opts.storm_clients,
        opts.rates,
        opts.rate,
        opts.clients,
        opts.limit,
        match calibration {
            Some(c) => format!(
                ", a quarter of the {:.0} commits/s ({:.0} fsyncs/s) an unpaced storm made on a limits-off server",
                c.commit_rate, c.fsync_rate
            ),
            None => String::new(),
        },
        opts.rounds,
        opts.secs,
        if cfg!(debug_assertions) { "debug" } else { "release" },
        engram::VERSION,
    );
    let arms = [StormArm::LimitsOff, StormArm::LimitsOn];
    let mut refused = 0usize;
    println!(
        "| storm offered | arm | rounds | storm commits/s | refused/s | fsyncs/s | commits per fsync | quiet p50 µs \
         | p99 µs | p99.9 µs | slowest µs | quiet late | turns held |"
    );
    println!("|---:|---|---:|---|---|---|---|---|---|---|---|---:|---:|");
    for &rate in &opts.rates {
        let mut got: [Vec<StormRound>; 2] = [Vec::new(), Vec::new()];
        for r in 0..opts.rounds {
            let order = if r % 2 == 0 { [0usize, 1] } else { [1, 0] };
            for i in order {
                let server = if arms[i] == StormArm::LimitsOn { &on } else { &off };
                if arms[i] == StormArm::LimitsOn {
                    // The realm's bucket full again, as it is at the first
                    // round: a round straight after another limits-on round
                    // would otherwise start with it drained, and the arm's
                    // range would show which round went first, not noise.
                    std::thread::sleep(Duration::from_secs(REALM_BURST_SECS));
                }
                let res = storm_round(server, rate, opts, r * 2 + i)?;
                if let Some(why) = refuted_storm(arms[i], &res, rate, opts.limit) {
                    refused += 1;
                    eprintln!("[tenancy] NOT QUOTED: storm {rate}/s {} round {r}: {why}", arms[i].label());
                    continue;
                }
                got[i].push(res);
            }
        }
        let offered = if rate == 0 { "full speed".to_string() } else { rate.to_string() };
        for (i, arm) in arms.iter().enumerate() {
            let rounds = &got[i];
            if rounds.is_empty() {
                println!("| {offered} | {} | 0 | not quoted | | | | | | | | | |", arm.label());
                continue;
            }
            let col = |pick: &dyn Fn(&StormRound) -> f64, places: usize| {
                let v: Vec<f64> = rounds.iter().map(pick).collect();
                let (m, lo, hi) = floor::median_range(&v);
                format!("{m:.places$} ({lo:.places$}–{hi:.places$})")
            };
            let quiets: Vec<Quiet> = rounds.iter().map(|r| r.quiet.clone()).collect();
            let [p50, p99, p999, max] = tails_row(&quiets);
            println!(
                "| {offered} | {} | {} | {} | {} | {} | {} | {p50} | {p99} | {p999} | {max} | {} | {} |",
                arm.label(),
                rounds.len(),
                col(&StormRound::commit_rate, 0),
                col(&StormRound::refusal_rate, 0),
                col(&|r| r.fsyncs as f64 / r.storm_secs.max(1e-9), 0),
                col(&|r| r.commits as f64 / (r.fsyncs.max(1)) as f64, 1),
                rounds.iter().map(|r| r.quiet.late).sum::<u64>(),
                rounds.iter().map(|r| r.turns_held).sum::<u64>(),
            );
        }
    }
    let _ = std::io::stdout().flush();
    Ok(refused)
}

// ─── Connection scale ───────────────────────────────────────────────────────

/// What one phase of a held set of sessions did, as [`hold`] reports it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Phase {
    /// Statements completed.
    pub ops: u64,
    /// Statements that failed; a client stops at its first.
    pub errors: u64,
    /// Statements a client started late, behind its schedule.
    pub late: u64,
    /// The median latency, µs.
    pub p50: u64,
    /// The 99th percentile, µs.
    pub p99: u64,
    /// The 99.9th percentile, µs.
    pub p999: u64,
    /// The slowest, µs.
    pub max: u64,
    /// The timed window, seconds.
    pub elapsed: f64,
    /// The first failure's words; empty when nothing failed.
    pub error: String,
}

impl Phase {
    /// A phase from a paced round's statements.
    pub fn of(q: &Quiet) -> Phase {
        let t = q.tail();
        Phase {
            ops: q.ops(),
            errors: q.errors,
            late: q.late,
            p50: t.p50,
            p99: t.p99,
            p999: t.p999,
            max: t.max,
            elapsed: q.elapsed,
            error: q.first_error.clone().unwrap_or_default(),
        }
    }

    /// Statements completed a second.
    pub fn rate(&self) -> f64 {
        if self.elapsed > 0.0 { self.ops as f64 / self.elapsed } else { 0.0 }
    }

    /// The phase `name` as one line, which the measuring process reads off
    /// the holding one ([`Phase::from_line`]); the error last, as it has
    /// spaces in it.
    pub fn to_line(&self, name: &str) -> String {
        format!(
            "[tenancy-phase] phase={name} ops={} errors={} late={} p50={} p99={} p999={} max={} elapsed={} error={}",
            self.ops,
            self.errors,
            self.late,
            self.p50,
            self.p99,
            self.p999,
            self.max,
            self.elapsed,
            self.error.replace('\n', " ")
        )
    }

    /// The phase named `name` a line of [`Phase::to_line`]'s holds; `None`
    /// for any other line.
    pub fn from_line(line: &str, name: &str) -> Option<Phase> {
        let rest = line.trim().strip_prefix("[tenancy-phase]")?;
        let (head, error) = rest.split_once(" error=").unwrap_or((rest, ""));
        let words: BTreeMap<&str, &str> = head.split_whitespace().filter_map(|w| w.split_once('=')).collect();
        if words.get("phase") != Some(&name) {
            return None;
        }
        let num = |k: &str| words.get(k)?.parse::<u64>().ok();
        Some(Phase {
            ops: num("ops")?,
            errors: num("errors")?,
            late: num("late")?,
            p50: num("p50")?,
            p99: num("p99")?,
            p999: num("p999")?,
            max: num("max")?,
            elapsed: words.get("elapsed")?.parse().ok()?,
            error: error.trim().to_string(),
        })
    }
}

/// How [`hold`] opens its sessions.
#[derive(Debug, Clone)]
pub struct HoldOptions {
    /// The server's Bolt address.
    pub addr: String,
    /// The PEM file of the authority a TLS server's certificate is trusted
    /// by; `None` is plaintext.
    pub ca: Option<PathBuf>,
    /// The sessions it opens, at least one.
    pub sessions: usize,
    /// The realm whose tenant ([`account`]) every session logs on as.
    pub realm: u32,
}

/// Hold `opts.sessions` sessions open, each made and logged on before the
/// next, and run what the measuring process asks on standard input, a line
/// at a time, writing each phase's line ([`Phase::to_line`]) to standard
/// output:
///
/// - `idle <secs> <rate> <round>`: one session offers `RETURN 1` at `rate` a
///   second for `secs`, and every other one idles;
/// - `active <secs> <rate> <round>`: every session offers it, `rate` a second
///   between them;
/// - `quit`: every session closes, and it returns.
///
/// Its first line is `[tenancy-held] sessions=N`. A session that cannot be
/// opened ends it there, the line saying so with the refusal.
pub fn hold(opts: &HoldOptions) -> Result<(), String> {
    use std::io::BufRead as _;
    if opts.sessions == 0 {
        return Err("a hold opens at least one session".into());
    }
    let tls = match &opts.ca {
        None => None,
        Some(p) => {
            let pem = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            Some((floor::tls_trusting(&pem)?, "localhost".to_string()))
        }
    };
    let target = Target {
        addr: opts.addr.clone(),
        tls,
        logins: vec![Login::Basic {
            principal: account(opts.realm),
            password: PASSWORD.to_string(),
        }],
    };
    let mut out = std::io::stdout();
    let mut conns = Vec::with_capacity(opts.sessions);
    for i in 0..opts.sessions {
        match target.connect(i) {
            Ok(c) => conns.push(c),
            Err(e) => {
                let _ = writeln!(out, "[tenancy-held] sessions={i} refused={e}");
                let _ = out.flush();
                return Err(format!("session {i} could not connect and log on: {e}"));
            }
        }
    }
    let _ = writeln!(out, "[tenancy-held] sessions={}", conns.len());
    let _ = out.flush();
    let shape = floor::shape("return-1").ok_or("the floor's RETURN 1")?;
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| format!("standard input: {e}"))?;
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["quit"] => break,
            [phase @ ("idle" | "active"), secs, rate, round] => {
                let bad = || format!("`{line}`: `{phase} <secs> <rate> <round>` takes numbers");
                let secs: f64 = secs.parse().map_err(|_| bad())?;
                let rate: f64 = rate.parse().map_err(|_| bad())?;
                let round: usize = round.parse().map_err(|_| bad())?;
                let n = if *phase == "idle" { 1 } else { conns.len() };
                let run = conns.split_off(conns.len() - n);
                let (q, mut back) = paced(run, shape, rate, secs, round, 1)?;
                conns.append(&mut back);
                let _ = writeln!(out, "{}", Phase::of(&q).to_line(phase));
                let _ = out.flush();
            }
            _ => return Err(format!("an instruction a hold does not take: `{line}`")),
        }
    }
    Ok(())
}

/// How the connection scale runs.
#[derive(Debug, Clone)]
pub struct ConnectionOptions {
    /// The session counts, each a point.
    pub counts: Vec<usize>,
    /// Rounds; in each every point runs once on each transport.
    pub rounds: usize,
    /// Each phase's timed window, seconds.
    pub secs: f64,
    /// The idle phase's one session's rate, statements a second.
    pub probe_rate: f64,
    /// What each session offers in the active phase, statements a second.
    pub rate_per_session: f64,
}

/// What became of the connection a connection point opens past its held
/// sessions ([`one_more`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum OneMore {
    /// None was opened.
    #[default]
    Untried,
    /// It was served: handshaken, logged on, `RETURN 1` answered, and
    /// closed.
    Served,
    /// The server refused it by name at its connection cap: negotiated as
    /// any connection is, its HELLO was answered with
    /// `Neo.TransientError.General.ConnectionLimitExceeded`.
    Refused,
    /// Neither, and how it ended.
    Neither(String),
}

impl OneMore {
    /// It as the last word of a point's lines ([`ConnectionPoint::to_lines`]).
    fn word(&self) -> String {
        match self {
            OneMore::Untried => "untried".into(),
            OneMore::Served => "served".into(),
            OneMore::Refused => "refused".into(),
            OneMore::Neither(why) => format!("neither {}", why.replace('\n', " ")),
        }
    }

    fn parse(word: &str) -> Option<OneMore> {
        match word {
            "untried" => Some(OneMore::Untried),
            "served" => Some(OneMore::Served),
            "refused" => Some(OneMore::Refused),
            w => w.strip_prefix("neither ").map(|why| OneMore::Neither(why.to_string())),
        }
    }
}

/// Open one connection to `server` past the sessions it holds, as realm 1's
/// tenant, and say what became of it: handshaken over the harness, as every
/// other session of the sweep is, then served — logged on, asked `RETURN 1`,
/// and closed — or refused by name at the server's connection cap, which a
/// server answers a connection past it with once it is negotiated.
pub fn one_more(server: &Server) -> OneMore {
    let sock = match std::net::TcpStream::connect(server.addr()) {
        Ok(s) => s,
        Err(e) => return OneMore::Neither(format!("the connection was not made: {e}")),
    };
    if let Err(e) = sock.set_read_timeout(Some(Duration::from_secs(30))) {
        return OneMore::Neither(format!("its read timeout: {e}"));
    }
    let mut c = match server.target(1).connect_over(sock, 0) {
        Ok(c) => c,
        Err(e) if e.to_string().contains(engram_bolt::CONNECTIONS_AT_CAPACITY) => return OneMore::Refused,
        Err(e) => return OneMore::Neither(format!("not logged on: {e}")),
    };
    match c.query("RETURN 1") {
        Ok(rows) if rows == vec![Value::List(vec![Value::Int(1)].into())] => OneMore::Served,
        Ok(rows) => OneMore::Neither(format!("logged on, and RETURN 1 answered {rows:?}")),
        Err(e) => OneMore::Neither(format!("logged on, and RETURN 1 failed: {e}")),
    }
}

/// One point of the connection scale: `sessions` sessions held on one
/// server, by a process of their own. [`run_connections`] boots each point's
/// server in a process of its own too, so the resident set it reads is that
/// one server's, beside the harness measuring it.
#[derive(Debug, Clone, Default)]
pub struct ConnectionPoint {
    /// Bolt over TLS rather than plaintext.
    pub tls: bool,
    /// The sessions held.
    pub sessions: usize,
    /// The server's `max_connections`.
    pub max_connections: usize,
    /// The socket connections the server held while they were open.
    pub held: usize,
    /// The server's threads before they opened.
    pub threads_before: usize,
    /// And while they were held.
    pub threads_held: usize,
    /// Of those, its connections' threads.
    pub conn_threads_held: usize,
    /// TLS handshakes the server completed while they opened.
    pub handshakes: u64,
    /// Which figure of the process's memory was read ([`rss_kib`]:
    /// `statm`, `private-commit` or `phys-footprint`), or `none`.
    pub rss_source: String,
    /// The server process's resident set before they opened, KiB.
    pub rss_before_kib: Option<u64>,
    /// While they were held, idle.
    pub rss_held_kib: Option<u64>,
    /// After the active phase.
    pub rss_active_kib: Option<u64>,
    /// What became of one connection more, opened while they were held: it
    /// must be served below `max_connections`, and refused at it.
    pub one_more: OneMore,
    /// One session's `RETURN 1` while the rest idled.
    pub idle: Phase,
    /// Every session's.
    pub active: Phase,
    /// What the active phase offered, statements a second.
    pub active_offered: f64,
}

/// Hold `sessions` sessions on `server` from a process of their own — `exe`
/// with `--hold` ([`hold`]) — and read what the server holds for them, idle
/// and busy.
pub fn connection_point(
    server: &Server,
    exe: &Path,
    sessions: usize,
    opts: &ConnectionOptions,
    round_no: usize,
) -> Result<ConnectionPoint, String> {
    use std::io::BufRead as _;
    use std::process::{Command, Stdio};
    let dir = Scratch::new("hold")?;
    let ca = match server.ca_pem() {
        Some(pem) => {
            let p = dir.p("secrets/ca.pem");
            std::fs::write(&p, pem).map_err(|e| format!("{}: {e}", p.display()))?;
            Some(p)
        }
        None => None,
    };
    let max_connections = server.spec.max_connections.unwrap_or(ServerConfig::default().max_connections);
    let (threads_before, _) = server.threads();
    let rss_before = rss_kib();
    let handshakes0 = engram_server::counters::TLS_HANDSHAKES.load(Ordering::Relaxed);
    let mut cmd = Command::new(exe);
    cmd.args(["--hold", &server.addr().to_string(), "--sessions", &sessions.to_string(), "--realm", "1"]);
    if let Some(p) = &ca {
        cmd.arg("--ca").arg(p);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("{}: {e}", exe.display()))?;
    let mut stdin = child.stdin.take().ok_or("the holding process's standard input")?;
    let mut lines = std::io::BufReader::new(child.stdout.take().ok_or("the holding process's standard output")?).lines();
    let mut next = |prefix: &str| -> Result<String, String> {
        loop {
            match lines.next() {
                Some(Ok(l)) if l.starts_with(prefix) => return Ok(l),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(format!("the holding process's output: {e}")),
                None => return Err(format!("the holding process ended before it wrote its `{prefix}` line")),
            }
        }
    };
    let result = (|| -> Result<ConnectionPoint, String> {
        let held_line = next("[tenancy-held]")?;
        if held_line.contains("refused=") {
            return Err(format!("not every session was held: {held_line}"));
        }
        let handshakes = engram_server::counters::TLS_HANDSHAKES.load(Ordering::Relaxed) - handshakes0;
        let held = server.sessions();
        let (threads_held, conn_threads_held) = server.threads();
        let rss_held = rss_kib();
        // One connection more, at every count: served below the cap, and
        // refused by name at it. Opened after the
        // server's holdings are read, so it is none of them.
        let one_more = one_more(server);
        let ask =|stdin: &mut std::process::ChildStdin, what: String| -> Result<(), String> {
            writeln!(stdin, "{what}").and_then(|()| stdin.flush()).map_err(|e| format!("the holding process: {e}"))
        };
        ask(&mut stdin, format!("idle {} {} {}", opts.secs, opts.probe_rate, round_no * 2))?;
        let idle = Phase::from_line(&next("[tenancy-phase]")?, "idle").ok_or("the idle phase's line")?;
        let active_offered = opts.rate_per_session * sessions as f64;
        ask(&mut stdin, format!("active {} {active_offered} {}", opts.secs, round_no * 2 + 1))?;
        let active = Phase::from_line(&next("[tenancy-phase]")?, "active").ok_or("the active phase's line")?;
        let rss_active = rss_kib();
        ask(&mut stdin, "quit".to_string())?;
        Ok(ConnectionPoint {
            tls: server.spec.tls,
            sessions,
            max_connections,
            held,
            threads_before,
            threads_held,
            conn_threads_held,
            handshakes,
            rss_source: rss_before.map_or("none", |(_, s)| s).to_string(),
            rss_before_kib: rss_before.map(|(k, _)| k),
            rss_held_kib: rss_held.map(|(k, _)| k),
            rss_active_kib: rss_active.map(|(k, _)| k),
            one_more,
            idle,
            active,
            active_offered,
        })
    })();
    drop(stdin);
    if result.is_err() {
        let _ = child.kill();
    }
    let _ = child.wait();
    // Every session let go, and its threads gone, before the next point
    // counts what the server holds.
    let deadline = Instant::now() + Duration::from_secs(20);
    while server.sessions() > 0 || server.threads().1 > 0 {
        if Instant::now() >= deadline {
            return Err(format!(
                "the server still held {} connection(s) and {} connection thread(s) 20 s after the sessions closed",
                server.sessions(),
                server.threads().1
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    result
}

/// What a connection point must show to be quoted for its transport. `None`
/// — it does; otherwise why not.
pub fn refuted_connections(p: &ConnectionPoint) -> Option<String> {
    for (name, ph) in [("idle", &p.idle), ("active", &p.active)] {
        if ph.errors > 0 {
            return Some(format!("{} statement(s) of the {name} phase failed: {}", ph.errors, ph.error));
        }
        if ph.ops == 0 {
            return Some(format!("no statement of the {name} phase completed"));
        }
    }
    if p.held != p.sessions {
        return Some(format!("the server held {} connection(s) for the {} session(s) open", p.held, p.sessions));
    }
    let handshakes = if p.tls { p.sessions as u64 } else { 0 };
    if p.handshakes != handshakes {
        return Some(format!(
            "{} TLS handshake(s) for {} session(s): a {} server makes {handshakes}",
            p.handshakes,
            p.sessions,
            if p.tls { "TLS" } else { "plaintext" }
        ));
    }
    match (&p.one_more, p.sessions >= p.max_connections) {
        (OneMore::Served, false) | (OneMore::Refused, true) => None,
        (OneMore::Served, true) => Some(format!(
            "a connection past the {} the server holds at most was served, not refused",
            p.max_connections
        )),
        (OneMore::Refused, false) => Some(format!(
            "a connection past {} held session(s) was refused, below the server's max_connections of {}",
            p.sessions, p.max_connections
        )),
        (OneMore::Neither(why), _) => Some(format!(
            "the connection past the held sessions was neither served nor refused by name at the cap: {why}"
        )),
        (OneMore::Untried, _) => Some("no connection was opened past the held sessions".into()),
    }
}

impl ConnectionPoint {
    /// The point as the lines a run reads off the process that ran it
    /// ([`ConnectionPoint::from_lines`]): its numbers, its two phases, and
    /// what became of the connection past its sessions, which has words in
    /// it, each a line.
    pub fn to_lines(&self) -> String {
        let opt = |v: Option<u64>| v.map_or("-".to_string(), |v| v.to_string());
        format!(
            "[tenancy-connection-point] tls={} sessions={} max_connections={} held={} threads_before={} \
             threads_held={} conn_threads_held={} handshakes={} rss_source={} rss_before_kib={} rss_held_kib={} \
             rss_active_kib={} active_offered={}\n{}\n{}\n[tenancy-one-more] {}",
            self.tls,
            self.sessions,
            self.max_connections,
            self.held,
            self.threads_before,
            self.threads_held,
            self.conn_threads_held,
            self.handshakes,
            self.rss_source,
            opt(self.rss_before_kib),
            opt(self.rss_held_kib),
            opt(self.rss_active_kib),
            self.active_offered,
            self.idle.to_line("idle"),
            self.active.to_line("active"),
            self.one_more.word(),
        )
    }

    /// The point the lines of [`ConnectionPoint::to_lines`]'s in `text` hold,
    /// among any others; `None` where one of them is missing.
    pub fn from_lines(text: &str) -> Option<ConnectionPoint> {
        let head = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("[tenancy-connection-point]"))?;
        let words: BTreeMap<&str, &str> = head.split_whitespace().filter_map(|w| w.split_once('=')).collect();
        let get = |k: &str| words.get(k).copied();
        let num = |k: &str| get(k)?.parse::<u64>().ok();
        let size = |k: &str| usize::try_from(num(k)?).ok();
        let opt = |k: &str| -> Option<Option<u64>> {
            match get(k)? {
                "-" => Some(None),
                v => v.parse().ok().map(Some),
            }
        };
        let phase = |name: &str| text.lines().find_map(|l| Phase::from_line(l, name));
        let one_more = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("[tenancy-one-more] "))
            .and_then(OneMore::parse)?;
        Some(ConnectionPoint {
            tls: get("tls")?.parse().ok()?,
            sessions: size("sessions")?,
            max_connections: size("max_connections")?,
            held: size("held")?,
            threads_before: size("threads_before")?,
            threads_held: size("threads_held")?,
            conn_threads_held: size("conn_threads_held")?,
            handshakes: num("handshakes")?,
            rss_source: get("rss_source")?.to_string(),
            rss_before_kib: opt("rss_before_kib")?,
            rss_held_kib: opt("rss_held_kib")?,
            rss_active_kib: opt("rss_active_kib")?,
            one_more,
            idle: phase("idle")?,
            active: phase("active")?,
            active_offered: get("active_offered")?.parse().ok()?,
        })
    }
}

/// The server a connection scale point runs on: one tenant, over TLS or
/// plaintext, and no principal's or realm's share of the connections, so
/// that the server's own `max_connections` is the cap that binds.
pub fn connection_spec(tls: bool) -> ServerSpec {
    ServerSpec {
        tls,
        connections_per_principal: Some(1_000_000),
        ..ServerSpec::tenants(1)
    }
}

/// One connection scale point in this process: boot its server
/// ([`connection_spec`]) and run [`connection_point`] on it — what
/// [`run_connections`] runs each point as, `exe` with `--connection-point`,
/// so that the resident set it reads is this one server's.
pub fn connection_point_alone(
    exe: &Path,
    tls: bool,
    sessions: usize,
    opts: &ConnectionOptions,
    round_no: usize,
) -> Result<ConnectionPoint, String> {
    let server = Server::boot(connection_spec(tls))?;
    connection_point(&server, exe, sessions, opts, round_no)
}

/// Run the connection scale and print its report, each point in a process
/// of its own — `exe` with `--connection-point <sessions> <tls|plaintext>`
/// ([`connection_point_alone`]), which boots that point's one server, its
/// sessions held by another (`--hold`). Returns how many points were not
/// quoted.
pub fn run_connections(exe: &Path, opts: &ConnectionOptions) -> Result<usize, String> {
    let max_connections = ServerConfig::default().max_connections;
    println!(
        "# tenancy --connections: {:?} sessions held by a process of their own on a server of max_connections {max_connections}, \
         over TLS and plaintext, each point's one server booted in a process of its own; idle: one session offers \
         RETURN 1 at {}/s for {} s while the rest idle; active: every session offers {}/s; one connection more, \
         opened with the sessions held, served below max_connections and refused at it; {} round(s), points and \
         transports interleaved; the server's other caps on connections lifted; host cpus {}; build={} engram={}",
        opts.counts,
        opts.probe_rate,
        opts.secs,
        opts.rate_per_session,
        opts.rounds,
        engram_server::available_cpus(),
        if cfg!(debug_assertions) { "debug" } else { "release" },
        engram::VERSION,
    );
    let mut got: BTreeMap<(bool, usize), Vec<ConnectionPoint>> = BTreeMap::new();
    let mut refused = 0usize;
    for round in 0..opts.rounds {
        let mut order = opts.counts.clone();
        if round % 2 == 1 {
            order.reverse();
        }
        for &n in &order {
            let transports = if round % 2 == 0 { [true, false] } else { [false, true] };
            for tls in transports {
                let label = if tls { "TLS" } else { "plaintext" };
                let out = std::process::Command::new(exe)
                    .args([
                        "--connection-point",
                        &n.to_string(),
                        if tls { "tls" } else { "plaintext" },
                        "--secs",
                        &opts.secs.to_string(),
                        "--probe-rate",
                        &opts.probe_rate.to_string(),
                        "--rate-per-session",
                        &opts.rate_per_session.to_string(),
                        "--round",
                        &round.to_string(),
                    ])
                    .stderr(std::process::Stdio::inherit())
                    .output()
                    .map_err(|e| format!("{}: {e}", exe.display()))?;
                let Some(p) = ConnectionPoint::from_lines(&String::from_utf8_lossy(&out.stdout)) else {
                    refused += 1;
                    eprintln!(
                        "[tenancy] NOT QUOTED: {n} sessions over {label}, round {round}: the point's process ended {} \
                         with no point",
                        out.status
                    );
                    continue;
                };
                if let Some(why) = refuted_connections(&p) {
                    refused += 1;
                    eprintln!("[tenancy] NOT QUOTED: {n} sessions over {label}, round {round}: {why}");
                    continue;
                }
                eprintln!(
                    "[tenancy-connections] tls={tls} sessions={n} round={round} threads={}/{} conn_threads={} \
                     rss_held_kib={:?} idle_p99={} active_p99={} active_ops={} one_more={:?}",
                    p.threads_before,
                    p.threads_held,
                    p.conn_threads_held,
                    p.rss_held_kib,
                    p.idle.p99,
                    p.active.p99,
                    p.active.ops,
                    p.one_more
                );
                got.entry((tls, n)).or_default().push(p);
            }
        }
    }
    let spread = |v: &[f64], places: usize| {
        let (m, lo, hi) = floor::median_range(v);
        format!("{m:.places$} ({lo:.places$}–{hi:.places$})")
    };
    let source = got.values().flatten().next().map_or("none".to_string(), |p| p.rss_source.clone());
    println!();
    println!(
        "## the process's memory read as {source}, of the process that booted the point's one server: that server and the \
         harness measuring it; latencies in µs, each a median of the rounds with its range"
    );
    println!(
        "| transport | sessions | rounds | server threads (of them connections') | connection threads a session \
         | resident MiB held | KiB a session | idle p50 | idle p99 | active offered/s | active achieved/s | active p50 \
         | active p99 | active p99.9 | TLS handshakes | one connection more |"
    );
    println!("|---|---:|---:|---|---:|---|---|---|---|---:|---|---|---|---|---:|---|");
    for tls in [true, false] {
        for &n in &opts.counts {
            let label = if tls { "TLS" } else { "plaintext" };
            let Some(ps) = got.get(&(tls, n)) else {
                println!("| {label} | {n} | 0 | not quoted | | | | | | | | | | | | |");
                continue;
            };
            let col = |pick: &dyn Fn(&ConnectionPoint) -> Option<f64>, places: usize| {
                let v: Vec<f64> = ps.iter().filter_map(pick).collect();
                if v.is_empty() { "-".to_string() } else { spread(&v, places) }
            };
            println!(
                "| {label} | {n} | {} | {} ({}) | {} | {} | {} | {} | {} | {:.0} | {} | {} | {} | {} | {} | {} |",
                ps.len(),
                col(&|p| Some(p.threads_held as f64), 0),
                col(&|p| Some(p.conn_threads_held as f64), 0),
                col(&|p| Some(p.conn_threads_held as f64 / p.sessions.max(1) as f64), 1),
                col(&|p| p.rss_held_kib.map(|k| k as f64 / 1024.0), 1),
                col(&|p| Some((p.rss_held_kib? as f64 - p.rss_before_kib? as f64) / p.sessions.max(1) as f64), 0),
                col(&|p| Some(p.idle.p50 as f64), 0),
                col(&|p| Some(p.idle.p99 as f64), 0),
                ps[0].active_offered,
                col(&|p| Some(p.active.rate()), 0),
                col(&|p| Some(p.active.p50 as f64), 0),
                col(&|p| Some(p.active.p99 as f64), 0),
                col(&|p| Some(p.active.p999 as f64), 0),
                ps.iter().map(|p| p.handshakes).sum::<u64>(),
                if n >= max_connections {
                    format!("refused {} of {}", ps.iter().filter(|p| p.one_more == OneMore::Refused).count(), ps.len())
                } else {
                    format!("served {} of {}", ps.iter().filter(|p| p.one_more == OneMore::Served).count(), ps.len())
                },
            );
        }
    }
    let most = opts.counts.iter().copied().max().unwrap_or(0);
    for tls in [true, false] {
        let label = if tls { "TLS" } else { "plaintext" };
        match got.get(&(tls, most)) {
            Some(ps) if ps.len() == opts.rounds => println!(
                "# {label}: {most} sessions held in every round, each logged on and answering, and the connection \
                 past them {}",
                if most >= max_connections { "refused at max_connections" } else { "served below max_connections" }
            ),
            Some(ps) => println!("# {label}: {most} sessions held in {} of {} rounds", ps.len(), opts.rounds),
            None => println!("# {label}: {most} sessions were never held"),
        }
    }
    let _ = std::io::stdout().flush();
    Ok(refused)
}

// ─── Namespace keys and key-cache pressure ──────────────────────────────────

/// Which arm a keys point runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyArm {
    /// The key ring holds every live key and the server's own, with room to
    /// spare: nothing is evicted.
    Roomy,
    /// The key ring at the fewest keys the server takes
    /// ([`engram_server::config::MIN_RESIDENT_KEYS`]), below the live keys.
    Pressed,
}

impl KeyArm {
    /// Its name on the command line and in a point's line.
    pub fn name(self) -> &'static str {
        match self {
            KeyArm::Roomy => "roomy",
            KeyArm::Pressed => "pressed",
        }
    }

    /// The arm named `name`.
    pub fn parse(name: &str) -> Option<KeyArm> {
        match name {
            "roomy" => Some(KeyArm::Roomy),
            "pressed" => Some(KeyArm::Pressed),
            _ => None,
        }
    }
}

/// The tenants' keys a server of `realms` tenants of `namespaces`
/// namespaces each holds live once every namespace has been written: per
/// realm its generation's key, and per namespace its own key and the key
/// derived from the two that its values are sealed under.
pub fn live_keys(realms: u32, namespaces: u32) -> usize {
    realms as usize * (1 + 2 * namespaces as usize)
}

/// The key ring's cap under `arm` at a point.
pub fn key_cap(arm: KeyArm, realms: u32, namespaces: u32) -> usize {
    match arm {
        KeyArm::Roomy => (live_keys(realms, namespaces) + 64).max(engram_server::config::MIN_RESIDENT_KEYS),
        KeyArm::Pressed => engram_server::config::MIN_RESIDENT_KEYS,
    }
}

/// Whether the pressed arm presses anything at a point: more live keys than
/// its cap.
pub fn pressable(realms: u32, namespaces: u32) -> bool {
    live_keys(realms, namespaces) > key_cap(KeyArm::Pressed, realms, namespaces)
}

/// The statement a keys point's tenants read: their graph's mark, its one
/// node, read from its record, whose value the read opens under the graph's
/// namespace key. Unlabelled: a label's property column, once a read has
/// built it, answers every later read of the label from memory, and opens
/// nothing.
const MARK_READ: Shape = Shape {
    name: "mark-read",
    template: "MATCH (t) RETURN t.realm, t.namespace",
    writes: false,
};

/// The most graphs a keys point's reads rotate over, a session each. Within
/// the default `max_connections` and a realm's share of it; and wherever the
/// pressed arm runs ([`pressable`]) the rotation's keys are more than its
/// ring holds, since a graph read needs its namespace's own key and the key
/// derived from it, beside its realm's.
pub const ROTATION_MAX: usize = 256;

/// The graphs a keys point's reads rotate over, in the order they are read:
/// every graph up to [`ROTATION_MAX`] of them, and that many spread evenly
/// over them past it — realm by realm, and a realm's namespaces in turn.
pub fn rotation(realms: u32, namespaces: u32) -> Vec<(u32, u32)> {
    let (realms, namespaces) = (realms.max(1) as usize, namespaces.max(1) as usize);
    let graphs = realms * namespaces;
    let n = graphs.min(ROTATION_MAX);
    (0..n)
        .map(|i| {
            let g = i * graphs / n;
            ((g / namespaces) as u32 + 1, (g % namespaces) as u32 + 1)
        })
        .collect()
}

/// One keys point: a server of `realms` tenants of `namespaces` namespaces
/// each, every value sealed under its namespace's key and read from segment
/// files, under `arm`'s cap.
#[derive(Debug, Clone, PartialEq)]
pub struct KeysPoint {
    /// Tenants.
    pub realms: u32,
    /// Namespaces each.
    pub namespaces: u32,
    /// The arm.
    pub arm: KeyArm,
    /// The key ring's cap.
    pub cap: usize,
    /// The tenants' live keys ([`live_keys`]).
    pub live: usize,
    /// Which figure of the process's memory was read ([`rss_kib`]:
    /// `statm`, `private-commit` or `phys-footprint`), or `none`.
    pub rss_source: String,
    /// The resident set after the server booted, KiB.
    pub rss_booted_kib: Option<u64>,
    /// After every namespace was written and the store spilled.
    pub rss_seeded_kib: Option<u64>,
    /// Seconds the namespaces took to write.
    pub seed_secs: f64,
    /// The segment files the store read the graphs from ([`Server::spill`]).
    pub segments: usize,
    /// Keys resident after the probe, the server's own among them.
    pub resident: usize,
    /// Of them, the tenants' namespace keys, derived ([`engram_crypto::KeyId::is_derived`]).
    pub derived_resident: usize,
    /// The fewest keys one tenant's realm held then.
    pub realm_keys_min: usize,
    /// The most.
    pub realm_keys_max: usize,
    /// Tenant realms holding none.
    pub realms_without_keys: usize,
    /// The probe's lookups a pass: one per namespace, through the ring
    /// itself rather than by any statement.
    pub lookups: u64,
    /// Namespace keys the probe's first pass derived, missing them.
    pub derived_first: u64,
    /// Keys its first pass evicted.
    pub evicted_first: u64,
    /// Namespace keys its second pass derived.
    pub derived: u64,
    /// Keys its second pass evicted.
    pub evicted: u64,
    /// The graphs the reads rotate over, a session each ([`rotation`]).
    pub rotation: u64,
    /// The tenants' short reads, every client's statements going to its
    /// sessions in turn.
    pub read: Phase,
    /// Marked reads, one on each session of the rotation in its order, whose
    /// trace was read.
    pub traced: u64,
    /// Values those reads opened at rest (`store.values opened at rest`).
    pub traced_opened: u64,
    /// Namespace keys those reads derived, missing them in the ring.
    pub traced_derived: u64,
    /// Keys those reads evicted.
    pub traced_evicted: u64,
}

/// Run one keys point in this process: boot a paged server, have every
/// realm write its mark into each of its namespaces, and spill the store, so
/// that every read opens what it reads from a segment file under its
/// namespace's key ([`Server::spill`]); look each namespace's key up through
/// the key ring twice under a trace (the probe); hold a session on each
/// graph of the [`rotation`], dealt to `clients` clients in turn; read each
/// once untimed, then time the clients reading their sessions' marks in
/// turn at `rate` a second between them for `secs`; and read each session's
/// graph once more, marked, in the rotation's order, for the values a read
/// opens and the keys it fetches.
pub fn keys_point(
    realms: u32,
    namespaces: u32,
    arm: KeyArm,
    clients: usize,
    rate: f64,
    secs: f64,
    round_no: usize,
) -> Result<KeysPoint, String> {
    use engram_observe::log::{Level, enabled, set_min_level};
    let (realms, namespaces) = (realms.max(1), namespaces.max(1));
    if arm == KeyArm::Pressed && !pressable(realms, namespaces) {
        return Err(format!(
            "{realms} realm(s) of {namespaces} namespace(s) hold {} live keys, within the pressed arm's cap of {}: \
             nothing would be pressed",
            live_keys(realms, namespaces),
            key_cap(arm, realms, namespaces)
        ));
    }
    let cap = key_cap(arm, realms, namespaces);
    let graphs = realms as usize * namespaces as usize;
    let server = Server::boot(ServerSpec {
        namespaces,
        max_resident_keys: Some(cap),
        // Every graph stays open in both arms, so neither drops and opens
        // graphs again: the arms differ in the key ring's cap alone.
        resident_graphs: Some(graphs + 16),
        paged: true,
        ..ServerSpec::tenants(realms)
    })?;
    let booted = rss_kib();
    let t0 = Instant::now();
    for r in 1..=realms {
        for ns in 1..=namespaces {
            server.seed_namespace(r, ns)?;
        }
    }
    let seed_secs = t0.elapsed().as_secs_f64();
    let segments = server.spill()?;
    let seeded = rss_kib();
    let ring = server.ring();
    let probe = || -> Result<(u64, u64), String> {
        let (mut derived, mut evicted) = (0u64, 0u64);
        for r in 1..=realms {
            let epoch = ring.current_epoch(Realm(r)).map_err(|e| format!("realm {r}'s generation: {e}"))?;
            for ns in 1..=namespaces {
                let id = engram_crypto::KeyId::in_namespace(Realm(r), Namespace(ns), epoch);
                let (got, trace) = engram_observe::with_trace(|| ring.key(id));
                got.map_err(|e| format!("realm {r}'s namespace {ns}'s key: {e}"))?;
                let c = trace.counters();
                derived += c.get("keyring.namespace keys derived").copied().unwrap_or(0);
                evicted += c.get("keyring.resident keys evicted").copied().unwrap_or(0);
            }
        }
        Ok((derived, evicted))
    };
    let (derived_first, evicted_first) = probe()?;
    let (derived, evicted) = probe()?;
    let resident = ring.resident();
    let mut per_realm: BTreeMap<u32, usize> = (1..=realms).map(|r| (r, 0)).collect();
    for id in &resident {
        if let Some(n) = per_realm.get_mut(&id.realm.0) {
            *n += 1;
        }
    }
    let derived_resident = resident
        .iter()
        .filter(|id| (1..=realms).contains(&id.realm.0) && id.is_derived())
        .count();
    // The reads: a session on each graph of the rotation, dealt to the
    // clients in turn, so that each client's statements go to its graphs in
    // turn and the clients' together reach every graph of the rotation.
    let order = rotation(realms, namespaces);
    let clients = clients.clamp(1, order.len());
    let mut dealt: Vec<Vec<Client>> = (0..clients).map(|_| Vec::new()).collect();
    for (i, &(r, ns)) in order.iter().enumerate() {
        dealt[i % clients].push(server.connect_in(r, ns)?);
    }
    // Each graph read once before the clock starts, so that what the spill
    // left a graph to bring current is not charged to the first reads timed.
    for c in dealt.iter_mut().flatten() {
        c.query(MARK_READ.template).map_err(|e| format!("a read before the clock started: {e}"))?;
    }
    let (read, mut dealt) = rotating(dealt, &MARK_READ, rate, secs, round_no, 1)?;
    // Each session's graph read once more, marked, in the rotation's order:
    // what the timed reads open, and the keys they fetch for it.
    let level = [Level::Debug, Level::Info, Level::Warn, Level::Error]
        .into_iter()
        .find(|l| enabled(*l))
        .unwrap_or(Level::Error);
    set_min_level(Level::Debug);
    let (marked, capture) = captured(|| -> Result<(), String> {
        for (i, &(r, ns)) in order.iter().enumerate() {
            dealt[i % clients][i / clients]
                .query(&format!("{} {}", engram_bolt::TRACE_MARKER, MARK_READ.template))
                .map_err(|e| format!("realm {r}'s marked read of its namespace {ns}: {e}"))?;
        }
        Ok(())
    });
    set_min_level(level);
    marked?;
    let (traced, traced_opened) = capture.read("store.values opened at rest");
    let (_, traced_derived) = capture.read("keyring.namespace keys derived");
    let (_, traced_evicted) = capture.read("keyring.resident keys evicted");
    Ok(KeysPoint {
        realms,
        namespaces,
        arm,
        cap,
        live: live_keys(realms, namespaces),
        rss_source: booted.map_or("none", |(_, s)| s).to_string(),
        rss_booted_kib: booted.map(|(k, _)| k),
        rss_seeded_kib: seeded.map(|(k, _)| k),
        seed_secs,
        segments,
        resident: resident.len(),
        derived_resident,
        realm_keys_min: per_realm.values().copied().min().unwrap_or(0),
        realm_keys_max: per_realm.values().copied().max().unwrap_or(0),
        realms_without_keys: per_realm.values().filter(|n| **n == 0).count(),
        lookups: graphs as u64,
        derived_first,
        evicted_first,
        derived,
        evicted,
        rotation: order.len() as u64,
        read: Phase::of(&read),
        traced,
        traced_opened,
        traced_derived,
        traced_evicted,
    })
}

impl KeysPoint {
    /// The point as one line of `key=value` words, which a run reads off the
    /// process that ran it ([`KeysPoint::from_line`]).
    pub fn to_line(&self) -> String {
        let opt = |v: Option<u64>| v.map_or("-".to_string(), |v| v.to_string());
        format!(
            "[tenancy-keys-point] realms={} namespaces={} arm={} cap={} live={} rss_source={} rss_booted_kib={} \
             rss_seeded_kib={} seed_secs={} segments={} resident={} derived_resident={} realm_keys_min={} \
             realm_keys_max={} realms_without_keys={} lookups={} derived_first={} evicted_first={} derived={} \
             evicted={} rotation={} traced={} traced_opened={} traced_derived={} traced_evicted={} {}",
            self.realms,
            self.namespaces,
            self.arm.name(),
            self.cap,
            self.live,
            self.rss_source,
            opt(self.rss_booted_kib),
            opt(self.rss_seeded_kib),
            self.seed_secs,
            self.segments,
            self.resident,
            self.derived_resident,
            self.realm_keys_min,
            self.realm_keys_max,
            self.realms_without_keys,
            self.lookups,
            self.derived_first,
            self.evicted_first,
            self.derived,
            self.evicted,
            self.rotation,
            self.traced,
            self.traced_opened,
            self.traced_derived,
            self.traced_evicted,
            self.read.to_line("read"),
        )
    }

    /// The point a line of [`KeysPoint::to_line`]'s holds; `None` for any
    /// other line.
    pub fn from_line(line: &str) -> Option<KeysPoint> {
        let rest = line.trim().strip_prefix("[tenancy-keys-point]")?;
        let (head, read) = rest.split_once("[tenancy-phase]")?;
        let words: BTreeMap<&str, &str> = head.split_whitespace().filter_map(|w| w.split_once('=')).collect();
        let get = |k: &str| words.get(k).copied();
        let num = |k: &str| get(k)?.parse::<u64>().ok();
        let size = |k: &str| usize::try_from(num(k)?).ok();
        let opt = |k: &str| -> Option<Option<u64>> {
            match get(k)? {
                "-" => Some(None),
                v => v.parse().ok().map(Some),
            }
        };
        Some(KeysPoint {
            realms: u32::try_from(num("realms")?).ok()?,
            namespaces: u32::try_from(num("namespaces")?).ok()?,
            arm: KeyArm::parse(get("arm")?)?,
            cap: size("cap")?,
            live: size("live")?,
            rss_source: get("rss_source")?.to_string(),
            rss_booted_kib: opt("rss_booted_kib")?,
            rss_seeded_kib: opt("rss_seeded_kib")?,
            seed_secs: get("seed_secs")?.parse().ok()?,
            segments: size("segments")?,
            resident: size("resident")?,
            derived_resident: size("derived_resident")?,
            realm_keys_min: size("realm_keys_min")?,
            realm_keys_max: size("realm_keys_max")?,
            realms_without_keys: size("realms_without_keys")?,
            lookups: num("lookups")?,
            derived_first: num("derived_first")?,
            evicted_first: num("evicted_first")?,
            derived: num("derived")?,
            evicted: num("evicted")?,
            rotation: num("rotation")?,
            traced: num("traced")?,
            traced_opened: num("traced_opened")?,
            traced_derived: num("traced_derived")?,
            traced_evicted: num("traced_evicted")?,
            read: Phase::from_line(&format!("[tenancy-phase]{read}"), "read")?,
        })
    }
}

/// What a keys point must show to be quoted for its arm. `None` — it does;
/// otherwise why not.
///
/// - every graph was read from a segment file, every marked read was traced
///   and opened a value sealed at rest, and nothing failed;
/// - the roomy arm held every namespace's key, derived, once each had been
///   written; neither the probe's second pass nor the marked reads derived
///   or evicted any;
/// - the pressed arm's marked reads derived keys the ring had let go, and
///   evicted others to hold them, as the probe's second pass did, and the
///   ring held no more than its cap.
pub fn refuted_keys(p: &KeysPoint) -> Option<String> {
    if p.read.errors > 0 {
        return Some(format!("{} read(s) failed: {}", p.read.errors, p.read.error));
    }
    if p.read.ops == 0 {
        return Some("no read completed".into());
    }
    if p.segments == 0 {
        return Some("the graphs were read from no segment file: no read opened a value sealed at rest".into());
    }
    if p.traced != p.rotation {
        return Some(format!("{} of the {} marked reads were traced", p.traced, p.rotation));
    }
    if p.traced_opened < p.rotation {
        return Some(format!(
            "the {} marked reads opened {} value(s) sealed at rest: a read that opens none fetches no key",
            p.rotation, p.traced_opened
        ));
    }
    let namespaces = p.realms as usize * p.namespaces as usize;
    match p.arm {
        KeyArm::Roomy => {
            if p.derived_resident != namespaces {
                return Some(format!(
                    "the key ring held {} namespace keys for {namespaces} namespaces under a cap of {} that holds every \
                     one",
                    p.derived_resident, p.cap
                ));
            }
            if p.derived > 0 || p.evicted > 0 {
                return Some(format!(
                    "the probe's second pass derived {} key(s) and evicted {} under a cap that holds every one",
                    p.derived, p.evicted
                ));
            }
            if p.traced_derived > 0 || p.traced_evicted > 0 {
                return Some(format!(
                    "the marked reads derived {} key(s) and evicted {} under a cap that holds every one",
                    p.traced_derived, p.traced_evicted
                ));
            }
        }
        KeyArm::Pressed => {
            if p.traced_derived == 0 || p.traced_evicted == 0 {
                return Some(format!(
                    "the marked reads derived {} key(s) and evicted {} with {} live keys under a cap of {}: the cap \
                     did not press the reads",
                    p.traced_derived, p.traced_evicted, p.live, p.cap
                ));
            }
            if p.derived == 0 || p.evicted == 0 {
                return Some(format!(
                    "the probe's second pass derived {} key(s) and evicted {} with {} live keys under a cap of {}: the \
                     cap did not press",
                    p.derived, p.evicted, p.live, p.cap
                ));
            }
            if p.resident > p.cap {
                return Some(format!("the key ring held {} keys, past its cap of {}", p.resident, p.cap));
            }
        }
    }
    None
}

/// How the keys measurement runs.
#[derive(Debug, Clone)]
pub struct KeysOptions {
    /// The realm counts.
    pub realms: Vec<u32>,
    /// The namespace counts each realm declares; every pair of the two is a
    /// point.
    pub namespaces: Vec<u32>,
    /// Rounds; in each every point runs once under each arm.
    pub rounds: usize,
    /// The short read's clients, each sending its statements to its share
    /// of the [`rotation`]'s sessions in turn.
    pub clients: usize,
    /// The statements a second they offer between them.
    pub rate: f64,
    /// The short read's timed window, seconds.
    pub secs: f64,
}

/// Run the keys measurement, each point in a process of its own — `exe` with
/// `--keys-point <realms> <namespaces> <arm>` — and print its table. Returns
/// how many points were not quoted.
pub fn run_keys(exe: &Path, opts: &KeysOptions) -> Result<usize, String> {
    println!(
        "# tenancy --keys: realms {:?} x namespaces {:?}, every value sealed under its namespace's key, on a paged \
         server whose graphs are read from segment files, so a read opens what it reads under its namespace's key; \
         roomy: the key ring holds every live key; pressed: it holds {}, the fewest the server takes, where that is \
         fewer than the live keys; every graph stays open in both; the short read: {} client(s) sending their \
         statements in turn to a session on each of up to {ROTATION_MAX} graphs, {}/s between them for {} s; {} \
         round(s), points and arms interleaved; build={} engram={}",
        opts.realms,
        opts.namespaces,
        engram_server::config::MIN_RESIDENT_KEYS,
        opts.clients,
        opts.rate,
        opts.secs,
        opts.rounds,
        if cfg!(debug_assertions) { "debug" } else { "release" },
        engram::VERSION,
    );
    let mut points: Vec<(u32, u32)> = Vec::new();
    for &r in &opts.realms {
        for &k in &opts.namespaces {
            points.push((r, k));
        }
    }
    let mut got: BTreeMap<(u32, u32, KeyArm), Vec<KeysPoint>> = BTreeMap::new();
    let mut refused = 0usize;
    for round in 0..opts.rounds {
        let mut order = points.clone();
        if round % 2 == 1 {
            order.reverse();
        }
        for &(r, k) in &order {
            let mut arms = vec![KeyArm::Roomy];
            if pressable(r, k) {
                arms.push(KeyArm::Pressed);
            }
            if round % 2 == 1 {
                arms.reverse();
            }
            for arm in arms {
                let out = std::process::Command::new(exe)
                    .args([
                        "--keys-point",
                        &r.to_string(),
                        &k.to_string(),
                        arm.name(),
                        "--clients",
                        &opts.clients.to_string(),
                        "--rate",
                        &opts.rate.to_string(),
                        "--secs",
                        &opts.secs.to_string(),
                        "--round",
                        &round.to_string(),
                    ])
                    .stderr(std::process::Stdio::inherit())
                    .output()
                    .map_err(|e| format!("{}: {e}", exe.display()))?;
                let text = String::from_utf8_lossy(&out.stdout);
                let Some(p) = text.lines().find_map(KeysPoint::from_line) else {
                    refused += 1;
                    eprintln!(
                        "[tenancy] NOT QUOTED: {r} x {k}, {}, round {round}: the point's process ended {} with no point \
                         line",
                        arm.name(),
                        out.status
                    );
                    continue;
                };
                if let Some(why) = refuted_keys(&p) {
                    refused += 1;
                    eprintln!("[tenancy] NOT QUOTED: {r} x {k}, {}, round {round}: {why}", arm.name());
                    continue;
                }
                eprintln!("{}", p.to_line());
                got.entry((r, k, arm)).or_default().push(p);
            }
        }
    }
    let spread = |v: &[f64], places: usize| {
        let (m, lo, hi) = floor::median_range(v);
        format!("{m:.places$} ({lo:.places$}–{hi:.places$})")
    };
    let source = got.values().flatten().next().map_or("none".to_string(), |p| p.rss_source.clone());
    println!();
    println!(
        "## the process's memory read as {source}; the probe looks every namespace's key up through the ring itself, \
         twice, by no statement, and its second pass is quoted: it is no workload's miss rate; the marked reads are \
         one more read of each graph the timed reads rotate over, in their order, traced, and what they derived and \
         evicted is the reads' own; latencies in µs; each a median of the rounds with its range"
    );
    println!(
        "| realms x namespaces | arm | rounds | key cap (live keys) | resident (namespace keys) | keys a realm, \
         fewest–most (realms with none) | probe: keys derived / lookups | probe: evicted | written MiB | KiB a \
         namespace | graphs read | read p50 | read p99 | read p99.9 | marked reads: values opened | marked reads: \
         keys derived | marked reads: evicted |"
    );
    println!("|---|---|---:|---|---|---|---|---|---|---|---:|---|---|---|---|---|---|");
    for &(r, k) in &points {
        for arm in [KeyArm::Roomy, KeyArm::Pressed] {
            if arm == KeyArm::Pressed && !pressable(r, k) {
                continue;
            }
            let Some(ps) = got.get(&(r, k, arm)) else {
                println!("| {r} x {k} | {} | 0 | not quoted | | | | | | | | | | | | | |", arm.name());
                continue;
            };
            let col = |pick: &dyn Fn(&KeysPoint) -> Option<f64>, places: usize| {
                let v: Vec<f64> = ps.iter().filter_map(pick).collect();
                if v.is_empty() { "-".to_string() } else { spread(&v, places) }
            };
            println!(
                "| {r} x {k} | {} | {} | {} ({}) | {} ({}) | {}–{} ({}) | {} / {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                arm.name(),
                ps.len(),
                ps[0].cap,
                ps[0].live,
                col(&|p| Some(p.resident as f64), 0),
                col(&|p| Some(p.derived_resident as f64), 0),
                ps.iter().map(|p| p.realm_keys_min).min().unwrap_or(0),
                ps.iter().map(|p| p.realm_keys_max).max().unwrap_or(0),
                col(&|p| Some(p.realms_without_keys as f64), 0),
                col(&|p| Some(p.derived as f64), 0),
                ps[0].lookups,
                col(&|p| Some(p.evicted as f64), 0),
                col(&|p| p.rss_seeded_kib.map(|k| k as f64 / 1024.0), 1),
                col(&|p| Some((p.rss_seeded_kib? as f64 - p.rss_booted_kib? as f64) / p.lookups.max(1) as f64), 1),
                ps[0].rotation,
                col(&|p| Some(p.read.p50 as f64), 0),
                col(&|p| Some(p.read.p99 as f64), 0),
                col(&|p| Some(p.read.p999 as f64), 0),
                col(&|p| Some(p.traced_opened as f64), 0),
                col(&|p| Some(p.traced_derived as f64), 0),
                col(&|p| Some(p.traced_evicted as f64), 0),
            );
        }
    }
    let _ = std::io::stdout().flush();
    Ok(refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sweep point of `realms` tenants under the default caps whose
    /// statement limiter kept tallies for `tracked` realms after the second
    /// pass, every other figure a small one that breaks no cap.
    fn point_tracking(realms: u32, tracked: usize) -> Point {
        let line = format!(
            "[tenancy-point] realms={realms} namespaces=1 people=2 caps=default rss_source=none rss_start_kib=- \
             rss_booted_kib=- rss_seeded_kib=- rss_touched_kib=- seed_secs=0.1 keys_cap=64 keys_resident=2 \
             keys_resident_touched=2 graphs_cap=16 graphs_share=1 tenant_graphs=1 tenant_graphs_touched=1 \
             realm_graphs_max=1 realm_graphs_max_touched=1 realms_past_share=0 realms_kept_past_share=0 \
             graphs_opened=1 graphs_dropped=0 realm_shares_held=0 realms_with_graphs=1 principals_cap=32 \
             principals_tracked={realms} principals_tracked_touched={realms} realms_cap=96 realms_tracked={tracked} \
             realms_tracked_touched={tracked} throttle_cap=1024 throttle_sources=1 throttle_principals=1 \
             throttle_pairs=1"
        );
        Point::from_line(&line).expect("a point line")
    }

    /// The statement limiter keeps no realm's tally while one realm is
    /// served: a realm's limits apply only from two realms served
    /// (`engram_authz::RealmsServed::divided`). So the sweep's note does not
    /// read a one-realm point's empty realm table as tallies kept for fewer
    /// realms than were served, its overflow turning over (ledger L-1646);
    /// and a point of two realms or more that did keep fewer is still the
    /// one it names.
    #[test]
    fn the_sweeps_note_reads_no_realm_tally_at_one_realm_as_overflow() {
        let one = point_tracking(1, 0);
        let two = point_tracking(2, 2);
        let note = realm_tallies_note(&[&one, &two], 32);
        assert!(
            !note.contains("fewer realms than were served"),
            "a one-realm point, whose limiter keeps no realm tally by design, read as overflow: {note}"
        );
        assert!(note.contains("two realms"), "the note says from how many realms tallies are kept: {note}");
        let short = point_tracking(1_000, 900);
        let note = realm_tallies_note(&[&one, &two, &short], 32);
        assert!(note.contains("fewer realms than were served at 1000 realms"), "{note}");
        let alone = realm_tallies_note(&[&one], 32);
        assert!(!alone.contains("fewer realms than were served"), "{alone}");
        assert!(!alone.contains("kept every realm's tally"), "a sweep of one realm kept no tally to keep: {alone}");
    }

    #[test]
    fn a_quiet_clients_oversleep_is_its_own_and_a_stall_is_the_servers() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        // On time: from when it was sent, which is when its client woke.
        assert_eq!(charged_from(t + ms(10), t + ms(11), false), t + ms(11));
        // Late behind a statement the server held: from when it was due.
        assert_eq!(charged_from(t + ms(10), t, true), t + ms(10), "a stall was not charged to the server");
        // Late because its client overslept past it: from when the client
        // woke, the 15 ms before that being the client's.
        assert_eq!(charged_from(t + ms(10), t + ms(25), true), t + ms(25), "a client's oversleep was charged to the server");
    }

    /// The sweep's memory columns are the figure the server's memory
    /// governor holds to its ceiling, read through the server's own reader
    /// and named as it names it: the resident set on Linux (`statm`), the
    /// private commit on Windows (`private-commit`), the physical footprint
    /// on macOS (`phys-footprint`). Each of the three has one, so a figure is
    /// read there, of this process and never zero: a read that broke would
    /// otherwise print the sweep's memory columns as nothing, silently.
    ///
    /// The name alone is not the figure: a reader that read and scaled
    /// `statm` itself again, in pages it assumed to be 4 KiB, would carry the
    /// server's name and report a quarter or a sixteenth of the figure under
    /// 16 or 64 KiB pages; one that read the working set under the name of
    /// the private commit would report another figure. So the value is held
    /// too: the sweep's read, taken between two of the server's, must lie
    /// between them, to within a slack of 4 MiB. A test process alone can be
    /// smaller than that, and a sixteenth of it inside the slack, so the
    /// check holds 64 MiB of written memory while it reads. Other tests in
    /// this binary allocate as they run, so a read whose two brackets are
    /// further apart than the slack is taken again.
    #[test]
    fn the_sweeps_memory_figure_is_the_one_the_server_governs_by() {
        /// How far the process's memory may move across three reads taken
        /// back to back, and the sweep's read stray past the server's two.
        const SLACK_KIB: u64 = 4 * 1024;
        // Written, not only reserved, so every platform's figure counts it.
        let ballast = std::hint::black_box(vec![0x5au8; 64 << 20]);
        let server = engram_server::process_memory_bytes().map(|(_, figure)| figure);
        let read = rss_kib();
        assert_eq!(
            read.map(|(_, figure)| figure),
            server,
            "the sweep reads another figure of the process's memory than the server's governor does"
        );
        if !cfg!(any(target_os = "linux", windows, target_os = "macos")) {
            return;
        }
        let (kib, figure) = read.expect("no figure was read where the server has a reader");
        assert!(kib > 0, "a figure of nothing from {figure}");
        let server_kib = || {
            let (bytes, _) = engram_server::process_memory_bytes().expect("the server's reader read nothing");
            u64::try_from(bytes).expect("a process's memory fits in u64") / 1024
        };
        let mut last = None;
        for _ in 0..200 {
            let before = server_kib();
            let (kib, _) = rss_kib().expect("the sweep's reader read nothing");
            let after = server_kib();
            let (low, high) = (before.min(after), before.max(after));
            if high - low > SLACK_KIB {
                // Something allocated or freed a lot meanwhile: no bracket.
                continue;
            }
            if kib + SLACK_KIB >= low && kib <= high + SLACK_KIB {
                return;
            }
            last = Some((before, kib, after));
        }
        drop(ballast);
        match last {
            Some((before, kib, after)) => panic!(
                "the sweep read {kib} KiB of {figure} between the server's {before} KiB and {after} KiB: it reads \
                 another figure, or scales it otherwise, than the server's governor does"
            ),
            None => panic!("the process's memory moved by more than {SLACK_KIB} KiB across every read of 200"),
        }
    }
}
