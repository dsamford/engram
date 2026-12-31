//! A database that is opened, used in-process, served, and CLOSED — without
//! its process ending.
//!
//! # What this is
//!
//! [`run_server_with_config`](crate::run_server_with_config) boots a database
//! and then accepts connections for the life of the process. A [`Host`] is
//! the same boot — the same key ring, audit trail, administration, graph
//! resolver, maintenance, flusher and engine workers, built by the same
//! function — held as a value:
//!
//! * [`Host::connect`] opens an **in-process connection**: a session on the
//!   engine's workers that speaks the same protocol a socket does, over a
//!   channel instead of a wire. Nothing about a statement is decided by
//!   which of the two it arrived on — authorization, limits, the audit
//!   trail, transactions, the hold on a reply until what it read is durable
//!   — because it is ONE protocol machine and one worker loop, not a second
//!   implementation kept in step with the first.
//! * [`Host::serve`] starts a Bolt listener over the same database, and
//!   returns a handle that stops it.
//! * [`Host::shutdown`] stops everything, in the order that keeps every
//!   promise the database made: no new work, every statement already taken
//!   answered, the WAL synced, the audit trail beaconed, every thread joined.
//!
//! # What an in-process connection costs
//!
//! One hand-off to an engine worker and one back, per message: the caller
//! queues its message for its session itself, as a socket's reader does, and
//! whichever worker is idle takes it. That is the price of the guarantees
//! above being the SAME guarantees: a statement run on the caller's own
//! thread would have to re-create the worker's clock, its planner settings,
//! its panic isolation and its reply hold, and the first three have each
//! been got wrong once in this tree by a caller that thought it had
//! configured the engine it was running on.
//!
//! # A stop, and the statements it finds running
//!
//! A stop does not interrupt a statement at once. Every statement the
//! engine was given before it is answered: a socket's reader that sees the
//! stop goes without stopping its connection's statements, and a worker
//! inside a statement finishes it. [`Host::shutdown`] waits a grace period
//! for that; what is still running when the grace is over is cancelled, and
//! what has not begun begins cancelled, each answered as terminated by the
//! close. A cancelled statement stops at the engine's next check, so
//! the grace bounds the close — and should one not stop, the close says
//! which threads are still running rather than pretending they are not, and
//! a caller that is told a writer may still be running must not release the
//! data directory's lock under it.

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::BoltServer;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::control::{Control, FatalPolicy};
use crate::{Booted, ConnectionStops, Origin, Route, ServerConfig, Serving, ToEngine};

/// How long a close waits, once its grace is over and it has cancelled what
/// still runs, for the engine workers to stop: the engine's next check, and
/// the cancelled statement's failure answered.
const AFTER_CANCEL: Duration = Duration::from_secs(2);

/// How a [`Host`] is started, beyond its [`ServerConfig`].
#[derive(Debug, Clone)]
pub struct HostOptions {
    /// What a durability failure does. [`FatalPolicy::Poison`] by default: a
    /// host is an embedding, and losing a disk is not the application's
    /// reason to die. The server binary asks for [`FatalPolicy::Abort`].
    pub fatal: FatalPolicy,
    /// The address the database will be served on, when that is known at
    /// boot: the bind is checked against the security configuration and the
    /// boot's audit record names what serving there weakens. `None` for a
    /// database that starts with no listener.
    pub serve_on: Option<SocketAddr>,
    /// How often a reader blocked on a quiet socket looks for a stop — the
    /// bound on how long an idle connection can hold a close up. See
    /// [`Control::stop_poll`].
    pub stop_poll: Duration,
    /// Whether the boot consults the process's environment for the
    /// `ENGRAM_*` variables the server binary honours. `false` by default: a
    /// database that is embedded runs with what its caller said, whatever a
    /// shell left set.
    pub read_environment: bool,
    /// [`Control::handoff_spin`]: how many times an in-process caller, and
    /// the worker that served it, look for the next message before parking.
    pub handoff_spin: u32,
}

impl Default for HostOptions {
    fn default() -> Self {
        HostOptions {
            fatal: FatalPolicy::Poison,
            serve_on: None,
            stop_poll: Duration::from_millis(500),
            read_environment: false,
            handoff_spin: crate::control::DEFAULT_HANDOFF_SPIN,
        }
    }
}

/// Why an in-process connection, or a call on one, was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The database is closing or closed.
    Closed,
    /// A durability failure poisoned the database; the reason is the first
    /// failure's.
    Poisoned(String),
    /// The connection was closed by the engine: the session ended (a
    /// protocol refusal, a panic inside a statement, a reply withheld
    /// because its audit record did not become durable), or the engine
    /// workers have stopped.
    ConnectionClosed,
    /// The reply did not arrive within the time allowed.
    TimedOut,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Closed => f.write_str("the database is closed"),
            Refused::Poisoned(why) => write!(f, "the database is poisoned: {why}"),
            Refused::ConnectionClosed => f.write_str("the connection was closed by the engine"),
            Refused::TimedOut => f.write_str("the reply did not arrive in time"),
        }
    }
}

impl std::error::Error for Refused {}

/// What a [`Host::shutdown`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    /// The threads still running when the wait ended, by name. Empty when
    /// the stop is complete. Non-empty means something may still write: the
    /// caller must not release the data directory's lock.
    pub still_running: Vec<String>,
    /// Whether the audit trail confirmed a beacon for its last records.
    /// `None` when the database keeps no audit trail.
    pub audit_beaconed: Option<bool>,
    /// Whether the database closed with everything it appended durable:
    /// the final WAL sync succeeded, and the log had refused no write
    /// before it. A sync that fails here poisons the database (or aborts,
    /// under [`FatalPolicy::Abort`]).
    pub synced: bool,
}

impl ShutdownReport {
    /// Whether everything stopped: every thread joined, the WAL synced, and
    /// the audit trail (if any) beaconed.
    pub fn complete(&self) -> bool {
        self.still_running.is_empty() && self.synced && self.audit_beaconed != Some(false)
    }
}

struct Inner {
    ctl: Arc<Control>,
    serving: Arc<Serving>,
    store: Store,
    realm: Realm,
    ns: Namespace,
    graphs: crate::GraphCache,
    security: Option<Arc<crate::config::SecurityConfig>>,
    authenticates: bool,
    /// The key ring, whose key table the close gives back.
    keys: Option<Arc<engram_crypto::KeyRing>>,
    /// The weakened defaults the boot reported.
    weakened: Vec<String>,
    /// The statement limiter and the LOGON throttle, read for their sizes.
    limits: Option<Arc<engram_authz::Limiter>>,
    throttle: Option<Arc<Mutex<engram_authz::LoginThrottle>>>,
    /// Its own count of its maintenance's refresh passes.
    maintenance_passes: Arc<std::sync::atomic::AtomicU64>,
    /// Its own counts of the replies its audit-release thread held past
    /// their records' wait, and withheld.
    audit_closes: Arc<crate::AuditCloses>,
    /// Its own count of the range-index sidecars its maintenance wrote.
    range_sidecars_persisted: Arc<std::sync::atomic::AtomicU64>,
    /// Where its stop writes the range-index files a start would refuse, and
    /// how old one may be, in seconds.
    range_files_at_stop: Option<(std::path::PathBuf, u64)>,
    /// Its own count of the passes its settled ticks made through a graph's
    /// vector indexes.
    vector_sidecar_passes: Arc<std::sync::atomic::AtomicU64>,
    /// What the boot gave its workers' statement caches together.
    statement_cache_budget: Option<u64>,
    /// The program's own backups ([`Host::backup`]), one at a time.
    own_backups: Option<crate::admin::OwnBackups>,
    /// Set by the first shutdown: nothing new is started after it.
    closing: AtomicBool,
    /// The graphs, the log, the segment files and the key table are let go of
    /// ([`Host::let_go`]).
    let_go: AtomicBool,
    /// The report of the shutdown that ran, kept so a second call (a `Drop`
    /// after an explicit close) answers the same thing without stopping twice.
    report: Mutex<Option<ShutdownReport>>,
    /// In-process connections open now.
    in_process: AtomicUsize,
}

/// A booted database: see the module documentation.
///
/// Cheap to clone; every clone is the same database.
#[derive(Clone)]
pub struct Host {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host")
            .field("coordinate", &(self.inner.realm.0, self.inner.ns.0))
            .field("authenticates", &self.inner.authenticates)
            .field("closing", &self.inner.closing.load(Ordering::Relaxed))
            .finish()
    }
}

impl Host {
    /// Boot a database over the store `make_store` opens, with `cfg`.
    ///
    /// Everything [`run_server_with_config`](crate::run_server_with_config)
    /// does before it accepts, and nothing after: no listener is bound.
    /// Returns once the database is ready — its caches warmed, when
    /// `cfg.warm_caches` — or with the reason it could not start.
    pub fn start(
        make_store: impl FnOnce() -> (Store, Realm, Namespace) + Send + 'static,
        cfg: ServerConfig,
        opts: HostOptions,
    ) -> std::io::Result<Host> {
        let ctl = Control::new();
        ctl.set_fatal_policy(opts.fatal);
        ctl.set_stop_poll(opts.stop_poll);
        ctl.set_handoff_spin(opts.handoff_spin);
        let env = if opts.read_environment {
            crate::Env::PROCESS
        } else {
            crate::Env::NONE
        };
        let booted = match crate::boot(opts.serve_on, make_store, cfg, &ctl, env) {
            Ok(b) => b,
            Err(e) => {
                // A boot that failed half-way has started threads: ended
                // here, so a refused open leaves none behind — and when one
                // will not end, the error says so, because whoever holds the
                // data directory's lock must then keep it.
                ctl.stop();
                let still_running = ctl.join(Duration::from_secs(5));
                if still_running.is_empty() {
                    return Err(e);
                }
                return Err(std::io::Error::other(StartIncomplete {
                    why: e.to_string(),
                    still_running,
                }));
            }
        };
        let Booted {
            serving,
            store,
            realm,
            ns,
            graphs,
            security,
            authenticates,
            keys,
            weakened,
            limits,
            throttle,
            maintenance_passes,
            audit_closes,
            range_sidecars_persisted,
            range_files_at_stop,
            vector_sidecar_passes,
            statement_cache_budget,
            own_backups,
        } = booted;
        // A poisoning fails the log, whoever does the poisoning: the flusher
        // on a refused sync, a worker on a refused write, the program itself.
        let latched = store.clone();
        ctl.set_on_poison(move |why| {
            let _ = latched.declare_durability_lost(why);
        });
        Ok(Host {
            inner: Arc::new(Inner {
                ctl,
                serving,
                store,
                realm,
                ns,
                graphs,
                security,
                authenticates,
                keys,
                weakened,
                limits,
                throttle,
                maintenance_passes,
                audit_closes,
                range_sidecars_persisted,
                range_files_at_stop,
                vector_sidecar_passes,
                statement_cache_budget,
                own_backups,
                closing: AtomicBool::new(false),
                let_go: AtomicBool::new(false),
                report: Mutex::new(None),
                in_process: AtomicUsize::new(0),
            }),
        })
    }

    /// The control every thread of this database was started through.
    pub fn control(&self) -> &Arc<Control> {
        &self.inner.ctl
    }

    /// The store the database runs over.
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// The coordinate a session is bound to when it names none.
    pub fn default_coordinate(&self) -> (Realm, Namespace) {
        (self.inner.realm, self.inner.ns)
    }

    /// Whether sessions authenticate: the database was booted with a
    /// security configuration whose `[auth] mode` is `required`.
    pub fn authenticates(&self) -> bool {
        self.inner.authenticates
    }

    /// Every weakened default the boot reported, in the order it reported
    /// them: the lines it logged and, where it keeps an audit trail, the list
    /// on its configuration record (remediation plan M33). For a database
    /// with no security configuration only what bounds a statement whoever
    /// runs it — no row budget, no bound on unpulled results — and what the
    /// boot itself found, such as a metrics listener off loopback. A database
    /// booted with no listener is reported as one on loopback; what a
    /// listener served later adds is that listener's
    /// ([`ServerHandle::weakened`]).
    pub fn weakened(&self) -> &[String] {
        &self.inner.weakened
    }

    /// The security configuration the database runs under, if any.
    pub fn security(&self) -> Option<&Arc<crate::config::SecurityConfig>> {
        self.inner.security.as_ref()
    }

    /// Write the range-index files the next start would refuse, and build
    /// again (ledger L-2707): once a [`Host::shutdown_for_index_files`] has
    /// ended with nothing left running and everything it acknowledged durable.
    /// How many it wrote; `None`, with nothing written, before that, and after a
    /// [`Host::shutdown`], which lets go of all they are made of. It says in the
    /// log what it did, or why it wrote none.
    ///
    /// Then what that shutdown kept is let go of, whether files were written or
    /// not.
    ///
    /// Not a part of the shutdown: it may take a minute, for the next start
    /// alone. The server's process asks for it once everything that must be
    /// durable is, its directory's lock still held
    /// ([`crate::process::serve_until_stopped`]); a program that embeds a paged
    /// database may, before it lets go of the directory. A graph let go of as
    /// idle before the stop ([`ServerConfig::resident_graphs`]) has no index in
    /// memory and gets no file here: it keeps those it has, which a start
    /// judges as after a kill. Nothing in a database with no paged directory.
    pub fn write_index_files(&self) -> Option<usize> {
        // Held to the end, so that no other call lets go of it all meanwhile.
        let report = self.inner.report.lock().unwrap_or_else(|e| e.into_inner());
        let not = match report.as_ref() {
            None => Some("the database was not shut down"),
            Some(r) if !r.still_running.is_empty() => Some("something of the database still runs"),
            Some(r) if !r.synced => Some("its log was not synced"),
            Some(_) if self.inner.let_go.load(Ordering::Acquire) => Some("the database was let go of"),
            Some(_) => None,
        };
        let wrote = match (not, self.inner.range_files_at_stop.as_ref()) {
            (None, Some((dir, every))) => Some(self.write_index_files_in(dir, *every)),
            (None, None) => Some(0),
            (Some(why), place) => {
                if place.is_some() {
                    engram_observe::log_line!("[engram-server] stop: wrote 0 range-index file(s): {why}");
                }
                None
            }
        };
        if report.as_ref().is_some_and(|r| r.still_running.is_empty()) {
            self.let_go();
        }
        wrote
    }

    fn write_index_files_in(&self, dir: &std::path::Path, every: u64) -> usize {
        self.inner.store.phase(crate::RANGE_FILES_AT_STOP_PHASE);
        let ceiling_mb = engram_graph::interp::MEMORY_MAX_MB.load(Ordering::Relaxed);
        let read = &crate::process_memory::bytes;
        let done = crate::write_range_files_at_stop(&self.graphs(), dir, every, ceiling_mb, read);
        if let Some(line) = done.line() {
            engram_observe::log_line!("{line}");
        }
        let wrote = done.written;
        self.inner.range_sidecars_persisted.fetch_add(wrote as u64, Ordering::Release);
        wrote
    }

    /// Every graph held open now, in coordinate order. An idle graph past
    /// [`ServerConfig::resident_graphs`] — past its realm's share of it,
    /// under a security configuration — is dropped and opened again when a
    /// session next names it, so a graph built once need not be here.
    pub fn graphs(&self) -> Vec<Arc<Graph>> {
        // Held by coordinate, so already in coordinate order.
        self.inner.graphs.lock().unwrap_or_else(|e| e.into_inner()).graphs()
    }

    /// How many resolutions of the graph `(realm, ns)` — a session's HELLO
    /// or LOGON, an administration statement — wait now for another to make
    /// it ready to serve: none when it is not being made ready. This
    /// database's alone, where the process's count of such waits
    /// (`engram_server_graph_opening_waits_total`) moves with every
    /// database's; for tests that need a resolver parked on an opening.
    #[doc(hidden)]
    pub fn waiting_on_opening(&self, realm: Realm, ns: Namespace) -> usize {
        self.inner.graphs.lock().unwrap_or_else(|e| e.into_inner()).waiting_on((realm, ns))
    }

    /// The audit trail this database keeps, when it keeps one: for tests
    /// that slow a served trail's fsyncs ([`crate::audit::AuditHandle::delay_syncs`])
    /// to meet, on purpose, what a host whose disk stalls past the hold
    /// meets by chance (ledger L-1608).
    #[doc(hidden)]
    pub fn audit_trail(&self) -> Option<&crate::audit::AuditHandle> {
        self.inner.serving.audit.as_ref()
    }

    /// Principals the statement limiter tracks now, across its shards: at
    /// most `[limits] tracked_principals` of them, rounded up to a whole
    /// number for each shard, beside any past it that have a statement
    /// running. `None` where no limit is enforced.
    pub fn limiter_tracked(&self) -> Option<usize> {
        self.inner.limits.as_ref().map(|l| l.tracked())
    }

    /// Realms the statement limiter keeps tallies for now, and the most it
    /// keeps while nothing runs: its table's slots, claimed once each and
    /// never given back, and an overflow map past them that holds at most
    /// `[limits] tracked_principals` realms and turns over. `None` where no
    /// limit is enforced.
    pub fn limiter_realms_tracked(&self) -> Option<(usize, usize)> {
        self.inner.limits.as_ref().map(|l| (l.realms_tracked(), l.realms_cap()))
    }

    /// The LOGON throttle's entries now — sources, principals, and
    /// principals at a source — each kind at most its capacity
    /// ([`engram_authz::ThrottleConfig`]). `None` where sessions do not
    /// authenticate.
    pub fn throttle_sizes(&self) -> Option<[usize; 3]> {
        self.inner
            .throttle
            .as_ref()
            .map(|t| t.lock().unwrap_or_else(|e| e.into_inner()).sizes())
    }

    /// The derived-structure refresh passes this database's maintenance has
    /// finished: one for each realm a pass visited. The process's count
    /// (`engram_server_maintenance_refresh_runs_total`) adds up every
    /// database it runs; this one is this database's own, so a test running
    /// several in one process can wait on its own.
    pub fn maintenance_passes(&self) -> u64 {
        self.inner.maintenance_passes.load(Ordering::Acquire)
    }

    /// The replies this database withheld, closing their connections,
    /// because an audit record they followed did not become durable within
    /// the hold (under `fail_closed`, the default). The process's count
    /// (`engram_server_audit_withheld_total`) adds up every database it
    /// runs; this one is this database's own, so a test running several in
    /// one process can tell a close its own server made from another's
    /// (ledger L-1732).
    pub fn audit_withheld(&self) -> u64 {
        self.inner.audit_closes.withheld.load(Ordering::Acquire)
    }

    /// The audit records a reply of this database's waited on that did not
    /// become durable within the hold: this database's own, as
    /// [`Host::audit_withheld`] is, beside the process's
    /// `engram_server_audit_hold_timeouts_total`.
    pub fn audit_hold_timeouts(&self) -> u64 {
        self.inner.audit_closes.hold_timeouts.load(Ordering::Acquire)
    }

    /// [`Host::audit_hold_timeouts`] by why, each with its name in
    /// [`crate::AUDIT_HOLD_CAUSES`]: still unanswered at the hold's end, the
    /// trail refused the record, or the trail had gone (ledger L-2552).
    pub fn audit_hold_timeouts_by_cause(&self) -> Vec<(&'static str, u64)> {
        crate::AUDIT_HOLD_CAUSES
            .iter()
            .zip(&self.inner.audit_closes.by_cause)
            .map(|(cause, n)| (*cause, n.load(Ordering::Acquire)))
            .collect()
    }

    /// [`Host::audit_hold_timeouts`] by the kind of event the record was,
    /// each with its name in [`engram_bolt::TICKET_KINDS`] (ledger L-2552).
    pub fn audit_hold_timeouts_by_kind(&self) -> Vec<(&'static str, u64)> {
        engram_bolt::TICKET_KINDS
            .iter()
            .zip(&self.inner.audit_closes.by_kind)
            .map(|(kind, n)| (*kind, n.load(Ordering::Acquire)))
            .collect()
    }

    /// The range-index sidecars this database's maintenance has written: on
    /// a quiescent tick, every declared index's, and on a settled one, each
    /// whose file the graph's sealed set has moved past. Counted once a file
    /// is in place. A test that holds what is on disk to what a stop wrote
    /// tells the maintenance's writes from any other by it: a compaction
    /// that moves the sealed set while the server serves has the next tick
    /// write a graph's files again (ledger L-1734).
    pub fn range_sidecars_persisted(&self) -> u64 {
        self.inner.range_sidecars_persisted.load(Ordering::Acquire)
    }

    /// The passes this database's settled ticks made through a graph's
    /// vector indexes, each reading every index's definition and writing the
    /// bases not written, or ending on a write that failed (ledger L-2449).
    /// A tick that finds a graph's commits where its last pass left them, and
    /// every built index's base written, makes none: an idle server reads
    /// nothing tick after tick.
    pub fn vector_sidecar_passes(&self) -> u64 {
        self.inner.vector_sidecar_passes.load(Ordering::Acquire)
    }

    /// The bytes the boot gave every engine worker's statement cache to
    /// hold together, divided among the tenants served: the
    /// [`crate::auto_statement_cache_bytes`] of the memory its configuration
    /// names for the budgets ([`crate::budget_memory_named`]). `None` where
    /// no statement cache is kept (`statement_cache` is 0). No gauge reports
    /// it; for tests that hold the boot to the memory its budgets are sized
    /// from (ledger L-1696), as [`Host::graphs`] shows the adjacency entry
    /// budget each graph was handed.
    #[doc(hidden)]
    pub fn statement_cache_budget(&self) -> Option<u64> {
        self.inner.statement_cache_budget
    }

    /// Why the database is poisoned, when a durability failure has poisoned
    /// it. Nothing is answered after that; close it and open it again.
    pub fn poisoned(&self) -> Option<String> {
        self.inner
            .ctl
            .poisoned()
            .then(|| self.inner.ctl.poison_reason().unwrap_or_default())
    }

    /// Whether a shutdown has begun.
    pub fn closing(&self) -> bool {
        self.inner.closing.load(Ordering::Acquire)
    }

    /// In-process connections open now.
    pub fn in_process_connections(&self) -> usize {
        self.inner.in_process.load(Ordering::Relaxed)
    }

    fn admit(&self) -> Result<(), Refused> {
        if self.closing() || self.inner.ctl.stopping() {
            return Err(Refused::Closed);
        }
        if let Some(why) = self.poisoned() {
            return Err(Refused::Poisoned(why));
        }
        Ok(())
    }

    /// Back the paged store up to the new or empty directory `to` while it
    /// runs, and answer what the backup holds once it is whole: what `BACKUP
    /// STORE` does, for the program that holds the database. One at a time.
    ///
    /// Refused where sessions authenticate: there a backup is a right, and on
    /// the record as whoever asked for it. A close ends a backup that runs, and
    /// leaves it marked incomplete.
    pub fn backup(&self, to: &str) -> Result<crate::paged_backup::PagedManifest, crate::admin::NotBackedUp> {
        use crate::admin::NotBackedUp;
        self.admit().map_err(NotBackedUp::Refused)?;
        if self.inner.authenticates {
            return Err(NotBackedUp::Authenticates);
        }
        let own = self.inner.own_backups.as_ref().ok_or(NotBackedUp::NotPaged)?;
        own.run(to).map_err(|e| match e {
            // What a close cut short is told as the close.
            NotBackedUp::Failed(_) if self.closing() => NotBackedUp::Refused(Refused::Closed),
            other => other,
        })
    }

    /// Open an in-process connection: a session on an engine worker, fed
    /// protocol bytes ([`Connection::send`]) and typed calls
    /// ([`Connection::call`]) over a channel.
    ///
    /// The session is what a socket's is — it starts at the handshake, it
    /// logs on where the database authenticates — and it is told it is a
    /// loopback peer, which is what it is. Its LOGONs are throttled under a
    /// source of their own, which no socket's peer can be: a loopback
    /// client's failed LOGONs never hold back the program's, nor the other
    /// way round. Every in-process connection is the program, so that source
    /// is not counted against the accounts it fails: one caller's failures
    /// against many accounts hold back no other caller's LOGON, while each
    /// account's own failures back it off as they do anywhere. It keeps the
    /// local privileges in every profile: it presents the bootstrap token,
    /// and administers, without TLS, since it crosses no socket (decision
    /// D11) — where a loopback socket keeps them only under `profile =
    /// "development"`. So a client the program relays is
    /// [`Host::connect_forwarded`]'s, counted under its label and holding
    /// neither. It holds no socket and no thread, so it takes no place
    /// under the connection caps (`max_connections`, a realm's share of it,
    /// `connections_per_principal`); the statement limits apply to it as to
    /// any session.
    pub fn connect(&self) -> Result<Connection, Refused> {
        self.connect_from(Origin::InProcess)
    }

    /// Open an in-process connection on behalf of a client the program
    /// reached by some other way — a gateway's — named by `label`: its
    /// LOGONs are throttled under `forwarded:<label>`, apart from every
    /// socket's, every other label's and the program's own in-process ones.
    /// A label that is an address is counted as a socket's peer address is
    /// ([`engram_authz::source_prefix`]): an IPv6 client's by its /64, so a
    /// program that labels its clients by address has every address of one
    /// /64 held as one source, as a listener would. The session's records
    /// name the label whole, as a socket's name its peer's whole address.
    ///
    /// It is never a loopback peer, whatever `label` says: the bootstrap
    /// token is refused on it, and so is administration without TLS. It
    /// takes its place under the per-principal and per-realm connection
    /// caps as a socket's session does.
    pub fn connect_forwarded(&self, label: impl Into<String>) -> Result<Connection, Refused> {
        self.connect_from(Origin::Forwarded(label.into()))
    }

    fn connect_from(&self, origin: Origin) -> Result<Connection, Refused> {
        self.admit()?;
        let serving = &self.inner.serving;
        let id = self.inner.ctl.next_connection_id();
        let (reply, from) = channel::<Vec<u8>>();
        // Random, as a socket's is: the id a client is told names nothing
        // about how many sessions the database has seen.
        let client_id = crate::client_connection_id().ok_or(Refused::ConnectionClosed)?;
        // The connection's own way to the workers, which it sends to as a
        // socket's reader does: no thread between the caller and them.
        let route = Route::new_in_process(&serving.dispatch);
        // No lane, so nothing to class: an in-process connection's turns
        // never take it.
        let stops = ConnectionStops::new(id, Arc::clone(&serving.statements), false);
        // Refused once the dispatch is stopping: the `Open` is dropped, and
        // with it the reply channel.
        let opened = route.send(ToEngine::Open {
            id,
            client_id,
            tls: false,
            origin,
            pre: None,
            reply,
            inflight: Arc::new(AtomicUsize::new(0)),
            // No writer: the caller has each reply as it is produced.
            unwritten: None,
        });
        if !opened || !serving.dispatch.opened(id, &route) {
            // No worker will take its `Closed`, which is what forgets it.
            serving.statements.forget(id);
            return Err(Refused::Closed);
        }
        self.inner.in_process.fetch_add(1, Ordering::Relaxed);
        // Statements may arrive from here on, as from a listener's accept
        // loop: the unread pass's grace runs from the first
        // (`engram_graph::SERVING_SINCE`).
        engram_graph::note_serving_began();
        Ok(Connection {
            id,
            route,
            stops: Mutex::new(stops),
            from,
            host: Arc::clone(&self.inner),
        })
    }

    /// Serve the database on `listener`, over Bolt, until the returned handle
    /// is shut down or the database closes.
    ///
    /// The bind is checked against the security configuration first — a
    /// plaintext listener off loopback is refused unless the configuration
    /// allows it — exactly as the server binary checks its own. What serving
    /// there weakens beyond what the boot reported is then said, and put on
    /// the audit trail, before anything is accepted
    /// ([`ServerHandle::weakened`]). A database with no security
    /// configuration has nothing to check the bind against, and serves
    /// plaintext to whoever reaches it: off loopback that is said too
    /// ([`crate::unsecured_listener_weakened`]), with no trail to record it on.
    pub fn serve(&self, listener: TcpListener) -> std::io::Result<ServerHandle> {
        self.admit().map_err(std::io::Error::other)?;
        let addr = listener.local_addr()?;
        let weakened = match self.inner.security.as_ref() {
            Some(sec) => {
                sec.check_bind(addr).map_err(std::io::Error::other)?;
                self.listener_weakened(sec, addr)?
            }
            // The program asked to serve it there, and that is said all the
            // same, as a metrics listener off loopback is (ledger L-1437).
            None => {
                let lines: Vec<String> = crate::unsecured_listener_weakened(addr)
                    .into_iter()
                    .filter(|w| !self.inner.weakened.contains(w))
                    .collect();
                for w in &lines {
                    engram_observe::log_warn!("[engram-server] WEAKENED DEFAULT: {w}");
                }
                lines
            }
        };
        // The accept loop blocks in `accept`. A listener handed over in
        // non-blocking mode would return from it at once, for ever.
        listener.set_nonblocking(false)?;
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let (serving, ctl) = (Arc::clone(&self.inner.serving), Arc::clone(&self.inner.ctl));
        let (thread_stop, thread_done) = (Arc::clone(&stop), Arc::clone(&done));
        self.inner.ctl.spawn(format!("accept-{addr}"), move || {
            crate::accept_loop_until(listener, &serving, &ctl, Some(&thread_stop));
            thread_done.store(true, Ordering::Release);
        })?;
        Ok(ServerHandle {
            addr,
            stop,
            done,
            ctl: Arc::clone(&self.inner.ctl),
            tls: self.inner.serving.tls.is_some(),
            weakened,
        })
    }

    /// What serving on `addr` weakens that the boot did not report
    /// (remediation plan M33). A database booted with no listener — an
    /// embedding — was reported as one on loopback, so a listener elsewhere
    /// can serve plaintext, or no authentication, to other machines, and the
    /// boot's lines name an address nothing listens on. Each line is said as
    /// the boot says its own, and recorded on the audit trail as a
    /// configuration record naming the listener, durable before it accepts:
    /// a listener whose record the trail, failing closed, does not take is
    /// refused. The server binary boots at its listener's address, so its
    /// listener finds nothing here.
    fn listener_weakened(&self, sec: &crate::config::SecurityConfig, addr: SocketAddr) -> std::io::Result<Vec<String>> {
        let lines: Vec<String> = sec
            .weakened(addr)
            .into_iter()
            .filter(|w| !self.inner.weakened.contains(w))
            .collect();
        if lines.is_empty() {
            return Ok(lines);
        }
        for w in &lines {
            engram_observe::log_warn!("[engram-server] WEAKENED DEFAULT: {w}");
        }
        if let Some(audit) = self.inner.serving.audit.as_ref() {
            let source = format!("{}, served on {addr}", sec.source_name());
            let event = engram_audit::AuditEvent::config(source, sec.digest(), lines.clone());
            crate::unmade::before_the_act(|| {
                audit.durable(engram_authz::SYSTEM_REALM, None, None, event, crate::STOP_WITHIN)
            })
                .map_err(|e| {
                    std::io::Error::other(format!(
                        "refusing to serve {addr}: the audit trail did not take the record of what serving \
                         there weakens ({e})"
                    ))
                })?;
        }
        Ok(lines)
    }

    /// Stop the database: no new connection and no new in-process session;
    /// every listener closed; every statement a worker had already been
    /// given, answered; the WAL synced; the audit trail beaconed; every
    /// thread joined; and then — only once every thread has ended — the
    /// write-ahead log given up, the store's segment files closed and the
    /// key table released, so a host stopped and still held keeps none of
    /// them open.
    ///
    /// `grace` is how long to wait for the engine workers to finish what
    /// they were given. A stop does not interrupt a statement at once: what
    /// is still running when the grace is over is cancelled then, and what
    /// has not begun begins cancelled (see the module documentation).
    /// Whatever is still running after that is NAMED in the report, never
    /// abandoned silently.
    ///
    /// Idempotent: a second call returns the first one's report.
    pub fn shutdown(&self, grace: Duration) -> ShutdownReport {
        self.stop(grace, false)
    }

    /// [`Host::shutdown`] for a caller that then asks for the next start's
    /// range-index files ([`Host::write_index_files`], ledger L-2707): the same
    /// stop, but the graphs, the log, the segment files and the key table, which
    /// those are made of, are kept until that call, or a later
    /// [`Host::shutdown`], lets go of them. The directory is this database's
    /// until then.
    pub fn shutdown_for_index_files(&self, grace: Duration) -> ShutdownReport {
        self.stop(grace, true)
    }

    fn stop(&self, grace: Duration, keep: bool) -> ShutdownReport {
        let mut slot = self.inner.report.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(earlier) = slot.as_mut() {
            // A stop that left something running is not final. Asked again,
            // it waits again, and finishes once what was running has ended.
            if !earlier.still_running.is_empty() {
                earlier.still_running = self.settle(grace);
            }
            if earlier.still_running.is_empty() && !keep {
                self.let_go();
            }
            return earlier.clone();
        }
        self.inner.closing.store(true, Ordering::Release);
        let ctl = &self.inner.ctl;
        // 1. No new connections: the listeners are woken out of `accept` and
        //    dropped, and every timer thread ends its wait.
        ctl.stop();
        // 2. The workers are told to stop BEHIND what they already hold —
        //    everything an in-process connection sent before now is queued
        //    already, as a send queues before it returns — so the statements
        //    they were given are run and their replies handed to the flusher
        //    before they end.
        self.inner.serving.dispatch.stop();
        let deadline = Instant::now() + grace;
        // 3. The grace: every statement the workers were given runs to its
        //    end. A socket's reader that sees the stop goes without stopping
        //    its connection's statements. What is still running when the
        //    grace is over is cancelled, and what has not begun begins
        //    cancelled, so the grace bounds the close: a cancelled
        //    statement stops at the engine's next check and is answered as
        //    terminated by the close (a transient failure).
        // Every thread that runs statements, within the one grace: the engine
        // workers, the lane's (`ServerConfig::lane_workers`) and the standby
        // workers (`ServerConfig::standby_workers`), by the prefixes their
        // names are made from (`STATEMENT_THREADS`). A standby worker takes
        // its turns from the engine workers' queue while a long turn holds
        // them, so a statement the close finds running may be on one: it was
        // never waited for, and once the engine workers had ended the close
        // found nothing running, cancelled nothing, and the statement was
        // answered as its client's disconnect, or not at all (ledger L-2355).
        let mut running = Vec::new();
        for prefix in crate::STATEMENT_THREADS {
            running.extend(ctl.join_named(prefix, deadline.saturating_duration_since(Instant::now())));
        }
        if !running.is_empty() {
            let n = self
                .inner
                .serving
                .statements
                .stop_all(engram_bolt::StopReason::Shutdown);
            engram_observe::log_warn!(
                "[engram-server] the close's grace of {} ms ended with {n} statement(s) running: cancelled",
                grace.as_millis()
            );
            for prefix in crate::STATEMENT_THREADS {
                let _ = ctl.join_named(prefix, AFTER_CANCEL);
            }
        }
        // 4. The readers: each socket's read half is shut, so a reader
        //    blocked on a quiet client ends. Writers go on until the replies
        //    still held for them are out, then close their sockets.
        ctl.close_connections();
        // 5. Everything else ends by itself once the workers have: the
        //    audit-release thread and the flusher when their channels close,
        //    maintenance and the refresh when theirs do.
        let left = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(2));
        let _ = ctl.join(left);
        // 6. One last sync, for anything appended that no batch was left to
        //    pay for. A failure here is the same failure it always is.
        let synced = if ctl.poisoned() {
            // A poisoned database vouches for nothing it had not already
            // acknowledged, and its log was failed when it was poisoned: a
            // sync the disk refused once may be accepted on a second try,
            // for pages the kernel has already dropped.
            false
        } else {
            match self.inner.store.sync_pending() {
                // Nothing owed is not the same as durable: a log that has
                // refused a write has nothing left to sync BECAUSE it took
                // nothing, and a close that reported a clean sync over it
                // would be vouching for a database that failed.
                Ok(_) => self.inner.store.durability_lost().is_none(),
                Err(e) => {
                    if ctl.fatal_policy() == FatalPolicy::Poison {
                        ctl.fatal(&format!("the closing WAL sync failed (durability): {e}"));
                    }
                    false
                }
            }
        };
        // 7. The audit trail, last: every session's closing record is in it.
        let audit_beaconed = self
            .inner
            .serving
            .audit
            .as_ref()
            .map(|a| a.stop(crate::STOP_WITHIN));
        // 8. Whatever has not ended is named, and nothing is released over it.
        let still_running = self.settle(Duration::from_millis(200));
        if still_running.is_empty() && !keep {
            self.let_go();
        }
        let report = ShutdownReport {
            still_running,
            audit_beaconed,
            synced,
        };
        *slot = Some(report.clone());
        report
    }

    /// The end of a stop: join what is left for up to `within`. Returns the
    /// names of the threads still running; with none, the caller may let go
    /// ([`Host::let_go`]).
    fn settle(&self, within: Duration) -> Vec<String> {
        let ctl = &self.inner.ctl;
        let mut still_running = ctl.join(within);
        if !still_running.is_empty() {
            // What is left is most often waiting on a socket: a writer whose
            // client stopped reading holds its thread for the whole write
            // timeout. The replies that could be delivered have been — the
            // workers and the flusher ended before this — so both halves of
            // every socket are shut and the wait is tried once more.
            ctl.close_connections_both();
            still_running = ctl.join(Duration::from_secs(2));
        }
        // The audit thread is the trail's own, not the control's. One that
        // an earlier stop ran out of time waiting for is asked once more.
        if let Some(audit) = self.inner.serving.audit.as_ref() {
            if audit.running() {
                let _ = audit.stop(Duration::from_secs(2));
            }
            if audit.running() {
                still_running.push("audit".to_string());
            }
        }
        still_running.sort();
        still_running.dedup();
        still_running
    }

    /// Once every thread has ended, let go of the graphs, the write-ahead log,
    /// the segment files and the key table, before the caller releases the
    /// data directory. Once.
    fn let_go(&self) {
        if self.inner.let_go.swap(true, Ordering::AcqRel) {
            return;
        }
        // The graphs go, so the store's last references are the host's
        // and the handles callers still hold.
        self.inner.graphs.lock().unwrap_or_else(|e| e.into_inner()).clear();
        // And the log is given up BEFORE the caller releases the data
        // directory. A handle to this database can outlive its close — a
        // session still in scope — and the store lives as long as it
        // does; a store that still held the log's buffered writer would
        // write what was in it when it finally dropped, into a directory
        // another database may by then have opened.
        self.inner.store.abandon_log("the database was closed");
        // And its segment files are closed: nothing reads the store now,
        // and a host stopped and still held — an embedder's, kept for its
        // report or behind a handle that outlived the close — kept every
        // paged segment's file open until it was dropped, so on Windows
        // the directory could not be moved or deleted meanwhile (ledger
        // L-1577). A block not cached is read from no file after this,
        // and a read of it fails naming the store as closed.
        self.inner.store.let_go_of_files();
        // And the key table is given back: nothing that writes it runs,
        // so another database (or this program, again) may open it, as
        // it may the data directory (remediation plan M19).
        if let Some(keys) = self.inner.keys.as_ref() {
            keys.release_table();
        }
    }
}

/// Why [`Host::start`] failed, when the boot it abandoned left threads
/// running: the caller must keep what a writer needs — the data directory's
/// lock above all — because something may still write.
#[derive(Debug)]
pub struct StartIncomplete {
    /// Why the boot failed.
    pub why: String,
    /// The threads that had not ended when the start gave up.
    pub still_running: Vec<String>,
}

impl std::fmt::Display for StartIncomplete {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (and {} thread(s) it had started did not end: {})",
            self.why,
            self.still_running.len(),
            self.still_running.join(", ")
        )
    }
}

impl std::error::Error for StartIncomplete {}

/// An in-process connection to a [`Host`]: one session on an engine worker.
///
/// One caller at a time: a connection is a conversation, and its replies
/// come back in the order its messages went. Dropping it closes the session.
pub struct Connection {
    id: u64,
    /// Its session's queue to the engine workers.
    route: Arc<Route>,
    /// What stops its statements: a RESET it sends stops the one running,
    /// and its drop whatever still runs, as a socket's reader's do.
    stops: Mutex<ConnectionStops>,
    from: Receiver<Vec<u8>>,
    host: Arc<Inner>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection").field("id", &self.id).finish()
    }
}

impl Connection {
    /// The connection's id: the one its session's audit records carry.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Whether the calling thread runs an embedding function of this
    /// connection's own database, whose worker waits for it: a message sent
    /// from there could wait for that worker for ever.
    pub fn called_from_its_embedder(&self) -> bool {
        crate::own_embedder::called_from_an_embedder_of(&self.host.ctl)
    }

    fn refused(&self) -> Refused {
        if self.host.ctl.poisoned() {
            return Refused::Poisoned(self.host.ctl.poison_reason().unwrap_or_default());
        }
        if self.host.closing.load(Ordering::Acquire) {
            return Refused::Closed;
        }
        Refused::ConnectionClosed
    }

    /// Send protocol bytes to the session: what a socket's reader would
    /// have read. Each whole message is answered by one reply
    /// ([`Connection::recv`]).
    pub fn send(&self, bytes: Vec<u8>) -> Result<(), Refused> {
        self.saw(&bytes);
        // An in-process connection's turns never take the lane: its caller
        // is the one thread sending, and waits on its own reply.
        self.queue(ToEngine::Bytes {
            id: self.id,
            data: bytes,
            at_us: crate::mono_micros(),
            lane: engram_bolt::LaneClass::Heavy,
        })
    }

    /// Tell the statements of `bytes` before they go: a RESET among them
    /// stops the one running, and one sent before it that has not begun
    /// begins stopped.
    fn saw(&self, bytes: &[u8]) {
        self.stops.lock().unwrap_or_else(|e| e.into_inner()).saw(bytes);
    }

    /// Queue `m` for the session: refused once the workers have stopped.
    fn queue(&self, m: ToEngine) -> Result<(), Refused> {
        if self.route.send(m) {
            Ok(())
        } else {
            Err(self.refused())
        }
    }

    /// Run `job` on the session's protocol machine, on its worker, in order
    /// with the bytes sent before it. What it returns is its reply — which
    /// must not be empty, the empty reply being the close marker — and is
    /// held and released exactly as a wire reply is. A typed result travels
    /// beside it, in whatever the closure captured.
    pub fn call(
        &self,
        job: impl FnOnce(&mut BoltServer) -> Vec<u8> + Send + 'static,
    ) -> Result<(), Refused> {
        self.queue(ToEngine::Direct {
            id: self.id,
            job: Box::new(job),
        })
    }

    /// The next reply, waiting as long as it takes. A reply is released only
    /// when everything its batch could have read is durable and every audit
    /// record it follows is too, so this is also where a write's
    /// acknowledgement waits for its `fsync`.
    ///
    /// It looks for the reply [`Control::handoff_spin`] times before it
    /// parks the calling thread: a small statement is answered sooner than
    /// a park and a wake take.
    pub fn recv(&self) -> Result<Vec<u8>, Refused> {
        let answered = |bytes: Vec<u8>| {
            if bytes.is_empty() {
                Err(self.refused())
            } else {
                Ok(bytes)
            }
        };
        // A reply that is already there was not waited for, by spinning or
        // by parking, and is counted as neither: the second reply of a
        // statement arrives with its first, and counting it as found by
        // spinning would make the counter say the spin worked when every
        // first reply had been parked for.
        match self.from.try_recv() {
            Ok(bytes) => return answered(bytes),
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => return Err(self.refused()),
        }
        // Spin, if there is a core to spare for it: when as many threads are
        // spinning as may, this one parks at once.
        let looks = self.host.ctl.handoff_spin();
        if let Some(_spinning) = (looks > 0).then(|| self.host.ctl.spin_permit()).flatten() {
            for _ in 0..looks {
                std::hint::spin_loop();
                match self.from.try_recv() {
                    Ok(bytes) => {
                        crate::counters::INPROCESS_REPLIES_BY_SPIN.fetch_add(1, Ordering::Relaxed);
                        return answered(bytes);
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return Err(self.refused()),
                }
            }
        }
        crate::counters::INPROCESS_REPLIES_BY_PARK.fetch_add(1, Ordering::Relaxed);
        match self.from.recv() {
            Ok(bytes) if !bytes.is_empty() => Ok(bytes),
            _ => Err(self.refused()),
        }
    }

    /// A statement and the typed call that takes its result, as one
    /// message: [`Connection::send`] then [`Connection::call`], in one batch
    /// of the worker by construction. Answered by two replies, in that
    /// order, released together.
    pub fn run(
        &self,
        bytes: Vec<u8>,
        job: impl FnOnce(&mut BoltServer) -> Vec<u8> + Send + 'static,
    ) -> Result<(), Refused> {
        self.saw(&bytes);
        self.queue(ToEngine::Run {
            id: self.id,
            data: bytes,
            job: Box::new(job),
        })
    }

    /// [`Connection::recv`], giving up after `within`.
    pub fn recv_timeout(&self, within: Duration) -> Result<Vec<u8>, Refused> {
        match self.from.recv_timeout(within) {
            Ok(bytes) if !bytes.is_empty() => Ok(bytes),
            Err(RecvTimeoutError::Timeout) => Err(Refused::TimedOut),
            _ => Err(self.refused()),
        }
    }
}

/// Stops what an in-process connection runs, from another thread than the one
/// that waits for it ([`Connection::stopper`]). It keeps neither the
/// connection nor its database.
#[derive(Clone)]
pub struct Stopper {
    id: u64,
    statements: std::sync::Weak<engram_bolt::StatementRegistry>,
}

impl Stopper {
    /// Stop the statement the connection runs now: `false` where it runs none,
    /// or was told to stop already. It ends at the engine's next look, and is
    /// answered as terminated; the one after it runs as any.
    pub fn stop(&self) -> bool {
        // The statements' list alone, for as long as this takes: a database let
        // go of meanwhile does not end on this thread.
        self.statements
            .upgrade()
            .is_some_and(|statements| statements.stop_on(self.id, engram_bolt::StopReason::Terminated))
    }
}

impl Connection {
    /// What stops this connection's statement from another thread.
    pub fn stopper(&self) -> Stopper {
        Stopper {
            id: self.id,
            statements: Arc::downgrade(&self.host.serving.statements),
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // What a socket's reader says when its client goes: the worker drops
        // the session and files its closing record. Its statements are
        // stopped after this, as its stops drop.
        self.host.serving.dispatch.closed(self.id);
        let _ = self.route.send(ToEngine::Closed { id: self.id });
        self.host.in_process.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A Bolt listener over a [`Host`], started by [`Host::serve`].
///
/// Dropping the handle does NOT stop the listener: a server is stopped by
/// [`ServerHandle::shutdown`] or by its database closing, never by a value
/// going out of scope in the middle of serving.
#[derive(Debug, Clone)]
pub struct ServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    ctl: Arc<Control>,
    tls: bool,
    weakened: Vec<String>,
}

impl ServerHandle {
    /// The address the listener is bound to — the port the system chose,
    /// when it was bound to port 0.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// What serving on this listener weakens beyond what its database's
    /// boot reported ([`Host::weakened`]): each line as it was logged, and as
    /// the audit trail's record of the listener carries it, before the
    /// listener accepted anything. Empty where the boot reported it all — the
    /// server binary boots at its listener's address — and for a database
    /// with no security configuration served on loopback; served off
    /// loopback, such a database's listener names the plaintext it serves to
    /// whoever reaches it.
    pub fn weakened(&self) -> &[String] {
        &self.weakened
    }

    /// Whether connections are served over TLS.
    pub fn tls(&self) -> bool {
        self.tls
    }

    /// Whether the listener is still accepting.
    pub fn accepting(&self) -> bool {
        !self.done.load(Ordering::Acquire)
    }

    /// The connections accepted on this listener that are open now: each
    /// one's id and its peer's address.
    pub fn connections(&self) -> Vec<(u64, Option<SocketAddr>)> {
        self.ctl.connections_on(self.addr)
    }

    /// Close one of this listener's connections, by the id
    /// [`ServerHandle::connections`] lists it under: its reader is ended,
    /// its session is dropped and its closing audit record is filed, as
    /// when its client goes. Nothing the client sends after this returns is
    /// run; a statement its session had been given is stopped, unless it
    /// finishes first ([`Control::close_connection`]). `false` when this listener has no such
    /// connection open — another listener's is not this one's to close.
    pub fn close_connection(&self, id: u64) -> bool {
        self.connections().iter().any(|(c, _)| *c == id) && self.ctl.close_connection(id)
    }

    /// Stop accepting and close this listener's connections: its port is
    /// released, and each connection's reader is ended (replies already
    /// produced still go out). The database, its in-process sessions and
    /// its other listeners go on.
    ///
    /// Returns `true` when the accept loop ended within `within`.
    pub fn shutdown(&self, within: Duration) -> bool {
        self.stop.store(true, Ordering::Release);
        Control::wake_listener(self.addr);
        let deadline = Instant::now() + within;
        while !self.done.load(Ordering::Acquire) {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        self.ctl.close_connections_on(self.addr);
        true
    }

    /// Block until the listener stops accepting — it was shut down, or its
    /// database closed.
    pub fn wait(&self) {
        while !self.done.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
