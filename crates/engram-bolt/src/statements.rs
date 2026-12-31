//! The statements a server is running, so that something other than the
//! thread running one can stop it (remediation plan H11).
//!
//! A session registers each statement it runs ([`StatementRegistry::begin`])
//! and hands the engine the statement's flag ([`engram_graph::with_cancel`]),
//! which the engine reads at its checkpoints. Two parties set it:
//!
//! - the server's watchdog, which sweeps the registry
//!   ([`StatementRegistry::sweep`]) and stops a statement past its deadline —
//!   its realm's statement timeout ([`StatementRegistry::with_realm_timeouts`])
//!   or else the server's, or the timeout its client gave its transaction,
//!   whichever is sooner — or one whose session's credential
//!   expired, or whose subject's sessions were revoked, while it ran, or
//!   whose connection's client certificate a reloaded revocation list names
//!   or has passed its notAfter
//!   ([`StatementRegistry::sweep_with`], [`StatementRegistry::presented`]);
//! - the connection's reader, which stops its connection's statement when the
//!   client sends RESET ([`ResetWatch`], [`StatementRegistry::reset`]) or goes
//!   away ([`StatementRegistry::disconnected`]), or when the server's idle read
//!   timeout closes the connection ([`StatementRegistry::read_timed_out`]). A
//!   statement the client sent
//!   before either, still queued behind its worker's other sessions, starts
//!   stopped: what the reader saw is kept from the server's
//!   [`StatementRegistry::open`] of the connection to its
//!   [`StatementRegistry::forget`].
//!
//! And a close, once it has waited its grace for the statements it was
//! given, stops every one still running and every one that begins after it
//! ([`StatementRegistry::stop_all`]).
//!
//! Each connection has one place in the registry ([`StatementHandle`]), made
//! when the server opens it and used by every statement it runs: a
//! statement's start and end take that place's lock alone, and allocate
//! nothing, and a statement shares its session's standing rather than
//! copying it. The places are sharded by connection, and the watchdog holds
//! one shard at a time, only to read the places and set flags. It keeps no
//! clock: the time a statement starts comes from the `clock` it was built
//! with, and a sweep is handed its `now` on that clock — a monotonic one, so
//! a wall clock stepped forward does not time every statement out at once —
//! and the wall clock's, which a credential's expiry is written in.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};

pub(crate) mod ends;
pub(crate) mod listing;

use engram_authz::{PeerCert, PolicySnapshot, Standing, Validity};
use engram_key::Realm;
use engram_observe::sometimes;

/// Milliseconds on a clock that never steps back, injected: what a
/// statement's start and its deadlines are measured on.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Why a running statement was stopped. The first reason set is the one it
/// is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// It ran past its realm's statement timeout, or the server's.
    Timeout,
    /// Its transaction ran past the `tx_timeout` its client set.
    TxTimeout,
    /// Its client sent RESET.
    Reset,
    /// Its client went away.
    Disconnected,
    /// Its session's credential expired while it ran.
    Expired,
    /// Its subject's sessions were revoked while it ran.
    Revoked,
    /// The server closed: its grace for the statements it had been given
    /// ended while this one ran, or before it began.
    Shutdown,
    /// The server's idle read timeout closed its connection: its client sent
    /// nothing for that long while nothing ran or waited on it, and this
    /// statement began in the moment the connection was closed in, or after.
    /// A connection with a statement running is not idle (batch 3p, D5).
    ReadTimeout,
    /// The revocation lists the server serves now, reloaded while it ran,
    /// name its connection's client certificate, or an intermediate the
    /// certificate's chain verified through (the owner's decision of
    /// 2026-10-17, item 62).
    CertificateRevoked,
    /// Its connection's client certificate, or an intermediate the
    /// certificate's chain verified through, passed its notAfter while it
    /// ran, and its session had not logged on with the certificate: a
    /// password's or a token's session, or one that does not authenticate
    /// (ledger L-1743). A session the certificate logged on has expired with
    /// it ([`StopReason::Expired`]).
    CertificateExpired,
    /// Somebody ended its transaction with `TERMINATE TRANSACTIONS`.
    Terminated,
    /// A graph it stood on was dropped, or its keys destroyed.
    GraphGone,
}

impl StopReason {
    fn code(self) -> u8 {
        match self {
            StopReason::Timeout => 1,
            StopReason::TxTimeout => 2,
            StopReason::Reset => 3,
            StopReason::Disconnected => 4,
            StopReason::Expired => 5,
            StopReason::Revoked => 6,
            StopReason::Shutdown => 7,
            StopReason::ReadTimeout => 8,
            StopReason::CertificateRevoked => 9,
            StopReason::CertificateExpired => 10,
            StopReason::Terminated => 11,
            StopReason::GraphGone => 12,
        }
    }

    fn from_code(code: u8) -> Option<StopReason> {
        Some(match code {
            1 => StopReason::Timeout,
            2 => StopReason::TxTimeout,
            3 => StopReason::Reset,
            4 => StopReason::Disconnected,
            5 => StopReason::Expired,
            6 => StopReason::Revoked,
            7 => StopReason::Shutdown,
            8 => StopReason::ReadTimeout,
            9 => StopReason::CertificateRevoked,
            10 => StopReason::CertificateExpired,
            11 => StopReason::Terminated,
            12 => StopReason::GraphGone,
            _ => return None,
        })
    }

    /// How a run it stopped ended, in the words its statement's end lines
    /// say it in (ledger L-2438): the slow statement line and the growth
    /// line.
    #[must_use]
    pub fn ended(self) -> &'static str {
        match self {
            StopReason::Timeout => "stopped: timeout",
            StopReason::TxTimeout => "stopped: transaction timeout",
            StopReason::Reset => "stopped: reset",
            StopReason::Disconnected => "stopped: client gone",
            StopReason::Expired => "stopped: credential expired",
            StopReason::Revoked => "stopped: sessions revoked",
            StopReason::Shutdown => "stopped: shutdown",
            StopReason::ReadTimeout => "stopped: read timeout",
            StopReason::CertificateRevoked => "stopped: certificate revoked",
            StopReason::CertificateExpired => "stopped: certificate expired",
            StopReason::Terminated => "stopped: terminated",
            StopReason::GraphGone => "stopped: graph gone",
        }
    }

    /// The Neo4j status code and the message a client is told.
    ///
    /// A timeout is `TransactionTimedOut` — `…ClientConfiguration` when the
    /// limit was the client's own `tx_timeout` — as Neo4j answers one. A
    /// RESET or a disconnect is `Neo.ClientError.Transaction.Terminated`, a
    /// client error, so a driver does not retry what its own client stopped.
    /// A session that ended is answered as its next statement boundary would
    /// answer it. A statement a close stopped waiting for is terminated as
    /// Neo4j terminates one at a shutdown: transiently, not by its client.
    /// One the server's idle read timeout stopped is terminated as a client
    /// error — retried, it would meet the same timeout — and told it was the
    /// server's timeout, naming the setting, not that its client left. One
    /// whose client certificate a reloaded list revoked, or whose client
    /// certificate expired, is refused as the session's next statement would
    /// be.
    #[must_use]
    pub fn failure(self) -> (&'static str, &'static str) {
        match self {
            StopReason::Timeout => (
                "Neo.ClientError.Transaction.TransactionTimedOut",
                "the statement ran past the server's statement timeout and was cancelled; nothing it \
                 computed is answered",
            ),
            StopReason::TxTimeout => (
                "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration",
                "the transaction ran past the tx_timeout its client set and was cancelled; nothing it \
                 computed is answered",
            ),
            StopReason::Reset => (
                "Neo.ClientError.Transaction.Terminated",
                "the statement was cancelled by the client's RESET",
            ),
            StopReason::Disconnected => (
                "Neo.ClientError.Transaction.Terminated",
                "the statement was cancelled: its client disconnected",
            ),
            StopReason::Expired => (
                "Neo.ClientError.Security.TokenExpired",
                "the credential expired while the statement ran, and it was cancelled",
            ),
            StopReason::Revoked => (
                "Neo.ClientError.Security.Unauthorized",
                "the session was revoked while the statement ran, and it was cancelled",
            ),
            StopReason::Shutdown => (
                "Neo.TransientError.Transaction.Terminated",
                "the database closed before the statement finished, and it was cancelled; nothing it \
                 computed is answered",
            ),
            StopReason::ReadTimeout => (
                "Neo.ClientError.Transaction.Terminated",
                "the statement was cancelled: the server's read timeout closed its connection, which had sent \
                 nothing for that long with nothing running (--read-timeout-secs, the setting `read_timeout`)",
            ),
            StopReason::CertificateRevoked => (
                "Neo.ClientError.Security.Unauthorized",
                "this connection's client certificate was revoked by the server's revocation lists while the \
                 statement ran, and it was cancelled: the session has ended",
            ),
            StopReason::CertificateExpired => (
                "Neo.ClientError.Security.TokenExpired",
                "this connection's client certificate expired while the statement ran, and it was cancelled: \
                 the session has ended",
            ),
            // Neo4j's words for one ended by TERMINATE TRANSACTIONS.
            StopReason::Terminated => (
                "Neo.ClientError.Transaction.Terminated",
                "The transaction has been terminated. Retry your operation in a new transaction, and you should \
                 see a successful result. Explicitly terminated by the user.",
            ),
            StopReason::GraphGone => (
                "Neo.ClientError.Transaction.Terminated",
                "The transaction has been terminated: a graph it stood on is served no more. Nothing it had not \
                 committed took effect.",
            ),
        }
    }
}

impl StopReason {
    /// [`StopReason::failure`] of a statement that had committed some of what it
    /// wrote before it was stopped, `stands` saying what: without advice to run it
    /// again, and with a code no driver does. A code that says the credential ran
    /// out is one a driver may run again with another, and the transient one of a
    /// close is to some: such a statement is answered as terminated.
    #[must_use]
    pub fn failure_where_some_stands(self, stands: &str) -> (&'static str, String) {
        let (code, said) = match self {
            StopReason::Terminated => {
                (self.failure().0, "The transaction has been terminated. Explicitly terminated by the user.")
            }
            _ => self.failure(),
        };
        let code = if code.starts_with("Neo.ClientError.Transaction.") {
            code
        } else {
            StopReason::Terminated.failure().0
        };
        (code, format!("{}. {stands}", said.trim_end_matches('.')))
    }
}

/// When a statement must have ended, and what it is stopped as if it has not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    /// Milliseconds on the registry's clock.
    pub at_ms: u64,
    /// [`StopReason::Timeout`] or [`StopReason::TxTimeout`].
    pub why: StopReason,
}

impl Deadline {
    /// The sooner of two deadlines; `a`'s reason when they fall together.
    fn sooner(a: Option<Deadline>, b: Option<Deadline>) -> Option<Deadline> {
        match (a, b) {
            (Some(a), Some(b)) => Some(if b.at_ms < a.at_ms { b } else { a }),
            (a, b) => a.or(b),
        }
    }
}

/// A connection's place in the registry: the statement it is running, as the
/// watchdog and the reader see it, and what its reader has seen for the
/// statements it has not begun yet.
///
/// Made once for the connection, at its [`StatementRegistry::open`], and
/// used by every statement it runs: a statement's start and end take only
/// this place's own lock, never the registry's, and allocate nothing. A
/// connection never opened is given one by its statement, for as long as
/// the statement runs.
#[derive(Debug)]
pub struct StatementHandle {
    /// The flag the engine reads, set to stop the statement running.
    cancel: Arc<AtomicBool>,
    /// Why the statement running was stopped; `0` while it runs on.
    reason: AtomicU8,
    connection: u64,
    /// The registry the place is in, for a statement whose end takes the
    /// place out of it.
    registry: Weak<StatementRegistry>,
    now: Mutex<Now>,
}

/// What a connection's place holds under its lock.
#[derive(Debug, Default)]
struct Now {
    /// The statement the connection is running.
    running: Option<Running>,
    /// The RESETs its reader read.
    resets: u64,
    /// Why the connection ended, once its reader has seen it end: its client
    /// went ([`StopReason::Disconnected`]), or the server's idle read timeout
    /// closed it ([`StopReason::ReadTimeout`]). The reader sees that at once;
    /// the session sees it only once its worker reaches the connection's
    /// end, after every message the client sent before it. The first stands.
    gone: Option<StopReason>,
    /// The client certificate the connection's transport verified, once its
    /// reader has said so ([`StatementRegistry::presented`]): what the
    /// watchdog asks the revocation lists about for the statement it runs,
    /// and holds that statement to the notAfter of.
    certificate: Option<Arc<PeerCert>>,
    /// The server opened the connection, and keeps its place until it
    /// forgets it. A place that is not opened leaves the registry when its
    /// statement ends.
    opened: bool,
    /// The place is in the registry.
    registered: bool,
    /// The transactions the connection has had, and the statements: what
    /// their ids are made from.
    transactions: u64,
    statements: u64,
    /// The transaction its BEGIN opened, until it ends.
    open: Option<listing::Open>,
    /// What its session says of itself, for a listing; `None` until it has.
    told: Option<Arc<listing::Told>>,
    /// The results its client has not read, each until its session ends it.
    unread: Vec<ends::Unread>,
}

/// The statement a connection is running.
#[derive(Debug)]
struct Running {
    started_ms: u64,
    deadline: Option<Deadline>,
    realm: Realm,
    standing: Option<Arc<Standing>>,
    /// The number of the transaction it runs in, among its connection's.
    transaction: u64,
    /// Its text, once its session has told it.
    says: Option<listing::Says>,
}

impl StatementHandle {
    fn new(connection: u64, registry: Weak<StatementRegistry>, opened: bool) -> StatementHandle {
        StatementHandle {
            cancel: Arc::new(AtomicBool::new(false)),
            reason: AtomicU8::new(0),
            connection,
            registry,
            now: Mutex::new(Now {
                opened,
                registered: true,
                ..Now::default()
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stop the statement running for `why`, unless it was stopped already
    /// or none is running. `true` — this call stopped it.
    pub fn stop(&self, why: StopReason) -> bool {
        let now = self.lock();
        self.stop_running(&now, why)
    }

    /// [`StatementHandle::stop`], under the place's lock.
    fn stop_running(&self, now: &Now, why: StopReason) -> bool {
        if now.running.is_none() {
            return false;
        }
        // The reason is published before the flag, so whoever sees the flag
        // and asks why reads the reason that set it.
        let first = self
            .reason
            .compare_exchange(0, why.code(), Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if first {
            self.cancel.store(true, Ordering::Release);
        }
        first
    }

    /// Why the statement was stopped, or `None` while it runs on.
    #[must_use]
    pub fn stopped(&self) -> Option<StopReason> {
        StopReason::from_code(self.reason.load(Ordering::Acquire))
    }

    /// The flag the engine reads ([`engram_graph::with_cancel`]).
    #[must_use]
    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    /// The connection running it.
    #[must_use]
    pub fn connection(&self) -> u64 {
        self.connection
    }

    /// When the statement running started, in milliseconds on the
    /// registry's clock.
    #[must_use]
    pub fn started_ms(&self) -> Option<u64> {
        self.lock().running.as_ref().map(|r| r.started_ms)
    }

    /// When the statement running must have ended, if anything bounds it.
    #[must_use]
    pub fn deadline(&self) -> Option<Deadline> {
        self.lock().running.as_ref().and_then(|r| r.deadline)
    }

    /// The realm the statement running runs in.
    #[must_use]
    pub fn realm(&self) -> Option<Realm> {
        self.lock().running.as_ref().map(|r| r.realm)
    }

    /// The issuer and subject of the principal the statement running runs
    /// for, when its session authenticated.
    #[must_use]
    pub fn principal(&self) -> Option<(String, String)> {
        let now = self.lock();
        let (issuer, subject) = now.running.as_ref()?.standing.as_ref()?.who();
        Some((issuer.to_owned(), subject.to_owned()))
    }

    /// The standing of the session the statement running runs for, when it
    /// authenticated: the session's own, shared, never a copy.
    #[must_use]
    pub fn standing(&self) -> Option<Arc<Standing>> {
        self.lock().running.as_ref()?.standing.clone()
    }
}

/// What a session tells the registry about a statement it is starting.
#[derive(Debug, Clone)]
pub struct StatementStart {
    /// The connection running it: the server's own id, which its reader
    /// knows it by.
    pub connection: u64,
    /// The realm it runs in: its session's, whose statement timeout bounds
    /// it ([`StatementRegistry::statement_timeout_ms_in`]).
    pub realm: Realm,
    /// Its session's standing, when the session authenticated: its policy's
    /// own ([`engram_authz::SessionPolicy::standing`]), shared.
    pub standing: Option<Arc<Standing>>,
    /// Its transaction's deadline, when its client gave one a `tx_timeout`
    /// ([`StatementRegistry::tx_deadline`]).
    pub tx_deadline: Option<Deadline>,
    /// The RESETs its session has handled. Fewer than its reader has seen
    /// means a RESET is queued behind this statement, which then starts
    /// stopped: a statement its client reset before it began is not run.
    pub resets_handled: u64,
}

/// How many shards the registry has: enough that connections opening and
/// closing on different threads rarely meet on one lock.
const SHARDS: usize = 16;

/// One shard, aligned to cache lines of its own: two connections of
/// different shards never meet on one, as they would packed side by side.
#[derive(Default)]
#[repr(align(128))]
struct Shard {
    /// Each connection's place, by connection: from the server's
    /// [`StatementRegistry::open`] to its [`StatementRegistry::forget`], and
    /// for a connection never opened, while its statement runs.
    connections: BTreeMap<u64, Arc<StatementHandle>>,
}

/// The server's running statements. See the module docs.
pub struct StatementRegistry {
    shards: Vec<Mutex<Shard>>,
    clock: Clock,
    timeout_ms: u64,
    /// The realms whose statements run under a timeout of their own in place
    /// of `timeout_ms` (decision D8); `0` is none for that realm. Set once,
    /// before the registry is shared, so a statement's start reads it
    /// without a lock.
    realm_timeout_ms: BTreeMap<Realm, u64>,
    /// Why every statement stops from now on, once the server has stopped
    /// waiting for them ([`StatementRegistry::stop_all`]); `0` until then.
    closed: AtomicU8,
    /// What the ids of its transactions are made under
    /// ([`StatementRegistry::with_transaction_ids`]).
    ids: Option<listing::IdKey>,
}

impl std::fmt::Debug for StatementRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatementRegistry")
            .field("timeout_ms", &self.timeout_ms)
            .field("realm_timeout_ms", &self.realm_timeout_ms)
            .field("running", &self.running())
            .finish_non_exhaustive()
    }
}

impl StatementRegistry {
    /// A registry whose statements may run `statement_timeout_ms` each — `0`
    /// for no limit — timed by `clock`.
    #[must_use]
    pub fn new(statement_timeout_ms: u64, clock: Clock) -> StatementRegistry {
        StatementRegistry {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            clock,
            timeout_ms: statement_timeout_ms,
            realm_timeout_ms: BTreeMap::new(),
            closed: AtomicU8::new(0),
            ids: None,
        }
    }

    /// The registry, with each realm `realm_timeout_ms` names running its
    /// statements under the timeout it gives that realm, in milliseconds,
    /// in place of the server's (decision D8: `[[limits.realm]]`). `0` is
    /// none for that realm. Every realm it does not name keeps the server's.
    #[must_use]
    pub fn with_realm_timeouts(mut self, realm_timeout_ms: BTreeMap<Realm, u64>) -> StatementRegistry {
        self.realm_timeout_ms = realm_timeout_ms;
        self
    }

    /// The server's statement timeout, in milliseconds; `0` is none.
    #[must_use]
    pub fn statement_timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    /// The statement timeout `realm`'s statements run under, in
    /// milliseconds: its own, or else the server's. `0` is none.
    #[must_use]
    pub fn statement_timeout_ms_in(&self, realm: Realm) -> u64 {
        self.realm_timeout_ms.get(&realm).copied().unwrap_or(self.timeout_ms)
    }

    /// The registry's clock, read now.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    fn shard(&self, connection: u64) -> std::sync::MutexGuard<'_, Shard> {
        self.shards[(connection % SHARDS as u64) as usize]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The deadline of a transaction opened now in `realm` with a client's
    /// `tx_timeout` of `tx_timeout_ms`: no later than the realm's statement
    /// timeout allows, so a client may shorten its bound and never lengthen
    /// it. `0` asks for none, and the statement timeout alone bounds each
    /// statement.
    #[must_use]
    pub fn tx_deadline(&self, realm: Realm, tx_timeout_ms: u64) -> Option<Deadline> {
        if tx_timeout_ms == 0 {
            return None;
        }
        let now = self.now_ms();
        let timeout_ms = self.statement_timeout_ms_in(realm);
        Some(if timeout_ms > 0 && timeout_ms < tx_timeout_ms {
            Deadline {
                at_ms: now.saturating_add(timeout_ms),
                why: StopReason::Timeout,
            }
        } else {
            Deadline {
                at_ms: now.saturating_add(tx_timeout_ms),
                why: StopReason::TxTimeout,
            }
        })
    }

    /// `connection`'s place: the one the server opened, or, for a connection
    /// never opened, one made now, kept while its statement runs.
    fn place(self: &Arc<Self>, connection: u64) -> Arc<StatementHandle> {
        let mut shard = self.shard(connection);
        Arc::clone(
            shard
                .connections
                .entry(connection)
                .or_insert_with(|| Arc::new(StatementHandle::new(connection, Arc::downgrade(self), false))),
        )
    }

    /// A statement starts: registered until the returned guard drops. Its
    /// own deadline is its realm's statement timeout from now.
    #[must_use]
    pub fn begin(self: &Arc<Self>, start: StatementStart) -> RunningStatement {
        self.begin_at(&mut None, start)
    }

    /// [`StatementRegistry::begin`], for a session that keeps its
    /// connection's place in `place` from one statement to the next: the
    /// place is looked up at its first statement, and every statement after
    /// starts and ends under the place's own lock alone.
    #[must_use]
    pub fn begin_at(self: &Arc<Self>, place: &mut Option<Arc<StatementHandle>>, start: StatementStart) -> RunningStatement {
        if start.standing.is_some() {
            crate::counters::STATEMENTS_BEGUN_AS_A_PRINCIPAL.add(1);
        }
        let started_ms = self.now_ms();
        let timeout_ms = self.statement_timeout_ms_in(start.realm);
        let own = (timeout_ms > 0).then(|| Deadline {
            at_ms: started_ms.saturating_add(timeout_ms),
            why: StopReason::Timeout,
        });
        let deadline = Deadline::sooner(start.tx_deadline, own);
        loop {
            let handle = match place.as_ref().filter(|h| h.connection == start.connection) {
                Some(h) => Arc::clone(h),
                None => Arc::clone(place.insert(self.place(start.connection))),
            };
            let mut now = handle.lock();
            if !now.registered {
                // Forgotten since the session found it: looked up again.
                drop(now);
                *place = None;
                continue;
            }
            handle.reason.store(0, Ordering::Release);
            handle.cancel.store(false, Ordering::Release);
            let transaction = now.transaction_of_the_next();
            now.statements += 1;
            now.running = Some(Running {
                started_ms,
                deadline,
                realm: start.realm,
                standing: start.standing,
                transaction,
                says: None,
            });
            // Its transaction was terminated since its session last looked.
            if now.open.as_ref().is_some_and(|o| o.terminated) {
                handle.stop_running(&now, StopReason::Terminated);
            }
            // Its transaction may have run out before it began.
            if let Some(d) = deadline.filter(|d| started_ms >= d.at_ms) {
                handle.stop_running(&now, d.why);
            }
            // Read under the place's lock, which a stop of every statement
            // takes after it is set: a statement either sees it here or is
            // running in time for that stop to find it.
            if let Some(why) = StopReason::from_code(self.closed.load(Ordering::Acquire)) {
                handle.stop_running(&now, why);
            }
            if let Some(why) = now.gone {
                // Sent, then its connection ended while it waited for its
                // worker: nobody is there to read its answer. Told why it
                // ended — a client still there, waiting on it when the
                // server's read timeout closed the connection, did not leave.
                if why == StopReason::Disconnected {
                    sometimes!("bolt.a statement its client left before it began was not run", true);
                }
                handle.stop_running(&now, why);
            } else if now.resets > start.resets_handled {
                sometimes!("bolt.a statement its client had reset before it began was not run", true);
                handle.stop_running(&now, StopReason::Reset);
            }
            drop(now);
            return RunningStatement { handle };
        }
    }

    /// The server opened `connection`, and its reader will report what it
    /// sees ([`StatementRegistry::reset`], [`StatementRegistry::disconnected`])
    /// until the server forgets it.
    pub fn open(self: &Arc<Self>, connection: u64) {
        let mut shard = self.shard(connection);
        match shard.connections.get(&connection) {
            Some(h) => h.lock().opened = true,
            None => {
                shard
                    .connections
                    .insert(connection, Arc::new(StatementHandle::new(connection, Arc::downgrade(self), true)));
            }
        }
    }

    /// The server is done with `connection`: its session is gone, and nothing
    /// more of it will run. What its reader reported is dropped, and its
    /// place with it — once a statement still running on it has ended.
    pub fn forget(&self, connection: u64) {
        let mut shard = self.shard(connection);
        let Some(h) = shard.connections.get(&connection) else { return };
        let mut now = h.lock();
        now.opened = false;
        now.resets = 0;
        now.gone = None;
        now.certificate = None;
        if now.running.is_some() {
            return;
        }
        now.registered = false;
        drop(now);
        shard.connections.remove(&connection);
    }

    /// `connection`'s transport verified `certificate`, its client's: from
    /// now until the server forgets the connection, the watchdog asks the
    /// revocation lists about it for each statement the connection runs,
    /// and holds each to its notAfter ([`StatementRegistry::sweep_with`]).
    /// Said by the connection's reader,
    /// which knows the certificate once the handshake is done, before the
    /// session runs a statement. A connection the server has not opened
    /// keeps nothing.
    pub fn presented(&self, connection: u64, certificate: Arc<PeerCert>) {
        let shard = self.shard(connection);
        let Some(h) = shard.connections.get(&connection) else { return };
        let mut now = h.lock();
        if now.opened {
            now.certificate = Some(certificate);
        }
    }

    /// `connection`'s reader saw its client send RESET: the statement it is
    /// running stops, and one it has not begun yet starts stopped. How many
    /// running statements this stopped.
    pub fn reset(&self, connection: u64) -> usize {
        let shard = self.shard(connection);
        let Some(h) = shard.connections.get(&connection) else { return 0 };
        let mut now = h.lock();
        // Counted only for a connection the server opened, and dropped when
        // it forgets it: a reader never makes the registry keep what it saw.
        if now.opened {
            now.resets += 1;
        }
        let n = usize::from(h.stop_running(&now, StopReason::Reset));
        if n > 0 {
            sometimes!("bolt.a RESET stopped its connection's running statement", true);
        }
        n
    }

    /// `connection` went away: the statement it is running stops, and one its
    /// session has not begun yet starts stopped. How many running statements
    /// this stopped.
    pub fn disconnected(&self, connection: u64) -> usize {
        let shard = self.shard(connection);
        let Some(h) = shard.connections.get(&connection) else { return 0 };
        let mut now = h.lock();
        if now.opened {
            now.gone.get_or_insert(StopReason::Disconnected);
        }
        let n = usize::from(h.stop_running(&now, StopReason::Disconnected));
        if n > 0 {
            sometimes!("bolt.a disconnect stopped its connection's running statement", true);
        }
        n
    }

    /// The program that holds `connection` stops the statement it is running,
    /// for `why`. `false` where none is, and then the next one is not touched.
    pub fn stop_on(&self, connection: u64, why: StopReason) -> bool {
        let handle = self.shard(connection).connections.get(&connection).map(Arc::clone);
        handle.is_some_and(|h| h.stop(why))
    }

    /// Whether `connection` has a statement running now: its client is
    /// waiting on the answer, which is not idleness, so the server's idle
    /// read timeout does not end it (batch 3p, D5).
    #[must_use]
    pub fn running_on(&self, connection: u64) -> bool {
        self.shard(connection)
            .connections
            .get(&connection)
            .is_some_and(|h| h.lock().running.is_some())
    }

    /// `connection`'s reader ended it: the server's idle read timeout passed
    /// with nothing from its client, and nothing running or waiting for a
    /// worker on it ([`StatementRegistry::running_on`]). A statement that
    /// began in the moment between that look and this stops, told so
    /// ([`StopReason::ReadTimeout`]), and one its session has not begun yet
    /// starts stopped, as after a disconnect — nobody will read its answer —
    /// and told so too. How many running statements this stopped.
    pub fn read_timed_out(&self, connection: u64) -> usize {
        let shard = self.shard(connection);
        let Some(h) = shard.connections.get(&connection) else { return 0 };
        let mut now = h.lock();
        if now.opened {
            now.gone.get_or_insert(StopReason::ReadTimeout);
        }
        usize::from(h.stop_running(&now, StopReason::ReadTimeout))
    }

    /// The server will wait for its statements no longer — a close's grace
    /// has ended: every statement running stops for `why`, and every one
    /// that begins from now on starts stopped for it. The first `why` given
    /// stands. How many running statements this stopped.
    pub fn stop_all(&self, why: StopReason) -> usize {
        let _ = self.closed.compare_exchange(0, why.code(), Ordering::AcqRel, Ordering::Acquire);
        let why = StopReason::from_code(self.closed.load(Ordering::Acquire)).unwrap_or(why);
        self.shards
            .iter()
            .map(|shard| {
                let shard = shard.lock().unwrap_or_else(|e| e.into_inner());
                shard.connections.values().filter(|h| h.stop(why)).count()
            })
            .sum()
    }

    /// The watchdog's pass at `now_ms` on the registry's clock, `wall_ms` on
    /// the wall's: stop every statement past its deadline, and — given the
    /// catalogue's `snapshot` — every one whose session's credential has
    /// expired or whose sessions were revoked. How many this stopped.
    pub fn sweep(&self, now_ms: u64, wall_ms: u64, snapshot: Option<&PolicySnapshot>) -> usize {
        self.sweep_with(now_ms, wall_ms, snapshot, None)
    }

    /// [`StatementRegistry::sweep`], and — given `revoked`, which asks the
    /// revocation lists the server serves now — every statement whose
    /// connection presented a client certificate
    /// ([`StatementRegistry::presented`]) those lists name, stopped as
    /// [`StopReason::CertificateRevoked`] (the owner's decision of
    /// 2026-10-17, item 62). A reloaded list reached the session only at its
    /// next statement, and a statement that runs on never reaches one.
    ///
    /// A statement whose connection's certificate is past its notAfter at
    /// `wall_ms` is stopped too, whatever its session logged on with. A
    /// session the certificate logged on has expired with it
    /// ([`StopReason::Expired`]); any other — a password's or a token's, or
    /// one that does not authenticate — has its next statement refused for
    /// the certificate, so the one it is running is stopped as
    /// [`StopReason::CertificateExpired`] rather than run on to its end or
    /// its timeout (ledger L-1743).
    pub fn sweep_with(
        &self,
        now_ms: u64,
        wall_ms: u64,
        snapshot: Option<&PolicySnapshot>,
        revoked: Option<&dyn Fn(&PeerCert) -> bool>,
    ) -> usize {
        let mut stopped = 0;
        for shard in &self.shards {
            let shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            for h in shard.connections.values() {
                let now = h.lock();
                let Some(r) = now.running.as_ref() else { continue };
                if h.stopped().is_some() {
                    continue;
                }
                let why = match r.deadline {
                    Some(d) if now_ms >= d.at_ms => Some(d.why),
                    _ => match (&r.standing, snapshot) {
                        (Some(s), Some(snap)) => match s.ended(snap, wall_ms) {
                            Some(Validity::Expired) => Some(StopReason::Expired),
                            Some(_) => Some(StopReason::Revoked),
                            None => None,
                        },
                        _ => None,
                    },
                };
                let why = why.or_else(|| {
                    let (revoked, certificate) = (revoked?, now.certificate.as_deref()?);
                    revoked(certificate).then_some(StopReason::CertificateRevoked)
                });
                // Past the certificate's last valid millisecond, on the wall
                // clock its notAfter is written in, as a statement boundary
                // reads it. A session it logged on is stopped above, its
                // standing expiring with it.
                let why = why.or_else(|| {
                    let last = now.certificate.as_deref()?.not_after_ms?;
                    (wall_ms > last).then_some(StopReason::CertificateExpired)
                });
                if let Some(why) = why {
                    if h.stop_running(&now, why) {
                        sometimes!("bolt.the watchdog stopped a running statement", true);
                        stopped += 1;
                    }
                }
            }
        }
        stopped
    }

    /// How many statements are running.
    #[must_use]
    pub fn running(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                s.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .connections
                    .values()
                    .filter(|h| h.lock().running.is_some())
                    .count()
            })
            .sum()
    }
}

/// A registered statement: it runs in its connection's place until it ends
/// ([`RunningStatement::end`]) or drops, however the statement ends.
#[derive(Debug)]
pub struct RunningStatement {
    handle: Arc<StatementHandle>,
}

impl RunningStatement {
    /// The statement's handle: its connection's place.
    #[must_use]
    pub fn handle(&self) -> &StatementHandle {
        &self.handle
    }

    /// The flag the engine reads ([`engram_graph::with_cancel`]).
    #[must_use]
    pub fn flag(&self) -> Arc<AtomicBool> {
        self.handle.flag()
    }

    /// Why it was stopped, or `None` while it runs on.
    #[must_use]
    pub fn stopped(&self) -> Option<StopReason> {
        self.handle.stopped()
    }

    /// `f` of the statement's handle. `Some` while it runs, which is for as
    /// long as this guard is held.
    pub fn with_handle<R>(&self, f: impl FnOnce(&StatementHandle) -> R) -> Option<R> {
        Some(f(&self.handle))
    }

    /// The statement ends: out of its connection's place, and why it was
    /// stopped if it was. Read before the place lets it go, so the next
    /// statement's start, which clears the reason, cannot come first.
    pub fn end(self) -> Option<StopReason> {
        self.handle.stopped()
    }
}

impl Drop for RunningStatement {
    fn drop(&mut self) {
        let leaves = {
            let mut now = self.handle.lock();
            now.running = None;
            now.done()
        };
        if leaves {
            self.handle.leave();
        }
    }
}

impl Now {
    /// Whether the place has nothing left to be kept for: no server opened it,
    /// or one has forgotten it since, and no statement runs on it nor is a
    /// transaction open.
    fn done(&self) -> bool {
        !self.opened && self.registered && self.running.is_none() && self.open.is_none()
    }
}

impl StatementHandle {
    /// Take a place that is [`Now::done`] out of the registry: under the
    /// shard's lock and then the place's, the order every other path takes
    /// them in.
    fn leave(self: &Arc<Self>) {
        let Some(registry) = self.registry.upgrade() else { return };
        let mut shard = registry.shard(self.connection);
        let mut now = self.lock();
        let ours = shard.connections.get(&self.connection).is_some_and(|h| Arc::ptr_eq(h, self));
        if ours && now.done() {
            now.registered = false;
            drop(now);
            shard.connections.remove(&self.connection);
        }
    }
}

/// Spots RESET in the bytes a client sends, for the connection's reader.
///
/// RESET is how a driver interrupts a statement it is waiting on, and it
/// arrives while the session's worker is busy running that statement, so
/// the session cannot read it until the statement ends. The reader can: it
/// feeds every byte it reads through this before passing them on, and a
/// RESET stops the connection's running statement
/// ([`StatementRegistry::reset`]).
///
/// It follows the stream's framing and nothing else: the handshake's twenty
/// bytes, the version a manifest handshake picks, then chunks. A message of
/// exactly a zero-field structure tagged `0x0F` is a RESET. A stream it
/// cannot follow costs only this connection's own statements, and the
/// session refuses such a stream anyway.
#[derive(Debug, Default)]
pub struct ResetWatch {
    state: Scan,
    /// The handshake's bytes, while it is read.
    preamble: Vec<u8>,
    /// The current message's first two bytes, and its length so far.
    head: [u8; 2],
    len: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Scan {
    /// The magic and four version proposals.
    #[default]
    Preamble,
    /// A manifest handshake's pick: its four version bytes still to come.
    Pick(u8),
    /// The pick's capability mask, a varint.
    Caps,
    /// A chunk header: `None` before its first byte, or that byte.
    Header(Option<u8>),
    /// A chunk's body, with this many bytes still to come.
    Body(usize),
}

/// A manifest proposal, as the handshake reads it.
const MANIFEST_V1: [u8; 4] = [0x00, 0x00, 0x01, 0xFF];

/// RESET: a structure of no fields (`0xB0`), tagged `0x0F`.
const RESET: [u8; 2] = [0xB0, 0x0F];

impl ResetWatch {
    /// A watch at the start of a connection.
    #[must_use]
    pub fn new() -> ResetWatch {
        ResetWatch::default()
    }

    /// Read `bytes`, the next the client sent: how many RESETs they ended.
    pub fn saw(&mut self, bytes: &[u8]) -> usize {
        let mut resets = 0;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            match self.state {
                Scan::Preamble => {
                    self.preamble.push(b);
                    if self.preamble.len() == 20 {
                        let manifest = self.preamble[4..].chunks(4).any(|p| p == MANIFEST_V1);
                        self.preamble = Vec::new();
                        self.state = if manifest { Scan::Pick(4) } else { Scan::Header(None) };
                    }
                    i += 1;
                }
                Scan::Pick(left) => {
                    self.state = if left > 1 { Scan::Pick(left - 1) } else { Scan::Caps };
                    i += 1;
                }
                Scan::Caps => {
                    if b & 0x80 == 0 {
                        self.state = Scan::Header(None);
                    }
                    i += 1;
                }
                Scan::Header(None) => {
                    self.state = Scan::Header(Some(b));
                    i += 1;
                }
                Scan::Header(Some(hi)) => {
                    let size = usize::from(u16::from_be_bytes([hi, b]));
                    i += 1;
                    if size > 0 {
                        self.state = Scan::Body(size);
                        continue;
                    }
                    // A message ends: zero-length chunk. One with no bytes is
                    // a keep-alive.
                    if self.len == RESET.len() && self.head == RESET {
                        resets += 1;
                    }
                    self.len = 0;
                    self.state = Scan::Header(None);
                }
                Scan::Body(left) => {
                    let take = left.min(bytes.len() - i);
                    for &c in &bytes[i..i + take] {
                        if self.len < self.head.len() {
                            self.head[self.len] = c;
                        }
                        self.len = self.len.saturating_add(1);
                    }
                    i += take;
                    self.state = if take == left { Scan::Header(None) } else { Scan::Body(left - take) };
                }
            }
        }
        resets
    }
}

/// Where a turn of what a client sent may be answered (batch 3p, B): on the
/// server's lane, apart from the engine workers, or only by an engine
/// worker. Ordered lightest first, so bytes holding several messages take
/// the heaviest of their classes.
///
/// A class is only where a turn is answered, never what it answers: a write
/// taken for a read waits for a worker as every message once did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LaneClass {
    /// A connection's handshake, a session's setup and end (HELLO, LOGON,
    /// LOGOFF, GOODBYE, RESET, ROUTE, TELEMETRY), a transaction's BEGIN and
    /// ROLLBACK, and the COMMIT of a transaction that ran no statement or
    /// reads alone: what runs no statement and publishes nothing. And the
    /// two statements that ask what the server runs, or stop it, where they
    /// end as soon as they have looked
    /// ([`engram_cypher::asks_of_transactions_alone`]). Not a
    /// BEGIN naming `engram.asOf`, which builds its point-in-time view as it
    /// begins: heavy.
    Setup,
    /// A RUN of a query that writes and calls nothing, as its clauses tell
    /// ([`engram_cypher::writes_at_a_clause`]), and the PULL or DISCARD
    /// that takes its stream. Never a schema command, an administrative
    /// statement or a `CALL`. And the COMMIT of a transaction that ran such
    /// writes, with reads or without, and nothing this watch cannot class: a
    /// COMMIT publishes the writes its transaction buffered, deciding each
    /// one's rights again, sealing and applying it, which costs as the
    /// writes do.
    Write,
    /// Anything else — a read, a schema command, an administrative
    /// statement, a `CALL`, a RUN whose text is not all here yet or is past
    /// [`LANE_TEXT_BYTES`], the COMMIT of a transaction that ran a schema
    /// command, an administrative statement, a `CALL` or a RUN this watch
    /// could not read, a message this watch cannot class: it waits for an
    /// engine worker.
    #[default]
    Heavy,
}

/// Tells, for a connection's reader, where what its client sent may be
/// answered ([`LaneClass`]): what the server's lane may take while every
/// engine worker is held by a statement (batch 3p, B).
///
/// It keeps of each message only what classes it — the first bytes that
/// hold its tag and, for a RUN, its text — never a RUN's parameters or a
/// LOGON's credentials, and a buffer past [`LANE_KEEP_BYTES`] is let go of
/// at the message's end. A RUN's text is lexed once, and a text the
/// connection sent last is classed from that, by its hash, without a lex:
/// a driver sends one text again and again with other parameters.
///
/// Bytes are judged as they come, so a message split across two reads is
/// judged by what its first part shows: a RUN whose text the first part does
/// not hold whole is heavy.
#[derive(Debug, Default)]
pub struct LaneWatch {
    state: Scan,
    /// The handshake's bytes, while it is read.
    preamble: Vec<u8>,
    /// The current message's first bytes, at most [`MESSAGE_HEAD`]: its
    /// marker, its tag, and a RUN's text's marker and length.
    head: [u8; MESSAGE_HEAD],
    /// How many of `head` are read.
    head_len: usize,
    /// A RUN's text's length, once its marker and length are read.
    text_len: Option<usize>,
    /// A RUN's text so far, no longer than its length.
    text: Vec<u8>,
    /// The current message's class, once its bytes tell it.
    class: Option<LaneClass>,
    /// Whether the read being judged holds any of the current message.
    touched: bool,
    /// The class of the connection's last RUN, which its PULL and DISCARD
    /// take.
    last_run: LaneClass,
    /// What the RUNs sent since the connection's last BEGIN did: what that
    /// transaction's COMMIT is classed by.
    in_tx: TxRan,
    /// While a BEGIN is read, how much of [`AS_OF_KEY`] its bytes have
    /// matched at their end: a BEGIN whose extras name it is heavy, told at
    /// the message's end as a RUN's text is.
    begin_match: Option<usize>,
    /// The last text classed, by the first half of its BLAKE3 hash, and
    /// what its clauses do.
    memo: Option<([u8; 16], engram_cypher::ClausesDo)>,
}

/// What a transaction's RUNs did, as far as a [`LaneWatch`] told
/// ([`TxRan::commit`]): nothing yet, at its BEGIN.
#[derive(Debug, Default, Clone, Copy)]
struct TxRan {
    /// A RUN wrote.
    wrote: bool,
    /// A RUN did what the watch does not tell: a schema command, an
    /// administrative statement, a `CALL`, a text that does not lex, is not
    /// a string or is past [`LANE_TEXT_BYTES`], or a RUN that ended before
    /// its text.
    untold: bool,
}

impl TxRan {
    /// The class of the transaction's COMMIT (batch 3p, B's re-reviews):
    /// as heavy as what it publishes. A COMMIT publishes the writes its
    /// transaction buffered, so one that wrote is a write: a large
    /// transaction's never takes the lane's worker kept for session setup.
    /// One of a transaction that ran nothing, or reads alone, publishes
    /// nothing and is setup: classed heavy as its reads are, it waited for
    /// an engine worker behind the very reads the lane is there for, its
    /// transaction and snapshot open meanwhile, and could fail past its
    /// `tx_timeout`. One of a transaction that ran what the watch does not
    /// tell may publish anything, and is heavy.
    fn commit(self) -> LaneClass {
        if self.untold {
            LaneClass::Heavy
        } else if self.wrote {
            LaneClass::Write
        } else {
            LaneClass::Setup
        }
    }
}

/// The most of a message's first bytes [`LaneWatch`] reads to class it: a
/// structure's marker, its tag, and a string's marker and a length of up to
/// four bytes.
const MESSAGE_HEAD: usize = 7;

/// The longest RUN text [`LaneWatch`] classes: one past this is heavy.
pub const LANE_TEXT_BYTES: usize = 64 * 1024;

/// The most a [`LaneWatch`] keeps allocated for a text between messages:
/// a buffer grown past this by a long text is let go of at its message's
/// end, so a connection that once sent one holds none of it for its life.
pub const LANE_KEEP_BYTES: usize = 4 * 1024;

/// Messages that run no statement and publish nothing: HELLO, GOODBYE,
/// RESET, ROLLBACK, TELEMETRY, ROUTE, LOGON and LOGOFF. A BEGIN
/// ([`TAG_BEGIN`]) is setup unless its extras name `engram.asOf`
/// ([`AS_OF_KEY`]); a COMMIT ([`TAG_COMMIT`]) is classed by what its
/// transaction ran ([`TxRan::commit`]).
const LIGHT_TAGS: [u8; 8] = [0x01, 0x02, 0x0F, 0x13, 0x54, 0x66, 0x6A, 0x6B];

/// The key `engram.asOf`'s 11 bytes: a BEGIN whose extras, or whose
/// `tx_metadata`, hold it builds a point-in-time view of its graph as it
/// begins, O(graph) until the log pin of L-1088's remedy lands (243 to 289
/// ms at 100k nodes), and is heavy (ledger L-2137): classed setup by its
/// tag, it could hold the lane's worker kept for new connections' HELLO
/// while reads held every engine worker. Matched without the string's
/// marker, since the decoder takes a key of any size under the 8-, 16- or
/// 32-bit marker as well as the tiny one, and the server reads the decoded
/// key: a client spelling it under a wider marker names the same view.
/// Matched anywhere in the BEGIN's bytes: a bookmark or a value spelling it
/// too classes the BEGIN heavy, which only waits for a worker. Its first
/// byte, `e`, does not recur in it, so on a mismatch the match restarts at
/// that byte alone, which `feed` relies on.
const AS_OF_KEY: [u8; 11] = *b"engram.asOf";

/// BEGIN, which starts what a COMMIT is classed by, and COMMIT.
const TAG_BEGIN: u8 = 0x11;
const TAG_COMMIT: u8 = 0x12;

/// RUN, and the two that take its stream, PULL and DISCARD.
const TAG_RUN: u8 = 0x10;
const TAG_PULL: u8 = 0x3F;
const TAG_DISCARD: u8 = 0x2F;

impl LaneWatch {
    /// A watch at the start of a connection.
    #[must_use]
    pub fn new() -> LaneWatch {
        LaneWatch::default()
    }

    /// Read `bytes`, the next the client sent: the heaviest class of the
    /// messages they hold any part of. The handshake's bytes, and a chunk
    /// of no bytes alone, are [`LaneClass::Setup`].
    pub fn saw(&mut self, bytes: &[u8]) -> LaneClass {
        let mut class = LaneClass::Setup;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            match self.state {
                Scan::Preamble => {
                    self.preamble.push(b);
                    if self.preamble.len() == 20 {
                        let manifest = self.preamble[4..].chunks(4).any(|p| p == MANIFEST_V1);
                        self.preamble = Vec::new();
                        self.state = if manifest { Scan::Pick(4) } else { Scan::Header(None) };
                    }
                    i += 1;
                }
                Scan::Pick(left) => {
                    self.state = if left > 1 { Scan::Pick(left - 1) } else { Scan::Caps };
                    i += 1;
                }
                Scan::Caps => {
                    if b & 0x80 == 0 {
                        self.state = Scan::Header(None);
                    }
                    i += 1;
                }
                Scan::Header(None) => {
                    self.state = Scan::Header(Some(b));
                    i += 1;
                }
                Scan::Header(Some(hi)) => {
                    let size = usize::from(u16::from_be_bytes([hi, b]));
                    i += 1;
                    if size > 0 {
                        self.state = Scan::Body(size);
                        continue;
                    }
                    // A message ends (a chunk of no bytes alone is a
                    // keep-alive, and holds no message).
                    if self.head_len > 0 {
                        class = class.max(self.ended());
                    }
                    self.state = Scan::Header(None);
                }
                Scan::Body(left) => {
                    let take = left.min(bytes.len() - i);
                    self.feed(&bytes[i..i + take]);
                    self.touched = true;
                    i += take;
                    self.state = if take == left { Scan::Header(None) } else { Scan::Body(left - take) };
                }
            }
        }
        // A message these bytes began or went on with, and did not end: as
        // far as its bytes so far tell, and heavy where they tell nothing.
        if self.touched {
            class = class.max(self.class.unwrap_or(LaneClass::Heavy));
            self.touched = false;
        }
        class
    }

    /// The current message's bytes `bytes`, read only until its class is
    /// known: nothing past a RUN's text is kept, and a BEGIN's bytes are
    /// matched against [`AS_OF_KEY`] as they pass, none of them kept.
    fn feed(&mut self, mut bytes: &[u8]) {
        while self.class.is_none() && !bytes.is_empty() {
            if let Some(matched) = self.begin_match.as_mut() {
                for &b in bytes {
                    *matched = if b == AS_OF_KEY[*matched] {
                        *matched + 1
                    } else {
                        usize::from(b == AS_OF_KEY[0])
                    };
                    if *matched == AS_OF_KEY.len() {
                        self.class = Some(LaneClass::Heavy);
                        break;
                    }
                }
                return;
            }
            match self.text_len {
                None => {
                    self.head[self.head_len] = bytes[0];
                    self.head_len += 1;
                    bytes = &bytes[1..];
                    self.class = self.read_head();
                }
                Some(len) => {
                    let take = (len - self.text.len()).min(bytes.len());
                    self.text.extend_from_slice(&bytes[..take]);
                    bytes = &bytes[take..];
                    if self.text.len() == len {
                        self.class = Some(self.text_class());
                    }
                }
            }
        }
    }

    /// The class `head` tells, once it tells one; a RUN's text's length,
    /// once it is read.
    fn read_head(&mut self) -> Option<LaneClass> {
        let head = self.head;
        let head = &head[..self.head_len];
        let &tag = head.get(1)?;
        if tag == TAG_BEGIN {
            self.in_tx = TxRan::default();
            // Told at its end: setup, unless its bytes name `engram.asOf`.
            self.begin_match = Some(0);
            return None;
        }
        if LIGHT_TAGS.contains(&tag) {
            return Some(LaneClass::Setup);
        }
        match tag {
            // As heavy as what it publishes ([`TxRan::commit`]).
            TAG_COMMIT => return Some(self.in_tx.commit()),
            TAG_PULL | TAG_DISCARD => return Some(self.last_run),
            TAG_RUN => {}
            _ => return Some(LaneClass::Heavy),
        }
        let &marker = head.get(2)?;
        let length = &head[3..];
        let len = match marker {
            0x80..=0x8F => usize::from(marker & 0x0F),
            0xD0 => usize::from(*length.first()?),
            0xD1 => usize::from(u16::from_be_bytes(length.get(..2)?.try_into().ok()?)),
            0xD2 => usize::try_from(u32::from_be_bytes(length.get(..4)?.try_into().ok()?)).unwrap_or(usize::MAX),
            // Not a string: nothing this watch can class.
            _ => return Some(self.ran(engram_cypher::ClausesDo::Other)),
        };
        if len > LANE_TEXT_BYTES {
            return Some(self.ran(engram_cypher::ClausesDo::Other));
        }
        self.text_len = Some(len);
        (len == 0).then(|| self.text_class())
    }

    /// The class of the RUN whose text `text` holds whole: lexed once, or
    /// taken from the last text classed when it is the same.
    fn text_class(&mut self) -> LaneClass {
        // Who asks what runs, or stops it, asks when every worker is taken.
        // Neither runs a query, nor publishes anything of its transaction's.
        if std::str::from_utf8(&self.text).is_ok_and(engram_cypher::asks_of_transactions_alone) {
            self.last_run = LaneClass::Setup;
            return LaneClass::Setup;
        }
        let digest = blake3::hash(&self.text);
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest.as_bytes()[..16]);
        let did = match self.memo {
            Some((last, did)) if last == key => did,
            _ => {
                let did = std::str::from_utf8(&self.text)
                    .map_or(engram_cypher::ClausesDo::Other, engram_cypher::what_its_clauses_do);
                self.memo = Some((key, did));
                did
            }
        };
        self.ran(did)
    }

    /// The connection's last RUN did `did`: its class, which its PULL and
    /// DISCARD take — a write's, or heavy — and what the COMMIT of the
    /// transaction it ran in is classed by.
    fn ran(&mut self, did: engram_cypher::ClausesDo) -> LaneClass {
        use engram_cypher::ClausesDo;
        let class = if did == ClausesDo::Write { LaneClass::Write } else { LaneClass::Heavy };
        self.last_run = class;
        self.in_tx.wrote |= did == ClausesDo::Write;
        self.in_tx.untold |= did == ClausesDo::Other;
        class
    }

    /// The current message has ended: its class, heavy where its bytes told
    /// none, and the watch ready for the next.
    fn ended(&mut self) -> LaneClass {
        let class = match self.class {
            Some(class) => class,
            // A RUN that ended before its text: what follows it is heavy.
            None if self.head_len > 1 && self.head[1] == TAG_RUN => self.ran(engram_cypher::ClausesDo::Other),
            // A BEGIN whose bytes never named `engram.asOf`.
            None if self.begin_match.is_some() => LaneClass::Setup,
            None => LaneClass::Heavy,
        };
        self.begin_match = None;
        self.head_len = 0;
        self.text_len = None;
        self.class = None;
        self.touched = false;
        if self.text.capacity() > LANE_KEEP_BYTES {
            self.text = Vec::new();
        } else {
            self.text.clear();
        }
        class
    }

    /// The bytes this watch holds allocated: a RUN's text while it is read,
    /// and between messages none past [`LANE_KEEP_BYTES`].
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.text.capacity() + self.preamble.capacity()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use super::*;

    fn handshake(manifest: bool) -> Vec<u8> {
        let mut b = vec![0x60, 0x60, 0xB0, 0x17];
        if manifest {
            b.extend_from_slice(&MANIFEST_V1);
        } else {
            b.extend_from_slice(&[0, 0, 4, 5]);
        }
        b.extend_from_slice(&[0; 12]);
        if manifest {
            // the pick, 5.4, and an empty capability mask
            b.extend_from_slice(&[0, 0, 4, 5, 0]);
        }
        b
    }

    fn message(payload: &[u8]) -> Vec<u8> {
        let mut b = (payload.len() as u16).to_be_bytes().to_vec();
        b.extend_from_slice(payload);
        b.extend_from_slice(&[0, 0]);
        b
    }

    #[test]
    fn a_reset_is_seen_however_the_stream_is_split() {
        for manifest in [false, true] {
            let mut stream = handshake(manifest);
            // RUN "RETURN 1" {} {}, then a keep-alive, then RESET.
            stream.extend(message(&[0xB3, 0x10, 0x88, b'R', b'E', b'T', b'U', b'R', b'N', b' ', b'1', 0xA0, 0xA0]));
            stream.extend_from_slice(&[0, 0]);
            stream.extend(message(&RESET));
            for split in 1..stream.len() {
                let mut w = ResetWatch::new();
                let seen = w.saw(&stream[..split]) + w.saw(&stream[split..]);
                assert_eq!(seen, 1, "manifest {manifest}, split at {split}");
            }
            let mut w = ResetWatch::new();
            let seen: usize = stream.iter().map(|b| w.saw(std::slice::from_ref(b))).sum();
            assert_eq!(seen, 1, "manifest {manifest}, a byte at a time");
        }
    }

    #[test]
    fn a_message_that_only_begins_like_a_reset_is_not_one() {
        let mut stream = handshake(false);
        // A structure tagged 0x0F with a field is not RESET.
        stream.extend(message(&[0xB1, 0x0F, 0x01]));
        // Nor is a string whose bytes are a RESET's.
        stream.extend(message(&[0xB1, 0x10, 0x82, 0xB0, 0x0F]));
        assert_eq!(ResetWatch::new().saw(&stream), 0);
    }

    fn registry(now: Arc<AtomicU64>, timeout_ms: u64) -> Arc<StatementRegistry> {
        Arc::new(StatementRegistry::new(timeout_ms, Arc::new(move || now.load(Ordering::Relaxed))))
    }

    fn start(connection: u64) -> StatementStart {
        StatementStart {
            connection,
            realm: Realm(1),
            standing: None,
            tx_deadline: None,
            resets_handled: 0,
        }
    }

    #[test]
    fn the_watchdog_stops_a_statement_past_its_timeout_and_no_other() {
        let now = Arc::new(AtomicU64::new(1_000));
        let r = registry(Arc::clone(&now), 500);
        let a = r.begin(start(1));
        now.store(1_400, Ordering::Relaxed);
        let b = r.begin(start(2));
        assert_eq!(r.sweep(1_499, 0, None), 0);
        assert_eq!(r.sweep(1_500, 0, None), 1);
        assert_eq!(a.stopped(), Some(StopReason::Timeout));
        assert!(a.flag().load(Ordering::Relaxed));
        assert_eq!(b.stopped(), None);
        assert_eq!(r.running(), 2);
        drop(a);
        assert_eq!(r.running(), 1);
    }

    #[test]
    fn a_tx_timeout_shortens_the_bound_and_never_lengthens_it() {
        let now = Arc::new(AtomicU64::new(0));
        let r = registry(Arc::clone(&now), 1_000);
        assert_eq!(r.tx_deadline(Realm(1), 200), Some(Deadline { at_ms: 200, why: StopReason::TxTimeout }));
        assert_eq!(r.tx_deadline(Realm(1), 5_000), Some(Deadline { at_ms: 1_000, why: StopReason::Timeout }));
        assert_eq!(r.tx_deadline(Realm(1), 0), None);
        let mut s = start(1);
        s.tx_deadline = r.tx_deadline(Realm(1), 200);
        let a = r.begin(s);
        assert_eq!(a.with_handle(StatementHandle::deadline).flatten(), Some(Deadline { at_ms: 200, why: StopReason::TxTimeout }));
        r.sweep(200, 0, None);
        assert_eq!(a.stopped(), Some(StopReason::TxTimeout));
        // No limit: nothing bounds it.
        let r = registry(now, 0);
        assert_eq!(r.begin(start(1)).with_handle(StatementHandle::deadline).flatten(), None);
        assert_eq!(r.tx_deadline(Realm(1), 7), Some(Deadline { at_ms: 7, why: StopReason::TxTimeout }));
    }

    /// The server's idle read timeout ending a connection stops its running
    /// statement as the timeout's, and says so: its client may be there,
    /// waiting on it, and is not told that it left. One begun after — sent
    /// before the timeout, still queued behind its worker's other sessions —
    /// starts stopped, as after a disconnect, and is told the timeout's
    /// reason too, not that its client left.
    #[test]
    fn a_read_timeout_stops_its_connections_statement_as_the_timeouts() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        r.open(1);
        let a = r.begin(start(1));
        assert_eq!(r.read_timed_out(1), 1);
        assert_eq!(a.stopped(), Some(StopReason::ReadTimeout));
        let (code, message) = StopReason::ReadTimeout.failure();
        assert_eq!(code, "Neo.ClientError.Transaction.Terminated");
        assert!(message.contains("read timeout") && message.contains("--read-timeout-secs") && !message.contains("disconnected"));
        drop(a);
        assert_eq!(
            r.begin(start(1)).stopped(),
            Some(StopReason::ReadTimeout),
            "a statement begun after the read timeout ended its connection was run, or told another reason"
        );
        // Queued before the timeout, with none running when it came.
        r.open(2);
        assert_eq!(r.read_timed_out(2), 0, "a connection running nothing stopped a statement");
        assert_eq!(
            r.begin(start(2)).stopped(),
            Some(StopReason::ReadTimeout),
            "a statement queued when the read timeout ended its connection was run, or told another reason"
        );
    }

    #[test]
    fn a_reset_stops_its_own_connections_statement_and_the_first_reason_stands() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        let a = r.begin(start(1));
        let b = r.begin(start(17)); // the same shard
        assert_eq!(r.reset(1), 1);
        assert_eq!(a.stopped(), Some(StopReason::Reset));
        assert_eq!(b.stopped(), None);
        assert_eq!(r.disconnected(1), 0, "already stopped, by the RESET");
        assert_eq!(a.stopped(), Some(StopReason::Reset));
        assert_eq!(r.disconnected(17), 1);
        assert_eq!(b.stopped(), Some(StopReason::Disconnected));
    }

    /// The standing of a session that authenticated at `at_ms` on a
    /// credential expiring at `expires_ms`.
    fn standing(subject: &str, at_ms: u64, expires_ms: Option<u64>) -> Arc<Standing> {
        let p = engram_authz::Principal::new(engram_authz::PrincipalParts {
            subject: subject.into(),
            issuer: "https://idp.test".into(),
            realms: [Realm(1)].into_iter().collect(),
            authenticated_at_ms: at_ms,
            expires_at_ms: expires_ms,
            ..engram_authz::PrincipalParts::default()
        });
        let policy = engram_authz::SessionPolicy::compile(&p, &PolicySnapshot::new(), at_ms).expect("compiles");
        Arc::clone(policy.standing())
    }

    /// A session's policy, for `subject` of a provider-length issuer.
    fn session_policy(subject: &str) -> engram_authz::SessionPolicy {
        let p = engram_authz::Principal::new(engram_authz::PrincipalParts {
            subject: subject.into(),
            issuer: "https://login.example.com/realms/tenant-acme".into(),
            realms: [Realm(1)].into_iter().collect(),
            authenticated_at_ms: 1_000,
            ..engram_authz::PrincipalParts::default()
        });
        engram_authz::SessionPolicy::compile(&p, &PolicySnapshot::new(), 1_000).expect("compiles")
    }

    /// A statement's start copies nothing of its session's standing (the
    /// `[R2/H11-workers]` registry cost): the issuer and subject its handle
    /// names are the very bytes its session's policy holds.
    #[test]
    fn a_statements_registration_clones_no_string() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        let policy = session_policy("3f0c5e2a-7d41-4c8e-9b1a-000000000001");
        let mut s = start(1);
        s.standing = Some(policy.standing().clone());
        let running = r.begin(s);
        let session = policy.standing();
        let (issuer, subject) = session.who();
        // What the place holds: the bytes of the session's own standing.
        let held = running
            .with_handle(StatementHandle::standing)
            .flatten()
            .expect("an authenticated statement names its principal");
        let (h_issuer, h_subject) = held.who();
        let same = std::ptr::eq(h_issuer.as_ptr(), issuer.as_ptr()) && std::ptr::eq(h_subject.as_ptr(), subject.as_ptr());
        let named = running.with_handle(StatementHandle::principal).flatten();
        assert_eq!(named, Some((issuer.to_string(), subject.to_string())));
        assert!(same, "the statement's registration copied its session's issuer and subject");
    }

    /// The standing a statement is registered with is its session's own, the
    /// one its policy compiled: the watchdog judges what the session stands
    /// on, not a copy taken as the statement began.
    #[test]
    fn a_statements_standing_is_its_sessions_and_not_a_copy() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        let policy = session_policy("3f0c5e2a-7d41-4c8e-9b1a-000000000002");
        let mut s = start(1);
        s.standing = Some(Arc::clone(policy.standing()));
        let running = r.begin(s);
        let shared = running.with_handle(|h| h.standing().is_some_and(|s| Arc::ptr_eq(&s, policy.standing())));
        assert_eq!(shared, Some(true), "the statement was registered with a copy of its session's standing");
    }

    /// A running statement holds its connection's place, which holds the
    /// registry only weakly: what every statement on every connection would
    /// otherwise write, at its start and at its end, is the registry's one
    /// reference count.
    #[test]
    fn a_running_statement_holds_its_place_and_not_the_registry() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        let before = Arc::strong_count(&r);
        let running = r.begin(start(1));
        assert_eq!(
            Arc::strong_count(&r),
            before,
            "a running statement took a reference to the whole registry"
        );
        drop(running);
        assert_eq!(r.running(), 0);
    }

    #[test]
    fn the_watchdog_stops_a_statement_whose_credential_expires_or_whose_sessions_are_revoked() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        let mut s = start(1);
        s.standing = Some(standing("bob", 1_000, Some(5_000)));
        let expiring = r.begin(s);
        let mut s = start(2);
        s.standing = Some(standing("carol", 1_000, None));
        let revoked = r.begin(s);
        let mut s = start(3);
        s.standing = Some(standing("dave", 1_000, None));
        let bystander = r.begin(s);

        let mut snap = PolicySnapshot::new();
        assert_eq!(r.sweep(0, 4_999, Some(&snap)), 0, "nothing has ended yet");
        // Without the catalogue, a sweep judges deadlines alone.
        assert_eq!(r.sweep(0, 5_000, None), 0);
        assert_eq!(r.sweep(0, 5_000, Some(&snap)), 1);
        assert_eq!(expiring.handle().stopped(), Some(StopReason::Expired));
        assert_eq!(
            expiring.handle().principal(),
            Some(("https://idp.test".to_owned(), "bob".to_owned()))
        );

        // A revocation from before the session authenticated is not its own.
        snap.revoke_sessions("https://idp.test", "carol", 999);
        assert_eq!(r.sweep(0, 5_000, Some(&snap)), 0);
        snap.revoke_sessions("https://idp.test", "carol", 1_000);
        assert_eq!(r.sweep(0, 5_000, Some(&snap)), 1);
        assert_eq!(revoked.stopped(), Some(StopReason::Revoked));
        assert_eq!(bystander.stopped(), None, "another subject's statement runs on");
        assert_eq!(
            StopReason::Expired.failure().0,
            "Neo.ClientError.Security.TokenExpired",
            "answered as its next statement boundary would answer it"
        );
    }

    #[test]
    fn a_statement_queued_behind_a_reset_starts_stopped() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        r.open(3);
        r.reset(3);
        let mut s = start(3);
        assert_eq!(r.begin(s.clone()).stopped(), Some(StopReason::Reset));
        s.resets_handled = 1;
        assert_eq!(r.begin(s).stopped(), None, "the session has handled that RESET");
    }

    #[test]
    fn a_stop_of_every_statement_stops_those_running_and_those_that_begin_after_it() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        let reset = r.begin(start(1));
        assert_eq!(r.reset(1), 1);
        let running = r.begin(start(2));
        assert_eq!(r.stop_all(StopReason::Shutdown), 1, "only the one not stopped already");
        assert_eq!(running.stopped(), Some(StopReason::Shutdown));
        assert_eq!(reset.stopped(), Some(StopReason::Reset), "the first reason stands");
        assert_eq!(r.begin(start(3)).stopped(), Some(StopReason::Shutdown), "begun after it");
        assert_eq!(r.stop_all(StopReason::Timeout), 0);
        assert_eq!(
            r.begin(start(4)).stopped(),
            Some(StopReason::Shutdown),
            "the first stop's reason stands"
        );
        assert_eq!(StopReason::Shutdown.failure().0, "Neo.TransientError.Transaction.Terminated");
    }

    /// A connection's statements share its place: the second finds it
    /// without the registry's locks and allocates no flag of its own, and a
    /// stop that reached the first does not reach the second.
    #[test]
    fn a_connections_statements_share_its_place_and_a_stop_of_one_does_not_reach_the_next() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        r.open(7);
        let mut place = None;
        let first = r.begin_at(&mut place, start(7));
        let flag = first.handle().flag();
        assert_eq!(r.reset(7), 1);
        assert_eq!(first.handle().stopped(), Some(StopReason::Reset));
        drop(first);
        assert_eq!(r.running(), 0);
        // Between its statements, a stop finds nothing running to stop.
        assert_eq!(r.disconnected(7), 0);
        let mut s = start(7);
        s.resets_handled = 1;
        // Its client went: the next starts stopped, for that and not for the
        // RESET the first was stopped by.
        let second = r.begin_at(&mut place, s);
        assert_eq!(second.handle().stopped(), Some(StopReason::Disconnected));
        assert!(Arc::ptr_eq(&flag, &second.handle().flag()), "the second statement made a flag of its own");
        drop(second);
        r.forget(7);
        r.open(8);
        let mut place = None;
        let third = r.begin_at(&mut place, start(8));
        assert_eq!(third.handle().stopped(), None);
        assert!(!third.handle().flag().load(Ordering::Acquire));
    }

    /// A connection forgotten while its statement runs keeps its place until
    /// the statement ends, so the watchdog and a close still find it; and a
    /// session that kept the place looks it up again.
    #[test]
    fn a_place_forgotten_while_its_statement_runs_leaves_with_the_statement() {
        let now = Arc::new(AtomicU64::new(0));
        let r = registry(Arc::clone(&now), 100);
        r.open(9);
        let mut place = None;
        let running = r.begin_at(&mut place, start(9));
        r.forget(9);
        assert_eq!(r.running(), 1, "a forgotten connection's running statement left the registry");
        now.store(100, Ordering::Relaxed);
        assert_eq!(r.sweep(100, 0, None), 1, "the watchdog lost a forgotten connection's statement");
        drop(running);
        assert!(r.shards.iter().all(|s| s.lock().expect("shard").connections.is_empty()));
        // The session still holds the place it was given, which has left.
        let again = r.begin_at(&mut place, start(9));
        assert_eq!(r.running(), 1, "a statement on a forgotten place was not registered");
        drop(again);
        assert!(r.shards.iter().all(|s| s.lock().expect("shard").connections.is_empty()));
    }

    #[test]
    fn a_statement_its_client_left_before_it_began_starts_stopped() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        r.open(4);
        assert_eq!(r.disconnected(4), 0, "nothing was running");
        assert_eq!(r.begin(start(4)).stopped(), Some(StopReason::Disconnected));
        r.forget(4);
        // A reader's reports never grow the registry: a connection never
        // opened, or forgotten before its reader saw it go, keeps nothing.
        r.reset(5);
        r.disconnected(5);
        r.open(6);
        r.forget(6);
        r.disconnected(6);
        assert_eq!(r.begin(start(5)).stopped(), None);
        assert!(r.shards.iter().all(|s| s.lock().expect("shard").connections.is_empty()));
    }

    /// A realm with a timeout of its own (decision D8, `[[limits.realm]]`)
    /// has its statements stopped at that bound, and every other realm's at
    /// the server's: a shorter one stops only its realm's, a longer one or
    /// none spares only its realm's, and a `tx_timeout` is held to the bound
    /// of the realm it runs in.
    #[test]
    fn a_realms_own_timeout_stops_its_statements_and_no_other_realms() {
        let now = Arc::new(AtomicU64::new(0));
        let clock = Arc::clone(&now);
        let r = Arc::new(
            StatementRegistry::new(1_000, Arc::new(move || clock.load(Ordering::Relaxed)))
                .with_realm_timeouts([(Realm(2), 200), (Realm(3), 5_000), (Realm(4), 0)].into_iter().collect()),
        );
        assert_eq!(r.statement_timeout_ms_in(Realm(2)), 200);
        assert_eq!(r.statement_timeout_ms_in(Realm(9)), 1_000, "a realm with none of its own has the server's");
        let in_realm = |connection: u64, realm: u32| StatementStart {
            realm: Realm(realm),
            ..start(connection)
        };
        let server = r.begin(in_realm(1, 1));
        let shorter = r.begin(in_realm(2, 2));
        let longer = r.begin(in_realm(3, 3));
        let unbounded = r.begin(in_realm(4, 4));
        assert_eq!(shorter.with_handle(StatementHandle::deadline).flatten(), Some(Deadline { at_ms: 200, why: StopReason::Timeout }));
        assert_eq!(r.sweep(200, 0, None), 1);
        assert_eq!(shorter.stopped(), Some(StopReason::Timeout), "realm 2's own bound");
        assert_eq!(server.stopped(), None, "realm 1 runs under the server's bound, not realm 2's");
        assert_eq!(r.sweep(1_000, 0, None), 1);
        assert_eq!(server.stopped(), Some(StopReason::Timeout));
        assert_eq!(longer.stopped(), None, "realm 3's own bound is past the server's");
        assert_eq!(r.sweep(5_000, 0, None), 1);
        assert_eq!(longer.stopped(), Some(StopReason::Timeout));
        assert_eq!(unbounded.with_handle(StatementHandle::deadline).flatten(), None, "realm 4 has no bound of its own");
        assert_eq!(r.sweep(u64::MAX, 0, None), 0);
        assert_eq!(unbounded.stopped(), None);

        // A client's tx_timeout shortens its realm's bound, never lengthens it.
        assert_eq!(r.tx_deadline(Realm(2), 1_000), Some(Deadline { at_ms: 200, why: StopReason::Timeout }));
        assert_eq!(r.tx_deadline(Realm(3), 2_000), Some(Deadline { at_ms: 2_000, why: StopReason::TxTimeout }));
        assert_eq!(r.tx_deadline(Realm(1), 2_000), Some(Deadline { at_ms: 1_000, why: StopReason::Timeout }));
        assert_eq!(r.tx_deadline(Realm(4), 9_000), Some(Deadline { at_ms: 9_000, why: StopReason::TxTimeout }));
    }

    /// A client certificate, its key's digest `key`.
    fn certificate(key: u8) -> Arc<PeerCert> {
        Arc::new(PeerCert {
            subject_dn: format!("CN=client-{key}"),
            san_uris: Vec::new(),
            spki_sha256: [key; 32],
            root_spki_sha256: Some([0xCA; 32]),
            administrative: false,
            not_after_ms: None,
            chain_serials: Vec::new(),
        })
    }

    /// The watchdog asks the revocation lists about the certificate a
    /// statement's connection presented (the owner's decision of 2026-10-17,
    /// item 62): one the lists name is stopped, told its certificate was
    /// revoked, whether or not its session authenticated — a session that
    /// does not, on a server whose only gate is mutual TLS, has no standing
    /// to end — and one whose connection presented another certificate, or
    /// none, runs on. Without the lists to ask, nothing is stopped for a
    /// certificate. A connection the server forgets lets its certificate go:
    /// the next connection with its id presents its own.
    #[test]
    fn the_watchdog_stops_a_statement_whose_connections_certificate_is_revoked() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        for (connection, key) in [(1, 7u8), (2, 8), (4, 7)] {
            r.open(connection);
            r.presented(connection, certificate(key));
        }
        r.open(3);
        let mut authenticated = start(1);
        authenticated.standing = Some(standing("bob", 0, None));
        let doomed = r.begin(authenticated);
        let other = r.begin(start(2));
        let bare = r.begin(start(3));
        // A session that did not authenticate, on a connection that
        // presented the same certificate: no standing.
        let unauthenticated = r.begin(start(4));
        let revoked = |c: &PeerCert| c.spki_sha256 == [7; 32];
        assert_eq!(r.sweep(0, 0, None), 0, "stopped for a certificate with no lists to ask");
        assert_eq!(r.sweep_with(0, 0, None, Some(&revoked)), 2);
        assert_eq!(doomed.stopped(), Some(StopReason::CertificateRevoked));
        assert_eq!(
            unauthenticated.stopped(),
            Some(StopReason::CertificateRevoked),
            "a statement of a session that did not authenticate ran on past its certificate's revocation"
        );
        assert_eq!((other.stopped(), bare.stopped()), (None, None));
        let (code, message) = StopReason::CertificateRevoked.failure();
        assert_eq!(code, "Neo.ClientError.Security.Unauthorized");
        assert!(message.contains("certificate") && message.contains("revoked"), "{message}");
        assert_eq!(r.sweep_with(0, 0, None, Some(&revoked)), 0, "stopped twice");
        drop((doomed, other, bare, unauthenticated));
        r.forget(1);
        r.open(1);
        let after = r.begin(start(1));
        assert_eq!(r.sweep_with(0, 0, None, Some(&revoked)), 0, "a forgotten connection's certificate was kept");
        assert_eq!(after.stopped(), None);
    }

    /// The watchdog stops a statement at its connection's client
    /// certificate's notAfter whatever its session logged on with (ledger
    /// L-1743): one of a session that logged on with a password, whose own
    /// credential does not expire, and one of a session that did not
    /// authenticate, run through the certificate's last valid millisecond
    /// and are stopped at the first one past it, told the certificate
    /// expired. No list need be asked, and a statement on a connection whose
    /// certificate is still valid runs on.
    #[test]
    fn the_watchdog_stops_a_statement_at_its_connections_certificate_not_after() {
        let r = registry(Arc::new(AtomicU64::new(0)), 0);
        let expiring = Arc::new(PeerCert {
            not_after_ms: Some(5_999),
            ..(*certificate(7)).clone()
        });
        let lasting = Arc::new(PeerCert {
            not_after_ms: Some(60_000),
            ..(*certificate(8)).clone()
        });
        for (connection, presented) in [(1, Arc::clone(&expiring)), (2, expiring), (3, lasting)] {
            r.open(connection);
            r.presented(connection, presented);
        }
        let mut by_password = start(1);
        by_password.standing = Some(standing("bob", 0, None));
        let password = r.begin(by_password);
        let unauthenticated = r.begin(start(2));
        let valid = r.begin(start(3));
        assert_eq!(r.sweep(0, 5_999, None), 0, "stopped in its certificate's last valid millisecond");
        assert_eq!(
            r.sweep(0, 6_000, None),
            2,
            "a statement ran on past its connection's client certificate's notAfter"
        );
        for (who, s) in [("a password's session", &password), ("a session that did not authenticate", &unauthenticated)] {
            let (code, message) = s.stopped().map(StopReason::failure).expect("stopped");
            assert_eq!(code, "Neo.ClientError.Security.TokenExpired", "{who}");
            assert!(message.contains("certificate") && message.contains("expired"), "{who}: {message}");
        }
        assert_eq!(valid.stopped(), None, "a statement on a connection whose certificate is valid was stopped");
    }

    /// A RUN's payload: `text`, and empty parameters and extras.
    fn run_payload(text: &str) -> Vec<u8> {
        let mut p = vec![0xB3, 0x10];
        let len = text.len();
        if len < 16 {
            p.push(0x80 | len as u8);
        } else if len < 256 {
            p.extend_from_slice(&[0xD0, len as u8]);
        } else if len <= usize::from(u16::MAX) {
            p.push(0xD1);
            p.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            p.push(0xD2);
            p.extend_from_slice(&(len as u32).to_be_bytes());
        }
        p.extend_from_slice(text.as_bytes());
        p.extend_from_slice(&[0xA0, 0xA0]);
        p
    }

    /// What the lane takes and what waits for a worker (batch 3p, B):
    /// session setup and transactions' bounds are setup; a write, with the
    /// PULL that takes its stream, is a write; a read, its PULL, a schema
    /// command, an administrative statement, a CALL and anything not told
    /// apart are heavy.
    #[test]
    fn the_lane_takes_session_setup_and_writes_and_leaves_reads_to_the_workers() {
        use LaneClass::{Heavy, Setup, Write};
        let mut w = LaneWatch::new();
        assert_eq!(w.saw(&handshake(false)), Setup, "the handshake runs nothing");
        assert_eq!(w.saw(&message(&[0xB1, 0x01, 0xA0])), Setup, "HELLO");
        assert_eq!(w.saw(&message(&[0xB1, 0x6A, 0xA0])), Setup, "LOGON");
        let pull = message(&[0xB1, 0x3F, 0xA0]);
        let mut write = message(&run_payload("CREATE (:W {i: $i})"));
        write.extend_from_slice(&pull);
        assert_eq!(w.saw(&write), Write, "a write and its PULL");
        let mut read = message(&run_payload("MATCH (n:W) RETURN count(n) AS n"));
        read.extend_from_slice(&pull);
        assert_eq!(w.saw(&read), Heavy, "a read and its PULL");
        assert_eq!(w.saw(&pull), Heavy, "a PULL after a read takes the read's stream");
        let merge = format!("// a write, its comment first
MERGE (u:User {{id: $id}}) SET u.at = $at {}", " ".repeat(300));
        assert_eq!(w.saw(&message(&run_payload(&merge))), Write, "a write past a short string's length");
        assert_eq!(w.saw(&pull), Write, "a PULL after a write");
        for (text, what) in [
            ("RETURN 'CREATE' AS word // SET", "a keyword in a string or a comment"),
            ("MATCH (n) WHERE n.delete = false RETURN n.set", "keywords as property keys"),
            ("RETURN {set: 1} AS m", "a keyword as a map key"),
            ("CALL db.labels()", "a procedure"),
            ("CREATE ROLE helpers FOR REALM 1", "an administrative statement"),
            ("CREATE CONSTRAINT k FOR (n:W) REQUIRE n.i IS UNIQUE", "a constraint's declaration"),
            ("CREATE INDEX i FOR (n:W) ON (n.i)", "an index's declaration"),
            ("DROP INDEX i", "an index's drop"),
        ] {
            assert_eq!(w.saw(&message(&run_payload(text))), Heavy, "{what}: `{text}`");
            assert_eq!(w.saw(&pull), Heavy, "the PULL of {what}");
        }
        assert_eq!(w.saw(&message(&[0xB1, 0x11, 0xA0])), Setup, "BEGIN");
        assert_eq!(w.saw(&message(&[0xB0, 0x12])), Setup, "COMMIT");
        assert_eq!(w.saw(&[0x00, 0x00]), Setup, "a keep-alive");
        assert_eq!(w.saw(&message(&[0xB1, 0x7F, 0xA0])), Heavy, "a message the watch does not know");
        // A write split across two reads: its first part does not hold its
        // text whole, so it is heavy; once the text is whole, the rest is a
        // write.
        let mut split = message(&run_payload(&format!("CREATE (:Big {{text: '{}'}})", "x".repeat(400))));
        split.extend_from_slice(&pull);
        let (first, rest) = split.split_at(40);
        assert_eq!(w.saw(first), Heavy, "a RUN whose text is not whole yet");
        assert_eq!(w.saw(rest), Write, "its rest, and its PULL");
        // Several messages in one read: the heaviest of them.
        let mut mixed = message(&[0xB1, 0x01, 0xA0]);
        mixed.extend_from_slice(&read);
        assert_eq!(w.saw(&mixed), Heavy, "a HELLO pipelined with a read");
        let mut begun = message(&[0xB1, 0x11, 0xA0]);
        begun.extend_from_slice(&write);
        assert_eq!(w.saw(&begun), Write, "a BEGIN pipelined with a write");
    }

    /// A COMMIT IS CLASSED BY WHAT IT PUBLISHES AND BY WHAT THE WATCH COULD
    /// NOT TELL (batch 3p, B's re-reviews). A COMMIT publishes the
    /// transaction's buffered writes — it decides each write's rights again,
    /// seals and applies them, O(writes) — and was classed with the
    /// transaction's bounds as setup, so a large transaction's COMMIT could
    /// take the lane worker kept for a new connection's HELLO. It was then
    /// made as heavy as the heaviest statement its transaction ran, and a
    /// read is heavy: the COMMIT of a transaction of reads, which publishes
    /// nothing, waited for an engine worker behind the very reads the lane is
    /// there for, its transaction and snapshot open meanwhile, and could
    /// fail past its `tx_timeout`. Now the COMMIT of a transaction that
    /// wrote is a write, with reads or without; of one that ran nothing or
    /// reads alone, setup; and only of one that ran what the watch cannot
    /// class — a `CALL`, a schema command, an administrative statement, a
    /// text it does not read — heavy. BEGIN and ROLLBACK stay setup, and each
    /// BEGIN forgets what the transaction before it ran.
    #[test]
    fn a_commit_is_classed_by_what_it_publishes_and_by_what_the_watch_could_not_tell() {
        use LaneClass::{Heavy, Setup, Write};
        let mut w = LaneWatch::new();
        assert_eq!(w.saw(&handshake(false)), Setup);
        let begin = message(&[0xB1, 0x11, 0xA0]);
        let commit = message(&[0xB0, 0x12]);
        let rollback = message(&[0xB0, 0x13]);
        let pull = message(&[0xB1, 0x3F, 0xA0]);
        let write = message(&run_payload("UNWIND $rows AS row CREATE (:W {i: row})"));
        let read = message(&run_payload("MATCH (n:W) RETURN count(n) AS n"));
        let call = message(&run_payload("CALL db.labels()"));
        let schema = message(&run_payload("CREATE INDEX i FOR (n:W) ON (n.i)"));
        let admin = message(&run_payload("CREATE ROLE helpers FOR REALM 1"));
        let past = chunked(&run_payload(&format!("RETURN '{}' AS x", "x".repeat(LANE_TEXT_BYTES))));
        let not_a_string = message(&[0xB3, 0x10, 0x01, 0xA0, 0xA0]);
        assert_eq!(w.saw(&begin), Setup, "BEGIN");
        assert_eq!(w.saw(&commit), Setup, "the COMMIT of a transaction that ran nothing");
        for (ran, class, what) in [
            (vec![&write], Write, "writes"),
            (vec![&write, &write], Write, "two writes"),
            (vec![&read], Setup, "a read"),
            (vec![&read, &read], Setup, "two reads"),
            (vec![&write, &read], Write, "a write and a read"),
            (vec![&read, &write], Write, "a read and a write"),
            (vec![&read, &call], Heavy, "a read and a CALL"),
            (vec![&write, &call], Heavy, "a write and a CALL"),
            (vec![&schema], Heavy, "a schema command"),
            (vec![&admin], Heavy, "an administrative statement"),
            (vec![&read, &past], Heavy, "a text past what the watch reads"),
            (vec![&write, &not_a_string], Heavy, "a RUN whose text is not a string"),
        ] {
            assert_eq!(w.saw(&begin), Setup, "BEGIN");
            for run in ran {
                w.saw(run);
                w.saw(&pull);
            }
            assert_eq!(w.saw(&commit), class, "the COMMIT of a transaction that ran {what}");
        }
        assert_eq!(w.saw(&begin), Setup, "BEGIN");
        assert_eq!(w.saw(&write), Write);
        assert_eq!(w.saw(&rollback), Setup, "a ROLLBACK publishes nothing, whatever ran");
        assert_eq!(w.saw(&begin), Setup, "BEGIN");
        assert_eq!(w.saw(&commit), Setup, "a BEGIN did not forget the last transaction's statements");
        // A transaction pipelined whole in one read: its heaviest message.
        let mut whole = begin.clone();
        whole.extend_from_slice(&write);
        whole.extend_from_slice(&pull);
        whole.extend_from_slice(&commit);
        assert_eq!(w.saw(&whole), Write, "a transaction of a write, pipelined in one read");
        // An autocommit write before a transaction is none of its statements.
        assert_eq!(w.saw(&write), Write);
        assert_eq!(w.saw(&pull), Write);
        assert_eq!(w.saw(&begin), Setup, "BEGIN");
        assert_eq!(w.saw(&commit), Setup, "an autocommit write counted to the transaction after it");
    }

    /// A BEGIN NAMING `engram.asOf` IS HEAVY, AND A PLAIN ONE SETUP (ledger
    /// L-2137). A BEGIN was classed setup by its tag alone, though one whose
    /// extras, or whose `tx_metadata`, name `engram.asOf` builds its
    /// point-in-time view as it begins, O(graph): it could take the lane's
    /// worker kept for new connections' HELLO while reads held every engine
    /// worker. Told at the message's end, as a RUN's text is: heavy named at
    /// the top or in `tx_metadata`, and named in a BEGIN split across reads
    /// anywhere; setup with no extras, or with bookmarks and a timeout alone.
    #[test]
    fn a_begin_naming_engram_as_of_is_heavy_and_a_plain_one_setup() {
        use LaneClass::{Heavy, Setup};
        let key = |k: &str| {
            let mut b = vec![0x80 | k.len() as u8];
            b.extend_from_slice(k.as_bytes());
            b
        };
        let begin = |extras: &[u8]| {
            let mut b = vec![0xB1, 0x11];
            b.extend_from_slice(extras);
            b
        };
        let mut top = vec![0xA1];
        top.extend(key("engram.asOf"));
        top.push(0x05);
        let mut meta = vec![0xA1];
        meta.extend(key("tx_metadata"));
        meta.push(0xA1);
        meta.extend(key("engram.asOf"));
        meta.push(0x05);
        let mut plain = vec![0xA2];
        plain.extend(key("bookmarks"));
        plain.push(0x91);
        plain.extend(key("bm:0001"));
        plain.extend(key("tx_timeout"));
        plain.extend_from_slice(&[0xC9, 0x03, 0xE8]);
        let mut w = LaneWatch::new();
        assert_eq!(w.saw(&handshake(false)), Setup);
        assert_eq!(w.saw(&message(&begin(&[0xA0]))), Setup, "a BEGIN with no extras");
        assert_eq!(w.saw(&message(&begin(&plain))), Setup, "a BEGIN with bookmarks and a timeout");
        assert_eq!(w.saw(&message(&begin(&top))), Heavy, "a BEGIN naming engram.asOf in its extras");
        assert_eq!(w.saw(&message(&begin(&meta))), Heavy, "a BEGIN naming engram.asOf in its tx_metadata");
        assert_eq!(w.saw(&message(&begin(&[0xA0]))), Setup, "a plain BEGIN after one naming engram.asOf");
        // Split inside the key: neither part holds it whole.
        let whole = message(&begin(&top));
        for at in 1..whole.len() {
            let (first, rest) = whole.split_at(at);
            let classes = (w.saw(first), w.saw(rest));
            assert_eq!(classes.1, Heavy, "a BEGIN naming engram.asOf split at byte {at}: its end");
        }
        assert_eq!(w.saw(&message(&begin(&plain))), Setup, "a plain BEGIN after the splits");
        let commit = message(&[0xB0, 0x12]);
        assert_eq!(w.saw(&message(&begin(&top))), Heavy);
        assert_eq!(w.saw(&commit), Setup, "the COMMIT of a point-in-time transaction that ran nothing");
        // The decoder takes a string of any size under any of its markers
        // (8-, 16- and 32-bit lengths included), and the server reads the
        // decoded key: a client that spells `engram.asOf` with a wider
        // marker than the tiny one names the same view, and is as heavy.
        let wide: [&[u8]; 3] = [&[0xD0, 0x0B], &[0xD1, 0x00, 0x0B], &[0xD2, 0x00, 0x00, 0x00, 0x0B]];
        for marker in wide {
            let spelt = || {
                let mut b = marker.to_vec();
                b.extend_from_slice(b"engram.asOf");
                b
            };
            let mut top = vec![0xA1];
            top.extend(spelt());
            top.push(0x05);
            let mut meta = vec![0xA1];
            meta.extend(key("tx_metadata"));
            meta.push(0xA1);
            meta.extend(spelt());
            meta.push(0x05);
            assert_eq!(w.saw(&message(&begin(&top))), Heavy, "engram.asOf under the marker {marker:02X?} in the extras");
            assert_eq!(
                w.saw(&message(&begin(&meta))),
                Heavy,
                "engram.asOf under the marker {marker:02X?} in tx_metadata"
            );
            assert_eq!(w.saw(&message(&begin(&plain))), Setup, "a plain BEGIN after one under {marker:02X?}");
        }
    }

    /// A RUN's payload: `text`, one string parameter `p` of `params` bytes,
    /// and empty extras.
    fn run_with_params(text: &str, params: usize) -> Vec<u8> {
        let mut p = run_payload(text);
        // The empty parameter map and extras, replaced.
        p.truncate(p.len() - 2);
        p.extend_from_slice(&[0xA1, 0x81, b'p', 0xD2]);
        p.extend_from_slice(&u32::try_from(params).expect("small").to_be_bytes());
        p.extend(std::iter::repeat_n(b'v', params));
        p.push(0xA0);
        p
    }

    /// A Bolt message of any size, cut into chunks of at most 65,535 bytes.
    fn chunked(payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        for chunk in payload.chunks(usize::from(u16::MAX)) {
            b.extend_from_slice(&u16::try_from(chunk.len()).expect("a chunk").to_be_bytes());
            b.extend_from_slice(chunk);
        }
        b.extend_from_slice(&[0, 0]);
        b
    }

    /// THE WATCH KEEPS ONLY WHAT CLASSES A MESSAGE (batch 3p, B's review): a
    /// RUN's text, never its parameters, and nothing of a message past its
    /// tag otherwise. A RUN with a mebibyte of parameters, and a LOGON whose
    /// credentials are as long, leave the watch holding no more than it
    /// keeps between messages; and a text past that is let go of at its
    /// message's end, so a connection that once sent a long text holds none
    /// of it for its life. The watch copied every message's body up to
    /// 64 KiB and kept the buffer's capacity: about 625 MiB at 10,000
    /// connections, on no meter.
    #[test]
    fn the_lane_watch_keeps_a_runs_text_alone_and_lets_a_long_one_go() {
        let mut w = LaneWatch::new();
        assert_eq!(w.saw(&handshake(false)), LaneClass::Setup);
        let mut logon = vec![0xB1, 0x6A, 0xA1, 0x8B];
        logon.extend_from_slice(b"credentials");
        logon.push(0xD2);
        logon.extend_from_slice(&(1u32 << 20).to_be_bytes());
        logon.extend(std::iter::repeat_n(b's', 1 << 20));
        assert_eq!(w.saw(&chunked(&logon)), LaneClass::Setup, "a LOGON");
        assert!(w.held_bytes() <= LANE_KEEP_BYTES, "a LOGON's credentials were kept: {} bytes", w.held_bytes());
        let run = run_with_params("CREATE (:W {p: $p})", 1 << 20);
        assert_eq!(w.saw(&chunked(&run)), LaneClass::Write, "a write with a mebibyte of parameters");
        assert!(w.held_bytes() <= LANE_KEEP_BYTES, "a RUN's parameters were kept: {} bytes", w.held_bytes());
        let long = format!("CREATE (:W {{text: '{}'}})", "x".repeat(LANE_TEXT_BYTES - 64));
        assert_eq!(w.saw(&chunked(&run_payload(&long))), LaneClass::Write, "a write of a long text");
        assert_eq!(w.held_bytes(), 0, "a long text's buffer was kept past its message's end");
        let past = format!("CREATE (:W {{text: '{}'}})", "x".repeat(LANE_TEXT_BYTES));
        assert_eq!(w.saw(&chunked(&run_payload(&past))), LaneClass::Heavy, "a text past what the watch classes");
        assert_eq!(w.held_bytes(), 0, "a text past what the watch classes was kept");
    }
}
