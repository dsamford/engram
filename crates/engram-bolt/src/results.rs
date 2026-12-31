//! Results a client has not pulled yet, charged to the principal whose
//! statement produced them (remediation plan M40 — the interim before the
//! per-realm memory pool).
//!
//! A statement's whole result is built before its RUN is answered, and it
//! stays in the session until the client pulls or discards its last record.
//! A client that runs statements and never pulls them parks that memory for
//! as long as its connections live, on every connection its principal may
//! hold. So every open result is held in the server's [`ResultLedger`]
//! against its principal, by an estimate of what it occupies
//! ([`result_bytes`]), and a principal past its allowance is refused its next
//! result by name rather than handed more memory.
//!
//! # Released
//!
//! A result's hold goes when its stream ends — its last record pulled or
//! discarded — and with everything else its session drops: at RESET, at
//! LOGOFF, when the connection goes, and when the session ends because its
//! credential expired, its sessions were revoked, or a reloaded revocation
//! list names its connection's client certificate. That last case cannot
//! wait for the client: a session that sends nothing more never reaches a
//! statement boundary. So the server's watchdog sweeps the ledger
//! ([`ResultLedger::sweep`], [`ResultLedger::sweep_with`]) and releases the
//! rows of every session that has ended; the client is told why at its next
//! PULL.
//!
//! A session whose sessions were revoked, or whose connection's client
//! certificate a reloaded revocation list names, has its rows released at
//! the first sweep. One whose credential expired — or, on a connection that
//! presented a client certificate, whose certificate passed its notAfter
//! first, whatever the session logged on with (ledger L-1744) — keeps a
//! stream its client is still
//! reading (security milestone §4.2): the stream drains after the expiry, and
//! the session's next statement is refused, as the expiry itself is. Its rows
//! were built, and authorized, before the expiry, and a result cut part way
//! reads to a driver as a network fault. Its client reads it by the RUN that
//! opened it and by each PULL or DISCARD after that takes a record
//! ([`OpenResult::read_at`]), and the sweep releases it once it has gone
//! [`EXPIRED_STREAM_IDLE_MS`] without one: a client that stopped reading
//! parks it no longer than that. A PULL of no records is refused, never
//! counted. However it is read, the sweep releases it the ledger's drain
//! after the expiry — [`EXPIRED_STREAM_DRAIN_MS`] unless the server's
//! operator lowered it ([`ResultLedger::with_expired_stream_drain`]), and at
//! the expiry itself at `0` — and a PULL past that is refused: a client that
//! pulls a record a minute holds it no longer than that either.
//!
//! A hold shrinks before then, as the client goes through the result: a PULL
//! or a DISCARD that leaves records to come frees the rows it is done with,
//! and what their values were charged goes with them
//! ([`ResultHold::give_back`], [`row_freed_bytes`]). A client paging through
//! a large result holds what it has not read and, of what it has, only each
//! row's place in the result and the lists rows share, until the result
//! ends.
//!
//! # Held until its bytes have gone
//!
//! A record pulled has not given its memory back: it is encoded bytes now,
//! waiting for the connection's writer, and a client that pulls and never
//! reads its socket parks them there as it parked the rows. Where the
//! adapter writes replies later than the session produces them, what the
//! records a PULL sends were charged moves to a part of the stream's hold
//! ([`ResultHold::part`]), handed to the adapter with that PULL's reply and
//! given back once the reply is written. The parts keep the result's one
//! entry in the ledger, which stays until the last of them goes: a PULL is
//! held to no rate, and the ledger's shards are the locks every principal's
//! RUN takes and the sweep walks, so it does not grow by a PULL. A stream whose last
//! records a PULL sends keeps its own hold until that reply is written
//! ([`ResultHold::sending`], [`ResultHold::sent`]). However a stream ends —
//! its last record pulled, a RESET or a LOGOFF with records still to pull,
//! its session ending — what it sent stays charged until it is written, and
//! what it never sent goes with its rows. The rows of what was sent are
//! freed at once: the ledger keeps the charge, not the result. The sweep
//! frees a session's rows, and leaves the charge of what it sent for the
//! writer.
//!
//! # Sessions that do not authenticate
//!
//! A session of a server that authenticates nobody has no principal to be
//! charged to. Such sessions' results are held together, to one allowance
//! the size of a principal's ([`ResultLedger::hold_unauthenticated`]), which
//! a client opening more connections does not multiply. They are counted
//! apart from the principals', with no lock, and nothing but its session
//! ends such a session — unless it is held to a client certificate (below)
//! — so the sweep has nothing of theirs to release. With
//! no allowance (`0`) there is nothing to weigh them against either, so
//! such a session's result is neither sized nor held: a bound turned off
//! costs their statements nothing. One held to a client certificate is
//! held for the sweep, and not sized (below).
//!
//! The allowance is taken in blocks (ledger L-1258). Every engine worker's
//! sessions' results were one shared count, written twice a result by every
//! worker: cheap on one thread, and dearer with each thread that writes it.
//! So each thread that holds such a result reserves a block of the allowance
//! from the shared count ([`BLOCK_BYTES`], or what is left of the allowance
//! when less is) and holds its sessions' results against it, and a result's
//! end gives its bytes back to the block it came from, on whichever thread
//! it ends. A result then writes its thread's own block, and the shared
//! count is written once a block. The bound stays exact in total: the shared
//! count is every result's bytes and every block's unspent credit together,
//! never past the allowance; a block keeps at most twice a block's worth,
//! giving the rest back to the shared count; and before a result is refused
//! the credit every thread's block keeps unspent is taken back, so what an
//! idle thread kept never refuses a result that fits. A thread's block is
//! given back when the thread ends. A result larger than a block is counted
//! on the shared count itself, as it is rare and its own size dwarfs the
//! write.
//!
//! # Sessions held to a client certificate
//!
//! A session that does not authenticate on a server that verifies client
//! certificates has its connection's certificate for a credential: mutual
//! TLS is the only gate such a server has, and the session is held to the
//! certificate at every statement. Its results are held to it too (ledger
//! L-1598), so they are counted apart from the other unauthenticated
//! sessions' ([`ResultLedger::hold_unauthenticated_presenting`]): each is an
//! entry in the shards, as a principal's result is, keyed by the certificate
//! — its key's SHA-256 picks the shard — and charged to the allowance the
//! unauthenticated sessions share, on its shared count and not a thread's
//! block. The sweep releases one at once when the revocation lists the
//! server serves name its certificate, and treats the certificate's
//! notAfter as an authenticated session's credential expiry: the result
//! drains while its client reads it, as above. So such a result is held
//! even with no allowance. It is then counted nowhere, and nothing weighs
//! it: the sweep needs its entry and its rows, not its size, so it is not
//! sized, and a PULL frees its rows without sizing them or telling its hold
//! ([`ResultHold::counts`]). It costs a shard's lock a result, as a
//! principal's does, where the other unauthenticated sessions' results take
//! none; under an allowance, a PULL that leaves records to come takes that
//! lock again to give back what it freed, as a principal's does, where the
//! others' write their thread's block.
//!
//! # Sharded by principal
//!
//! The ledger is [`ResultLedger::SHARDS`] shards, each a lock over the
//! principals that fall in it and their open results, on cache lines of its
//! own. A principal's results, and what it holds, are all in its shard, so a
//! hold is weighed against its allowance under one lock, and two principals
//! rarely meet on one. A hold keeps its shard, not the ledger, and counts in
//! its shard, so nothing every principal's RUN writes is shared but the
//! shard it lands in. It copies no string: the principal is keyed by its
//! session's own standing, shared, and looked up by the issuer and subject
//! that standing holds. The sweep walks one shard at a time, and holds a
//! shard's lock for the open results of that shard's principals alone:
//! spread over many principals, about one shard's part of them, but one
//! principal with many open results is swept under one lock, the one its
//! RUNs take. One principal's connections still share its shard's lock,
//! held for a map lookup and an insertion at a RUN and as long again at a
//! stream's end.
//!
//! # Nothing is freed under a shard's lock
//!
//! Every RUN of the principals in a shard takes its lock, so a result's rows
//! — up to a whole allowance of them — are never dropped while it is held: a
//! hold going, and the sweep, take what they release out under the lock and
//! free it after. Freed under it, one tenant's RESET of a large result
//! stalled the statements of every tenant that shared the lock for the
//! length of the deallocation.
//!
//! # What is counted
//!
//! An estimate of what the values hold, not the allocator's figure: each
//! value's slot, the bytes of its strings, and what its lists, maps, nodes
//! and relationships hold, with a fixed cost per map entry. A list shared by
//! many rows is one allocation, and is counted once. Spare capacity and the
//! allocator's own headers are not counted, so the real figure is somewhat
//! higher; the allowance is set with that in mind, as a bound on what a
//! client can park, not an exact one.

use std::borrow::Borrow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use engram_authz::{PeerCert, PolicySnapshot, Standing, Validity};
use engram_cypher::Value;
use engram_graph::QueryResult;

/// What one map entry costs besides its key and value: the tree's node share.
const MAP_ENTRY_BYTES: usize = 48;

/// How long the watchdog's sweep leaves a stream of a session whose
/// credential has expired without a PULL before it releases it, in
/// milliseconds: such a stream drains while its client is pulling it — see
/// the module docs.
pub const EXPIRED_STREAM_IDLE_MS: u64 = 60_000;

/// How long after its session's credential expired the watchdog's sweep
/// releases a stream, however recently its client read it, in milliseconds,
/// unless the server's operator lowered it
/// ([`ResultLedger::with_expired_stream_drain`]): the drain is a window
/// bounded and known (security milestone §4.2), not one a client pulling a
/// record a minute holds open for as long as its rows last — see the module
/// docs. The longest the drain may be set to.
pub const EXPIRED_STREAM_DRAIN_MS: u64 = 10 * 60_000;

/// What a PULL of a stream its session's credential expired the drain's
/// bound ago or more is refused with ([`ResultLedger::expired_stream_drain_ms`]),
/// as the sweep's release of it is told.
pub const EXPIRED_STREAM_RELEASED: &str =
    "the credential has expired, and the results its session had not pulled were released";

/// What a PULL of a stream is refused with once its connection's client
/// certificate expired the drain's bound ago or more, as the sweep's release
/// of it is told: a session that does not authenticate, for which the
/// certificate is all the credential it has
/// ([`ResultLedger::hold_unauthenticated_presenting`]), and one that logged on
/// with a password or a token whose credential outlasts the certificate
/// ([`ResultLedger::hold_presenting`]; ledger L-1744).
pub const CERTIFICATE_EXPIRED_STREAM_RELEASED: &str =
    "this connection's client certificate has expired, and the results its session had not pulled were released";

/// What a PULL of a stream is refused with once the revocation lists the
/// server serves name its connection's client certificate, as the sweep's
/// release of it is told (the owner's decision of 2026-10-17, item 62).
pub const CERTIFICATE_REVOKED_STREAM_RELEASED: &str = "this connection's client certificate was revoked by the server's \
     revocation lists, and the results its session had not pulled were released";

/// The bytes `result` holds, as estimated — see the module docs.
#[must_use]
pub fn result_bytes(result: &QueryResult) -> usize {
    let mut shared = Shared::Once(BTreeSet::new());
    let columns = result
        .columns
        .iter()
        .fold(0usize, |n, c| n.saturating_add(std::mem::size_of::<String>() + c.len()));
    result.rows.iter().fold(columns, |n, row| {
        let row_bytes = row
            .iter()
            .fold(std::mem::size_of::<Vec<Value>>(), |m, v| m.saturating_add(value_bytes(v, &mut shared)));
        n.saturating_add(row_bytes)
    })
}

/// What freeing `row`'s values gives back of what [`result_bytes`] charged
/// for its result. What the rows of a result give back so, together, is
/// never more than it was charged, nor more than is freed: a list other
/// values hold as well is not freed with the row, so it gives back nothing
/// here — it goes with the rest of the result — and nor does the row's own
/// place in the result, which stays until the result goes.
#[must_use]
pub fn row_freed_bytes(row: &[Value]) -> usize {
    let mut shared = Shared::Elsewhere;
    row.iter().fold(0usize, |n, v| n.saturating_add(value_bytes(v, &mut shared)))
}

/// How a list other values hold too is counted.
enum Shared {
    /// Once, the first time it is met: what holding a result costs. The
    /// lists met so far, by address.
    Once(BTreeSet<usize>),
    /// Not at all: what freeing a row gives back, since a list held
    /// elsewhere as well is not freed with it.
    Elsewhere,
}

impl Shared {
    /// Whether a list at `at`, which other values hold too, counts here.
    fn counts(&mut self, at: usize) -> bool {
        match self {
            Shared::Once(met) => met.insert(at),
            Shared::Elsewhere => false,
        }
    }
}

fn value_bytes(v: &Value, shared: &mut Shared) -> usize {
    let held = match v {
        Value::Str(s) => s.len(),
        Value::List(items) | Value::Path(items) => {
            // A list other values hold too is one allocation: counted the
            // first time it is met.
            if Arc::strong_count(items) > 1 && !shared.counts(Arc::as_ptr(items) as usize) {
                0
            } else {
                items.iter().fold(0usize, |n, x| n.saturating_add(value_bytes(x, shared)))
            }
        }
        Value::Map(m) => map_bytes(m, shared),
        Value::Node { labels, props, .. } => labels
            .iter()
            .fold(map_bytes(props, shared), |n, l| n.saturating_add(std::mem::size_of::<String>() + l.len())),
        Value::Rel { rel_type, props, .. } => map_bytes(props, shared).saturating_add(rel_type.len()),
        Value::DateTime { zone, .. } => zone.as_ref().map_or(0, String::len),
        Value::Peer { value, .. } => value_bytes(value, shared),
        _ => 0,
    };
    held.saturating_add(std::mem::size_of::<Value>())
}

fn map_bytes(m: &BTreeMap<String, Value>, shared: &mut Shared) -> usize {
    m.iter().fold(0usize, |n, (k, v)| {
        n.saturating_add(MAP_ENTRY_BYTES + k.len()).saturating_add(value_bytes(v, shared))
    })
}

/// Why an open result was released before its client pulled it.
const HELD: u8 = 0;
const EXPIRED: u8 = 1;
const REVOKED: u8 = 2;
const CERTIFICATE_REVOKED: u8 = 3;
/// The connection's client certificate passed its notAfter: of a session
/// that does not authenticate, or before the credential of one that logged
/// on another way. As [`EXPIRED`], the certificate its credential.
const CERTIFICATE_EXPIRED: u8 = 4;
/// Dropped by the server's memory reclaim to relieve its memory (ledger
/// L-2056); its stream answers why, with what it held.
const MEMORY: u8 = 5;
/// A graph its statement stood on went.
const GRAPH_GONE: u8 = 6;

/// One result's rows, shared by the stream that pulls them and the ledger
/// that may release them before it does.
#[derive(Debug)]
pub struct OpenResult {
    rows: Mutex<Option<QueryResult>>,
    released: AtomicU8,
    /// When its client last read it, in wall-clock milliseconds on its
    /// session's clock; `0` until it is told ([`OpenResult::read_at`]).
    read_ms: AtomicU64,
    /// What it is counted at against the server's memory, given back
    /// whenever its rows are released, whatever releases them
    /// ([`OpenResult::counted_as`]).
    memory: std::sync::OnceLock<engram_graph::stmt_memory::ResultRelease>,
    /// The imported identities of the nodes its rows hold (ledger L-2348),
    /// read by the statement under its own key view, as it ran: what a node
    /// is named by when the rows are pulled or taken, with no store read then.
    identities: std::sync::OnceLock<NodeIdentityMap>,
}

/// A result's nodes that have an imported identity, by node id (ledger
/// L-2348).
pub type NodeIdentityMap = Arc<std::collections::BTreeMap<u64, String>>;

impl OpenResult {
    /// The rows of `result`, open for pulling.
    #[must_use]
    pub fn new(result: QueryResult) -> Arc<OpenResult> {
        Arc::new(OpenResult {
            rows: Mutex::new(Some(result)),
            released: AtomicU8::new(HELD),
            read_ms: AtomicU64::new(0),
            memory: std::sync::OnceLock::new(),
            identities: std::sync::OnceLock::new(),
        })
    }

    /// Its nodes' imported identities, as its statement read them (ledger
    /// L-2348).
    pub fn named_by(&self, identities: NodeIdentityMap) {
        let _ = self.identities.set(identities);
    }

    /// [`OpenResult::named_by`]'s map, where its statement's graph had one.
    #[must_use]
    pub fn identities(&self) -> Option<NodeIdentityMap> {
        self.identities.get().cloned()
    }

    /// Its rows are counted against the server's memory by `memory` (ledger
    /// L-2056): whatever releases them — the result ledger's sweep for an
    /// expired credential or certificate or revoked sessions, or the
    /// memory reclaim — gives that charge back with them, and no stop takes
    /// it once they are gone.
    pub fn counted_as(&self, memory: engram_graph::stmt_memory::ResultRelease) {
        let _ = self.memory.set(memory);
    }

    /// The rows went: their charge goes with them.
    fn give_back_memory(&self) {
        if let Some(m) = self.memory.get() {
            m.released();
        }
    }

    /// Its client read it at `now_ms`, on its session's clock — the RUN that
    /// opened it, or a PULL or DISCARD that took a record of it. A stream of
    /// a session whose credential has expired is kept for its client while
    /// it is read within [`EXPIRED_STREAM_IDLE_MS`] of the last time, until
    /// [`EXPIRED_STREAM_DRAIN_MS`] after the expiry (module docs). A
    /// PULL tells it while it holds the rows' lock, so a sweep that then
    /// finds the rows free reads what that PULL told.
    pub fn read_at(&self, now_ms: u64) {
        self.read_ms.fetch_max(now_ms, Ordering::AcqRel);
    }

    /// The rows, to pull from — `None` once released, and
    /// [`OpenResult::released`] then says why.
    pub fn rows(&self) -> std::sync::MutexGuard<'_, Option<QueryResult>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The Neo4j status code and message a PULL of a released result is
    /// answered with; `None` while it is held.
    #[must_use]
    pub fn released(&self) -> Option<(&'static str, &'static str)> {
        match self.released.load(Ordering::Acquire) {
            EXPIRED => Some(("Neo.ClientError.Security.TokenExpired", EXPIRED_STREAM_RELEASED)),
            REVOKED => Some((
                "Neo.ClientError.Security.Unauthorized",
                "the session was revoked, and the results it had not pulled were released",
            )),
            CERTIFICATE_REVOKED => Some(("Neo.ClientError.Security.Unauthorized", CERTIFICATE_REVOKED_STREAM_RELEASED)),
            CERTIFICATE_EXPIRED => Some(("Neo.ClientError.Security.TokenExpired", CERTIFICATE_EXPIRED_STREAM_RELEASED)),
            MEMORY => Some((
                "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
                "the result was dropped to relieve the server's memory; nothing of it is answered; retry",
            )),
            GRAPH_GONE => Some(crate::statements::StopReason::GraphGone.failure()),
            _ => None,
        }
    }

    /// Whether it was released for a reason of its own — its session's
    /// credential or certificate expired, its sessions were revoked — and
    /// not for memory: its next read is answered with that reason, never
    /// with a memory error (ledger L-2056's review).
    #[must_use]
    pub fn released_by_its_session(&self) -> bool {
        !matches!(self.released.load(Ordering::Acquire), HELD | MEMORY)
    }

    /// Release the rows now to relieve the server's memory (ledger L-2056),
    /// unless a PULL is reading them now, which releases them itself as it
    /// ends: whether nothing of them is held any more — they went now, or
    /// before — and so the bytes they were counted at go with them. The
    /// server's memory reclaim, which dropped the result, calls it, and
    /// frees them on its own thread; and so does a PULL that read them as
    /// they were dropped, once it is done with them.
    ///
    /// Rows the result ledger's sweep released first keep the reason it
    /// gave (ledger L-2056's review): stored over it, a revoked or expired
    /// session's next read was told to run the statement again, for memory
    /// its sweep had freed already.
    pub fn release_for_memory(&self) -> bool {
        let Ok(mut rows) = self.rows.try_lock() else {
            return false;
        };
        let Some(gone) = rows.take() else {
            return true;
        };
        self.released.store(MEMORY, Ordering::Release);
        drop(rows);
        drop(gone);
        self.give_back_memory();
        true
    }

    /// A graph the rows were read from goes: they are released, unless a
    /// PULL is reading them now, whose next one finds the graph's mark.
    /// Whether nothing of them is held any more.
    pub(crate) fn its_graph_goes(&self) -> bool {
        if self.released.load(Ordering::Acquire) != HELD {
            return true;
        }
        match self.release(GRAPH_GONE, 0, true) {
            Some(gone) => {
                drop(gone);
                true
            }
            None => false,
        }
    }

    /// Release the rows for `why` at `wall_ms`, unless a PULL is reading
    /// them now — the next sweep takes them then — or, for an expired
    /// credential or certificate, its client read them within
    /// [`EXPIRED_STREAM_IDLE_MS`] and it is not `drained`: expired the
    /// ledger's drain ago.
    /// `Some` — they are released, and are the caller's to free once it
    /// holds no lock another principal waits on.
    fn release(&self, why: u8, wall_ms: u64, drained: bool) -> Option<Option<QueryResult>> {
        let Ok(mut rows) = self.rows.try_lock() else {
            return None;
        };
        // Read under the rows' lock: a PULL tells it holding the lock, so
        // one that read them a moment ago is seen.
        let read = self.read_ms.load(Ordering::Acquire);
        let drains = why == EXPIRED || why == CERTIFICATE_EXPIRED;
        if drains && !drained && wall_ms < read.saturating_add(EXPIRED_STREAM_IDLE_MS) {
            return None;
        }
        // Published before the rows go, so a PULL that finds none reads why.
        self.released.store(why, Ordering::Release);
        let rows = rows.take();
        // And what they were counted at against the server's memory goes
        // with them, now, not at its client's next message (ledger L-2056's
        // review).
        self.give_back_memory();
        Some(rows)
    }
}

/// Why a result was not kept for its client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultRefusal {
    /// The result alone is larger than a principal's allowance, or the
    /// allowance the server's unauthenticated sessions share.
    TooLarge {
        /// The allowance, in bytes.
        cap: usize,
        /// The allowance is the one the server's unauthenticated sessions
        /// share, not a principal's.
        unauthenticated: bool,
    },
    /// The principal's open results — and those pulled whose bytes its
    /// connections have still to write — and this one together pass its
    /// allowance; or the unauthenticated sessions' results and this one
    /// pass the allowance they share.
    Held {
        /// The allowance, in bytes.
        cap: usize,
        /// The allowance is the one the server's unauthenticated sessions
        /// share, not a principal's.
        unauthenticated: bool,
    },
}

impl ResultRefusal {
    /// The Neo4j status code and the message the client is told. A result
    /// that cannot fit is a client error a driver does not retry; one that
    /// fits once the principal's other results are pulled is transient.
    #[must_use]
    pub fn failure(self) -> (&'static str, String) {
        match self {
            ResultRefusal::TooLarge {
                cap,
                unauthenticated: false,
            } => (
                "Neo.ClientError.Statement.ExecutionFailed",
                format!(
                    "the statement's result is larger than the {cap} bytes of unpulled results one principal \
                     may hold, and was not kept; return less, or page through it"
                ),
            ),
            ResultRefusal::TooLarge {
                cap,
                unauthenticated: true,
            } => (
                "Neo.ClientError.Statement.ExecutionFailed",
                format!(
                    "the statement's result is larger than the {cap} bytes of unpulled results this server's \
                     unauthenticated sessions may hold together, and was not kept; return less, or page through it"
                ),
            ),
            ResultRefusal::Held {
                cap,
                unauthenticated: true,
            } => (
                "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
                format!(
                    "the results this server's unauthenticated sessions have awaiting PULL, or pulled and not yet \
                     read from their connections, would pass the {cap} bytes they may hold together, and the \
                     statement's result was not kept; pull or discard open results and read what has been pulled, \
                     then retry"
                ),
            ),
            ResultRefusal::Held {
                cap,
                unauthenticated: false,
            } => (
                "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
                format!(
                    "this principal's results awaiting PULL, or pulled and not yet read from their \
                     connections, would pass the {cap} bytes it may hold, and the statement's result was not \
                     kept; pull or discard its open results and read what it has pulled, then retry"
                ),
            ),
        }
    }
}

/// Whom an open result is charged to.
#[derive(Debug)]
enum Payer {
    /// The principal of a session that stands on this standing, its
    /// session's own, shared.
    Principal(Arc<Standing>),
    /// The allowance the server's unauthenticated sessions share: a result
    /// of a session that does not authenticate, held to its connection's
    /// client certificate ([`ResultLedger::hold_unauthenticated_presenting`]).
    /// `counted` — the server has that allowance, and the result is counted
    /// on its shared count; with none, nothing is.
    Unauthenticated {
        /// Counted on the allowance's shared count.
        counted: bool,
    },
}

/// One open result, as the ledger keeps it.
#[derive(Debug)]
struct Open {
    /// Whom it is charged to.
    payer: Payer,
    /// The client certificate its session's connection presented, shared:
    /// what the watchdog asks the revocation lists about
    /// ([`ResultLedger::sweep_with`]). Always one for a result of a session
    /// that does not authenticate: it is held here for it.
    certificate: Option<Arc<PeerCert>>,
    /// What its stream's own hold stands for.
    bytes: usize,
    /// What its parts stand for, together: records PULLs sent in replies
    /// not yet written ([`ResultHold::part`]). They keep the result's one
    /// entry rather than each taking one of its own: a PULL is held to no
    /// rate, and the ledger's shards are the locks every principal's RUN
    /// takes and the sweep walks.
    parted: usize,
    /// Its stream's own hold has not gone. Once it has, the entry stands
    /// for its parts alone, and goes with the last of them.
    stream_held: bool,
    /// Its rows while its stream holds them: `None` before the stream has
    /// them, and again once the stream has ended and the hold stands for
    /// bytes not yet written ([`ResultHold::sent`]).
    rows: Option<Arc<OpenResult>>,
    /// Records of it are in replies not yet written
    /// ([`ResultHold::sending`]): the charge stands for those bytes too, and
    /// only its hold going gives it back.
    sending: bool,
}

/// A principal, as the ledger keys what it holds: by its issuer and subject,
/// held as one of its sessions' standing, so that charging it copies no
/// string, and found by the `(issuer, subject)` any of its sessions' standing
/// holds ([`Standing::key`]).
#[derive(Debug, Clone)]
struct Principal(Arc<Standing>);

impl PartialEq for Principal {
    fn eq(&self, other: &Self) -> bool {
        self.0.key() == other.0.key()
    }
}

impl Eq for Principal {}

impl PartialOrd for Principal {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Principal {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.key().cmp(other.0.key())
    }
}

impl Borrow<(String, String)> for Principal {
    fn borrow(&self) -> &(String, String) {
        self.0.key()
    }
}

/// One shard of the ledger (module docs), aligned to cache lines of its own.
#[derive(Debug)]
#[repr(align(128))]
struct Ledger {
    /// The shard's sequence: its open results' numbers, counted here rather
    /// than ledger-wide, so that no word is written by every principal's RUN.
    next: u64,
    /// Bytes each principal of the shard's open results hold.
    principals: BTreeMap<Principal, usize>,
    /// Every open result of the shard's principals, and of the sessions
    /// that do not authenticate held to certificates that fall in it, by the
    /// shard's sequence.
    open: BTreeMap<u64, Open>,
    /// The allowance the server's unauthenticated sessions share, which the
    /// shard's results of such sessions are charged to: the ledger's own.
    pool: Arc<Unauthenticated>,
}

impl Ledger {
    /// An empty shard, charging the results of sessions that do not
    /// authenticate to `pool`.
    fn new(pool: &Arc<Unauthenticated>) -> Ledger {
        Ledger {
            next: 0,
            principals: BTreeMap::new(),
            open: BTreeMap::new(),
            pool: Arc::clone(pool),
        }
    }

    fn give_back(&mut self, open: &Open) {
        charge_less(&mut self.principals, &self.pool, &open.payer, open.bytes.saturating_add(open.parted));
    }

    /// The stream's own hold of the entry `id` has gone: what it stood for
    /// is given back, and the entry goes — unless parts of it are still to
    /// be written, and then it stays, for them alone, until the last goes.
    /// What it lets go of, for the caller to free once the lock is let go
    /// of (module docs).
    fn stream_gone(&mut self, id: u64) -> (Option<Open>, Option<Arc<OpenResult>>) {
        match self.open.get_mut(&id) {
            Some(open) if open.parted > 0 => {
                let bytes = std::mem::take(&mut open.bytes);
                charge_less(&mut self.principals, &self.pool, &open.payer, bytes);
                open.stream_held = false;
                (None, open.rows.take())
            }
            Some(_) => {
                let open = self.open.remove(&id);
                if let Some(open) = open.as_ref() {
                    self.give_back(open);
                }
                (open, None)
            }
            None => (None, None),
        }
    }

    /// `bytes` of the parts of the entry `id` are written: given back, and
    /// the entry goes with them once nothing of it is left — its stream's
    /// own hold gone, and these its last parts. What it lets go of, as
    /// [`Ledger::stream_gone`].
    fn part_gone(&mut self, id: u64, bytes: usize) -> Option<Open> {
        let open = self.open.get_mut(&id)?;
        let given = bytes.min(open.parted);
        open.parted -= given;
        charge_less(&mut self.principals, &self.pool, &open.payer, given);
        if open.stream_held || open.parted > 0 {
            return None;
        }
        self.open.remove(&id)
    }
}

/// `bytes` less charged to `payer`: to the principal its standing is for,
/// looked up by the key the standing holds, so nothing is copied; or to the
/// unauthenticated sessions' allowance, `pool`, when it counts there.
fn charge_less(principals: &mut BTreeMap<Principal, usize>, pool: &Unauthenticated, payer: &Payer, bytes: usize) {
    match payer {
        Payer::Principal(standing) => {
            let key = standing.key();
            if let Some(n) = principals.get_mut(key) {
                *n = n.saturating_sub(bytes);
                if *n == 0 {
                    principals.remove(key);
                }
            }
        }
        // Never more than it was counted for: an entry gives back what its
        // stream and its parts stand for, each at most what was taken.
        Payer::Unauthenticated { counted: true } => {
            if bytes > 0 {
                pool.reserved.fetch_sub(bytes, Ordering::AcqRel);
            }
        }
        Payer::Unauthenticated { counted: false } => {}
    }
}

/// How many shards the ledger has: enough that the principals of sessions
/// running on different workers rarely meet on one lock. However evenly a
/// hash spreads them, sixteen principals on sixteen shards share one in 7.5
/// pairs on average, and on sixty-four in under two (ledger L-1639). The
/// sweep looks at every shard, an empty one costing it some 20 ns.
const SHARDS: usize = 64;

/// The shard `(issuer, subject)`'s results are held in: FNV-1a over the
/// two, a spreading and not a secret. Its low bits depend only on the low
/// bits of every byte, and a change in its last bytes never reaches its high
/// ones, so it is finished by a Fibonacci multiply and the shard read off the
/// high bits: read off the low four, subjects alike there all met on one
/// shard's lock (as ledger L-1065 found of the limiter's).
fn shard_of(issuer: &str, subject: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in issuer.bytes().chain([0]).chain(subject.bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - SHARDS.trailing_zeros())) as usize
}

/// The shard a result of a session that does not authenticate, on a
/// connection that presented `certificate`, is held in: read off the
/// SHA-256 of the certificate's key, which spreads such sessions already,
/// so that two workloads' certificates rarely meet on one shard's lock.
fn certificate_shard(certificate: &PeerCert) -> usize {
    usize::from(certificate.spki_sha256[0]) % SHARDS
}

/// A shard's lock. A thread that panicked holding it left nothing half
/// written that the next could trip on: each change is a map entry's.
fn lock(shard: &Mutex<Ledger>) -> std::sync::MutexGuard<'_, Ledger> {
    shard.lock().unwrap_or_else(|e| e.into_inner())
}

/// How much of the unauthenticated sessions' allowance a thread reserves at a
/// time (module docs): enough for hundreds of small results a shared write,
/// and a sliver of the default allowance.
pub const BLOCK_BYTES: usize = 64 * 1024;

/// The most a block keeps unspent: what a result's end would leave in it
/// past this goes back to the shared count.
const CREDIT_MAX: usize = 2 * BLOCK_BYTES;

/// A block's credit once its thread has ended: nothing more is kept in it,
/// and a result of it that ends later gives its bytes to the shared count.
const CLOSED: usize = 1 << (usize::BITS - 1);

/// The bytes the server's unauthenticated sessions' open results hold,
/// together, and what the threads' blocks keep unspent (module docs).
#[derive(Debug, Default)]
struct Unauthenticated {
    /// Bytes of the allowance taken: every result's held on it directly,
    /// and every block's, its results' and its credit.
    reserved: AtomicUsize,
    /// Every thread's block of this allowance, to take their credit back
    /// before a result is refused, and to tell what is held from what is
    /// kept. Written once a thread, read on a refusal and a report.
    blocks: Mutex<Vec<Weak<Block>>>,
}

impl Unauthenticated {
    /// Reserve at least `need` and up to `want` bytes of an allowance of
    /// `cap`: as much of `want` as is left, or nothing when less than `need`
    /// is. What was reserved. When it does not fit, the credit every block
    /// keeps unspent is taken back first, and it is tried once more.
    fn reserve(&self, need: usize, want: usize, cap: usize) -> Option<usize> {
        for retry in [false, true] {
            if retry {
                self.reclaim();
            }
            let reserved = self.reserved.fetch_update(Ordering::AcqRel, Ordering::Acquire, |taken| {
                let room = cap.saturating_sub(taken);
                (room >= need).then(|| taken + want.min(room))
            });
            if let Ok(taken) = reserved {
                return Some(want.min(cap.saturating_sub(taken)));
            }
        }
        None
    }

    /// Take back the credit every thread's block keeps unspent.
    fn reclaim(&self) {
        let blocks = self.blocks.lock().unwrap_or_else(|e| e.into_inner());
        for block in blocks.iter().filter_map(Weak::upgrade) {
            let credit = block
                .credit
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| (c & CLOSED == 0 && c > 0).then_some(0));
            if let Ok(credit) = credit {
                self.reserved.fetch_sub(credit, Ordering::AcqRel);
            }
        }
    }

    /// What every thread's block keeps unspent now: a block closing counts
    /// its credit until it has given it back.
    fn credit(&self) -> usize {
        let blocks = self.blocks.lock().unwrap_or_else(|e| e.into_inner());
        blocks
            .iter()
            .filter_map(Weak::upgrade)
            .map(|b| b.credit.load(Ordering::Acquire) & !CLOSED)
            .sum()
    }
}

/// One thread's block of the unauthenticated sessions' allowance (module
/// docs): bytes reserved from the shared count and not held by any result,
/// which its thread's next results are held against. Written by its thread,
/// and by a result of it that ends elsewhere — a reply's writer — on a line
/// of its own.
#[derive(Debug)]
#[repr(align(128))]
struct Block {
    /// The credit, in bytes; [`CLOSED`] set once its thread has ended.
    credit: AtomicUsize,
    /// The allowance it was reserved from.
    pool: Arc<Unauthenticated>,
}

impl Block {
    /// Hold `bytes` against the block's credit: `false` — it has too little.
    fn take(&self, bytes: usize) -> bool {
        self.credit
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c & CLOSED == 0 && c >= bytes).then(|| c - bytes)
            })
            .is_ok()
    }

    /// `bytes` reserved for the block and held by nothing: its credit, or the
    /// shared count's once the block keeps [`CREDIT_MAX`] or its thread has
    /// ended.
    fn give(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let kept = self.credit.fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
            (c & CLOSED == 0 && c + bytes <= CREDIT_MAX).then(|| c + bytes)
        });
        if kept.is_err() {
            self.pool.reserved.fetch_sub(bytes, Ordering::AcqRel);
        }
    }
}

/// A thread's block, closed as the thread ends: its credit goes back to the
/// shared count, and a result of it that ends later gives its bytes there.
struct ThreadBlock(Arc<Block>);

impl Drop for ThreadBlock {
    fn drop(&mut self) {
        // Closed keeping its credit, so a report never reads it as held — for
        // a moment it reads low, between the shared count's taking it back
        // and the credit's going — and a result ending meanwhile gives its
        // bytes to the shared count.
        let Ok(before) = self
            .0
            .credit
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| (c & CLOSED == 0).then_some(c | CLOSED))
        else {
            return;
        };
        self.0.pool.reserved.fetch_sub(before, Ordering::AcqRel);
        self.0.credit.store(CLOSED, Ordering::Release);
    }
}

std::thread_local! {
    /// This thread's block, of the allowance it last held a result against.
    static BLOCK: RefCell<Option<ThreadBlock>> = const { RefCell::new(None) };
}

/// This thread's block of `pool`, made and registered if it has none — the
/// block of another allowance it had is closed. `None` while the thread is
/// ending.
fn this_threads_block(pool: &Arc<Unauthenticated>) -> Option<Arc<Block>> {
    BLOCK
        .try_with(|slot| {
            let mut slot = slot.try_borrow_mut().ok()?;
            if let Some(ThreadBlock(block)) = slot.as_ref() {
                if Arc::ptr_eq(&block.pool, pool) {
                    return Some(Arc::clone(block));
                }
            }
            let block = Arc::new(Block {
                credit: AtomicUsize::new(0),
                pool: Arc::clone(pool),
            });
            {
                let mut blocks = pool.blocks.lock().unwrap_or_else(|e| e.into_inner());
                blocks.retain(|b| b.strong_count() > 0);
                blocks.push(Arc::downgrade(&block));
            }
            *slot = Some(ThreadBlock(Arc::clone(&block)));
            Some(block)
        })
        .ok()
        .flatten()
}

/// The open results of every session of a server, by principal. See the
/// module docs.
#[derive(Debug)]
pub struct ResultLedger {
    per_principal: usize,
    /// How long a stream of a session whose credential expired drains after
    /// the expiry, in milliseconds (module docs).
    drain_ms: u64,
    /// Each shared with the holds of the results it keeps, which end in it
    /// without the ledger.
    shards: Box<[Arc<Mutex<Ledger>>]>,
    unauthenticated: Arc<Unauthenticated>,
}

impl ResultLedger {
    /// A ledger allowing each principal `per_principal` bytes of open
    /// results; `0` is no allowance at all: a principal's results are still
    /// held, for the sweep, and those of sessions that do not authenticate
    /// are neither sized nor held, but for those held to their connections'
    /// client certificates, held for the sweep and counted nowhere (module
    /// docs).
    #[must_use]
    pub fn new(per_principal: usize) -> Arc<ResultLedger> {
        Self::with_expired_stream_drain(per_principal, EXPIRED_STREAM_DRAIN_MS)
    }

    /// [`ResultLedger::new`], a stream of a session whose credential expired
    /// draining for `drain_ms` after the expiry, never more than
    /// [`EXPIRED_STREAM_DRAIN_MS`] (the owner's decision of 2026-10-17, item
    /// 65: the operator may lower it). `0` stops a stream at the expiry: the
    /// next sweep releases it, and a PULL after the expiry is refused.
    #[must_use]
    pub fn with_expired_stream_drain(per_principal: usize, drain_ms: u64) -> Arc<ResultLedger> {
        let unauthenticated = Arc::new(Unauthenticated::default());
        Arc::new(ResultLedger {
            per_principal,
            drain_ms: drain_ms.min(EXPIRED_STREAM_DRAIN_MS),
            shards: (0..SHARDS).map(|_| Arc::new(Mutex::new(Ledger::new(&unauthenticated)))).collect(),
            unauthenticated,
        })
    }

    /// How long a stream of a session whose credential expired drains after
    /// the expiry, in milliseconds: past it, the sweep releases the stream
    /// and a PULL of it is refused ([`EXPIRED_STREAM_RELEASED`]).
    #[must_use]
    pub fn expired_stream_drain_ms(&self) -> u64 {
        self.drain_ms
    }

    /// The allowance, in bytes — a principal's, and the one the server's
    /// unauthenticated sessions share; `0` is none.
    #[must_use]
    pub fn per_principal(&self) -> usize {
        self.per_principal
    }

    /// How many shards a ledger keeps its principals' results in, each
    /// under a lock of its own.
    pub const SHARDS: usize = SHARDS;

    /// The shard, of [`ResultLedger::SHARDS`], that the results of
    /// `(issuer, subject)` are held in: whose lock that principal's holds
    /// take. For a measurement that places its principals on locks of their
    /// own, and proves it.
    #[must_use]
    pub fn shard_of(issuer: &str, subject: &str) -> usize {
        shard_of(issuer, subject)
    }

    /// Hold `bytes` of a result against the principal of a session that
    /// stands on `standing` — its policy's own, which the hold shares — or
    /// refuse it. Never waits on another shard's principals.
    pub fn hold(&self, standing: &Arc<Standing>, bytes: usize) -> Result<ResultHold, ResultRefusal> {
        self.hold_presenting(standing, bytes, None)
    }

    /// [`ResultLedger::hold`], for a session whose connection presented
    /// `certificate`, shared: released by a sweep that finds the revocation
    /// lists name it, and drained past its notAfter when that comes before
    /// the credential's expiry ([`ResultLedger::sweep_with`]).
    pub fn hold_presenting(
        &self,
        standing: &Arc<Standing>,
        bytes: usize,
        certificate: Option<Arc<PeerCert>>,
    ) -> Result<ResultHold, ResultRefusal> {
        let cap = self.per_principal;
        if cap > 0 && bytes > cap {
            return Err(ResultRefusal::TooLarge {
                cap,
                unauthenticated: false,
            });
        }
        let (issuer, subject) = standing.who();
        let shard = &self.shards[shard_of(issuer, subject)];
        let id = {
            let mut guard = lock(shard);
            let state = &mut *guard;
            let held = state.principals.get_mut(standing.key());
            let mine = held.as_ref().map_or(0, |n| **n);
            if cap > 0 && mine.saturating_add(bytes) > cap {
                return Err(ResultRefusal::Held {
                    cap,
                    unauthenticated: false,
                });
            }
            match held {
                Some(n) => *n = mine.saturating_add(bytes),
                None => {
                    state.principals.insert(Principal(Arc::clone(standing)), bytes);
                }
            }
            state.next += 1;
            let id = state.next;
            state.open.insert(
                id,
                Open {
                    payer: Payer::Principal(Arc::clone(standing)),
                    certificate,
                    bytes,
                    parted: 0,
                    stream_held: true,
                    rows: None,
                    sending: false,
                },
            );
            id
        };
        Ok(ResultHold {
            held: Held::Entry {
                shard: Arc::clone(shard),
                id,
                counted: true,
            },
        })
    }

    /// Hold `bytes` of a result of a session that does not authenticate,
    /// against the allowance the server's unauthenticated sessions share
    /// (module docs), or refuse it. Never waits, and takes no lock but once a
    /// thread, and on the way to a refusal. A result of a block's size or
    /// less is held against its thread's block, which a result writes
    /// alone; the shared count is written once a block. With no allowance
    /// the hold stands for nothing: no bound weighs the result and no sweep
    /// releases it, so nothing shared is written for it.
    pub fn hold_unauthenticated(&self, bytes: usize) -> Result<ResultHold, ResultRefusal> {
        let cap = self.per_principal;
        if cap == 0 {
            return Ok(ResultHold { held: Held::Unbounded });
        }
        if bytes > cap {
            return Err(ResultRefusal::TooLarge {
                cap,
                unauthenticated: true,
            });
        }
        let refused = ResultRefusal::Held {
            cap,
            unauthenticated: true,
        };
        let pool = &self.unauthenticated;
        if bytes <= BLOCK_BYTES {
            if let Some(block) = this_threads_block(pool) {
                if !block.take(bytes) {
                    // A block's worth, or what is left of the allowance —
                    // never less than this result.
                    let reserved = pool.reserve(bytes, BLOCK_BYTES, cap).ok_or(refused)?;
                    crate::counters::UNAUTHENTICATED_BLOCKS_RESERVED.fetch_add(1, Ordering::Relaxed);
                    block.give(reserved - bytes);
                }
                return Ok(ResultHold {
                    held: Held::Blocked { block, bytes },
                });
            }
        }
        pool.reserve(bytes, bytes, cap).ok_or(refused)?;
        Ok(ResultHold {
            held: Held::Unauthenticated {
                pool: Arc::clone(pool),
                bytes,
            },
        })
    }

    /// [`ResultLedger::hold_unauthenticated`], for a session held to the
    /// client certificate its connection presented, `certificate`, shared
    /// (module docs): kept in the ledger's shards, as a principal's result
    /// is, so that the sweep releases it once the revocation lists name the
    /// certificate or its chain's notAfter passes ([`ResultLedger::sweep_with`]).
    /// So held even with no allowance, as a principal's result is, and then
    /// counted nowhere: `bytes` is not kept, and the caller need not size
    /// the result ([`ResultHold::counts`]). Under one, counted on the
    /// allowance's shared count, not a thread's block. Never waits on
    /// another shard's results.
    pub fn hold_unauthenticated_presenting(
        &self,
        bytes: usize,
        certificate: Arc<PeerCert>,
    ) -> Result<ResultHold, ResultRefusal> {
        let cap = self.per_principal;
        let counted = cap > 0;
        if counted {
            if bytes > cap {
                return Err(ResultRefusal::TooLarge {
                    cap,
                    unauthenticated: true,
                });
            }
            self.unauthenticated.reserve(bytes, bytes, cap).ok_or(ResultRefusal::Held {
                cap,
                unauthenticated: true,
            })?;
        }
        let shard = &self.shards[certificate_shard(&certificate)];
        let id = {
            let mut state = lock(shard);
            state.next += 1;
            let id = state.next;
            state.open.insert(
                id,
                Open {
                    payer: Payer::Unauthenticated { counted },
                    certificate: Some(certificate),
                    bytes: if counted { bytes } else { 0 },
                    parted: 0,
                    stream_held: true,
                    rows: None,
                    sending: false,
                },
            );
            id
        };
        Ok(ResultHold {
            held: Held::Entry {
                shard: Arc::clone(shard),
                id,
                counted,
            },
        })
    }

    /// The bytes the open results of the server's unauthenticated sessions
    /// hold now, together — counted only under an allowance; with none, `0`.
    /// What the threads' blocks keep unspent is not held: read while a
    /// thread's block closes, it may read low for a moment.
    #[must_use]
    pub fn held_unauthenticated(&self) -> usize {
        let pool = &self.unauthenticated;
        let credit = pool.credit();
        pool.reserved.load(Ordering::Acquire).saturating_sub(credit)
    }

    /// The bytes `(issuer, subject)`'s open results hold now.
    #[must_use]
    pub fn held_by(&self, issuer: &str, subject: &str) -> usize {
        lock(&self.shards[shard_of(issuer, subject)])
            .principals
            .get(&(issuer.to_string(), subject.to_string()))
            .copied()
            .unwrap_or(0)
    }

    /// How many principals' results are open: one a place, however many of
    /// its PULLs' replies are still to be written ([`ResultHold::part`]),
    /// and counted until the last of them is. The results of sessions that
    /// do not authenticate are not among them
    /// ([`ResultLedger::held_unauthenticated`]), but for those held to their
    /// connections' client certificates
    /// ([`ResultLedger::hold_unauthenticated_presenting`]), which the sweep
    /// walks as it walks a principal's.
    #[must_use]
    pub fn open(&self) -> usize {
        self.shards.iter().map(|s| lock(s).open.len()).sum()
    }

    /// The watchdog's pass at `wall_ms`, given the catalogue's `snapshot`:
    /// release the rows of every open result whose session has ended — its
    /// subject's sessions were revoked, or its credential expired and its
    /// client has not read it within [`EXPIRED_STREAM_IDLE_MS`], or expired
    /// the ledger's drain ago ([`ResultLedger::expired_stream_drain_ms`]) —
    /// and give its bytes back to its principal. How many were released. One
    /// shard at a time: no lock is held across the whole ledger.
    ///
    /// A result whose records are in replies not yet written
    /// ([`ResultHold::sending`]) has its rows released and keeps its charge:
    /// that is the writer's to give back. So do the records its PULLs sent
    /// in replies not yet written ([`ResultHold::part`]), while what its
    /// rows were charged goes with them.
    pub fn sweep(&self, snapshot: &PolicySnapshot, wall_ms: u64) -> usize {
        self.sweep_with(snapshot, wall_ms, None)
    }

    /// [`ResultLedger::sweep`], and — given `revoked`, which asks the
    /// revocation lists the server serves now — the rows of every open
    /// result whose session's connection presented a client certificate
    /// those lists name ([`ResultLedger::hold_presenting`]), released at
    /// once, as a revoked session's are (the owner's decision of 2026-10-17,
    /// item 62). A reloaded list reached such a session only at its next
    /// statement, which one that never pulls never reaches.
    ///
    /// A result of a session that does not authenticate, held to its
    /// connection's certificate ([`ResultLedger::hold_unauthenticated_presenting`]),
    /// is asked of the same lists, and of its certificate's notAfter, which
    /// is the end of the only credential such a session has: past it, the
    /// result drains as an expired credential's does, and is released as
    /// one is. `snapshot` decides nothing of it (ledger L-1598).
    ///
    /// A principal's result whose connection presented a certificate is
    /// held to its notAfter too, whatever the session logged on with: it
    /// drains from the earlier of the credential's expiry and the
    /// certificate's, and is told the certificate expired when the
    /// certificate's came first (ledger L-1744). A session the certificate
    /// logged on expires with it, and is told its credential expired.
    pub fn sweep_with(&self, snapshot: &PolicySnapshot, wall_ms: u64, revoked: Option<&dyn Fn(&PeerCert) -> bool>) -> usize {
        self.shards
            .iter()
            .map(|shard| Self::sweep_shard(shard, snapshot, wall_ms, self.drain_ms, revoked))
            .sum()
    }

    /// [`ResultLedger::sweep_with`], of one shard.
    fn sweep_shard(
        shard: &Mutex<Ledger>,
        snapshot: &PolicySnapshot,
        wall_ms: u64,
        drain_ms: u64,
        revoked: Option<&dyn Fn(&PeerCert) -> bool>,
    ) -> usize {
        // What the sweep releases — the rows, and the ledger's entries or
        // their handles on the rows — freed once the shard is let go of:
        // see the module docs.
        let mut freed: Vec<Option<QueryResult>> = Vec::new();
        let mut entries: Vec<Open> = Vec::new();
        let mut handles: Vec<Option<Arc<OpenResult>>> = Vec::new();
        // Whether the lists serving now name the certificate an entry's
        // connection presented; asked only of an entry that presented one.
        let certificate_revoked = |o: &Open| match (revoked, o.certificate.as_deref()) {
            (Some(revoked), Some(c)) => revoked(c),
            _ => false,
        };
        // When the certificate an entry's connection presented stops being
        // valid: the first millisecond past its chain's notAfter.
        let certificate_expires = |o: &Open| o.certificate.as_deref()?.not_after_ms.map(|last| last.saturating_add(1));
        {
            let mut guard = lock(shard);
            let state = &mut *guard;
            let ended: Vec<(u64, u8, bool)> = state
                .open
                .iter()
                // An entry with no rows has nothing of the sweep's: not yet
                // handed to its stream, its session's own end releases it, a
                // moment from now; or its stream has ended, and it stands
                // for bytes its connection's writer has still to write,
                // which go when they are written, or with the connection.
                .filter(|(_, o)| o.rows.is_some())
                .filter_map(|(id, o)| match &o.payer {
                    Payer::Principal(standing) => match standing.ended(snapshot, wall_ms) {
                        // Expired, and not revoked as well: a revocation is
                        // released at once, whatever else ended the session.
                        // Asked at the clock's zero, where no credential has
                        // expired, `ended` answers for a revocation alone;
                        // asked the drain's bound ago, whether it had
                        // expired by then.
                        Some(Validity::Expired) if standing.ended(snapshot, 0).is_none() => {
                            // A certificate revoked is released at once,
                            // however its credential's drain stands.
                            if certificate_revoked(o) {
                                return Some((*id, CERTIFICATE_REVOKED, true));
                            }
                            // Its connection's certificate expired before
                            // its credential did: the result drains from
                            // the earlier.
                            let earlier = certificate_expires(o)
                                .filter(|c| standing.expires_at_ms().is_some_and(|e| *c < e));
                            if let Some(expires) = earlier {
                                return Some((*id, CERTIFICATE_EXPIRED, wall_ms.saturating_sub(drain_ms) >= expires));
                            }
                            let drained = standing.ended(snapshot, wall_ms.saturating_sub(drain_ms)).is_some();
                            Some((*id, EXPIRED, drained))
                        }
                        Some(_) => Some((*id, REVOKED, true)),
                        None => {
                            if certificate_revoked(o) {
                                return Some((*id, CERTIFICATE_REVOKED, true));
                            }
                            // A session that logged on with a password or a
                            // token is held to its connection's certificate
                            // as well, as its next statement is: past the
                            // certificate's notAfter, its result drains as
                            // an expired credential's (ledger L-1744).
                            let expires = certificate_expires(o)?;
                            (wall_ms >= expires)
                                .then(|| (*id, CERTIFICATE_EXPIRED, wall_ms.saturating_sub(drain_ms) >= expires))
                        }
                    },
                    // A session that does not authenticate stands on its
                    // connection's certificate alone: revoked, released at
                    // once; past the chain's last valid millisecond, expired
                    // as a credential is, and drained as one is.
                    Payer::Unauthenticated { .. } => {
                        if certificate_revoked(o) {
                            return Some((*id, CERTIFICATE_REVOKED, true));
                        }
                        let expires = certificate_expires(o)?;
                        (wall_ms >= expires)
                            .then(|| (*id, CERTIFICATE_EXPIRED, wall_ms.saturating_sub(drain_ms) >= expires))
                    }
                })
                .collect();
            for (id, why, drained) in ended {
                let Some(rows) = state
                    .open
                    .get(&id)
                    .and_then(|o| o.rows.as_ref())
                    .and_then(|r| r.release(why, wall_ms, drained))
                else {
                    continue;
                };
                match state.open.get_mut(&id) {
                    // Charged for bytes its writer has still to write: the
                    // rows go, the charge stays, and the entry is not the
                    // sweep's again.
                    Some(open) if open.sending => handles.push(open.rows.take()),
                    // Its PULLs' records still to be written keep their
                    // charge, and the entry for it; what its rows were
                    // charged goes.
                    Some(open) if open.parted > 0 => {
                        let bytes = std::mem::take(&mut open.bytes);
                        charge_less(&mut state.principals, &state.pool, &open.payer, bytes);
                        handles.push(open.rows.take());
                    }
                    Some(_) => {
                        if let Some(open) = state.open.remove(&id) {
                            state.give_back(&open);
                            entries.push(open);
                        }
                    }
                    None => {}
                }
                freed.push(rows);
            }
        }
        drop((entries, handles));
        freed.len()
    }
}

/// One open result's place in the [`ResultLedger`], given back when it
/// drops: when its stream ends, or its session goes — or, for records of it
/// in a reply not yet written, once that reply has been written.
pub struct ResultHold {
    held: Held,
}

impl std::fmt::Debug for ResultHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.held {
            Held::Entry { id, .. } => f.debug_struct("ResultHold").field("entry", id).finish(),
            Held::Part { id, bytes, .. } => f.debug_struct("ResultHold").field("part_of", id).field("bytes", bytes).finish(),
            Held::Unauthenticated { bytes, .. } | Held::Blocked { bytes, .. } => {
                f.debug_struct("ResultHold").field("unauthenticated", bytes).finish()
            }
            Held::Unbounded => f.debug_struct("ResultHold").finish_non_exhaustive(),
        }
    }
}

/// What a [`ResultHold`] stands for.
enum Held {
    /// The entry by this sequence in this shard, charged to its principal.
    Entry {
        /// The shard.
        shard: Arc<Mutex<Ledger>>,
        /// The entry.
        id: u64,
        /// What it stands for is counted somewhere: against its principal,
        /// or the allowance the server's unauthenticated sessions share.
        /// Not for a result of a session held to its connection's client
        /// certificate on a ledger with no allowance, which is held for the
        /// sweep alone ([`ResultHold::counts`]).
        counted: bool,
    },
    /// This many bytes of the entry by this sequence in this shard: records
    /// of it in a reply not yet written ([`ResultHold::part`]).
    Part {
        /// The shard.
        shard: Arc<Mutex<Ledger>>,
        /// The entry.
        id: u64,
        /// What of it this part stands for.
        bytes: usize,
        /// Its entry's `counted`.
        counted: bool,
    },
    /// This many bytes of what the server's unauthenticated sessions hold
    /// together, counted on the shared count itself: a result larger than a
    /// block, or one held on a thread that was ending.
    Unauthenticated {
        /// What they hold together.
        pool: Arc<Unauthenticated>,
        /// What of it this hold stands for.
        bytes: usize,
    },
    /// This many bytes of what the server's unauthenticated sessions hold
    /// together, held against a thread's block, and given back to it.
    Blocked {
        /// The block.
        block: Arc<Block>,
        /// What of it this hold stands for.
        bytes: usize,
    },
    /// Nothing: a result of a session that does not authenticate, on a
    /// ledger with no allowance.
    Unbounded,
}

impl ResultHold {
    /// The rows this hold is for, so the ledger's sweep can release them.
    /// Nothing for a session that does not authenticate and is held to no
    /// client certificate: nothing ends one but its session.
    pub fn keep(&self, rows: &Arc<OpenResult>) {
        let Held::Entry { shard, id, .. } = &self.held else {
            return;
        };
        if let Some(open) = lock(shard).open.get_mut(id) {
            open.rows = Some(Arc::clone(rows));
        }
    }

    /// The bytes this hold stands for now.
    #[must_use]
    pub fn bytes(&self) -> usize {
        match &self.held {
            Held::Entry { shard, id, .. } => lock(shard).open.get(id).map_or(0, |o| o.bytes),
            Held::Part { bytes, .. } | Held::Unauthenticated { bytes, .. } | Held::Blocked { bytes, .. } => *bytes,
            Held::Unbounded => 0,
        }
    }

    /// Whether what this hold stands for is counted anywhere: against its
    /// principal, or against the allowance the server's unauthenticated
    /// sessions share. Not for a result of a session that does not
    /// authenticate on a ledger with no allowance, whether it is held for
    /// the sweep, as one held to its connection's client certificate is
    /// ([`ResultLedger::hold_unauthenticated_presenting`]), or not at all:
    /// a PULL that frees its rows has nothing to give back for them, and so
    /// need not size them ([`row_freed_bytes`]) or tell the hold. Asked
    /// without a lock.
    #[must_use]
    pub fn counts(&self) -> bool {
        match &self.held {
            Held::Entry { counted, .. } | Held::Part { counted, .. } => *counted,
            Held::Unauthenticated { .. } | Held::Blocked { .. } => true,
            Held::Unbounded => false,
        }
    }

    /// Rows of the result are freed, and nothing of them waits to be
    /// written — they were discarded, or their records went to a caller
    /// that has each reply as it is produced: `bytes` of the charge goes
    /// now, at most what this hold stands for ([`row_freed_bytes`]).
    pub fn give_back(&mut self, bytes: usize) {
        match &mut self.held {
            Held::Entry { shard, id, .. } => {
                let mut guard = lock(shard);
                let state = &mut *guard;
                if let Some(open) = state.open.get_mut(id) {
                    let given = bytes.min(open.bytes);
                    open.bytes -= given;
                    charge_less(&mut state.principals, &state.pool, &open.payer, given);
                }
            }
            Held::Part { shard, id, bytes: of, .. } => {
                let given = bytes.min(*of);
                *of -= given;
                let gone = lock(shard).part_gone(*id, given);
                // Outside the shard's lock, as everywhere (module docs).
                drop(gone);
            }
            Held::Unauthenticated { pool, bytes: held } => {
                let given = bytes.min(*held);
                *held -= given;
                pool.reserved.fetch_sub(given, Ordering::AcqRel);
            }
            Held::Blocked { block, bytes: held } => {
                let given = bytes.min(*held);
                *held -= given;
                block.give(given);
            }
            Held::Unbounded => {}
        }
    }

    /// Records of the result are in a reply the connection's writer has
    /// still to write, and their rows are freed: `bytes` of the charge — at
    /// most what this hold stands for ([`row_freed_bytes`]) — moves to a
    /// part, which stands for those records until it is dropped, once the
    /// reply has been written. Nothing is given back yet. The part keeps
    /// the result's one place in the ledger, whose entry stays until the
    /// last of its parts is dropped, however its stream ends; a client
    /// paging through a result a record at a time adds nothing to the
    /// ledger by a PULL. The sweep leaves the parts' charge alone: they have
    /// no rows to release.
    #[must_use]
    pub fn part(&mut self, bytes: usize) -> ResultHold {
        let held = match &mut self.held {
            Held::Entry { shard, id, counted } => {
                // A result the sweep has released already has nothing left
                // to part with: the part stands for nothing.
                let given = lock(shard).open.get_mut(id).map_or(0, |open| {
                    let given = bytes.min(open.bytes);
                    open.bytes -= given;
                    open.parted += given;
                    given
                });
                Held::Part {
                    shard: Arc::clone(shard),
                    id: *id,
                    bytes: given,
                    counted: *counted,
                }
            }
            Held::Part { shard, id, bytes: of, counted } => {
                let given = bytes.min(*of);
                *of -= given;
                Held::Part {
                    shard: Arc::clone(shard),
                    id: *id,
                    bytes: given,
                    counted: *counted,
                }
            }
            Held::Unauthenticated { pool, bytes: held } => {
                let given = bytes.min(*held);
                *held -= given;
                Held::Unauthenticated {
                    pool: Arc::clone(pool),
                    bytes: given,
                }
            }
            Held::Blocked { block, bytes: held } => {
                let given = bytes.min(*held);
                *held -= given;
                Held::Blocked {
                    block: Arc::clone(block),
                    bytes: given,
                }
            }
            Held::Unbounded => Held::Unbounded,
        };
        ResultHold { held }
    }

    /// The result's last records are in a reply its connection's writer has
    /// still to write: from now on the charge stands for those bytes as
    /// well as the rows, so nothing but this hold going gives it back — the
    /// sweep releases the rows of a session that ended and leaves the
    /// charge.
    pub fn sending(&self) {
        let Held::Entry { shard, id, .. } = &self.held else {
            return;
        };
        if let Some(open) = lock(shard).open.get_mut(id) {
            open.sending = true;
        }
    }

    /// The stream has ended with its last records encoded for the client:
    /// from now on the hold stands for those bytes alone, until the
    /// connection's writer has written them, and the ledger lets go of the
    /// rows — the stream's own reference was the other, so they are freed as
    /// it drops.
    pub fn sent(&self) {
        let Held::Entry { shard, id, .. } = &self.held else {
            return;
        };
        let rows = lock(shard).open.get_mut(id).and_then(|open| open.rows.take());
        // Outside the shard's lock: this may be the result's last reference.
        drop(rows);
    }
}

impl Drop for ResultHold {
    fn drop(&mut self) {
        // Taken out under the lock, and freed after it: the ledger's entry
        // may hold the last reference to the result's rows (module docs).
        let gone = match &self.held {
            Held::Entry { shard, id, .. } => lock(shard).stream_gone(*id),
            Held::Part { shard, id, bytes, .. } => (lock(shard).part_gone(*id, *bytes), None),
            Held::Unauthenticated { pool, bytes } => {
                pool.reserved.fetch_sub(*bytes, Ordering::AcqRel);
                return;
            }
            Held::Blocked { block, bytes } => {
                block.give(*bytes);
                return;
            }
            Held::Unbounded => return,
        };
        drop(gone);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session's policy, for `subject` of a provider-length issuer.
    fn session_policy(subject: &str) -> engram_authz::SessionPolicy {
        let p = engram_authz::Principal::new(engram_authz::PrincipalParts {
            subject: subject.into(),
            issuer: "https://login.example.com/realms/tenant-acme".into(),
            realms: [engram_key::Realm(1)].into_iter().collect(),
            authenticated_at_ms: 1_000,
            ..engram_authz::PrincipalParts::default()
        });
        engram_authz::SessionPolicy::compile(&p, &PolicySnapshot::new(), 1_000).expect("compiles")
    }

    /// A result's hold, and each part of it, holds its own shard of the
    /// ledger and not the ledger: what every principal's RUN and every end of
    /// a stream would otherwise write is the ledger's one reference count.
    #[test]
    fn a_results_hold_holds_its_shard_and_not_the_ledger() {
        let ledger = ResultLedger::new(0);
        let policy = session_policy("alice");
        let before = Arc::strong_count(&ledger);
        let mut hold = ledger.hold(policy.standing(), 64).expect("room");
        let part = hold.part(16);
        assert_eq!(Arc::strong_count(&ledger), before, "a result's hold took a reference to the whole ledger");
        drop((part, hold));
        assert_eq!(ledger.open(), 0);
    }

    /// A result's hold copies nothing of its session's standing: the ledger
    /// keeps the session's own, for the result and for its principal's
    /// charge, and lets go of it as the result ends.
    #[test]
    fn a_results_hold_copies_no_string() {
        let ledger = ResultLedger::new(0);
        let policy = session_policy("alice");
        assert_eq!(Arc::strong_count(policy.standing()), 1);
        let hold = ledger.hold(policy.standing(), 64).expect("room");
        assert_eq!(
            Arc::strong_count(policy.standing()),
            3,
            "the result and its principal's charge are not held by the session's own standing"
        );
        assert_eq!(ledger.held_by("https://login.example.com/realms/tenant-acme", "alice"), 64);
        drop(hold);
        assert_eq!(Arc::strong_count(policy.standing()), 1, "the ledger kept the standing of a result that ended");
        assert_eq!(ledger.held_by("https://login.example.com/realms/tenant-acme", "alice"), 0);
    }

    /// With no bound (`unpulled_results_mb = 0`), the result of a session
    /// that authenticates nobody is counted nowhere: no bound weighs it and
    /// no sweep releases it, so nothing shared is written for it — not the
    /// count every such session's results share, and not that count's
    /// references. The bound off costs nothing.
    #[test]
    fn an_unauthenticated_result_with_no_bound_is_counted_nowhere() {
        let ledger = ResultLedger::new(0);
        let shared_before = Arc::strong_count(&ledger.unauthenticated);
        let mut hold = ledger.hold_unauthenticated(64).expect("no bound refuses nothing");
        let part = hold.part(16);
        assert_eq!(ledger.held_unauthenticated(), 0, "an unbounded result was counted");
        assert_eq!(
            Arc::strong_count(&ledger.unauthenticated),
            shared_before,
            "an unbounded result's hold kept the shared count"
        );
        drop((part, hold));
        // With a bound, each is counted, and given back.
        let bounded = ResultLedger::new(1 << 20);
        let hold = bounded.hold_unauthenticated(64).expect("room");
        assert_eq!(bounded.held_unauthenticated(), 64);
        drop(hold);
        assert_eq!(bounded.held_unauthenticated(), 0);
    }

    /// The count the unauthenticated sessions' allowance keeps, which every
    /// such session's results share.
    fn shared_count(ledger: &ResultLedger) -> usize {
        ledger.unauthenticated.reserved.load(Ordering::Acquire)
    }

    /// A result of a session that authenticates nobody, under a bound, held
    /// from the block of the allowance its thread keeps warm, writes no word
    /// every such session shares (ledger L-1258): not the allowance's count,
    /// and not that count's references — neither as it is held, nor as a
    /// part of it rides with a reply, nor as it ends. What it holds is still
    /// counted, and given back.
    #[test]
    fn an_unauthenticated_result_in_a_warm_block_writes_no_shared_word() {
        let ledger = ResultLedger::new(1 << 20);
        // The first result of this thread reserves its block.
        drop(ledger.hold_unauthenticated(64).expect("room"));
        let shared = |ledger: &ResultLedger| (shared_count(ledger), Arc::strong_count(&ledger.unauthenticated));
        let before = shared(&ledger);
        let mut hold = ledger.hold_unauthenticated(64).expect("room");
        assert_eq!(
            shared(&ledger),
            before,
            "a result held from a warm block wrote the count every unauthenticated session shares, or its references"
        );
        let part = hold.part(16);
        assert_eq!(ledger.held_unauthenticated(), 64, "a result held from a block was not counted");
        drop(part);
        drop(hold);
        assert_eq!(shared(&ledger), before, "a result's end wrote the count every unauthenticated session shares");
        assert_eq!(ledger.held_unauthenticated(), 0, "a result that ended was still counted");
    }

    /// The allowance stays exact in total however its blocks are spread over
    /// threads: what an idle thread's block keeps never refuses another
    /// thread's result that fits, and nothing past the allowance is held.
    #[test]
    fn an_idle_threads_block_never_refuses_a_result_that_fits() {
        let cap = 3_000;
        let ledger = ResultLedger::new(cap);
        // One thread holds a result and ends it; its block keeps the rest.
        std::thread::scope(|s| {
            s.spawn(|| {
                let hold = ledger.hold_unauthenticated(1_000).expect("room");
                std::thread::scope(|inner| {
                    // Another thread, while the first holds, is held to what is
                    // left: 2,000 fits, and 2,001 does not.
                    inner
                        .spawn(|| {
                            assert!(
                                matches!(
                                    ledger.hold_unauthenticated(2_001),
                                    Err(ResultRefusal::Held { unauthenticated: true, .. })
                                ),
                                "a result past the allowance was held"
                            );
                            let rest = ledger.hold_unauthenticated(2_000).expect("what is left of the allowance");
                            assert_eq!(ledger.held_unauthenticated(), cap);
                            drop(rest);
                        })
                        .join()
                        .expect("the second thread");
                });
                drop(hold);
            });
        });
        assert_eq!(ledger.held_unauthenticated(), 0);
        // A whole allowance fits on this thread, whatever the others kept.
        let all = ledger.hold_unauthenticated(cap).expect("an idle thread's block refused a result that fits");
        assert_eq!(ledger.held_unauthenticated(), cap);
        drop(all);
        assert_eq!(ledger.held_unauthenticated(), 0);
    }

    /// Principals spread over the ledger's shards however their subjects
    /// differ (the defect ledger L-1065 found in the limiter's hash, the
    /// same here): FNV-1a's low four bits depend only on the low four bits of
    /// every byte, so subjects alike there all met on one shard's lock.
    #[test]
    fn principals_that_differ_in_their_high_bits_spread_over_the_ledgers_shards() {
        let issuer = "https://login.example.com/realms/tenant-acme";
        let alike: Vec<String> = "AQaq".chars().flat_map(|a| "0@P`p".chars().map(move |b| format!("{a}{b}"))).collect();
        let shards: BTreeSet<usize> = alike.iter().map(|s| shard_of(issuer, s)).collect();
        assert!(
            shards.len() >= 8,
            "twenty subjects alike in their low bits met on {} shards of {SHARDS}",
            shards.len()
        );
        let numbered: BTreeSet<usize> = (1..=10).map(|i| shard_of("local", &format!("t{i}"))).collect();
        assert!(numbered.len() >= 6, "ten numbered subjects met on {} shards of {SHARDS}", numbered.len());
    }

    /// Sixteen principals, the sessions a host of sixteen threads serves at
    /// once, rarely share a shard's lock (ledger L-1639). However evenly a
    /// hash spreads them, sixteen names on sixteen shards make 7.5 pairs that
    /// share one on average: the benchmark's sixteen met on fourteen, and at
    /// sixteen threads a hold of theirs took 437 ns where principals on a
    /// shard each took 323 (a local run). Counted over sixty-four issuers'
    /// sixteen numbered subjects each, the pairs sharing a shard must average
    /// fewer than 2.5.
    #[test]
    fn sixteen_principals_rarely_share_one_of_the_ledgers_shards() {
        let mut pairs = 0usize;
        for i in 0..64 {
            let issuer = format!("https://login.example.com/realms/tenant-{i}");
            let mut held = vec![0usize; SHARDS];
            for t in 0..16 {
                held[shard_of(&issuer, &format!("user-{t}"))] += 1;
            }
            pairs += held.iter().map(|n| n * n.saturating_sub(1) / 2).sum::<usize>();
        }
        let mean = pairs as f64 / 64.0;
        assert!(mean < 2.5, "sixteen principals shared a shard in {mean:.2} pairs on average, of {SHARDS} shards");
    }

    /// Principals named in sequence share the ledger's shards no more than
    /// random names do (ledger L-1761), with the Fibonacci finish kept. The
    /// limiter's hash takes its realm's bytes after the subject, and with
    /// that finish names that count up spread worse than random ones there,
    /// so it is finished by a full mix. Here the subject ends what is hashed,
    /// and the multiply spreads them as well as random names or better:
    /// sixteen consecutive identity-provider ids of an issuer share a shard
    /// in 1.12 pairs on average, where random names share in 1.88 and a full
    /// mix spreads them in 1.94. Counted over sixty-four issuers' runs of
    /// each family, at sixteen and thirty-two principals, each must average
    /// under a quarter past random names' expectation.
    #[test]
    fn principals_named_in_sequence_share_the_ledgers_shards_no_more_than_random_names_do() {
        type Name = fn(u64, u64) -> String;
        let families: [(&str, Name); 3] = [
            ("consecutive identity-provider ids", |run, t| (263_904_598_235_464_451 + run * 1_000_000_007 + t).to_string()),
            ("subjects `user-N`", |_, t| format!("user-{t}")),
            ("subjects `pN`", |_, t| format!("p{t}")),
        ];
        for k in [16u64, 32] {
            let even = (k * (k - 1) / 2) as f64 / SHARDS as f64;
            for (family, name) in families {
                let mut pairs = 0usize;
                for run in 0..64 {
                    let issuer = format!("https://login.example.com/realms/tenant-{run}");
                    let mut held = vec![0usize; SHARDS];
                    for t in 0..k {
                        held[shard_of(&issuer, &name(run, t))] += 1;
                    }
                    pairs += held.iter().map(|n| n * n.saturating_sub(1) / 2).sum::<usize>();
                }
                let mean = pairs as f64 / 64.0;
                assert!(
                    mean < 1.25 * even,
                    "{k} {family} of an issuer shared a shard in {mean:.2} pairs on average, where random names \
                     share one in {even:.2}, of {SHARDS} shards"
                );
            }
        }
    }

    /// One principal's results never wait on another's lock: each is held in
    /// its own shard (module docs). A hold for `bob` is made while `alice`'s
    /// shard is locked.
    #[test]
    fn one_principals_results_never_wait_on_anothers_lock() {
        let issuer = "https://login.example.com/realms/tenant-acme";
        let ledger = ResultLedger::new(0);
        let bob = (0..)
            .map(|i| format!("bob-{i}"))
            .find(|s| shard_of(issuer, s) != shard_of(issuer, "alice"))
            .expect("a subject of another shard");
        let bob = session_policy(&bob);
        let alices = lock(&ledger.shards[shard_of(issuer, "alice")]);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                let hold = ledger.hold(bob.standing(), 64);
                let _ = tx.send(hold.is_ok());
                drop(hold);
            });
            let answered = rx.recv_timeout(std::time::Duration::from_secs(10));
            drop(alices);
            assert_eq!(answered, Ok(true), "bob's hold waited on alice's shard");
        });
        assert_eq!(ledger.open(), 0);
    }

    /// The standing of a session of `subject` that authenticated at 1,000 on
    /// a credential expiring at `expires_ms`.
    fn expiring(subject: &str, expires_ms: Option<u64>) -> Arc<Standing> {
        let p = engram_authz::Principal::new(engram_authz::PrincipalParts {
            subject: subject.into(),
            issuer: "https://login.example.com/realms/tenant-acme".into(),
            realms: [engram_key::Realm(1)].into_iter().collect(),
            authenticated_at_ms: 1_000,
            expires_at_ms: expires_ms,
            ..engram_authz::PrincipalParts::default()
        });
        Arc::clone(engram_authz::SessionPolicy::compile(&p, &PolicySnapshot::new(), 1_000).expect("compiles").standing())
    }

    /// Rows held for `standing`, presenting `certificate`.
    fn held(ledger: &ResultLedger, standing: &Arc<Standing>, certificate: Option<Arc<PeerCert>>) -> (ResultHold, Arc<OpenResult>) {
        let rows = OpenResult::new(QueryResult { columns: Vec::new(), rows: Vec::new() });
        let hold = ledger.hold_presenting(standing, 64, certificate).expect("room");
        hold.keep(&rows);
        (hold, rows)
    }

    /// The watchdog's sweep, given the revocation lists to ask, releases at
    /// once the rows of a session whose connection presented a certificate
    /// they name (the owner's decision of 2026-10-17, item 62) — though its
    /// credential is good, or expired and still draining — and its client is
    /// told why at its next PULL. Rows of another certificate's session, or
    /// of one that presented none, stay; and without the lists to ask, the
    /// sweep releases nothing for a certificate.
    #[test]
    fn the_sweep_releases_the_rows_of_a_session_whose_certificate_is_revoked() {
        let ledger = ResultLedger::new(0);
        let certificate = |key: u8| {
            Arc::new(PeerCert {
                subject_dn: format!("CN=client-{key}"),
                san_uris: Vec::new(),
                spki_sha256: [key; 32],
                root_spki_sha256: Some([0xCA; 32]),
                administrative: false,
                not_after_ms: None,
                chain_serials: Vec::new(),
            })
        };
        let snapshot = PolicySnapshot::new();
        let (_good, good) = held(&ledger, &expiring("alice", None), Some(certificate(7)));
        let (_draining, draining) = held(&ledger, &expiring("bob", Some(2_000)), Some(certificate(7)));
        let (_other, other) = held(&ledger, &expiring("carol", None), Some(certificate(8)));
        let (_bare, bare) = held(&ledger, &expiring("dave", None), None);
        draining.read_at(2_500);
        let revoked = |c: &PeerCert| c.spki_sha256 == [7; 32];
        assert_eq!(ledger.sweep(&snapshot, 2_500), 0, "released for a certificate with no lists to ask");
        assert_eq!(ledger.sweep_with(&snapshot, 2_500, Some(&revoked)), 2);
        for rows in [&good, &draining] {
            assert!(rows.rows().is_none(), "a revoked certificate's session kept its rows");
            let (code, message) = rows.released().expect("told why");
            assert_eq!(code, "Neo.ClientError.Security.Unauthorized");
            assert!(message.contains("certificate") && message.contains("revoked"), "{message}");
        }
        assert!(other.rows().is_some() && bare.rows().is_some(), "rows of a certificate the lists do not name were released");
    }

    /// A result of a session that does not authenticate, held to its
    /// connection's client certificate (ledger L-1598), is an entry the
    /// sweep finds, with no bound or under one. With none it is counted
    /// nowhere, as such a session's other results are not; under one it is
    /// refused past the bound, counted on the shared count, and given back
    /// as its stream and its parts go — and by the sweep as it releases the
    /// rows, all but the parts still to be written. A result held to no
    /// certificate is no entry.
    #[test]
    fn an_unauthenticated_result_held_to_a_certificate_is_the_sweeps_to_release() {
        let certificate = Arc::new(PeerCert {
            subject_dn: "CN=worker".into(),
            san_uris: Vec::new(),
            spki_sha256: [7; 32],
            root_spki_sha256: Some([0xCA; 32]),
            administrative: false,
            not_after_ms: None,
            chain_serials: Vec::new(),
        });
        let empty = || OpenResult::new(QueryResult { columns: Vec::new(), rows: Vec::new() });
        let revoked = |_: &PeerCert| true;
        let snapshot = PolicySnapshot::new();

        let unbounded = ResultLedger::new(0);
        let rows = empty();
        let hold = unbounded
            .hold_unauthenticated_presenting(64, Arc::clone(&certificate))
            .expect("no bound refuses nothing");
        hold.keep(&rows);
        assert_eq!(unbounded.held_unauthenticated(), 0, "with no bound, a result was counted");
        assert_eq!(unbounded.open(), 1, "a result held to a certificate is not where the sweep finds it");
        assert_eq!(unbounded.sweep_with(&snapshot, 0, Some(&revoked)), 1);
        assert!(rows.rows().is_none(), "the sweep kept the rows of a revoked certificate's session");
        drop(hold);
        assert_eq!(unbounded.open(), 0);

        let bounded = ResultLedger::new(1_000);
        assert!(
            matches!(
                bounded.hold_unauthenticated_presenting(1_001, Arc::clone(&certificate)),
                Err(ResultRefusal::TooLarge { unauthenticated: true, .. })
            ),
            "a result past the bound was held"
        );
        let rows = empty();
        let mut hold = bounded.hold_unauthenticated_presenting(600, Arc::clone(&certificate)).expect("room");
        hold.keep(&rows);
        assert!(
            matches!(
                bounded.hold_unauthenticated_presenting(401, Arc::clone(&certificate)),
                Err(ResultRefusal::Held { unauthenticated: true, .. })
            ),
            "a result past what is left of the bound was held"
        );
        let part = hold.part(100);
        assert_eq!(bounded.held_unauthenticated(), 600);
        assert_eq!(bounded.sweep_with(&snapshot, 0, Some(&revoked)), 1);
        assert_eq!(
            bounded.held_unauthenticated(),
            100,
            "the sweep gave back the charge of records still to be written, or kept the released rows'"
        );
        drop(hold);
        assert_eq!(bounded.held_unauthenticated(), 100, "the stream's end gave back a part still to be written");
        drop(part);
        assert_eq!((bounded.held_unauthenticated(), bounded.open()), (0, 0));

        let hold = bounded.hold_unauthenticated(64).expect("room");
        assert_eq!(bounded.open(), 0, "a result held to no certificate was made an entry");
        drop(hold);
    }

    /// A result of a session that does not authenticate, held to its
    /// connection's client certificate (ledger L-1598), is ended by the
    /// sweep at the certificate's notAfter as an expired credential's result
    /// is: kept through the certificate's last valid millisecond and, with
    /// no drain, released at the first one past it, however recently its
    /// client read it; under a drain, kept while its client reads it and
    /// released at the drain's end, though its client read it a millisecond
    /// before.
    #[test]
    fn the_sweep_ends_a_result_held_to_a_certificate_at_its_not_after_and_never_past_the_drain() {
        let certificate = Arc::new(PeerCert {
            subject_dn: "CN=worker".into(),
            san_uris: Vec::new(),
            spki_sha256: [7; 32],
            root_spki_sha256: Some([0xCA; 32]),
            administrative: false,
            not_after_ms: Some(5_999),
            chain_serials: Vec::new(),
        });
        let lists = |_: &PeerCert| false;
        let snapshot = PolicySnapshot::new();
        let held = |ledger: &ResultLedger| {
            let rows = OpenResult::new(QueryResult { columns: Vec::new(), rows: Vec::new() });
            let hold = ledger.hold_unauthenticated_presenting(64, Arc::clone(&certificate)).expect("room");
            hold.keep(&rows);
            (hold, rows)
        };
        let expired = Some(("Neo.ClientError.Security.TokenExpired", CERTIFICATE_EXPIRED_STREAM_RELEASED));

        let none = ResultLedger::with_expired_stream_drain(1 << 20, 0);
        let (_cut, cut) = held(&none);
        cut.read_at(5_999);
        assert_eq!(
            none.sweep_with(&snapshot, 5_999, Some(&lists)),
            0,
            "a sweep released a result in its certificate's last valid millisecond"
        );
        assert_eq!(
            none.sweep_with(&snapshot, 6_000, Some(&lists)),
            1,
            "with no drain, a result read a moment before was kept past its certificate's notAfter"
        );
        assert_eq!(cut.released(), expired);

        let drain = ResultLedger::with_expired_stream_drain(1 << 20, 120_000);
        let (_kept, kept) = held(&drain);
        kept.read_at(125_999);
        assert_eq!(
            drain.sweep_with(&snapshot, 125_999, Some(&lists)),
            0,
            "a sweep released a result its client was reading in the drain's last millisecond"
        );
        assert_eq!(
            drain.sweep_with(&snapshot, 126_000, Some(&lists)),
            1,
            "a result its client read within the minute was kept past the drain after its certificate's notAfter"
        );
        assert_eq!(kept.released(), expired);
    }

    /// A result of a session that logged on with a password or a token, on a
    /// connection that presented a client certificate, is held to the
    /// certificate's notAfter as well as to its credential's expiry (ledger
    /// L-1744): the sweep ends it at the earlier of the two, as an expired
    /// credential's result, told the certificate expired when the
    /// certificate's came first. With no drain it is released at the first
    /// millisecond past the notAfter, however recently its client read it;
    /// under a drain it is kept while its client reads it, and released at
    /// the drain's end after the notAfter, though its credential is good for
    /// long after, or had expired by then as well. A token that expires
    /// before the certificate is told its credential expired.
    #[test]
    fn the_sweep_ends_a_principals_result_at_its_connections_certificate_not_after_when_that_comes_first() {
        let certificate = Arc::new(PeerCert {
            subject_dn: "CN=worker".into(),
            san_uris: Vec::new(),
            spki_sha256: [7; 32],
            root_spki_sha256: Some([0xCA; 32]),
            administrative: false,
            not_after_ms: Some(5_999),
            chain_serials: Vec::new(),
        });
        let snapshot = PolicySnapshot::new();
        let certificate_expired = Some(("Neo.ClientError.Security.TokenExpired", CERTIFICATE_EXPIRED_STREAM_RELEASED));
        let credential_expired = Some(("Neo.ClientError.Security.TokenExpired", EXPIRED_STREAM_RELEASED));

        let none = ResultLedger::with_expired_stream_drain(1 << 20, 0);
        let (_password, password) = held(&none, &expiring("alice", None), Some(Arc::clone(&certificate)));
        let (_token, token) = held(&none, &expiring("bob", Some(3_000)), Some(Arc::clone(&certificate)));
        password.read_at(5_999);
        assert_eq!(none.sweep(&snapshot, 2_999), 0, "released before either expired");
        assert_eq!(none.sweep(&snapshot, 3_000), 1, "a token's result was kept past the token's expiry");
        assert_eq!(token.released(), credential_expired, "a token that expired first was not what it was told");
        assert_eq!(
            none.sweep(&snapshot, 5_999),
            0,
            "a sweep released a result in its connection's certificate's last valid millisecond"
        );
        assert_eq!(
            none.sweep(&snapshot, 6_000),
            1,
            "with no drain, a password's result was kept past its connection's client certificate's notAfter"
        );
        assert_eq!(password.released(), certificate_expired);

        let drain = ResultLedger::with_expired_stream_drain(1 << 20, 120_000);
        let (_kept, kept) = held(&drain, &expiring("carol", Some(1_000_000)), Some(Arc::clone(&certificate)));
        kept.read_at(125_999);
        assert_eq!(
            drain.sweep(&snapshot, 125_999),
            0,
            "a sweep released a result its client was reading in the drain's last millisecond"
        );
        assert_eq!(
            drain.sweep(&snapshot, 126_000),
            1,
            "a result its client read within the minute was kept past the drain after its connection's \
             certificate's notAfter"
        );
        assert_eq!(kept.released(), certificate_expired);

        // A token that expired after the certificate, and had expired by the
        // sweep as well, drains from the certificate's notAfter, the earlier
        // of the two, and is told the certificate expired: not from its own
        // expiry two seconds later, nor told its credential expired.
        let later = ResultLedger::with_expired_stream_drain(1 << 20, 120_000);
        let (_dave, dave) = held(&later, &expiring("dave", Some(8_000)), Some(certificate));
        dave.read_at(125_999);
        assert_eq!(
            later.sweep(&snapshot, 125_999),
            0,
            "a sweep released a result its client was reading in the drain's last millisecond"
        );
        assert_eq!(
            later.sweep(&snapshot, 126_000),
            1,
            "a token's result was kept past the drain after its connection's certificate's notAfter, because the \
             token expired later"
        );
        assert_eq!(dave.released(), certificate_expired, "a token that expired after the certificate was told so");
    }

    /// The drain is the operator's to lower (the owner's decision of
    /// 2026-10-17, item 65): at `0`, the sweep releases a stream at its
    /// credential's expiry, however recently its client read it; under the
    /// default it is kept while its client reads it. A drain set past
    /// [`EXPIRED_STREAM_DRAIN_MS`] is held to it.
    #[test]
    fn with_no_drain_the_sweep_releases_a_stream_at_its_credentials_expiry() {
        let snapshot = PolicySnapshot::new();
        let none = ResultLedger::with_expired_stream_drain(0, 0);
        let default = ResultLedger::new(0);
        assert_eq!(none.expired_stream_drain_ms(), 0);
        assert_eq!(default.expired_stream_drain_ms(), EXPIRED_STREAM_DRAIN_MS);
        assert_eq!(
            ResultLedger::with_expired_stream_drain(0, EXPIRED_STREAM_DRAIN_MS + 1).expired_stream_drain_ms(),
            EXPIRED_STREAM_DRAIN_MS,
            "a drain past the bound was taken"
        );
        let standing = expiring("bob", Some(2_000));
        let (_cut, cut) = held(&none, &standing, None);
        let (_kept, kept) = held(&default, &standing, None);
        for rows in [&cut, &kept] {
            rows.read_at(2_000);
        }
        assert_eq!(none.sweep(&snapshot, 1_999), 0, "released before the expiry");
        assert_eq!(none.sweep(&snapshot, 2_000), 1, "a stream with no drain was kept past its credential's expiry");
        assert_eq!(cut.released().map(|(code, _)| code), Some("Neo.ClientError.Security.TokenExpired"));
        assert_eq!(default.sweep(&snapshot, 2_000), 0, "a stream its client was reading was released under the default");
        assert!(kept.rows().is_some());
    }
}
