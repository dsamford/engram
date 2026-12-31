//! The sans-io Bolt server: bytes in, bytes out, no socket in sight.
//!
//! The state machine owns everything the protocol REQUIRES and nothing the
//! network provides, so the DST can drive whole sessions deterministically
//! and a TCP adapter is a read/write loop in an out-of-envelope crate (risk
//! C12's boundary, applied to the wire).
//!
//! # The two handshake traps (from reading the driver's source, per plan)
//!
//! 1. The driver's FIRST proposal is `0xFF 0x01` (Manifest v1). It must be
//!    PARSED AND DECLINED — a server treating a 0xFF major as garbage fails
//!    the handshake outright.
//! 2. The driver sends NO plain single 5.x entry — its 5.x proposal is the
//!    RANGE 5.8→5.0. Exact-match negotiation fails against the real driver;
//!    range decoding is mandatory.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphTxn, QueryResult, RunError, run_stmt_counted};
use engram_key::{Namespace, Realm};
use engram_observe::{counted, sometimes};

use crate::packstream::{Decoder, Pack, PackError, encode_struct};
use crate::session::KeysUnavailable;
use crate::statement_log::{LineHead, StatementForm, StatementLine, log_statement};

const MAGIC: [u8; 4] = [0x60, 0x60, 0xB0, 0x17];

// Requests.
const MSG_HELLO: u8 = 0x01;
const MSG_GOODBYE: u8 = 0x02;
const MSG_RESET: u8 = 0x0F;
const MSG_RUN: u8 = 0x10;

/// A statement whose execution grows the process's resident set by at least
/// this much is reported by name (see `run`). 32 MiB is far above what any
/// point read or hop costs, and low enough that a climb made of many
/// moderate statements is ranked statement by statement instead of being
/// seen only as its total.
const RSS_GROWTH_REPORT_BYTES: usize = 32 << 20;

/// A statement that finished sooner than this is not asked what it did to
/// the resident set (`GrowthWatch`). Growing it by the report's threshold
/// (`RSS_GROWTH_REPORT_BYTES`, 32 MiB) inside a millisecond would take more
/// than 32 GiB of fresh pages a second, which one statement does not fault in;
/// every statement the report has ever named ran for far longer.
pub const GROWTH_PROBE_AFTER_MICROS: u64 = 1_000;

/// How old the resident-set sample a statement starts from may be before
/// the statement takes a fresh one itself. It bounds the one imprecision the
/// gated report has: what the process grew by in this long before a
/// statement began can be read as that statement's.
pub const GROWTH_BASELINE_MAX_AGE_MICROS: u64 = 100_000;

/// The last resident-set sample any session took, in bytes (0 = none yet),
/// the block cache's resident bytes taken with it (0 = none, otherwise the
/// figure plus one), and when, on the elapsed clock. Shared by every
/// session: the resident set is the process's.
///
/// A writer stores the sample and then its stamp, so a reader that finds a
/// fresh stamp finds the sample that belongs to it or a newer one. A reader
/// that finds a STALE stamp never uses the sample: it takes a fresh one, or
/// — when another session is taking it at that moment — starts from none
/// and is not reported ([`baseline`]).
static RSS_SAMPLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CACHE_SAMPLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static RSS_SAMPLE_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Held by the one session that is taking a fresh sample.
static RSS_SAMPLING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A monotonic clock in microseconds, registered by the server (this crate
/// reads no clock of its own — the simulation owns time). It is what lets
/// the growth report ask only the statements that ran long enough to have
/// grown anything; with none registered, the report reads around every
/// statement.
static ELAPSED_PROBE: std::sync::OnceLock<Box<dyn Fn() -> u64 + Send + Sync>> = std::sync::OnceLock::new();

/// Register the monotonic clock the growth report gates on, in
/// microseconds. The first registration wins; later ones are ignored.
pub fn set_elapsed_probe(probe: Box<dyn Fn() -> u64 + Send + Sync>) {
    let _ = ELAPSED_PROBE.set(probe);
}

/// The registered monotonic clock, in microseconds: `None` with none
/// registered, which times no statement.
fn elapsed_us() -> Option<u64> {
    ELAPSED_PROBE.get().map(|clock| clock())
}

/// What a statement's handler measured of it (ledger L-2189), for the server
/// to finish when its reply is released: the queue before it and the wait
/// for durability after it are the server's to add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementTiming {
    /// Whether it may write: it writes by its syntax, declares schema, or is
    /// an explicit transaction's COMMIT of buffered writes.
    pub write: bool,
    /// From its handler's entry to its being parsed, authorized and
    /// registered, in microseconds.
    pub parse_us: u64,
    /// From there to its end, its commit excluded, in microseconds. A read
    /// that waits on another statement's build of a derived structure waits
    /// here.
    pub execute_us: u64,
    /// Every commit attempt, conflict re-runs summed, in microseconds.
    pub commit_us: u64,
    /// Its commit attempts.
    pub attempts: u32,
    /// The realm it ran in.
    pub realm: u32,
    /// The namespace it ran in.
    pub namespace: u32,
    /// Its text, kept only for a statement whose handler alone already took
    /// the slow budget the server set: the server names it by its shape and
    /// digest ([`crate::log_statement`]), never its text.
    pub statement: Option<String>,
    /// Its shape's digest, the first eight bytes of
    /// [`crate::statement_digest`] (the slow line's digest), by which the
    /// server keeps each shape's own response times (ledger L-2353).
    pub shape: u64,
    /// Its shape ([`crate::statement_shape`]: literals masked, never its
    /// text), the first time its connection ran a statement of that shape,
    /// for the server to name the digest by.
    pub shape_text: Option<String>,
    /// How its run ended ([`run_ended`], ledger L-2438), for its slow
    /// line to say.
    pub ended: &'static str,
    /// Of `execute_us`, what went into building the structures it reads or
    /// waiting for another's build of one, by kind
    /// ([`engram_graph::SPENT_NAMES`], ledger L-2710), in microseconds.
    pub spent_us: [u64; engram_graph::SPENT_KINDS],
    /// The blocks it read from segment files, its helper threads' with its
    /// own, and the time inside those reads, summed over the threads (ledger
    /// L-2782).
    pub disk: engram_store::DiskReads,
}

/// How many statement texts a connection remembers the shape digest of
/// before it forgets them all and starts again (ledger L-2353): a text seen
/// before costs a hash of its bytes, where its digest costs a lex.
const SHAPES_PER_CONNECTION: usize = 512;

/// A fast key for a statement's text, eight bytes at a time, by which a
/// connection remembers the text's shape digest (ledger L-2353). Not a
/// digest of anything: two texts that met on one key would share the first
/// one's shape in this connection's timings, and nothing else.
fn text_key(text: &str) -> u64 {
    let mut h = text.len() as u64;
    for chunk in text.as_bytes().chunks(8) {
        let mut word = [0u8; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        h = (h.rotate_left(5) ^ u64::from_le_bytes(word)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    h
}

/// How a statement's run ended, in the words its end lines say it in
/// (ledger L-2438), the slow statement line and the growth line:
/// `answered`; `refused past its share`; `stopped: <why>` for one a stop
/// cancelled ([`crate::statements::StopReason::ended`]); and `error <kind>`
/// for every other refusal, by the engine's kind of it. A refused
/// statement's lines said nothing of it: on a loaded server a statement refused
/// past its share read as one that ran long and answered.
pub fn run_ended<T>(result: &Result<T, RunError>, stopped: Option<crate::statements::StopReason>) -> &'static str {
    match result {
        Ok(_) => "answered",
        Err(RunError::StatementMemory { .. }) => "refused past its share",
        Err(RunError::Cancelled) => stopped.map_or("error cancelled", crate::statements::StopReason::ended),
        Err(RunError::Eval(_)) => "error eval",
        Err(RunError::Graph(_)) => "error graph",
        Err(RunError::Unsupported(_)) => "error unsupported",
        Err(RunError::NoProcedure(_)) => "error no such procedure",
        Err(RunError::NoFunction(_)) => "error no such function",
        Err(RunError::Semantic(_)) => "error semantic",
        Err(RunError::Forbidden(_)) => "error forbidden",
        Err(RunError::MemoryPressure { .. }) => "error memory pressure",
        Err(RunError::StoppedForMemory { .. }) => "error stopped for memory",
        Err(RunError::StoppedTooOften) => "error stopped too often",
        Err(RunError::HintRefused(_)) => "error hint refused",
        Err(RunError::Saturated) => "error saturated",
    }
}

/// The handler's stamps for the statement it runs (ledger L-2189).
#[derive(Debug, Default)]
struct StatementTimer {
    /// The handler's entry, while a statement runs.
    entry_us: Option<u64>,
    /// The RUN's handler entry again, for its reply's `t_first` (ledger
    /// L-2369): taken by the stream it opens, and kept by neither the
    /// statement's end nor a refusal.
    run_entry_us: Option<u64>,
    /// The RUN's commit attempts' microseconds, as its end measured them:
    /// left out of its `t_first`, as Neo4j leaves an autocommit write's
    /// commit out of its own.
    run_commit_us: u64,
    /// When it was parsed, authorized and registered.
    parsed_us: Option<u64>,
    /// Its commit attempts' microseconds so far.
    commit_us: std::cell::Cell<u64>,
    /// Its commit attempts so far.
    attempts: std::cell::Cell<u32>,
    /// Name a statement whose handler took at least this: the slow threshold
    /// less its bytes' queue, as the server sets it for each feed.
    named_after_us: Option<u64>,
    /// What this feed's statements measured, in order: drained after each
    /// feed ([`BoltServer::drain_statement_timings`]), its room kept.
    done: std::cell::RefCell<Vec<StatementTiming>>,
    /// The shape digests of the texts this connection ran, by a hash of the
    /// text ([`StatementTimer::shape_of`]).
    shapes: std::cell::RefCell<std::collections::BTreeMap<u64, u64>>,
}

impl StatementTimer {
    fn begin(&mut self) {
        self.entry_us = elapsed_us();
        self.run_entry_us = self.entry_us;
        self.run_commit_us = 0;
        self.parsed_us = None;
        self.commit_us.set(0);
        self.attempts.set(0);
        let _ = engram_graph::take_spent();
        let _ = engram_store::take_disk_reads();
    }

    fn parsed(&mut self) {
        if self.entry_us.is_some() {
            self.parsed_us = elapsed_us();
        }
    }

    /// `query`'s shape digest, and its shape the first time this connection
    /// sees the text (ledger L-2353). A text seen before costs a hash of its
    /// bytes; a new one, the lex its digest and shape take.
    fn shape_of(&self, query: &str) -> (u64, Option<String>) {
        let key = text_key(query);
        let mut seen = self.shapes.borrow_mut();
        if let Some(&digest) = seen.get(&key) {
            return (digest, None);
        }
        if seen.len() >= SHAPES_PER_CONNECTION {
            seen.clear();
        }
        let d = crate::statement_digest(query);
        let digest = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        seen.insert(key, digest);
        (digest, Some(crate::statement_shape(query)))
    }

    /// `query`'s shape digest, as [`StatementTimer::shape_of`] gives it, for
    /// the block cache's record while the statement runs (ledger L-2503). A
    /// text this connection has run costs a hash of its bytes; a new one, a
    /// lex, its shape left for [`StatementTimer::finish`] to record.
    fn digest_of(&self, query: &str) -> u64 {
        if let Some(&digest) = self.shapes.borrow().get(&text_key(query)) {
            return digest;
        }
        let d = crate::statement_digest(query);
        u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
    }

    /// One commit attempt from `from`: a statement's when one runs, else an
    /// explicit transaction's COMMIT, timed as a statement of its own,
    /// which ended as `ended` says ([`run_ended`]'s words).
    fn committed(&self, from: Option<u64>, wrote: bool, (realm, namespace): (Realm, Namespace), ended: &'static str) {
        let (Some(from), Some(now)) = (from, elapsed_us()) else {
            return;
        };
        let took = now.saturating_sub(from);
        if self.entry_us.is_some() {
            self.commit_us.set(self.commit_us.get().saturating_add(took));
            self.attempts.set(self.attempts.get().saturating_add(1));
            return;
        }
        let statement = self.named_after_us.filter(|&b| took >= b).map(|_| "COMMIT".to_string());
        let (shape, shape_text) = self.shape_of("COMMIT");
        self.done.borrow_mut().push(StatementTiming {
            write: wrote,
            parse_us: 0,
            execute_us: 0,
            commit_us: took,
            attempts: 1,
            realm: realm.0,
            namespace: namespace.0,
            statement,
            shape,
            shape_text,
            ended,
            spent_us: [0; engram_graph::SPENT_KINDS],
            disk: engram_store::DiskReads::default(),
        });
    }

    /// The statement ended, answered or refused, as `ended` says
    /// ([`run_ended`]): what it measured joins this feed's.
    fn finish(&mut self, write: bool, (realm, namespace): (Realm, Namespace), query: &str, ended: &'static str) {
        let (Some(entry), Some(now)) = (self.entry_us.take(), elapsed_us()) else {
            return;
        };
        let parsed = self.parsed_us.take().unwrap_or(now).clamp(entry, now);
        let commit_us = self.commit_us.take();
        self.run_commit_us = commit_us;
        let attempts = self.attempts.take();
        let parse_us = parsed - entry;
        let execute_us = (now - parsed).saturating_sub(commit_us);
        let statement = self
            .named_after_us
            .filter(|&b| parse_us + execute_us + commit_us >= b)
            .map(|_| query.to_string());
        let (shape, shape_text) = self.shape_of(query);
        self.done.borrow_mut().push(StatementTiming {
            write,
            parse_us,
            execute_us,
            commit_us,
            attempts,
            realm: realm.0,
            namespace: namespace.0,
            statement,
            shape,
            shape_text,
            ended,
            spent_us: engram_graph::take_spent(),
            disk: engram_store::take_disk_reads(),
        });
    }

    /// A statement refused before it ran: not timed. Also called after every
    /// RUN, so a RUN's entry never reaches a later stream's `t_first`.
    fn abandon(&mut self) {
        self.entry_us = None;
        self.run_entry_us = None;
        self.run_commit_us = 0;
        self.parsed_us = None;
    }
}

#[cfg(test)]
mod digest_of_tests {
    use super::*;

    /// The digest the block cache's record names a statement by is the one
    /// its timer records, and reading it leaves the text's shape for the
    /// timer to record (ledger L-2503).
    #[test]
    fn a_texts_digest_for_the_block_cache_is_its_shapes_and_leaves_its_shape_to_be_recorded() {
        let t = StatementTimer::default();
        let q = "MATCH (f:Folio {k: 1}) RETURN f.k";
        let d = t.digest_of(q);
        let (shape, text) = t.shape_of(q);
        assert_eq!(d, shape);
        assert!(text.is_some(), "the text's first sight still records its shape");
        assert_eq!(t.digest_of(q), shape, "a text seen: its digest from the connection's memo");
        assert_eq!(t.digest_of("MATCH (f:Folio {k: 2}) RETURN f.k"), shape, "its literal masked");
        assert_ne!(t.digest_of("MATCH (f:Folio) RETURN count(f)"), shape);
    }
}

/// The process's memory in bytes, as the growth report reads it: registered
/// by the server with the figure its memory governor reads (the resident set
/// on Linux, the private commit on Windows, the physical footprint on macOS),
/// so that the report and the ceiling measure one thing on every platform.
/// This crate asks no platform anything itself. With none registered the
/// report reads nothing, before a statement or after it, and reports nothing.
static RESIDENT_PROBE: std::sync::OnceLock<Box<dyn Fn() -> Option<usize> + Send + Sync>> =
    std::sync::OnceLock::new();

/// Register the reader the growth report reads the process's memory through,
/// in bytes: `None` from it is a read that failed, and nothing is reported
/// from it. Register one only where it reads: a read that fails around every
/// statement costs every statement and reports nothing. The first
/// registration wins; later ones are ignored.
pub fn set_resident_probe(probe: Box<dyn Fn() -> Option<usize> + Send + Sync>) {
    let _ = RESIDENT_PROBE.set(probe);
}

/// The resident set and, where a probe answers it, the block cache's share
/// of it, read together.
#[derive(Clone, Copy)]
struct Resident {
    rss: usize,
    cache: Option<usize>,
}

impl Resident {
    /// Read both now. `None` where no reader is registered, or it read
    /// nothing.
    fn read() -> Option<Resident> {
        let rss = rss_bytes()?;
        Some(Resident {
            rss,
            cache: resident_cache_bytes(),
        })
    }

    /// Make this the sample the next statements start from, taken at `now`.
    fn publish(self, now: u64) {
        use std::sync::atomic::Ordering::Release;
        RSS_SAMPLE.store(self.rss as u64, Release);
        CACHE_SAMPLE.store(self.cache.map_or(0, |c| c as u64 + 1), Release);
        // The stamp last: whoever sees it sees the sample it belongs to.
        RSS_SAMPLE_AT.store(now, Release);
    }

    /// The shared sample, whatever its age.
    fn sample() -> Option<Resident> {
        use std::sync::atomic::Ordering::Acquire;
        let rss = RSS_SAMPLE.load(Acquire);
        let cache = CACHE_SAMPLE.load(Acquire);
        (rss != 0).then(|| Resident {
            rss: rss as usize,
            cache: cache.checked_sub(1).map(|c| c as usize),
        })
    }
}

/// What a statement did to the resident set: its size before and after,
/// and how much of the difference was the block cache's, when that is known.
struct Growth {
    before: usize,
    after: usize,
    cache_delta: Option<usize>,
}

/// What a statement holds, from before it runs, to say afterwards whether
/// it grew the resident set.
enum GrowthWatch {
    /// The report is off, or no reader is registered: nothing is read,
    /// before the statement or after it.
    Off,
    /// The resident set was read before the statement and will be read
    /// after it, whatever it does: two reads a statement.
    Exact { before: Option<Resident> },
    /// The statement started from a recent SAMPLE and is asked afterwards
    /// only if it ran long enough to matter: no read for a short statement,
    /// one for a long one.
    Gated { started: u64, before: Option<Resident> },
}

impl GrowthWatch {
    /// Before the statement. `on` is whether the report is on at all and
    /// `exact` whether it reads around every statement.
    fn start(on: bool, exact: bool) -> GrowthWatch {
        // Whether there is anything to read is the server's to say, by the
        // reader it registered: not the target's, which left the report
        // silent on Windows and macOS, where the server reads the process's
        // memory as well as on Linux.
        if !on || RESIDENT_PROBE.get().is_none() {
            return GrowthWatch::Off;
        }
        match ELAPSED_PROBE.get() {
            Some(clock) if !exact => {
                let now = clock();
                GrowthWatch::Gated {
                    started: now,
                    before: baseline(now),
                }
            }
            // Asked to be exact — or no clock to gate on, and a report that
            // went quiet for want of one would be a report nobody knew they
            // had lost.
            _ => GrowthWatch::Exact {
                before: Resident::read(),
            },
        }
    }

    /// After the statement: what it did to the resident set, when it is one
    /// the report asks.
    fn finish(self) -> Option<Growth> {
        let (before, after) = match self {
            GrowthWatch::Off => return None,
            GrowthWatch::Exact { before } => (before?, Resident::read()?),
            GrowthWatch::Gated { started, before } => {
                let now = ELAPSED_PROBE.get().map(|clock| clock())?;
                if now.saturating_sub(started) < GROWTH_PROBE_AFTER_MICROS {
                    return None;
                }
                let after = Resident::read()?;
                // What this statement read is the freshest sample there is:
                // the next statement starts from it.
                after.publish(now);
                (before?, after)
            }
        };
        Some(Growth {
            before: before.rss,
            after: after.rss,
            cache_delta: match (before.cache, after.cache) {
                (Some(a), Some(b)) => Some(b.saturating_sub(a)),
                _ => None,
            },
        })
    }
}

/// What a statement starting at `now` is measured from: the shared sample,
/// or — when that is older than [`GROWTH_BASELINE_MAX_AGE_MICROS`], or there
/// is none — a fresh read that becomes the shared sample.
///
/// One session at a time takes that read, so under any load it is at most
/// one read every [`GROWTH_BASELINE_MAX_AGE_MICROS`] for the whole process.
/// A statement that finds the sample stale while another session is taking
/// the fresh one starts from NONE, and is not reported: measured from a
/// sample of unknown age — the process may have sat idle for minutes — it
/// would be charged with everything the process did in between.
fn baseline(now: u64) -> Option<Resident> {
    use std::sync::atomic::Ordering::{AcqRel, Acquire, Release};
    let fresh = |now: u64| {
        let at = RSS_SAMPLE_AT.load(Acquire);
        (now.saturating_sub(at) < GROWTH_BASELINE_MAX_AGE_MICROS)
            .then(Resident::sample)
            .flatten()
    };
    if let Some(sample) = fresh(now) {
        return Some(sample);
    }
    if RSS_SAMPLING.compare_exchange(false, true, AcqRel, Acquire).is_err() {
        return None;
    }
    // Ours to take — unless the session that held the claim a moment ago
    // has just published one.
    let taken = fresh(now).or_else(|| {
        let read = Resident::read();
        if let Some(r) = read {
            r.publish(now);
        }
        read
    });
    RSS_SAMPLING.store(false, Release);
    taken
}

/// What a LOGON is told when its principal's attributes are past their
/// bounds (decision D16): by name, since the identity did authenticate and
/// what must change is what its provider says of it.
fn attributes_over_bounds() -> String {
    use engram_authz::identity::{MAX_ATTR_BYTES, MAX_ATTR_VALUES, MAX_ATTRS};
    format!(
        "this identity carries an attribute past the server's bound (at most {MAX_ATTRS} attributes of \
         {MAX_ATTR_VALUES} values, each at most {MAX_ATTR_BYTES} bytes), and no grant is decided on part of an \
         attribute: the logon is refused"
    )
}

/// What a session is told when the revocation lists the server serves now
/// name its connection's client certificate (remediation plan L1).
const CERTIFICATE_REVOKED: &str =
    "this connection's client certificate has been revoked by the server's revocation lists: the session has ended";

/// What a session is told when its connection's client certificate, or an
/// intermediate it verified through, is past its notAfter (remediation plan
/// L1): a new handshake with it is refused, and so is all the connection
/// would do, whatever its session logged on with.
const CERTIFICATE_EXPIRED: &str =
    "this connection's client certificate has expired: the session has ended, and no session opens on this connection";

/// Why a connection's client certificate admits no session now.
#[derive(Clone, Copy)]
enum CertificateRefusal {
    /// The revocation lists the server serves now name it, or an
    /// intermediate it verified through.
    Revoked,
    /// Its chain's notAfter has passed.
    Expired,
}

impl CertificateRefusal {
    /// The failure's code and message, and why, for the audit record.
    fn failure(self) -> (&'static str, &'static str, &'static str) {
        match self {
            CertificateRefusal::Revoked => {
                ("Neo.ClientError.Security.Unauthorized", CERTIFICATE_REVOKED, "client certificate revoked")
            }
            // The code the certificate's own session is ended with when its
            // principal expires, whatever the session logged on with.
            CertificateRefusal::Expired => {
                ("Neo.ClientError.Security.TokenExpired", CERTIFICATE_EXPIRED, "client certificate expired")
            }
        }
    }
}

/// A statement that BEGINS with this comment has its counters dumped exactly
/// as if the counters dump were on ([`BoltServer::set_trace_counters`]) — for
/// that statement alone. The
/// lexer skips block comments, so the marker is invisible to the parser and
/// the statement plans and answers as it would without it. It exists because
/// the alternative to diagnosing ONE production shape was a rollout that
/// traced every statement the pod serves (and a second rollout to stop):
/// `/* engram:trace */ MATCH (t:Lily {userId: $u})-[:ENCIRCLES]->(p) …`
/// names, in the pod's log, the counters that statement recorded and the
/// microseconds it took. Nothing is returned to the client; the diagnosis is
/// the operator's, read from the log.
///
/// **Honoured only when the operator permits it**: for an authenticated
/// principal, by the `TRACE` privilege; with authentication off, by
/// [`BoltServer::set_trace_marker`] (`marker = true` under `[trace]` in the
/// server's configuration file). The marker is chosen by the CLIENT,
/// and a traced statement is an order of magnitude more expensive — one LSQB
/// shape measured 3 s untraced and 35 s traced — and writes the statement
/// into the operator's log (by its shape: see [`crate::statement_log`]). So an
/// unpermitted marker is an ordinary comment: counted, noted once in the
/// server log so an operator who expected a trace learns why there was none,
/// and otherwise ignored. Security plan §2.13.
///
/// A principal's honoured marker is a privileged operation, on the audit
/// trail before its statement runs — a `privileged` record whose op is
/// `TRACE`, naming who traced — and a statement whose record the trail
/// refuses is refused as the trail's unavailability, not run.
pub const TRACE_MARKER: &str = "/* engram:trace */";

/// Whether the one-time "marker ignored" note has been printed. Process-wide
/// on purpose: the note is for an operator reading one log, and a note per
/// session would bury the log it is trying to explain.
static TRACE_MARKER_IGNORED_NOTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// See [`withhold_bookmarks_for_measurement`].
#[cfg(any(test, feature = "measurement-switches"))]
static BOOKMARKS_WITHHELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// FOR MEASUREMENT ONLY (security milestone §8.1, P12). While `on`, every
/// authenticated session in this process answers with an empty bookmark — as
/// it does when the bookmark key cannot be produced — instead of sealing one,
/// so the Bolt floor (`boltfloor --ab bookmarks`) can price the seal against
/// its absence in one binary. It withholds the bookmark and never hands out a
/// clear one, so nothing a sealed bookmark hides is shown; a session without
/// security is not touched. No configuration, flag or environment variable
/// reaches it, only code that calls it, and only a build that asks for it
/// holds it: the `measurement-switches` feature, which `engram-bench` alone
/// enables (the hygiene gate refuses a serving crate that does). There it is
/// off by default and costs a secured session's reply one relaxed load; a
/// serving build carries neither the switch nor its load.
#[cfg(any(test, feature = "measurement-switches"))]
#[doc(hidden)]
pub fn withhold_bookmarks_for_measurement(on: bool) {
    BOOKMARKS_WITHHELD.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Where a session passes [`stall_seam_for_test`].
#[cfg(any(test, feature = "stall-seam-for-test"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stall {
    /// A RUN, before its statement is looked at.
    Statement,
    /// A LOGON's answer, once the realm it acts in is decided.
    Logon,
}

/// A seam a canary of the availability gate (G4) puts a stall in: called
/// with the realm a session acts in at each RUN and at each LOGON's answer.
/// The gate's relative bounds, on a quiet tenant's 99th percentile and on its
/// LOGON, are there to catch a slowdown that ends — one realm's statements or
/// logons a second slower, never refused and never held past the test's
/// patience — and no fault of the serving code gives one confined to a realm,
/// so a canary that shows those bounds catch it edits this body (ledger
/// L-1731). It does nothing. Only a test build calls it: the
/// `stall-seam-for-test` feature, which engram-server's tests and the
/// simulation enable, and the hygiene gate holds out of every serving build.
#[cfg(any(test, feature = "stall-seam-for-test"))]
fn stall_seam_for_test(_realm: Realm, _at: Stall) {}

/// Fix 85 (instrument): the paged store's block cache, read before and after
/// a statement so its report can say how much of the growth was the CACHE
/// FILLING — a cold statement's resident-set growth on the mirror is mostly
/// that (the corpus verdict's memory axis failed on every chain since v131:
/// "3 over the 256 MB budget", the email quarantined `min` at +311 MB, all of
/// them first touches of blocks the bounded cache then keeps). Registered by
/// the server when it serves a paged directory (`set_resident_cache_probe`);
/// absent elsewhere, and then the report carries no cache figure.
static RESIDENT_CACHE_PROBE: std::sync::OnceLock<Box<dyn Fn() -> usize + Send + Sync>> =
    std::sync::OnceLock::new();

/// Register the probe that answers the block cache's resident bytes. The
/// first registration wins; later ones are ignored.
pub fn set_resident_cache_probe(probe: Box<dyn Fn() -> usize + Send + Sync>) {
    let _ = RESIDENT_CACHE_PROBE.set(probe);
}

fn resident_cache_bytes() -> Option<usize> {
    RESIDENT_CACHE_PROBE.get().map(|f| f())
}

/// Fix 86: the wall clock the growth report is stamped with, in unix
/// milliseconds. Registered by the server (this crate reads no clock of its
/// own — the DST drives it deterministically); absent, the line carries no
/// stamp, as before.
static WALL_CLOCK_PROBE: std::sync::OnceLock<Box<dyn Fn() -> u64 + Send + Sync>> =
    std::sync::OnceLock::new();

/// Register the wall clock the growth report stamps its lines with. The
/// first registration wins; later ones are ignored.
pub fn set_wall_clock_probe(probe: Box<dyn Fn() -> u64 + Send + Sync>) {
    let _ = WALL_CLOCK_PROBE.set(probe);
}

/// The record of one file's openings by the statement `by`, `how` before how they
/// ended.
fn import_event(
    i: engram_graph::load_csv::ImportRecord,
    how: &str,
    by: engram_audit::StatementDigest,
) -> engram_audit::AuditEvent {
    engram_audit::AuditEvent::Import(Box::new(engram_audit::ImportAccess {
        graph: engram_audit::SchemaName(format!("{}/{}", i.realm.0, i.ns.0)),
        file: i.file,
        openings: i.openings,
        bytes: i.bytes,
        records: i.records,
        left_out: i.left_out,
        same_headers: i.same_headers,
        ended: format!("{how}{}", i.ended),
        statement: by,
    }))
}

/// What `LOAD CSV` says in the log, held to a line for each kind in ten seconds.
static CSV_LINES: engram_graph::csv_source::HeldLines = engram_graph::csv_source::HeldLines::new();

fn wall_ms() -> Option<u64> {
    WALL_CLOCK_PROBE.get().map(|f| f())
}

/// The growth report's line ([`growth_report_held`]) of a statement whose
/// meter held nothing, during which the reclaim let go of nothing, and
/// which was answered.
#[cfg(test)]
fn growth_report(
    grew: usize,
    cache_delta: Option<usize>,
    before: usize,
    after: usize,
    conn: u64,
    query: &str,
) -> StatementLine {
    growth_report_held(grew, cache_delta, before, after, (0, 0), "answered", conn, query)
}

/// Whether a statement whose growth was measured writes its growth line:
/// its resident set grew by the report's threshold (32 MiB) or more, or its
/// meter peaked at it, whatever the net growth (ledger L-2056): a reclaim
/// step during it nets its growth out, and on a loaded server (build 1031, 13:15Z)
/// four statements holding 4.5 to 7 GB printed no line.
fn reports_growth(grew: usize, peak: u64) -> bool {
    grew >= RSS_GROWTH_REPORT_BYTES || peak >= RSS_GROWTH_REPORT_BYTES as u64
}

/// The growth report's line: the resident-set growth, the cache's share of
/// it when a probe is registered, the before/after figures, what the
/// statement's meter held at its most and what the server's memory reclaim
/// let go of while it ran (`held`, bytes), the connection, and the statement
/// — by its shape and its audit digest, never its text. The line's growth is
/// the process's net change over the statement, so a reclaim step during it
/// netted the statement's growth out (ledger L-2056): the meter's peak and
/// the reclaim's let-go are each said only when they are not nothing, after
/// the before and after figures: `, meter peak <p> MB, reclaim let go of <r>
/// MB meanwhile`; then how its run ended, `, ended: <how>` ([`run_ended`],
/// ledger L-2438). The report fires for any client whose statement grows the
/// heap, so what it writes is what any client could put in the operator's
/// log: a literal there is user data, and a control character a forged line
/// (G9).
#[allow(clippy::too_many_arguments)]
fn growth_report_held(
    grew: usize,
    cache_delta: Option<usize>,
    before: usize,
    after: usize,
    held: (u64, u64),
    ended: &'static str,
    conn: u64,
    query: &str,
) -> StatementLine {
    let mut head = LineHead::new("[bolt] ");
    if let Some(t) = wall_ms() {
        head = head.words("t=").number(t).words(" ");
    }
    head = head.words("statement grew rss by ").number((grew >> 20) as u64).words(" MB");
    if let Some(c) = cache_delta {
        head = head.words(" (cache +").number((c >> 20) as u64).words(" MB)");
    }
    let mut head = head
        .words(" (")
        .number((before >> 20) as u64)
        .words(" -> ")
        .number((after >> 20) as u64)
        .words(" MB)");
    let (peak, reclaimed) = held;
    if peak > 0 {
        head = head.words(", meter peak ").number(peak >> 20).words(" MB");
    }
    if reclaimed > 0 {
        head = head.words(", reclaim let go of ").number(reclaimed >> 20).words(" MB meanwhile");
    }
    let head = head.words(", ended: ").words(ended).words(" on conn ").number(conn).words(": ");
    StatementLine::new(head, query, StatementForm::ShapeAndDigest, GROWTH_REPORT_CHARS)
}

/// How much of a statement's shape the growth report shows.
const GROWTH_REPORT_CHARS: usize = 240;

/// How much of a statement the trace header shows.
const TRACE_HEADER_CHARS: usize = 200;

/// How many of a traced statement's counters its log names, largest first;
/// the header says how many it recorded. It was 60, and a statement can
/// record more: LSQB q3 over two tenants recorded 63, and the isolation
/// matrix, which holds a serial cell to every counter of every statement,
/// could no longer say that none of the parallel ones had moved.
const TRACE_COUNTERS_NAMED: usize = 128;

/// How much of a statement `trace_statements` shows. It was unbounded; a
/// line is not the place for a statement of megabytes.
const TRACE_STATEMENT_CHARS: usize = 4096;

/// The longest statement text a session keeps beside its digest for the
/// storm key (4 KiB): a parameterised template's, which a driver sends
/// statement after statement. A longer text, one with its literals inlined
/// as often as not, is digested each time and not kept: kept, a statement of
/// up to [`MAX_MESSAGE_BYTES`] stayed copied for as long as its session
/// lived, counted by no figure (ledger L-2056's review).
const STORM_MEMO_TEXT_BYTES: usize = 4096;

/// `query`'s statement digest, for the storm key (`BoltServer::storm_key`):
/// taken from `memo` when it holds the same text, and kept there with the
/// text when the text is [`STORM_MEMO_TEXT_BYTES`] or shorter.
fn storm_digest(memo: &mut Option<(String, [u8; 32])>, query: &str) -> [u8; 32] {
    if let Some((text, digest)) = memo.as_ref() {
        if text == query {
            return *digest;
        }
    }
    let digest = crate::session::statement_digest(query);
    if query.len() <= STORM_MEMO_TEXT_BYTES {
        *memo = Some((query.to_string(), digest));
    }
    digest
}

/// The process's memory in bytes, through the reader the server registered
/// (`set_resident_probe`); `None` where none is registered or the read
/// failed, and then nothing is reported rather than a guess. Each read is
/// counted (`counters::GROWTH_PROBES`). A platform with nothing to read has
/// no reader registered, so nothing is tried there either: a failed open of a
/// path that does not exist cost tens of microseconds per statement on
/// Windows, twice per statement and more than the statement.
fn rss_bytes() -> Option<usize> {
    let probe = RESIDENT_PROBE.get()?;
    crate::counters::GROWTH_PROBES.add(1);
    probe()
}
const MSG_BEGIN: u8 = 0x11;
const MSG_COMMIT: u8 = 0x12;
const MSG_ROLLBACK: u8 = 0x13;
const MSG_DISCARD: u8 = 0x2F;
const MSG_PULL: u8 = 0x3F;
const MSG_ROUTE: u8 = 0x66;
const MSG_LOGON: u8 = 0x6A;
const MSG_LOGOFF: u8 = 0x6B;
const MSG_TELEMETRY: u8 = 0x54;

// Responses.
const MSG_SUCCESS: u8 = 0x70;
const MSG_RECORD: u8 = 0x71;
const MSG_IGNORED: u8 = 0x7E;
const MSG_FAILURE: u8 = 0x7F;

/// A hard wire refusal — the connection is beyond protocol recovery.
#[derive(Debug)]
pub enum WireError {
    /// The preamble was not Bolt. Named specially when it looks like HTTP,
    /// because a misconfigured port should fail LEGIBLY.
    NotBolt {
        /// A human-readable reason.
        detail: String,
    },
    /// No proposed version is servable.
    NoCommonVersion,
    /// PackStream refused.
    Pack(PackError),
    /// A message arrived that no state accepts.
    Protocol(String),
    /// A message, or what was sent behind a LOGON being verified, larger
    /// than its byte cap: refused before it is read whole. Apart from
    /// [`WireError::Protocol`] so a server counts its drops by cause.
    TooLarge(String),
    /// A handshake the client completed wrongly: a manifest pick that does
    /// not decode, or selects what was never offered. Apart from
    /// [`WireError::Protocol`] for the same reason: a handshake refusal, not
    /// a message refused.
    Handshake(String),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WireError::NotBolt { detail } => write!(f, "not a Bolt connection: {detail}"),
            WireError::NoCommonVersion => write!(f, "no common Bolt version"),
            WireError::Pack(e) => write!(f, "{e}"),
            WireError::Protocol(d) | WireError::TooLarge(d) | WireError::Handshake(d) => {
                write!(f, "protocol violation: {d}")
            }
        }
    }
}

impl std::error::Error for WireError {}

impl From<PackError> for WireError {
    fn from(e: PackError) -> Self {
        WireError::Pack(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Awaiting the 20 handshake bytes.
    Handshake,
    /// The manifest was offered and answered; awaiting the client's chosen
    /// version (4 bytes) and its capability selection (a varint).
    ManifestPending,
    /// Version chosen; awaiting HELLO.
    Negotiated,
    /// HELLO done; 5.1+ awaits LOGON before READY.
    AwaitingLogon,
    /// A LOGON's credential is being verified off this session's thread:
    /// nothing is answered, and every message behind it waits, until its
    /// verdict is delivered.
    Authenticating,
    /// Open for business.
    Ready,
    /// A FAILURE was sent; everything except RESET (and GOODBYE) is IGNORED.
    Failed,
    /// GOODBYE received.
    Closed,
}

/// A session's explicit transaction, kept where the server's memory reclaim
/// can roll it back while it is idle between its statements, and what it is
/// counted at against the server's memory then (ledger L-2056's review).
///
/// An open transaction's buffered writes and read set were counted by no
/// figure between its statements, and never chosen to be stopped: a
/// session that wrote gigabytes in a transaction and sent nothing more held
/// them until its timeout ended it. Its count is set as each statement of it
/// ends, a stop takes it only while no message of its session runs
/// ([`TxnSlot::busy`]), and the stop rolls it back at once, freeing what it
/// held; its session's next message is told so.
#[derive(Default)]
struct TxnSlot {
    /// The transaction: `None` outside one, and while a statement of it runs
    /// (taken out, and put back after).
    txn: std::sync::Arc<std::sync::Mutex<Option<GraphTxn>>>,
    /// What it holds between its statements, counted against the server's
    /// memory while a ceiling is governed.
    memory: engram_graph::stmt_memory::TxnCharge,
    /// Its place among the transactions the server lists, from its BEGIN to
    /// its end; one on a point-in-time view, which has no `txn`, has one too.
    listed: Option<crate::statements::listing::OpenTransaction>,
    /// The graph it was opened on and the coordinate it was opened under,
    /// from its opening to its end, while a statement of it runs too.
    on: Option<(std::sync::Arc<Graph>, (Realm, Namespace))>,
}

impl TxnSlot {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<GraphTxn>> {
        self.txn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a transaction is open, and not running a statement now.
    fn is_some(&self) -> bool {
        self.lock().is_some()
    }

    fn is_none(&self) -> bool {
        !self.is_some()
    }

    /// Whether the open transaction has buffered a write; `None` outside one.
    fn has_writes(&self) -> Option<bool> {
        self.lock().as_ref().map(GraphTxn::has_writes)
    }

    /// Take the transaction out to run a statement in it: [`TxnSlot::put`]
    /// puts it back.
    fn take(&mut self) -> Option<GraphTxn> {
        self.lock().take()
    }

    /// Put the transaction back once a statement of it ended, counted at
    /// what it holds now.
    fn put(&mut self, txn: GraphTxn) {
        self.memory.set(txn.held_bytes());
        *self.lock() = Some(txn);
    }

    /// Open `txn` on `graph`, which it keeps until it ends, under
    /// `coordinate`: counted against the server's memory for the graph's realm
    /// while a ceiling is governed: a stop while it is idle rolls it back,
    /// and lets go of the view of its snapshot `view` holds with it.
    /// Named on the server's memory lines as `name` says: the connection it
    /// is open on (ledger L-2072).
    fn open(
        &mut self,
        txn: GraphTxn,
        (graph, coordinate): (&std::sync::Arc<Graph>, (Realm, Namespace)),
        name: Option<std::sync::Arc<engram_graph::stmt_memory::StatementName>>,
        view: Option<std::sync::Weak<std::sync::Mutex<SnapshotHeld>>>,
    ) {
        self.on = Some((std::sync::Arc::clone(graph), coordinate));
        self.txn = std::sync::Arc::new(std::sync::Mutex::new(Some(txn)));
        self.memory = engram_graph::stmt_memory::hold_transaction(graph, name);
        if self.memory.counted() {
            let slot = std::sync::Arc::downgrade(&self.txn);
            // Taken out under the slot's lock and dropped after it: its
            // buffered writes go, and nothing it wrote took effect. Its view
            // of its snapshot, which counts against its tenant's share, goes
            // with it (ledger L-2071): kept until its session's next message,
            // it outlived the stop for as long as an idle client sent none.
            self.memory.on_stop(move || {
                if let Some(view) = view.as_ref().and_then(std::sync::Weak::upgrade) {
                    if let Ok(mut held) = view.try_lock() {
                        let gone = std::mem::take(&mut *held);
                        drop(held);
                        drop(gone);
                    }
                }
                let Some(slot) = slot.upgrade() else {
                    return true;
                };
                let Ok(mut held) = slot.try_lock() else {
                    return false;
                };
                let gone = held.take();
                drop(held);
                drop(gone);
                true
            });
        }
    }

    /// End the transaction: taken out with the graph it was opened on, and
    /// counted no more.
    fn end(&mut self) -> Option<OpenTxn> {
        let txn = self.take();
        self.memory = engram_graph::stmt_memory::TxnCharge::none();
        self.listed = None;
        let on = self.on.take();
        let (txn, (graph, coordinate)) = (txn?, on?);
        Some(OpenTxn {
            graph,
            coordinate,
            txn,
        })
    }

    /// Keep it from the memory reclaim while a message of its session runs:
    /// `Err` with what it held when a stop rolled it back first.
    fn busy(&self) -> Result<engram_graph::stmt_memory::TxnBusy, u64> {
        self.memory.busy()
    }
}

/// One streamed result awaiting PULL/DISCARD.
struct Stream {
    /// Its place in the result ledger, given back when the stream ends.
    /// Declared — and so dropped — before `rows`: the ledger's entry goes
    /// first, and the rows are then freed by the stream's own reference,
    /// with no lock held.
    hold: Option<crate::results::ResultHold>,
    /// Its rows: the session's to pull, and the result ledger's to release
    /// when the session ends without pulling them (remediation plan M40).
    rows: std::sync::Arc<crate::results::OpenResult>,
    /// What its rows hold, counted against the server's memory until the
    /// stream ends (ledger L-2056): one the server's memory reclaim may drop
    /// to relieve its memory unless its statement took effect, its next PULL
    /// then answered with what it held.
    memory: engram_graph::stmt_memory::ResultCharge,
    /// Opened by a statement of the session's explicit transaction: kept
    /// from the reclaim while the transaction commits, and never dropped
    /// once what it wrote took effect (ledger L-2056's review).
    of_txn: bool,
    /// The graphs its rows were read from, each asked before a PULL sends
    /// one. `None` for a statement that administered.
    on: Option<std::sync::Arc<crate::statements::ends::On>>,
    /// The name of the database its statement ran on, told by the SUCCESS
    /// that ends it: the session may stand elsewhere by then.
    database: String,
    /// The number its nodes' and relationships' element ids name, where it
    /// ran on a database that is not a home (`Graph::ids_number`).
    ids_number: Option<u32>,
    at: usize,
    /// The point its bookmark names: taken as the statement was answered
    /// ([`BoltServer::answered_point`]), not as its last record is pulled.
    /// `None` in a point-in-time transaction, whose streams name none.
    point: Option<u64>,
    /// Fix 111 (instrument): the traced RUN's arrival time, so the PULL
    /// that streams its last record can report the bolt-level wall.
    traced_entry_us: Option<i64>,
    /// When its RUN was answered, on the statement clock: the start of the
    /// `t_last` the SUCCESS that ends it carries (ledger L-2369). `None` with
    /// no clock registered.
    opened_us: Option<u64>,
    /// `EXPLAIN`'s plan or `PROFILE`'s profile, with the statement's `type`
    /// (ledger L-2195): carried by the SUCCESS that ends the stream.
    summary: Option<BTreeMap<String, Value>>,
    /// What its statement changed (ledger L-2371): Neo4j's `stats`, carried
    /// by the SUCCESS that ends the stream, as the statement's own in a
    /// transaction. `None` where nothing ran (EXPLAIN).
    counts: Option<engram_graph::StatementCounts>,
    /// The PULL that ended it encoded its last records into a reply the
    /// adapter writes later ([`BoltServer::set_results_held_until_written`]):
    /// its hold goes to the adapter with that reply, and not before.
    sent: bool,
}

/// A statement's result, taken whole by an in-process session. See
/// [`BoltServer::take_result`].
#[derive(Debug, Clone, PartialEq)]
pub struct TakenResult {
    /// The result's column names, in order.
    pub columns: Vec<String>,
    /// Its rows, each a value per column.
    pub rows: Vec<Vec<Value>>,
    /// The bookmark the stream's last `PULL` would have carried: none in a
    /// point-in-time transaction, which reads the past and names no point,
    /// and none on a session bound to no graph, which has no point of its own
    /// to name.
    pub bookmark: Option<String>,
    /// The imported identity (ledger L-2348) of each node the rows hold, or a
    /// relationship in them ends at, that has one: what an in-process session
    /// encodes as that node's element id in place of `n:<id>`. Empty on a
    /// graph with none.
    pub node_identities: std::collections::BTreeMap<u64, String>,
    /// The number the element ids of the result's own nodes and relationships
    /// name, where it is of a database beside its namespace's home:
    /// `n:<number>:<id>`. Without it an id given back at home would find
    /// another node.
    pub ids_number: Option<u32>,
    /// What the statement changed (ledger L-2371), as a `PULL`'s last
    /// SUCCESS would have said it in `stats`.
    pub counts: engram_graph::StatementCounts,
}

/// The nodes `v` holds, or whose relationships it holds end at, by id: what a
/// taken result's [`TakenResult::node_identities`] is asked of. Another
/// namespace's entities are not this graph's to name.
fn node_ids_in(v: &Value, out: &mut std::collections::BTreeSet<u64>) {
    match v {
        Value::Node { id, .. } => {
            out.insert(*id);
        }
        Value::Rel { src, dst, .. } => {
            out.insert(*src);
            out.insert(*dst);
        }
        Value::List(items) => items.iter().for_each(|x| node_ids_in(x, out)),
        Value::Path(items) => items.iter().for_each(|x| node_ids_in(x, out)),
        Value::Map(m) => m.values().for_each(|x| node_ids_in(x, out)),
        _ => {}
    }
}

/// The imported identities of the nodes `result` holds (ledger L-2348):
/// asked under the statement's own key view as it finishes, since a pull or
/// a take of its rows reads no store. `None` where the rows hold no node, the
/// graph has no identities, or no node they hold has one; rows that hold no
/// node ask the graph nothing.
fn node_identities_of(graph: &Graph, result: &QueryResult) -> Option<crate::results::NodeIdentityMap> {
    let mut ids = std::collections::BTreeSet::new();
    result.rows.iter().flatten().for_each(|v| node_ids_in(v, &mut ids));
    if ids.is_empty() || !graph.has_imported_identities() {
        return None;
    }
    let named: std::collections::BTreeMap<u64, String> = ids
        .into_iter()
        .filter_map(|id| graph.imported_identity(id).ok().flatten().map(|identity| (id, identity)))
        .collect();
    (!named.is_empty()).then(|| std::sync::Arc::new(named))
}

/// What an in-process session takes of a statement's result
/// ([`BoltServer::take_result_or_why`]): its rows, or why they are not there
/// to take (ledger L-2078).
#[derive(Debug, Clone, PartialEq)]
pub enum Taken {
    /// The result, whole.
    Result(TakenResult),
    /// The result ledger's sweep released it: the Neo4j status and message a
    /// `PULL` of it is answered with (the session's credential expired, its
    /// sessions or its client certificate were revoked, or the result was
    /// dropped to relieve the server's memory).
    Released {
        /// The Neo4j status.
        status: &'static str,
        /// The message, for a person.
        message: &'static str,
    },
}

/// The server, one per connection.
/// Resolves a `(realm, namespace)` to the Graph that serves it. The server
/// holds ONE per coordinate over a shared store — federation is a routing
/// choice at HELLO, not a graph per connection. Per-namespace id spaces make
/// these graphs naturally isolated: a node id means nothing outside its own
/// `(realm, namespace)`, so two namespaces never collide.
// `Send + Sync` so one resolver (and the `Arc<Graph>` it hands out) can be shared
// across the server's worker threads — the D2 revision. The Graph is `Send + Sync`
// and its caches are internally latched, so many sessions on many threads share
// ONE graph safely.
///
/// FALLIBLE: a coordinate the server does not serve is refused, never created.
/// The resolver used to build a graph for ANY coordinate a HELLO named — a
/// namespace-creation primitive on an open port (security plan §2.6).
pub type GraphResolver =
    dyn Fn(Realm, Namespace) -> Result<std::sync::Arc<Graph>, ResolveError> + Send + Sync;

/// Resolves a namespace a statement names in `USE NAMESPACE`, for a session
/// of the given realm: the graph it reads — a system corpus in the system
/// realm, the realm's own namespace — or a refusal (security milestone §7).
/// The server decides; a session never names a realm.
pub type SourceResolver =
    dyn Fn(Realm, Namespace) -> Result<std::sync::Arc<Graph>, ResolveError> + Send + Sync;

/// Why a coordinate was not resolved. One client-visible message for every
/// variant: telling a peer WHICH coordinates exist would make the refusal an
/// enumeration oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// The coordinate is not declared on this server.
    NotServed,
    /// The coordinate is declared, but its graph cannot be served safely
    /// now: its encrypted properties could not be installed, and served
    /// without them it would hand every session what its catalogue says to
    /// withhold; or its unique-constraint markers could not be moved under
    /// keyed digests, its key not to be had. The server's log names the
    /// graph and the cause.
    Unavailable,
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the requested graph is not available on this server")
    }
}

impl std::error::Error for ResolveError {}

/// A verified client certificate, as data — defined by `engram-authz`, which
/// authenticates it; the transport verified it and this crate only carries it.
pub use engram_authz::PeerCert;

/// The largest single Bolt message this server will assemble, and the largest
/// unterminated buffer it will hold.
///
/// Bolt bounds a CHUNK at 65535 bytes but places no limit on the total, so this
/// is a policy choice rather than a protocol constant. 64 MiB is far above any
/// legitimate message — the biggest a driver sends is a parameter map, and the
/// biggest this server sends is a RECORD batch it chunks itself — and far below
/// the point where one connection can exhaust a process.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// The largest message, and the largest unterminated buffer, a session that
/// authenticates holds before its LOGON succeeds (remediation plan M6). What
/// is sent before then — HELLO, LOGON, a pre-5.1 HELLO's credentials — is a
/// few hundred bytes from a driver; [`MAX_MESSAGE_BYTES`] let a peer nobody
/// had identified make the server hold, and then decode, 64 MiB.
pub const PREAUTH_MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// The most values one message may decode to before LOGON succeeds (M6):
/// a value can be a byte on the wire and tens of bytes built, so the byte
/// cap alone left a HELLO of one-byte integers about 64 million values.
/// Every item counts — the message itself, each extra's key and value, and
/// each element inside them — and a driver's HELLO or LOGON is a few dozen.
pub const PREAUTH_MAX_VALUES: usize = 4096;

/// A session's read and write scopes below one graph, as the engine is
/// handed them: `None` for either — the whole graph.
type ResolvedScopes = (
    Option<std::sync::Arc<engram_graph::AccessScope>>,
    Option<std::sync::Arc<engram_graph::WriteScope>>,
);

/// The scopes a session resolved from its policy ([`BoltServer::scopes`]):
/// for one compilation of it, by graph.
#[derive(Default)]
struct Scopes {
    /// The compilation they were resolved under (`Auth::compiled`, which
    /// only grows, so no later policy shares it).
    compiled: u64,
    by_graph: BTreeMap<(Realm, Namespace), ResolvedScopes>,
}

/// The most graphs a session keeps resolved scopes for at once: its own and
/// those its statements read through `USE NAMESPACE`. One that reads more
/// starts over, and resolves again what it reads next.
const SCOPES_KEPT: usize = 16;

/// What an authenticating session knows about who it is serving.
#[derive(Default)]
struct Auth {
    /// HELLO's coordinate: a CLAIM, bound only at LOGON.
    requested: (Option<Realm>, Option<Namespace>),
    principal: Option<engram_authz::Principal>,
    policy: Option<engram_authz::SessionPolicy>,
    /// How many times `policy` has been compiled — at LOGON, and again at
    /// each statement boundary that found it out of date. A transaction's
    /// writes checked under this compilation need nothing decided again at
    /// its `COMMIT`.
    compiled: u64,
    /// Audit records the server must see durable before releasing the reply
    /// that follows them, each with the kind of event it is.
    tickets: Vec<crate::session::HeldTicket>,
    /// The client's address, for login throttling.
    peer_addr: Option<String>,
    /// The bookmark generation this session seals under, kept until the
    /// key's stamp moves (a rotation).
    bookmarks: crate::session::HeldGeneration,
    /// The audit sink refused the record the next reply follows: that reply
    /// becomes `AuditUnavailable`, whatever it was going to be.
    audit_refused: bool,
    /// The connection is TLS.
    tls: bool,
    /// The peer is on loopback.
    loopback: bool,
    /// Plaintext from loopback keeps the local privileges — administrative
    /// statements and the bootstrap token without TLS (decision D11).
    loopback_administers: bool,
    /// LOGON bound a graph — false for a session that only administers.
    bound: bool,
    /// The realm the session acts in, from its LOGON to its LOGOFF
    /// (remediation plan H11, M28, M37, M41): the one it bound; for one that
    /// binds none, the principal's realm when it has just one — a tenant's
    /// administrator is its tenant's — and otherwise the system realm. Decided
    /// once, in `finish_logon`, and read by every share the session is held
    /// to: the connection caps, the statement limits, the audit trail's
    /// shares and the engine workers' ([`BoltServer::acts_in`]). Without
    /// authentication, the realm HELLO routed the session to.
    acts_in: Option<Realm>,
    /// A LOGON's credential is verified off this session's thread, by
    /// whoever takes it from [`BoltServer::take_pending_logon`]
    /// (remediation plan H11).
    defer: bool,
    /// The LOGON waiting for its verdict, and what answering it needs.
    pending: Option<PendingAnswer>,
    /// The credential the server takes, to verify elsewhere.
    handoff: Option<crate::session::PendingLogon>,
    /// The verdict delivered and not yet answered.
    verdict: Option<crate::session::LogonVerdict>,
    /// The principal the LOGON being answered claimed, if it claimed one:
    /// what the throttle checked it under, so its success is recorded under
    /// the same key.
    claimed: Option<String>,
    /// The caps a LOGON is held to on the connections its principal and its
    /// realm hold (remediation plan M41), when the server set them.
    connection_caps: Option<std::sync::Arc<engram_authz::ConnectionCaps>>,
    /// This session's place under them, from its LOGON to its end. Kept
    /// across a LOGOFF — the connection is still open — and moved at the
    /// next LOGON to the principal that LOGON proves.
    connection: Option<engram_authz::ConnectionHold>,
    /// A LOGON of this connection has succeeded, whether or not it has
    /// logged off since. What a driver pipelines behind a later LOGON is its
    /// next request, decoded only once that LOGON succeeds, so it is held to
    /// the session's usual cap while the credential is verified, not the
    /// pre-authentication one (remediation plan M6).
    authenticated_before: bool,
    /// Where the results this session's principal has not pulled are held
    /// against it (remediation plan M40), when the server keeps one.
    results: Option<std::sync::Arc<crate::results::ResultLedger>>,
    /// What the running statement's result was charged before its commit:
    /// its hold and the bytes it was sized at, when it was, or why it was
    /// refused one.
    result_hold: Option<Result<(crate::results::ResultHold, Option<usize>), crate::results::ResultRefusal>>,
    /// The adapter writes this session's replies later than `feed` returns
    /// them, so a result pulled to its end stays charged until the adapter
    /// has written it. See [`BoltServer::set_results_held_until_written`].
    results_until_written: bool,
    /// The holds of the records sent in replies the adapter writes later,
    /// since it last took them ([`BoltServer::take_unwritten_results`]).
    unwritten: Vec<crate::results::ResultHold>,
}

/// Every deferred LOGON's ticket, process-wide, so a verdict answers only
/// the LOGON it was for — not an earlier one of the same session, and not
/// another session's.
static LOGON_TICKETS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// What answering a deferred LOGON needs once its verdict is in.
struct PendingAnswer {
    ticket: u64,
    scheme: &'static str,
    /// The SUCCESS metadata so far — HELLO's, for a pre-5.1 client that
    /// authenticates inline.
    meta: BTreeMap<String, Value>,
    /// Tells the credential, when dropped with the session, that nobody is
    /// left to answer.
    _ends: crate::session::SessionEnds,
}

/// The Bolt session, one per connection. Bound to a graph coordinate.
pub struct BoltServer {
    /// The graph this session stands on: the one it is bound to, the default
    /// coordinate's until HELLO or LOGON binds another, or the database its
    /// transaction or its statement named.
    at: Standing,
    /// The way to the databases of the session's namespace
    /// ([`BoltServer::set_databases`]); `None`: there is the home alone.
    databases: Option<std::sync::Arc<dyn DatabaseDoor>>,
    resolver: std::sync::Arc<GraphResolver>,
    /// The client certificate the transport verified, if any: shared with
    /// each result the session holds, so the watchdog can let go of them
    /// once a reloaded revocation list names it.
    peer: Option<std::sync::Arc<PeerCert>>,
    /// What holds a session that does not authenticate to its connection's
    /// client certificate — the revocation lists served now, and the clock
    /// its notAfter is read by: see [`BoltServer::set_certificate_standing`].
    certificate_standing: Option<(crate::session::CertificateRevoked, std::sync::Arc<dyn Fn() -> u64 + Send + Sync>)>,
    /// Which revocation lists the server serves now, by the configuration
    /// they came with: see [`BoltServer::set_revocation_lists_served`].
    revocation_lists_served: Option<crate::session::RevocationListsServed>,
    /// What the lists said of the connection's client certificate, and
    /// which lists said it: `None` until they are asked under
    /// [`BoltServer::set_revocation_lists_served`].
    revocation_asked: std::cell::Cell<Option<(u64, bool)>>,
    /// The trail a session that does not authenticate records the
    /// statements its certificate refused on: see
    /// [`BoltServer::set_certificate_audit`].
    certificate_audit: Option<std::sync::Arc<dyn crate::session::AuditSink>>,
    /// The session's opening — the realm it is filed under, when it happened,
    /// and the record — held until the session's first record of its own
    /// ([`BoltServer::hold_opening`], ledger L-2134).
    held_opening: Option<(Realm, u64, engram_audit::AuditEvent)>,
    /// A message the session answered with its refusal and then closed on,
    /// for the server to count and log as the wire refusal it is: see
    /// [`BoltServer::take_wire_refusal`].
    refused_at_wire: Option<WireError>,
    state: State,
    version: (u8, u8),
    inbox: Vec<u8>,
    /// The chunks of the message being assembled, each taken from the inbox
    /// as it completes, so a message's bytes are copied once (ledger L-2399).
    /// Empty between messages: a message is handled only once it is whole.
    assembling: Vec<u8>,
    streams: BTreeMap<i64, Stream>,
    next_qid: i64,
    in_explicit_tx: bool,
    /// The explicit transaction was opened with `mode: "r"`: every statement
    /// in it is held to reading (remediation plan M4). Cleared wherever the
    /// transaction ends.
    read_only_tx: bool,
    /// See [`MAX_MESSAGE_BYTES`]; overridable per session by the adapter.
    max_message_bytes: usize,
    /// The explicit transaction opened by BEGIN, owned by THIS session and
    /// carried between messages (the worker multiplexes sessions, so it cannot
    /// live in a thread-local across messages). Installed only while a statement
    /// runs. None outside an explicit transaction — then statements autocommit.
    /// Counted against the server's memory between its statements, and rolled
    /// back by its reclaim while idle ([`TxnSlot`]).
    txn: TxnSlot,
    /// The point-in-time view a `BEGIN {engram.asOf}` opened (A6): the
    /// transaction's statements read it, and nothing else, until it ends.
    as_of: Option<std::sync::Arc<Graph>>,
    /// Where the open explicit transaction's snapshot stands in its graph's
    /// commits, and the view of the graph at it once the graph has moved
    /// past it: what its statements read while it has written nothing
    /// (L-1088). Ends with the transaction.
    txn_snapshot: Option<TxnSnapshot>,
    /// The point the open transaction's reads name, for the bookmark of a
    /// `COMMIT` that publishes nothing: its graph's latest commit when its
    /// last statement was answered, or when it began. A point-in-time
    /// transaction's `COMMIT` names none.
    txn_point: u64,
    /// What the open transaction's writes were admitted on, for its `COMMIT`
    /// to decide again. Emptied as a transaction begins.
    txn_writes: TxnWrites,
    /// The `server` string returned in HELLO's SUCCESS metadata.
    server_agent: String,
    /// What this server is serving under, reported in HELLO's SUCCESS
    /// metadata under [`crate::serving::SERVING_KEY`]. `None` puts no key in
    /// the map at all. See [`BoltServer::set_serving_hint`].
    serving_hint: Option<crate::serving::ServingHint>,
    /// This connection's id, supplied by the adapter. See
    /// [`BoltServer::set_connection_id`].
    connection_id: u64,
    /// The connection's place in the statements registry, found at its first
    /// statement and kept: each statement after starts and ends under the
    /// place's own lock alone ([`crate::statements::StatementRegistry::begin_at`]).
    statement_place: Option<std::sync::Arc<crate::statements::StatementHandle>>,
    /// What a listing of the server's transactions says of this session
    /// (`transactions.rs`), once a statement of it has run.
    told: Option<std::sync::Arc<crate::statements::listing::Told>>,
    /// The graphs the session, and the statement it runs, stand on.
    stands: ends::Stands,
    /// The id HELLO reports to the driver, when the adapter supplied one. See
    /// [`BoltServer::set_client_connection_id`].
    client_connection_id: Option<String>,
    /// See [`BoltServer::set_trace_statements`].
    trace_statements: bool,
    /// See [`BoltServer::set_trace_counters`].
    trace_counters: bool,
    /// See [`BoltServer::set_trace_statement_text`].
    trace_statement_text: bool,
    /// See [`BoltServer::set_trace_marker`]. Off unless the operator permits it.
    trace_marker: bool,
    /// See [`BoltServer::set_trace_clock`].
    trace_clock: Option<std::sync::Arc<dyn Fn() -> i64 + Send + Sync>>,
    /// Fix 87 (instrument): how long the running statement's PARSE took, in
    /// microseconds of the trace clock, for the traced header — `None` when
    /// the statement is not traced or no clock answers.
    last_parse_us: std::cell::Cell<Option<i64>>,
    /// Each statement's parse, execute and commit, for the server's
    /// statement times (ledger L-2189).
    timer: StatementTimer,
    /// Fix 111 (instrument): the traced RUN's arrival, its parameter decode
    /// and its engine wall, reported by the PULL that finishes its stream.
    trace_entry_us: std::cell::Cell<Option<i64>>,
    trace_decode_us: std::cell::Cell<Option<i64>>,
    last_engine_us: std::cell::Cell<Option<i64>>,
    /// `EXPLAIN`'s plan or `PROFILE`'s profile for the stream the statement
    /// answered now opens (ledger L-2195), taken by `open_stream`.
    pending_summary: Option<BTreeMap<String, Value>>,
    /// What the statement that just ran changed (ledger L-2371), set by each
    /// run of it, so an autocommit attempt a conflict ran again leaves the
    /// counts of the one that committed; cleared as each RUN begins, and
    /// taken by `open_stream`.
    pending_counts: std::cell::Cell<Option<engram_graph::StatementCounts>>,
    /// The imported identities of the nodes the statement that just ran
    /// answered (ledger L-2348), read under its key view as it ran, for the
    /// stream it opens; taken by `open_stream`.
    pending_identities: std::cell::Cell<Option<crate::results::NodeIdentityMap>>,
    /// The statement being authorized is described, not run (`EXPLAIN`): its
    /// write rights are not kept for its transaction's COMMIT, as it writes
    /// nothing.
    describing: bool,
    /// The procedures the session may call, by the rights the last
    /// `SHOW PROCEDURES` it sent was authorized with: what that lists.
    callable: std::cell::RefCell<Option<callable::Names>>,
    /// What the statement running now decrypted of the graph's encrypted
    /// properties — for `AUDIT READS`, written once the statement is done.
    column_report: std::cell::RefCell<engram_graph::ColumnReport>,
    /// A position the last statement handed back whose generation of the
    /// bookmark key could not be produced: refused as the outage it is, not
    /// as the session's realm's keys ([`PositionKeyUnavailable`]).
    position_key_unavailable: std::cell::Cell<Option<PositionKeyUnavailable>>,
    /// The entity the store has lost that the last statement of a follower's
    /// replay met, its kind and id ([`replay_stands_still`]).
    replay_lost: std::cell::Cell<Option<(&'static str, u64)>>,
    /// The read and write scopes resolved under the policy's current
    /// compilation, for each graph the session read ([`Self::scopes`]).
    scopes: std::cell::RefCell<Scopes>,
    /// A rate-limit refusal's retry time, for the failure about to be sent.
    retry_after_ms: Option<u64>,
    /// What of the statement being answered took effect, while its RUN is
    /// answered: a refusal a driver retries is then answered as one it does
    /// not ([`TookEffect`], ledger L-1947).
    took_effect: Option<TookEffect>,
    /// The batches it had committed when its run ended, while it is answered.
    batches_committed: engram_graph::BatchesCommitted,
    /// The session's last statement text and its digest, for the storm key
    /// ([`BoltServer::storm_key`]): kept for a text of
    /// [`STORM_MEMO_TEXT_BYTES`] or shorter alone.
    storm_digest: Option<(String, [u8; 32])>,
    /// The session's last statement text, shared with the name the server's
    /// memory lines give its statement ([`BoltServer::statement_name`]):
    /// kept for a text of [`STORM_MEMO_TEXT_BYTES`] or shorter alone.
    statement_text: Option<std::sync::Arc<str>>,
    /// The connection is refused by name, whatever it sends
    /// ([`BoltServer::set_refusal`]): the code and message its first message
    /// is answered with, and how long to wait before retrying.
    refusal: Option<(&'static str, String, u64)>,
    /// The namespaces a statement may read besides its own graph, resolved
    /// by the server; `None` — a statement reads its own graph only.
    sources: Option<std::sync::Arc<SourceResolver>>,
    /// What runs a statement on databases for a session that does not log on
    /// ([`BoltServer::set_open_databases`]).
    open_databases: Option<std::sync::Arc<dyn OpenDatabases>>,
    /// The running statement's federation, when it reads another namespace.
    statement_federation: Option<std::sync::Arc<engram_graph::Federation>>,
    /// What the running statement may see of its graph, when that is less
    /// than all of it (security milestone §4.5).
    statement_access: Option<std::sync::Arc<engram_graph::AccessScope>>,
    /// What the running statement may write of its graph, when that is less
    /// than all of it (remediation plan H3).
    statement_write: Option<std::sync::Arc<engram_graph::WriteScope>>,
    /// Whether the version was negotiated through the Manifest v1 exchange —
    /// then HELLO's SUCCESS carries `protocol_version`, which the spec
    /// reserves for exactly that case.
    manifest: bool,
    /// The parsed-statement cache shared with every other session
    /// (`set_statement_cache`); `None` parses every RUN. Not `statements`:
    /// that is the registry the server stops a running statement through.
    statement_cache: Option<std::sync::Arc<engram_cypher::StatementCache>>,
    /// The statement-wide type check's report mode (`set_type_check`, ledger
    /// L-2366); `None` checks nothing.
    type_check: Option<std::sync::Arc<crate::type_check::TypeCheck>>,
    /// This connection's own verdicts of the type check: no other connection
    /// reads them, and a LOGON as another principal lets them go.
    verdicts: crate::type_check::Verdicts,
    /// Whether a statement that grows the resident set names itself in the
    /// log (`set_growth_report`).
    growth_report: bool,
    /// Whether that is decided by reading the resident set around EVERY
    /// statement (`set_growth_exact`), instead of only after one that ran
    /// long enough to have grown it.
    growth_exact: bool,
    /// The authenticating session's context — `None` is the unauthenticated
    /// embedding, which binds at HELLO as it always did.
    security: Option<std::sync::Arc<crate::session::SessionSecurity>>,
    /// The positions this session's statements hand out, sealed under the
    /// security's bookmark key: made with it, and lent to each statement
    /// ([`SealedPositions`]).
    sealed_positions: Option<std::sync::Arc<SealedPositions>>,
    /// What an authenticating session knows about its principal.
    auth: Auth,
    /// Where this session registers the statements it runs, so the server's
    /// watchdog and the connection's reader can stop one (remediation plan
    /// H11). `None` — nothing outside the session can stop its statements.
    statements: Option<std::sync::Arc<crate::statements::StatementRegistry>>,
    /// The open transaction's deadline, when its client gave it a
    /// `tx_timeout`. Cleared wherever the transaction ends.
    tx_deadline: Option<crate::statements::Deadline>,
    /// The RESETs this session has handled, for the registry to tell a
    /// statement its client reset before it began from one it did not.
    resets_handled: u64,
    /// See [`BoltServer::set_place_at_logon`].
    place_at_logon: bool,
    /// The realm the last LOGON answered has the session act in, until the
    /// server takes it ([`BoltServer::take_logged_on`]).
    logged_on: Option<Realm>,
}

/// The Bolt versions this server offers, in the ORDER it prefers them, as
/// manifest entries `(major, minor, range)` — `range` minors below `minor`
/// are covered too. 6.0 first: its wire deltas over 5.8 are the FAILURE
/// message's stability contract and two new structures (`Vector`,
/// `UnsupportedType`), both handled; Node and Relationship keep their 5.0
/// shape (integer id beside `element_id`) — the spec did not retire the
/// integer id in 6.0, whatever the plan's scoping guessed. 5.0 is the
/// floor: `element_id` arrived there and every structure this server
/// emits carries it.
const OFFERED: [(u8, u8, u8); 2] = [(6, 0, 0), (5, 8, 8)];

/// Whether `(major, minor)` is inside [`OFFERED`].
fn offered(major: u8, minor: u8) -> bool {
    OFFERED.iter().any(|&(maj, min, range)| {
        maj == major && minor <= min && minor >= min.saturating_sub(range)
    })
}

/// The Manifest v1 request: `00 00 01 FF` — major `FF`, minor 1.
const MANIFEST_V1: [u8; 4] = [0x00, 0x00, 0x01, 0xFF];

/// Encode a Bolt handshake varint: 7 bits per byte, least significant
/// first, high bit = continuation.
fn push_varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let b = (n & 0x7F) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// Decode a handshake varint from the front of `bytes`: `Some((value,
/// consumed))`, or `None` while the continuation bits say more is coming.
fn read_varint(bytes: &[u8]) -> Result<Option<(u64, usize)>, WireError> {
    let mut value: u64 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if i >= 10 {
            return Err(WireError::Handshake(
                "handshake varint longer than 10 bytes".into(),
            ));
        }
        value |= u64::from(b & 0x7F) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(Some((value, i + 1)));
        }
    }
    Ok(None)
}

/// The GQLSTATUS a `Neo.*` code maps to, with its description and
/// classification — the 5.7 FAILURE fields. By the code's family, not
/// exhaustive: a syntax error is `42001` (GQL's "invalid syntax"); every
/// other failure is `50N42`, the general "unexpected error" status Neo4j
/// itself reports for a failure it has not classified more finely; the
/// classification comes from the code's second segment (`ClientError` /
/// `DatabaseError` / `TransientError`). A driver keys retry behaviour on
/// the classification and shows the status — neither is wrong here, and a
/// finer map is a table to fill as codes are met, not a design.
fn gql_of(code: &str) -> (&'static str, &'static str, &'static str) {
    let class = match code.split('.').nth(1) {
        Some("TransientError") => "TRANSIENT_ERROR",
        Some("DatabaseError") => "DATABASE_ERROR",
        _ => "CLIENT_ERROR",
    };
    if code.ends_with(".SyntaxError") {
        (
            "42001",
            "error: syntax error or access rule violation - invalid syntax",
            class,
        )
    } else {
        (
            "50N42",
            "error: general processing exception - unexpected error",
            class,
        )
    }
}

/// What of a statement took effect before it was refused (ledger L-1947).
///
/// A refusal a driver's managed transaction runs again — a `TransientError`
/// ([`a_driver_retries`]) — is the truth only for a statement that took no
/// effect: told so once its writes had taken effect, the driver ran it again
/// and wrote them twice. So such a refusal is answered with
/// [`TOOK_EFFECT_CODE`], which no driver retries, saying what took effect
/// ([`BoltServer::fail`]). A statement refused before it wrote anything, as
/// the memory ceiling refuses one at its start, is still one to run again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TookEffect {
    /// Serialisable autocommit is off, as `--bulk-ingest` sets it: each write
    /// was published as the statement ran.
    Published,
    /// The statement's serialisable autocommit committed it: an audited
    /// read's record, and a file export's, are taken once it has.
    Committed,
    /// Batches of its `CALL { .. } IN TRANSACTIONS` committed, and then it was
    /// refused: they stand. `alone` where nothing it wrote after them does; a
    /// failure of the store does not say what became of the last commit.
    InBatches {
        /// Whether they alone stand.
        alone: bool,
    },
    /// An administrative statement its executor carried out: its result is
    /// charged once it has.
    CarriedOut,
    /// A schema statement made its change, and it still stands: it writes as
    /// it runs, outside any transaction, whatever serialisable autocommit
    /// says — a constraint's declaration commits before its backfill reads
    /// the population (ledger L-1950). One whose failed build dropped what it
    /// declared took no effect, and is not this.
    Declared,
}

impl TookEffect {
    /// `done`, the batches a statement committed, as it is told of them.
    fn batches(done: engram_graph::BatchesCommitted) -> String {
        let some = |n: u64, one: &str, more: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {more}") };
        format!(
            "{} of its CALL {{ ... }} IN TRANSACTIONS, of {}",
            some(done.batches, "batch", "batches"),
            some(done.rows, "row", "rows")
        )
    }

    /// What is said of all it wrote after its batches.
    fn after_them(alone: bool) -> &'static str {
        if alone { ", and nothing it wrote after them does" } else { "" }
    }

    /// What stands of a statement that failed once it had taken effect so,
    /// `done` the batches it had committed; `None` where its commit is not known
    /// to have published anything of its own.
    fn stands(self, done: engram_graph::BatchesCommitted) -> Option<String> {
        match self {
            TookEffect::Committed if done.batches == 0 => None,
            TookEffect::Committed => {
                Some("What it wrote was committed and stands: run again as it is, it writes it again.".into())
            }
            TookEffect::InBatches { alone } => Some(format!(
                "What {}, had committed by then stands{}: run again as it is, it writes them again.",
                Self::batches(done),
                Self::after_them(alone)
            )),
            TookEffect::Published => Some(
                "What it had written by then stands, published as it ran, since serialisable autocommit is off: run \
                 again as it is, it writes it again."
                    .into(),
            ),
            TookEffect::CarriedOut | TookEffect::Declared => {
                Some("What it had done by then stands: run again as it is, it finds it done.".into())
            }
        }
    }

    /// The refusal of a statement that took effect so, `done` the batches it
    /// had committed and `message` saying why it was refused: what took
    /// effect, and that running it again does it
    /// again. `message` is the transient refusal's, whose advice to retry is
    /// left out ([`without_retry_advice`]): it would tell the client to run
    /// again what the rest says is not one to run again.
    fn refusal(self, message: &str, done: engram_graph::BatchesCommitted) -> String {
        let message = without_retry_advice(message);
        let batches;
        let (what, again) = match self {
            TookEffect::InBatches { alone } => {
                batches = format!(
                    "what {}, had committed before it was refused stands{}",
                    Self::batches(done),
                    Self::after_them(alone)
                );
                (batches.as_str(), "it writes them again")
            }
            TookEffect::Published => (
                "what it wrote before it was refused was published as it ran: serialisable autocommit is off, as \
                 --bulk-ingest sets it, so no transaction held its writes back",
                "it writes them again",
            ),
            TookEffect::Committed => ("its writes were committed before it was refused", "it writes them again"),
            TookEffect::CarriedOut => (
                "the administrative statement was carried out before its result was refused",
                "it is carried out again",
            ),
            TookEffect::Declared => (
                "its schema change was made before it was refused: a schema statement writes as it runs, outside \
                 any transaction",
                "it finds the change already made",
            ),
        };
        format!(
            "the statement was refused once it had taken effect: {message}. And {what}, so it is not one to run \
             again as it stands: run again, {again}"
        )
    }
}

/// `message`, a refusal a driver retries, without its advice to run the
/// statement again: each clause that a separator opens with "retry", or with
/// "run the query again", goes, to the end of its sentence — "; retry",
/// ", then retry", "; retry after 250 ms", " — retry", ": run the query
/// again". What such a clause offers instead is kept: "retry, or quote the
/// reference to the operator" leaves "quote the reference to the operator".
/// Why the statement was refused is kept whole.
fn without_retry_advice(message: &str) -> String {
    // The advice, as the refusals word it.
    const ADVICE: [&str; 2] = ["retry", "run the query again"];
    // What opens a clause of its own.
    const OPENS: [&str; 5] = [", then ", ", or ", "; ", ": ", " \u{2014} "];
    const INSTEAD: &str = ", or ";
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some((at, advice)) = ADVICE.iter().filter_map(|a| rest.find(a).map(|at| (at, *a))).min() {
        let head = &rest[..at];
        let Some(opens) = OPENS.iter().find(|o| head.ends_with(*o)) else {
            // Not a clause of its own: words of the reason, kept.
            out.push_str(&rest[..at + advice.len()]);
            rest = &rest[at + advice.len()..];
            continue;
        };
        out.push_str(&head[..head.len() - opens.len()]);
        let clause = &rest[at..];
        let end = clause.find(". ").unwrap_or(clause.len());
        if let Some(or) = clause[..end].find(INSTEAD) {
            out.push_str("; ");
            out.push_str(&clause[or + INSTEAD.len()..end]);
        }
        rest = &clause[end..];
    }
    out.push_str(rest);
    out
}

/// The code a statement that ended in a panic is answered with (ledger
/// L-2268): a database error, which no driver's managed transaction runs
/// again (only a transient error is). The statement may have panicked by what it
/// read, and would again; or after its write was published, and a second run
/// would apply it twice.
pub const PANIC_CODE: &str = "Neo.DatabaseError.General.UnknownError";

/// What a statement that ended in a panic is told. It names nothing of the
/// panic: its text is on the server's standard error, where the operator
/// reads it, and is the client's to see no more than a stack is.
pub const PANIC_MESSAGE: &str = "the statement ended in an internal error and its session is closed; whether a write \
                                 it made took effect is not known, so check before running it again (the server \
                                 counts this as engram_server_connection_panics_total and reports the cause on its \
                                 standard error)";

/// Every status code the server sends in a FAILURE, sorted: the closed set
/// of labels `engram_bolt_failures_by_code_total` counts FAILUREs by, with
/// `other` for a code it does not hold. The codes [`statement_failure_code`]
/// answers with, and every code a sender of the server's names in its source,
/// are each listed, which this crate's tests hold to.
pub const FAILURE_CODES: &[&str] = &[
    "Engram.ClientError.Follower.AlreadyApplied",
    "Neo.ClientError.Database.DatabaseLimitReached",
    "Neo.ClientError.Database.DatabaseNotFound",
    "Neo.ClientError.Database.ExistingDatabaseFound",
    "Neo.ClientError.General.WriteOnReadOnlyAccessDatabase",
    "Neo.ClientError.Procedure.ProcedureCallFailed",
    "Neo.ClientError.Procedure.ProcedureNotFound",
    "Neo.ClientError.Procedure.ProcedureTimedOut",
    "Neo.ClientError.Request.Invalid",
    "Neo.ClientError.Schema.ConstraintAlreadyExists",
    "Neo.ClientError.Schema.ConstraintCreationFailed",
    "Neo.ClientError.Schema.ConstraintValidationFailed",
    "Neo.ClientError.Schema.ConstraintWithNameAlreadyExists",
    "Neo.ClientError.Schema.EquivalentSchemaRuleAlreadyExists",
    "Neo.ClientError.Schema.IndexAlreadyExists",
    "Neo.ClientError.Schema.IndexNotFound",
    "Neo.ClientError.Schema.IndexWithNameAlreadyExists",
    "Neo.ClientError.Security.AuthenticationRateLimit",
    "Neo.ClientError.Security.Forbidden",
    "Neo.ClientError.Security.TokenExpired",
    "Neo.ClientError.Security.Unauthorized",
    "Neo.ClientError.Statement.AccessMode",
    "Neo.ClientError.Statement.ArgumentError",
    "Neo.ClientError.Statement.ArithmeticError",
    "Neo.ClientError.Statement.EntityNotFound",
    "Neo.ClientError.Statement.ExecutionFailed",
    "Neo.ClientError.Statement.InvalidUsage",
    "Neo.ClientError.Statement.NotSupported",
    "Neo.ClientError.Statement.ParameterMissing",
    "Neo.ClientError.Statement.SemanticError",
    "Neo.ClientError.Statement.SyntaxError",
    "Neo.ClientError.Statement.TypeError",
    "Neo.ClientError.Transaction.ForbiddenDueToTransactionType",
    "Neo.ClientError.Transaction.InvalidBookmark",
    "Neo.ClientError.Transaction.Terminated",
    "Neo.ClientError.Transaction.TransactionCommitFailed",
    "Neo.ClientError.Transaction.TransactionStartFailed",
    "Neo.ClientError.Transaction.TransactionTimedOut",
    "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration",
    "Neo.DatabaseError.General.UnknownError",
    "Neo.DatabaseError.Schema.ConstraintCreationFailed",
    "Neo.DatabaseError.Schema.ConstraintDropFailed",
    "Neo.DatabaseError.Schema.IndexDropFailed",
    "Neo.DatabaseError.Statement.ExecutionFailed",
    "Neo.DatabaseError.Transaction.TransactionCommitFailed",
    "Neo.DatabaseError.Transaction.TransactionStartFailed",
    "Neo.TransientError.General.AuditUnavailable",
    "Neo.TransientError.General.ConnectionLimitExceeded",
    "Neo.TransientError.General.DatabaseUnavailable",
    "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
    "Neo.TransientError.General.ProviderUnavailable",
    "Neo.TransientError.General.RateLimitExceeded",
    "Neo.TransientError.Request.NoThreadsAvailable",
    "Neo.TransientError.Security.AuthProviderFailed",
    "Neo.TransientError.Transaction.MaximumTransactionLimitReached",
    "Neo.TransientError.Transaction.Outdated",
    "Neo.TransientError.Transaction.Terminated",
];

/// The slot of `code` in [`FAILURE_CODES`]: its index there, or
/// `FAILURE_CODES.len()`, the slot of every code the table does not hold
/// (`other`).
pub fn failure_code_slot(code: &str) -> usize {
    FAILURE_CODES.binary_search(&code).unwrap_or(FAILURE_CODES.len())
}

/// A FAILURE's map for a connection that negotiated `version`: `code` and
/// `message` on every version, and from 5.7 the GQL status fields beside
/// them.
fn failure_meta(version: (u8, u8), code: &str, message: &str, retry_after_ms: Option<u64>) -> BTreeMap<String, Value> {
    let mut meta = BTreeMap::new();
    meta.insert("message".to_string(), Value::Str(message.to_string()));
    if let Some(ms) = retry_after_ms {
        meta.insert("retry_after_ms".to_string(), Value::Int(i64::try_from(ms).unwrap_or(i64::MAX)));
    }
    if version >= (5, 7) {
        // 5.7 renamed `code` to `neo4j_code` and added the GQL status
        // fields. `code` is sent beside it: a 5.7+ driver reads
        // `neo4j_code`, an older one reading `code` loses nothing, and a
        // key a driver ignores costs a dozen bytes.
        let (status, description, class) = gql_of(code);
        meta.insert("neo4j_code".to_string(), Value::Str(code.to_string()));
        meta.insert("gql_status".to_string(), Value::Str(status.to_string()));
        meta.insert(
            "description".to_string(),
            Value::Str(description.to_string()),
        );
        let mut record = BTreeMap::new();
        record.insert("OPERATION".to_string(), Value::Str(String::new()));
        record.insert("OPERATION_CODE".to_string(), Value::Str("0".to_string()));
        record.insert("CURRENT_SCHEMA".to_string(), Value::Str("/".to_string()));
        record.insert("_classification".to_string(), Value::Str(class.to_string()));
        meta.insert("diagnostic_record".to_string(), Value::Map(record));
    }
    meta.insert("code".to_string(), Value::Str(code.to_string()));
    meta
}

/// The code a statement refused once it took effect is answered with, in
/// place of one a driver retries ([`TookEffect`]): what a refusal of the
/// statement itself is answered with, which no driver runs again.
const TOOK_EFFECT_CODE: &str = "Neo.ClientError.Statement.ExecutionFailed";

/// Whether a driver's managed transaction runs a statement answered `code`
/// again: a `TransientError`, but for the statement a closing database
/// cancelled, which the drivers do not retry: all take it for a client's
/// error but .NET's, which does so only below Bolt 5. The server decides with it
/// which refusals may be answered as ones to run again, and
/// [`Client::execute_write`](crate::client::Client::execute_write) runs its
/// work again by it, as a driver's managed transaction does.
pub fn a_driver_retries(code: &str) -> bool {
    code.starts_with("Neo.TransientError.") && code != "Neo.TransientError.Transaction.Terminated"
}

/// The FAILURE code for an explicit transaction's COMMIT, and a phrase saying
/// what the client should do.
///
/// The code's second segment is what a driver's managed transaction reads to
/// decide whether to retry, so it has to tell the three outcomes apart:
///
/// * an optimistic conflict published NOTHING, and running the same work in a
///   fresh transaction is exactly the remedy. It is a `TransientError`, which
///   every driver's `execute_write`/`executeWrite` retries. It used to be a
///   `ClientError`, which no driver retries, so every conflict reached the
///   application as a failure;
/// * a store failure (I/O, a refused append) is the database's problem, not
///   the client's, and is a `DatabaseError`;
/// * a constraint the commit would break is Neo4j's
///   `Neo.ClientError.Schema.ConstraintValidationFailed`, as on RUN;
/// * anything else is a misuse of the transaction and stays a `ClientError`.
pub(crate) fn commit_failure(e: &engram_graph::GraphError) -> (&'static str, &'static str) {
    match e {
        engram_graph::GraphError::TxnConflict => (
            "Neo.TransientError.Transaction.Outdated",
            "the transaction lost a race with a concurrent commit and nothing was \
             published; retry it in a new transaction",
        ),
        engram_graph::GraphError::ConstraintViolation(_) => (
            "Neo.ClientError.Schema.ConstraintValidationFailed",
            "the transaction would break a constraint and nothing was published",
        ),
        engram_graph::GraphError::Cancelled => (
            "Neo.ClientError.Transaction.Terminated",
            "the commit was stopped and nothing was published",
        ),
        // Its records may be in the log, where a start finds them.
        engram_graph::GraphError::Store(engram_store::StoreError::Durability(_)) => (
            "Neo.DatabaseError.Transaction.TransactionCommitFailed",
            "the store could not make the transaction durable",
        ),
        engram_graph::GraphError::Store(_) => (
            "Neo.DatabaseError.Transaction.TransactionCommitFailed",
            "the store could not publish the transaction; nothing was published",
        ),
        _ => (
            "Neo.ClientError.Transaction.TransactionCommitFailed",
            "the transaction could not be committed",
        ),
    }
}

/// The FAILURE code for the COMMIT of an explicit transaction that ran
/// schema statements (ledger L-2370), and its phrase: [`commit_failure`]'s,
/// but a constraint that could not be built over the data is Neo4j's
/// `Neo.DatabaseError.Schema.ConstraintCreationFailed`, as Neo4j 5.26.27
/// answers one in a transaction, and a schema statement its COMMIT found it
/// could not apply says so. A create the COMMIT decided again and refused,
/// its rule, an equivalent one or its name made by another transaction
/// meanwhile, carries the Neo4j Schema code its RUN would have (ledger
/// L-2376). Either way nothing of the transaction stands.
pub(crate) fn schema_commit_failure(e: &engram_graph::GraphError) -> (&'static str, &'static str) {
    match e {
        engram_graph::GraphError::ConstraintViolation(_) => (
            "Neo.DatabaseError.Schema.ConstraintCreationFailed",
            "a constraint the transaction created could not be built over the graph's data, and nothing of the \
             transaction was published",
        ),
        engram_graph::GraphError::SchemaRefused(r)
            if matches!(
                r.code,
                engram_graph::SchemaRefusalCode::IndexDropFailed | engram_graph::SchemaRefusalCode::ConstraintDropFailed
            ) =>
        {
            (
                r.code.status(),
                "a schema statement of the transaction drops an index or a constraint that is not there, and nothing \
                 of the transaction was published",
            )
        }
        engram_graph::GraphError::SchemaRefused(r) => (
            r.code.status(),
            "a schema statement of the transaction found its rule, an equivalent one or its name made by another \
             transaction at its commit, and nothing of the transaction was published",
        ),
        engram_graph::GraphError::SchemaConflict(_) => (
            "Neo.ClientError.Transaction.TransactionCommitFailed",
            "a schema statement of the transaction could not be applied at its commit, and nothing of the \
             transaction was published",
        ),
        e => commit_failure(e),
    }
}

/// What a follower's replay is told of an entity the store has lost, `what` and
/// its internal id, as it stands still there (ledger L-2704): its code is the
/// conflict's, which its follower runs again, and the conflict's own words say no
/// more than of a race it will win. Counted, and said in the server's log at once
/// and then at most once a minute, by the replay's `seq` and the id, never by a
/// client's text.
fn replay_stands_still(what: &str, id: u64, seq: Option<u64>) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAID_AT: AtomicU64 = AtomicU64::new(0);
    let n = crate::counters::FOLLOWER_REPLAYS_ON_A_LOST_ENTITY.fetch_add(1, Ordering::Relaxed) + 1;
    let of = seq.map_or_else(String::new, |s| format!(" of seq {s}"));
    let told = format!(
        "the replay{of} stands still on a lost {what} {id}: the graph names it and the store holds no record of it, \
         and no run of the replay will find it; the graph must be repaired"
    );
    let due = match wall_ms() {
        Some(now) => {
            let said = SAID_AT.load(Ordering::Relaxed);
            (said == 0 || now.saturating_sub(said) >= 60_000)
                && SAID_AT.compare_exchange(said, now.max(1), Ordering::Relaxed, Ordering::Relaxed).is_ok()
        }
        None => n.is_power_of_two(),
    };
    if due {
        engram_observe::log_warn!("[engram-bolt] a follower stands still: {told} ({n} such answer(s) in this process)");
    }
    told
}

/// The Neo4j status code a statement's error is answered with: the FAILURE's
/// `code` for a `RunError` the handler does not answer before asking — a key
/// outage, a stop with its reason, the memory ceiling with the time to retry
/// after, a read outside the session's key view and a refusal once the
/// statement's writes were published are answered there. `parsed` is the
/// statement: a constraint violation is a schema statement's constraint that
/// could not be created, or a write a constraint refused.
///
/// What a client is sent can differ still: a denial the audit trail could not
/// record, and a statement whose writes took effect refused with a code a
/// driver retries, are answered with codes of their own. Public so that what
/// a statement run without the wire would be sent is read from the one place
/// that decides it.
pub fn statement_failure_code(e: &RunError, parsed: &engram_cypher::Stmt) -> &'static str {
    match e {
        // A lost race the statement could not outlast — the
        // autocommit re-runs exhausted, or a conflict inside an
        // explicit transaction. Nothing was published, so running
        // it again is the remedy, and the class drivers retry says
        // so (the remediation plan's A1, on the RUN path).
        RunError::Graph(engram_graph::GraphError::TxnConflict) => {
            sometimes!("bolt.a statement's conflict was reported as retryable", true);
            "Neo.TransientError.Transaction.Outdated"
        }
        // Every view its graph keeps for its transactions'
        // snapshots is held: nothing was read, and the
        // transaction run again once one of theirs ends reads.
        RunError::Graph(engram_graph::GraphError::SnapshotViewsHeld(_)) => {
            "Neo.TransientError.Transaction.MaximumTransactionLimitReached"
        }
        // A change-feed read a history purge rewrote the log
        // under at every attempt: the state it read moved under
        // it, and run again it is answered — Neo4j's class for
        // a read invalidated by updates applied meanwhile. Never
        // a key outage: no key was asked for (ledger L-1555).
        RunError::Graph(engram_graph::GraphError::LogRewritten) => "Neo.TransientError.Transaction.Outdated",
        // A change-feed read a change of the graph's encrypted
        // properties landed in at every attempt: which of its
        // changes the session sees moved under it, and run again
        // once they stand still it is answered (ledger L-1803).
        // No key was asked for either.
        RunError::Graph(engram_graph::GraphError::ColumnsChanged) => "Neo.TransientError.Transaction.Outdated",
        // A batch's conflict it was not given the wait to try again
        // after: a conflict all the same.
        RunError::Graph(engram_graph::GraphError::TooManyWait) => "Neo.TransientError.Transaction.Outdated",
        // Neo4j's code for a statement whose kind its explicit
        // transaction's type forbids (ledger L-2370): a schema
        // statement and one that may write never share one.
        RunError::Graph(engram_graph::GraphError::TransactionType(_)) => {
            "Neo.ClientError.Transaction.ForbiddenDueToTransactionType"
        }
        // A CREATE CONSTRAINT or CREATE INDEX whose rule, an
        // equivalent one or its name already stands: Neo4j's own
        // Schema code, at the RUN, in autocommit and in an explicit
        // transaction alike (ledger L-2376).
        RunError::Graph(engram_graph::GraphError::SchemaRefused(r)) => r.code.status(),
        // Neo4j's codes: a write a constraint refused, and a
        // constraint that could not be created over the data.
        RunError::Graph(engram_graph::GraphError::ConstraintViolation(_)) => {
            if matches!(parsed, engram_cypher::Stmt::Schema(_)) {
                "Neo.ClientError.Schema.ConstraintCreationFailed"
            } else {
                "Neo.ClientError.Schema.ConstraintValidationFailed"
            }
        }
        // A provider that could not answer now — its circuit
        // open, a timeout, its rate reached. Retryable, and the
        // application's fallback is lexical search (D6).
        RunError::Eval(engram_cypher::EvalError::Unavailable { .. }) => {
            sometimes!("bolt.an unavailable provider was reported as retryable", true);
            "Neo.TransientError.General.ProviderUnavailable"
        }
        RunError::Unsupported(_) => "Neo.ClientError.Statement.NotSupported",
        RunError::NoProcedure(_) => "Neo.ClientError.Procedure.ProcedureNotFound",
        // Neo4j's front end reports it, as a statement it cannot read.
        RunError::NoFunction(_) => "Neo.ClientError.Statement.SyntaxError",
        RunError::Semantic(_) => "Neo.ClientError.Statement.SemanticError",
        RunError::Forbidden(_) => "Neo.ClientError.Security.Forbidden",
        RunError::Eval(e) => codes::of_eval(e),
        RunError::Graph(e) => codes::of_graph(e),
        // The saturation marker is stage-internal control flow;
        // one leaking here is an engine bug, reported as such.
        RunError::Saturated => "Neo.DatabaseError.Statement.ExecutionFailed",
        // The handler answers these two first, and a kind stopped too often:
        // a stop with why it was stopped, and the others with the time to
        // retry after.
        RunError::Cancelled => "Neo.ClientError.Transaction.Terminated",
        RunError::MemoryPressure { .. } => "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
        // Refused past its share of what the server allows
        // statements while it is short of memory, or stopped to
        // relieve it, before anything it wrote took effect
        // (ledger L-2056): transient, a driver runs it again.
        RunError::StatementMemory { .. } | RunError::StoppedForMemory { .. } => {
            sometimes!("bolt.a statement refused or stopped for memory was answered as retryable", true);
            "Neo.TransientError.General.MemoryPoolOutOfMemoryError"
        }
        // Its kind was stopped three times in a minute, and is refused for a
        // while: the server's want of memory and not the statement's fault, so
        // a driver runs it again. The handler answers it first, with a wait
        // that outlasts the refusal.
        RunError::StoppedTooOften => "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
        // Neo4j's codes for a hint it refuses (ledger L-2124): a
        // label its variable does not carry, or no such index.
        RunError::HintRefused(h) if !h.on_pattern => "Neo.ClientError.Statement.SyntaxError",
        RunError::HintRefused(_) => "Neo.ClientError.Schema.IndexNotFound",
    }
}

#[cfg(test)]
mod statement_failure_code_tests {
    use super::*;
    use engram_cypher::{EvalError, IndexHint, IndexHintKind};
    use engram_graph::{GraphError, SchemaRefusal, SchemaRefusalCode};

    /// A hint on `L(k)`, its label given to its variable by its MATCH or not.
    fn hint(on_pattern: bool) -> IndexHint {
        IndexHint {
            kind: IndexHintKind::Any,
            var: "n".into(),
            label: "L".into(),
            props: vec!["k".into()],
            on_pattern,
            on_relationships: false,
            namespace: None,
        }
    }

    fn refused(code: SchemaRefusalCode) -> RunError {
        RunError::Graph(GraphError::SchemaRefused(SchemaRefusal { code, message: "refused".into() }))
    }

    /// Every `RunError` there is, each answered by one arm: a variant added
    /// to the enum does not compile here until it is given a case below.
    fn every_variant_has_a_case(e: &RunError) {
        match e {
            RunError::Eval(_)
            | RunError::Graph(_)
            | RunError::Unsupported(_)
            | RunError::NoProcedure(_)
            | RunError::NoFunction(_)
            | RunError::Semantic(_)
            | RunError::Forbidden(_)
            | RunError::Cancelled
            | RunError::MemoryPressure { .. }
            | RunError::StatementMemory { .. }
            | RunError::StoppedForMemory { .. }
            | RunError::StoppedTooOften
            | RunError::HintRefused(_)
            | RunError::Saturated => {}
        }
    }

    /// A write's statement and a schema statement, which a constraint
    /// violation is told apart by.
    fn statements() -> (engram_cypher::Stmt, engram_cypher::Stmt) {
        let write = parse_any("CREATE (:L {k: 1})").expect("parses");
        let schema = parse_any("CREATE CONSTRAINT c FOR (n:L) REQUIRE n.k IS UNIQUE").expect("parses");
        assert!(matches!(schema, engram_cypher::Stmt::Schema(_)), "the schema statement is one");
        assert!(!matches!(write, engram_cypher::Stmt::Schema(_)), "the write is not");
        (write, schema)
    }

    /// A `RunError` the match answers, the statement it is answered for,
    /// and the code it is answered with.
    type Case<'s> = (RunError, &'s engram_cypher::Stmt, &'static str);

    /// Every arm of the match, each `RunError` it answers constructed.
    fn cases<'s>(write: &'s engram_cypher::Stmt, schema: &'s engram_cypher::Stmt) -> Vec<Case<'s>> {
        vec![
            (RunError::Graph(GraphError::TxnConflict), write, "Neo.TransientError.Transaction.Outdated"),
            (
                RunError::Graph(GraphError::SnapshotViewsHeld(16)),
                write,
                "Neo.TransientError.Transaction.MaximumTransactionLimitReached",
            ),
            (RunError::Graph(GraphError::LogRewritten), write, "Neo.TransientError.Transaction.Outdated"),
            // Not known to stand or not: no driver runs it again.
            (
                RunError::Graph(GraphError::Store(engram_store::StoreError::Durability("x".into()))),
                write,
                "Neo.ClientError.Statement.ExecutionFailed",
            ),
            (RunError::Graph(GraphError::TooManyWait), write, "Neo.TransientError.Transaction.Outdated"),
            (RunError::Graph(GraphError::ColumnsChanged), write, "Neo.TransientError.Transaction.Outdated"),
            (
                RunError::Graph(GraphError::TransactionType("a schema statement after a write")),
                schema,
                "Neo.ClientError.Transaction.ForbiddenDueToTransactionType",
            ),
            (
                refused(SchemaRefusalCode::EquivalentSchemaRuleAlreadyExists),
                schema,
                "Neo.ClientError.Schema.EquivalentSchemaRuleAlreadyExists",
            ),
            (
                refused(SchemaRefusalCode::ConstraintAlreadyExists),
                schema,
                "Neo.ClientError.Schema.ConstraintAlreadyExists",
            ),
            (refused(SchemaRefusalCode::IndexAlreadyExists), schema, "Neo.ClientError.Schema.IndexAlreadyExists"),
            (
                refused(SchemaRefusalCode::ConstraintWithNameAlreadyExists),
                schema,
                "Neo.ClientError.Schema.ConstraintWithNameAlreadyExists",
            ),
            (
                refused(SchemaRefusalCode::IndexWithNameAlreadyExists),
                schema,
                "Neo.ClientError.Schema.IndexWithNameAlreadyExists",
            ),
            (
                RunError::Graph(GraphError::ConstraintViolation("two nodes hold k = 1".into())),
                schema,
                "Neo.ClientError.Schema.ConstraintCreationFailed",
            ),
            (
                RunError::Graph(GraphError::ConstraintViolation("a node holds k = 1".into())),
                write,
                "Neo.ClientError.Schema.ConstraintValidationFailed",
            ),
            (
                RunError::Eval(EvalError::Unavailable { name: "ai.text.embed".into(), detail: "down".into() }),
                write,
                "Neo.TransientError.General.ProviderUnavailable",
            ),
            (RunError::Unsupported("a point index".into()), schema, "Neo.ClientError.Statement.NotSupported"),
            (RunError::Semantic("a null in a MERGE".into()), write, "Neo.ClientError.Statement.SemanticError"),
            (RunError::Forbidden("a denied property".into()), write, "Neo.ClientError.Security.Forbidden"),
            (RunError::Eval(EvalError::DivisionByZero), write, "Neo.ClientError.Statement.ArithmeticError"),
            (RunError::Eval(EvalError::Overflow("+")), write, "Neo.ClientError.Statement.ArithmeticError"),
            (RunError::Eval(EvalError::UnknownVar("n".into())), write, "Neo.ClientError.Statement.ArgumentError"),
            (
                RunError::Eval(EvalError::Function { name: "apoc.text.join".into(), detail: "no list".into() }),
                write,
                "Neo.ClientError.Procedure.ProcedureCallFailed",
            ),
            (
                RunError::Eval(EvalError::Type { what: "+".into(), got: "boolean".into() }),
                write,
                "Neo.ClientError.Statement.TypeError",
            ),
            (RunError::Eval(EvalError::DeletedEntity), write, "Neo.ClientError.Statement.EntityNotFound"),
            (
                RunError::Eval(EvalError::UnknownFunction("f".into())),
                write,
                "Neo.ClientError.Statement.SyntaxError",
            ),
            (
                RunError::Eval(EvalError::Regex { pattern: "[".into(), detail: "open".into() }),
                write,
                "Neo.ClientError.Statement.SemanticError",
            ),
            (RunError::NoFunction("f".into()), write, "Neo.ClientError.Statement.SyntaxError"),
            (RunError::NoProcedure("p".into()), write, "Neo.ClientError.Procedure.ProcedureNotFound"),
            (refused(SchemaRefusalCode::IndexDropFailed), schema, "Neo.DatabaseError.Schema.IndexDropFailed"),
            (refused(SchemaRefusalCode::IndexNotFound), write, "Neo.ClientError.Schema.IndexNotFound"),
            (refused(SchemaRefusalCode::ProcedureTimedOut), write, "Neo.ClientError.Procedure.ProcedureTimedOut"),
            (
                refused(SchemaRefusalCode::ConstraintDropFailed),
                schema,
                "Neo.DatabaseError.Schema.ConstraintDropFailed",
            ),
            (RunError::Graph(GraphError::NotStorable("a map".into())), write, "Neo.ClientError.Statement.TypeError"),
            (
                RunError::Graph(GraphError::BadPropertyValue("a filter".into())),
                write,
                "Neo.ClientError.Statement.ExecutionFailed",
            ),
            (
                RunError::Graph(GraphError::StillConnected(1)),
                write,
                "Neo.ClientError.Schema.ConstraintValidationFailed",
            ),
            (RunError::Graph(GraphError::Missing("node", 1)), write, "Neo.ClientError.Statement.EntityNotFound"),
            (RunError::Saturated, write, "Neo.DatabaseError.Statement.ExecutionFailed"),
            (RunError::Cancelled, write, "Neo.ClientError.Transaction.Terminated"),
            (
                RunError::MemoryPressure { retry_after_ms: 5 },
                write,
                "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
            ),
            (
                RunError::StatementMemory { held_mb: 1 },
                write,
                "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
            ),
            (
                RunError::StoppedForMemory { held_mb: 1 },
                write,
                "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
            ),
            (RunError::StoppedTooOften, write, "Neo.TransientError.General.MemoryPoolOutOfMemoryError"),
            (RunError::HintRefused(hint(false)), write, "Neo.ClientError.Statement.SyntaxError"),
            (RunError::HintRefused(hint(true)), write, "Neo.ClientError.Schema.IndexNotFound"),
        ]
    }

    /// EVERY ARM OF THE MATCH, PINNED. Each `RunError` the match answers,
    /// constructed, and the code it is answered with: a write's statement
    /// and a schema statement, which a constraint violation is told apart
    /// by, both read.
    #[test]
    fn every_arm_answers_its_code() {
        let (write, schema) = statements();
        for (e, parsed, code) in &cases(&write, &schema) {
            every_variant_has_a_case(e);
            assert_eq!(statement_failure_code(e, parsed), *code, "{e:?}");
        }
    }

    /// The table is sorted and holds each code once, so a code's slot is
    /// found by a binary search and is its own: each code's slot is its
    /// index, and a code the table does not hold is counted as `other`, the
    /// slot past the table's last.
    #[test]
    fn each_code_in_the_table_has_a_slot_of_its_own() {
        assert!(FAILURE_CODES.windows(2).all(|w| w[0] < w[1]), "the table is not sorted, or holds a code twice");
        for (i, code) in FAILURE_CODES.iter().enumerate() {
            assert_eq!(failure_code_slot(code), i, "{code}");
        }
        // Spelled in parts, so the source scans do not read it as a code a
        // sender names.
        let unlisted = ["Neo", "ClientError", "Statement", "Unlisted"].join(".");
        for unlisted in [unlisted.as_str(), "", "Neo.ClientError.Statement.SyntaxError "] {
            assert_eq!(failure_code_slot(unlisted), FAILURE_CODES.len(), "{unlisted:?} is counted as `other`");
        }
        assert_eq!(crate::counters::FAILURES_BY_CODE.len(), FAILURE_CODES.len() + 1, "a slot each, and `other`");
    }

    /// EVERY CODE THE MATCH ANSWERS WITH HAS A SLOT OF ITS OWN, and is not
    /// counted as `other`.
    #[test]
    fn every_code_the_match_answers_with_has_a_slot() {
        let (write, schema) = statements();
        for (e, parsed, _) in &cases(&write, &schema) {
            let code = statement_failure_code(e, parsed);
            assert!(failure_code_slot(code) < FAILURE_CODES.len(), "{code}, for {e:?}, has no slot of its own");
        }
    }

    /// The crates whose source names a code the server sends: the protocol
    /// and the server, and the engine, the parser, the authenticators and
    /// the key custodian's client, whose codes reach a FAILURE through them.
    const SENDERS: [&str; 7] =
        ["engram-bolt", "engram-server", "engram-graph", "engram-cypher", "engram-authz", "engram-oidc", "engram-bao"];

    /// Every status code a string literal in `text` spells:
    /// `"Neo.<class>.<category>.<title>"` or `"Engram.<class>.<category>.<title>"`,
    /// its class `ClientError`, `TransientError` or `DatabaseError`.
    fn literal_codes(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for (at, _) in text.match_indices('"') {
            let rest = &text[at + 1..];
            if !(rest.starts_with("Neo.") || rest.starts_with("Engram.")) {
                continue;
            }
            let Some(end) = rest.find('"') else { continue };
            let code = &rest[..end];
            let parts: Vec<&str> = code.split('.').collect();
            let well_formed = parts.len() == 4
                && matches!(parts[1], "ClientError" | "TransientError" | "DatabaseError")
                && parts[2..].iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric()));
            if well_formed {
                out.push(code);
            }
        }
        out
    }

    /// The `.rs` files under `dir`, recursively.
    fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|x| x == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn literal_codes_reads_a_code_and_nothing_else() {
        let text = concat!(
            "fail(out, \"Neo.ClientError.Statement.SyntaxError\", m);\n",
            "const C: &str = \"Engram.ClientError.Follower.AlreadyApplied\";\n",
            "code.starts_with(\"Neo.TransientError.\");\n",
            "\"Neo.Unknown.Statement.SyntaxError\" \"Neo4j\" \"Neo.ClientError.Statement\"\n",
        );
        assert_eq!(
            literal_codes(text),
            ["Neo.ClientError.Statement.SyntaxError", "Engram.ClientError.Follower.AlreadyApplied"]
        );
    }

    /// EVERY CODE A SENDER NAMES HAS A SLOT OF ITS OWN. Each status code a
    /// string literal spells in the source of a crate whose codes reach a
    /// FAILURE — every literal code passed to `fail`, and every one a
    /// constant or a table holds for it — is in the table: a code added to
    /// a sender and not to the table would be counted as `other`.
    #[test]
    fn every_literal_code_a_sender_names_has_a_slot() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut found = std::collections::BTreeMap::<String, String>::new();
        let mut files = Vec::new();
        for name in SENDERS {
            rust_files(&crates.join(name).join("src"), &mut files);
        }
        for path in &files {
            let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            for code in literal_codes(&text) {
                found.entry(code.to_string()).or_insert_with(|| path.display().to_string());
            }
        }
        assert!(found.len() >= 40, "the scan found {} codes over {} files: the walk is broken", found.len(), files.len());
        let unlisted: Vec<String> = found
            .iter()
            .filter(|(code, _)| failure_code_slot(code) == FAILURE_CODES.len())
            .map(|(code, path)| format!("{code} ({path})"))
            .collect();
        assert!(unlisted.is_empty(), "codes a sender names that FAILURE_CODES does not hold: {unlisted:#?}");
    }
}

/// The operator's account of an authentication failure — static text, for
/// the audit record; the client was told less.
fn auth_reason(e: &engram_authz::AuthError) -> &'static str {
    use engram_authz::AuthError::*;
    match e {
        Unauthenticated => "the credentials did not verify",
        IssuerNotTrusted => "the issuer is not trusted",
        Malformed => "the credentials were malformed",
        BadSignature => "the signature did not verify",
        Expired => "the credential has expired",
        ClaimsRefused(why) => why,
        LockedOut { .. } => "the account is locked",
        UnsupportedScheme(_) => "no authenticator takes the scheme",
        Throttled { .. } => "throttled",
        ProviderUnavailable { .. } => "the identity provider is unavailable",
    }
}

/// Whether `e` is a key the engine could not produce now: a custodian that
/// denied the request or did not answer, a key table that could not be read.
/// Its text is then the custodian's answer — OpenBao's method, path, status
/// and errors — which is the operator's, never the client's. Told by variant
/// alone: a key no retry produces — a column key destroyed, never made, or
/// whose stored row the custodian's answer did not authenticate — is refused
/// by name before it reaches here, as a shredded property's write is, so its
/// client is never told to retry it.
fn keys_unavailable(e: &engram_graph::GraphError) -> bool {
    use engram_graph::GraphError;
    use engram_store::{AtRestError, StoreError};
    matches!(
        e,
        GraphError::Unavailable(_)
            | GraphError::Store(StoreError::AtRest(AtRestError::Unavailable(_)))
            | GraphError::Store(StoreError::ReadRefused(AtRestError::Unavailable(_)))
    )
}

/// The positions an authenticated session is handed (A6, A5): sealed under
/// the server's bookmark key, for the session's realm — a change-feed cursor
/// for its namespace too — exactly as its bookmarks are.
///
/// Made once, as the session is given its security, and lent to each of its
/// statements, whose realm it is set to and whose outage it keeps: the
/// bookmark key every session of the server shares is cloned once a session,
/// and a statement clones only this, a count no other session writes. Each
/// statement made its own, a clone of the key's `Arc` and a count every
/// session's statements wrote (ledger L-1762).
struct SealedPositions {
    key: std::sync::Arc<crate::session::BookmarkKey>,
    /// The realm of the graph the running statement reads.
    realm: std::sync::atomic::AtomicU32,
    /// A position the statement handed back whose generation of the key
    /// could not be produced, kept for its refusal ([`PositionKeyUnavailable`]).
    unavailable: std::sync::Mutex<Option<PositionKeyUnavailable>>,
}

/// A position a statement handed back, of a live generation of the bookmark
/// key that could not be produced right now: the outage a bookmark `BEGIN`
/// names of that generation is, so the statement is refused and recorded as
/// that bookmark is ([`BoltServer::bookmark_keys_unavailable`]) — under the
/// bookmark key's realm and generation, never as the session's realm's own
/// keys being unavailable.
struct PositionKeyUnavailable {
    /// The generation that could not be produced.
    key: engram_crypto::KeyId,
    /// What the position was, as its client is told.
    what: &'static str,
    /// The key ring's answer: the operator's, never the client's.
    cause: String,
}

impl engram_graph::positions::Positions for SealedPositions {
    fn seal_point(&self, ts: u64) -> Result<String, String> {
        let cipher = self.key.current().ok_or("the bookmark key cannot be produced right now; retry")?;
        Ok(crate::session::seal_bookmark(&cipher, self.realm(), ts))
    }

    fn open_point(&self, token: &str) -> Result<u64, engram_graph::positions::Unopened> {
        self.key.open_with(None, self.realm(), token).map_err(|e| self.unopened(e, "a bookmark"))
    }

    fn seal_cursor(&self, namespace: u32, ts: u64, seq: u64) -> Result<String, String> {
        let cipher = self.key.current().ok_or("the bookmark key cannot be produced right now; retry")?;
        Ok(crate::session::seal_cursor(&cipher, self.realm(), Namespace(namespace), ts, seq))
    }

    fn open_cursor(&self, namespace: u32, token: &str) -> Result<(u64, u64), engram_graph::positions::Unopened> {
        self.key
            .open_cursor_with(self.realm(), Namespace(namespace), token)
            .map_err(|e| self.unopened(e, "a change identifier"))
    }
}

impl SealedPositions {
    /// A session's positions under `key`, lent to no statement yet.
    fn new(key: &std::sync::Arc<crate::session::BookmarkKey>) -> std::sync::Arc<SealedPositions> {
        std::sync::Arc::new(SealedPositions {
            key: std::sync::Arc::clone(key),
            realm: std::sync::atomic::AtomicU32::new(0),
            unavailable: std::sync::Mutex::new(None),
        })
    }

    /// Lent to a statement that reads a graph of `realm`: sealed for it, and
    /// keeping no outage an earlier statement left.
    fn lend(&self, realm: Realm) {
        self.realm.store(realm.0, std::sync::atomic::Ordering::Relaxed);
        *self.unavailable.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The realm of the statement it is lent to.
    fn realm(&self) -> Realm {
        Realm(self.realm.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// A position — `what` — that did not open, as the engine refuses it:
    /// one of a live generation of the bookmark key that cannot be produced
    /// right now as transient, carrying the key ring's answer for the
    /// operator, and kept for the statement's refusal; anything else as not
    /// this server's.
    fn unopened(&self, e: crate::session::BookmarkKeyError, what: &'static str) -> engram_graph::positions::Unopened {
        use engram_graph::positions::Unopened;
        match e {
            crate::session::BookmarkKeyError::Unknown => Unopened::NotIssued,
            crate::session::BookmarkKeyError::Unavailable { key, cause } => {
                counted!("bolt.positions refused as transient: their key cannot be produced now");
                let told = format!(
                    "generation {} of the bookmark key cannot be produced right now: {cause}",
                    key.epoch.0
                );
                *self.unavailable.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(PositionKeyUnavailable { key, what, cause });
                Unopened::Unavailable(told)
            }
        }
    }
}

/// Where an explicit transaction's snapshot stands, and the view of its
/// graph at it once the graph has moved past it — see
/// [`BoltServer::read_at_snapshot`].
struct TxnSnapshot {
    at: engram_graph::SnapshotAt,
    /// The view its statements read at the snapshot, and the graph's place
    /// for it: shared with the transaction's slot, whose stop for memory
    /// lets go of both with the transaction (ledger L-2071).
    held: std::sync::Arc<std::sync::Mutex<SnapshotHeld>>,
    /// The follower replay this transaction is (ledger L-2349): its stream
    /// and seq, recorded as applied in its commit. Ends with it.
    follower: Option<(engram_graph::follower::FollowerStream, u64)>,
    /// The clock its statements see, where its `engram.follower` names one
    /// (`at`, ledger L-2666): milliseconds since the epoch, held here alone,
    /// so it ends with the transaction however that ends, and installed
    /// around each of its statements' runs (`engram_graph::with_statement_clock`).
    clock_at: Option<i64>,
}

impl TxnSnapshot {
    /// A transaction's snapshot at `at`, no view of it taken yet.
    fn at(at: engram_graph::SnapshotAt) -> TxnSnapshot {
        TxnSnapshot {
            at,
            held: std::sync::Arc::default(),
            follower: None,
            clock_at: None,
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, SnapshotHeld> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What a transaction holds of its snapshot ([`TxnSnapshot`]): a view, and
/// the graph's place for it, held while the transaction reads it
/// ([`Graph::view_at_snapshot`]). The view counts against its tenant's share;
/// a stop that rolls the transaction back for memory lets go of it at once,
/// not at its session's next message, which an idle client may never send.
#[derive(Default)]
struct SnapshotHeld {
    view: Option<std::sync::Arc<Graph>>,
    hold: Option<engram_graph::SnapshotViewHold>,
}

/// The key a BEGIN names its point-in-time read by (A6).
const AS_OF: &str = "engram.asOf";

/// The key a BEGIN names a follower replay by (ledger L-2349).
const FOLLOWER: &str = "engram.follower";

/// The refusal a replay of a seq already applied is answered with: nothing
/// ran. Its second segment is `ClientError`, so a driver classifies it as a
/// client's error and retries nothing; a follower matches the whole code.
pub const ALREADY_APPLIED: &str = "Engram.ClientError.Follower.AlreadyApplied";

/// How far past the server's own clock a replay's `at` may lie, in
/// milliseconds (ledger L-2666): five minutes. Machines' clocks differ, the
/// server's may lag the sender's, and a refusal holds up the whole replay,
/// so the bound is generous; it stops only a value no clock reads. An `at`
/// may be as old as it likes: a replay may run days behind the writes it
/// carries.
const FOLLOWER_AT_AHEAD_MS: i64 = 5 * 60 * 1000;

/// What a BEGIN's `engram.follower` names: its stream, its seq and the clock
/// its statements see, if it names one ([`follower_named`]).
type FollowerNamed = (String, u64, Option<i64>);

/// What a commit came to: an error, and for a conflict what conflicted.
type Committed = Result<(), (engram_graph::GraphError, Option<engram_store::ConflictInfo>)>;

/// The `engram.follower` a BEGIN names, `{stream: STRING, seq: INTEGER, at:
/// INTEGER}`, `at` optional, as [`as_of_named`] reads `engram.asOf`: at the
/// top of the extras or in `tx_metadata`, named in both refused. `at` is the
/// clock the replay's statements see, milliseconds since the epoch (ledger
/// L-2666): an integer of at least 0, and no more than
/// [`FOLLOWER_AT_AHEAD_MS`] past `now`, the server's clock, where it has one.
/// Every refusal names `engram.follower`, which a follower takes for a
/// refusal of the replay and not of the statements it carries.
fn follower_named(extra: &BTreeMap<String, Value>, now: Option<i64>) -> Result<Option<FollowerNamed>, String> {
    let given = |v: Option<&Value>| v.filter(|v| !matches!(v, Value::Null)).cloned();
    let top = given(extra.get(FOLLOWER));
    let meta = match extra.get("tx_metadata") {
        Some(Value::Map(m)) => given(m.get(FOLLOWER)),
        _ => None,
    };
    let named = match (top, meta) {
        (Some(_), Some(_)) => {
            return Err("`engram.follower` is named twice, in the extras and in tx_metadata: name it once".into());
        }
        (None, None) => return Ok(None),
        (Some(v), None) | (None, Some(v)) => v,
    };
    let Value::Map(m) = named else {
        return Err("`engram.follower` is a map: {stream: STRING, seq: INTEGER, at: INTEGER}".into());
    };
    let stream = match m.get("stream") {
        Some(Value::Str(s)) => s.clone(),
        _ => return Err("`engram.follower` names its stream as a string: {stream: STRING, seq: INTEGER, at: INTEGER}".into()),
    };
    let seq = match m.get("seq") {
        Some(Value::Int(n)) if *n >= 0 => *n as u64,
        _ => {
            return Err("`engram.follower` names its seq as an integer of at least 0: {stream: STRING, seq: INTEGER, at: INTEGER}".into());
        }
    };
    let at = match m.get("at") {
        None | Some(Value::Null) => None,
        Some(Value::Int(n)) if *n < 0 => {
            return Err(format!("`engram.follower` names its at as milliseconds since the epoch, at least 0, not {n}"));
        }
        Some(Value::Int(n)) => {
            if let Some(now) = now.filter(|now| *n > now.saturating_add(FOLLOWER_AT_AHEAD_MS)) {
                return Err(format!(
                    "`engram.follower` names its at {n}, more than {} ms past this server's clock, {now}: no clock \
                     reads it yet",
                    FOLLOWER_AT_AHEAD_MS
                ));
            }
            Some(*n)
        }
        Some(other) => {
            return Err(format!(
                "`engram.follower` names its at as an integer of milliseconds since the epoch, not a {}",
                other.type_name()
            ));
        }
    };
    if let Some(extra_key) = m.keys().find(|k| !matches!(k.as_str(), "stream" | "seq" | "at")) {
        return Err(format!("`engram.follower` takes stream, seq and at alone, not `{extra_key}`"));
    }
    Ok(Some((stream, seq, at)))
}

/// The `engram.asOf` `extra` names: at the top of the extras, or in
/// `tx_metadata` — the one map a driver lets an application set on a
/// transaction (`session.beginTransaction({metadata: …})`). Named in both is
/// refused rather than one quietly winning.
fn as_of_named(extra: &BTreeMap<String, Value>) -> Result<Option<Value>, &'static str> {
    let given = |v: Option<&Value>| v.filter(|v| !matches!(v, Value::Null)).cloned();
    let top = given(extra.get(AS_OF));
    let meta = match extra.get("tx_metadata") {
        Some(Value::Map(m)) => given(m.get(AS_OF)),
        _ => None,
    };
    match (top, meta) {
        (Some(_), Some(_)) => Err("`engram.asOf` is named twice, in the extras and in tx_metadata: name it once"),
        (a, b) => Ok(a.or(b)),
    }
}

/// The statement texts `parsed` has a call run (A6: `engram.snapshot.run`),
/// parsed, to be authorized as statements before `parsed` runs. A text that
/// is not a literal or a parameter could not be checked before it ran, and is
/// refused; so is one that itself runs a text. A text that does not parse
/// needs no check: the call refuses it, by the same parser, before it runs.
fn inner_statements(
    parsed: &engram_cypher::Stmt,
    params: &BTreeMap<String, Value>,
) -> Result<Vec<(engram_cypher::Stmt, String)>, String> {
    let engram_cypher::Stmt::Query(q) = parsed else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (name, args) in &q.effects().calls {
        let Some(sig) = engram_proc::lookup(name) else {
            continue;
        };
        let engram_proc::PropertyReads::InnerStatement(i) = sig.properties else {
            continue;
        };
        let text = match args.get(i) {
            Some(engram_cypher::ArgForm::Text(t)) => t.clone(),
            Some(engram_cypher::ArgForm::Param(p)) => match params.get(p) {
                Some(Value::Str(t)) => t.clone(),
                _ => continue, // not a string: the call refuses it by type
            },
            _ => {
                return Err(format!(
                    "`{}` runs its statement only when it is a literal or a parameter, so it is checked \
                     before it runs",
                    sig.display
                ));
            }
        };
        let Ok(stmt) = parse_any(&text) else {
            continue;
        };
        if let engram_cypher::Stmt::Query(inner) = &stmt {
            let nested = inner.effects().calls.iter().any(|(n, _)| {
                engram_proc::lookup(n)
                    .is_some_and(|s| matches!(s.properties, engram_proc::PropertyReads::InnerStatement(_)))
            });
            if nested {
                return Err(format!("the statement `{}` runs may not itself run a statement", sig.display));
            }
        }
        out.push((stmt, text));
    }
    Ok(out)
}

/// The default `server` agent string.
///
/// It used to be `"Neo4j/5.26.0 (engram)"` — a registered mark used as this
/// product's own wire identity, which the release review called the
/// highest-risk single artifact in the tree. A driver that does not check it
/// negotiates on the Bolt protocol version exchanged in the handshake; the
/// official Python driver's 4.4 and 5.x releases refuse an agent that does
/// not begin with `Neo4j/`, and its 6.0 releases do not check it.
///
/// It is OVERRIDABLE ([`BoltServer::set_server_agent`]): a program serving
/// clients that read it needs a lever, not a patch.
pub const DEFAULT_SERVER_AGENT: &str = concat!("engram/", env!("CARGO_PKG_VERSION"));

/// The default agent without its version: what HELLO names under
/// authentication, so a peer nobody has identified is not told which build
/// to aim at. LOGON's SUCCESS names [`DEFAULT_SERVER_AGENT`] whole
/// (remediation plan L2).
const UNVERSIONED_SERVER_AGENT: &str = "engram";

/// The name of a session's own graph, whichever coordinate it is bound to:
/// its home database. BEGIN, RUN and ROUTE report it where no other is in
/// use, and a driver may name it back in a `db` extra.
const HOME_DB: &str = "neo4j";

mod callable;
mod codes;
mod databases;
mod ends;
mod transactions;
pub use databases::{ALL_PORTIONS_ARE_IN, OpenDatabases, reachable as databases_are_served};
#[cfg(any(test, feature = "databases-for-test"))]
pub use databases::serve_databases_for_test;
mod standing;
pub use standing::{DatabaseDoor, NamedDatabase, may_open, may_see};
use standing::{OpenTxn, Standing};

/// Whether an administrative statement only reads the catalogue. Named by
/// the variants that read, so one added later counts as a change until it is
/// listed here: a read transaction refuses it.
fn admin_reads_only(cmd: &engram_cypher::AdminCmd) -> bool {
    use engram_cypher::AdminCmd;
    if let AdminCmd::OnDatabase { of, .. } = cmd {
        return admin_reads_only(of);
    }
    matches!(
        cmd,
        AdminCmd::ShowNamespaces
            | AdminCmd::Database(engram_cypher::admin::databases::DatabaseCmd::Show(_))
            | AdminCmd::ShowRoles
            | AdminCmd::ShowPrivileges { .. }
            | AdminCmd::ShowRequests
            | AdminCmd::ShowEncrypted { .. }
            | AdminCmd::ShowLegalHolds
            | AdminCmd::ShowBackup
    )
}

/// The parameters `query` names that `params` does not hold (ledger
/// L-2288), as the refusal lists them: each once, in the order the statement
/// first names them, joined by a comma. `None` where it names none, or was
/// sent every one it names. A parameter sent as null is sent.
///
/// Read from the statement's text ([`engram_cypher::parameter_names`]): the
/// names its tokens hold, whatever of the statement a run would evaluate.
/// A statement that names no parameter, the text with no `$` in it, is
/// passed over by one look at its bytes; one that was sent all it names
/// allocates nothing.
fn missing_parameters(query: &str, params: &BTreeMap<String, Value>) -> Option<String> {
    if !query.as_bytes().contains(&b'$') {
        return None;
    }
    let mut missing: Vec<&str> = Vec::new();
    for name in engram_cypher::parameter_names(query) {
        if !params.contains_key(name) && !missing.contains(&name) {
            missing.push(name);
        }
    }
    (!missing.is_empty()).then(|| missing.join(", "))
}

/// Whether `parsed` writes anything — what a read transaction refuses
/// (remediation plan M4). Read from its syntax at every nesting, as
/// authorization reads it: a create, merge, set, remove or delete; a
/// procedure whose mode writes, or one the catalogue does not know; a schema
/// change; an administrative statement other than a listing.
/// PROFILE's clock (ledger L-2195): the server's statement clock, in
/// microseconds, else the graph's wall clock.
fn profile_clock_us(graph: &Graph) -> Option<u64> {
    elapsed_us().or_else(|| graph.wall_ms().and_then(|ms| u64::try_from(ms.saturating_mul(1000)).ok()))
}

/// What EXPLAIN's or PROFILE's last SUCCESS carries (ledger L-2195): the
/// statement's `type`, and its `plan` or `profile`.
fn plan_summary(plan: &engram_graph::explain::Plan, profiled: bool) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    m.insert("type".to_string(), Value::Str(plan.kind.word().to_string()));
    m.insert(
        if profiled { "profile" } else { "plan" }.to_string(),
        plan_value(&plan.root, true),
    );
    m
}

/// One operator as Neo4j's drivers read a plan: `{operatorType, args,
/// identifiers, children}`, `args` holding `Details` and `EstimatedRows`,
/// and the root's the planner, runtime and version. Under PROFILE every
/// operator carries `rows`, `dbHits`, `time` (nanoseconds) and the page
/// cache's hits, misses and hit ratio, zero where nothing measured it;
/// `args.Ran` names the decisions engram made there, the root's
/// `args.Claimed` the recogniser that claimed the query, and an anchor's
/// `args.Won` how often each kind of seek or scan answered.
///
/// It goes a level down for each operator below another, at most
/// `PLAN_LEVELS_MAX` and a few: what an operator's own map takes is made in
/// [`operator_value`], whose frame is gone before the next level's.
fn plan_value(op: &engram_graph::explain::PlanOperator, root: bool) -> Value {
    let mut children = Vec::with_capacity(op.children.len());
    for child in &op.children {
        children.push(plan_value(child, false));
    }
    operator_value(op, root, children)
}

/// [`plan_value`]'s map of `op` over its `children`, made already.
fn operator_value(op: &engram_graph::explain::PlanOperator, root: bool, children: Vec<Value>) -> Value {
    let mut args = BTreeMap::new();
    if root {
        let version = Value::Str(env!("CARGO_PKG_VERSION").to_string());
        args.insert("planner".to_string(), Value::Str("ENGRAM".to_string()));
        args.insert("runtime".to_string(), Value::Str("ENGRAM".to_string()));
        args.insert("planner-version".to_string(), version.clone());
        args.insert("runtime-version".to_string(), version);
        args.insert("version".to_string(), Value::Str("CYPHER 5".to_string()));
    }
    if let Some(d) = &op.details {
        args.insert("Details".to_string(), Value::Str(d.clone()));
    }
    if let Some(e) = op.estimated_rows {
        args.insert("EstimatedRows".to_string(), Value::Float(e));
    }
    let mut m = BTreeMap::new();
    m.insert("operatorType".to_string(), Value::Str(op.operator.clone()));
    m.insert(
        "identifiers".to_string(),
        Value::List(op.identifiers.iter().cloned().map(Value::Str).collect::<Vec<_>>().into()),
    );
    m.insert("children".to_string(), Value::List(children.into()));
    if let Some(ran) = &op.ran {
        let int = |n: u64| Value::Int(i64::try_from(n).unwrap_or(i64::MAX));
        if !ran.decisions.is_empty() {
            let said: Vec<String> = ran.decisions.iter().map(|(name, n)| format!("{name}: {n}")).collect();
            args.insert("Ran".to_string(), Value::Str(said.join("; ")));
        }
        if !ran.claimed.is_empty() {
            args.insert("Claimed".to_string(), Value::Str(ran.claimed.join("; ")));
        }
        if !ran.won.is_empty() {
            let said: Vec<String> = ran.won.iter().map(|(op, n)| format!("{op} \u{d7}{n}")).collect();
            args.insert("Won".to_string(), Value::Str(said.join(", ")));
        }
        let looked = ran.page_cache_hits.saturating_add(ran.page_cache_misses);
        m.insert("rows".to_string(), int(ran.rows));
        m.insert("dbHits".to_string(), int(ran.db_hits));
        m.insert("time".to_string(), int(ran.time_ns));
        m.insert("pageCacheHits".to_string(), int(ran.page_cache_hits));
        m.insert("pageCacheMisses".to_string(), int(ran.page_cache_misses));
        m.insert(
            "pageCacheHitRatio".to_string(),
            Value::Float(if looked == 0 { 0.0 } else { ran.page_cache_hits as f64 / looked as f64 }),
        );
    }
    m.insert("args".to_string(), Value::Map(args));
    Value::Map(m)
}

fn writes_anything(parsed: &engram_cypher::Stmt) -> bool {
    use engram_cypher::{SchemaCmd, Stmt};
    match parsed {
        Stmt::Schema(SchemaCmd::Show { .. }) => false,
        Stmt::Schema(_) => true,
        Stmt::Admin(cmd) => !admin_reads_only(cmd),
        Stmt::Query(q) => {
            let e = q.effects();
            e.writes || e.deletes || e.procedures.iter().any(|name| !engram_proc::is_read_only(name))
        }
    }
}

/// A right a statement's buffered writes are admitted on, kept by an
/// explicit transaction for its `COMMIT` to decide again (remediation plan
/// M1). A schema statement's waits for the `COMMIT` too, which applies it
/// (ledger L-2370). A write-mode procedure is recorded as a `Write`: one
/// that writes through the mutation primitives
/// (`db.create.setNodeVectorProperty` and its relationship form) buffers its
/// writes in the transaction as `SET` does, and the rest (an algorithm's
/// `mutate`, `result.drop`) are held to WRITE again at `COMMIT` all the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum WriteNeed {
    /// A create, merge, set or remove: WRITE on the graph, or a WRITE grant
    /// below it, and the write scope then holds the statement to its part.
    Write,
    /// A delete: DELETE on the graph.
    Delete,
    /// A schema statement, applied at the `COMMIT` (ledger L-2370): SCHEMA
    /// on the graph.
    Schema,
}

impl WriteNeed {
    /// The action a refusal is recorded under.
    fn word(self) -> &'static str {
        match self {
            WriteNeed::Write => "WRITE",
            WriteNeed::Delete => "DELETE",
            WriteNeed::Schema => "SCHEMA",
        }
    }

    /// What a session without it may not do to a graph, for a refusal.
    fn verb(self) -> &'static str {
        match self {
            WriteNeed::Write => "write to",
            WriteNeed::Delete => "delete from",
            WriteNeed::Schema => "change the schema of",
        }
    }

    /// Whether `policy` grants it on `(realm, ns)`.
    fn holds(self, policy: &engram_authz::SessionPolicy, realm: Realm, ns: Namespace) -> bool {
        use engram_authz::{Action, Resource};
        let graph = Resource::Namespace(realm, ns);
        match self {
            WriteNeed::Write => policy.may(Action::Write, &graph) || policy.write_scope(realm, ns).writes_anything(),
            WriteNeed::Delete => policy.may(Action::Delete, &graph),
            WriteNeed::Schema => policy.may(Action::SchemaWrite, &graph),
        }
    }
}

/// What an explicit transaction's writes were admitted on (remediation plan
/// M1): each right a statement in it needed to write, and the compilation of
/// the session's policy the first writing statement was checked under. The
/// writes are published at `COMMIT`, not as their statements run, so a
/// `COMMIT` whose policy was compiled again since decides the rights again,
/// and the engine decides again what the writes change — read then from the
/// transaction's buffered writes ([`engram_graph::Graph::recheck_writes`]),
/// nothing noted while they were made — under the write scope then in
/// force: a grant revoked, denied or expired since a statement buffered its
/// write publishes nothing of the transaction. A `COMMIT` whose policy did
/// not move decides nothing again, and its writes cost what they would
/// without the re-check.
#[derive(Default)]
struct TxnWrites {
    needs: BTreeSet<WriteNeed>,
    /// The oldest compilation of the policy a writing statement in it was
    /// checked under ([`Auth::compiled`]); `None` until one writes.
    checked_under: Option<u64>,
}

impl TxnWrites {
    fn record(&mut self, needs: &[WriteNeed], compiled: u64) {
        self.needs.extend(needs.iter().copied());
        self.checked_under.get_or_insert(compiled);
    }
}

/// The engine's form of what a session may write of one graph.
fn engine_write_scope(w: engram_authz::WriteScope) -> engram_graph::WriteScope {
    engram_graph::WriteScope {
        labels: engram_graph::Visibility {
            only: w.labels_only,
            hidden: w.labels_denied,
        },
        types: engram_graph::Visibility {
            only: w.types_only,
            hidden: w.types_denied,
        },
        denied_props: w.props_denied,
        may_delete: w.may_delete,
    }
}

impl BoltServer {
    /// A server over a graph.
    pub fn new(graph: Graph) -> BoltServer {
        BoltServer::shared(std::sync::Arc::new(graph))
    }

    /// A session that ROUTES to a per-`(realm, namespace)` graph declared in
    /// HELLO (`namespace`/`realm` extras). Until HELLO, and for a client that
    /// declares nothing, it serves `default_realm`/`default_ns` — so an
    /// un-namespaced driver is unchanged. The resolver owns the one-graph-
    /// per-coordinate cache; this session only asks it.
    ///
    /// The default graph is resolved ONCE, by the server at boot, and handed
    /// in: a session is never opened onto a coordinate that might not resolve.
    pub fn routed(
        resolver: std::sync::Arc<GraphResolver>,
        default_graph: std::sync::Arc<Graph>,
    ) -> BoltServer {
        BoltServer {
            at: Standing::new(default_graph),
            stands: ends::Stands::default(),
            databases: None,
            told: None,
            callable: Default::default(),
            resolver,
            peer: None,
            certificate_standing: None,
            revocation_lists_served: None,
            revocation_asked: std::cell::Cell::new(None),
            certificate_audit: None,
            held_opening: None,
            refused_at_wire: None,
            state: State::Handshake,
            version: (0, 0),
            inbox: Vec::new(),
            assembling: Vec::new(),
            streams: BTreeMap::new(),
            next_qid: 0,
            in_explicit_tx: false,
            read_only_tx: false,
            txn: TxnSlot::default(),
            as_of: None,
            txn_snapshot: None,
            txn_point: 0,
            txn_writes: TxnWrites::default(),
            max_message_bytes: MAX_MESSAGE_BYTES,
            server_agent: DEFAULT_SERVER_AGENT.to_string(),
            serving_hint: None,
            connection_id: 0,
            statement_place: None,
            client_connection_id: None,
            trace_statements: false,
            trace_counters: false,
            trace_statement_text: false,
            trace_marker: false,
            trace_clock: None,
            last_parse_us: std::cell::Cell::new(None),
            timer: StatementTimer::default(),
            trace_entry_us: std::cell::Cell::new(None),
            trace_decode_us: std::cell::Cell::new(None),
            last_engine_us: std::cell::Cell::new(None),
            pending_summary: None,
            pending_counts: std::cell::Cell::new(None),
            pending_identities: Default::default(),
            describing: false,
            column_report: Default::default(),
            position_key_unavailable: Default::default(),
            replay_lost: Default::default(),
            sealed_positions: None,
            scopes: Default::default(),
            retry_after_ms: None,
            took_effect: None,
            batches_committed: Default::default(),
            storm_digest: None,
            statement_text: None,
            refusal: None,
            sources: None,
            open_databases: None,
            statement_federation: None,
            statement_access: None,
            statement_write: None,
            manifest: false,
            statement_cache: None,
            type_check: None,
            verdicts: crate::type_check::Verdicts::new(),
            growth_report: true,
            growth_exact: false,
            security: None,
            auth: Auth::default(),
            statements: None,
            tx_deadline: None,
            resets_handled: 0,
            place_at_logon: false,
            logged_on: None,
        }
    }

    /// Register this session's statements with `registry`, so the server's
    /// watchdog and the connection's reader can stop one (remediation plan
    /// H11): past the statement timeout or its transaction's `tx_timeout`, on
    /// the client's RESET or disconnect, or when its session's credential
    /// expires or is revoked while it runs. Without it a statement runs until
    /// it ends, and a `tx_timeout` is accepted and not acted on.
    pub fn set_statements(&mut self, registry: std::sync::Arc<crate::statements::StatementRegistry>) {
        self.statements = Some(registry);
        self.statement_place = None;
    }

    /// Hold every LOGON to `caps`: the connections one principal, and one
    /// realm's sessions together, may hold (remediation plan M41). A LOGON
    /// past either is refused with [`crate::session::CONNECTIONS_AT_CAPACITY`]
    /// and the connection ends; a session gives its place back when it logs
    /// off or ends. Without it, none is counted.
    pub fn set_connection_caps(&mut self, caps: std::sync::Arc<engram_authz::ConnectionCaps>) {
        self.auth.connection_caps = Some(caps);
    }

    /// Hold every result this session's principal leaves unpulled in
    /// `ledger` (remediation plan M40) — or, a session that does not
    /// authenticate, with every other such session's
    /// ([`crate::results::ResultLedger::hold_unauthenticated`]): a result past
    /// the allowance is refused by name, and a result's hold shrinks as its
    /// records are pulled or discarded and goes when its stream ends, at
    /// RESET, at LOGOFF, when the session ends, and — the ledger's sweep —
    /// when its sessions are revoked, or once its credential has expired and
    /// its client has stopped reading it. Without it,
    /// nothing a session leaves unpulled is counted.
    pub fn set_result_ledger(&mut self, ledger: std::sync::Arc<crate::results::ResultLedger>) {
        self.auth.results = Some(ledger);
    }

    /// Tell the session that its replies are written later than
    /// [`BoltServer::feed`] returns them — a socket's, by its connection's
    /// writer (remediation plan M40).
    ///
    /// Records a PULL encodes have not given their memory back: they are
    /// bytes in the reply, and a client that pipelines RUN and PULL and never
    /// reads its socket would park each result with the writer, charged and
    /// released in turn, without bound. So what the records a PULL sends
    /// were charged is kept past their rows, which are freed at once, in a
    /// hold handed to the adapter with that PULL's reply
    /// ([`BoltServer::take_unwritten_results`]) — the whole of the stream's
    /// hold when the PULL sends its last records, a part of it
    /// ([`crate::results::ResultHold::part`]) when it leaves records to come
    /// — and the adapter gives it back when the reply has been written.
    /// However the stream ends — its last record pulled, or a RESET, a
    /// LOGOFF or the session's end with records still to pull — what it
    /// sent stays charged until it is written. The principal's next result
    /// is weighed against what its connections have still to write as
    /// against what it has not pulled.
    ///
    /// Off (the default), what a PULL sends is given back as it is sent:
    /// right for a caller that has the reply as soon as it is produced, as an
    /// in-process connection's does. An adapter that turns it on and never
    /// takes the holds keeps every result charged for as long as the session
    /// lives, and one that drops the session must take the holds first: they
    /// go with the session.
    pub fn set_results_held_until_written(&mut self, on: bool) {
        self.auth.results_until_written = on;
    }

    /// The holds of the records in the replies [`BoltServer::feed`] has
    /// returned since this was last called — none unless
    /// [`BoltServer::set_results_held_until_written`] is on. Each is given
    /// back by dropping it, which the adapter does once it has written those
    /// replies, or when their connection ends.
    pub fn take_unwritten_results(&mut self) -> Vec<crate::results::ResultHold> {
        std::mem::take(&mut self.auth.unwritten)
    }

    /// End every open stream, as RESET does and as the connection going
    /// does: its rows are freed, and what was charged for the records it
    /// never sent goes with them. What it sent stays in the holds
    /// [`BoltServer::take_unwritten_results`] hands over.
    pub fn end_streams(&mut self) {
        for (_, stream) in std::mem::take(&mut self.streams) {
            self.end_stream(stream);
        }
    }

    /// One stream's end: see [`BoltServer::end_streams`].
    fn end_stream(&mut self, mut stream: Stream) {
        if stream.sent {
            if let Some(hold) = stream.hold.take() {
                hold.sent();
                self.auth.unwritten.push(hold);
            }
        }
    }

    /// Keep every open stream of the explicit transaction from the memory
    /// reclaim while it commits ([`engram_graph::stmt_memory::ResultCharge::hold_for_commit`]):
    /// `None` when every one is kept, or what one a stop dropped first held,
    /// the most of them — and then none is kept, and the transaction must
    /// commit nothing.
    fn hold_streams_for_commit(&self) -> Option<u64> {
        let mut dropped: Option<u64> = None;
        for stream in self.streams.values().filter(|s| s.of_txn) {
            if !stream.memory.hold_for_commit() {
                dropped = Some(dropped.unwrap_or(0).max(stream.memory.dropped_held()));
            }
        }
        if dropped.is_some() {
            self.streams_of_txn(engram_graph::stmt_memory::ResultCharge::commit_refused);
        }
        dropped
    }

    /// Move every open stream of the explicit transaction's charge on with
    /// `step`, once its COMMIT is decided: [`engram_graph::stmt_memory::ResultCharge::took_effect`]
    /// once what it wrote was published, or
    /// [`engram_graph::stmt_memory::ResultCharge::commit_refused`] once its
    /// commit was not.
    fn streams_of_txn(&self, step: fn(&engram_graph::stmt_memory::ResultCharge)) {
        for stream in self.streams.values().filter(|s| s.of_txn) {
            step(&stream.memory);
        }
    }

    /// Override the assembled-message cap for this session.
    ///
    /// The default is [`MAX_MESSAGE_BYTES`]; the adapter sets it from operator
    /// configuration. It is a setter rather than a constructor parameter so the
    /// four existing constructors keep their signatures — a limit is a policy,
    /// and policies belong on the config path, not in every call site.
    pub fn set_max_message_bytes(&mut self, n: usize) {
        self.max_message_bytes = n;
    }

    /// Override the `server` agent string this session reports in HELLO.
    ///
    /// See [`DEFAULT_SERVER_AGENT`] for why the default no longer carries
    /// another vendor's mark, and why the override exists anyway. Under
    /// authentication HELLO names the default without its version, and
    /// LOGON's SUCCESS names it whole; an agent set here is said as set in
    /// both, since a client that reads the agent reads it in HELLO.
    pub fn set_server_agent(&mut self, agent: impl Into<String>) {
        self.server_agent = agent.into();
    }

    /// Report what this server is serving under, in HELLO's SUCCESS metadata.
    ///
    /// Unset by default, and an unset hint puts NO key in the map — so a
    /// server nobody configured sends byte-for-byte the HELLO it always did.
    /// See [`crate::serving`] for why a benchmark needs to ask rather than be
    /// told.
    pub fn set_serving_hint(&mut self, hint: crate::serving::ServingHint) {
        self.serving_hint = Some(hint);
    }

    /// Set this connection's id, reported to the driver as `connection_id`.
    ///
    /// Supplied by the ADAPTER, which is the layer that knows what a connection
    /// is. Taking it from a process-wide counter inside the protocol machine
    /// would put ambient mutable state in the one crate the simulation drives
    /// deterministically — the id would then depend on how many sessions a test
    /// happened to open before this one.
    pub fn set_connection_id(&mut self, id: u64) {
        self.connection_id = id;
    }

    /// Share a cache of parsed statements with this session: a RUN of text
    /// a session of the same `(realm, namespace)` has run before skips the
    /// parser. Parsing is a pure function of the text, so an entry is never
    /// invalidated; the cache is partitioned by tenant so a hit never reveals
    /// another tenant's statements (see [`engram_cypher::StatementCache`]).
    /// Unset, every RUN parses, as it always did.
    pub fn set_statement_cache(&mut self, cache: Option<std::sync::Arc<engram_cypher::StatementCache>>) {
        self.statement_cache = cache;
    }

    /// Give each statement this session runs the verdict Neo4j's compiler would give it, and count and name in the
    /// log one it would refuse (ledger L-2366, `[diagnostics] type_check = "report"`), or refuse it before it runs
    /// (`"refuse"`, [`crate::type_check::TypeCheck::refusing`]). Reported, the statement runs and answers as it would
    /// without it. Shared by every session for the log's rate alone: each keeps its own verdicts. Unset, nothing is
    /// checked.
    pub fn set_type_check(&mut self, check: Option<std::sync::Arc<crate::type_check::TypeCheck>>) {
        self.type_check = check;
        self.verdicts.clear();
    }

    /// Whether a statement that grows the process's resident set by more
    /// than `RSS_GROWTH_REPORT_BYTES` names itself in the log. On by
    /// default: it is how an operator finds the statement behind an
    /// out-of-memory kill.
    ///
    /// By default the report is GATED: a statement starts from a recent
    /// sample of the resident set and is asked afterwards only if it ran
    /// for [`GROWTH_PROBE_AFTER_MICROS`] or more. A short statement costs
    /// two reads of a clock and no read of the process's memory. See
    /// [`BoltServer::set_growth_exact`] for the form it replaced.
    ///
    /// What is read is the reader [`set_resident_probe`] registered; with
    /// none registered the report reads and reports nothing.
    pub fn set_growth_report(&mut self, on: bool) {
        self.growth_report = on;
    }

    /// Read the resident set before and after EVERY statement, as the
    /// report did before it was gated: the figure a line gives is then the
    /// statement's own start and end, never a sample up to
    /// [`GROWTH_BASELINE_MAX_AGE_MICROS`] older than its start, and a
    /// statement shorter than [`GROWTH_PROBE_AFTER_MICROS`] is asked too.
    ///
    /// It is a diagnostic, and it is not free: two reads of the process's
    /// memory per statement. On Linux each is a read of `/proc/self/statm`,
    /// measured at fourteen microseconds under a hypervisor, where it took a
    /// third off the server's throughput at eight clients and was most of
    /// what a small in-process statement cost.
    pub fn set_growth_exact(&mut self, exact: bool) {
        self.growth_exact = exact;
    }

    /// Set the id HELLO reports to the driver as `connection_id`, in place of
    /// `bolt-` and [`BoltServer::set_connection_id`]'s number.
    ///
    /// A number the adapter counts connections with is a SERVER-WIDE count,
    /// and HELLO is answered before authentication: a peer opening two
    /// connections learned how many everyone else had opened in between
    /// (M38). So the server draws this at random per connection, and keeps
    /// its sequential id for its own logs and audit records.
    pub fn set_client_connection_id(&mut self, id: String) {
        self.client_connection_id = Some(id);
    }

    /// What HELLO reports as `connection_id`.
    fn reported_connection_id(&self) -> String {
        match &self.client_connection_id {
            Some(id) => id.clone(),
            None => format!("bolt-{}", self.connection_id),
        }
    }

    /// Print every statement this session runs to stderr, as it is received —
    /// the adapter's diagnostic switch (`trace_statements` under
    /// `[diagnostics]`). Off by default; the last line before a stall names
    /// the statement that stalled. By its shape, unless
    /// [`BoltServer::set_trace_statement_text`] says otherwise.
    pub fn set_trace_statements(&mut self, on: bool) {
        self.trace_statements = on;
    }

    /// Write a traced statement's TEXT — its control characters escaped, its
    /// literals as the client sent them — into the `trace_statements` line
    /// and the trace header, instead of its shape. Off by default, and a
    /// weakened default when on (`trace_statement_text` under
    /// `[diagnostics]`): a literal is user data. The resident-set growth
    /// report writes the shape whatever this says.
    pub fn set_trace_statement_text(&mut self, on: bool) {
        self.trace_statement_text = on;
    }

    /// How a trace names its statement: see
    /// [`BoltServer::set_trace_statement_text`].
    fn trace_form(&self) -> StatementForm {
        if self.trace_statement_text {
            StatementForm::Text
        } else {
            StatementForm::Shape
        }
    }

    /// Print every counter a statement records, biggest first.
    ///
    /// The attribution the throughput number cannot give: `ic6-friend-tags` is
    /// 51% of read time at a ~100 ms median and the A/B that removed its label
    /// materialisation moved it 4%, which says the cost is somewhere this
    /// surface names and reasoning did not. Installing a trace makes every
    /// `counted!` in the engine a real map write, so this is a diagnostic and
    /// costs what a diagnostic costs — it is off unless the server switches it
    /// on: `trace_counters = true` under `[diagnostics]` in its configuration
    /// file, or `ENGRAM_TRACE_COUNTERS` when it runs with no file.
    pub fn set_trace_counters(&mut self, on: bool) {
        self.trace_counters = on;
    }

    /// Permit the per-statement [`TRACE_MARKER`] on a session with
    /// authentication off. Off by default: the marker is the client's choice
    /// and the cost is the server's, so honouring it is the operator's
    /// decision (`marker = true` under `[trace]` in the server's configuration
    /// file, or `ENGRAM_TRACE_MARKER` when it runs with no file). It is all or
    /// nothing per server; a session that authenticates asks the principal's
    /// `TRACE` privilege instead, and this is not consulted.
    pub fn set_trace_marker(&mut self, permitted: bool) {
        self.trace_marker = permitted;
    }

    /// Make this an AUTHENTICATING session (security milestone §4.2): HELLO
    /// records the requested coordinate and binds nothing; LOGON
    /// authenticates, compiles the principal's policy and binds. Set before
    /// any byte is fed.
    pub fn set_security(&mut self, security: std::sync::Arc<crate::session::SessionSecurity>) {
        self.sealed_positions = Some(SealedPositions::new(&security.bookmarks));
        self.security = Some(security);
        // Its lists are the ones asked from now on.
        self.revocation_asked.set(None);
    }

    /// Let statements read other namespaces through `USE NAMESPACE`, as
    /// `sources` resolves them (security milestone §7). Unset, a statement
    /// naming another namespace is refused.
    pub fn set_sources(&mut self, sources: std::sync::Arc<SourceResolver>) {
        self.sources = Some(sources);
    }

    /// The client's address, for login throttling. Set by the server.
    pub fn set_peer_addr(&mut self, addr: String) {
        self.auth.peer_addr = Some(addr);
    }

    /// Refuse this connection by name: its handshake is negotiated as any
    /// is, and its first message — a driver's HELLO — is answered with a
    /// FAILURE of `code` and `message`, carrying `retry_after_ms`, and the
    /// connection closed. For a server that will not serve it, such as one
    /// holding its most connections: closed unanswered, the client could not
    /// tell a full server from a broken one. Nothing it sends is decoded
    /// past the message's envelope, or acted on.
    pub fn set_refusal(&mut self, code: &'static str, message: impl Into<String>, retry_after_ms: u64) {
        self.refusal = Some((code, message.into(), retry_after_ms));
    }

    /// What the transport knows about the connection: whether it is TLS, and
    /// whether the peer is on loopback. Administrative statements are refused
    /// on a connection that is not TLS, and the bootstrap token is accepted
    /// only over loopback, and over TLS — unless
    /// [`BoltServer::set_loopback_administers`] says plaintext from loopback
    /// may. Set by the server before any message is fed; both default to
    /// `false`, the refusing answer.
    pub fn set_transport(&mut self, tls: bool, loopback: bool) {
        self.auth.tls = tls;
        self.auth.loopback = loopback;
    }

    /// Whether plaintext from loopback keeps the local privileges:
    /// administrative statements, and the bootstrap token, without TLS
    /// (decision D11). A loopback peer is only an address, which a proxy or
    /// sidecar on the same host gives to remote traffic, so the server says
    /// so only under `profile = "development"` — and for a connection the
    /// program opened in-process, which crosses no socket. Defaults to
    /// `false`, the refusing answer.
    pub fn set_loopback_administers(&mut self, administers: bool) {
        self.auth.loopback_administers = administers;
    }

    /// Name, among the statements the next bytes finish, any whose handler
    /// alone takes at least `budget_us` (ledger L-2189): the slow threshold
    /// less the time those bytes waited for a worker. `None` names none.
    pub fn set_slow_budget_us(&mut self, budget_us: Option<u64>) {
        self.timer.named_after_us = budget_us;
    }

    /// What the handler measured of each statement the bytes just fed
    /// finished, in order (ledger L-2189). The list keeps its room for the
    /// next feed's, so a caller that drains every feed allocates nothing for
    /// timing once its busiest feed has been seen.
    pub fn drain_statement_timings(&mut self) -> std::vec::Drain<'_, StatementTiming> {
        self.timer.done.get_mut().drain(..)
    }

    /// The audit records the replies just produced depend on. The server
    /// releases those replies only once every ticket has resolved.
    pub fn take_audit_tickets(&mut self) -> Vec<crate::session::AuditTicket> {
        self.take_held_tickets().into_iter().map(|t| t.answer).collect()
    }

    /// [`BoltServer::take_audit_tickets`], each with the kind of event its
    /// record is: what the server counts a reply's wait by.
    pub fn take_held_tickets(&mut self) -> Vec<crate::session::HeldTicket> {
        std::mem::take(&mut self.auth.tickets)
    }

    /// The authenticated principal, if any.
    pub fn principal(&self) -> Option<&engram_authz::Principal> {
        self.auth.principal.as_ref()
    }

    /// What the storm rule keys a statement of this session's by (ledger
    /// L-2056): its principal's issuer and subject and `query`'s digest,
    /// hashed — never 0, which keys nothing. Nothing of the statement's text
    /// or of who sent it can be read back from it. 0 while no ceiling is
    /// governed: the engine meters nothing then, and reads no key.
    ///
    /// The digest lexes the text again, so it is kept for the session's
    /// last text, up to [`STORM_MEMO_TEXT_BYTES`]: a driver sends the same
    /// parameterised text statement after statement, and pays a comparison
    /// for it, not a lex and a hash on the path every point read takes
    /// (ledger L-2056's review).
    fn storm_key(&mut self, query: &str) -> u64 {
        if engram_graph::interp::MEMORY_MAX_MB.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            return 0;
        }
        let digest = storm_digest(&mut self.storm_digest, query);
        let mut h = blake3::Hasher::new();
        if let Some(p) = self.auth.principal.as_ref() {
            h.update(p.issuer().as_bytes());
            h.update(&[0]);
            h.update(p.subject().as_bytes());
        }
        h.update(&[0]);
        h.update(&digest);
        let bytes = h.finalize();
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes.as_bytes()[..8]);
        u64::from_le_bytes(word) | 1
    }

    /// What the server's memory lines name the statement about to run by
    /// (ledger L-2072): this connection, `query`, and when it began, kept on
    /// its meter while it runs; a line renders the text by its shape, never
    /// as it is. `None` while no ceiling is governed: the engine meters
    /// nothing then, and no line names a statement. The text is shared with
    /// the session's last, as the storm key's digest is
    /// ([`BoltServer::storm_key`]): a driver sends the same parameterised text
    /// statement after statement, and pays a comparison for it.
    fn statement_name(&mut self, query: &str) -> Option<std::sync::Arc<engram_graph::stmt_memory::StatementName>> {
        if engram_graph::interp::MEMORY_MAX_MB.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            return None;
        }
        let text = match self.statement_text.as_ref() {
            Some(t) if **t == *query => std::sync::Arc::clone(t),
            _ => {
                let t: std::sync::Arc<str> = std::sync::Arc::from(query);
                if query.len() <= STORM_MEMO_TEXT_BYTES {
                    self.statement_text = Some(std::sync::Arc::clone(&t));
                }
                t
            }
        };
        // Its digest's first bytes, from the storm key's memo of this text:
        // what a line of the engine's names it by (ledger L-2157).
        let full = storm_digest(&mut self.storm_digest, query);
        let mut digest = [0u8; 8];
        digest.copy_from_slice(&full[..8]);
        Some(std::sync::Arc::new(engram_graph::stmt_memory::StatementName {
            conn: self.connection_id,
            text,
            began_ms: wall_ms().unwrap_or(0),
            digest,
        }))
    }

    /// What the server's memory lines name an explicit transaction opened
    /// now by (ledger L-2072): this connection, and when it was opened. It
    /// names no statement, so no text: a line naming it names its
    /// connection alone. `None` while no ceiling is governed, as for a
    /// statement ([`BoltServer::statement_name`]).
    fn transaction_name(&self) -> Option<std::sync::Arc<engram_graph::stmt_memory::StatementName>> {
        if engram_graph::interp::MEMORY_MAX_MB.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            return None;
        }
        Some(std::sync::Arc::new(engram_graph::stmt_memory::StatementName {
            conn: self.connection_id,
            text: std::sync::Arc::from(""),
            began_ms: wall_ms().unwrap_or(0),
            digest: [0; 8],
        }))
    }

    /// Whether the session has authenticated — what ends its
    /// pre-authentication deadline and frees its unauthenticated slot.
    pub fn is_authenticated(&self) -> bool {
        self.auth.policy.is_some()
    }

    /// Verify a LOGON's credential off this session's thread (remediation
    /// plan H11). Once set, a LOGON the session would verify is decided as
    /// far as it can be without verifying — the audit trail's availability,
    /// the credential's size, the throttle — and the rest waits:
    /// [`BoltServer::take_pending_logon`] hands the server the
    /// credential, and the session answers nothing until
    /// [`BoltServer::deliver_logon`] brings its verdict. Off, the default, a
    /// LOGON is verified inline, as an embedding with no thread to spare
    /// wants.
    pub fn set_deferred_logon(&mut self, on: bool) {
        self.auth.defer = on;
    }

    /// The LOGON waiting to be verified, once: after a [`BoltServer::feed`]
    /// that deferred one, the server takes it here and verifies it with
    /// [`crate::PendingLogon::authenticate`] — or, with no room to,
    /// answers it [`crate::PendingLogon::unattempted`].
    pub fn take_pending_logon(&mut self) -> Option<crate::session::PendingLogon> {
        self.auth.handoff.take()
    }

    /// Deliver a deferred LOGON's verdict. The next [`BoltServer::feed`] —
    /// with no bytes, or with more — answers the LOGON and then every
    /// message that waited behind it. A verdict for a LOGON this session is
    /// not waiting on, one it produced before a LOGOFF or another
    /// session's, is ignored.
    pub fn deliver_logon(&mut self, verdict: crate::session::LogonVerdict) {
        let waiting = self.state == State::Authenticating
            && self.auth.verdict.is_none()
            && self.auth.pending.as_ref().is_some_and(|p| p.ticket == verdict.ticket);
        if waiting {
            self.auth.verdict = Some(verdict);
        } else {
            counted!("bolt.a verdict for no pending logon was ignored");
        }
    }

    /// Stop after each LOGON that succeeds, so the server can hold what the
    /// session runs next to its realm's share of the threads that serve it,
    /// now that the realm is known (remediation plan H11):
    /// [`BoltServer::feed`] returns once the LOGON is answered, what the
    /// client sent behind it waits in the session, and
    /// [`BoltServer::take_logged_on`] hands the server the realm. The next
    /// feed — with no bytes, or with more — carries on where it stopped.
    /// Without it, a statement pipelined behind a LOGON would run on the
    /// thread that answered the LOGON, before the server could count it to
    /// its realm. Off, the default, a feed answers everything it can.
    pub fn set_place_at_logon(&mut self, on: bool) {
        self.place_at_logon = on;
    }

    /// The realm the LOGON just answered has the session act in, once
    /// ([`BoltServer::acts_in`]). For a client before Bolt 5.1, its HELLO is
    /// its LOGON.
    pub fn take_logged_on(&mut self) -> Option<Realm> {
        self.logged_on.take()
    }

    /// Whether the client has sent bytes this session has not read: what it
    /// stopped before at a LOGON ([`BoltServer::set_place_at_logon`]).
    pub fn has_unread(&self) -> bool {
        !self.inbox.is_empty()
    }

    /// Hold the record of this session's opening, which happened at `at_ms`
    /// and is filed under `realm`, until the session's first record of its
    /// own, and write it just before that one, charged to the share it takes
    /// (ledger L-2134): a session that logs on has its opening charged to its
    /// realm's share with its login's record. Written as the connection
    /// arrived, an opening took its source's part of the share of every
    /// client not yet logged on — a few records in flight for every
    /// connection one address opens, so a pool's openings were dropped. One
    /// no record of the session's follows is the server's to write as the
    /// session ends ([`BoltServer::take_held_opening`]), before its closing.
    /// For a session that authenticates ([`BoltServer::set_security`]),
    /// whose records release it.
    pub fn hold_opening(&mut self, realm: Realm, at_ms: u64, event: engram_audit::AuditEvent) {
        self.held_opening = Some((realm, at_ms, event));
    }

    /// The opening [`BoltServer::hold_opening`] holds, if no record of the
    /// session's has written it yet: the realm it is filed under, when it
    /// happened, and the record.
    pub fn take_held_opening(&mut self) -> Option<(Realm, u64, engram_audit::AuditEvent)> {
        self.held_opening.take()
    }

    /// The realm this session acts in, from its LOGON to its LOGOFF
    /// (remediation plan H11, M28, M37, M41): the one it bound; for one bound
    /// to no graph, its principal's realm when it has just one — a tenant's
    /// administrator counts with its tenant — and otherwise the system
    /// realm. Without authentication, the realm HELLO routed it to. `None`
    /// before then, and after a LOGOFF. What the server charges the
    /// session's turns on its engine workers to, as the session itself
    /// charges its connection, its statements and its audit records.
    pub fn acts_in(&self) -> Option<Realm> {
        self.auth.acts_in
    }

    /// The realm whose statement timeout bounds this session's statements
    /// (decision D8): the one it acts in, as for every other share it is
    /// held to, and before LOGON the realm of its graph.
    fn statement_realm(&self) -> Realm {
        self.auth.acts_in.unwrap_or_else(|| self.at.graph().realm())
    }

    /// Whether this session may replay a follower's writes into `realm`
    /// (ledger L-2349): the `follower:<realm>` role, which only a principal's
    /// claims or a local account's roles give, never a GRANT (the security
    /// session's unit, `SessionPolicy::may_replay`).
    fn may_replay(&self, realm: Realm) -> bool {
        self.auth.policy.as_ref().is_some_and(|p| p.may_replay(realm))
    }

    /// The audit trail's record of a follower replay refused for want of the
    /// follower role of its graph's realm (ledger L-2349): at its BEGIN, or,
    /// the role taken since, at its COMMIT.
    fn audit_follower_replay_refused(&mut self) {
        let realm = self.at.graph().realm();
        let on = format!("{}/{}", realm.0, self.at.graph().namespace().0);
        self.audit_refusal(
            true,
            engram_audit::AuditEvent::denied(
                "FOLLOWER_REPLAY",
                engram_audit::SchemaName(on),
                engram_audit::StatementDigest([0; 32]),
            ),
        );
    }

    /// `f`, a follower replay's read or write of its record at BEGIN or COMMIT
    /// (ledger L-2349), under the session's statement view of its own
    /// coordinate, as a commit is run (`commit_resolved_untimed`): both come
    /// outside any statement, and a store that requires a key view refuses an
    /// access with none. Refused as a commit is where the keys cannot be
    /// resolved.
    fn under_the_session_view<R>(
        &self,
        f: impl FnOnce() -> Result<R, engram_graph::GraphError>,
    ) -> Result<R, engram_graph::GraphError> {
        let view = engram_store::KeyView::statement(self.at.coordinate(), &[]);
        if let Some(at_rest) = self.at.graph().at_rest() {
            if let Err(e) = at_rest.resolve(&view) {
                return Err(engram_graph::GraphError::Store(engram_store::StoreError::ReadRefused(e)));
            }
        }
        engram_store::with_key_view(view, f)
    }

    /// The stream a BEGIN naming `engram.follower` replays (ledger L-2349),
    /// or why it is refused: named with `engram.asOf` (a replay writes, and
    /// a point-in-time transaction reads the past), in read access mode, by
    /// a session with no identity, or by one without the follower role of
    /// its graph's realm. The stream is the session's own: its issuer and
    /// subject are part of what its rows are keyed by.
    fn follower_replay(
        &mut self,
        stream: &str,
        as_of: bool,
        read_only: bool,
    ) -> Result<engram_graph::follower::FollowerStream, (&'static str, String)> {
        if as_of {
            return Err((
                "Neo.ClientError.Request.Invalid",
                "a follower replay writes, and a point-in-time transaction reads the past: `engram.follower` and \
                 `engram.asOf` are not named together"
                    .into(),
            ));
        }
        if read_only {
            return Err((
                "Neo.ClientError.Request.Invalid",
                "`engram.follower`: a follower replay writes: begin it in write access mode".into(),
            ));
        }
        let realm = self.at.graph().realm();
        let Some((issuer, subject)) = self.principal().map(|p| (p.issuer().to_string(), p.subject().to_string()))
        else {
            sometimes!("bolt.a follower replay without an identity was refused", true);
            return Err((
                "Neo.ClientError.Security.Forbidden",
                "`engram.follower`: a follower replay is kept by the identity that replays it: this session has none"
                    .into(),
            ));
        };
        if !self.may_replay(realm) {
            sometimes!("bolt.a follower replay without the follower role was refused", true);
            self.audit_follower_replay_refused();
            return Err((
                "Neo.ClientError.Security.Forbidden",
                format!(
                    "`engram.follower`: this session may not replay a follower's writes: that needs the \
                     follower:{} role of the graph's realm",
                    realm.0
                ),
            ));
        }
        // The stream's digest is keyed by the namespace's name key wherever the store seals at rest, so it is computed
        // under the session's statement view, as the record's check and write are: outside one, a store that requires
        // key views refuses to open that key, and did, for the first replay after every boot (until some keyed work
        // happened to open it first).
        self.under_the_session_view(|| self.at.graph().follower_stream(&issuer, &subject, stream)).map_err(|e| match e {
            engram_graph::GraphError::BadPropertyValue(why) => {
                ("Neo.ClientError.Request.Invalid", format!("`engram.follower`: {why}"))
            }
            e => {
                let (code, what) = commit_failure(&e);
                (code, format!("`engram.follower`: {what}: {e}"))
            }
        })
    }

    /// The client certificate the transport verified for this connection.
    /// Set once, by the server, before any message is fed; `None` for a
    /// plaintext connection or a TLS client that presented no certificate.
    pub fn set_peer_identity(&mut self, peer: Option<PeerCert>) {
        self.peer = peer.map(std::sync::Arc::new);
        // What the lists said was said of the certificate before.
        self.revocation_asked.set(None);
    }

    /// The verified client certificate, if any.
    pub fn peer_identity(&self) -> Option<&PeerCert> {
        self.peer.as_deref()
    }

    /// The refusal of the message the session last answered by name and then
    /// closed on — one nested past the depth limit, read whole (the owner's
    /// decision of 2026-10-17, item 68) — taken once. The session's own
    /// reply names it to the client; this is the server's, to count and log
    /// as the wire refusal it is, as it does a [`WireError`] the session
    /// returns. `None` when the session closed on nothing so refused.
    pub fn take_wire_refusal(&mut self) -> Option<WireError> {
        self.refused_at_wire.take()
    }

    /// Hold a session that does not authenticate — one given no
    /// [`crate::SessionSecurity`] — to its connection's client certificate
    /// at every statement, as an authenticating session is held by its
    /// security: one that `revoked` says the revocation lists served now
    /// name, or whose chain's notAfter `clock` (Unix milliseconds) has
    /// passed, runs nothing more (remediation plan L1). For a server that
    /// requires a client certificate and authenticates nobody, mutual TLS
    /// is the only gate there is, and it must not stay open after its
    /// handshake for as long as the connection does. Its results are held to
    /// the certificate too (ledger L-1598): the result ledger's sweep
    /// releases them once a list names it, a PULL is refused from then on,
    /// and past its notAfter they drain as an expired credential's do, by
    /// `clock`.
    pub fn set_certificate_standing(
        &mut self,
        revoked: crate::session::CertificateRevoked,
        clock: std::sync::Arc<dyn Fn() -> u64 + Send + Sync>,
    ) {
        self.certificate_standing = Some((revoked, clock));
        self.revocation_asked.set(None);
    }

    /// Ask the revocation lists of this connection's client certificate
    /// once for each TLS configuration the server serves, which `served`
    /// names, rather than at every PULL, DISCARD and statement: what the
    /// lists say of a certificate changes only when they do, at a reload.
    /// The session asks again at the first check after `served` has changed.
    /// Without it, every check asks the lists.
    pub fn set_revocation_lists_served(&mut self, served: crate::session::RevocationListsServed) {
        self.revocation_lists_served = Some(served);
        self.revocation_asked.set(None);
    }

    /// Record on `audit` each statement a session that does not
    /// authenticate — one given no [`crate::SessionSecurity`] — is refused
    /// for its connection's client certificate
    /// ([`BoltServer::set_certificate_standing`]), as an authenticating
    /// session's refusal is recorded on its security's trail: the server
    /// keeps one, and mutual TLS is the only gate such a session has.
    pub fn set_certificate_audit(&mut self, audit: std::sync::Arc<dyn crate::session::AuditSink>) {
        self.certificate_audit = Some(audit);
    }

    /// The clock the trace header's `(wall)` figure is read from, in
    /// MICROseconds from any fixed origin — supplied by the adapter, which is
    /// the layer allowed to read a real clock.
    ///
    /// Without it the header reads the graph's injected wall clock, which the
    /// adapter stamps ONCE per message batch: t0 and t1 inside one statement
    /// are then the same value and every statement printed `0 ms (wall)` —
    /// the rare non-zero figure was a concurrent connection's stamp landing
    /// mid-statement. The header looked like a statement timer and was not,
    /// so a `{status: "pending"}` count that cost the client 4.8 ms against
    /// a probe of three ids could not be split between the engine and
    /// everything around it. The simulation sets no clock and keeps the
    /// injected one, so a traced run there stays reproducible.
    pub fn set_trace_clock(&mut self, clock: std::sync::Arc<dyn Fn() -> i64 + Send + Sync>) {
        self.trace_clock = Some(clock);
    }

    /// Microseconds now, from the adapter's clock when it supplied one, else
    /// from the graph's injected millisecond wall clock.
    fn trace_now_us(&self, graph: &Graph) -> Option<i64> {
        match &self.trace_clock {
            Some(clock) => Some(clock()),
            None => graph.wall_ms().map(|ms| ms.saturating_mul(1000)),
        }
    }

    /// [`run_stmt_counted`], with the statement's counters dumped when `trace` is on
    /// — [`BoltServer::set_trace_counters`] for every statement, or the
    /// [`TRACE_MARKER`] for this one. `query` is the statement's text, named
    /// by its shape at the head of the dump so a log holding several traces
    /// reads.
    /// What this session may do with the graph's encrypted properties: the
    /// `DECRYPT` and `SEARCH` its policy grants on each, by name. `None` —
    /// the graph encrypts nothing. With authentication off there is no one
    /// to withhold a column from, and every one is decrypted.
    fn column_grants(&self, graph: &Graph) -> Option<engram_graph::ColumnGrants> {
        use engram_authz::{Action, Resource};
        let catalog = graph.column_catalog();
        if catalog.columns.is_empty() {
            return None;
        }
        let Some(policy) = self.auth.policy.as_ref() else {
            return Some(engram_graph::ColumnGrants::all(&catalog));
        };
        let mut g = engram_graph::ColumnGrants::default();
        for name in catalog.columns.keys() {
            let r = Resource::Property {
                realm: graph.realm(),
                ns: graph.namespace(),
                property: name.clone(),
            };
            if policy.may(Action::Decrypt, &r) {
                g.decrypt.insert(name.clone());
            }
            if policy.may(Action::Search, &r) {
                g.search.insert(name.clone());
            }
        }
        Some(g)
    }

    /// Commit `txn` on `graph` under a key view of the session's coordinate,
    /// its keys resolved first (remediation plan M26): a commit seals what it
    /// publishes, and the sealer it makes to do so is made from the keys
    /// resolved here, never from a remote custodian asked under the store's
    /// sealer latch. A custodian that cannot answer refuses the commit with
    /// nothing published — rolled back — as keys unavailable.
    fn commit_resolved(
        &self,
        graph: &Graph,
        txn: GraphTxn,
    ) -> Result<(), (engram_graph::GraphError, Option<engram_store::ConflictInfo>)> {
        // Timed (ledger L-2189): a statement's attempt, or a COMMIT's.
        let from = elapsed_us();
        let wrote = txn.has_writes();
        let r = self.commit_resolved_untimed(graph, txn);
        let ended = match &r {
            Ok(()) => "answered",
            Err((_, Some(_))) => "error conflict",
            Err((_, None)) => "error graph",
        };
        self.timer.committed(from, wrote, self.at.coordinate(), ended);
        r
    }

    /// [`Self::commit_resolved`] of a COMMIT, registered as a running statement
    /// is, so that the watchdog and the connection's reader end one that walks
    /// the store or waits for its turn to (ledger L-2773): its result, and why
    /// it was stopped if it was. One that wrote nothing validates nothing, and
    /// is not registered. A stop that comes too late changes nothing: a commit
    /// that published is answered as one.
    fn commit_stoppable(
        &mut self,
        graph: &Graph,
        txn: GraphTxn,
        wrote: bool,
        tx_deadline: Option<crate::statements::Deadline>,
    ) -> (Committed, Option<crate::statements::StopReason>) {
        let realm = self.statement_realm();
        let running = self.statements.as_ref().filter(|_| wrote).map(|r| {
            r.begin_at(
                &mut self.statement_place,
                crate::statements::StatementStart {
                    connection: self.connection_id,
                    realm,
                    standing: self.auth.policy.as_ref().map(|p| std::sync::Arc::clone(p.standing())),
                    tx_deadline,
                    resets_handled: self.resets_handled,
                },
            )
        });
        let flag = running.as_ref().map(crate::statements::RunningStatement::flag);
        let committed = engram_graph::with_cancel(flag, || self.commit_resolved(graph, txn));
        (committed, running.and_then(crate::statements::RunningStatement::end))
    }

    /// Prepare `txn`'s schema statements for its COMMIT
    /// ([`engram_graph::Graph::prepare_schema_commit`], ledger L-2370) under a
    /// key view of the session's coordinate, its keys resolved first, as
    /// [`Self::commit_resolved`] commits: the constraints it builds read and
    /// seal what the commit would. On a refusal nothing it built stands.
    fn prepare_resolved(&self, graph: &Graph, txn: GraphTxn) -> Result<GraphTxn, engram_graph::GraphError> {
        let view = engram_store::KeyView::statement(self.at.coordinate(), &[]);
        if let Some(at_rest) = graph.at_rest() {
            if let Err(e) = at_rest.resolve(&view) {
                graph.rollback_owned(txn);
                return Err(engram_graph::GraphError::Store(engram_store::StoreError::ReadRefused(e)));
            }
        }
        engram_store::with_key_view(view, || graph.prepare_schema_commit(txn))
    }

    fn commit_resolved_untimed(
        &self,
        graph: &Graph,
        txn: GraphTxn,
    ) -> Result<(), (engram_graph::GraphError, Option<engram_store::ConflictInfo>)> {
        let view = engram_store::KeyView::statement(self.at.coordinate(), &[]);
        // Through the graph's loan, not a clone of the store's handle: a
        // count every worker's commits would write (ledger L-1461).
        if let Some(at_rest) = graph.at_rest() {
            if let Err(e) = at_rest.resolve(&view) {
                graph.rollback_owned(txn);
                return Err((
                    engram_graph::GraphError::Store(engram_store::StoreError::ReadRefused(e)),
                    None,
                ));
            }
        }
        engram_store::with_key_view(view, || graph.commit_owned_reporting(txn))
    }

    /// A statement of an explicit transaction that has written nothing, read
    /// at the transaction's snapshot (L-1088), with the transaction installed
    /// so what it reads is in the read set its `COMMIT` validates should it
    /// write later.
    ///
    /// While the graph stands as it did at the snapshot — no commit of its
    /// since, none publishing ([`Graph::stands_at`]) — the graph itself
    /// answers what the snapshot holds, with every cache it keeps. One that
    /// moved while the statement ran may have shown it part of a commit: its
    /// answer is dropped, with any export it recorded, and the statement read
    /// again at the snapshot. Once the graph has moved, the transaction reads
    /// a point-in-time view of it at the snapshot ([`Graph::view_at_snapshot`]),
    /// taken once and kept until it ends, under the live column catalogue as
    /// a `BEGIN {engram.asOf}`'s is. A statement that must run `once` — one
    /// that writes a file — reads that view from the start.
    #[allow(clippy::too_many_arguments)]
    fn read_at_snapshot(
        &mut self,
        graph: &std::sync::Arc<Graph>,
        txn: GraphTxn,
        at: engram_graph::SnapshotAt,
        once: bool,
        parsed: &engram_cypher::Stmt,
        params: BTreeMap<String, Value>,
        trace: bool,
        query: &str,
    ) -> (GraphTxn, Result<QueryResult, RunError>) {
        let held = self.txn_snapshot.as_ref().and_then(|s| s.held().view.clone());
        let mut txn = txn;
        if held.is_none() && !once && graph.stands_at(&at) {
            // What the statements before it decrypted, kept apart: an answer
            // dropped takes what it decrypted with it, and its record counted
            // the values of an answer never sent beside those of the one sent.
            let decrypted_before = self.column_report.borrow().clone();
            let (back, r) = graph.with_txn(txn, || self.run_traced(graph, parsed, params.clone(), trace, query));
            if graph.stands_at(&at) {
                return (back, r);
            }
            txn = back;
            counted!("bolt.a statement its graph moved under was read again at its transaction's snapshot");
            drop(r);
            drop(engram_graph::export::take_exports());
            *self.column_report.borrow_mut() = decrypted_before;
        }
        let view = match held {
            Some(view) => graph.view_refreshed(&view),
            None => {
                counted!("bolt.a read-only transaction read a view at its snapshot");
                graph.view_at_snapshot(&at).map(|(view, hold)| {
                    if let Some(snap) = self.txn_snapshot.as_ref() {
                        snap.held().hold = Some(hold);
                    }
                    std::sync::Arc::new(view)
                })
            }
        };
        let view = match view {
            Ok(view) => view,
            Err(e) => return (txn, Err(RunError::Graph(e))),
        };
        if let Some(snap) = self.txn_snapshot.as_ref() {
            snap.held().view = Some(std::sync::Arc::clone(&view));
        }
        graph.with_txn(txn, || self.run_traced(&view, parsed, params, trace, query))
    }

    /// [`BoltServer::describe_scoped`], registered as a running statement is,
    /// so that the watchdog and the connection's reader end a description
    /// too: `Err` with why it was stopped. A PROFILE is registered again as it
    /// runs.
    fn describe_stoppable(
        &mut self,
        parsed: &engram_cypher::Stmt,
        query: &str,
        params: &BTreeMap<String, Value>,
        tx_deadline: Option<crate::statements::Deadline>,
    ) -> Result<Result<engram_graph::explain::Plan, RunError>, crate::statements::StopReason> {
        let realm = self.statement_realm();
        let describing = self.statements.as_ref().map(|r| {
            r.begin_at(
                &mut self.statement_place,
                crate::statements::StatementStart {
                    connection: self.connection_id,
                    realm,
                    standing: self.auth.policy.as_ref().map(|p| std::sync::Arc::clone(p.standing())),
                    tx_deadline,
                    resets_handled: self.resets_handled,
                },
            )
        });
        self.say_what_runs(describing.as_ref(), query);
        let flag = describing.as_ref().map(crate::statements::RunningStatement::flag);
        let described = engram_graph::with_cancel(flag, || self.describe_scoped(parsed, params));
        match describing.and_then(crate::statements::RunningStatement::end) {
            Some(why) => Err(why),
            None => Ok(described),
        }
    }

    /// Run one statement under the session's column grants and the
    /// namespaces it may read, keeping what it decrypted for the audit trail.
    ///
    /// And under its key view (remediation plan NEW-1): the coordinate the
    /// session was bound to, read and written, and the namespaces authorized
    /// for this statement, read only — the federation's, beside which it is
    /// built. The store holds every read, write and key open of the
    /// statement to it, on its morsel workers too; the engine first checks
    /// that the graph it runs on is one the view names.
    /// `parsed`'s plan (ledger L-2195), described as its run would read the
    /// graph: under its key view, its access scope and its federation, on
    /// its transaction's point-in-time view where it has one. Nothing runs,
    /// nothing is written, no lock is taken and no index is built.
    fn describe_scoped(
        &self,
        parsed: &engram_cypher::Stmt,
        params: &BTreeMap<String, Value>,
    ) -> Result<engram_graph::explain::Plan, RunError> {
        let graph = std::sync::Arc::clone(self.at.graph());
        let on: &Graph = self.as_of.as_deref().unwrap_or(&graph);
        let sources: Vec<(Realm, Namespace)> = match self.statement_federation.as_deref().map(|f| f.view()) {
            Some(engram_graph::FederationView::Overlay { system, .. }) => system.to_vec(),
            _ => Vec::new(),
        };
        let view = engram_store::KeyView::statement(self.at.coordinate(), &sources);
        if let Some(at_rest) = on.at_rest() {
            if let Err(e) = at_rest.resolve(&view) {
                return Err(RunError::Graph(engram_graph::GraphError::Store(
                    engram_store::StoreError::ReadRefused(e),
                )));
            }
        }
        engram_store::with_key_view(view, || {
            engram_graph::with_access(self.statement_access.clone(), || {
                engram_graph::with_federation(self.statement_federation.clone(), || {
                    engram_graph::explain::describe(on, parsed, params)
                })
            })
        })
    }

    fn run_traced(
        &self,
        graph: &Graph,
        parsed: &engram_cypher::Stmt,
        params: BTreeMap<String, Value>,
        trace: bool,
        query: &str,
    ) -> Result<QueryResult, RunError> {
        let sources: Vec<(Realm, Namespace)> = match self.statement_federation.as_deref().map(|f| f.view()) {
            Some(engram_graph::FederationView::Overlay { system, .. }) => system.to_vec(),
            _ => Vec::new(),
        };
        let view = engram_store::KeyView::statement(self.at.coordinate(), &sources);
        // Its keys, resolved now — before it touches the store, with no store
        // latch held — and carried in the view (remediation plan M26): under
        // a remote custodian this is where the statement waits on it, and
        // inside the statement a key missed is refused, never fetched. A
        // custodian that cannot answer refuses the statement here,
        // transiently, as keys unavailable. Through the graph's loan of its
        // store's encryption at rest, not a clone of the store's handle,
        // whose count every worker's statements would write — with no keys
        // at rest, for nothing (ledger L-1461).
        if let Some(at_rest) = graph.at_rest() {
            if let Err(e) = at_rest.resolve(&view) {
                return Err(RunError::Graph(engram_graph::GraphError::Store(
                    engram_store::StoreError::ReadRefused(e),
                )));
            }
        }
        // The positions it hands out — a pin's, a cursor — sealed for this
        // session's realm as its bookmarks are (A6, A5), by the session's
        // own, lent (ledger L-1762); a session with no security gets the
        // clear forms its bookmarks already have.
        let sealed = self.sealed_positions.as_ref();
        if let Some(p) = sealed {
            p.lend(graph.realm());
        }
        let positions = sealed.map(|p| std::sync::Arc::clone(p) as std::sync::Arc<dyn engram_graph::positions::Positions>);
        // Who is asking, for an embedding provider's audit line (D6).
        let caller = std::sync::Arc::new(engram_graph::embed::EmbedCaller {
            principal: self
                .auth
                .principal
                .as_ref()
                .map(|p| engram_observe::ClientText::new(format!("{}@{}", p.subject(), p.issuer()))),
            realm: graph.realm().0,
            namespace: graph.namespace().0,
            connection: self.connection_id,
        });
        self.pending_identities.set(None);
        // The follower its follower procedures act for (ledger L-2349): this
        // session's identity, where it holds the follower role of the graph's
        // realm; none otherwise, and they refuse. None inside a follower
        // replay either: its statements came from the follower's log
        // (`authorize` refuses a follower procedure there first).
        let in_replay = self.txn_snapshot.as_ref().is_some_and(|s| s.follower.is_some());
        // And the clock the replay names, for this statement's run alone
        // (ledger L-2666): the transaction holds it, and it ends with it.
        // The run is the whole of the statement's evaluation: it returns its
        // result whole, which its stream holds (`OpenResult::new`, in
        // `open_stream`), and a PULL or DISCARD, of any `n` and any `qid`,
        // only encodes rows already made (`pull`). No row is evaluated after
        // this call, so none reads a clock outside it.
        let clock_at = self.txn_snapshot.as_ref().and_then(|s| s.clock_at);
        let follower = self
            .auth
            .principal
            .as_ref()
            .filter(|_| !in_replay && self.may_replay(graph.realm()))
            .map(|p| (p.issuer().to_string(), p.subject().to_string()));
        // And whether the statement is a replay's (ledger L-2378): there a
        // `CALL { … } IN TRANSACTIONS` runs as one CALL of the replay's
        // transaction, which commits with the replay's seq.
        let ran = engram_store::with_key_view(view, || {
            engram_graph::with_statement_clock(clock_at, || {
            engram_graph::follower::with_replay(in_replay, || {
            engram_graph::follower::with_follower(follower, || {
            engram_graph::positions::with_positions(positions, || {
            engram_graph::embed::with_embed_caller(Some(caller), || {
            engram_graph::with_access(self.statement_access.clone(), || {
                engram_graph::with_write_scope(self.statement_write.clone(), || {
                    engram_graph::with_federation(self.statement_federation.clone(), || {
                        let callable = self.callable.borrow().clone();
                        let ran = engram_graph::with_callable(callable, || {
                            self.run_traced_columns(graph, parsed, params, trace, query)
                        });
                        // Its nodes' imported identities, read here, under
                        // its own view (ledger L-2348).
                        if let Ok(result) = &ran {
                            self.pending_identities.set(node_identities_of(graph, result));
                        }
                        ran
                    })
                })
            })
            })
            })
            })
            })
            })
        });
        // The lost entity a replay's statement met, for its failure to name;
        // this statement's alone.
        self.replay_lost.set(engram_graph::follower::take_replay_lost());
        // A position it could not open for want of the bookmark key, for its
        // refusal to name as that outage; this statement's alone, so nothing
        // an earlier statement left is taken for it.
        self.position_key_unavailable
            .set(sealed.and_then(|p| p.unavailable.lock().unwrap_or_else(|e| e.into_inner()).take()));
        ran
    }

    fn run_traced_columns(
        &self,
        graph: &Graph,
        parsed: &engram_cypher::Stmt,
        params: BTreeMap<String, Value>,
        trace: bool,
        query: &str,
    ) -> Result<QueryResult, RunError> {
        // With nothing encrypted as it begins, the statement is still run
        // under the catalogue it began under — with no key and no grant — so
        // a property an `ENCRYPT` installs while it runs, whose `DECRYPT` the
        // session was never asked about, refuses it as one to run again
        // rather than reading as absent (ledger L-1899). On a store that does
        // not seal, nothing is ever encrypted, and nothing is installed.
        let grants = self.column_grants(graph).unwrap_or_default();
        // Every parameter is a client's, which cannot send an entity
        // (`decode_client_value`).
        let run = || engram_graph::with_a_clients_params(|| self.run_traced_inner(graph, parsed, params, trace, query));
        let mut report = engram_graph::ColumnReport::default();
        let ran = graph.with_columns_in(&grants, None, &mut report, run);
        self.column_report.borrow_mut().add(report);
        ran.unwrap_or_else(|e| Err(RunError::Graph(e)))
    }

    /// What this session may see and write of `graph` below the statement,
    /// from its policy: `None` for either — the whole graph, or no policy at
    /// all. Resolved once for the graph and the policy's compilation, never
    /// per statement: the policy stands between compilations, and a
    /// catalogue change compiles it again at the next statement boundary,
    /// whose scopes are then resolved afresh (remediation plan V12). Each
    /// resolution reads every one of the session's label and type grants.
    fn scopes(&self, graph: &Graph) -> ResolvedScopes {
        let Some(policy) = self.auth.policy.as_ref() else {
            return (None, None);
        };
        let key = (graph.realm(), graph.namespace());
        let mut kept = self.scopes.borrow_mut();
        if kept.compiled != self.auth.compiled {
            kept.by_graph.clear();
            kept.compiled = self.auth.compiled;
        }
        if let Some(resolved) = kept.by_graph.get(&key) {
            return resolved.clone();
        }
        counted!("bolt.statement scopes resolved from the policy");
        let s = policy.scope(key.0, key.1);
        let access = (!s.is_whole()).then(|| {
            std::sync::Arc::new(engram_graph::AccessScope {
                labels: engram_graph::Visibility {
                    only: s.labels_only,
                    hidden: s.labels_hidden,
                },
                types: engram_graph::Visibility {
                    only: s.types_only,
                    hidden: s.types_hidden,
                },
                denied_props: s.props_denied,
            })
        });
        let w = policy.write_scope(key.0, key.1);
        let write = (!w.is_whole()).then(|| std::sync::Arc::new(engine_write_scope(w)));
        if kept.by_graph.len() >= SCOPES_KEPT {
            kept.by_graph.clear();
        }
        kept.by_graph.insert(key, (access.clone(), write.clone()));
        (access, write)
    }

    /// What this session may see of `graph` below the statement
    /// ([`Self::scopes`]): `None` — the whole graph, or no policy at all.
    fn access_scope(&self, graph: &Graph) -> Option<std::sync::Arc<engram_graph::AccessScope>> {
        let access = self.scopes(graph).0;
        if access.is_some() {
            counted!("bolt.statements held to a scope below the graph");
        }
        access
    }

    /// What this session may write of `graph` below the statement
    /// ([`Self::scopes`]): `None` — the whole graph, or no policy at all.
    fn write_scope(&self, graph: &Graph) -> Option<std::sync::Arc<engram_graph::WriteScope>> {
        let write = self.scopes(graph).1;
        if write.is_some() {
            counted!("bolt.statements held to a write scope below the graph");
        }
        write
    }

    /// The namespaces `parsed` reads besides the session's graph, as a
    /// federation for the engine: `Ok(Some(None))` when it reads none,
    /// `Ok(Some(Some(f)))` when every one resolved and was authorized, and
    /// `Ok(None)` when one was refused — the failure written and the denial
    /// on the record. Each source is resolved by the server and authorized
    /// on its own, so a grant on one namespace reads no other.
    #[allow(clippy::option_option)]
    fn federation_for(
        &mut self,
        parsed: &engram_cypher::Stmt,
        query: &str,
        params: &BTreeMap<String, Value>,
        out: &mut Vec<u8>,
    ) -> Result<Option<Option<std::sync::Arc<engram_graph::Federation>>>, WireError> {
        let engram_cypher::Stmt::Query(q) = parsed else {
            return Ok(Some(None));
        };
        let own = self.at.graph().namespace();
        let named: Vec<u32> = q.namespaces_used().into_iter().filter(|n| *n != own.0).collect();
        if named.is_empty() {
            return Ok(Some(None));
        }
        // A follower replay (ledger L-2349) is the session's own graph's
        // writes alone: it reads no other namespace, so nothing outside the
        // graph its applied record is kept in decides what it writes.
        if self.txn_snapshot.as_ref().is_some_and(|s| s.follower.is_some()) {
            sometimes!("bolt.a follower replay's statement naming another namespace was refused", true);
            self.fail(
                out,
                "Neo.ClientError.Request.Invalid",
                "a follower replay runs on its session's own graph alone: a statement in it names no other namespace",
            )?;
            return Ok(None);
        }
        let realm = self.at.graph().realm();
        let mut sources = Vec::new();
        let mut system = Vec::new();
        // A file export inside an arm that reads another namespace runs on
        // that namespace (`federation::run_arm`), and the file holds its data:
        // the EXPORT grant the statement authorization asks of the session's
        // own graph is asked of each namespace it reads too, a deny on one of
        // them included (the security plan's NEW-11). Asked of every source
        // when the statement writes any file, wherever in it the call stands —
        // a statement text a call runs included, which runs under this
        // statement's federation: the direction that refuses too much, never
        // too little.
        let writes_file = |s: &engram_cypher::Stmt| s.effects().procedures.contains("engram.export.file");
        let exports_file = writes_file(parsed)
            || inner_statements(parsed, params).is_ok_and(|inner| inner.iter().any(|(s, _)| writes_file(s)));
        // And LOAD CSV in such an arm reads that namespace's files: its IMPORT.
        let reads_csv = |s: &engram_cypher::Stmt| s.effects().procedures.contains("engram.load.csv");
        let loads_csv = reads_csv(parsed)
            || inner_statements(parsed, params).is_ok_and(|inner| inner.iter().any(|(s, _)| reads_csv(s)));
        for ns in named {
            let resolved = match self.sources.as_ref() {
                Some(resolve) => resolve(realm, Namespace(ns)).ok(),
                None => None,
            };
            // One message whether the namespace does not exist, belongs to
            // another tenant or is simply not granted: none of the three is
            // this session's to learn.
            let refuse = |this: &mut Self, out: &mut Vec<u8>, on: String| -> Result<(), WireError> {
                sometimes!("bolt.a read of another namespace was refused", true);
                this.audit_refusal(
                    true,
                    engram_audit::AuditEvent::denied(
                        "READ",
                        engram_audit::SchemaName(on),
                        engram_audit::StatementDigest(crate::session::statement_digest(query)),
                    ),
                );
                this.fail(
                    out,
                    "Neo.ClientError.Security.Forbidden",
                    &format!("namespace {ns} is not open to this session"),
                )
            };
            let Some(g) = resolved else {
                refuse(self, out, format!("?/{ns}"))?;
                return Ok(None);
            };
            let (r, n) = (g.realm(), g.namespace());
            if let Some(p) = self.auth.policy.as_ref() {
                if !p.may_read_ns(r, n) {
                    refuse(self, out, format!("{}/{}", r.0, n.0))?;
                    return Ok(None);
                }
                // Named: the session may read this namespace, so that it
                // exists is already its to know.
                if loads_csv && !p.may(engram_authz::Action::Import, &engram_authz::Resource::Namespace(r, n)) {
                    counted!("bolt.CSV files of another namespace refused for want of IMPORT");
                    self.audit_refusal(
                        true,
                        engram_audit::AuditEvent::denied(
                            "IMPORT",
                            engram_audit::SchemaName(format!("{}/{}", r.0, n.0)),
                            engram_audit::StatementDigest(crate::session::statement_digest(query)),
                        ),
                    );
                    self.fail(
                        out,
                        "Neo.ClientError.Security.Forbidden",
                        &format!(
                            "this session is not permitted to use LOAD CSV in a statement that reads namespace {ns}: \
                             there it reads that graph's files on the server, which needs the IMPORT grant on it"
                        ),
                    )?;
                    return Ok(None);
                }
                if exports_file && !p.may(engram_authz::Action::Export, &engram_authz::Resource::Namespace(r, n)) {
                    counted!("bolt.file exports of another namespace refused for want of EXPORT");
                    self.audit_refusal(
                        true,
                        engram_audit::AuditEvent::denied(
                            "EXPORT",
                            engram_audit::SchemaName(format!("{}/{}", r.0, n.0)),
                            engram_audit::StatementDigest(crate::session::statement_digest(query)),
                        ),
                    );
                    self.fail(
                        out,
                        "Neo.ClientError.Security.Forbidden",
                        &format!(
                            "this session is not permitted to call `engram.export.file` in a statement that reads \
                             namespace {ns}: a file export there writes that graph's data to a file on the server, \
                             which needs the EXPORT grant on it"
                        ),
                    )?;
                    return Ok(None);
                }
            }
            let grants = self.column_grants(&g).unwrap_or_default();
            let scope = self.access_scope(&g);
            system.push((r, n));
            sources.push(engram_graph::Source::new(g, grants).with_scope(scope));
        }
        let view = engram_graph::FederationView::Overlay {
            primary: (realm, own),
            system: system.into(),
        };
        match engram_graph::Federation::new(view, sources) {
            Ok(f) => {
                counted!("bolt.statements that read another namespace");
                Ok(Some(Some(std::sync::Arc::new(f))))
            }
            Err(e) => {
                self.fail(out, "Neo.ClientError.Security.Forbidden", &e)?;
                Ok(None)
            }
        }
    }

    /// `AUDIT READS` for the columns a statement decrypted in the namespaces
    /// it read besides its own: one record per audited column, naming the
    /// source it came from. `false` — the trail refused one.
    fn audit_source_reads(&mut self, fed: &engram_graph::Federation, query: &str) -> bool {
        let mut taken = true;
        for ((r, n), report) in fed.take_reports() {
            let Some(catalog) = fed.source_catalog(n) else {
                continue;
            };
            for (property, rows) in report.decrypted {
                if report.audited.contains(&property) || catalog.columns.get(&property).is_some_and(|c| c.audit_reads) {
                    counted!("bolt.audited encrypted column reads recorded");
                    taken &= self.audit(
                        true,
                        engram_audit::AuditEvent::DataAccess {
                            property: engram_audit::SchemaName(format!("{}/{}/{property}", r.0, n.0)),
                            rows,
                            statement: engram_audit::StatementDigest(crate::session::statement_digest(query)),
                        },
                    );
                }
            }
        }
        taken
    }

    /// Every export the statement made (`engram.export.nodes`,
    /// `engram.export.relationships`, `engram.export.file`): one record each,
    /// a data access naming the graph, the label — or the relationship type,
    /// as `[:TYPE]` — how many rows, where they went and the encrypted
    /// properties that left decrypted — whatever the columns' own `AUDIT
    /// READS` says. `false` — the trail refused one.
    ///
    /// A file goes out only with its record: the sink made it durable under
    /// its name before the statement returned, so a file whose record the
    /// trail refuses is removed here, before the statement fails as the
    /// trail's unavailability — never left in the export directory, possibly
    /// in the clear, with nothing on the record.
    fn audit_exports(&mut self, query: &str) -> bool {
        let mut taken = true;
        for e in engram_graph::export::take_exports() {
            let graph = format!("{}/{}", e.realm.0, e.ns.0);
            let (to, file) = match &e.to {
                engram_graph::export::ExportDestination::Client => ("client".to_string(), None),
                engram_graph::export::ExportDestination::SealedFile { path, key } => {
                    (format!("sealed file {path}, under {key}"), Some(path.clone()))
                }
                engram_graph::export::ExportDestination::CleartextFile { path, note } => (
                    match note {
                        Some(n) => format!("cleartext file {path} ({n})"),
                        None => format!("cleartext file {path}"),
                    },
                    Some(path.clone()),
                ),
            };
            counted!("bolt.exports recorded");
            let recorded = self.audit(
                true,
                engram_audit::AuditEvent::Export(Box::new(engram_audit::ExportAccess {
                    decrypted: e
                        .decrypted
                        .iter()
                        .map(|p| engram_audit::SchemaName(format!("{graph}/{p}")))
                        .collect(),
                    graph: engram_audit::SchemaName(graph),
                    // The label, or a relationship type as `[:TYPE]`.
                    label: engram_audit::SchemaName(e.subject()),
                    rows: e.rows,
                    to,
                    statement: engram_audit::StatementDigest(crate::session::statement_digest(query)),
                })),
            );
            if let (false, Some(path)) = (recorded, file) {
                counted!("bolt.file exports withdrawn because their record was refused");
                match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    // The statement fails either way; the operator is told
                    // which file is there off the record.
                    Err(e) => engram_observe::log_warn!(
                        "[engram-bolt] the export file {path} was written and its audit record refused, and it \
                         could not be removed ({e}): it is on the disk with nothing on the record — remove it"
                    ),
                }
            }
            taken &= recorded;
        }
        taken
    }

    /// Every CSV file the statement opened or was refused (`LOAD CSV`): one
    /// record each, a data access naming the graph and the file, how much was
    /// read of it and how that ended. `false`: the trail refused one.
    ///
    /// What a file held beyond its headers is left out of the rows, as in
    /// Neo4j, and no client is told: the log says it, a line for each kind and
    /// statement, with a count and a line's number and nothing of the file.
    fn audit_imports(&mut self, query: &str) -> bool {
        let made = engram_graph::load_csv::take_imports();
        made.is_empty() || self.record_imports(made, engram_audit::StatementDigest(crate::session::statement_digest(query)))
    }

    fn record_imports(&mut self, made: Vec<engram_graph::load_csv::ImportRecord>, by: engram_audit::StatementDigest) -> bool {
        let (mut taken, mut left_out, mut first, mut same_headers) = (true, 0u64, None, 0u64);
        for i in made {
            left_out = left_out.saturating_add(i.left_out);
            same_headers = same_headers.max(i.same_headers);
            if i.left_out > 0 {
                first = first.or(Some(i.left_out_first));
            }
            counted!("bolt.CSV files opened or refused recorded");
            taken &= self.audit(
                true,
                import_event(i, "", by),
            );
        }
        let now = wall_ms().unwrap_or(0);
        if let Some(line) = first {
            if let Some(before) = CSV_LINES.has_a_line("left out", now) {
                engram_observe::log_line!(
                    "[load_csv] {left_out} records have more fields than the headers; what is beyond is left out, the \
                     first at line {line} ({before} more statements so since the last such line)"
                );
            }
        }
        if same_headers > 0 {
            if let Some(before) = CSV_LINES.has_a_line("same headers", now) {
                engram_observe::log_line!(
                    "[load_csv] {same_headers} headers are the same as a later one; the last of them holds the field \
                     ({before} more statements so since the last such line)"
                );
            }
        }
        taken
    }

    /// Record the files a statement before this one on this thread opened and
    /// did not live to record. The thread is shared, so whose statement it was
    /// isn't known, and this session's principal is most likely another's: the
    /// record names nobody and no connection, stands under the realm whose file
    /// it was, and is charged as the server's own records are, to no tenant's
    /// share. A trail that refuses it refuses this session nothing.
    fn record_imports_left_behind(&self, left: Vec<engram_graph::load_csv::ImportRecord>) {
        let (files, mut refused) = (left.len(), 0usize);
        if let Some(sec) = self.security.as_deref() {
            for i in left {
                counted!("bolt.CSV files a statement left unrecorded were recorded by the next");
                let realm = i.realm;
                let event = import_event(
                    i,
                    "left by a statement that did not come to its end: ",
                    engram_audit::StatementDigest([0; 32]),
                );
                let charge = crate::session::Charge::once(crate::session::AuditShare::Realm(engram_authz::SYSTEM_REALM));
                if sec.audit.record_charged(crate::session::NO_CONNECTION, realm, None, charge, event).is_err() {
                    refused += 1;
                }
            }
        }
        if let Some(before) = CSV_LINES.has_a_line("left unrecorded", wall_ms().unwrap_or(0)) {
            engram_observe::log_line!(
                "[load_csv] {files} files were opened by a statement that did not come to its end: they are recorded \
                 now, without who opened them, and the audit trail refused {refused} of them ({before} more statements \
                 so since the last such line)"
            );
        }
    }

    /// `AUDIT READS`: one record per audited column the statement returned
    /// decrypted, with how many values it opened. `false` — the trail
    /// refused one.
    fn audit_column_reads(&mut self, query: &str) -> bool {
        let report = std::mem::take(&mut *self.column_report.borrow_mut());
        if report.decrypted.is_empty() {
            return true;
        }
        let catalog = self.at.graph().column_catalog();
        let at = format!("{}/{}", self.at.graph().realm().0, self.at.graph().namespace().0);
        let mut taken = true;
        for (property, rows) in report.decrypted {
            if report.audited.contains(&property) || catalog.columns.get(&property).is_some_and(|c| c.audit_reads) {
                counted!("bolt.audited encrypted column reads recorded");
                taken &= self.audit(
                    true,
                    engram_audit::AuditEvent::DataAccess {
                        property: engram_audit::SchemaName(format!("{at}/{property}")),
                        rows,
                        statement: engram_audit::StatementDigest(crate::session::statement_digest(query)),
                    },
                );
            }
        }
        taken
    }

    fn run_traced_inner(
        &self,
        graph: &Graph,
        parsed: &engram_cypher::Stmt,
        params: BTreeMap<String, Value>,
        trace: bool,
        query: &str,
    ) -> Result<QueryResult, RunError> {
        if !trace {
            return run_stmt_counted(graph, parsed, params).map(|(r, counts)| {
                self.pending_counts.set(Some(counts));
                r
            });
        }
        // Time from the adapter's clock when it supplied one (see
        // `set_trace_clock`), else the graph's INJECTED wall clock — never a
        // direct `Instant` read here: the simulation owns time, and a clock
        // it cannot see makes a run unreproducible (clippy.toml disallows the
        // direct read for exactly that reason).
        let t0 = self.trace_now_us(graph);
        let (out, trace) = engram_observe::with_trace(|| run_stmt_counted(graph, parsed, params));
        let out = out.map(|(r, counts)| {
            self.pending_counts.set(Some(counts));
            r
        });
        let elapsed_us = match (t0, self.trace_now_us(graph)) {
            (Some(a), Some(b)) => Some(b.saturating_sub(a)),
            _ => None,
        };
        self.last_engine_us.set(elapsed_us);
        let elapsed_ms = elapsed_us.map_or(-1.0, |us| us as f64 / 1000.0);
        let mut rows: Vec<(u64, &str)> = trace
            .counters()
            .iter()
            .map(|(k, v)| (*v, k.as_str()))
            .collect();
        rows.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
        // The statement by its shape: the marker is the CLIENT's, so what
        // this header writes is what a client can put in the operator's log.
        let mut head = LineHead::new("[trace-counters] conn ")
            .number(self.connection_id)
            .words(" — ")
            .number(rows.len() as u64)
            .words(" distinct, ")
            .decimal(elapsed_ms, 3)
            .words(" ms (wall");
        if let Some(us) = self.last_parse_us.get() {
            head = head.words("; parse ").decimal(us as f64 / 1000.0, 3).words(" ms");
        }
        let head = head.words("): ");
        log_statement(&StatementLine::new(head, query, self.trace_form(), TRACE_HEADER_CHARS));
        for (v, k) in rows.iter().take(TRACE_COUNTERS_NAMED) {
            engram_observe::log_debug!("[trace-counters]   {v:>14}  {k}");
        }
        // THE EVENTS TOO, aggregated by (tag, name). A `sometimes!`/`always!`
        // records an event and no counter, so a site that fires per row is
        // INVISIBLE above while costing a `String` allocation per firing under
        // the trace. LSQB q2 took 35 s traced for the same 5.09M counted
        // operations that took its single-path spelling 3 s, and this is the
        // only instrument that can name the site doing that.
        let mut by_site: BTreeMap<(String, &str), u64> = BTreeMap::new();
        for e in trace.events() {
            *by_site
                .entry((format!("{:?}", e.tag), e.name.as_str()))
                .or_insert(0) += 1;
        }
        let mut sites: Vec<(u64, (String, &str))> =
            by_site.into_iter().map(|(k, v)| (v, k)).collect();
        sites.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        engram_observe::log_debug!(
            "[trace-events] conn {} — {} events, {} distinct sites",
            self.connection_id,
            trace.events().len(),
            sites.len()
        );
        for (v, (tag, name)) in sites.iter().take(20) {
            engram_observe::log_debug!("[trace-events]   {v:>14}  {tag:<16} {name}");
        }
        out
    }

    /// A session over a Graph SHARED with other sessions on the same
    /// thread. A server's label memberships, count store, vector indexes,
    /// degree tables and memo caches live in the Graph, not the store: a
    /// Graph per connection rebuilt every one of them per connection (18 s
    /// of membership rebuild on a new connection's first count, 115 s of
    /// HNSW on its first vector query, on the production export), and an
    /// index created on one connection did not exist on the next.
    pub fn shared(graph: std::sync::Arc<Graph>) -> BoltServer {
        let constant = std::sync::Arc::clone(&graph);
        BoltServer {
            at: Standing::new(graph),
            stands: ends::Stands::default(),
            databases: None,
            told: None,
            callable: Default::default(),
            resolver: std::sync::Arc::new(move |_, _| Ok(std::sync::Arc::clone(&constant))),
            peer: None,
            certificate_standing: None,
            revocation_lists_served: None,
            revocation_asked: std::cell::Cell::new(None),
            certificate_audit: None,
            held_opening: None,
            refused_at_wire: None,
            state: State::Handshake,
            version: (0, 0),
            inbox: Vec::new(),
            assembling: Vec::new(),
            streams: BTreeMap::new(),
            next_qid: 0,
            in_explicit_tx: false,
            read_only_tx: false,
            txn: TxnSlot::default(),
            as_of: None,
            txn_snapshot: None,
            txn_point: 0,
            txn_writes: TxnWrites::default(),
            max_message_bytes: MAX_MESSAGE_BYTES,
            server_agent: DEFAULT_SERVER_AGENT.to_string(),
            serving_hint: None,
            connection_id: 0,
            statement_place: None,
            client_connection_id: None,
            trace_statements: false,
            trace_counters: false,
            trace_statement_text: false,
            trace_marker: false,
            trace_clock: None,
            last_parse_us: std::cell::Cell::new(None),
            timer: StatementTimer::default(),
            trace_entry_us: std::cell::Cell::new(None),
            trace_decode_us: std::cell::Cell::new(None),
            last_engine_us: std::cell::Cell::new(None),
            pending_summary: None,
            pending_counts: std::cell::Cell::new(None),
            pending_identities: Default::default(),
            describing: false,
            column_report: Default::default(),
            position_key_unavailable: Default::default(),
            replay_lost: Default::default(),
            sealed_positions: None,
            scopes: Default::default(),
            retry_after_ms: None,
            took_effect: None,
            batches_committed: Default::default(),
            storm_digest: None,
            statement_text: None,
            refusal: None,
            sources: None,
            open_databases: None,
            statement_federation: None,
            statement_access: None,
            statement_write: None,
            manifest: false,
            statement_cache: None,
            type_check: None,
            verdicts: crate::type_check::Verdicts::new(),
            growth_report: true,
            growth_exact: false,
            security: None,
            auth: Auth::default(),
            statements: None,
            tx_deadline: None,
            resets_handled: 0,
            place_at_logon: false,
            logged_on: None,
        }
    }

    /// The negotiated (major, minor), once past the handshake.
    pub fn version(&self) -> (u8, u8) {
        self.version
    }

    /// THE FAILURE FOR A STATEMENT THAT ENDED IN A PANIC (ledger L-2268), as
    /// the bytes of one message for this connection: [`PANIC_CODE`] and
    /// [`PANIC_MESSAGE`], in the form the negotiated version reads. `None`
    /// before a version is negotiated, when no message could be read.
    ///
    /// It reads the negotiated version and nothing else, and changes
    /// nothing: a panic leaves the session's state of unknown validity, so
    /// its caller sends these bytes and ends the session, feeding it no
    /// more.
    #[must_use]
    pub fn failure_after_a_panic(&self) -> Option<Vec<u8>> {
        if self.version == (0, 0) {
            return None;
        }
        let meta = failure_meta(self.version, PANIC_CODE, PANIC_MESSAGE, None);
        let mut out = Vec::new();
        self.send(&mut out, MSG_FAILURE, vec![Pack::Value(Value::Map(meta))]).ok()?;
        Some(out)
    }

    /// Whether the connection is closed.
    pub fn closed(&self) -> bool {
        self.state == State::Closed
    }

    /// The graph this session runs against — the adapter injects the wall
    /// clock through it.
    pub fn graph(&self) -> &Graph {
        self.at.graph()
    }

    /// Feed bytes from the peer; returns bytes to send back.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>, WireError> {
        let r = self.feed_bytes(bytes);
        // A message being assembled goes with the session's refusal or its
        // close (ledger L-2399): nothing holds its chunks past them.
        if r.is_err() || self.state == State::Closed {
            self.assembling = Vec::new();
        }
        r
    }

    fn feed_bytes(&mut self, bytes: &[u8]) -> Result<Vec<u8>, WireError> {
        self.inbox.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            // A LOGON answered, for the server to place the session before
            // anything behind it runs (`set_place_at_logon`).
            if self.place_at_logon && self.logged_on.is_some() {
                return Ok(out);
            }
            match self.state {
                State::Handshake => {
                    // A wrong magic is refusable at FOUR bytes — waiting for
                    // the full 20 would leave a misdirected HTTP client (or
                    // anything else) hanging instead of failing legibly.
                    if self.inbox.len() >= 4 && self.inbox[..4] != MAGIC {
                        return Err(self.refuse_preamble());
                    }
                    if self.inbox.len() < 20 {
                        return Ok(out);
                    }
                    let reply = self.handshake()?;
                    out.extend_from_slice(&reply);
                }
                State::ManifestPending => {
                    // The client's final part: its chosen version (4.0 format,
                    // no range) and the capability bits it selected. It may
                    // pipeline HELLO behind this, so consume exactly what the
                    // handshake owns and let the loop go on to messages.
                    if self.inbox.len() < 5 {
                        return Ok(out);
                    }
                    let Some((caps, used)) = read_varint(&self.inbox[4..])? else {
                        return Ok(out);
                    };
                    let (minor, major) = (self.inbox[2], self.inbox[3]);
                    self.inbox.drain(..4 + used);
                    if !offered(major, minor) {
                        sometimes!("bolt.refused an unoffered manifest pick", true);
                        self.state = State::Closed;
                        return Err(WireError::NoCommonVersion);
                    }
                    if caps != 0 {
                        // No capability was offered, so none can be selected.
                        self.state = State::Closed;
                        return Err(WireError::Handshake(format!(
                            "client selected capability bits {caps:#x} that were not offered"
                        )));
                    }
                    self.version = (major, minor);
                    self.manifest = true;
                    self.state = State::Negotiated;
                    counted!("bolt.sessions negotiated");
                    counted!("bolt.sessions negotiated through the manifest");
                }
                State::Closed => return Ok(out),
                State::Authenticating => match self.auth.verdict.take() {
                    Some(verdict) => self.answer_logon(verdict, &mut out)?,
                    None => {
                        // What arrives behind the LOGON waits for its
                        // verdict, and is bounded as an unassembled message
                        // is: a client does not get to buffer without limit
                        // while its credential is verified. Behind a first
                        // LOGON, by the pre-authentication cap; behind one
                        // after LOGOFF — a driver re-authenticating a pooled
                        // connection queues its next RUN there — by the
                        // usual one, since nothing behind it is decoded
                        // unless the LOGON succeeds.
                        let (cap, when) = if self.auth.authenticated_before {
                            (self.max_message_bytes, "")
                        } else {
                            self.message_cap()
                        };
                        if self.inbox.len() > cap {
                            return Err(WireError::TooLarge(format!(
                                "more than {cap} bytes sent behind a logon being verified{when}"
                            )));
                        }
                        return Ok(out);
                    }
                },
                _ => {
                    let Some(message) = self.next_message()? else {
                        return Ok(out);
                    };
                    if message.is_empty() {
                        continue; // a NOOP keep-alive chunk — tolerated.
                    }
                    // Everything a client sends is client input: a node,
                    // relationship or path anywhere in it is refused, never
                    // decoded into an entity whose id the client chose.
                    let mut d = Decoder::client_input(&message);
                    // Before LOGON succeeds, few values too (M6).
                    if self.preauth() {
                        d = d.with_value_cap(PREAUTH_MAX_VALUES);
                    }
                    let pack = match d.decode() {
                        Ok(pack) => pack,
                        // The message was read whole, so the stream is intact:
                        // it is answered as a failed request, not a broken
                        // stream.
                        Err(e @ (PackError::NotAParameter { .. } | PackError::OutOfBounds { .. })) => {
                            self.refuse_structure(&e, &mut out)?;
                            continue;
                        }
                        Err(PackError::TooManyValues { limit, .. }) => {
                            // Said by name, and the connection ends: nothing
                            // was established, and a peer that sends this
                            // before authenticating is not a driver.
                            sometimes!("bolt.a message before authentication was refused at its value cap", true);
                            self.fail(
                                &mut out,
                                "Neo.ClientError.Request.Invalid",
                                &format!(
                                    "a message before authentication may carry at most {limit} values; this \
                                     one carries more"
                                ),
                            )?;
                            self.state = State::Closed;
                            continue;
                        }
                        Err(e @ PackError::TooDeep { limit, .. }) => {
                            // Said by name too (the owner's decision of
                            // 2026-10-17, item 68): the message was read
                            // whole, so its client can be told what was
                            // refused rather than meet a bare close. The
                            // connection still ends — no driver sends this —
                            // and the server counts and logs it as the wire
                            // refusal it is (`take_wire_refusal`). A message
                            // past its byte cap is not answered: its client
                            // may still be writing it.
                            self.fail(
                                &mut out,
                                "Neo.ClientError.Request.Invalid",
                                &format!("{e}: a message may nest lists, maps and structures at most {limit} deep"),
                            )?;
                            self.refused_at_wire = Some(e.into());
                            self.state = State::Closed;
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    };
                    let Pack::Struct { tag, fields } = pack else {
                        return Err(WireError::Protocol("a message must be a structure".into()));
                    };
                    // The decoder maps what sits INSIDE a list or map; a
                    // message's own fields stay raw, and every handler reads
                    // its extras as "a map, or none". So a structure sent as
                    // the extras themselves — `BEGIN <Node>` — was taken for
                    // no extras: the transaction opened, and a bookmark check
                    // or LOGON's credentials read as absent. No request
                    // message has a structure for a field, so any is refused
                    // here, as one inside a field is.
                    let bare = fields.iter().find_map(|f| match f {
                        Pack::Struct { tag, .. } => Some(*tag),
                        _ => None,
                    });
                    if let Some(tag) = bare {
                        self.refuse_structure(&PackError::NotAParameter { tag }, &mut out)?;
                        continue;
                    }
                    self.handle(tag, fields, &mut out)?;
                }
            }
        }
    }

    fn refuse_preamble(&mut self) -> WireError {
        let head = &self.inbox[..4];
        let detail = if head.starts_with(b"GET ")
            || head.starts_with(b"POST")
            || head.starts_with(b"HTTP")
        {
            "an HTTP request arrived on the Bolt port".to_string()
        } else {
            format!("bad magic {head:02X?}")
        };
        sometimes!("bolt.refused a non-bolt preamble", true);
        self.state = State::Closed;
        WireError::NotBolt { detail }
    }

    fn handshake(&mut self) -> Result<Vec<u8>, WireError> {
        // Manifest v1 first, wherever the client put it: it hands the client
        // the WHOLE offer, so a client that speaks it always ends up on the
        // best common version rather than the first range that overlapped.
        // The reply is `00 00 01 FF`, a varint count, that many 4.3-format
        // entries (`00 range minor major`), and a varint capability mask —
        // zero: this server amends nothing. The exchange then waits for the
        // client's pick (`State::ManifestPending`).
        let proposals: Vec<[u8; 4]> = (0..4)
            .map(|i| self.inbox[4 + i * 4..8 + i * 4].try_into().expect("4"))
            .collect();
        if proposals.contains(&MANIFEST_V1) {
            self.inbox.drain(..20);
            let mut reply = MANIFEST_V1.to_vec();
            push_varint(OFFERED.len() as u64, &mut reply);
            for &(major, minor, range) in &OFFERED {
                reply.extend_from_slice(&[0, range, minor, major]);
            }
            push_varint(0, &mut reply);
            self.state = State::ManifestPending;
            counted!("bolt.manifest offered");
            return Ok(reply);
        }
        // Legacy: four proposals in preference order, each a 4.3-format range;
        // serve the highest version we speak that the first overlapping
        // range covers. A manifest minor other than 1 (major `FF`) is a
        // scheme we do not speak — parsed and passed over, never garbage.
        let mut chosen: Option<(u8, u8)> = None;
        for p in &proposals {
            let (range, minor, major) = (p[1], p[2], p[3]);
            if major == 0xFF {
                sometimes!("bolt.declined an unknown manifest version", true);
                continue;
            }
            let low = minor.saturating_sub(range);
            let pick = OFFERED
                .iter()
                .filter(|&&(maj, _, _)| maj == major)
                .map(|&(_, ours, _)| ours.min(minor))
                .find(|&pick| pick >= low);
            if let Some(pick) = pick {
                chosen = Some((major, pick));
                break;
            }
        }
        self.inbox.drain(..20);
        match chosen {
            Some((major, minor)) => {
                self.version = (major, minor);
                self.state = State::Negotiated;
                counted!("bolt.sessions negotiated");
                Ok(vec![0, 0, minor, major])
            }
            None => {
                self.state = State::Closed;
                // The protocol's refusal: four zero bytes, then close.
                Err(WireError::NoCommonVersion)
            }
        }
    }

    /// Extract one complete chunked message (an empty vec is a NOOP).
    ///
    /// Bolt bounds a CHUNK at 65535 bytes and says nothing about the total, so
    /// an unbounded assembler lets a client stream non-terminating chunks for
    /// ever. Two things then grow without limit: the message being assembled,
    /// and the inbox behind it. One connection could exhaust the process, which
    /// is a denial of service against every other connection too.
    ///
    /// Both are bounded together by [`MAX_MESSAGE_BYTES`], and exceeding it is
    /// a terminal protocol error rather than a silent stall: a client that has
    /// sent 64 MiB without a terminator is not going to finish. Before an
    /// authenticating session's LOGON succeeds, the bound is
    /// [`PREAUTH_MAX_MESSAGE_BYTES`].
    ///
    /// Each chunk is copied into `assembling` once, as it completes, and
    /// drained from the inbox with it (ledger L-2399). The message was rebuilt
    /// from the inbox's start on every call, and dropped while incomplete:
    /// `feed` calls this once a read of at most 16 KiB, so a message of S
    /// bytes was copied about S²/32 KiB bytes over, 128 GiB at 64 MiB.
    fn next_message(&mut self) -> Result<Option<Vec<u8>>, WireError> {
        // Read once a call, and the same for a whole message: no message is
        // handled while another is assembled, so nothing that moves the cap (a
        // LOGON, a LOGOFF) runs under a partial one.
        let (cap, when) = self.message_cap();
        let mut at = 0usize;
        let r = loop {
            let Some(header) = self.inbox.get(at..at + 2) else {
                break Ok(None);
            };
            let size = u16::from_be_bytes(header.try_into().expect("2")) as usize;
            if size == 0 {
                at += 2;
                break Ok(Some(std::mem::take(&mut self.assembling)));
            }
            // Refused before the copy, on its header alone.
            if self.assembling.len() + size > cap {
                sometimes!("bolt.refused an oversized message", true);
                break Err(WireError::TooLarge(format!("message larger than {cap} bytes{when}")));
            }
            let Some(chunk) = self.inbox.get(at + 2..at + 2 + size) else {
                break Ok(None);
            };
            self.assembling.extend_from_slice(chunk);
            counted!("bolt.a message's chunk was copied into it");
            at += 2 + size;
        };
        self.inbox.drain(..at);
        match r {
            // Incomplete: what is assembled and what waits behind it are held
            // together, or a client that never terminates a message grows them
            // until the allocator gives up. The inbox holds no more than a
            // chunk's header and part of its chunk now, and the header check
            // above refuses first; this holds the bound whatever changes that.
            // Its header's two bytes are not the message's.
            Ok(None) if self.assembling.len() + self.inbox.len().saturating_sub(2) > cap => {
                self.assembling = Vec::new();
                Err(WireError::TooLarge(format!(
                    "unterminated message larger than {cap} bytes{when}"
                )))
            }
            Err(e) => {
                self.assembling = Vec::new();
                Err(e)
            }
            r => r,
        }
    }

    /// Whether this session authenticates and its LOGON has not succeeded:
    /// what it sends is held to [`PREAUTH_MAX_MESSAGE_BYTES`] and
    /// [`PREAUTH_MAX_VALUES`] (remediation plan M6). After LOGOFF it is so
    /// again. A session that does not authenticate has no "before".
    fn preauth(&self) -> bool {
        self.security.is_some() && !self.is_authenticated()
    }

    /// The byte cap a message is held to now, and what to say of it in a
    /// refusal.
    fn message_cap(&self) -> (usize, &'static str) {
        if self.preauth() && self.max_message_bytes > PREAUTH_MAX_MESSAGE_BYTES {
            (PREAUTH_MAX_MESSAGE_BYTES, " before authentication")
        } else {
            (self.max_message_bytes, "")
        }
    }

    fn handle(&mut self, tag: u8, fields: Vec<Pack>, out: &mut Vec<u8>) -> Result<(), WireError> {
        // Counted as it is read, whatever answers it: the connection's reader
        // counted the same RESET as it arrived (`StatementRegistry::reset`),
        // and a statement begun while the reader is ahead is one the client
        // reset before it ran.
        if tag == MSG_RESET {
            self.resets_handled += 1;
        }
        // GOODBYE is honoured in every state.
        if tag == MSG_GOODBYE {
            self.state = State::Closed;
            return Ok(());
        }
        // A connection the server will not serve is told why, and closed.
        if let Some((code, message, retry_after_ms)) = self.refusal.take() {
            counted!("bolt.connections refused by name");
            self.retry_after_ms = Some(retry_after_ms);
            self.fail(out, code, &message)?;
            self.state = State::Closed;
            return Ok(());
        }
        // The failure protocol: after a FAILURE, everything except RESET is
        // answered IGNORED until the driver resets.
        if self.state == State::Failed && tag != MSG_RESET {
            sometimes!("bolt.ignored a message while failed", true);
            self.send(out, MSG_IGNORED, vec![])?;
            return Ok(());
        }
        // Outside a transaction the session stands at home: what the last
        // statement or transaction named ended with it, however it ended.
        if !self.transaction_is_open() {
            self.at.leave();
        }
        // AN OPEN TRANSACTION IS OUT OF THE MEMORY RECLAIM'S REACH WHILE A
        // MESSAGE OF ITS SESSION RUNS (ledger L-2056's review): its statement
        // running is the holder a stop takes then, and its commit is never
        // stopped part way. One the reclaim rolled back while it was idle is
        // answered here, by name, at its session's next message — RESET,
        // ROLLBACK and LOGOFF end it as they would.
        let _busy = match self.txn.busy() {
            Ok(busy) => Some(busy),
            Err(_) if matches!(tag, MSG_RESET | MSG_ROLLBACK | MSG_LOGOFF) => None,
            Err(held) => return self.txn_rolled_back_for_memory(held, out),
        };
        match (self.state, tag) {
            (State::Negotiated, MSG_HELLO) if self.security.is_some() => {
                self.secure_hello(fields, out)
            }
            (State::AwaitingLogon, MSG_LOGON) if self.security.is_some() => {
                let auth = match fields.first().map(|p| p.clone().into_value()) {
                    Some(Ok(Value::Map(m))) => m,
                    _ => BTreeMap::new(),
                };
                self.secure_logon(&auth, out, BTreeMap::new())
            }
            (State::Negotiated, MSG_HELLO) => {
                // Federation routing: a `namespace` (and optional `realm`)
                // extra binds this session to that coordinate's graph. The
                // resolver returns the SAME graph for the same coordinate, so
                // two sessions on one namespace still share its caches.
                if let Some(Ok(Value::Map(extras))) = fields.first().map(|p| p.clone().into_value())
                {
                    let coord = |k: &str| -> Option<u32> {
                        match extras.get(k) {
                            Some(Value::Int(n)) if *n >= 0 && *n <= u32::MAX as i64 => {
                                Some(*n as u32)
                            }
                            _ => None,
                        }
                    };
                    if let Some(ns) = coord("namespace") {
                        let realm = coord("realm").unwrap_or(self.at.graph().realm().0);
                        match (self.resolver)(Realm(realm), Namespace(ns)) {
                            Ok(g) => {
                                self.at.bind(g, (Realm(realm), Namespace(ns)));
                                counted!("bolt.session routed to a namespace");
                            }
                            Err(e) => {
                                sometimes!("bolt.hello named a coordinate not served", true);
                                self.fail(
                                    out,
                                    "Neo.ClientError.Database.DatabaseNotFound",
                                    &e.to_string(),
                                )?;
                                // Nothing was established: close, as a driver
                                // does on a failed HELLO.
                                self.state = State::Closed;
                                return Ok(());
                            }
                        }
                    }
                }
                let mut meta = BTreeMap::new();
                meta.insert("server".to_string(), Value::Str(self.server_agent.clone()));
                // Absent unless an operator configured one, so the default
                // HELLO is unchanged and no driver sees a key it did not see
                // before. See [`crate::serving`].
                if let Some(hint) = self.serving_hint {
                    meta.insert(
                        crate::serving::SERVING_KEY.to_string(),
                        hint.to_value(),
                    );
                }
                // Likewise absent unless the build was given an identity.
                if let Some(id) = crate::serving::BUILD_ID {
                    meta.insert(crate::serving::BUILD_KEY.to_string(), Value::Str(id.into()));
                }
                // A UNIQUE id per connection.
                //
                // It was the constant `"bolt-0"`, which makes every connection
                // indistinguishable in a driver's logs, in a server log line,
                // and in any future `listConnections`. An identifier that is the
                // same for everyone is not an identifier; it is a label that
                // looks like one, and it silently defeats the first thing anyone
                // does when diagnosing a production incident.
                meta.insert(
                    "connection_id".to_string(),
                    Value::Str(self.reported_connection_id()),
                );
                // 5.7+: the negotiated version, present ONLY when the
                // manifest negotiated it (the spec's condition, kept exactly:
                // a legacy client did not ask and is not told).
                if self.manifest {
                    meta.insert(
                        "protocol_version".to_string(),
                        Value::Str(format!("{}.{}", self.version.0, self.version.1)),
                    );
                }
                self.state = if self.version >= (5, 1) {
                    State::AwaitingLogon
                } else {
                    self.auth.acts_in = Some(self.at.coordinate().0);
                    self.logged_on = self.auth.acts_in;
                    State::Ready
                };
                self.send(out, MSG_SUCCESS, vec![Pack::Value(Value::Map(meta))])
            }
            (State::AwaitingLogon, MSG_LOGON) => {
                // Authentication is off — a weakening the server reports at
                // every boot. A driver configured with a credential still
                // connects: its LOGON is answered as it always was, and the
                // FLOW is enforced (RUN before LOGON refuses), which is the
                // part a driver depends on. The credential itself is ignored,
                // never read: no principal is bound, the session is not
                // authenticated, nothing is recorded under the name it gives,
                // and every administrative statement is refused.
                self.auth.acts_in = Some(self.at.coordinate().0);
                self.logged_on = self.auth.acts_in;
                self.state = State::Ready;
                self.send(
                    out,
                    MSG_SUCCESS,
                    vec![Pack::Value(Value::Map(BTreeMap::new()))],
                )
            }
            (State::Ready, MSG_LOGOFF) => {
                // LOGOFF ends the principal, so it ends everything the principal
                // left behind — exactly what RESET releases. A driver re-uses a
                // pooled connection by LOGOFF then LOGON as someone else; an open
                // stream or transaction surviving that is the next principal
                // pulling the previous one's rows or committing its writes.
                // No message is part assembled here (this one was taken whole);
                // cleared so that stays so (ledger L-2399).
                self.assembling = Vec::new();
                self.end_streams();
                self.in_explicit_tx = false;
                self.read_only_tx = false;
                self.tx_deadline = None;
                // A point-in-time transaction too: its view is of the graph the
                // principal bound, which the next principal must not read.
                self.as_of = None;
                self.txn_snapshot = None;
                if let Some(open) = self.txn.end() {
                    open.roll_back();
                    sometimes!("bolt.logoff rolled back an open transaction", true);
                }
                // The principal ends with it: the next LOGON binds afresh.
                // The connection does not: it is open, so it keeps its
                // place under the connection caps (remediation plan M41),
                // still the principal's and its realm's, until it logs on
                // again or closes. Given back here, a logged-off connection
                // was counted by nothing — no cap, and no login deadline,
                // since it had authenticated — and log on, log off, open the
                // next was a way for one principal or one realm to hold every
                // connection.
                self.auth.principal = None;
                self.auth.policy = None;
                self.auth.bound = false;
                self.auth.acts_in = None;
                // And so does the graph it bound (remediation plan L4): the
                // session goes back to the placeholder a new connection
                // starts on, so a LOGON that binds nothing — an
                // administrator's — holds nothing of the previous principal's
                // graph. Without authentication HELLO bound the graph, and
                // re-authenticating keeps it.
                if self.security.is_some() {
                    self.at.unbind();
                }
                self.state = State::AwaitingLogon;
                self.send(
                    out,
                    MSG_SUCCESS,
                    vec![Pack::Value(Value::Map(BTreeMap::new()))],
                )
            }
            (State::Ready, MSG_RESET) | (State::Failed, MSG_RESET) => {
                self.state = State::Ready;
                // As at LOGOFF: nothing is part assembled behind a RESET being
                // handled, and nothing may be (ledger L-2399).
                self.assembling = Vec::new();
                self.end_streams();
                self.in_explicit_tx = false;
                self.read_only_tx = false;
                self.tx_deadline = None;
                self.as_of = None;
                self.txn_snapshot = None;
                // RESET aborts any in-flight transaction — its buffered writes
                // are discarded (never published), and the next BEGIN starts
                // clean rather than tripping "a transaction is already open".
                if let Some(open) = self.txn.end() {
                    open.roll_back();
                }
                self.send(
                    out,
                    MSG_SUCCESS,
                    vec![Pack::Value(Value::Map(BTreeMap::new()))],
                )
            }
            (State::Ready, MSG_RUN) => self.run(fields, out),
            (State::Ready, MSG_PULL) => self.pull(fields, out, true),
            (State::Ready, MSG_DISCARD) => self.pull(fields, out, false),
            (State::Ready, MSG_BEGIN) => {
                if !self.statement_boundary(out)? {
                    return Ok(());
                }
                // Before anything the message says is read: the database it
                // names, and a point in the past, are of the transaction it
                // opens, and never of one that is open.
                if self.transaction_is_open() {
                    return self.fail(
                        out,
                        "Neo.ClientError.Transaction.TransactionStartFailed",
                        "a transaction is already open on this session",
                    );
                }
                let mut read_only = false;
                let mut tx_timeout = None;
                let mut as_of = None;
                let mut follower = None;
                let mut clock_at = None;
                if let Some(Pack::Value(Value::Map(extra))) = fields.first() {
                    match self.extras_admit(extra, None, out)? {
                        Some(read) => read_only = read,
                        None => return Ok(()),
                    }
                    if !self.serve_database(extra, "BEGIN", out)? {
                        return Ok(());
                    }
                    if let Err(refused) = self.bookmarks_open(extra) {
                        return self.refuse_bookmarks(out, refused);
                    }
                    // The `tx_timeout` first: a malformed one is refused
                    // before a point-in-time view is opened for nothing.
                    match self.tx_timeout_of(extra, out)? {
                        Some(t) => tx_timeout = t,
                        None => return Ok(()),
                    }
                    match as_of_named(extra) {
                        Err(why) => return self.fail(out, "Neo.ClientError.Request.Invalid", why),
                        Ok(None) => {}
                        Ok(Some(token)) => match self.open_as_of(&token) {
                            Ok(opened) => as_of = Some(opened),
                            Err((code, why)) => return self.fail(out, code, &why),
                        },
                    }
                    match follower_named(extra, self.at.graph().wall_ms()) {
                        Err(why) => return self.fail(out, "Neo.ClientError.Request.Invalid", &why),
                        Ok(named) => {
                            clock_at = named.as_ref().and_then(|(_, _, at)| *at);
                            follower = named.map(|(stream, seq, _)| (stream, seq));
                        }
                    }
                }
                // A follower replay (ledger L-2349): who may name one, and its
                // stream, decided before anything of the transaction is set.
                let follower = match follower {
                    None => None,
                    Some((stream, seq)) => match self.follower_replay(&stream, as_of.is_some(), read_only) {
                        Ok(s) => Some((s, seq)),
                        Err((code, why)) => return self.fail(out, code, &why),
                    },
                };
                // The client's bound on the whole transaction, from now, no
                // longer than its realm's statement timeout (remediation
                // plan H11, decision D8): honoured, where it used to be
                // accepted and not acted on — a point-in-time transaction's
                // as well.
                self.tx_deadline = match (tx_timeout, self.statements.as_ref()) {
                    (Some(ms), Some(r)) => r.tx_deadline(self.statement_realm(), ms),
                    _ => None,
                };
                // A point-in-time transaction (A6): every statement in it reads
                // the view, under every check a RUN gets, and writes nothing.
                if let Some(view) = as_of {
                    self.in_explicit_tx = true;
                    self.read_only_tx = true;
                    self.as_of = Some(view);
                    self.list_the_open_transaction();
                    if self.its_graph_goes(out)? {
                        return Ok(());
                    }
                    sometimes!("bolt.a point-in-time transaction opened", true);
                    let mut meta = BTreeMap::new();
                    self.home_db(&mut meta);
                    return self.send(out, MSG_SUCCESS, vec![Pack::Value(Value::Map(meta))]);
                }
                // A real, session-owned transaction: statements RUN inside it,
                // COMMIT publishes its whole write-set atomically, and ROLLBACK
                // (or a dropped session) discards it.
                self.in_explicit_tx = true;
                self.read_only_tx = read_only;
                self.txn_writes = TxnWrites::default();
                // Its statements read its snapshot while it has written
                // nothing (L-1088), and name the snapshot's point.
                let graph = std::sync::Arc::clone(self.at.graph());
                let (txn, at) = graph.open_txn_at();
                // One in read access mode can write nothing, so it records
                // nothing to validate (ledger L-2321).
                let txn = if read_only { txn.reading_only() } else { txn };
                // A replay of a seq already applied runs nothing. Asked in
                // the transaction, so its read of the seq's row, a miss
                // included, is validated at its commit: of two copies of one
                // seq in flight, the later commit aborts, and its retry is
                // refused here.
                let txn = match &follower {
                    None => txn,
                    Some((s, seq)) => {
                        let (txn, applied) =
                            graph.with_txn(txn, || self.under_the_session_view(|| graph.follower_seq_applied(s, *seq)));
                        match applied {
                            Ok(false) => txn,
                            Ok(true) => {
                                graph.rollback_owned(txn);
                                self.in_explicit_tx = false;
                                self.read_only_tx = false;
                                self.tx_deadline = None;
                                crate::counters::FOLLOWER_REPLAYS_ALREADY_APPLIED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                sometimes!("bolt.a follower replay of a seq already applied ran nothing", true);
                                return self.fail(
                                    out,
                                    ALREADY_APPLIED,
                                    &format!("seq {seq} of this follower stream is already applied: nothing ran"),
                                );
                            }
                            Err(e) => {
                                graph.rollback_owned(txn);
                                self.in_explicit_tx = false;
                                self.read_only_tx = false;
                                self.tx_deadline = None;
                                let (code, what) = commit_failure(&e);
                                return self.fail(out, code, &format!("{what}: {e}"));
                            }
                        }
                    }
                };
                // Named by this connection on the server's memory lines while
                // it is open: a stop that rolls it back says whose it was
                // (ledger L-2072).
                let name = self.transaction_name();
                self.txn_point = at.point;
                let mut snapshot = TxnSnapshot::at(at);
                snapshot.follower = follower;
                snapshot.clock_at = clock_at;
                // Its view of its snapshot let go of with it by a stop for
                // memory (ledger L-2071).
                self.txn.open(txn, (&graph, self.at.coordinate()), name, Some(std::sync::Arc::downgrade(&snapshot.held)));
                self.txn_snapshot = Some(snapshot);
                self.list_the_open_transaction();
                if self.its_graph_goes(out)? {
                    return Ok(());
                }
                sometimes!("bolt.explicit transaction opened", true);
                let mut meta = BTreeMap::new();
                self.home_db(&mut meta);
                self.send(out, MSG_SUCCESS, vec![Pack::Value(Value::Map(meta))])
            }
            (State::Ready, MSG_COMMIT) => {
                if self.its_graph_goes(out)? {
                    return Ok(());
                }
                // COMMIT is a statement boundary, as RUN and BEGIN are
                // (remediation plan M1): it is where the buffered writes are
                // published, so a principal whose token expired, whose
                // sessions were revoked or whose realm was taken from it
                // since its last statement publishes none of them. A refused
                // COMMIT ends the transaction as a failed one does — rolled
                // back, whatever refused it — and the boundary put an ended
                // authority on the record.
                if !self.statement_boundary(out)? {
                    if let Some(open) = self.txn.end() {
                        open.roll_back();
                        sometimes!("bolt.a refused commit rolled its transaction back", true);
                    }
                    self.in_explicit_tx = false;
                    self.read_only_tx = false;
                    self.tx_deadline = None;
                    self.as_of = None;
                    self.txn_snapshot = None;
                    return Ok(());
                }
                // A transaction past its client's `tx_timeout` publishes
                // nothing: it is rolled back, as one stopped mid-statement is.
                // So is one that was terminated.
                if self.tx_ended_before_its_commit(out)? {
                    return Ok(());
                }
                if self.its_database_is_gone(out)? || self.its_database_was_closed_to_writes(out)? {
                    return Ok(());
                }
                self.in_explicit_tx = false;
                self.read_only_tx = false;
                let tx_deadline = self.tx_deadline.take();
                // Listed as the transaction it is until it has committed.
                let _closing = self.txn.listed.take();
                // A point-in-time transaction read the past, and has nothing
                // to publish. It names no point either: a driver keeps the
                // bookmark it holds when a COMMIT hands back none, and the
                // point it read would take its session's chain back past the
                // session's own writes.
                let read_the_past = self.as_of.take().is_some();
                // A follower replay's seq is recorded in its own commit
                // (ledger L-2349): applied exactly when what it wrote is.
                let follower = self.txn_snapshot.take().and_then(|s| s.follower);
                let writes = std::mem::take(&mut self.txn_writes);
                // Its bookmark names what it read — unless it publishes, and
                // then the commit it published.
                let mut point = self.txn_point;
                if let Some(open) = self.txn.end() {
                    // Never so: nothing moves the session while its
                    // transaction is open. Were it so, its commit would be
                    // made under another graph's key view and its record name
                    // another graph, so it is not made.
                    if !open.is_at(&self.at) {
                        open.roll_back();
                        return self.fail(
                            out,
                            "Neo.DatabaseError.General.UnknownError",
                            "the session no longer stands on its transaction's graph: nothing the transaction wrote \
                             took effect",
                        );
                    }
                    let OpenTxn { graph, txn, .. } = open;
                    // ITS SCHEMA STATEMENTS ARE APPLIED HERE (ledger L-2370).
                    // The rights they were made under are decided again
                    // first, before any constraint is built. Then the
                    // COMMIT's prepare builds its constraints and hands back
                    // the fresh transaction its commit is made with: a
                    // follower's seq is noted into that one, and its row read
                    // again there, so of two copies of one seq in flight the
                    // later commit still aborts.
                    let schema = txn.has_schema();
                    let txn = if schema {
                        // A replay of a seq already applied builds nothing: looked
                        // at before the prepare as the graph stands now — in a
                        // probe of its own, since the transaction's snapshot
                        // predates a copy that committed since its BEGIN — and
                        // read again, recorded, in the transaction its commit is
                        // made with, below.
                        let txn = match &follower {
                            None => txn,
                            Some((s, seq)) => {
                                let (probe, applied) = graph.with_txn(graph.open_txn(), || {
                                    self.under_the_session_view(|| graph.follower_seq_applied(s, *seq))
                                });
                                graph.rollback_owned(probe);
                                match applied {
                                    Ok(false) => txn,
                                    Ok(true) => {
                                        graph.rollback_owned(txn);
                                        crate::counters::FOLLOWER_REPLAYS_ALREADY_APPLIED
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        return self.fail(
                                            out,
                                            ALREADY_APPLIED,
                                            &format!("seq {seq} of this follower stream is already applied: nothing ran"),
                                        );
                                    }
                                    Err(e) => {
                                        graph.rollback_owned(txn);
                                        let (code, what) = commit_failure(&e);
                                        return self.fail(out, code, &format!("{what}: {e}"));
                                    }
                                }
                            }
                        };
                        match self.writes_refused(&graph, &writes, &txn, false) {
                            Ok(None) => {}
                            Ok(Some((code, action, message))) => {
                                graph.rollback_owned(txn);
                                counted!("bolt.a commit whose schema statements lost the right they were made under was refused");
                                let on = format!("{}/{}", graph.realm().0, graph.namespace().0);
                                self.audit_refusal(
                                    true,
                                    engram_audit::AuditEvent::denied(
                                        action,
                                        engram_audit::SchemaName(on),
                                        engram_audit::StatementDigest([0; 32]),
                                    ),
                                );
                                return self.fail(out, code, &message);
                            }
                            Err(e) => {
                                graph.rollback_owned(txn);
                                if keys_unavailable(&e) {
                                    return self.refuse_keys_unavailable_inside(out, &e.to_string());
                                }
                                let (code, what) = commit_failure(&e);
                                return self.fail(out, code, &format!("{what}: {e}"));
                            }
                        }
                        match self.prepare_resolved(&graph, txn) {
                            Ok(txn) => txn,
                            // Nothing it built stands: the prepare dropped it.
                            Err(e) => {
                                if keys_unavailable(&e) {
                                    return self.refuse_keys_unavailable_inside(out, &e.to_string());
                                }
                                counted!("bolt.a commit's schema statements could not be applied");
                                let (code, what) = schema_commit_failure(&e);
                                return self.fail(out, code, &format!("{what}: {e}"));
                            }
                        }
                    } else {
                        txn
                    };
                    // Recorded before what it wrote is weighed, so a replay
                    // whose statements matched and changed nothing is still
                    // a commit, of its seq's row.
                    let txn = match &follower {
                        None => txn,
                        Some((s, seq)) => {
                            // The right decided again under the policy the
                            // boundary just compiled, as the data writes' are
                            // below: the seq row is a kv write no grant covers,
                            // so their weighing would pass it. Unreachable
                            // today, and kept to fail closed: a principal's
                            // roles are fixed at its authentication (an
                            // account's from the configuration, a
                            // certificate's, a token's role key), and a realm
                            // taken from it ends the session at the boundary
                            // above first. An [auth] reload or a token refresh
                            // would make it reachable.
                            if !self.may_replay(graph.realm()) {
                                graph.rollback_owned(txn);
                                self.audit_follower_replay_refused();
                                let realm = graph.realm().0;
                                return self.fail(
                                    out,
                                    "Neo.ClientError.Security.Forbidden",
                                    &format!(
                                        "this session no longer holds the follower:{realm} role of the graph's realm: \
                                         its replay was rolled back at its commit, and its seq is not applied"
                                    ),
                                );
                            }
                            // The prepare's fresh transaction never read the
                            // seq's row: read again here, recorded, so its
                            // commit is validated against another copy's.
                            let txn = if schema {
                                let (txn, applied) = graph
                                    .with_txn(txn, || self.under_the_session_view(|| graph.follower_seq_applied(s, *seq)));
                                match applied {
                                    Ok(false) => txn,
                                    Ok(true) => {
                                        graph.rollback_owned(txn);
                                        crate::counters::FOLLOWER_REPLAYS_ALREADY_APPLIED
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        counted!("bolt.a follower replay of schema found its seq applied at its commit");
                                        return self.fail(
                                            out,
                                            ALREADY_APPLIED,
                                            &format!("seq {seq} of this follower stream is already applied: nothing ran"),
                                        );
                                    }
                                    Err(e) => {
                                        graph.rollback_owned(txn);
                                        let (code, what) = commit_failure(&e);
                                        return self.fail(out, code, &format!("{what}: {e}"));
                                    }
                                }
                            } else {
                                txn
                            };
                            let (txn, noted) = graph
                                .with_txn(txn, || self.under_the_session_view(|| graph.follower_note_applied(s, *seq)));
                            if let Err(e) = noted {
                                graph.rollback_owned(txn);
                                let (code, what) = commit_failure(&e);
                                return self.fail(out, code, &format!("{what}: {e}"));
                            }
                            txn
                        }
                    };
                    // A schema commit publishes its schema rows, whatever
                    // the transaction buffered (ledger L-2370).
                    let wrote = txn.has_writes() || schema;
                    // And the rights its writes were made under are decided
                    // again, under the policy the boundary just compiled: a
                    // grant revoked, denied or expired since a statement
                    // wrote publishes nothing either.
                    let refused = match self.writes_refused(&graph, &writes, &txn, wrote) {
                        Ok(refused) => refused,
                        // The keys to decide them under could not be
                        // produced: refused as the commit itself would be.
                        Err(e) => {
                            graph.rollback_owned(txn);
                            if keys_unavailable(&e) {
                                return self.refuse_keys_unavailable_inside(out, &e.to_string());
                            }
                            let (code, what) = commit_failure(&e);
                            return self.fail(out, code, &format!("{what}: {e}"));
                        }
                    };
                    if let Some((code, action, message)) = refused {
                        graph.rollback_owned(txn);
                        sometimes!("bolt.a commit whose writes lost a right they were made under was refused", true);
                        let on = format!("{}/{}", graph.realm().0, graph.namespace().0);
                        self.audit_refusal(
                            true,
                            engram_audit::AuditEvent::denied(
                                action,
                                engram_audit::SchemaName(on),
                                engram_audit::StatementDigest([0; 32]),
                            ),
                        );
                        return self.fail(out, code, &message);
                    }
                    // ITS RESULTS NOT YET READ ARE KEPT FROM THE MEMORY
                    // RECLAIM while it commits, and never dropped once what
                    // it wrote took effect (ledger L-2056's review): one
                    // dropped after a COMMIT that published, and read, would
                    // be told to run again for a transaction whose writes
                    // stand. One dropped before the COMMIT has told its
                    // client nothing yet, and its next read would tell it to
                    // run the statement again: the transaction then commits
                    // nothing, and is told so.
                    if wrote {
                        if let Some(held) = self.hold_streams_for_commit() {
                            graph.rollback_owned(txn);
                            sometimes!("bolt.a commit whose unread result was dropped for memory committed nothing", true);
                            return self.fail(
                                out,
                                "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
                                &format!(
                                    "a result of the transaction, not yet read, was dropped to relieve the server's \
                                     memory: it held {} MB; nothing the transaction wrote took effect; retry",
                                    held.div_ceil(1024 * 1024)
                                ),
                            );
                        }
                    }
                    let (committed, stopped) = self.commit_stoppable(&graph, txn, wrote, tx_deadline);
                    if let Err((e, _)) = committed {
                        if wrote {
                            self.streams_of_txn(engram_graph::stmt_memory::ResultCharge::commit_refused);
                        }
                        // Refused, or stopped, since its graph goes.
                        if graph.mark().goes() {
                            let (code, message) = crate::statements::StopReason::GraphGone.failure();
                            return self.fail(out, code, message);
                        }
                        // Stopped as it walked the store (ledger L-2773): told
                        // by whom, as a statement stopped is.
                        if let (engram_graph::GraphError::Cancelled, Some(why)) = (&e, stopped) {
                            let (code, message) = why.failure();
                            return self.fail(out, code, message);
                        }
                        // The writes are sealed as they commit, so this is
                        // where a key first needed at COMMIT is refused —
                        // with nothing published, like any failed commit.
                        if keys_unavailable(&e) {
                            return self.refuse_keys_unavailable_inside(out, &e.to_string());
                        }
                        sometimes!("bolt.commit failed", true);
                        let (code, what) = if schema { schema_commit_failure(&e) } else { commit_failure(&e) };
                        return self.fail(out, code, &format!("{what}: {e}"));
                    }
                    if wrote {
                        self.streams_of_txn(engram_graph::stmt_memory::ResultCharge::took_effect);
                        point = graph.commit_point();
                    }
                    if follower.is_some() {
                        crate::counters::FOLLOWER_REPLAYS_APPLIED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                let mut meta = BTreeMap::new();
                if !read_the_past {
                    if let Some(bookmark) = self.bookmark(point) {
                        meta.insert("bookmark".to_string(), Value::Str(bookmark));
                    }
                }
                self.send(out, MSG_SUCCESS, vec![Pack::Value(Value::Map(meta))])
            }
            (State::Ready, MSG_ROLLBACK) => {
                // Now genuinely supported: an explicit transaction's buffered
                // writes were never published, so discarding it undoes them.
                self.in_explicit_tx = false;
                self.read_only_tx = false;
                self.tx_deadline = None;
                self.as_of = None;
                self.txn_snapshot = None;
                if let Some(open) = self.txn.end() {
                    open.roll_back();
                    sometimes!("bolt.rolled back a transaction", true);
                }
                self.send(
                    out,
                    MSG_SUCCESS,
                    vec![Pack::Value(Value::Map(BTreeMap::new()))],
                )
            }
            (State::Ready, MSG_ROUTE) => {
                // A statement boundary, as RUN, BEGIN and COMMIT are: a
                // principal whose token expired or whose sessions were
                // revoked is refused here too, on the record, and its open
                // transaction rolled back.
                if !self.statement_boundary(out)? {
                    return Ok(());
                }
                // ROUTE's extras name the database and the user to route for:
                // decided as a transaction's are, so a driver configured to
                // impersonate, or to use a database it may not open, learns
                // it before its first statement.
                let mut database = self.database_in_use();
                if let Some(Pack::Value(Value::Map(extra))) = fields.get(2) {
                    if self.extras_admit(extra, None, out)?.is_none() {
                        return Ok(());
                    }
                    match self.routed_database(extra, out)? {
                        Some(named) => database = named,
                        None => return Ok(()),
                    }
                }
                // The single-server stub: self is router, reader and writer.
                let mut rt = BTreeMap::new();
                rt.insert("ttl".to_string(), Value::Int(300));
                rt.insert("db".to_string(), Value::Str(database));
                let server = |role: &str| {
                    let mut m = BTreeMap::new();
                    m.insert(
                        "addresses".to_string(),
                        Value::List((vec![Value::Str("localhost:7687".to_string())]).into()),
                    );
                    m.insert("role".to_string(), Value::Str(role.to_string()));
                    Value::Map(m)
                };
                rt.insert(
                    "servers".to_string(),
                    Value::List((vec![server("ROUTE"), server("READ"), server("WRITE")]).into()),
                );
                let mut meta = BTreeMap::new();
                meta.insert("rt".to_string(), Value::Map(rt));
                self.send(out, MSG_SUCCESS, vec![Pack::Value(Value::Map(meta))])
            }
            (State::Ready, MSG_TELEMETRY) => self.send(
                out,
                MSG_SUCCESS,
                vec![Pack::Value(Value::Map(BTreeMap::new()))],
            ),
            (state, tag) => Err(WireError::Protocol(format!(
                "message 0x{tag:02X} is not valid in {state:?}"
            ))),
        }
    }

    /// A RUN, timed (ledger L-2189): a statement refused before it ran is
    /// not.
    fn run(&mut self, fields: Vec<Pack>, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.timer.begin();
        let r = self.run_untimed(fields, out);
        self.timer.abandon();
        r
    }

    fn run_untimed(&mut self, fields: Vec<Pack>, out: &mut Vec<u8>) -> Result<(), WireError> {
        // No statement of an earlier RUN's counts this one's stream.
        self.pending_counts.set(None);
        #[cfg(any(test, feature = "stall-seam-for-test"))]
        stall_seam_for_test(self.statement_realm(), Stall::Statement);
        if self.its_graph_goes(out)? {
            return Ok(());
        }
        if !self.statement_boundary(out)? {
            return Ok(());
        }
        // A statement in a transaction past its client's `tx_timeout` does
        // not run: the transaction is rolled back (remediation plan H11).
        if self.tx_expired(out)? {
            return Ok(());
        }
        // Nor one whose transaction's database is gone.
        if self.its_database_is_gone(out)? {
            return Ok(());
        }
        // Held to reading by its own `mode` or its transaction's.
        let mut read_only = self.read_only_tx;
        // An autocommit statement's own `tx_timeout`: its transaction is the
        // statement. Inside an explicit transaction the bound is BEGIN's.
        let mut tx_deadline = self.tx_deadline;
        // The databases the statement's own text names, read before one is
        // chosen: everything below is of the graph it runs on.
        let used = match fields.first() {
            Some(Pack::Value(Value::Str(q))) => {
                let after = engram_cypher::plan_prefix(q).map_or(q.as_str(), |(_, rest)| rest);
                engram_cypher::use_database::databases_named(after)
            }
            _ => Ok(None),
        };
        let used = match used {
            Ok(used) => used,
            Err(why) => return self.fail(out, "Neo.ClientError.Statement.SyntaxError", &why),
        };
        // Read in place: the extras are a map of the message itself.
        if let Some(Pack::Value(Value::Map(extra))) = fields.get(2) {
            let query = match fields.first() {
                Some(Pack::Value(Value::Str(q))) => Some(q.as_str()),
                _ => None,
            };
            match self.extras_admit(extra, query, out)? {
                Some(read) => read_only |= read,
                None => return Ok(()),
            }
            if !self.serve_database(extra, "RUN", out)? || !self.serve_used(used.as_ref(), out)? {
                return Ok(());
            }
            // A session without security accepts any bookmark.
            if let Err(refused) = self.bookmarks_open(extra) {
                return self.refuse_bookmarks(out, refused);
            }
            // A point-in-time transaction is an explicit one: its bound is
            // BEGIN's too.
            match self.tx_timeout_of(extra, out)? {
                Some(Some(ms)) if self.txn.is_none() && self.as_of.is_none() => {
                    tx_deadline = self.statements.as_ref().and_then(|r| r.tx_deadline(self.statement_realm(), ms));
                }
                Some(_) => {}
                None => return Ok(()),
            }
            if !matches!(as_of_named(extra), Ok(None)) {
                return self.fail(
                    out,
                    "Neo.ClientError.Request.Invalid",
                    "`engram.asOf` opens a transaction: name it on BEGIN, and run the statements inside it",
                );
            }
        } else if !self.serve_used(used.as_ref(), out)? {
            return Ok(());
        }
        let mut it = fields.into_iter();
        let query = match it.next().map(|p| p.into_value()) {
            Some(Ok(Value::Str(s))) => s,
            _ => return Err(WireError::Protocol("RUN needs a query string".into())),
        };
        // Fix 111 (instrument): the bolt-level wall — from the RUN message's
        // arrival at this handler to the PULL that streams its last record —
        // beside the engine's, so a statement whose round trip dwarfs its
        // engine wall says where the rest went: the mirror's NOT-IN story
        // pick ran 1.9 ms in the engine and 85 ms end to end with a 3,000-id
        // list. Stamped here, before the parameters are decoded.
        // `EXPLAIN` or `PROFILE` (ledger L-2195): the statement after the word
        // is parsed, cached, authorized and scoped as itself, and its plan
        // answered with no rows (`EXPLAIN`) or beside its rows (`PROFILE`).
        let (plan_mode, query) = match engram_cypher::plan_prefix(&query) {
            Some((mode, rest)) => (Some(mode), rest.to_string()),
            None => (None, query),
        };
        // Without the names it runs as itself, wherever that is.
        let query = used.map_or(query, |used| used.text);
        // PROFILE is the client's own trace: the marker's is not taken too.
        let marked = plan_mode.is_none() && query.trim_start().starts_with(TRACE_MARKER);
        // Authenticated, the marker is a PRIVILEGE: honoured only for a
        // principal holding TRACE, and silently ignored otherwise — an error
        // would tell an unprivileged client that tracing exists. The built-in
        // role's right is an allow like a grant's, so a deny of TRACE beats it
        // too: `SHOW PRIVILEGES` lists that deny as enforced (H3).
        let trace_permitted = match &self.auth.policy {
            Some(p) => match p.decide(engram_authz::Action::Trace, &engram_authz::Resource::Server) {
                engram_authz::Decision::Allow => true,
                engram_authz::Decision::Deny(engram_authz::Denial::ExplicitDeny { .. }) => false,
                engram_authz::Decision::Deny(_) => p.has_right(engram_authz::AdminRight::Trace),
            },
            None => self.trace_marker,
        };
        if marked {
            if trace_permitted {
                // A privileged operation, on the audit trail before the
                // statement runs traced, naming who traced: one whose record
                // the trail refuses is not run, as nothing is done off the
                // record.
                if !self.audit(true, engram_audit::AuditEvent::privileged("TRACE")) {
                    return self.fail(out, crate::session::AUDIT_UNAVAILABLE, "the audit trail is unavailable; retry");
                }
                counted!("bolt.trace marker honoured");
                crate::counters::TRACE_MARKER_HONOURED
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else {
                counted!("bolt.trace marker ignored: tracing not permitted");
                crate::counters::TRACE_MARKER_IGNORED
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if !TRACE_MARKER_IGNORED_NOTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    engram_observe::log_line!(
                        "[bolt] a statement carried {TRACE_MARKER} and was not traced: the \
                         marker is honoured only for a principal holding TRACE, or, with \
                         authentication off, when the configuration file sets `marker = \
                         true` under [trace] (noted once per process)"
                    );
                }
            }
        }
        let trace_this = (self.trace_counters || (marked && trace_permitted)) && plan_mode.is_none();
        let t_entry = if trace_this {
            self.trace_now_us(self.at.graph())
        } else {
            None
        };
        let params = match it.next().map(crate::packstream::decode_client_value) {
            None => BTreeMap::new(),
            Some(Ok(Value::Map(m))) => m,
            Some(Err(e @ (PackError::NotAParameter { .. } | PackError::OutOfBounds { .. }))) => {
                return self.refuse_structure(&e, out);
            }
            Some(Ok(_)) | Some(Err(_)) => {
                return Err(WireError::Protocol("RUN parameters must be a map".into()));
            }
        };
        if trace_this {
            let t_decoded = self.trace_now_us(self.at.graph());
            self.trace_entry_us.set(t_entry);
            self.trace_decode_us.set(match (t_entry, t_decoded) {
                (Some(a), Some(b)) => Some(b.saturating_sub(a)),
                _ => None,
            });
        }
        counted!("bolt.statements run");
        if self.trace_statements {
            log_statement(&StatementLine::new(
                LineHead::new("[bolt] conn ").number(self.connection_id).words(" RUN "),
                &query,
                self.trace_form(),
                TRACE_STATEMENT_CHARS,
            ));
        }
        // The process's resident set BEFORE this statement runs, so a
        // statement that grows the heap by more than `RSS_GROWTH_REPORT_BYTES`
        // names itself in the log. The server's 30 s memory line saw the
        // deployment go from 8.5 to 11.0 GB of RSS inside one tick and be
        // OOM-killed at 12Gi, and could not say which of the corpus's 371
        // statements did it.
        //
        // By default the statement starts from a recent sample and is read
        // again only if it ran long enough to have grown anything
        // (`GrowthWatch`); a read around every statement is a setting. The
        // block cache's share is read at the same moments as the resident
        // set and at no others. Nothing is read with no reader registered,
        // or with the report off.
        let growth = GrowthWatch::start(self.growth_report, self.growth_exact);
        // What the server's memory reclaim had let go of as the statement
        // began, and no meter's peak left on this thread from the last one:
        // its line names both (ledger L-2056's build 1031 reading).
        let reclaimed_at = engram_graph::stmt_memory::reclaimed_bytes();
        let _ = engram_graph::stmt_memory::take_last_statement_peak();
        // Fix 87 (instrument): the PARSE is timed beside the run, so a traced
        // statement's header says how much of its wall is the statement
        // text and how much the engine — the Commitment zero-row listing
        // ran 0.11 ms inside `run_stmt` and 1.4–2.2 ms end to end on the
        // mirror (Neo4j 0.4–1.0), and nothing said where the rest went.
        let t_parse = if trace_this {
            self.trace_now_us(self.at.graph())
        } else {
            None
        };
        // A coordinate whose keys were destroyed — its realm shredded, its
        // namespace dropped — is parsed uncached: authorization refuses its
        // statement below, and the shred or the drop let go of the scope in
        // every worker's cache (the follow-up L-1185), so a session still
        // open after it put each text it sent, literals included, back
        // under that scope, to stay for as long as the cache kept it (ledger
        // L-1576). Asked of the policy this statement's boundary revalidated.
        let (realm, ns) = (self.at.graph().realm(), self.at.graph().namespace());
        let uncached = self.auth.policy.as_ref().is_some_and(|p| p.keys_destroyed(realm, ns));
        let parsed = match self.statement_cache.as_ref().filter(|_| !uncached) {
            // Scoped to this session's (realm, namespace): a statement another
            // tenant parsed is never answered here, so a hit cannot reveal
            // their activity.
            // Its planner hints with it, read by the same parse and cached
            // beside it (ledger L-2124): a hinted statement is parsed once.
            Some(cache) => cache
                .parse_hinted((realm.0, ns.0), &query)
                .map(|(stmt, hints, hit)| {
                    let counter = if hit {
                        &crate::counters::STATEMENT_CACHE_HITS
                    } else {
                        &crate::counters::STATEMENT_CACHE_MISSES
                    };
                    counter.add(1);
                    (stmt, hints)
                }),
            None => engram_cypher::parse_any_hinted(&query)
                .map(|(stmt, hints)| (std::sync::Arc::new(stmt), engram_cypher::held_hints(hints))),
        };
        let (parsed, hints) = match parsed {
            Ok(q) => q,
            Err(e) => {
                // What an option before the statement may be is no matter of its syntax, in Neo4j's codes.
                let code = match e {
                    engram_cypher::ParseError::Option { .. } => "Neo.ClientError.Statement.ArgumentError",
                    _ => "Neo.ClientError.Statement.SyntaxError",
                };
                return self.fail(out, code, &e.to_string());
            }
        };
        // The type check (ledger L-2366): the verdict Neo4j's compiler would give this statement with these
        // parameters' types. In report mode it is counted and logged by digest when it would refuse, and nothing here
        // changes what runs.
        // The verdict is this connection's own, reached under this principal, and kept nowhere for a namespace whose
        // keys are destroyed, as the statement cache keeps nothing there.
        if let Some(check) = self.type_check.as_ref() {
            // The digest as the slow line names it, made here: the timer's own lookup would spend its first sight
            // of the text, which carries the shape to the slow line.
            let digest = || {
                let d = crate::session::statement_digest(&query);
                u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
            };
            let whose = self.auth.principal.as_ref().map(|p| (p.issuer(), p.subject()));
            if check.refuses() {
                // In refusing mode the verdict is the answer, before anything of the statement runs, and with the
                // code Neo4j's compiler gives it. It is of the text and the parameters' types alone.
                let refused =
                    check.refusal(&mut self.verdicts, whose, !uncached, &query, &parsed, &params, digest, elapsed_us());
                if let Some(why) = refused {
                    return self.fail(out, "Neo.ClientError.Statement.SyntaxError", &why);
                }
            } else {
                check.report(&mut self.verdicts, whose, !uncached, &query, &parsed, &params, digest, elapsed_us());
            }
        }
        // What the server runs, listed or stopped: this session's own
        // identity's, and what its rights reach. No graph is asked.
        if let engram_cypher::Stmt::Schema(engram_cypher::SchemaCmd::Transactions(cmd)) = &*parsed {
            return self.run_transactions(cmd, &parsed, plan_mode.is_some(), (query.as_str(), &params), tx_deadline, out);
        }
        // Read access mode writes nothing (remediation plan M4): refused
        // before authorization, as the client's own choice and not a
        // permission it lacks, so it is not a denial on the record.
        // An EXPLAIN runs nothing, so it writes nothing in read access mode
        // either, as Neo4j answers it.
        let explained = plan_mode == Some(engram_cypher::PlanMode::Explain);
        if !self.its_database_takes(&parsed, explained, out)? {
            return Ok(());
        }
        if read_only && !explained && writes_anything(&parsed) {
            sometimes!("bolt.a write in read access mode was refused", true);
            return self.fail(
                out,
                "Neo.ClientError.Statement.AccessMode",
                "a write is refused in read access mode: the transaction or the statement was opened with \
                 `mode: \"r\"`",
            );
        }
        if plan_mode.is_some() && matches!(&*parsed, engram_cypher::Stmt::Admin(_)) {
            return self.fail(
                out,
                "Neo.ClientError.Statement.NotSupported",
                "EXPLAIN and PROFILE describe a query or a schema command; an administrative statement is not planned",
            );
        }
        if let engram_cypher::Stmt::Admin(cmd) = &*parsed {
            // Administration is charged like any statement: a principal that
            // may administer may not flood the catalogue past its limits.
            let Some(ticket) = self.admit_statement(out)? else {
                return Ok(());
            };
            let r = self.run_admin(cmd, &query, (&params, tx_deadline), out);
            self.finish_admitted(ticket, 0);
            return r;
        }
        // The rate limits, before authorization and any engine work. A denied
        // statement is charged to its principal's statement rate like any
        // other (remediation plan M28): each denial is a record on the audit
        // trail, and uncharged a principal could write them as fast as its
        // connection carries them. Past its rate, a principal is refused as
        // rate limited — counted by the limiter into one record an interval —
        // before its statement's rights are weighed at all. An in-process
        // session's statement arrives as a RUN like a socket's, so it is
        // admitted here too.
        let ticket = match self.admit_statement(out)? {
            Some(t) => t,
            None => return Ok(()),
        };
        // Authorized with its parameters: a statement text a call runs may
        // be one of them (`inner_statements`).
        // EXPLAIN is authorized exactly as its statement is: what the session
        // could not run, it may not have described.
        self.describing = plan_mode == Some(engram_cypher::PlanMode::Explain);
        let authorized = self.authorize(&parsed, &query, &params, out);
        self.describing = false;
        if !authorized? {
            self.finish_admitted(ticket, 0);
            return Ok(());
        }
        // A PARAMETER THE STATEMENT NAMES AND ITS CLIENT DID NOT SEND IS
        // REFUSED HERE, BEFORE ANY OF IT RUNS (ledger L-2288), as Neo4j
        // refuses it: by the statement's text, whatever of it a run would
        // evaluate. The evaluator raises a missing parameter where it
        // evaluates one and nowhere else, so `MATCH (n:L) WHERE n.x =
        // $missing RETURN count(n)` answered 0 over a label with no member,
        // `RETURN CASE WHEN false THEN $missing ELSE 1 END` answered 1, and
        // a write whose missing parameter stood behind a filter no row
        // passed wrote what stood before it. A client that forgot a
        // parameter was told nothing.
        //
        // After authorization and the limits: what the session may not run
        // is denied and recorded as a denial whatever it sent beside it, and
        // a refusal here is charged as any statement is. An EXPLAIN is
        // described without its parameters, and runs nothing.
        if plan_mode != Some(engram_cypher::PlanMode::Explain) {
            if let Some(missing) = missing_parameters(&query, &params) {
                counted!("bolt.statements refused for a parameter they name and were not sent");
                self.finish_admitted(ticket, 0);
                return self.fail(
                    out,
                    "Neo.ClientError.Statement.ParameterMissing",
                    &format!("Expected parameter(s): {missing}"),
                );
            }
        }
        // The other namespaces it reads, each resolved and authorized on its
        // own, before any engine work (security milestone §7).
        self.statement_federation = match self.federation_for(&parsed, &query, &params, out)? {
            Some(f) => f,
            None => return Ok(()),
        };
        // What it may see of its own graph — labels, types, properties —
        // resolved once, for the whole statement.
        let graph_now = std::sync::Arc::clone(self.at.graph());
        self.statement_access = self.access_scope(&graph_now);
        self.statement_write = self.write_scope(&graph_now);
        // A planner hint naming an index this graph does not hold is refused
        // by name, as Neo4j refuses it (ledger L-2124; the owner, 2026-11-05),
        // looked up once the statement is authorized and its scope known: a
        // hint on a label the scope hides is answered as one naming no index.
        // Engram's planner chooses its own seeks; a hint it can serve changes
        // nothing. A hint under `USE NAMESPACE n` is looked up in `n`'s
        // graph, under the session's scope there, as its arm runs: through
        // the statement's federation (L-2124's re-review).
        let hints: &[engram_cypher::IndexHint] = hints.as_deref().unwrap_or(&[]);
        let unserved = match hints.iter().find(|h| !h.on_pattern) {
            Some(h) => {
                counted!("bolt.a planner hint naming a label its variable does not carry was refused");
                Err(RunError::HintRefused(h.clone()))
            }
            // Nearly every statement: nothing to look up, nothing installed.
            None if hints.is_empty() => Ok(()),
            // A transaction begun at a point reads its point-in-time view,
            // and its hints are looked up there, in the graph as it stood:
            // looked up in the graph as it stands, an index declared after
            // the point served a hint the point held no index for.
            None => engram_graph::with_federation(self.statement_federation.clone(), || {
                self.as_of
                    .as_deref()
                    .unwrap_or(&graph_now)
                    .index_hint_unserved(hints, self.statement_access.as_deref())
            })
            .and_then(|h| match h {
                Some(h) => {
                    counted!("bolt.a planner hint naming no index was refused");
                    Err(RunError::HintRefused(h))
                }
                None => Ok(()),
            }),
        };
        // Refused as its run's refusal would be (`answer_statement_error`):
        // the lookup reads the catalogue under the statement's key view, so
        // a key outage met there is refused by reference, never with the
        // custodian's answer. Nothing ran, and nothing of it is kept.
        if let Err(e) = unserved {
            self.finish_admitted(ticket, 0);
            self.statement_federation = None;
            self.statement_access = None;
            self.statement_write = None;
            return self.answer_statement_error(e, &parsed, &query, None, None, out);
        }
        // Described under the statement's scope, as running it would read:
        // EXPLAIN answers here, and runs nothing; PROFILE runs the statement
        // with the plan it would answer, described before it runs.
        let profile_plan = match plan_mode {
            None => None,
            Some(mode) => match self.describe_stoppable(&parsed, &query, &params, tx_deadline) {
                // Stopped: whatever came back is not its plan, and nothing of
                // it is kept or run.
                Err(why) => {
                    self.finish_admitted(ticket, 0);
                    self.statement_federation = None;
                    self.statement_access = None;
                    self.statement_write = None;
                    let (code, message) = why.failure();
                    return self.fail(out, code, message);
                }
                // Under a scope that hides anything, PROFILE says no store
                // or block figure and no decision (`explain::profile`).
                Ok(Ok(plan)) if mode == engram_cypher::PlanMode::Profile => {
                    Some((plan, self.statement_access.as_ref().is_some_and(|s| !s.is_unrestricted())))
                }
                Ok(described) => {
                    // EXPLAIN's answer, or a description that failed: nothing
                    // runs, and its place under the limits goes back now.
                    self.finish_admitted(ticket, 0);
                    self.statement_federation = None;
                    self.statement_access = None;
                    self.statement_write = None;
                    return match described {
                        Err(e) => self.answer_statement_error(e, &parsed, &query, None, None, out),
                        Ok(plan) => {
                            self.pending_summary = Some(plan_summary(&plan, false));
                            let point = self.answered_point();
                            let result = QueryResult {
                                columns: plan.columns,
                                rows: Vec::new(),
                            };
                            self.open_stream(result, point, None, out)
                        }
                    };
                }
            },
        };
        // PROFILE's clock: the server's statement clock, in microseconds.
        let profile_from = profile_plan.as_ref().and_then(|_| profile_clock_us(self.at.graph()));
        let parse_us: Option<i64> = match (
            t_parse,
            if trace_this {
                self.trace_now_us(self.at.graph())
            } else {
                None
            },
        ) {
            (Some(a), Some(b)) => Some(b.saturating_sub(a)),
            _ => None,
        };
        self.last_parse_us.set(parse_us);
        // REGISTERED FOR AS LONG AS IT RUNS, so the server's watchdog and the
        // connection's reader can stop it (remediation plan H11). Its flag is
        // the engine's to read at its checkpoints; why it was set is answered
        // below.
        let realm = self.statement_realm();
        let running = self.statements.as_ref().map(|r| {
            r.begin_at(
                &mut self.statement_place,
                crate::statements::StatementStart {
                    connection: self.connection_id,
                    realm,
                    standing: self.auth.policy.as_ref().map(|p| std::sync::Arc::clone(p.standing())),
                    tx_deadline,
                    resets_handled: self.resets_handled,
                },
            )
        });
        self.say_what_runs(running.as_ref(), &query);
        self.timer.parsed();
        let flag = running.as_ref().map(crate::statements::RunningStatement::flag);
        // Inside an explicit transaction, install the session's transaction for
        // exactly this statement's execution so its writes buffer into it (and
        // read-your-writes holds); otherwise the statement autocommits. The
        // transaction is carried back into the session for the next message.
        let graph = std::sync::Arc::clone(self.at.graph());
        // A point-in-time transaction's statement: on the view, with no
        // transaction — the view is one point, and writes nothing. Read
        // under the live column catalogue: a property encrypted since the
        // transaction began is withheld from this statement as from any.
        // Taken again here, before the cancellable run below, so that its
        // refusal answers the RUN rather than the statement's closure.
        let as_of_view = match self.as_of.clone() {
            None => None,
            Some(held) => match graph.view_refreshed(&held) {
                Ok(view) => {
                    self.as_of = Some(std::sync::Arc::clone(&view));
                    Some(view)
                }
                Err(e) => {
                    sometimes!("bolt.a point-in-time view could not be taken again", true);
                    // Admitted and not run: its place under the limits goes
                    // back now, as a denied statement's does.
                    self.finish_admitted(ticket, 0);
                    // Defensive, and reached by no test: taking the view
                    // again reads no key today — it fails only for a handle
                    // that is not a view, or a point the store no longer
                    // holds. A key it came to need would be the custodian's
                    // answer, refused as one met inside any statement is: by
                    // reference, the answer to the operator.
                    if keys_unavailable(&e) {
                        return self.refuse_keys_unavailable_inside(out, &e.to_string());
                    }
                    return self.fail(
                        out,
                        "Neo.TransientError.Transaction.Outdated",
                        &format!("`engram.asOf`: the point-in-time view could not be read under the current schema: {e}"),
                    );
                }
            },
        };
        // A statement of an explicit transaction that has written nothing,
        // and that writes nothing, reads the transaction's snapshot (L-1088).
        // One that writes a file reads it through the view from the start:
        // read on the graph and then again for a commit that landed while it
        // ran, it wrote its file twice — the second refused as a file already
        // there — and the first went without its record. One that works on
        // what the graph keeps of itself — a pin, its change feed, the
        // algorithm results it keeps — is read as it stands, the whole
        // statement, as outside a transaction: a view of the past holds none
        // of them.
        let snapshot_read = match (self.txn.has_writes(), self.txn_snapshot.as_ref()) {
            (Some(wrote), Some(snap))
                if as_of_view.is_none()
                    && !wrote
                    && matches!(&*parsed, engram_cypher::Stmt::Query(_))
                    && !parsed.may_write() =>
            {
                let procedures = parsed.effects().procedures;
                let on_points = procedures.iter().any(|p| {
                    p.starts_with("engram.snapshot.") || p.starts_with("db.cdc.") || p.starts_with("engram.algo.result.")
                });
                let once = procedures.contains("engram.export.file") || procedures.contains("engram.load.csv");
                (!on_points).then_some((snap.at, once))
            }
            _ => None,
        };
        // A statement that may write, run with no transaction around it —
        // serialisable autocommit off, as `--bulk-ingest` sets it — publishes
        // each write as it runs: a refusal once it has run rolls nothing back
        // (ledger L-1920).
        let publishes_as_it_runs = as_of_view.is_none()
            && self.txn.is_none()
            && parsed.may_write()
            && !graph.serialisable_autocommit_enabled();
        // One that may write, with no transaction of the session's around
        // it: what it wrote can take effect before it is answered — published
        // as it ran, or committed by its serialisable autocommit before its
        // audited reads are recorded — and once it has, it is never told to
        // run again (ledger L-1947). Whether it did is noted as it runs, so a
        // statement refused before it wrote anything still is.
        let autocommits_a_write = as_of_view.is_none() && self.txn.is_none() && parsed.may_write();
        // A schema statement writes as it runs, through a path of its own,
        // inside a transaction of the session's or not: a constraint's
        // declaration commits before its backfill reads the population, and a
        // refusal after it leaves the constraint declared (ledger L-1950).
        // Unless its build failed and dropped it again: then nothing of the
        // statement stands, the graph notes nothing it published
        // (`create_constraint`), and it keeps the code a driver retries.
        // Inside an explicit transaction it is applied at the COMMIT, and
        // took no effect as it ran (ledger L-2370).
        let declares = as_of_view.is_none() && self.txn.is_none() && matches!(&*parsed, engram_cypher::Stmt::Schema(_));
        // An export a statement before this one recorded and left behind is
        // not this one's to put on the record.
        drop(engram_graph::export::take_exports());
        // A file one before it opened is not one this is held to find as it
        // was. And every statement's end records its own: one still here was
        // left by a statement that did not come to its end, and is recorded
        // now, as nobody's: this session's principal opened none of them.
        let left = engram_graph::load_csv::take_imports();
        if !left.is_empty() {
            self.record_imports_left_behind(left);
        }
        // What the storm rule keys it by (ledger L-2056): its principal and
        // its text's digest, hashed, so a kind stopped for memory three
        // times in a minute is refused in its realm alone.
        let storm_key = self.storm_key(&query);
        // Its own batches alone are counted: a statement that ended in a panic
        // on this thread took none of its count.
        let _ = engram_graph::take_batches_committed();
        // What the server's memory lines name it by while it runs (ledger
        // L-2072): this connection, its text, and when it began.
        let name = self.statement_name(&query);
        // The block cache names the blocks the statement misses and evicts
        // by its shape while it runs (ledger L-2503): its name's digest
        // where the memory lines name it, else the timer's for its text,
        // the digest `/statement-shapes` reports either way. Given back
        // however the run ends.
        let _reads_for_shape = engram_store::block_returns::reads_for_shape(
            name.as_ref().map_or_else(|| self.timer.digest_of(&query), |n| u64::from_be_bytes(n.digest)),
        );
        let run = || engram_graph::stmt_memory::with_statement_name(name.clone(), || engram_graph::stmt_memory::with_storm_key(storm_key, || engram_graph::with_cancel(flag, || if let Some(view) = as_of_view.as_ref() {
            self.run_traced(view, &parsed, params, trace_this, &query)
        } else if let Some(txn) = self.txn.take() {
            let (txn, r) = match snapshot_read {
                Some((at, once)) => self.read_at_snapshot(&graph, txn, at, once, &parsed, params, trace_this, &query),
                None => graph.with_txn(txn, || self.run_traced(&graph, &parsed, params, trace_this, &query)),
            };
            self.txn.put(txn);
            r
        } else if graph.serialisable_autocommit_enabled() && parsed.may_write() {
            // SERIALISABLE AUTOCOMMIT — for a statement that CAN write. One
            // that cannot (decided from its syntax, `Stmt::may_write`) takes
            // the plain path below: it has nothing to buffer, nothing to
            // validate and nothing to re-run, and a transaction around it
            // would only record every read it makes. The read path therefore
            // costs exactly what it did before this existed.
            //
            // The statement runs inside a
            // transaction of its own: its reads are recorded, its writes are
            // buffered, and the commit validates that nothing it read moved
            // before it wrote. If something did — two sessions incrementing
            // one counter, both having read the old value — the loser's
            // commit aborts and the statement RE-RUNS on the new value,
            // instead of writing a stale result over a fresh one. Measured
            // before this existed: 8 clients × 200 `SET n.hits = n.hits + 1`
            // on one node landed 756 of 1,600.
            //
            // A statement that only reads never validates and never re-runs,
            // so the common path costs a transaction begin and a snapshot pin.
            // A conflict on a genuinely hot key is the ordinary case, not an
            // error: eight sessions incrementing one counter serialise, and
            // each loses several rounds before it wins. The bound is against
            // livelock, not a budget a normal statement should ever reach;
            // a yield between attempts lets the winner's publish land.
            let retries = graph.autocommit_retry_limit();
            // Conflicts tolerated while HOLDING the locks before falling
            // back to plain OCC — a statement whose conflicts come from its
            // READ set must not camp on keys a lock cannot help.
            const ESCALATED_LOSS_BOUND: u32 = 32;
            let mut attempt = 0u32;
            let mut escalated_losses = 0u32;
            // What an embedding provider answered one attempt, the next is.
            let _answers = engram_graph::embed::across_runs();
            // The escalation lane (W2.2): the sorted union of write-set keys
            // the conflicts have named, and the FIFO guards held across
            // re-runs. Advisory — OCC validation stays the sole correctness
            // authority; the queue only ORDERS the losers so they stop
            // burning full re-executions against each other.
            let mut locked: Vec<Vec<u8>> = Vec::new();
            let mut guards = crate::held_locks::HeldLocks::default();
            loop {
                // An attempt's own, not one's before it.
                let _ = engram_graph::take_batches_committed();
                // Asked before the attempt: one that asks an embedding provider
                // gives its locks back, and lost its turn all the same.
                let queued = !guards.is_empty();
                let txn = graph.open_txn();
                // AUTOCOMMIT, marked as such: this wrapper exists to make ONE
                // statement's write durable, so it is not the "enclosing
                // transaction" an algorithm's `write` mode refuses to run
                // inside. Marking it is what lets that mode be reachable over
                // Bolt at all — see `Graph::in_explicit_txn`. Whether the
                // attempt published anything as it ran is noted: one that
                // did is never run again (ledger L-2630).
                let (((txn, r), published), waited) = engram_graph::noting_waits_to_retry(|| {
                    engram_graph::noting_publishes(|| {
                        graph.with_autocommit_txn(txn, || {
                            guards.over(|| self.run_traced(&graph, &parsed, params.clone(), trace_this, &query))
                        })
                    })
                });
                // Nor is one whose batch waited to be tried again: ON ERROR
                // RETRY's time is the statement's, and each run here would give
                // it that time once more.
                let published = published || waited;
                // Its result is charged BEFORE its commit (remediation plan
                // M40): a result refused once its writes were published would
                // be a failure whose writes landed, and its driver's retry
                // would write them again.
                // An attempt a conflict re-runs gives its charge back first.
                self.auth.result_hold = None;
                let r = match r {
                    Ok(result) => match self.charge_result(&result) {
                        Ok(hold) => {
                            self.auth.result_hold = hold.map(Ok);
                            Ok(result)
                        }
                        Err(refused) => {
                            graph.rollback_owned(txn);
                            self.auth.result_hold = Some(Err(refused));
                            break Ok(result);
                        }
                    },
                    failed => failed,
                };
                match r {
                    Ok(result) => match self.commit_resolved(&graph, txn) {
                        Ok(()) => {
                            crate::counters::record_win(attempt);
                            break Ok(result);
                        }
                        // Run again only while the attempt published nothing
                        // (ledger L-2640). A `CALL { } IN TRANSACTIONS` commits
                        // its batches as it runs, and a clause after it writes
                        // in the transaction this commit publishes: run again
                        // whole, every batch was written again. Once one has
                        // committed, the lost race is the answer, and the
                        // statement is refused as one that took effect.
                        Err((engram_graph::GraphError::TxnConflict, info))
                            if attempt < retries && !published =>
                        {
                            attempt += 1;
                            crate::counters::AUTOCOMMIT_RERUNS
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            counted!("bolt.autocommit statements re-run on conflict");
                            // WHAT did it collide on? The two candidate fixes
                            // for the re-run rate are chosen by this answer,
                            // so record it before doing anything about it.
                            if let Some(k) = info.as_ref().and_then(|i| i.conflicting.first()) {
                                crate::counters::record_conflict_class(k);
                            }
                            if queued {
                                escalated_losses += 1;
                                crate::counters::ESCALATED_LOSSES
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                if escalated_losses > ESCALATED_LOSS_BOUND {
                                    guards.clear();
                                    locked.clear();
                                }
                            }
                            // ESCALATE when the conflict is on a key this
                            // statement itself WRITES — only a write-write
                            // conflict can be queued behind.
                            // Not for one whose batches may wait to be tried
                            // again: it would wait with the locks held.
                            let escalate = graph.conflict_escalation_enabled()
                                && !parsed.retries_its_batches()
                                && escalated_losses <= ESCALATED_LOSS_BOUND
                                && info.as_ref().is_some_and(|i| {
                                    i.conflicting.iter().any(|k| i.write_set.contains(k))
                                });
                            if escalate {
                                let info = info.expect("checked above");
                                let mut union: std::collections::BTreeSet<Vec<u8>> =
                                    locked.drain(..).collect();
                                union.extend(info.write_set);
                                // Drop every held guard BEFORE re-acquiring:
                                // acquisition is then ascending-from-nothing
                                // in sorted key order, so no hold-and-wait
                                // cycle can form between statements.
                                guards.clear();
                                locked = union.into_iter().collect();
                                counted!("bolt.autocommit escalated to the entity lock");
                                crate::counters::ESCALATIONS
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                for k in &locked {
                                    guards.push(graph.lock_conflict_key(k.clone()));
                                }
                            } else if guards.is_empty() {
                                // Plain-OCC growing backoff: the winner still
                                // needs CPU to publish; a loser re-running
                                // instantly on every core can starve it
                                // under a container quota.
                                for _ in 0..=attempt.min(64) {
                                    std::thread::yield_now();
                                }
                            }
                            continue;
                        }
                        // Stopped as its commit walked the store (ledger
                        // L-2773): answered as one stopped while it ran.
                        Err((engram_graph::GraphError::Cancelled, _)) => break Err(engram_graph::RunError::Cancelled),
                        Err((e, _)) => break Err(engram_graph::RunError::Graph(e)),
                    },
                    // A conflict met as it ran (ledger L-2630): a write found
                    // its target committed after the attempt's transaction
                    // began, and applied nothing. Run again, as a commit's
                    // conflict is, within the same bound, while the attempt
                    // published nothing: nothing of it has gone to the client
                    // either, whose rows are held in the result until the
                    // attempt commits and sent at its PULL, and whose counts
                    // are set only by a run that is answered. Past the bound
                    // the conflict is the answer, with the code a driver
                    // retries; once it published, the code none runs again
                    // (ledger L-1947).
                    Err(engram_graph::RunError::Graph(engram_graph::GraphError::TxnConflict))
                        if attempt < retries && !published =>
                    {
                        graph.rollback_owned(txn);
                        attempt += 1;
                        crate::counters::AUTOCOMMIT_RERUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        counted!("bolt.autocommit statements re-run on a conflict met as they ran");
                        if guards.is_empty() {
                            for _ in 0..=attempt.min(64) {
                                std::thread::yield_now();
                            }
                        }
                        continue;
                    }
                    Err(e) => {
                        graph.rollback_owned(txn);
                        break Err(e);
                    }
                }
            }
        } else {
            self.run_traced(&graph, &parsed, params, trace_this, &query)
        })));
        // PROFILE keeps the counters its run moves, one entry each and no
        // event, and times it (ledger L-2195).
        let ((run_result, took), ran_counters) = if profile_plan.is_some() {
            let (ran, counters) = engram_observe::with_counters(|| {
                if autocommits_a_write || declares {
                    engram_graph::noting_publishes(run)
                } else {
                    (run(), false)
                }
            });
            (ran, Some(counters))
        } else if autocommits_a_write || declares {
            (engram_graph::noting_publishes(run), None)
        } else {
            ((run(), false), None)
        };
        let profile_ns = match (profile_from, profile_plan.as_ref().and_then(|_| profile_clock_us(self.at.graph()))) {
            (Some(a), Some(b)) => b.saturating_sub(a).saturating_mul(1000),
            _ => 0,
        };
        let batches = engram_graph::take_batches_committed();
        // Its last commit is not made where its run failed, or where its
        // principal's allowance refused its result.
        let refused = run_result.is_err() || matches!(self.auth.result_hold, Some(Err(_)));
        let took_effect = took.then_some(if declares {
            TookEffect::Declared
        } else if publishes_as_it_runs {
            TookEffect::Published
        } else if refused && batches.batches > 0 {
            TookEffect::InBatches {
                alone: !matches!(run_result, Err(RunError::Graph(engram_graph::GraphError::Store(_)))),
            }
        } else {
            TookEffect::Committed
        });
        // The point its bookmark names, taken now that it is answered: by its
        // last PULL another session may have committed (see `bookmark`). A
        // read at its transaction's snapshot names the snapshot's.
        let answered_at = match snapshot_read {
            Some((at, _)) => Some(at.point),
            None => self.answered_point(),
        };
        let stopped = running.and_then(crate::statements::RunningStatement::end);
        // Nothing is answered from a graph that goes, whatever it computed.
        let (run_result, stopped) = self.ended_on_its_graph(run_result, stopped);
        // How its run ended, for both its end lines to say (ledger L-2438).
        let ended = run_ended(&run_result, stopped);
        // Where its time went (ledger L-2189), answered or refused alike.
        self.timer.finish(autocommits_a_write || declares || parsed.may_write(), self.at.coordinate(), &query, ended);
        // What a failed statement was charged goes with it.
        if run_result.is_err() {
            self.auth.result_hold = None;
        }
        if let Some(Growth {
            before,
            after,
            cache_delta,
        }) = growth.finish()
        {
            // The meter's peak, and what the reclaim let go of meanwhile
            // (ledger L-2056): the growth is the process's net change over the
            // statement, so a reclaim step during it netted its growth out,
            // and on a loaded server (build 1031, 13:15Z) four statements holding
            // 4.5 to 7 GB printed no line. One whose meter passed the
            // report's threshold is named whatever the net change.
            let peak = engram_graph::stmt_memory::take_last_statement_peak();
            let reclaimed = engram_graph::stmt_memory::reclaimed_bytes().saturating_sub(reclaimed_at);
            let grew = after.saturating_sub(before);
            if reports_growth(grew, peak) {
                counted!("bolt.statements that grew the resident set");
                log_statement(&growth_report_held(
                    grew,
                    cache_delta,
                    before,
                    after,
                    (peak, reclaimed),
                    ended,
                    self.connection_id,
                    &query,
                ));
            }
        }
        // AUDIT READS (remediation plan M30): an audited column's values go
        // out only with their record. One the trail takes holds this reply,
        // and every reply after it, until it is durable — the adapter waits
        // on its ticket; one it refuses withholds the rows below.
        let mut recorded = self.audit_column_reads(&query);
        if let Some(fed) = self.statement_federation.take() {
            recorded &= self.audit_source_reads(&fed, &query);
        }
        // Every export it made is a data access on the record, whether or
        // not the statement then failed: a file it wrote is on the disk
        // either way (the security plan's NEW-11) — and is removed when its
        // record is refused.
        recorded &= self.audit_exports(&query);
        // So is every CSV file it opened, or was refused.
        recorded &= self.audit_imports(&query);
        self.statement_access = None;
        self.statement_write = None;
        self.finish_admitted(ticket, run_result.as_ref().map_or(0, |r| r.rows.len() as u64));
        // Whatever it is answered with below, a refusal a driver retries is
        // answered as one it does not once the statement took effect.
        self.took_effect = took_effect;
        self.batches_committed = batches;
        let answered = match run_result {
            // Not one value of the column leaves off the record: the result
            // is dropped whole, and the statement fails as the trail's
            // unavailability, which a driver retries once it has room — a
            // statement whose writes the trail's refusal came after
            // excepted.
            Ok(_) if !recorded => {
                self.auth.result_hold = None;
                sometimes!("bolt.an audited column was withheld because its access record was refused", true);
                self.fail(out, crate::session::AUDIT_UNAVAILABLE, "the audit trail is unavailable; retry")
            }
            Ok(result) => {
                // A read transaction's COMMIT names what its last statement read.
                if let (true, Some(at)) = (self.txn.is_some(), answered_at) {
                    self.txn_point = at;
                }
                // PROFILE's plan carries what ran (ledger L-2195).
                if let (Some((plan, restricted)), Some(counters)) = (profile_plan, ran_counters.as_ref()) {
                    let rows = result.rows.len() as u64;
                    let plan = engram_graph::explain::profile(plan, rows, profile_ns, counters, restricted);
                    self.pending_summary = Some(plan_summary(&plan, true));
                }
                // Held for its client, its result is named by the statement
                // that made it (ledger L-2072).
                self.open_stream(result, answered_at, name, out)
            }
            // Refused, and answered as every statement's refusal is.
            Err(e) => self.answer_statement_error(e, &parsed, &query, stopped, took_effect, out),
        };
        self.took_effect = None;
        self.batches_committed = Default::default();
        answered
    }

    /// Answer `e`, a statement's refusal, as a refused statement is
    /// answered: a key outage by reference alone, its cause to the
    /// operator's hook and its first refusal on the record; a stop with why
    /// it was stopped (`stopped`); a read outside its key view told nothing
    /// of what it reached; a denial on the record; and every other refusal
    /// with its code. The run's result is answered here, and so is the
    /// lookup of the statement's planner hints before it runs (L-2124's
    /// re-review), which reads the index catalogue under the statement's
    /// key view: answered apart, a key outage met there went to the client
    /// as `ExecutionFailed`, which no driver retries, with the custodian's
    /// answer in its message, the hook not told and nothing recorded.
    /// `took_effect` is what of the statement took effect before it was
    /// refused.
    fn answer_statement_error(
        &mut self,
        e: RunError,
        parsed: &engram_cypher::Stmt,
        query: &str,
        stopped: Option<crate::statements::StopReason>,
        took_effect: Option<TookEffect>,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        match e {
            // Its text is the custodian's answer: the server's, not the client's.
            RunError::Graph(e) if keys_unavailable(&e) => match self.position_key_unavailable.take() {
                // A position it handed back, of a generation of the bookmark
                // key that cannot be produced: the outage a bookmark BEGIN
                // names is, refused and recorded as that one is.
                Some(p) => {
                    let message = self.bookmark_keys_unavailable(p.what, p.key, &p.cause);
                    self.fail(out, "Neo.TransientError.General.DatabaseUnavailable", &message)
                }
                None => self.refuse_keys_unavailable_inside(out, &e.to_string()),
            },
            // A statement that reached rows outside its key view met a
            // routing fault, not a permission it lacked: refused, and told
            // nothing of the coordinate it reached.
            // Stopped, and answered with why (remediation plan H11): the
            // engine says only that its flag was set.
            RunError::Cancelled => {
                let (code, message) = stopped.map_or(
                    ("Neo.ClientError.Transaction.Terminated", "the statement was cancelled"),
                    crate::statements::StopReason::failure,
                );
                sometimes!("bolt.a cancelled statement was answered with why", true);
                // What it had committed by then stands, and it is told so.
                let done = std::mem::take(&mut self.batches_committed);
                let stands = took_effect.and_then(|took| took.stands(done));
                if let Some(stands) = stands {
                    let why = stopped.unwrap_or(crate::statements::StopReason::Terminated);
                    counted!("bolt.stopped statements answered with what of them stands");
                    let (code, message) = why.failure_where_some_stands(&stands);
                    return self.fail(out, code, &message);
                }
                self.fail(out, code, message)
            }
            // Refused at the memory ceiling, never parked: a transient error a
            // driver retries, after the time it is told.
            RunError::MemoryPressure { retry_after_ms } => {
                self.retry_after_ms = Some(retry_after_ms);
                let told = RunError::MemoryPressure { retry_after_ms }.to_string();
                self.fail(out, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", &told)
            }
            // Its kind stopped too often: refused before anything ran, and
            // told to wait as long as the refusal stands. The server itself
            // runs no statement again for it, no more than for the ceiling.
            RunError::StoppedTooOften => {
                self.retry_after_ms = Some(engram_graph::stmt_memory::STORM_REFUSED_MS);
                let told = RunError::StoppedTooOften.to_string();
                self.fail(out, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", &told)
            }
            RunError::Graph(engram_graph::GraphError::Store(engram_store::StoreError::OutsideView { .. })) => {
                sometimes!("bolt.a statement that reached outside its key view was refused", true);
                self.fail(
                    out,
                    "Neo.DatabaseError.Statement.ExecutionFailed",
                    "the statement was refused: it reached data outside the namespaces it may read, and \
                     nothing of that data was returned",
                )
            }
            // Refused once it had run, its writes already published (ledger
            // L-1920): told it is one to run again, as a statement whose
            // writes a transaction held back is, its driver's managed
            // transaction would run it again and write them twice. Refused
            // with a code no driver retries, saying what was published.
            RunError::Graph(engram_graph::GraphError::ColumnsChanged)
                if took_effect == Some(TookEffect::Published) =>
            {
                counted!("bolt.statements refused once their writes were published");
                // Said below of all it wrote, its batches among it.
                self.batches_committed = Default::default();
                self.fail(
                    out,
                    "Neo.ClientError.Statement.ExecutionFailed",
                    "the graph's encrypted properties changed since the statement began — a property encrypted, \
                     decrypted or shredded, or its column key rotated or resealed — so what the statement read of \
                     them moved under it, and nothing was answered. What it wrote before it was refused was \
                     published as it ran: serialisable autocommit is off, as --bulk-ingest sets it, so no \
                     transaction held its writes back. Run again, it writes them again",
                )
            }
            e => {
                if let RunError::Forbidden(why) = &e {
                    // A column the session holds no DECRYPT or SEARCH on, a
                    // property or label it may not read, a namespace it may
                    // not name: a denial like any other, on the record first.
                    sometimes!("bolt.a statement was denied", true);
                    // A write to a shredded property first: its refusal
                    // names the destroyed key, and it is a write refused.
                    let class = if why.contains("column key was destroyed") && why.starts_with("writing ") {
                        "WRITE"
                    } else if why.contains("DECRYPT") || why.contains("encrypted") {
                        "DECRYPT"
                    } else if why.contains("may not delete") {
                        "DELETE"
                    } else if why.contains("may not WRITE") {
                        "WRITE"
                    } else {
                        "READ"
                    };
                    self.audit_refusal(
                        true,
                        engram_audit::AuditEvent::denied(
                            class,
                            engram_audit::SchemaName(format!(
                                "{}/{}",
                                self.at.graph().realm().0,
                                self.at.graph().namespace().0
                            )),
                            engram_audit::StatementDigest(crate::session::statement_digest(query)),
                        ),
                    );
                }
                let code = statement_failure_code(&e, parsed);
                if let (RunError::Graph(engram_graph::GraphError::TxnConflict), Some((what, id))) =
                    (&e, self.replay_lost.take())
                {
                    let seq = self.txn_snapshot.as_ref().and_then(|s| s.follower.as_ref()).map(|(_, seq)| *seq);
                    return self.fail(out, code, &replay_stands_still(what, id, seq));
                }
                self.fail(out, code, &e.to_string())
            }
        }
    }

    /// Hold `result` against the session's principal (remediation plan M40),
    /// or — a session that has not authenticated, on a server that
    /// authenticates nobody — with every other such session's results:
    /// `Ok(None)` on a server keeping no ledger, and for such a session on a
    /// ledger with no allowance, which neither sizes nor holds its result,
    /// unless the session is held to its connection's client certificate:
    /// then held for the sweep, and not sized. With the hold, the bytes the
    /// result was sized at, when it was: what the server's memory counts it
    /// at too, so a result is walked once ([`BoltServer::open_stream`]).
    fn charge_result(
        &self,
        result: &engram_graph::QueryResult,
    ) -> Result<Option<(crate::results::ResultHold, Option<usize>)>, crate::results::ResultRefusal> {
        let Some(ledger) = self.auth.results.as_ref() else {
            return Ok(None);
        };
        let presented = self.held_to_certificate();
        // Nothing would weigh it, and nothing but its session ends its
        // stream: sized and held, it would cost a walk over every value, and
        // a hold for each PULL to part and the writer to carry, for nothing.
        // A session held to its certificate has its stream ended by the
        // sweep as well, so its result is held for it, as a principal's is.
        if self.auth.policy.is_none() && presented.is_none() && ledger.per_principal() == 0 {
            return Ok(None);
        }
        // Sized only where the size is charged: to a principal, whose
        // results are counted with an allowance or without, or to the
        // allowance the sessions that do not authenticate share, where there
        // is one. With none, a result held to a certificate is held for the
        // sweep alone, which needs its entry and its rows, not its size.
        let sized = self.auth.policy.is_some() || ledger.per_principal() > 0;
        let bytes = if sized { crate::results::result_bytes(result) } else { 0 };
        let hold = match (self.auth.policy.as_ref(), presented) {
            // With the connection's client certificate, if it presented one:
            // a reloaded list that names it lets go of the result at the
            // watchdog's next sweep (the owner's decision of 2026-10-17,
            // item 62).
            (Some(policy), _) => ledger.hold_presenting(policy.standing(), bytes, self.peer.clone()),
            // So for a session that does not authenticate and is held to the
            // certificate, which is its credential: released when a list
            // names it, and drained past its notAfter (ledger L-1598).
            (None, Some(certificate)) => ledger.hold_unauthenticated_presenting(bytes, certificate),
            (None, None) => ledger.hold_unauthenticated(bytes),
        }?;
        Ok(Some((hold, sized.then_some(bytes))))
    }

    /// The client certificate a session that does not authenticate is held
    /// to ([`BoltServer::set_certificate_standing`]), shared: what its results
    /// are held to as well, so that the result ledger's sweep ends its
    /// streams as it ends an authenticated session's (ledger L-1598). `None`
    /// for a session that authenticates, which its standing holds, and for a
    /// connection that presented none or a server that holds none to one.
    fn held_to_certificate(&self) -> Option<std::sync::Arc<PeerCert>> {
        if self.security.is_some() || self.certificate_standing.is_none() {
            return None;
        }
        self.peer.clone()
    }

    /// When a stream's client reads it, on the session's clock
    /// ([`crate::results::OpenResult::read_at`]) — for a session the result
    /// ledger's sweep can end: an authenticated one, or one held to its
    /// connection's client certificate ([`BoltServer::held_to_certificate`]),
    /// on the clock its certificate is read by, on a server keeping a
    /// ledger. `None` otherwise: nothing but its session ends its streams.
    fn result_clock(&self) -> Option<u64> {
        match (self.security.as_deref(), self.auth.policy.is_some(), self.auth.results.is_some()) {
            (Some(sec), true, true) => Some((sec.clock)()),
            (None, _, true) if self.peer.is_some() => self.certificate_standing.as_ref().map(|(_, clock)| clock()),
            _ => None,
        }
    }

    /// When the session's streams expire, and whether that is its
    /// connection's client certificate's doing: a certificate expires once
    /// its chain's last valid millisecond has passed. For a session that
    /// authenticated, the earlier of its credential's expiry and, where its
    /// connection presented one, the certificate's — the credential's when
    /// they fall together, as for a session the certificate logged on — since
    /// a password's or a token's session is held to its connection's
    /// certificate as well (ledger L-1744). For a session that does not
    /// authenticate and is held to the certificate, the certificate's alone.
    /// `None` for a credential that does not expire.
    fn streams_expire(&self) -> Option<(u64, bool)> {
        let certificate = |c: &PeerCert| c.not_after_ms.map(|last| last.saturating_add(1));
        let Some(policy) = self.auth.policy.as_ref() else {
            return self.held_to_certificate().as_deref().and_then(certificate).map(|at| (at, true));
        };
        match (policy.standing().expires_at_ms(), self.peer.as_deref().and_then(certificate)) {
            (Some(credential), Some(presented)) if presented < credential => Some((presented, true)),
            (Some(credential), _) => Some((credential, false)),
            (None, presented) => presented.map(|at| (at, true)),
        }
    }

    /// What a PULL is refused with when, at `now` on the session's clock
    /// ([`BoltServer::result_clock`]), the session's streams expired the
    /// result ledger's drain ago or more
    /// ([`crate::results::ResultLedger::expired_stream_drain_ms`],
    /// [`BoltServer::streams_expire`]): they are then read no more. `None`
    /// before then, for a session whose streams the ledger's sweep cannot
    /// end, and for a credential that does not expire.
    fn drained_past_expiry(&self, now: Option<u64>) -> Option<&'static str> {
        let (Some(now), Some(ledger)) = (now, self.auth.results.as_ref()) else {
            return None;
        };
        let (expires, certificate) = self.streams_expire()?;
        (now >= expires.saturating_add(ledger.expired_stream_drain_ms())).then_some(if certificate {
            crate::results::CERTIFICATE_EXPIRED_STREAM_RELEASED
        } else {
            crate::results::EXPIRED_STREAM_RELEASED
        })
    }

    /// Refuse a result its principal's allowance cannot hold, by name, and
    /// put the refusal on the record — counted per principal and interval,
    /// as a rate limit's are.
    fn refuse_result(&mut self, refused: crate::results::ResultRefusal, out: &mut Vec<u8>) -> Result<(), WireError> {
        sometimes!("bolt.a result past its principal's allowance was refused", true);
        self.audit_refusal(true, engram_audit::AuditEvent::rate_limited("unpulled results", 1));
        let (code, message) = refused.failure();
        self.fail(out, code, &message)
    }

    /// Register `result` as the next stream and answer RUN with its fields.
    /// `point` is what its bookmark names: the statement's
    /// [`BoltServer::answered_point`]. `name` is what the server's memory
    /// lines name it by while it is held: the statement that made it, by
    /// this connection (ledger L-2072).
    fn open_stream(
        &mut self,
        result: engram_graph::QueryResult,
        point: Option<u64>,
        name: Option<std::sync::Arc<engram_graph::stmt_memory::StatementName>>,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        // EXPLAIN's plan or PROFILE's profile (ledger L-2195), taken first:
        // a stream refused below leaves none for the next.
        let summary = self.pending_summary.take();
        let counts = self.pending_counts.take();
        let identities = self.pending_identities.take();
        // Held against the principal until the stream ends — or refused, and
        // not kept at all. A writing statement was charged before its commit.
        let (hold, sized) = match self.auth.result_hold.take() {
            Some(Ok((hold, sized))) => (Some(hold), sized),
            Some(Err(refused)) => return self.refuse_result(refused, out),
            None => match self.charge_result(&result) {
                Ok(Some((hold, sized))) => (Some(hold), sized),
                Ok(None) => (None, None),
                Err(refused) => return self.refuse_result(refused, out),
            },
        };
        let qid = self.next_qid;
        self.next_qid += 1;
        let mut meta = BTreeMap::new();
        meta.insert(
            "fields".to_string(),
            Value::List(result.columns.iter().cloned().map(Value::Str).collect::<Vec<_>>().into()),
        );
        meta.insert("qid".to_string(), Value::Int(qid));
        // Its server time to here, as Neo4j's `t_first` (`result_available_after`)
        // gives its own (ledger L-2369): from the RUN's handler entry to its
        // result being ready, in whole milliseconds, truncated as Neo4j
        // truncates. engram runs the statement whole before it answers, so
        // this is all of its execution. An autocommit write's commit is left
        // out, as Neo4j 5.26.27 leaves its own out of both its times (measured:
        // 100,000 nodes created, t_first + t_last 112 to 127 ms, the client's
        // round trip 337 to 507, the same commit alone about 230). The queue
        // before the handler and the durability wait after it are not in it
        // either: `/statement-shapes`' total has all three. 0 with no clock.
        let opened_us = elapsed_us();
        let t_first = match (self.timer.run_entry_us.take(), opened_us) {
            (Some(entry), Some(now)) => now.saturating_sub(entry).saturating_sub(self.timer.run_commit_us) / 1000,
            _ => 0,
        };
        meta.insert("t_first".to_string(), Value::Int(i64::try_from(t_first).unwrap_or(i64::MAX)));
        self.home_db(&mut meta);
        // Counted against the server's memory while it is held, and
        // droppable unless the statement took effect (ledger L-2056): a
        // result whose writes stand is never withheld. Sized once: at what
        // the principal's charge sized it, when that sized it. Named by the
        // statement that made it, so a stop that drops it says whose it was.
        let memory = if engram_graph::interp::MEMORY_MAX_MB.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            let bytes = sized.unwrap_or_else(|| crate::results::result_bytes(&result));
            engram_graph::stmt_memory::hold_result(self.at.graph(), bytes as u64, self.took_effect.is_none(), name)
        } else {
            engram_graph::stmt_memory::ResultCharge::none()
        };
        let rows = crate::results::OpenResult::new(result);
        if let Some(identities) = identities {
            rows.named_by(identities);
        }
        if memory.counted() {
            // Whatever releases the rows gives their charge back with them:
            // the memory reclaim's drop, or the result ledger's sweep.
            rows.counted_as(memory.release_handle());
            let rows = std::sync::Arc::downgrade(&rows);
            memory.on_drop(move || rows.upgrade().is_none_or(|rows| rows.release_for_memory()));
        }
        if let Some(hold) = hold.as_ref() {
            // Read by its client from now: the RUN that opened it is
            // answered (see `OpenResult::read_at`).
            if let Some(ms) = self.result_clock() {
                rows.read_at(ms);
            }
            hold.keep(&rows);
        }
        let of_txn = self.txn.is_some();
        let on = self.waits_unread(&rows);
        self.streams.insert(
            qid,
            Stream {
                hold,
                rows,
                memory,
                of_txn,
                on,
                database: self.database_in_use(),
                ids_number: self.at.graph().ids_number(),
                at: 0,
                point,
                traced_entry_us: self.trace_entry_us.take(),
                opened_us,
                summary,
                counts,
                sent: false,
            },
        );
        self.send(out, MSG_SUCCESS, vec![Pack::Value(Value::Map(meta))])
    }

    /// An administrative statement (security milestone §4.6). The session
    /// decides whether one may be attempted — authenticated, outside an
    /// explicit transaction, over TLS (or plaintext from loopback where the
    /// server lets loopback administer), stepped up unless it is the
    /// bootstrap session — and the server's executor does the rest.
    ///
    /// It runs registered with the statement registry as every statement
    /// does, under `tx_deadline` when its client gave its `RUN` a
    /// `tx_timeout`: its statement timeout, its client's RESET or
    /// disconnect, and its session's expiry or revocation set its flag,
    /// which its executor reads between the batches of its work — a
    /// rewrite of a graph's values stops between two of them — and it is
    /// answered with why it stopped and what its executor said is left.
    fn run_admin(
        &mut self,
        cmd: &engram_cypher::AdminCmd,
        query: &str,
        (params, tx_deadline): (&BTreeMap<String, Value>, Option<crate::statements::Deadline>),
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";
        if matches!(cmd, engram_cypher::AdminCmd::Database(_)) && !databases::reachable() {
            return self.fail(
                out,
                "Neo.ClientError.Statement.NotSupported",
                "this build serves a namespace's own database and no other: a statement on databases is not run",
            );
        }
        if let Some(answered) = self.run_open_databases(cmd, query, (params, tx_deadline), out) {
            return answered;
        }
        // A listing of the databases its own session may open administers
        // nothing: any session may ask it, with whatever it logged on by.
        let administers = !matches!(
            cmd,
            engram_cypher::AdminCmd::Database(engram_cypher::admin::databases::DatabaseCmd::Show(_))
        );
        let Some(sec) = self.security.clone() else {
            sometimes!("bolt.an administrative statement was refused before its executor", true);
            return self.fail(
                out,
                FORBIDDEN,
                "administrative statements need a database that authenticates its sessions",
            );
        };
        let digest = crate::session::statement_digest(query);
        let (bootstrap, strong) = match (self.auth.principal.as_ref(), self.auth.policy.as_ref()) {
            (Some(p), Some(pol)) => (p.method() == engram_authz::AuthMethod::Bootstrap, pol.is_strong()),
            _ => {
                return self.fail(out, "Neo.ClientError.Security.Unauthorized", "the session is not authenticated");
            }
        };
        let refusal: Option<(&str, &str)> = if self.txn.is_some() || self.in_explicit_tx {
            Some((
                "Neo.ClientError.Transaction.ForbiddenDueToTransactionType",
                "administrative statements run on their own, outside an explicit transaction",
            ))
        } else if administers && !(self.auth.tls || (self.auth.loopback && self.auth.loopback_administers)) {
            // Loopback confers nothing unless the server says it may
            // (decision D11): a same-host proxy makes remote traffic loopback.
            Some((
                FORBIDDEN,
                if self.auth.loopback {
                    "administrative statements need TLS: plaintext from loopback administers only under \
                     profile = \"development\""
                } else {
                    "administrative statements are refused on a connection that is not TLS"
                },
            ))
        } else if bootstrap && !self.auth.loopback {
            Some((FORBIDDEN, "the bootstrap session administers over loopback only"))
        } else if administers && sec.admin_step_up && !bootstrap && !strong {
            Some((
                FORBIDDEN,
                "administrative statements need a stepped-up authentication: a second factor, or a \
                 certificate from an administrative authority",
            ))
        } else if sec.admin.is_none() {
            Some((FORBIDDEN, "this server does not execute administrative statements"))
        } else {
            None
        };
        if let Some((code, message)) = refusal {
            sometimes!("bolt.an administrative statement was refused before its executor", true);
            // Filed where the executor would have filed it: under the realm
            // the statement names, so an attempt on a tenant's keys from a
            // session too weak to administer is still on that tenant's
            // record (remediation plan M32).
            let realm = sec
                .admin
                .as_ref()
                .and_then(|a| a.realm_named(cmd))
                .unwrap_or_else(|| self.audit_realm());
            self.audit_refusal_in(
                realm,
                engram_audit::AuditEvent::denied(
                    "ADMIN",
                    engram_audit::SchemaName("server".into()),
                    engram_audit::StatementDigest(digest),
                ),
            );
            return self.fail(out, code, message);
        }
        let exec = sec.admin.clone().expect("checked above");
        // Registered for as long as its executor runs it, so the watchdog and
        // the connection's reader can stop it as they stop any statement.
        // One stopped before it began — reset or left while it waited for its
        // worker, or past its transaction's deadline — is not run.
        let realm = self.statement_realm();
        let running = self.statements.as_ref().map(|r| {
            r.begin_at(
                &mut self.statement_place,
                crate::statements::StatementStart {
                    connection: self.connection_id,
                    realm,
                    standing: self.auth.policy.as_ref().map(|p| std::sync::Arc::clone(p.standing())),
                    tx_deadline,
                    resets_handled: self.resets_handled,
                },
            )
        });
        self.say_what_administers(running.as_ref(), query);
        if let Some(why) = running.as_ref().and_then(crate::statements::RunningStatement::stopped) {
            drop(running);
            let (code, message) = why.failure();
            return self.fail(out, code, message);
        }
        let flag = running.as_ref().map(crate::statements::RunningStatement::flag);
        let now_ms = (sec.clock)();
        let share = self.audit_share();
        // The statement's own key view, which reaches no row (remediation
        // plan NEW-1's follow-up): its executor reaches the catalogue and a
        // graph's administration through views of their own, nested in this
        // one. An access outside them is refused by name and fails the
        // statement; with no view at all, once the store's boot had
        // completed, a read was refused by a panic that ended the session.
        let view = engram_store::MaintenanceView::administrative_statement();
        // The records the statement's reply waits on: held as an
        // administrative statement's, whatever each records.
        let mut admin_tickets: Vec<crate::session::AuditTicket> = Vec::new();
        let outcome = engram_store::with_key_view(std::sync::Arc::clone(&view), || {
            let (Some(principal), Some(policy)) = (self.auth.principal.as_ref(), self.auth.policy.as_ref())
            else {
                unreachable!("checked above");
            };
            let caller = crate::session::AdminCaller {
                connection: self.connection_id,
                principal,
                policy,
                now_ms,
                tls: self.auth.tls,
                loopback: self.auth.loopback,
                statement: digest,
                realm: self.audit_realm(),
                share,
            };
            let mut cx = crate::session::AdminContext::new(caller, sec.audit.as_ref(), &mut admin_tickets)
                .at_home(self.auth.bound.then_some(self.at.home()));
            engram_graph::with_cancel(flag.clone(), || exec.execute(&mut cx, cmd))
        });
        let outcome = engram_graph::with_cancel(flag, || self.with_its_tail(cmd, params, outcome));
        self.auth.tickets.extend(admin_tickets.into_iter().map(|answer| crate::session::HeldTicket {
            kind: crate::session::TicketKind::Admin,
            answer,
        }));
        let stopped = running.and_then(crate::statements::RunningStatement::end);
        // Whatever the executor answered: what it did was built across an
        // access refused, read as absent. Only an access made directly under
        // the statement's view is latched there; a refusal under a view of
        // the executor's own, nested in it, is the executor's to answer, and
        // it has answered it (`engram_store::KeyView`).
        let outcome = match view.refusal() {
            Some(e) => {
                counted!("bolt.administrative statements refused an access outside their executor's views");
                Err(crate::AdminRefusal::new(
                    "Neo.DatabaseError.General.UnknownError",
                    format!("the administrative statement was refused: {e}"),
                ))
            }
            None => outcome,
        };
        match outcome {
            Ok(result) => {
                counted!("bolt.administrative statements executed");
                let point = self.answered_point();
                // Its result is charged once its executor carried it out: a
                // result refused then is refused as the statement that took
                // effect it is (ledger L-1947). A listing changed nothing.
                if !admin_reads_only(cmd) {
                    self.took_effect = Some(TookEffect::CarriedOut);
                }
                // Named by its text and this connection while it is held.
                let name = self.statement_name(query);
                let answered = self.open_stream(result, point, name, out);
                self.took_effect = None;
                answered
            }
            Err(r) => {
                sometimes!("bolt.an administrative statement was refused by its executor", true);
                match r.custodian() {
                    // A key its custodian could not produce: the answer goes
                    // to the server, under the reference the client is told,
                    // as for a statement's key (remediation plan M36).
                    Some((realm, cause)) => {
                        let refused = sec.keys_unavailable.as_ref().map(|report| report(realm, cause));
                        let message = match refused {
                            Some(k) => {
                                if k.first {
                                    let refused = engram_audit::AuditEvent::keys_unavailable(realm, k.reference);
                                    self.audit_charged(realm, true, false, refused);
                                }
                                r.message.replacen(
                                    crate::session::KEYS_UNAVAILABLE,
                                    &format!("{} (reference {k}; quote it to the operator)", crate::session::KEYS_UNAVAILABLE),
                                    1,
                                )
                            }
                            None => r.message.clone(),
                        };
                        self.fail(out, r.code, &message)
                    }
                    // Stopped while it ran: answered as any stopped statement
                    // is, with why, and with what its executor said of what
                    // it left — finished by running it again, or by the next
                    // start.
                    None => match stopped {
                        Some(why) => {
                            counted!("bolt.administrative statements stopped while they ran");
                            let (code, told) = why.failure();
                            self.fail(out, code, &format!("{told}: {}", r.message))
                        }
                        None => self.fail(out, r.code, &r.message),
                    },
                }
            }
        }
    }

    fn pull(&mut self, fields: Vec<Pack>, out: &mut Vec<u8>, emit: bool) -> Result<(), WireError> {
        let what = if emit { "PULL" } else { "DISCARD" };
        // An integer, as Neo4j has it, or refused by name (the owner's
        // decision of 2026-10-17, item 68): a string, a float, a null or no
        // `n` at all was read as -1, every record left — what the client sent
        // silently taken for something else. The refusal says what it was
        // sent: extras that are not a map are not extras with no `n`.
        let refused = |got: &str| {
            format!("{what} takes `n`, an integer: at least 1, or -1 for every record left; got {got}")
        };
        let extras = match fields.into_iter().next().map(|p| p.into_value()) {
            Some(Ok(Value::Map(m))) => m,
            None => return self.fail(out, "Neo.ClientError.Request.Invalid", &refused("no extras")),
            Some(_) => {
                return self.fail(out, "Neo.ClientError.Request.Invalid", &refused("extras that are not a map"));
            }
        };
        let n = match extras.get("n") {
            Some(Value::Int(v)) => *v,
            other => {
                let got = match other {
                    None => "none",
                    Some(Value::Null) => "a null",
                    Some(Value::Str(_)) => "a string",
                    Some(Value::Float(_)) => "a float",
                    Some(Value::Bool(_)) => "a boolean",
                    Some(Value::List(_)) => "a list",
                    Some(Value::Map(_)) => "a map",
                    Some(_) => "a value that is not an integer",
                };
                return self.fail(out, "Neo.ClientError.Request.Invalid", &refused(got));
            }
        };
        // At least one record, or -1 for every record left, as Neo4j has it.
        // Answered, `n: 0` took nothing, said `has_more`, and counted as the
        // client reading the stream: a session whose credential had expired
        // kept its rows by sending one a minute.
        if n == 0 || n < -1 {
            return self.fail(
                out,
                "Neo.ClientError.Request.Invalid",
                &format!("{what} takes `n` of at least 1, or -1 for every record left; got {n}"),
            );
        }
        // qid -1 means "the most recent" — the implicit-stream case every
        // autocommit session uses; explicit qids are required from Bolt 4.0
        // for concurrent streams in one transaction.
        let qid = match extras.get("qid") {
            Some(Value::Int(v)) if *v >= 0 => *v,
            _ => match self.streams.keys().next_back() {
                Some(k) => *k,
                None => {
                    return self.fail(
                        out,
                        "Neo.ClientError.Statement.InvalidUsage",
                        "no open result stream",
                    );
                }
            },
        };
        // Fix 111 (instrument): a traced stream reports its bolt-level wall
        // when its last record has been encoded. The clock is cloned out so
        // it can be read while the stream is borrowed.
        let traced_entry = self.streams.get(&qid).and_then(|s| s.traced_entry_us);
        let clock = traced_entry.and(self.trace_clock.clone());
        let now =
            |c: &Option<std::sync::Arc<dyn Fn() -> i64 + Send + Sync>>| c.as_ref().map(|f| f());
        let out_start = out.len();
        let t_enc0 = now(&clock);
        let read_at = self.result_clock();
        if !self.streams.contains_key(&qid) {
            return self.fail(
                out,
                "Neo.ClientError.Statement.InvalidUsage",
                &format!("no stream with qid {qid}"),
            );
        }
        // A connection whose client certificate the revocation lists served
        // now name reads nothing more of what its session holds (the owner's
        // decision of 2026-10-17, item 62): refused here, by name, rather
        // than read until the watchdog's next sweep lets go of it, and every
        // stream of the session goes with the refusal (ledger L-1598). Its
        // notAfter is not asked here: past it, a stream drains as an expired
        // credential's does (below).
        if self.certificate_revoked_now() {
            sometimes!("bolt.a session whose client certificate is now revoked was refused", true);
            self.end_streams();
            return self.fail(
                out,
                "Neo.ClientError.Security.Unauthorized",
                crate::results::CERTIFICATE_REVOKED_STREAM_RELEASED,
            );
        }
        // A stream of a session whose credential expired drains for the
        // ledger's drain after the expiry and no longer, however recently
        // its client read it: past it, refused here rather than read until
        // the watchdog's next sweep lets go of it — at the expiry itself
        // when the operator set the drain to 0 (the owner's decision of
        // 2026-10-17, item 65). For a session held to its connection's
        // client certificate alone, the credential is the certificate; for
        // one that logged on another way on such a connection, whichever of
        // the two expired first.
        if let Some(told) = self.drained_past_expiry(read_at) {
            if let Some(ended) = self.streams.remove(&qid) {
                self.end_stream(ended);
            }
            return self.fail(out, "Neo.ClientError.Security.TokenExpired", told);
        }
        if self.its_rows_graph_goes(qid, out)? {
            return Ok(());
        }
        let Some(stream) = self.streams.get(&qid) else {
            return self.fail(
                out,
                "Neo.ClientError.Statement.InvalidUsage",
                &format!("no stream with qid {qid}"),
            );
        };
        // Dropped by the server's memory reclaim to relieve its memory
        // (ledger L-2056): what it held is said, and a driver runs the
        // statement again — unless the session's own refusal released it,
        // which is answered by name below, after the refusals above
        // (ledger L-2056's review): told to run again for memory, a revoked
        // or expired session was told the wrong thing, and only that stream
        // of it ended.
        let dropped_for_memory = (stream.memory.dropped() && !stream.rows.released_by_its_session())
            .then(|| stream.memory.dropped_held());
        if let Some(held) = dropped_for_memory {
            if let Some(ended) = self.streams.remove(&qid) {
                self.end_stream(ended);
            }
            sometimes!("bolt.a result dropped for memory was answered with what it held", true);
            let told = RunError::StoppedForMemory {
                held_mb: held.div_ceil(1024 * 1024),
            }
            .to_string();
            return self.fail(out, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", &told);
        }
        let (open, at, point) = (std::sync::Arc::clone(&stream.rows), stream.at, stream.point);
        let stream_number = stream.ids_number;
        let mut rows = open.rows();
        let Some(result) = rows.as_mut() else {
            // Released by the result ledger's sweep: the session ended —
            // its credential expired, or its connection's client
            // certificate did (for a session that does not authenticate,
            // the only credential it has), its sessions were revoked, or a
            // reloaded revocation list named its connection's client
            // certificate — with the stream unpulled (remediation plan M40).
            drop(rows);
            if let Some(ended) = self.streams.remove(&qid) {
                self.end_stream(ended);
            }
            let (code, message) = open.released().unwrap_or((
                "Neo.ClientError.Security.Unauthorized",
                "the session ended, and the results it had not pulled were released",
            ));
            return self.fail(out, code, message);
        };
        #[cfg(test)]
        paging_tests::while_reading_seam();
        let remaining = result.rows.len() - at;
        let take = if n < 0 {
            remaining
        } else {
            (n as usize).min(remaining)
        };
        // Read now, under the rows' lock, and only by what takes a record: a
        // stream of a session whose credential has expired drains while its
        // client reads it.
        if let Some(ms) = read_at.filter(|_| take > 0) {
            open.read_at(ms);
        }
        // A node goes out under its imported identity where the statement's
        // graph gave it one (ledger L-2348), as the statement read it under
        // its own view; nothing is installed on a result that names none.
        let _numbered = crate::packstream::OwnNumber::install(stream_number.filter(|_| emit));
        let _identities = crate::packstream::NodeIdentities::install(open.identities().filter(|_| emit).map(|named| {
            Box::new(move |id| named.get(&id).cloned()) as crate::packstream::NodeIdentityResolver
        }));
        if emit {
            // Fix 90: each record is encoded BY REFERENCE into one reused
            // buffer — the struct header first, then the fields — and
            // chunked straight onto the wire. Until this every row was
            // deep-cloned (every `properties(n)` map of every fat
            // repository), encoded into a fresh Vec, copied behind a fresh
            // header Vec, and copied again into the chunks: the repository
            // listing ran 28 ms in the engine and 63 end to end.
            for i in 0..take {
                let row = &result.rows[at + i];
                // Fix 102: the record is encoded STRAIGHT INTO the connection
                // buffer behind a two-byte chunk header written in place once
                // its length is known — one chunk for a payload under 64 KB,
                // which every listing row is; a longer one is re-chunked from
                // the buffer. `chunk` copied every fat record a second time
                // (a 40 KB `properties()` value is one more memory pass per
                // record: the repository listing's 182 multi-kilobyte rows).
                let start = out.len();
                out.extend_from_slice(&[0, 0]);
                out.push(0xB1);
                out.push(MSG_RECORD);
                crate::packstream::encode_size_public(row.len(), out);
                for v in row {
                    if let Err(e) = crate::packstream::encode_value_for(v, out, self.version.0) {
                        out.truncate(start); // never leave a partial record on the wire
                        return Err(e.into());
                    }
                }
                Self::frame_in_place(out, start);
                counted!("bolt.records streamed");
            }
        }
        // Asked again once they are encoded: a graph that went meanwhile sends none of them,
        // so what a PULL answers was whole before the graph's keys went.
        if emit && self.reads_a_gone_graph(qid) {
            drop(rows);
            out.truncate(out_start);
            counted!("bolt.records encoded as their graph went were not sent");
            return self.ends_and_says_so(out);
        }
        let done = at + take == result.rows.len();
        if let Some(stream) = self.streams.get_mut(&qid).filter(|_| take > 0) {
            stream.at += take;
            let later = emit && self.auth.results_until_written;
            if done {
                // Its last records are bytes the adapter has still to write:
                // where it writes them later, the stream's charge stands for
                // them, and goes with that reply (remediation plan M40). A
                // DISCARD encoded nothing.
                if later {
                    stream.sent = true;
                    if let Some(hold) = stream.hold.as_ref() {
                        hold.sending();
                    }
                }
            } else {
                // Records to come: the rows this PULL or DISCARD is done
                // with are freed, and what they were charged goes — once
                // their records are written, where the adapter writes them
                // later, and at once otherwise. Under the rows' lock, so the
                // sweep cannot release them between the two. A hold that
                // counts nothing — a result held to a client certificate on
                // a ledger with no allowance, for the sweep alone — has
                // nothing to give back: its rows are freed unsized, and the
                // hold is not told.
                let counts = stream.hold.as_ref().is_some_and(crate::results::ResultHold::counts);
                // And its charge against the server's memory gives back what
                // the freed rows held (ledger L-2056's review): counted whole
                // until its stream ended, a result a driver pages through
                // stood in the pool, on the memory line and in the reclaim's
                // choice of whom to stop at what it held before its first
                // read. At once, though the records may wait to be written:
                // the reply holds their bytes, not the rows.
                let metered = stream.memory.counted();
                let mut freed = 0usize;
                for row in &mut result.rows[at..at + take] {
                    if counts || metered {
                        freed = freed.saturating_add(crate::results::row_freed_bytes(row));
                    }
                    *row = Vec::new();
                }
                if metered {
                    stream.memory.give_back(freed as u64);
                }
                if let Some(hold) = stream.hold.as_mut().filter(|_| counts) {
                    if later {
                        self.auth.unwritten.push(hold.part(freed));
                    } else {
                        hold.give_back(freed);
                    }
                }
            }
        }
        drop(rows);
        // DROPPED FOR MEMORY WHILE THIS READ HELD THE ROWS (ledger L-2056's
        // review): the stop could not take them, and left them to this read.
        // Released here, as it ends, their charge with them; the next read is
        // told they were dropped. Kept, they stayed until the client's next
        // message, which an idle client never sends, and the stop that
        // dropped them waited on them each time for its whole wait.
        if !done && self.streams.get(&qid).is_some_and(|s| s.memory.dropped()) && open.release_for_memory() {
            counted!("bolt.rows dropped for memory while a read held them were released as it ended");
        }
        let t_enc1 = now(&clock);
        let mut meta = BTreeMap::new();
        if done {
            if let Some(mut ended) = self.streams.remove(&qid) {
                let summary = ended.summary.take();
                // Its server time from the RUN's answer to this, the last of
                // it pulled or discarded, as Neo4j's `t_last`
                // (`result_consumed_after`) gives its own (ledger L-2369): whole
                // milliseconds, truncated. A result past one PULL's `n` has the
                // client's round trips in it, on Neo4j as here.
                if let (Some(opened), Some(now)) = (ended.opened_us, elapsed_us()) {
                    let t_last = now.saturating_sub(opened) / 1000;
                    meta.insert("t_last".to_string(), Value::Int(i64::try_from(t_last).unwrap_or(i64::MAX)));
                }
                meta.insert("db".to_string(), Value::Str(std::mem::take(&mut ended.database)));
                let stats = ended.counts.and_then(|c| c.neo4j_stats());
                self.end_stream(ended);
                if let Some(summary) = summary {
                    meta.extend(summary);
                }
                // What the statement changed, where Neo4j says it: the last
                // SUCCESS of its stream only, and none where it changed
                // nothing (ledger L-2371).
                if let Some(stats) = stats {
                    meta.insert("stats".to_string(), Value::Map(stats));
                }
            }
            if let Some(bookmark) = point.and_then(|point| self.bookmark(point)) {
                meta.insert("bookmark".to_string(), Value::Str(bookmark));
            }
            if let (Some(entry), Some(a), Some(b)) = (traced_entry, t_enc0, t_enc1) {
                let ms = |us: i64| us as f64 / 1000.0;
                engram_observe::log_debug!(
                    "[trace-bolt] conn {}: RUN arrival → last PULL {:.3} ms (params decode {:.3} ms, parse {:.3} ms, engine {:.3} ms; {} record(s) encoded in {:.3} ms, {} B)",
                    self.connection_id,
                    ms(b.saturating_sub(entry)),
                    ms(self.trace_decode_us.get().unwrap_or(0)),
                    ms(self.last_parse_us.get().unwrap_or(0)),
                    ms(self.last_engine_us.get().unwrap_or(0)),
                    take,
                    ms(b.saturating_sub(a)),
                    out.len() - out_start
                );
            }
        } else {
            meta.insert("has_more".to_string(), Value::Bool(true));
        }
        self.send(out, MSG_SUCCESS, vec![Pack::Value(Value::Map(meta))])
    }

    /// Take a statement's result whole, as the engine produced it, in place
    /// of the `PULL` that would have encoded it onto the wire.
    ///
    /// An IN-PROCESS session's way to its rows: it sends `RUN` as bytes like
    /// any client — so the statement is parsed, authorized, limited, audited
    /// and run by exactly the code a socket's is — and then, instead of
    /// asking for the records to be encoded only to decode them again, takes
    /// the materialised result out of the stream. Nothing is decided here
    /// that `PULL` does not decide: the stream is removed, and the bookmark
    /// is the one its last `PULL` would have carried.
    ///
    /// `qid` names a stream; `None` is the most recent, as `PULL`'s `-1` is.
    /// Records an earlier `PULL` already sent are not returned again.
    /// `None` when there is no such stream — a `RUN` that failed opened none.
    pub fn take_result(&mut self, qid: Option<i64>) -> Option<TakenResult> {
        match self.take_result_or_why(qid)? {
            Taken::Result(taken) => Some(taken),
            Taken::Released { .. } => None,
        }
    }

    /// [`BoltServer::take_result`], told why where the result ledger's sweep
    /// released the rows (ledger L-2078): the status and message a `PULL` of
    /// them is answered with, where an in-process session found nothing to
    /// take and answered it as the engine's fault. `None` where no stream is
    /// open by that id.
    pub fn take_result_or_why(&mut self, qid: Option<i64>) -> Option<Taken> {
        let qid = match qid {
            Some(q) if q >= 0 => q,
            _ => *self.streams.keys().next_back()?,
        };
        let stream = self.streams.remove(&qid)?;
        let why = stream.rows.released();
        // The rows leave the stream whole, and its hold in the result ledger
        // goes with the stream, as when a PULL streams its last record
        // (remediation plan M40). Rows the ledger's sweep already released —
        // the session's credential expired, or its sessions were revoked —
        // are not there to take.
        let (taken, at, point) = (stream.rows.rows().take(), stream.at, stream.point);
        // Nor are those of a graph that goes, asked once they are in hand, as a PULL asks.
        let (taken, why) = if stream.on.as_ref().is_some_and(|on| on.goes()) {
            (None, Some(crate::statements::StopReason::GraphGone.failure()))
        } else {
            (taken, why)
        };
        let counts = stream.counts.unwrap_or_default();
        let named = stream.rows.identities();
        let ids_number = stream.ids_number;
        self.end_stream(stream);
        let Some(mut result) = taken else {
            let (status, message) = why.unwrap_or((
                "Neo.ClientError.Security.Unauthorized",
                "the session ended, and the results it had not pulled were released",
            ));
            counted!("bolt.a result taken in-process was told why the sweep released it");
            return Some(Taken::Released { status, message });
        };
        if at > 0 {
            result.rows.drain(..at);
        }
        counted!("bolt.results taken in-process");
        crate::counters::RESULTS_TAKEN_IN_PROCESS.add(1);
        let bookmark = point.and_then(|p| self.bookmark(p));
        // What the rows' nodes are named by where the graph imported them
        // (ledger L-2348), as the statement read it under its own view: the
        // rows leave as values and are never encoded by this server.
        let node_identities = named.map(|m| (*m).clone()).unwrap_or_default();
        Some(Taken::Result(TakenResult {
            columns: result.columns,
            rows: result.rows,
            bookmark,
            node_identities,
            ids_number,
            counts,
        }))
    }

    /// The point a statement's answer names, taken as soon as it is answered:
    /// the graph's latest commit whose rows are visible now
    /// ([`Graph::visible_point`]), which every commit the statement could
    /// have seen is at or before — its own write included, and another
    /// session's whose rows are visible before that session's commit has
    /// returned — and which no commit made after it was answered has moved.
    /// `None` in a point-in-time transaction: it reads the past, and a point
    /// of its own would take its session's bookmark back to it.
    fn answered_point(&self) -> Option<u64> {
        if self.as_of.is_some() {
            None
        } else {
            Some(self.at.graph().visible_point())
        }
    }

    /// The bookmark naming `point`, a point of the session's graph — the
    /// store timestamp of one of its commits ([`Graph::visible_point`]) — so
    /// replicas can one day wait on it. Free on one instance, load-bearing
    /// later.
    ///
    /// A read's bookmark names its graph's latest commit when the read was
    /// answered ([`BoltServer::answered_point`]), carried with its result and
    /// sealed here as its last record is pulled, or as its transaction
    /// commits — never the point the graph has reached by then. So it is at
    /// or after every commit the read could have seen, and never one made
    /// after the read was answered: a point-in-time transaction at it reads
    /// what the read read, unless a commit landed while the statement ran
    /// (see [`Graph::visible_point`]), and a replica waiting on it would hold
    /// everything the read saw without waiting for what came after. A
    /// transaction that publishes names the commit it published, or a later
    /// one. A point-in-time transaction names none, from its streams or its
    /// `COMMIT`, so a session's bookmarks never go back.
    ///
    /// Authenticated, it is OPAQUE and realm-bound: the point sealed under
    /// the bookmark key's current generation with the realm in the
    /// associated data, so a bookmark presented in another realm opens under
    /// nothing. Its nonce is derived from the realm and the point, so one
    /// point is one bookmark and nothing in it counts sessions. The point is
    /// the graph's own, never the store's clock: two EQUAL bookmarks tell a
    /// tenant only that it did not commit between them, and nothing another
    /// tenant does moves it.
    ///
    /// The steady state is three atomic loads (the point's, as the statement
    /// is answered), one HMAC and one AES-GCM; the session re-takes its
    /// generation only when the key's stamp moves.
    ///
    /// `None` on an authenticating session LOGON bound to no graph — one that
    /// administers: the graph it holds is the placeholder, the default
    /// coordinate's, which is a tenant's, and a point of it would move with
    /// that tenant's commits. Its replies carry no bookmark at all, which
    /// every driver takes as "keep the one you hold"; an empty one sent back
    /// would be refused as not this server's.
    fn bookmark(&mut self, ts: u64) -> Option<String> {
        let Some(sec) = self.security.as_deref() else {
            return Some(format!("eg:{ts}"));
        };
        if !self.auth.bound {
            counted!("bolt.bookmarks withheld from a session bound to no graph");
            return None;
        }
        #[cfg(any(test, feature = "measurement-switches"))]
        if BOOKMARKS_WITHHELD.load(std::sync::atomic::Ordering::Relaxed) {
            return Some(String::new());
        }
        Some(match sec.bookmarks.held(&mut self.auth.bookmarks) {
            Some(cipher) => crate::session::seal_bookmark(cipher, self.at.graph().realm(), ts),
            // The key cannot be produced right now: a bookmark the client
            // cannot use is better than one that leaks the clock.
            None => String::new(),
        })
    }

    /// The commit point a position this session was handed names: sealed
    /// under the session's realm when it has security, the clear form when
    /// it has none — as its bookmarks are. Or why it did not open, as
    /// `BookmarkKey::open_with` says.
    fn open_point(&mut self, token: &str) -> Result<u64, crate::session::BookmarkKeyError> {
        use engram_graph::positions::Positions;
        let Some(sec) = self.security.as_deref() else {
            return engram_graph::positions::ClearPositions
                .open_point(token)
                .map_err(|_| crate::session::BookmarkKeyError::Unknown);
        };
        let realm = self.at.graph().realm();
        let current = sec.bookmarks.held(&mut self.auth.bookmarks);
        sec.bookmarks.open_with(current, realm, token)
    }

    /// The view a `BEGIN {engram.asOf: <bookmark>}` reads (A6): only a
    /// bookmark this session could have been handed — a transaction's, or a
    /// pin's — never a store timestamp, which would hand a tenant the clock
    /// every tenant's commits move. Below the retention horizon it is
    /// refused, and the refusal names no number.
    fn open_as_of(&mut self, token: &Value) -> Result<std::sync::Arc<Graph>, (&'static str, String)> {
        let ts = match token {
            Value::Str(s) => self.open_point(s),
            Value::Int(_) => {
                sometimes!("bolt.a store timestamp offered as a point was refused", true);
                return Err((
                    "Neo.ClientError.Transaction.InvalidBookmark",
                    "`engram.asOf` takes a bookmark this server issued — a transaction's, or one \
                     engram.snapshot.pin returned — never a store timestamp"
                        .into(),
                ));
            }
            _ => {
                return Err((
                    "Neo.ClientError.Transaction.InvalidBookmark",
                    "`engram.asOf` must be a bookmark, a string".into(),
                ));
            }
        };
        let ts = match ts {
            Ok(ts) => ts,
            // This server's bookmark, perhaps, whose key cannot be had now:
            // transient, as for a bookmark BEGIN or RUN names.
            Err(crate::session::BookmarkKeyError::Unavailable { key, cause }) => {
                return Err((
                    "Neo.TransientError.General.DatabaseUnavailable",
                    self.bookmark_keys_unavailable("`engram.asOf`", key, &cause),
                ));
            }
            Err(crate::session::BookmarkKeyError::Unknown) => {
                sometimes!("bolt.a point from elsewhere was refused", true);
                return Err((
                    "Neo.ClientError.Transaction.InvalidBookmark",
                    "`engram.asOf`: the bookmark was not issued by this server for this graph".into(),
                ));
            }
        };
        let now_ms = self.at.graph().wall_ms().unwrap_or(0);
        match self.at.graph().snapshot_graph(ts, now_ms) {
            Ok(view) => Ok(view),
            // Every place the graph keeps for views of its past is held — its
            // transactions', its pins', its reads at a point: nothing was
            // opened, and the transaction begun again once one of theirs ends
            // takes its own, as a transaction's statement past them is told.
            Err(e @ engram_graph::GraphError::SnapshotViewsHeld(_)) => {
                Err(("Neo.TransientError.Transaction.MaximumTransactionLimitReached", e.to_string()))
            }
            Err(engram_graph::GraphError::Store(engram_store::StoreError::SnapshotUnavailable { .. })) => Err((
                "Neo.ClientError.Transaction.TransactionStartFailed",
                "`engram.asOf`: the point this bookmark names is no longer held — the versions it would read \
                 have been reclaimed. Take a newer bookmark, or have one pinned (engram.snapshot.pin)"
                    .into(),
            )),
            // The pin at this point was ended: the graph's own words.
            Err(engram_graph::GraphError::SchemaConflict(why)) => {
                Err(("Neo.ClientError.Transaction.TransactionStartFailed", format!("`engram.asOf`: {why}")))
            }
            Err(_) => Err((
                "Neo.DatabaseError.Transaction.TransactionStartFailed",
                "`engram.asOf`: the point-in-time view could not be opened".into(),
            )),
        }
    }

    /// Every bookmark in `extra` opens in this session's realm: `Ok`, or why
    /// not. Unauthenticated sessions accept anything, as before. A bookmark
    /// of the generation the session holds opens without asking the key for
    /// it. One that is not this server's for this graph decides the list,
    /// wherever it stands: decided by a bookmark before it whose generation
    /// cannot be produced right now, the list was refused as transient and
    /// retried, and no retry opens it. A generation that cannot be produced
    /// is asked for once: a list of a thousand bookmarks naming it costs one
    /// asking, not a thousand.
    fn bookmarks_open(&mut self, extra: &BTreeMap<String, Value>) -> Result<(), crate::session::BookmarkKeyError> {
        use crate::session::{BookmarkKey, BookmarkKeyError};
        let (Some(sec), Some(Value::List(bms))) = (self.security.as_deref(), extra.get("bookmarks"))
        else {
            return Ok(());
        };
        let realm = self.at.graph().realm();
        let current = sec.bookmarks.held(&mut self.auth.bookmarks);
        let mut unavailable = None;
        let mut unproduced = BTreeSet::new();
        for b in bms.iter() {
            let refused = match b {
                // Of a generation already found unavailable: not asked again.
                Value::Str(s)
                    if !unproduced.is_empty() && BookmarkKey::epoch_of(s).is_some_and(|e| unproduced.contains(&e)) =>
                {
                    continue;
                }
                Value::Str(s) => sec.bookmarks.open_with(current, realm, s).err(),
                _ => Some(BookmarkKeyError::Unknown),
            };
            match refused {
                None => {}
                Some(BookmarkKeyError::Unknown) => {
                    sometimes!("bolt.a bookmark from elsewhere was refused", true);
                    return Err(BookmarkKeyError::Unknown);
                }
                Some(BookmarkKeyError::Unavailable { key, cause }) => {
                    unproduced.insert(key.epoch);
                    unavailable.get_or_insert(BookmarkKeyError::Unavailable { key, cause });
                }
            }
        }
        match unavailable {
            None => Ok(()),
            Some(unavailable) => Err(unavailable),
        }
    }

    /// Refuse a request whose bookmarks did not open
    /// ([`Self::bookmarks_open`]): as not issued by this server for this
    /// graph, or — one naming a live generation of the bookmark key that
    /// cannot be produced right now — as transient
    /// ([`Self::bookmark_keys_unavailable`]).
    fn refuse_bookmarks(&mut self, out: &mut Vec<u8>, refused: crate::session::BookmarkKeyError) -> Result<(), WireError> {
        match refused {
            crate::session::BookmarkKeyError::Unknown => self.fail(
                out,
                "Neo.ClientError.Transaction.InvalidBookmark",
                "a bookmark was not issued by this server for this graph",
            ),
            crate::session::BookmarkKeyError::Unavailable { key, cause } => {
                let message = self.bookmark_keys_unavailable("a bookmark", key, &cause);
                self.fail(out, "Neo.TransientError.General.DatabaseUnavailable", &message)
            }
        }
    }

    /// What a request is told when a bookmark it names — `what` — is of a
    /// live generation of the bookmark key, `key`, that cannot be produced
    /// right now: `keys unavailable` and the reference the server's log
    /// carries `cause`, the key ring's answer, under — never the answer —
    /// as a statement whose realm's keys are unavailable is told
    /// ([`Self::refuse_keys_unavailable`]). It may well be this server's
    /// bookmark: refused as invalid, a driver would drop it, and with it the
    /// causal chain it carries, where it retries a transient refusal. The
    /// first refusal under a reference is on the audit trail, as a key event
    /// of the bookmark key's generation naming the reference. A position a
    /// statement hands back to the engine — a bookmark `engram.snapshot.run`
    /// reads at, a change-feed cursor — is refused here too, as the same
    /// outage ([`PositionKeyUnavailable`]).
    fn bookmark_keys_unavailable(&mut self, what: &str, key: engram_crypto::KeyId, cause: &str) -> String {
        let refused = self
            .security
            .as_ref()
            .and_then(|s| s.keys_unavailable.as_ref())
            .map(|report| report(key.realm, cause));
        match refused {
            Some(r) => {
                if r.first {
                    self.audit(
                        true,
                        engram_audit::AuditEvent::key_generation_unavailable(key.realm, key.epoch.0, r.reference),
                    );
                }
                format!("{what}: keys unavailable (reference {r}); retry, or quote the reference to the operator")
            }
            None => format!("{what}: keys unavailable; retry"),
        }
    }

    /// What a BEGIN's, a RUN's or a ROUTE's extras ask of the session, decided
    /// before anything runs (remediation plan M4). An extra this server does
    /// not honour is refused by name, never ignored: ignored, it ran the
    /// request as something the client did not ask for. `Ok(Some(read))` —
    /// go on, held to reading when `read`; `Ok(None)` — refused, the failure
    /// written. `statement` — the RUN's, for the record of a refusal; digested
    /// only then, so a request that is admitted costs no second lexing.
    ///
    /// - `imp_user`: impersonation is not supported. Ignored, an application
    ///   impersonating a user ran with its own rights rather than the user's.
    ///   Refused on the record, whoever the session is, and charged to the
    ///   principal's statement rate as a denied statement is.
    /// - `db` is not decided here: [`BoltServer::serve_database`] does, once
    ///   it is known whether a transaction is open.
    /// - `mode`: `"r"` holds the transaction or the statement to reading, as
    ///   a driver's read access mode means; `"w"`, or none, does not.
    ///   Anything else is refused, not taken for either.
    fn extras_admit(
        &mut self,
        extra: &BTreeMap<String, Value>,
        statement: Option<&str>,
        out: &mut Vec<u8>,
    ) -> Result<Option<bool>, WireError> {
        let given = |k: &str| extra.get(k).filter(|v| !matches!(v, Value::Null));
        if given("imp_user").is_some() {
            sometimes!("bolt.an impersonation request was refused", true);
            // A denied statement is charged to its principal's statement rate
            // like any other (remediation plan M28), and this one is refused
            // before the statement is admitted anywhere else — so it is
            // charged here, before its denial is recorded: past its rate it
            // is refused as rate limited, and writes no denial.
            match self.admit_statement(out)? {
                None => return Ok(None),
                Some(ticket) => self.finish_admitted(ticket, 0),
            }
            let on = format!("{}/{}", self.at.graph().realm().0, self.at.graph().namespace().0);
            self.audit_refusal(
                true,
                engram_audit::AuditEvent::denied(
                    "IMPERSONATE",
                    engram_audit::SchemaName(on),
                    engram_audit::StatementDigest(statement.map_or([0; 32], crate::session::statement_digest)),
                ),
            );
            self.fail(
                out,
                "Neo.ClientError.Security.Forbidden",
                "impersonation is not supported: the `imp_user` extra is refused, and nothing runs as anyone \
                 but the identity that logged on",
            )?;
            return Ok(None);
        }
        match given("mode") {
            None => Ok(Some(false)),
            Some(Value::Str(m)) if m == "w" => Ok(Some(false)),
            Some(Value::Str(m)) if m == "r" => Ok(Some(true)),
            Some(_) => {
                self.fail(
                    out,
                    "Neo.ClientError.Request.Invalid",
                    "the `mode` extra is \"r\", to read, or \"w\", to write",
                )?;
                Ok(None)
            }
        }
    }

    /// The `tx_timeout` extra: `Some(None)` when absent or `0`, which ask
    /// for no bound; `Some(Some(ms))`; or `None` once a malformed one has
    /// been refused — a bound the client meant and this server could not
    /// read is not silently dropped.
    fn tx_timeout_of(
        &mut self,
        extra: &BTreeMap<String, Value>,
        out: &mut Vec<u8>,
    ) -> Result<Option<Option<u64>>, WireError> {
        match extra.get("tx_timeout") {
            None | Some(Value::Null) => Ok(Some(None)),
            Some(Value::Int(0)) => Ok(Some(None)),
            Some(Value::Int(ms)) if *ms > 0 => Ok(Some(Some(*ms as u64))),
            Some(_) => {
                self.fail(
                    out,
                    "Neo.ClientError.Request.Invalid",
                    "the `tx_timeout` extra is a whole number of milliseconds, 0 or more",
                )?;
                Ok(None)
            }
        }
    }

    /// The open transaction was rolled back by the server's memory reclaim
    /// while it was idle, holding `held` bytes (ledger L-2056's review): its
    /// session's message is refused, by name and as one to run again, its
    /// streams end, and nothing it wrote took effect.
    fn txn_rolled_back_for_memory(&mut self, held: u64, out: &mut Vec<u8>) -> Result<(), WireError> {
        counted!("bolt.a transaction rolled back for memory was answered with what it held");
        if let Some(open) = self.txn.end() {
            open.roll_back();
        }
        self.end_streams();
        self.in_explicit_tx = false;
        self.read_only_tx = false;
        self.tx_deadline = None;
        self.as_of = None;
        self.txn_snapshot = None;
        self.fail(
            out,
            "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
            &format!(
                "the transaction was rolled back to relieve the server's memory while it waited for its next \
                 statement: it held {} MB; nothing it wrote took effect; retry",
                held.div_ceil(1024 * 1024)
            ),
        )
    }

    /// Whether the open transaction has run past its client's `tx_timeout`, or
    /// was terminated between two of its statements: then it is rolled back
    /// and refused, as a statement stopped so would be, and `true`.
    fn tx_expired(&mut self, out: &mut Vec<u8>) -> Result<bool, WireError> {
        let why = if self.txn.listed.as_ref().is_some_and(crate::statements::listing::OpenTransaction::terminated) {
            crate::statements::StopReason::Terminated
        } else {
            let (Some(deadline), Some(registry)) = (self.tx_deadline, self.statements.as_ref()) else {
                return Ok(false);
            };
            if registry.now_ms() < deadline.at_ms {
                return Ok(false);
            }
            sometimes!("bolt.a transaction past its tx_timeout was rolled back", true);
            deadline.why
        };
        if let Some(open) = self.txn.end() {
            open.roll_back();
        }
        self.in_explicit_tx = false;
        self.read_only_tx = false;
        self.tx_deadline = None;
        // A point-in-time transaction ends the same way: it read, and has
        // nothing to roll back.
        self.as_of = None;
        self.txn_snapshot = None;
        let (code, message) = why.failure();
        self.fail(out, code, message)?;
        Ok(true)
    }

    /// Record `event`, acted by the session's principal when `with_actor`,
    /// under the session's realm. `false` — the sink refused it, and the next
    /// failure this session sends is `AuditUnavailable` in place of whatever
    /// it was.
    fn audit(&mut self, with_actor: bool, event: engram_audit::AuditEvent) -> bool {
        let realm = self.audit_realm();
        self.audit_charged(realm, with_actor, false, event)
    }

    /// [`Self::audit`] for a refusal the client can repeat at wire speed — a
    /// failed or throttled login, a denial (remediation plan M28): the trail
    /// may count its repetitions within an interval into one record, the
    /// first of the interval being durable before its reply. Repeated by the
    /// session's principal when `with_actor` and there is one, and by the
    /// peer's address otherwise.
    fn audit_refusal(&mut self, with_actor: bool, event: engram_audit::AuditEvent) -> bool {
        let realm = self.audit_realm();
        self.audit_charged(realm, with_actor, true, event)
    }

    /// [`Self::audit_refusal`], filed under `realm`: the realm the act was
    /// in, when that is not the session's own. It is still charged to the
    /// session's own share of the trail ([`Self::audit_share`]).
    fn audit_refusal_in(&mut self, realm: Realm, event: engram_audit::AuditEvent) -> bool {
        self.audit_charged(realm, true, true, event)
    }

    fn audit_charged(&mut self, realm: Realm, with_actor: bool, repeats: bool, event: engram_audit::AuditEvent) -> bool {
        // Borrowed, not cloned: a clone is a count every session's records
        // write (ledger L-1642).
        let Some(sec) = self.security.as_deref() else {
            return true;
        };
        // The session's opening first, held for this (ledger L-2134): charged
        // to the share this record takes, its realm's once it has logged on.
        if let Some((filed, at_ms, opening)) = self.held_opening.take() {
            counted!("bolt.a session's opening was written with its first record");
            sec.audit.record_lazy(self.connection_id, filed, self.audit_share(), at_ms, opening);
        }
        let actor = if with_actor {
            self.auth.principal.as_ref()
        } else {
            None
        };
        let event = self.naming_who(event);
        let repeats = match (repeats, actor) {
            (false, _) => crate::session::Repeats::Never,
            (true, Some(_)) => crate::session::Repeats::ByActor,
            (true, None) => crate::session::Repeats::BySource(self.auth.peer_addr.as_deref().unwrap_or("unknown")),
        };
        let charge = crate::session::Charge {
            share: self.audit_share(),
            repeats,
        };
        let kind = crate::session::TicketKind::of(&event);
        match sec.audit.record_charged(self.connection_id, realm, actor, charge, event) {
            Ok(Some(answer)) => {
                self.auth.tickets.push(crate::session::HeldTicket { kind, answer });
                true
            }
            Ok(None) => true,
            Err(crate::session::AuditRefused) => {
                sometimes!("bolt.the audit sink refused a record", true);
                self.auth.audit_refused = true;
                false
            }
        }
    }

    /// `event`, if it is a failed or throttled login, naming where this
    /// session's peer connected from and the principal its LOGON's credential
    /// claimed (remediation plan M31), for the trail to pseudonymise: the
    /// source the throttle counts the peer by, as the record names it
    /// (`in-process` for an in-process session), and the claim as the
    /// authenticator read it — none for a credential that claims nobody or
    /// was too long to be read, nor once a LOGON has succeeded, after which
    /// the record's actor says who. Any other event comes back as it was.
    fn naming_who(&self, event: engram_audit::AuditEvent) -> engram_audit::AuditEvent {
        use engram_audit::{AuditEvent, Party};
        if !matches!(event, AuditEvent::AuthFailed { .. } | AuditEvent::LoginThrottled { .. }) {
            return event;
        }
        let source = Party::source(engram_authz::recorded_source(self.auth.peer_addr.as_deref().unwrap_or("unknown")));
        let claimed = self.auth.claimed.as_deref().map(|c| {
            let (issuer, subject) = engram_authz::claimed_identity(c);
            Party::claimed(&issuer, &subject)
        });
        event.naming(Some(source), claimed)
    }

    /// The realm this session's records are filed under (remediation plan
    /// M32): the one LOGON bound, which every statement acts in — not the
    /// first of the principal's realms, which for a principal of several is
    /// not where it acted. A session bound to no graph, or not yet to one,
    /// acts on the server, and its records are the system realm's: a realm
    /// HELLO claims is not the session's until LOGON proves it. The server
    /// files the session's close there too.
    pub fn audit_realm(&self) -> Realm {
        if self.auth.bound {
            self.at.coordinate().0
        } else {
            engram_authz::SYSTEM_REALM
        }
    }

    /// The share of the audit trail this session's records take
    /// (remediation plan M28): the share of the realm it acts in
    /// ([`Self::acts_in`]) once it is authenticated — a tenant's
    /// administrator bound to no graph takes its tenant's — and before then
    /// its source group's part of the share every unauthenticated peer takes
    /// together, so a flood of failed logins fills that part and no tenant's,
    /// and holds back no source outside its group. It is never the realm
    /// a statement names: what is filed under another tenant's realm is
    /// charged here, to the session that did it. The server charges the
    /// session's close here too.
    pub fn audit_share(&self) -> crate::session::AuditShare {
        if self.auth.policy.is_some() {
            crate::session::AuditShare::Realm(self.auth.acts_in.unwrap_or_else(|| self.audit_realm()))
        } else {
            self.unauthenticated_share()
        }
    }

    /// The share this session's records take before it is authenticated:
    /// its peer's part ([`crate::session::SourcePeer`]) of that of the peers
    /// in its source's group ([`crate::session::SourceGroup`]), so a peer
    /// that fills its part holds back no other peer, of its group or another
    /// (remediation plan M31).
    fn unauthenticated_share(&self) -> crate::session::AuditShare {
        crate::session::AuditShare::unauthenticated(self.auth.peer_addr.as_deref().unwrap_or("unknown"))
    }

    /// HELLO, authenticating: record the coordinate as a claim, bind nothing,
    /// and say only what an unauthenticated peer may know.
    fn secure_hello(&mut self, fields: Vec<Pack>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let extras = match fields.first().map(|p| p.clone().into_value()) {
            Some(Ok(Value::Map(m))) => m,
            _ => BTreeMap::new(),
        };
        let coord = |k: &str| -> Option<u32> {
            match extras.get(k) {
                Some(Value::Int(n)) if *n >= 0 && *n <= u32::MAX as i64 => Some(*n as u32),
                _ => None,
            }
        };
        self.auth.requested = (coord("realm").map(Realm), coord("namespace").map(Namespace));
        let mut meta = BTreeMap::new();
        // The version waits for LOGON's SUCCESS (remediation plan L2).
        let agent = if self.server_agent == DEFAULT_SERVER_AGENT {
            UNVERSIONED_SERVER_AGENT.to_string()
        } else {
            self.server_agent.clone()
        };
        meta.insert("server".to_string(), Value::Str(agent));
        meta.insert(
            "connection_id".to_string(),
            Value::Str(self.reported_connection_id()),
        );
        if self.manifest {
            meta.insert(
                "protocol_version".to_string(),
                Value::Str(format!("{}.{}", self.version.0, self.version.1)),
            );
        }
        if self.version >= (5, 1) {
            self.state = State::AwaitingLogon;
            return self.send(out, MSG_SUCCESS, vec![Pack::Value(Value::Map(meta))]);
        }
        // Before 5.1 there is no LOGON: HELLO carries the credentials, and
        // HELLO without them is refused.
        sometimes!("bolt.a pre-5.1 hello authenticated inline", true);
        self.secure_logon(&extras, out, meta)
    }

    fn refuse_logon(&mut self, out: &mut Vec<u8>, code: &str, message: &str) -> Result<(), WireError> {
        self.auth.principal = None;
        self.auth.policy = None;
        self.auth.bound = false;
        self.auth.acts_in = None;
        self.auth.connection = None;
        self.fail(out, code, message)?;
        // Nothing was established; the driver reconnects, through the
        // throttle, rather than retrying on a connection that failed.
        self.state = State::Closed;
        Ok(())
    }

    /// LOGON, authenticating: decide what can be decided without verifying
    /// the credential, then verify it — here, or, for a session told to
    /// defer, wherever the server takes it — and answer it in
    /// [`BoltServer::finish_logon`].
    fn secure_logon(
        &mut self,
        auth: &BTreeMap<String, Value>,
        out: &mut Vec<u8>,
        meta: BTreeMap<String, Value>,
    ) -> Result<(), WireError> {
        use engram_authz::Credentials;
        let sec = self.security.clone().expect("an authenticating session");
        let now = (sec.clock)();
        let text = |k: &str| match auth.get(k) {
            Some(Value::Str(s)) => Some(s.as_str()),
            _ => None,
        };
        // What this LOGON claims is read below, once it is known to be read
        // at all; until then its refusals claim nobody.
        self.auth.claimed = None;
        // Off the record, no credential is even evaluated: a guess the audit
        // trail cannot take is a guess nobody could later find. A failure is
        // charged to this peer's part of the unauthenticated share, within
        // its source group's, so that part must have room (remediation plan
        // M28, M31) — one peer's flood holds back its own logins and no
        // other peer's, a flood from many peers of one group that group's,
        // and neither any tenant's statements.
        if !sec.audit.available() || !sec.audit.available_to(self.unauthenticated_share()) {
            sometimes!("bolt.a logon was refused because the audit trail is unavailable", true);
            return self.refuse_logon(out, crate::session::AUDIT_UNAVAILABLE, "the audit trail is unavailable; retry");
        }
        // An oversized credential reaches no authenticator — and its claimed
        // principal no throttle key, where a megabyte-long name would be a
        // memory cost the attacker chooses. It counts against its source.
        let oversized = ["principal", "credentials"]
            .into_iter()
            .any(|k| text(k).is_some_and(|v| v.len() > crate::session::MAX_CREDENTIAL_BYTES));
        if oversized {
            sometimes!("bolt.an oversized credential was refused unread", true);
            let source = self.auth.peer_addr.clone().unwrap_or_else(|| "unknown".into());
            sec.throttle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(&source, None, now);
            self.audit_refusal(
                false,
                engram_audit::AuditEvent::auth_failed("oversized", "the credential exceeds the size limit"),
            );
            return self.refuse_logon(out, "Neo.ClientError.Security.Unauthorized", "authentication failed");
        }
        let peer = self.peer.clone();
        let creds = match text("scheme").unwrap_or("none") {
            "basic" => Credentials::Basic {
                principal: text("principal").unwrap_or(""),
                password: text("credentials").unwrap_or(""),
            },
            "bearer" => Credentials::Bearer {
                token: text("credentials").unwrap_or(""),
            },
            _ => match peer.as_deref() {
                Some(c) => Credentials::Certificate(c),
                None => Credentials::None,
            },
        };
        // A connection its handshake admitted before a reloaded list revoked
        // its certificate, or before its certificate expired, opens no
        // session, whatever it presents (remediation plan L1): refused before
        // the credential is checked, so a password tried on it is neither
        // verified nor told right from wrong, and not charged to the
        // throttle, since nothing was decided of it.
        if let Some(refused) = self.certificate_refusal() {
            let (code, message, why) = refused.failure();
            self.audit_refusal(false, engram_audit::AuditEvent::auth_failed(creds.scheme(), why));
            return self.refuse_logon(out, code, message);
        }
        // The source as the login throttle counts it — an IPv6 peer by its
        // /64 — and as the authenticator is told it: told the whole address,
        // a local account's record of where it logged on from lost its owner
        // at each address her host rotated to within its /64.
        let source = crate::session::source_prefix(self.auth.peer_addr.as_deref().unwrap_or("unknown")).into_owned();
        // What the credential claims, as its authenticator reads it — a
        // token's issuer and subject as well as a password's name — so a
        // neighbour's failures from this address hold back only what they
        // claimed (remediation plan G4), and so every refusal from here on
        // names it on the record (M31).
        let claimed = sec.authenticator.claimed(&creds);
        self.auth.claimed.clone_from(&claimed);
        // The bootstrap token opens a session over loopback only, and is
        // refused off it BEFORE it is checked — so a token that leaked is not
        // even spent by a remote attempt, and the attempt is on the record.
        if creds.claimed() == Some(engram_authz::BOOTSTRAP_PRINCIPAL) && !self.auth.loopback {
            sometimes!("bolt.a bootstrap logon off loopback was refused", true);
            sec.throttle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(&source, None, now);
            self.audit_refusal(
                false,
                engram_audit::AuditEvent::auth_failed("basic", "the bootstrap token was presented off loopback"),
            );
            return self.refuse_logon(out, "Neo.ClientError.Security.Unauthorized", "authentication failed");
        }
        // Nor over plaintext, loopback or not, unless the server lets
        // loopback administer (decision D11): a peer's address is all
        // loopback is, and a proxy on the host gives remote traffic one.
        // Refused before it is checked, as above, and by name, armed or not,
        // so the refusal says nothing of whether a token exists. Nothing was
        // checked, so nothing is charged to the throttle: a charge would back
        // loopback off — the operator's own retry over TLS — for whoever
        // sends plaintext through a proxy on the host.
        if creds.claimed() == Some(engram_authz::BOOTSTRAP_PRINCIPAL) && !self.auth.tls && !self.auth.loopback_administers {
            sometimes!("bolt.a bootstrap logon over plaintext was refused", true);
            self.audit_refusal(
                false,
                engram_audit::AuditEvent::auth_failed(
                    "basic",
                    "the bootstrap token was presented over plaintext outside the development profile",
                ),
            );
            return self.refuse_logon(
                out,
                "Neo.ClientError.Security.Unauthorized",
                "the bootstrap token is accepted only over TLS, unless the server runs under profile = \"development\"",
            );
        }
        let throttled = sec
            .throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check(&source, claimed.as_deref(), now);
        // Refused without saying when to retry (the owner's decision of
        // 2026-10-17, item 66): a wait time would tell a password guesser
        // when to send his next guess. A LOGON nothing could verify, which
        // decided nothing about its credential, is told one.
        if throttled.is_err() {
            counted!("bolt.logon throttled");
            self.audit_refusal(false, engram_audit::AuditEvent::login_throttled(1));
            return self.refuse_logon(
                out,
                "Neo.ClientError.Security.AuthenticationRateLimit",
                "too many failed attempts; try again later",
            );
        }
        // Nothing an authenticator decides is refused here, before it
        // verifies: a locked account is verified against the decoy, as an
        // unknown one is, so its refusal takes a verification's time and
        // does not name it (remediation plan M7). What a peer could have
        // refused cheaply is no defence either: a forged token names the
        // configured issuer and needs its key to be refused (ledger L-1658).
        if self.auth.defer {
            // Everything above is cheap and stays here; verifying may not be.
            // The session waits, and the thread it shares serves the rest.
            let ticket = LOGON_TICKETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            self.auth.pending = Some(PendingAnswer {
                ticket,
                scheme: creds.scheme(),
                meta,
                _ends: crate::session::SessionEnds(std::sync::Arc::clone(&ended)),
            });
            self.auth.handoff = Some(crate::session::PendingLogon {
                ticket,
                creds: engram_authz::OwnedCredentials::from(&creds),
                source,
                claimed,
                coordinate: (self.auth.requested.0, self.auth.requested.1.unwrap_or(sec.default_namespace)),
                security: sec,
                ended,
            });
            self.state = State::Authenticating;
            sometimes!("bolt.a logon was handed over to be verified off its session's thread", true);
            return Ok(());
        }
        let verdict = crate::session::verify(&sec, &creds, &source, claimed.as_deref(), now);
        self.finish_logon(verdict, creds.scheme(), meta, out)
    }

    /// Answer a deferred LOGON with the verdict delivered for it.
    fn answer_logon(&mut self, verdict: crate::session::LogonVerdict, out: &mut Vec<u8>) -> Result<(), WireError> {
        let Some(pending) = self.auth.pending.take() else {
            // `deliver_logon` stores only a verdict for the LOGON pending.
            self.state = State::Closed;
            return Err(WireError::Protocol("a logon verdict with no logon pending".into()));
        };
        match verdict.outcome {
            crate::session::Verdict::Verified(v) => {
                sometimes!("bolt.a logon verified off its session's thread was answered", true);
                self.finish_logon(v, pending.scheme, pending.meta, out)
            }
            crate::session::Verdict::Unattempted => {
                sometimes!("bolt.a logon nothing could verify was refused as transient", true);
                self.audit_refusal(
                    false,
                    engram_audit::AuditEvent::auth_failed(pending.scheme, "no thread was free to verify the credential"),
                );
                self.retry_after_ms = Some(crate::session::AUTHENTICATION_RETRY_AFTER_MS);
                self.refuse_logon(
                    out,
                    crate::session::AUTHENTICATION_AT_CAPACITY,
                    "the server cannot verify a credential now; retry",
                )
            }
            // Refused for its address, not for the server: the threads may be
            // idle and the queue nearly empty. The same transient code, so a
            // driver retries it; recorded and told as what it was.
            crate::session::Verdict::AtSourceShare => {
                sometimes!("bolt.a logon nothing could verify was refused as transient", true);
                self.audit_refusal(
                    false,
                    engram_audit::AuditEvent::auth_failed(
                        pending.scheme,
                        "its source's logins hold its share of the authentication queue",
                    ),
                );
                // A share frees as fast as the queue drains: the full
                // queue's hint.
                self.retry_after_ms = Some(crate::session::AUTHENTICATION_RETRY_AFTER_MS);
                self.refuse_logon(
                    out,
                    crate::session::AUTHENTICATION_AT_CAPACITY,
                    "logins from this address already hold its share of those waiting to be verified; retry",
                )
            }
            crate::session::Verdict::Crashed => {
                counted!("bolt.logons whose verification ended without an answer");
                self.audit_refusal(
                    false,
                    engram_audit::AuditEvent::auth_failed(
                        pending.scheme,
                        "the credential's verification ended without an answer",
                    ),
                );
                self.retry_after_ms = Some(crate::session::AUTHENTICATION_RETRY_AFTER_MS);
                self.refuse_logon(
                    out,
                    crate::session::AUTHENTICATION_AT_CAPACITY,
                    "the server could not verify the credential; retry",
                )
            }
        }
    }

    /// The rest of a LOGON, once its credential has a verdict: bound the
    /// token's lifetime, compile the policy, and bind the claimed coordinate
    /// if the principal can prove it.
    fn finish_logon(
        &mut self,
        verdict: Result<engram_authz::Principal, engram_authz::AuthError>,
        scheme: &'static str,
        mut meta: BTreeMap<String, Value>,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        use engram_authz::{Action, AuthError, Resource, SessionPolicy};
        let sec = self.security.clone().expect("an authenticating session");
        let now = (sec.clock)();
        let principal = match verdict {
            Ok(p) => p,
            // Asked again where the credential waited to be verified, and
            // refused there as it would have been here: told no time to
            // retry, as at its sending (`secure_logon`).
            Err(AuthError::Throttled { .. }) => {
                counted!("bolt.logon throttled");
                self.audit_refusal(false, engram_audit::AuditEvent::login_throttled(1));
                return self.refuse_logon(
                    out,
                    "Neo.ClientError.Security.AuthenticationRateLimit",
                    "too many failed attempts; try again later",
                );
            }
            Err(e) => {
                if let AuthError::ProviderUnavailable { retry_after_ms } = e {
                    counted!("bolt.logons refused while their identity provider is unavailable");
                    sometimes!("bolt.a logon was refused while its identity provider is unavailable", true);
                    // Transient, and told when the provider may be asked
                    // again, so a client retries then and not at once.
                    self.retry_after_ms = Some(retry_after_ms);
                }
                sometimes!("bolt.logon refused", true);
                self.audit_refusal(false, engram_audit::AuditEvent::auth_failed(scheme, auth_reason(&e)));
                return self.refuse_logon(out, e.neo4j_code(), e.client_message());
            }
        };
        // A token's lifetime is how long revoking it takes, so it is bounded.
        // A client certificate's is its authority's to set: what revokes one
        // is a revocation list, which reaches its session at its next
        // statement (remediation plan L1).
        let token_like = principal.method() != engram_authz::AuthMethod::Certificate;
        if let (Some(max), Some(exp), true) = (sec.max_token_lifetime_ms, principal.expires_at_ms(), token_like) {
            if exp.saturating_sub(principal.authenticated_at_ms()) > max {
                sometimes!("bolt.a token longer-lived than the maximum was refused", true);
                self.audit_refusal(
                    false,
                    engram_audit::AuditEvent::auth_failed(scheme, "token lifetime exceeds the maximum"),
                );
                return self.refuse_logon(
                    out,
                    "Neo.ClientError.Security.Unauthorized",
                    "authentication failed",
                );
            }
        }
        // Asked again with the verdict in hand, since `secure_logon` asked:
        // a credential verified off the session's thread may have waited
        // while a reloaded list came to revoke the connection's certificate,
        // or while the certificate expired, and the connection then opens no
        // session, whatever the LOGON proved.
        if let Some(refused) = self.certificate_refusal() {
            let (code, message, why) = refused.failure();
            self.audit_refusal(false, engram_audit::AuditEvent::auth_failed(scheme, why));
            return self.refuse_logon(out, code, message);
        }
        let policy = match sec.policy.with(|snapshot| SessionPolicy::compile(&principal, snapshot, now)) {
            Ok(p) => p,
            Err(e) => {
                let (code, msg, why) = match e {
                    engram_authz::CompileError::Expired => {
                        ("Neo.ClientError.Security.TokenExpired", "the credential has expired", "policy refused")
                    }
                    engram_authz::CompileError::Revoked => {
                        ("Neo.ClientError.Security.Unauthorized", "authentication failed", "policy refused")
                    }
                    // Said by name: the identity authenticated, and what it
                    // must change is its provider's claims, not its password.
                    engram_authz::CompileError::AttributesOverBounds => {
                        sometimes!("bolt.a logon whose attributes are past their bound was refused", true);
                        ("Neo.ClientError.Security.Unauthorized", "", "attribute past its bound")
                    }
                };
                self.audit_refusal(false, engram_audit::AuditEvent::auth_failed(scheme, why));
                let told = if msg.is_empty() { attributes_over_bounds() } else { msg.to_string() };
                return self.refuse_logon(out, code, &told);
            }
        };
        // Bind the claim — against the realms the policy compiled, which for
        // a single sign-on identity are its organisation's binding now.
        let (req_realm, req_ns) = self.auth.requested;
        let realms = policy.realms();
        let realm = crate::session::logon_realm(req_realm, realms);
        let ns = req_ns.unwrap_or(sec.default_namespace);
        // Any of what a statement is authorized by opens the graph: a read, a
        // write on it or below it, or a delete.
        let proven = realm.filter(|r| {
            realms.contains(r)
                && may_open(&policy, *r, ns)
        });
        // A principal that administers and reads nothing — a key or security
        // administrator, the bootstrap session — binds no graph: it asked for
        // none, and none is what it gets. Its session holds the placeholder,
        // the default coordinate, which every statement that needs a graph is
        // refused on whatever the policy holds there; administrative
        // statements and server procedures are all it can run.
        let admin_only = proven.is_none() && req_realm.is_none() && req_ns.is_none() && !policy.rights().is_empty();
        if admin_only {
            sometimes!("bolt.an administrative session bound no graph", true);
        }
        // A new identity is refused by name once its tenant's realm holds as
        // many in the audit subject table as it may (L-962): each login of a
        // fresh subject was an entry the table kept for good. Asked before
        // anything names the identity on the trail — before its coordinate is
        // looked at too, since the refusal of a coordinate it cannot prove
        // names it — so this refusal's record names only what the credential
        // claimed, a party the table holds within its bound. The identity is
        // counted against the tenant it belongs to, whichever realm it named
        // and whichever its records are filed under: the realm it named when
        // it is one of its own, else its one realm. An identity of several
        // realms that named none of them, or of none, is counted against the
        // server's own realm, which no limit holds — and the refusal below
        // names an identity of none only as its credential's claim.
        let tenant = realm
            .filter(|r| realms.contains(r))
            .or_else(|| (realms.len() == 1).then(|| realms.iter().next().copied()).flatten())
            .unwrap_or(engram_authz::SYSTEM_REALM);
        if let Err(full) = sec.audit.admits(tenant, principal.issuer(), principal.subject()) {
            sometimes!("bolt.a logon of a new identity past its tenant's subject limit was refused", true);
            self.audit_refusal(
                false,
                engram_audit::AuditEvent::auth_failed(scheme, "its tenant's audit subject table is at its limit"),
            );
            return self.refuse_logon(out, "Neo.ClientError.Security.Unauthorized", &full.to_string());
        }
        if proven.is_none() && !admin_only {
            sometimes!("bolt.a hello coordinate the principal cannot prove was refused", true);
            // A realm of its own whose keys were destroyed is refused by
            // name: the principal belongs to it and has just proven its
            // credential, so the shred tells it nothing it could not learn,
            // and "may not open the requested graph" sent its operator
            // looking for a grant. Another tenant's realm is not named.
            let shredded = realm.filter(|r| realms.contains(r)).filter(|r| {
                matches!(
                    policy.decide(Action::Read, &Resource::Namespace(*r, ns)),
                    engram_authz::Decision::Deny(engram_authz::Denial::Shredded)
                )
            });
            let told = match shredded {
                Some(r) => format!("realm {} was shredded: its keys were destroyed, and its graphs open for nobody", r.0),
                None => "this identity may not open the requested graph".to_string(),
            };
            if realms.is_empty() {
                // An identity of no tenant — a single sign-on token from an
                // organisation bound to no realm — is held to no tenant's
                // limit, and named as its actor it would be a subject the
                // table keeps for good: an identity provider minting fresh
                // ones grew the table without bound. So it is named as its
                // credential claimed it, as a failed login names a claim: a
                // party, which the table holds within its bound.
                sometimes!("bolt.a logon of an identity of no tenant was refused, naming it as a claim", true);
                self.audit_refusal(
                    false,
                    engram_audit::AuditEvent::auth_failed(scheme, "an identity of no tenant may not open the requested graph"),
                );
                return self.refuse_logon(out, "Neo.ClientError.Security.Unauthorized", &told);
            }
            self.auth.principal = Some(principal);
            self.audit_refusal(
                true,
                engram_audit::AuditEvent::denied(
                    "BIND",
                    engram_audit::SchemaName(match realm {
                        Some(r) => format!("{}/{}", r.0, ns.0),
                        None => "(no single realm)".into(),
                    }),
                    engram_audit::StatementDigest([0; 32]),
                ),
            );
            self.auth.principal = None;
            return self.refuse_logon(out, "Neo.ClientError.Security.Unauthorized", &told);
        }
        // The realm the session acts in, decided once for every share it is
        // held to — its place under the connection caps (M41), its
        // statements' limits (M37), its records' share of the audit trail
        // (M28) and its turns on the engine workers (H11): the one it bound;
        // for one that binds none, the principal's realm when it has just
        // one — a tenant's administrator is its tenant's, and one tenant's
        // administrators must not fill a share another's need — and
        // otherwise the system realm. The tenant the subject limit counted
        // it against above.
        let acts_in = proven
            .or(realm.filter(|r| realms.contains(r)))
            .unwrap_or(engram_authz::SYSTEM_REALM);
        debug_assert_eq!(acts_in, tenant, "a bound or administrative session acts in the tenant it was counted against");
        self.auth.acts_in = Some(acts_in);
        if let Some(caps) = self.auth.connection_caps.clone() {
            // A connection logging on again after LOGOFF gives back the place
            // its last principal held, which it kept while logged off, so it
            // is never counted twice — and takes it again only within this
            // principal's caps and its realm's. Asked after the subject
            // limit above, whose refusal names no identity: a refusal here
            // names the principal.
            drop(self.auth.connection.take());
            match caps.hold(principal.issuer(), principal.subject(), acts_in) {
                Ok(hold) => self.auth.connection = Some(hold),
                Err(refused) => {
                    sometimes!("bolt.a logon past its connection cap was refused", true);
                    // Filed under the realm whose share it met, counted per
                    // principal and interval as a rate limit's refusals are.
                    self.auth.principal = Some(principal);
                    self.audit_refusal_in(acts_in, engram_audit::AuditEvent::rate_limited(refused.bucket(), 1));
                    self.auth.principal = None;
                    let message = match refused {
                        engram_authz::ConnectionRefusal::Principal { cap } => format!(
                            "this principal holds {cap} connections, the most it may; close one, or retry later"
                        ),
                        engram_authz::ConnectionRefusal::Realm { cap } => format!(
                            "this realm's sessions hold {cap} of the server's connections, its share; retry later"
                        ),
                    };
                    return self.refuse_logon(out, crate::session::CONNECTIONS_AT_CAPACITY, &message);
                }
            }
        }
        self.auth.bound = proven.is_some();
        match proven {
            Some(realm) => match (self.resolver)(realm, ns) {
                Ok(g) => {
                    self.at.bind(g, (realm, ns));
                }
                Err(e) => {
                    return self.refuse_logon(out, "Neo.ClientError.Database.DatabaseNotFound", &e.to_string());
                }
            },
            None => {
                self.at.unbind();
            }
        }
        if req_realm.is_some() || req_ns.is_some() {
            counted!("bolt.session routed to a namespace");
        }
        // Under the principal it claimed, from the source it claimed it
        // from: that source now holds back neither it nor anyone else
        // because of this principal (a credential that claims no principal
        // has nothing to clear).
        if let Some(claimed) = self.auth.claimed.take() {
            let source = self.auth.peer_addr.as_deref().unwrap_or("unknown");
            sec.throttle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_success(source, &claimed);
        }
        let method = match principal.method() {
            engram_authz::AuthMethod::Local => "local",
            engram_authz::AuthMethod::Certificate => "certificate",
            engram_authz::AuthMethod::Oidc => "oidc",
            engram_authz::AuthMethod::Bootstrap => "bootstrap",
        };
        // With how many of its credential's metadata entries were left out,
        // which a grant's condition may read: a count, never which.
        let lost = principal.metadata_not_taken();
        self.auth.principal = Some(principal);
        self.auth.policy = Some(policy);
        self.auth.compiled += 1;
        self.audit(true, engram_audit::AuditEvent::auth_succeeded_omitting(method, lost));
        if self.auth.audit_refused {
            // Not granted off the record.
            return self.refuse_logon(out, crate::session::AUDIT_UNAVAILABLE, "the audit trail is unavailable; retry");
        }
        // What describes the server is said AFTER authentication, never
        // before it (security plan §2.9): its version (remediation plan L2),
        // and what it serves under.
        meta.insert("server".to_string(), Value::Str(self.server_agent.clone()));
        if let Some(hint) = self.serving_hint {
            meta.insert(crate::serving::SERVING_KEY.to_string(), hint.to_value());
        }
        self.logged_on = self.auth.acts_in;
        self.auth.authenticated_before = true;
        self.state = State::Ready;
        #[cfg(any(test, feature = "stall-seam-for-test"))]
        stall_seam_for_test(acts_in, Stall::Logon);
        self.send(out, MSG_SUCCESS, vec![Pack::Value(Value::Map(meta))])
    }

    /// The statement boundary: revalidate an authenticated session's policy.
    /// `Ok(false)` — a failure was sent and the statement must not run.
    fn statement_boundary(&mut self, out: &mut Vec<u8>) -> Result<bool, WireError> {
        use engram_authz::{SessionPolicy, Validity};
        // The session's security borrowed for what the boundary reads of it,
        // the borrow over before the boundary answers: a clone of it is a
        // count every session's statements write (ledger L-1642).
        let Some(sec) = self.security.as_deref() else {
            // A session that does not authenticate is still held to its
            // connection's client certificate, where the server says so.
            return self.certificate_boundary(out);
        };
        let Some(policy) = self.auth.policy.as_ref() else {
            self.fail(out, "Neo.ClientError.Security.Unauthorized", "the session is not authenticated")?;
            return Ok(false);
        };
        if !sec.audit.available() {
            sometimes!("bolt.a statement was refused because the audit trail is unavailable", true);
            self.fail(out, crate::session::AUDIT_UNAVAILABLE, "the audit trail is unavailable; retry")?;
            return Ok(false);
        }
        let now = (sec.clock)();
        // The policy published now, lent where it is published for as long
        // as the session's own is revalidated against it, and compiled again
        // from it if that is due: a clone of it is a count every session's
        // statements write (ledger L-1760).
        let principal = self.auth.principal.as_ref();
        let (validity, compiled) = sec.policy.with(|snapshot| {
            let validity = policy.revalidate(snapshot, now);
            let compiled = matches!(validity, Validity::Recompile)
                .then(|| SessionPolicy::compile(principal.expect("a policy has a principal"), snapshot, now));
            (validity, compiled)
        });
        let end = |me: &mut Self, out: &mut Vec<u8>, code: &str, msg: &str, why: &'static str| {
            // An open transaction is rolled back: holding a write set for a
            // principal whose authority ended is what expiry exists to stop.
            if let Some(open) = me.txn.end() {
                open.roll_back();
            }
            // And the results it left unpulled go (remediation plan M40).
            me.end_streams();
            me.in_explicit_tx = false;
            me.read_only_tx = false;
            me.tx_deadline = None;
            me.as_of = None;
            // And the view of its snapshot, which holds the store's history
            // from compaction while it is kept.
            me.txn_snapshot = None;
            me.audit_refusal(true, engram_audit::AuditEvent::auth_failed("session", why));
            me.fail(out, code, msg)
        };
        let passed = match validity {
            Validity::Current => Ok(true),
            Validity::Recompile => {
                match compiled.expect("a policy due to be compiled again was compiled") {
                    Ok(p) => {
                        sometimes!("bolt.a session recompiled its policy", true);
                        self.auth.policy = Some(p);
                        self.auth.compiled += 1;
                        Ok(true)
                    }
                    Err(engram_authz::CompileError::Expired) => {
                        end(self, out, "Neo.ClientError.Security.TokenExpired", "the credential has expired", "token expired").map(|()| false)
                    }
                    Err(engram_authz::CompileError::Revoked) => {
                        end(self, out, "Neo.ClientError.Security.Unauthorized", "the session was revoked", "sessions revoked").map(|()| false)
                    }
                    Err(engram_authz::CompileError::AttributesOverBounds) => {
                        let told = attributes_over_bounds();
                        end(self, out, "Neo.ClientError.Security.Unauthorized", &told, "attribute past its bound").map(|()| false)
                    }
                }
            }
            Validity::Expired => {
                sometimes!("bolt.an expired token was refused at a statement boundary", true);
                end(self, out, "Neo.ClientError.Security.TokenExpired", "the credential has expired", "token expired").map(|()| false)
            }
            Validity::Revoked => {
                sometimes!("bolt.a revoked subject was refused at a statement boundary", true);
                end(self, out, "Neo.ClientError.Security.Unauthorized", "the session was revoked", "sessions revoked").map(|()| false)
            }
        }?;
        if !passed {
            return Ok(false);
        }
        // The connection's client certificate, against the revocation lists
        // the server serves now and its chain's notAfter: one a reloaded list
        // names, or one expired, ends its session here, as its next handshake
        // would be refused (remediation plan L1), whatever the session logged
        // on with.
        if let Some(refused) = self.certificate_refusal() {
            let (code, message, why) = refused.failure();
            end(self, out, code, message, why)?;
            return Ok(false);
        }
        // The bound realm must still be one the principal belongs to. A
        // single sign-on principal's realm is its organisation's binding,
        // re-read at every recompile: an organisation unbound, or bound
        // elsewhere, ends its members' open sessions here, at their next
        // statement (remediation plan M5), as a revocation does.
        let realm = self.at.coordinate().0;
        if self.auth.bound && self.auth.policy.as_ref().is_some_and(|p| !p.realms().contains(&realm)) {
            sometimes!("bolt.a session whose realm its organisation left was refused at a statement boundary", true);
            end(
                self,
                out,
                "Neo.ClientError.Security.Unauthorized",
                "the session's realm is no longer its identity's: its organisation was unbound from it",
                "organisation no longer bound to the realm",
            )?;
            return Ok(false);
        }
        // The bound realm's keys, resolved before the statement touches the
        // store — nothing under a store lock waits on a remote custodian.
        // The client learns that they are unavailable and a reference; what
        // the custodian said is on the server's log under that reference.
        let prepare = self.security.as_deref().and_then(|sec| sec.prepare.as_ref());
        if let (Some(prepare), true) = (prepare, self.auth.bound) {
            if let Err(refused) = prepare(self.at.graph().realm()) {
                self.refuse_keys_unavailable(out, Some(refused))?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Why this connection's client certificate admits no session now, if
    /// it does not: the revocation lists the server serves now name it, or
    /// an intermediate it verified through, or its chain's notAfter has
    /// passed. Asked of the session's security, or, for a session that does
    /// not authenticate, of what [`BoltServer::set_certificate_standing`]
    /// gave it. A connection that presented no certificate, or a server
    /// that checks revocation at the handshake only, has nothing revoked
    /// here; nothing expires a certificate the transport named no notAfter
    /// for.
    fn certificate_refusal(&self) -> Option<CertificateRefusal> {
        let peer = self.peer.as_deref()?;
        let now = match (self.security.as_deref(), self.certificate_standing.as_ref()) {
            (Some(sec), _) => (sec.clock)(),
            (None, Some((_, clock))) => clock(),
            (None, None) => return None,
        };
        let is_revoked = self.certificate_revoked_now();
        sometimes!("bolt.a session whose client certificate is now revoked was refused", is_revoked);
        if is_revoked {
            return Some(CertificateRefusal::Revoked);
        }
        if peer.not_after_ms.is_some_and(|last| now > last) {
            counted!("bolt.a connection whose client certificate has expired was refused");
            return Some(CertificateRefusal::Expired);
        }
        None
    }

    /// Whether the revocation lists the server serves now name this
    /// connection's client certificate, or an intermediate it verified
    /// through: [`BoltServer::certificate_refusal`]'s first question, asked
    /// alone where its notAfter is answered otherwise — at a PULL or a
    /// DISCARD, past which a stream drains. `false` for a connection that
    /// presented no certificate, or a server that asks no list after the
    /// handshake.
    ///
    /// Asked of the lists once for each configuration the server serves,
    /// where [`BoltServer::set_revocation_lists_served`] names them: what
    /// they say of the certificate changes only when they do, so the answer
    /// stands until a reload, and a PULL or a statement pays a read of which
    /// configuration serves rather than a walk of every list for every
    /// certificate of the chain. Which serves is read before the lists are
    /// asked: an answer from lists a reload has just replaced is kept under
    /// the configuration before them, and asked again at the next check.
    fn certificate_revoked_now(&self) -> bool {
        let Some(peer) = self.peer.as_deref() else {
            return false;
        };
        let revoked = match (self.security.as_deref(), self.certificate_standing.as_ref()) {
            (Some(sec), _) => sec.certificate_revoked.as_ref(),
            (None, Some((revoked, _))) => Some(revoked),
            (None, None) => None,
        };
        let Some(revoked) = revoked else {
            return false;
        };
        let serving = self.revocation_lists_served.as_ref().map(|served| served());
        if let (Some(serving), Some((asked, answer))) = (serving, self.revocation_asked.get()) {
            if serving == asked {
                return answer;
            }
        }
        let answer = revoked(peer);
        self.revocation_asked.set(serving.map(|serving| (serving, answer)));
        answer
    }

    /// The statement boundary of a session that does not authenticate:
    /// nothing but its connection's client certificate is asked of it
    /// ([`BoltServer::certificate_refusal`]). A refused one ends as an
    /// authenticating session's ended authority does: its transaction
    /// rolled back and its unpulled results let go — and on the record, as
    /// that session's refusal is, where the server keeps a trail
    /// ([`BoltServer::set_certificate_audit`]): its failure's reply waits
    /// for the record. `Ok(false)` — a failure was sent and the statement
    /// must not run.
    fn certificate_boundary(&mut self, out: &mut Vec<u8>) -> Result<bool, WireError> {
        let Some(refused) = self.certificate_refusal() else {
            return Ok(true);
        };
        if let Some(open) = self.txn.end() {
            open.roll_back();
        }
        self.end_streams();
        self.in_explicit_tx = false;
        self.read_only_tx = false;
        self.tx_deadline = None;
        self.as_of = None;
        self.txn_snapshot = None;
        let (code, message, why) = refused.failure();
        if let Some(audit) = self.certificate_audit.clone() {
            // A refusal the connection can repeat at wire speed, counted by
            // its source, and charged to its source's part of the trail.
            // Naming the source it came from, as a failed login does.
            let event = self.naming_who(engram_audit::AuditEvent::auth_failed("session", why));
            let source = self.auth.peer_addr.as_deref().unwrap_or("unknown");
            let charge = crate::session::Charge {
                share: crate::session::AuditShare::unauthenticated(source),
                repeats: crate::session::Repeats::BySource(source),
            };
            // The session's opening first, if it holds it (ledger L-2134).
            if let Some((filed, at_ms, opening)) = self.held_opening.take() {
                audit.record_lazy(self.connection_id, filed, charge.share, at_ms, opening);
            }
            let kind = crate::session::TicketKind::of(&event);
            match audit.record_charged(self.connection_id, engram_authz::SYSTEM_REALM, None, charge, event) {
                Ok(Some(answer)) => self.auth.tickets.push(crate::session::HeldTicket { kind, answer }),
                Ok(None) => {}
                // The statement is refused whatever the trail says; the
                // trail counts, and logs, what it refused.
                Err(crate::session::AuditRefused) => {
                    sometimes!("bolt.the audit sink refused a record", true);
                }
            }
        }
        self.fail(out, code, message)?;
        Ok(false)
    }

    /// Whether the policy now in force still admits what `writes` — an
    /// explicit transaction's, `txn` — were made under (remediation plan M1):
    /// `None`, or the refusal's code, the action it is recorded under and its
    /// message. `wrote` — whether `txn` buffered anything.
    ///
    /// Decided only when the policy was compiled again since the first
    /// writing statement was checked — counted, as
    /// `bolt.commits rechecked after a policy change` — since under the
    /// compilation a statement was checked by, its writes are what it admitted.
    /// A right a writing statement needed and the session no longer holds is
    /// `Forbidden`, by name. A write the write scope now in force would refuse
    /// — the engine decides again exactly what the transaction's buffered
    /// writes change, read from them now ([`engram_graph::Graph::recheck_writes`])
    /// — is refused naming what it wrote, as the write choke point names it,
    /// and transiently: a driver retrying the transaction has each statement
    /// authorized afresh, and one that writes otherwise this time may commit.
    /// A narrowing on anything the transaction did not change refuses
    /// nothing, and a write scope that now restricts nothing reads nothing.
    ///
    /// The writes and their records at the transaction's snapshot are read,
    /// and what they change named from the graph's own dictionary, under the
    /// key view the commit runs under ([`Self::commit_resolved`]), its keys
    /// resolved first, since the server's store serves no read without a view
    /// once its boot is done. `Err` — those keys could not be produced, or the
    /// view refused a read — refused as the commit itself would be: never as
    /// a write admitted.
    fn writes_refused(
        &self,
        graph: &Graph,
        writes: &TxnWrites,
        txn: &engram_graph::GraphTxn,
        wrote: bool,
    ) -> Result<Option<(&'static str, &'static str, String)>, engram_graph::GraphError> {
        let Some(policy) = self.auth.policy.as_ref() else {
            return Ok(None);
        };
        // Decided again only when the policy was compiled again since the
        // first writing statement was checked — or, for a transaction that
        // wrote with no writing statement recorded, whatever the policy did:
        // nothing says what it was checked under.
        if !writes.checked_under.map_or(wrote, |under| under != self.auth.compiled) {
            return Ok(None);
        }
        counted!("bolt.commits rechecked after a policy change");
        let (realm, ns) = (graph.realm(), graph.namespace());
        if let Some(lost) = writes.needs.iter().find(|need| !need.holds(policy, realm, ns)) {
            return Ok(Some((
                "Neo.ClientError.Security.Forbidden",
                lost.word(),
                format!(
                    "this session may no longer {} this graph: the right its transaction's writes were made under \
                     was revoked or has expired, and nothing the transaction wrote was published",
                    lost.verb()
                ),
            )));
        }
        // A write scope that now restricts nothing admits every write: there
        // is nothing to read.
        let Some(now) = Some(policy.write_scope(realm, ns)).filter(|w| !w.is_whole()).map(engine_write_scope) else {
            return Ok(None);
        };
        let view = engram_store::KeyView::statement(self.at.coordinate(), &[]);
        if let Some(at_rest) = graph.at_rest() {
            at_rest
                .resolve(&view)
                .map_err(|e| engram_graph::GraphError::Store(engram_store::StoreError::ReadRefused(e)))?;
        }
        let what = match engram_store::with_key_view(view, || graph.recheck_writes(txn, Some(&now))) {
            Ok(()) => return Ok(None),
            Err(engram_graph::GraphError::Forbidden(what)) => what,
            Err(other) => return Err(other),
        };
        Ok(Some((
            "Neo.TransientError.Transaction.Outdated",
            "WRITE",
            format!(
                "what this session may write narrowed after its transaction wrote — {what} — and nothing the \
                 transaction wrote was published; retried, the transaction is authorized afresh"
            ),
        )))
    }

    /// Refuse a statement whose realm's keys cannot be produced, at the
    /// boundary or inside it: `Neo.TransientError.General.DatabaseUnavailable`,
    /// "keys unavailable" and the reference the server logged the custodian's
    /// answer under — never the answer, which names the custodian's layout
    /// and its keys. The first refusal under a reference is recorded on the
    /// audit trail, with the reference; the rest are the same outage.
    fn refuse_keys_unavailable(&mut self, out: &mut Vec<u8>, refused: Option<KeysUnavailable>) -> Result<(), WireError> {
        sometimes!("bolt.a statement was refused because its realm's keys are unavailable", true);
        let message = match refused {
            Some(r) => {
                if r.first {
                    let realm = self.at.graph().realm();
                    self.audit(true, engram_audit::AuditEvent::keys_unavailable(realm, r.reference));
                }
                format!("keys unavailable (reference {r}); retry, or quote the reference to the operator")
            }
            None => "keys unavailable; retry".to_string(),
        };
        self.fail(out, "Neo.TransientError.General.DatabaseUnavailable", &message)
    }

    /// [`Self::refuse_keys_unavailable`] for a key the engine could not
    /// produce inside the statement: the realm's first key, a generation or a
    /// column key met on first use, a write sealed at COMMIT. `cause` — the
    /// custodian's answer — goes to the server, which returns the reference.
    fn refuse_keys_unavailable_inside(&mut self, out: &mut Vec<u8>, cause: &str) -> Result<(), WireError> {
        let realm = self.at.graph().realm();
        let refused = self
            .security
            .as_ref()
            .and_then(|s| s.keys_unavailable.as_ref())
            .map(|report| report(realm, cause));
        self.refuse_keys_unavailable(out, refused)
    }

    /// Authorize a parsed statement against the bound namespace, by what it
    /// does (remediation plan H3): a schema change needs SCHEMA on the whole
    /// graph; a query needs, for each thing its syntax says it does at any
    /// nesting ([`engram_cypher::Effects`]) —
    ///
    /// - a write (`CREATE`, `MERGE`, `SET`, `REMOVE`, or a write-mode
    ///   procedure): WRITE on the whole graph, or a WRITE grant below it, and
    ///   the engine's write choke point then holds every mutation to the
    ///   labels, types and properties the session may write
    ///   ([`engram_graph::WriteScope`]);
    /// - a delete: DELETE, which a WRITE on the graph gives unless it is
    ///   denied;
    /// - each procedure it calls, nested ones too: not denied EXECUTE; a
    ///   server-scoped one, the server administrator's role, never a tenant's;
    ///   a graph-scoped one, what its mode needs here;
    /// - otherwise, a read: the whole graph, or a grant on some of its labels
    ///   — and then the engine holds the statement to that part (step 9,
    ///   `AccessScope`).
    ///
    /// The first need the session lacks refuses the statement, by name and
    /// on the record.
    fn authorize(
        &mut self,
        parsed: &engram_cypher::Stmt,
        query: &str,
        params: &BTreeMap<String, Value>,
        out: &mut Vec<u8>,
    ) -> Result<bool, WireError> {
        use engram_authz::{Action, AdminRight, Resource};
        // A follower replay's statements (ledger L-2349) came from the
        // follower's log, which every writer of that log fills: none of them
        // may act on the follower's own applied record. Run under the
        // follower's role, an `engram.follower.advance` would move the mark
        // past every seq to come, and each later replay would be refused as
        // already applied: every write dropped, and nothing said. Refused
        // whether or not the server authenticates, and for a statement text a
        // call runs too (authorized through here), as the STATEMENT's fault
        // (Request.Invalid), which a follower passes and counts, never as a
        // refused identity, which it holds and retries.
        if self.txn_snapshot.as_ref().is_some_and(|s| s.follower.is_some()) {
            if let engram_cypher::Stmt::Query(q) = parsed {
                let effects = q.effects();
                if let Some(sig) = effects
                    .procedures
                    .iter()
                    .filter_map(|name| engram_proc::lookup(name))
                    .find(|sig| sig.name.starts_with("engram.follower."))
                {
                    sometimes!("bolt.a follower procedure inside a follower replay was refused", true);
                    self.fail(
                        out,
                        "Neo.ClientError.Request.Invalid",
                        &format!(
                            "`{}` is not called inside a follower replay: a replayed write never acts on its \
                             follower's own applied record",
                            sig.display
                        ),
                    )?;
                    return Ok(false);
                }
            }
        }
        if self.auth.policy.is_none() {
            return Ok(true);
        }
        // A statement text a call runs (`engram.snapshot.run`) is authorized
        // as the statement it is — its Effects walk, its procedures' EXECUTE,
        // its needs — before this one is: the engine then runs it under this
        // statement's scope, column grants, key view and federation.
        match inner_statements(parsed, params) {
            Err(why) => {
                sometimes!("bolt.a statement text a call runs could not be checked, and was refused", true);
                let (realm, ns) = (self.at.graph().realm(), self.at.graph().namespace());
                self.audit_refusal(
                    true,
                    engram_audit::AuditEvent::denied(
                        "EXECUTE",
                        engram_audit::SchemaName(format!("{}/{}", realm.0, ns.0)),
                        engram_audit::StatementDigest(crate::session::statement_digest(query)),
                    ),
                );
                self.fail(out, "Neo.ClientError.Security.Forbidden", &why)?;
                return Ok(false);
            }
            Ok(inner) => {
                for (stmt, text) in inner {
                    if !self.authorize(&stmt, &text, &BTreeMap::new(), out)? {
                        return Ok(false);
                    }
                }
            }
        }
        let Some(policy) = self.auth.policy.as_ref() else {
            return Ok(true);
        };
        let (realm, ns) = (self.at.graph().realm(), self.at.graph().namespace());
        let graph = Resource::Namespace(realm, ns);
        let reads = || policy.may(Action::Read, &graph) || policy.may_read_ns(realm, ns);
        let has = |need: WriteNeed| need.holds(policy, realm, ns);
        // `(the action's word, what a refusal says, whether the session
        // has it)`, in the order a refusal names them.
        let mut needs: Vec<(&'static str, String, bool)> = Vec::new();
        // The rights its buffered writes need, which an explicit transaction
        // keeps for its COMMIT to decide again (remediation plan M1).
        let mut write_needs: Vec<WriteNeed> = Vec::new();
        let on_graph = |verb: &str| format!("this session is not permitted to {verb} this graph");
        // Whether it needs a graph at all: all but an administrative
        // statement and a lone server procedure do.
        let mut needs_graph = true;
        // A server procedure it calls that acts on the session's own graph,
        // which a lone call of it needs bound all the same.
        let mut on_its_graph: Option<&str> = None;
        match parsed {
            engram_cypher::Stmt::Schema(engram_cypher::SchemaCmd::Show { subject, .. }) => {
                needs.push(("READ", on_graph("read"), reads()));
                // One a call runs comes here too, before it does.
                if ["PROCEDURES", "FUNCTIONS"].iter().any(|s| subject.eq_ignore_ascii_case(s)) {
                    *self.callable.borrow_mut() = Some(callable::named(policy, realm, ns));
                }
            }
            engram_cypher::Stmt::Schema(_) => {
                // Applied at an explicit transaction's COMMIT, which decides
                // the right again (ledger L-2370).
                write_needs.push(WriteNeed::Schema);
                needs.push(("SCHEMA", on_graph("change the schema of"), has(WriteNeed::Schema)));
            }
            engram_cypher::Stmt::Query(q) => {
                let effects = q.effects();
                let mut graph_need = false;
                for name in &effects.procedures {
                    // An unknown name is refused when it runs, as unsupported.
                    let Some(sig) = engram_proc::lookup(name) else {
                        continue;
                    };
                    let asked = needs.len();
                    if policy.denied_by(Action::Execute, &Resource::Procedure(name.clone())).is_some() {
                        sometimes!("bolt.a procedure denied EXECUTE was refused", true);
                        needs.push((
                            "EXECUTE",
                            format!(
                                "this session is not permitted to call `{}`: EXECUTE on it is denied to a role it holds",
                                sig.display
                            ),
                            false,
                        ));
                        continue;
                    }
                    // The two calls this used to refuse to every
                    // authenticating session are held now (remediation plan
                    // A5 and A6, at the rebase): a statement text a call runs
                    // is authorized above as the statement it is, and the
                    // change feed hands out positions of the graph's own
                    // stream, sealed for the realm and namespace, never the
                    // store's clock. A call that may read any property is
                    // still refused, by the engine, to a session held to any
                    // scope (`access::hold_procedure`).
                    // A file on the server holds the graph's data outside the
                    // store (the security plan's NEW-11): the EXPORT grant on
                    // the graph, beside the READ its mode needs below.
                    if sig.name == "engram.export.file" {
                        graph_need = true;
                        needs.push((
                            "EXPORT",
                            format!(
                                "this session is not permitted to call `{}`: it writes this graph's data to a file \
                                 on the server, which needs the EXPORT grant on the graph",
                                sig.display
                            ),
                            policy.may(Action::Export, &graph),
                        ));
                    }
                    // Asked here, before anything of the statement runs: a
                    // session without it learns nothing of a file, not even
                    // that its name is none.
                    if sig.name == "engram.load.csv" {
                        graph_need = true;
                        needs.push((
                            "IMPORT",
                            "this session is not permitted to use LOAD CSV: it reads this graph's files on the server, \
                             which needs the IMPORT grant on the graph"
                                .to_string(),
                            policy.may(Action::Import, &graph),
                        ));
                    }
                    // An imported identity is an authority (ledger L-2348):
                    // platform code authorizes reads and writes by
                    // `WHERE elementId(n) = $id`, so a session that could set
                    // one could make its node answer to another's id. Only the
                    // administrator of the graph's own realm sets them (the
                    // migration's loader), beside the WRITE its mode needs
                    // below: a tenant's schema right, `tenant_admin:<realm>`,
                    // since the server's roles hold no tenant data by design.
                    // A follower's applied record (ledger L-2349) is its role's
                    // alone: moving its mark decides which of its writes run
                    // again, so no other session reads or moves it.
                    if sig.name.starts_with("engram.follower.") {
                        let may = policy.may_replay(realm);
                        if !may {
                            sometimes!("bolt.a session without the follower role was refused a follower procedure", true);
                        }
                        needs.push((
                            "EXECUTE",
                            format!(
                                "this session is not permitted to call `{}`: it acts on a follower's applied \
                                 record, which needs the follower:{} role of the graph's realm",
                                sig.display, realm.0
                            ),
                            may,
                        ));
                    }
                    if sig.name == "engram.identity.adopt" {
                        let admin = policy.has_right(AdminRight::TenantSchema(realm));
                        if !admin {
                            sometimes!("bolt.a session without its realm's tenant_admin role was refused an identity adopt", true);
                        }
                        needs.push((
                            "EXECUTE",
                            format!(
                                "this session is not permitted to call `{}`: an imported identity is what other \
                                 statements find a node by, and setting one needs the tenant_admin:{} role of the \
                                 graph's realm",
                                sig.display, realm.0
                            ),
                            admin,
                        ));
                    }
                    match (sig.scope, sig.mode) {
                        (engram_proc::Scope::Server, _) => {
                            // The whole store, every tenant's: no grant on a
                            // graph reaches it (M16).
                            let admin = policy.has_right(AdminRight::ManageConfiguration);
                            if !admin {
                                sometimes!("bolt.a tenant session was refused a server-scoped procedure", true);
                            }
                            needs.push((
                                "EXECUTE",
                                format!(
                                    "this session is not permitted to call `{}`: it acts on the whole server, \
                                    every tenant's data at once, and needs the server_admin role",
                                    sig.display
                                ),
                                admin,
                            ));
                            // A pin holds back every tenant's compaction, so
                            // it is the server's to make; but what it pins,
                            // lists and releases are points of the session's
                            // own graph, which a session bound to none holds
                            // only as the default tenant's (remediation plan
                            // L4): a pin there would move with that tenant's
                            // commits.
                            if matches!(sig.name, "engram.snapshot.pin" | "engram.snapshot.list" | "engram.snapshot.release") {
                                on_its_graph = Some(sig.display);
                            }
                        }
                        // Read as a CREATE, a MERGE or a SET, which the write
                        // scope holds to its part of the graph: what one of
                        // those needs, and no more.
                        (engram_proc::Scope::Graph, engram_proc::ProcMode::Write)
                            if sig.properties == engram_proc::PropertyReads::AsItsClause =>
                        {
                            graph_need = true;
                            write_needs.push(WriteNeed::Write);
                            needs.push(("WRITE", on_graph("write to"), has(WriteNeed::Write)));
                        }
                        (engram_proc::Scope::Graph, engram_proc::ProcMode::Write) => {
                            // WRITE on the whole graph, not a grant below it:
                            // a `mutate` publishes into, and `result.drop`
                            // empties, the graph's result cache, which no
                            // label or type bounds and the write choke point
                            // never sees. Recorded for `COMMIT` too: the
                            // vector-property procedures buffer their writes
                            // in the transaction (the rev 275 review).
                            graph_need = true;
                            write_needs.push(WriteNeed::Write);
                            needs.push((
                                "WRITE",
                                format!(
                                    "this session is not permitted to call `{}`: it writes to this graph, which the \
                                    session may not write to as a whole",
                                    sig.display
                                ),
                                policy.may(Action::Write, &graph),
                            ));
                        }
                        (engram_proc::Scope::Graph, engram_proc::ProcMode::SchemaWrite) => {
                            graph_need = true;
                            write_needs.push(WriteNeed::Schema);
                            needs.push((
                                "SCHEMA",
                                format!(
                                    "this session is not permitted to call `{}`: it changes the schema of this \
                                    graph, which the session may not change",
                                    sig.display
                                ),
                                policy.may(Action::SchemaWrite, &graph),
                            ));
                        }
                        (engram_proc::Scope::Graph, engram_proc::ProcMode::Read | engram_proc::ProcMode::Dbms) => {
                            graph_need = true;
                            needs.push((
                                "READ",
                                format!(
                                    "this session is not permitted to call `{}`: it reads this graph, which the \
                                    session may not read",
                                    sig.display
                                ),
                                reads(),
                            ));
                        }
                    }
                    // What SHOW PROCEDURES tells of it is what is decided here.
                    debug_assert_eq!(
                        callable::may_call(policy, realm, ns, sig),
                        needs[asked..].iter().all(|(_, _, holds)| *holds),
                        "`{}` is listed to a session by other rights than a call of it asks",
                        sig.display
                    );
                }
                // The one function that does what a procedure does, the text
                // sent to the same provider: who is denied the one is denied
                // the other.
                if effects.functions.contains(callable::EMBED)
                    && policy
                        .denied_by(Action::Execute, &Resource::Procedure(callable::EMBED_BATCH.to_string()))
                        .is_some()
                {
                    sometimes!("bolt.a procedure denied EXECUTE was refused", true);
                    needs.push((
                        "EXECUTE",
                        "this session is not permitted to call `ai.text.embed`: EXECUTE on `ai.text.embedBatch`, \
                         which it is one text of, is denied to a role it holds"
                            .to_string(),
                        false,
                    ));
                }
                if effects.writes {
                    graph_need = true;
                    write_needs.push(WriteNeed::Write);
                    needs.push(("WRITE", on_graph("write to"), has(WriteNeed::Write)));
                }
                if effects.deletes {
                    graph_need = true;
                    write_needs.push(WriteNeed::Delete);
                    needs.push(("DELETE", on_graph("delete from"), has(WriteNeed::Delete)));
                }
                // A statement that is one server-scoped call and nothing else
                // reads no graph: a server administrator's session, bound to
                // none, may run it — unless the call acts on the session's
                // own graph.
                let lone_server_call = q
                    .lone_call()
                    .and_then(engram_proc::lookup)
                    .is_some_and(|sig| sig.scope == engram_proc::Scope::Server);
                needs_graph = graph_need || on_its_graph.is_some() || !lone_server_call;
                if !graph_need && !lone_server_call {
                    needs.push(("READ", on_graph("read"), reads()));
                }
            }
            engram_cypher::Stmt::Admin(_) => needs_graph = false,
        }
        // A session LOGON bound no graph holds the placeholder, and runs
        // nothing on it whatever its policy says of that graph (remediation
        // plan L4): the realms a single sign-on policy belongs to move with
        // its organisation's binding, so "it holds no grant there" is not a
        // guarantee that stays true.
        if needs_graph && !self.auth.bound {
            sometimes!("bolt.a statement needing a graph was refused on a session bound to none", true);
            let why = match on_its_graph {
                Some(call) => format!(
                    "this session is bound to no graph: `{call}` acts on the session's own graph, and a session \
                     that logged on to administer has none — it runs administrative statements and the server \
                     procedures that act on no graph only"
                ),
                None => "this session is bound to no graph: it logged on to administer, and runs administrative \
                         statements and server procedures only"
                    .to_string(),
            };
            needs.insert(0, ("READ", why, false));
        }
        let Some((name, message, _)) = needs.into_iter().find(|(_, _, has)| !has) else {
            // Admitted. Inside an explicit transaction its writes wait for
            // COMMIT, which decides again what they were admitted on — the
            // rights, and what the engine's write choke point admitted — if
            // the policy is compiled again before it.
            if self.txn.is_some() && !write_needs.is_empty() && !self.describing {
                self.txn_writes.record(&write_needs, self.auth.compiled);
            }
            return Ok(true);
        };
        sometimes!("bolt.a statement was denied", true);
        self.audit_refusal(
            true,
            engram_audit::AuditEvent::denied(
                name,
                engram_audit::SchemaName(format!("{}/{}", realm.0, ns.0)),
                engram_audit::StatementDigest(crate::session::statement_digest(query)),
            ),
        );
        self.fail(out, "Neo.ClientError.Security.Forbidden", &message)?;
        Ok(false)
    }

    /// Admit one statement under the principal's rate limits: `Ok(Some(None))`
    /// when none apply, `Ok(Some(ticket))` when admitted, `Ok(None)` when
    /// refused — the failure already written, and its record taken.
    #[allow(clippy::option_option)]
    fn admit_statement(&mut self, out: &mut Vec<u8>) -> Result<Option<Option<engram_authz::Ticket>>, WireError> {
        // The session's security borrowed, and the borrow over before a
        // refusal is recorded and answered: a clone of it is a count every
        // session's statements write (ledger L-1642).
        let admitted = {
            let Some(sec) = self.security.as_deref() else {
                return Ok(Some(None));
            };
            let (Some(limits), Some(p)) = (sec.limits.as_ref(), self.auth.principal.as_ref()) else {
                return Ok(Some(None));
            };
            // Charged to the realm the session acts in: for one bound to no
            // graph its tenant's, never the placeholder graph's — a real
            // tenant's, whatever the session administers.
            let realm = self.auth.acts_in.unwrap_or(engram_authz::SYSTEM_REALM);
            let now = (sec.clock)();
            // By the session's own standing, shared: the admission copies no
            // string of its principal (ledger L-1244).
            match self.auth.policy.as_ref() {
                Some(policy) => limits.admit_as(policy.standing(), realm, now),
                None => limits.admit(p.issuer(), p.subject(), realm, now),
            }
        };
        match admitted {
            Ok(t) => Ok(Some(Some(t))),
            Err(r) => {
                if let Some(refusals) = r.audit {
                    self.audit(
                        true,
                        engram_audit::AuditEvent::RateLimited {
                            bucket: r.why.bucket().to_string(),
                            refusals,
                        },
                    );
                }
                self.retry_after_ms = Some(r.retry_after_ms);
                // Whose limit, by name: a principal refused at its realm's is
                // told so, since waiting out its own allowance will not do.
                let whose = if r.why.is_realm() { "realm" } else { "principal" };
                self.fail(
                    out,
                    "Neo.TransientError.General.RateLimitExceeded",
                    &format!(
                        "the {} limit for this {whose} is reached; retry after {} ms",
                        r.why.bucket(),
                        r.retry_after_ms
                    ),
                )?;
                Ok(None)
            }
        }
    }

    /// Give back the place `ticket` holds under the rate limits, charging
    /// the statement's `rows` (§5.2), with the session's security borrowed:
    /// a clone of it is a count every session's statements write (ledger
    /// L-1642). No ticket — no limit admitted the statement.
    fn finish_admitted(&self, ticket: Option<engram_authz::Ticket>, rows: u64) {
        if let (Some(t), Some(sec)) = (ticket, self.security.as_deref()) {
            if let Some(limits) = sec.limits.as_ref() {
                limits.finish(t, rows, (sec.clock)());
            }
        }
    }

    /// 5.8+: BEGIN and autocommit RUN report the home database where the
    /// client named none, which is what a driver keeps of it for a session
    /// that names none. Whoever named one is not told it back.
    fn home_db(&self, meta: &mut BTreeMap<String, Value>) {
        if self.version >= (5, 8) && !self.at.asked() {
            meta.insert("db".to_string(), Value::Str(self.database_in_use()));
        }
    }

    /// Answer a message that carried a structure where only a value may be
    /// ([`PackError::NotAParameter`]) as the failure protocol answers any
    /// failed request: IGNORED while failed; a FAILURE once open, which the
    /// driver RESETs; and a FAILURE that ends the connection before it is,
    /// as a refused HELLO does.
    ///
    /// A temporal with a field out of its bounds
    /// ([`PackError::OutOfBounds`], ledger L-2271) is answered the same way,
    /// with the code the same value gets when its constructor refuses it in
    /// a statement: an argument error, which no driver retries.
    fn refuse_structure(&mut self, e: &PackError, out: &mut Vec<u8>) -> Result<(), WireError> {
        let code = if matches!(e, PackError::OutOfBounds { .. }) {
            counted!("bolt.temporals refused out of their bounds");
            "Neo.ClientError.Statement.ArgumentError"
        } else {
            counted!("bolt.structures refused where a value belongs");
            "Neo.ClientError.Statement.TypeError"
        };
        match self.state {
            State::Failed => self.send(out, MSG_IGNORED, vec![]),
            State::Ready => self.fail(out, code, &e.to_string()),
            _ => {
                self.fail(out, code, &e.to_string())?;
                self.state = State::Closed;
                Ok(())
            }
        }
    }

    fn fail(&mut self, out: &mut Vec<u8>, code: &str, message: &str) -> Result<(), WireError> {
        sometimes!("bolt.sent a failure", true);
        // A failure whose audit record was refused is not told: the client
        // learns only that the trail is unavailable, and retries — and not
        // when the refusal it stands for said to: a provider's backoff or a
        // full queue's second is no word on when the trail takes records.
        let (code, message) = if std::mem::take(&mut self.auth.audit_refused) {
            self.retry_after_ms = None;
            (crate::session::AUDIT_UNAVAILABLE, "the audit trail is unavailable; retry")
        } else {
            (code, message)
        };
        // Never told to run again once it took effect (ledger L-1947): a
        // driver's managed transaction would, and do it twice. Answered with
        // a code no driver retries, saying what took effect — and, for a
        // refusal whose record the trail refused, still nothing more of why.
        // And one whose batches committed is told that they stand whatever its
        // code, which stays what it is: with a client's error too they are
        // written again by whoever mends the statement and runs it whole.
        let done = std::mem::take(&mut self.batches_committed);
        let told;
        let (code, message) = match self.took_effect.take() {
            Some(took) if a_driver_retries(code) => {
                counted!("bolt.statements refused once their writes were published");
                self.retry_after_ms = None;
                told = took.refusal(message, done);
                (TOOK_EFFECT_CODE, told.as_str())
            }
            Some(took) if done.batches > 0 => match took.stands(done) {
                Some(stands) => {
                    told = format!("{}. {stands}", message.trim_end_matches('.'));
                    (code, told.as_str())
                }
                None => (code, message),
            },
            _ => (code, message),
        };
        let meta = failure_meta(self.version, code, message, self.retry_after_ms.take());
        // Counted by the code the client is sent, once rewritten.
        crate::counters::count_failure(code);
        self.state = State::Failed;
        self.send(out, MSG_FAILURE, vec![Pack::Value(Value::Map(meta))])
    }

    fn send(&self, out: &mut Vec<u8>, tag: u8, fields: Vec<Pack>) -> Result<(), WireError> {
        let mut payload = Vec::new();
        encode_struct(tag, &fields, &mut payload)?;
        Self::chunk(out, &payload);
        Ok(())
    }

    /// RECORD's field list is pre-encoded (a list header + values), so the
    /// structure is assembled by hand.
    fn chunk(out: &mut Vec<u8>, payload: &[u8]) {
        for chunk in payload.chunks(0xFFFF) {
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&[0, 0]);
    }

    /// Fix 102: finalise a message encoded IN PLACE after a two-byte
    /// placeholder at `start` — the same bytes `chunk` would have written
    /// for the payload: one header filled in when the payload fits a chunk,
    /// else the payload taken back out and re-chunked.
    fn frame_in_place(out: &mut Vec<u8>, start: usize) {
        let len = out.len() - start - 2;
        if len == 0 {
            // `chunk` writes no chunk for an empty payload — only the end.
            out.truncate(start);
            out.extend_from_slice(&[0, 0]);
        } else if len <= 0xFFFF {
            out[start..start + 2].copy_from_slice(&(len as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0]);
        } else {
            let payload = out.split_off(start + 2);
            out.truncate(start);
            Self::chunk(out, &payload);
            counted!("bolt.record re-chunked past one chunk");
        }
    }
}

#[cfg(test)]
mod frame_in_place_tests {
    use super::*;

    /// Every payload size — empty, small, exactly one chunk, one over, and
    /// a multi-chunk blob — frames byte-identically to `chunk`, behind
    /// whatever the buffer already held.
    #[test]
    fn framing_in_place_equals_chunking() {
        for n in [0usize, 1, 100, 0xFFFF, 0x10000, 200_000] {
            let payload: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let prefix = vec![0xAA, 0xBB, 0xCC];
            let mut a = prefix.clone();
            a.extend_from_slice(&[0, 0]);
            a.extend_from_slice(&payload);
            BoltServer::frame_in_place(&mut a, prefix.len());
            let mut b = prefix.clone();
            BoltServer::chunk(&mut b, &payload);
            assert_eq!(a, b, "payload of {n} bytes");
        }
    }
}

#[cfg(test)]
mod storm_digest_tests {
    use super::*;

    /// A SESSION KEEPS NO COPY OF A LONG STATEMENT FOR ITS STORM KEY (ledger
    /// L-2056's review). The digest is kept with the session's last text, so
    /// a driver's parameterised text, sent statement after statement, is
    /// compared and not lexed and hashed again. Kept whatever its length, a
    /// statement of up to 64 MiB stayed copied for as long as its session
    /// lived, on every governed server, counted by no figure: the
    /// unattributed memory the statement meter is there to name. A text
    /// past the memo's bound is digested and not kept.
    #[test]
    fn a_session_keeps_no_copy_of_a_long_statement_for_its_storm_key() {
        let mut memo = None;
        let template = "MATCH (n:Person {id: $id}) RETURN n.name";
        let d = storm_digest(&mut memo, template);
        assert_eq!(d, crate::session::statement_digest(template));
        assert_eq!(memo.as_ref().map(|(t, _)| t.as_str()), Some(template), "a template is kept with its digest");
        assert_eq!(storm_digest(&mut memo, template), d, "the kept digest answers the same text");
        let inlined = format!("RETURN [{}] AS l", vec!["1"; 40_000].join(", "));
        assert!(inlined.len() > 64 * 1024, "the fixture: a statement with its literals inlined");
        let long = storm_digest(&mut memo, &inlined);
        assert_eq!(long, crate::session::statement_digest(&inlined), "a long text's digest is its own");
        let kept = memo.as_ref().map_or(0, |(t, _)| t.capacity());
        assert!(
            kept <= STORM_MEMO_TEXT_BYTES,
            "the session kept {kept} bytes of its last statement's text for its storm key"
        );
        assert_eq!(storm_digest(&mut memo, template), d, "a template after a long text is digested as before");
    }
}

#[cfg(test)]
mod took_effect_tests {
    use super::*;

    /// Every refusal a driver retries that a statement can meet once it took
    /// effect, by its own text where the code builds it: the advice to retry
    /// goes from the refusal it is answered with in its place, and why it was
    /// refused stays (ledger L-1947).
    #[test]
    fn a_refusal_once_it_took_effect_says_why_without_advising_a_retry() {
        let held = crate::results::ResultRefusal::Held { cap: 4096, unauthenticated: false }.failure().1;
        let held_by_anyone = crate::results::ResultRefusal::Held { cap: 4096, unauthenticated: true }.failure().1;
        let memory = RunError::MemoryPressure { retry_after_ms: 250 }.to_string();
        let conflict = engram_graph::GraphError::TxnConflict.to_string();
        let views = engram_graph::GraphError::SnapshotViewsHeld(8).to_string();
        let rewritten = engram_graph::GraphError::LogRewritten.to_string();
        let cases: Vec<(String, String)> = vec![
            ("the audit trail is unavailable; retry".into(), "the audit trail is unavailable".into()),
            (
                "keys unavailable (reference k-7); retry, or quote the reference to the operator".into(),
                "keys unavailable (reference k-7); quote the reference to the operator".into(),
            ),
            ("keys unavailable; retry".into(), "keys unavailable".into()),
            (
                "ai.text.embed(): the embedding provider is unavailable: its circuit is open; retry later, or fall \
                 back to lexical search"
                    .into(),
                "ai.text.embed(): the embedding provider is unavailable: its circuit is open; fall back to lexical \
                 search"
                    .into(),
            ),
            (held.clone(), held.trim_end_matches(", then retry").to_string()),
            (held_by_anyone.clone(), held_by_anyone.trim_end_matches(", then retry").to_string()),
            (
                memory,
                "memory ceiling reached: the server admits no new statement until memory comes back. The server is \
                 still serving \u{2014} this is a limit, not a crash"
                    .into(),
            ),
            (
                "the read limit for this principal is reached; retry after 40 ms".into(),
                "the read limit for this principal is reached".into(),
            ),
            (conflict.clone(), conflict.trim_end_matches(" \u{2014} retry").to_string()),
            (views.clone(), views[..views.find("; retry").expect("the advice")].to_string()),
            (rewritten.clone(), rewritten.trim_end_matches(": run the query again").to_string()),
            ("the graph's encrypted properties changed".into(), "the graph's encrypted properties changed".into()),
        ];
        for (transient, why) in cases {
            assert_eq!(without_retry_advice(&transient), why, "from {transient:?}");
            assert!(!why.contains("retry") && !why.contains("again") && !why.is_empty(), "the premise: {why:?}");
            for took in [
                TookEffect::Published,
                TookEffect::Committed,
                TookEffect::InBatches { alone: true },
                TookEffect::CarriedOut,
                TookEffect::Declared,
            ] {
                let said = took.refusal(&transient, engram_graph::BatchesCommitted { batches: 2, rows: 20 });
                assert!(
                    !said.contains("retry") && !said.contains("run the query again"),
                    "{took:?} still advises running it again: {said}"
                );
                assert!(said.contains(&why), "{took:?} does not say why it was refused: {said}");
            }
        }
    }
}

#[cfg(test)]
mod lift_then_judge_tests {
    //! A refusal for memory a road wrapped is lifted, then judged (ledger
    //! L-2650). The two steps are in two crates: the engine's statement end
    //! (`engram_graph`'s `Entered::answered`, where `run_stmt_counted`
    //! returns) lifts what a road wrapped, and this server's answer judges
    //! the lifted kind by what of the statement took effect
    //! (`answer_statement_error`, then `fail`). The server never sees a
    //! wrapped kind.
    //!
    //! No statement brings a wrapped refusal to the engine's end on demand
    //! here: a column's read past its share gives up there and leaves the
    //! statement to the general path, which lifts through `?` (ledger
    //! L-2636), and a list the allocator cannot give, read by the columnar
    //! projection that wrapped it, comes back unwrapped in this tree. The one
    //! read that is refused wrapped, a degree aggregate's column read, wants
    //! a governed pool and megabytes of text, which
    //! `a_refusal_for_memory_inside_any_road_is_answered_as_one_to_run_again`
    //! builds over Bolt. So the engine's own statement end is handed the
    //! share's refusal wrapped as each road wraps it, the graph's error and
    //! an expression's (`stmt_memory::statement_end_for_test`), and what it
    //! answers is handed to this server's judge: the order a run takes, its
    //! end and then the judge. No statement can take effect and then be
    //! refused so (a statement that writes runs on the general path, which
    //! lifts through `?`), so what took effect is set here, as the run sets
    //! it before it answers.

    use super::*;

    /// The statement the judge is told was refused: a read.
    const STATEMENT: &str = "MATCH (k:K) RETURN k.v AS v";

    /// What the refusal says the statement held.
    const HELD_MB: u64 = 3;

    /// Counted where the engine's statement end lifts a refusal a road wrapped.
    const WRAPPED: &str = "graph.a refusal for memory a road wrapped was answered as the refusal it is";

    const TRANSIENT: &str = "Neo.TransientError.General.MemoryPoolOutOfMemoryError";
    const COMMITTED: &str = "its writes were committed before it was refused";
    const HELD: &str = "the statement held ";

    /// The roads' wraps: the graph's own error, and an expression's.
    const ROADS: [&str; 2] = ["the graph's error", "an expression's error"];

    /// The share's refusal as the road at `road` in [`ROADS`] wraps it.
    fn wrapped(road: usize) -> RunError {
        if road == 0 {
            RunError::Graph(engram_graph::GraphError::StatementMemory { held_mb: HELD_MB })
        } else {
            RunError::Eval(engram_cypher::EvalError::StatementMemory { held_mb: HELD_MB })
        }
    }

    /// What the engine's statement end answers a statement over `graph` that
    /// ended with `e`, and whether it lifted a refusal a road wrapped.
    fn ended(graph: &Graph, e: RunError) -> (RunError, bool) {
        let (answer, trace) = engram_observe::with_trace(|| {
            engram_graph::stmt_memory::statement_end_for_test(graph, Err::<(), RunError>(e))
        });
        let lifted = trace.counters().get(WRAPPED).copied().unwrap_or(0) > 0;
        match answer {
            Err(e) => (e, lifted),
            Ok(()) => panic!("the statement's end answered its error as an answer"),
        }
    }

    /// The FAILURE `out` holds: its code and message.
    fn failure_of(out: &[u8]) -> (String, String) {
        let size = usize::from(u16::from_be_bytes([out[0], out[1]]));
        let Ok(Pack::Struct { tag, fields }) = crate::packstream::Decoder::new(&out[2..2 + size]).decode() else {
            panic!("a reply that is not a structure: {out:?}");
        };
        assert_eq!(tag, MSG_FAILURE, "the reply is no FAILURE");
        let Some(Ok(Value::Map(m))) = fields.into_iter().next().map(Pack::into_value) else {
            panic!("a FAILURE with no metadata");
        };
        match (m.get("code"), m.get("message")) {
            (Some(Value::Str(c)), Some(Value::Str(why))) => (c.clone(), why.clone()),
            other => panic!("a FAILURE's code and message: {other:?}"),
        }
    }

    /// A WRAPPED REFUSAL FOR MEMORY IS LIFTED, THEN JUDGED BY WHAT TOOK
    /// EFFECT. The engine's statement end hands the server the share's
    /// refusal, not the graph's or the expression's error a road wrapped it
    /// as; the server answers it, once the statement took effect,
    /// `ExecutionFailed`, saying its writes were committed and what it held,
    /// and otherwise the transient code a driver retries.
    #[test]
    fn a_wrapped_refusal_for_memory_is_lifted_then_judged_by_what_took_effect() {
        let graph = std::sync::Arc::new(Graph::new(engram_store::Store::new(), Realm(1), Namespace(1)));
        let parsed = engram_cypher::parse_any(STATEMENT).expect("parses");
        for (road, by) in ROADS.iter().enumerate() {
            for took in [Some(TookEffect::Committed), None] {
                let (e, lifted) = ended(&graph, wrapped(road));
                assert!(lifted, "the engine's statement end did not lift the refusal {by} wrapped: {e:?}");
                assert!(
                    matches!(e, RunError::StatementMemory { held_mb: HELD_MB }),
                    "the engine's statement end handed the server {e:?} for the refusal {by} wrapped, not the \
                     share's refusal"
                );
                let mut s = BoltServer::shared(std::sync::Arc::clone(&graph));
                s.took_effect = took;
                let mut out = Vec::new();
                s.answer_statement_error(e, &parsed, STATEMENT, None, took, &mut out).expect("answered");
                let (code, message) = failure_of(&out);
                match took {
                    Some(_) => {
                        assert_eq!(
                            code, TOOK_EFFECT_CODE,
                            "a refusal for memory once its statement took effect was answered {code}, which a \
                             driver runs again ({by}): {message}"
                        );
                        assert!(
                            message.contains(COMMITTED) && message.contains(HELD),
                            "the answer does not say its writes were committed and what it held ({by}): {message}"
                        );
                    }
                    None => {
                        assert_eq!(
                            code, TRANSIENT,
                            "a refusal for memory that took no effect was answered {code} ({by}): {message}"
                        );
                        assert!(
                            message.starts_with(&format!("{HELD}{HELD_MB} MB")),
                            "the refusal does not say what the statement held ({by}): {message}"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod stopped_too_often_tests {
    use super::*;
    use std::sync::atomic::Ordering::SeqCst;

    use engram_graph::stmt_memory::{STORM_REFUSALS, STORM_REFUSED_MS, set_stormed};

    const TRANSIENT: &str = "Neo.TransientError.General.MemoryPoolOutOfMemoryError";

    fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_struct(tag, &fields, &mut payload).expect("encodes");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn map(entries: &[(&str, Value)]) -> Pack {
        Pack::Value(Value::Map(entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
    }

    /// The ceiling and the refused kinds are the process's: put back as this drops.
    struct Governed(u64);

    impl Drop for Governed {
        fn drop(&mut self) {
            set_stormed(std::collections::BTreeSet::new());
            engram_graph::interp::MEMORY_MAX_MB.store(self.0, SeqCst);
        }
    }

    /// A KIND STOPPED TOO OFTEN IS TOLD TO COME BACK, as a statement refused at the ceiling is,
    /// with a longer wait: the refusal's own length. The server asks once, and leaves the
    /// asking again to the client.
    #[test]
    fn a_kind_stopped_too_often_is_told_when_to_come_back() {
        const WRITE: &str = "CREATE (:Storm {k: 1})";
        let graph = std::sync::Arc::new(Graph::new(engram_store::Store::new(), Realm(8_117), Namespace(1)));
        let mut s = BoltServer::shared(std::sync::Arc::clone(&graph));
        s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
        for tag in [MSG_HELLO, MSG_LOGON] {
            s.feed(&msg(tag, vec![map(&[])])).expect("fed");
        }
        // A ceiling nothing here comes near.
        let _governed = Governed(engram_graph::interp::MEMORY_MAX_MB.swap(1 << 30, SeqCst));
        let key = s.storm_key(WRITE);
        set_stormed([(8_117, key)].into_iter().collect());
        let before = STORM_REFUSALS.load(SeqCst);
        let out = s.feed(&msg(MSG_RUN, vec![Pack::Value(Value::Str(WRITE.into())), map(&[]), map(&[])])).expect("fed");
        assert_eq!(STORM_REFUSALS.load(SeqCst) - before, 1, "the server ran a statement again that it refuses for a while");
        let size = usize::from(u16::from_be_bytes([out[0], out[1]]));
        let Ok(Pack::Struct { tag, fields }) = crate::packstream::Decoder::new(&out[2..2 + size]).decode() else {
            panic!("a reply that is not a structure: {out:?}");
        };
        assert_eq!(tag, MSG_FAILURE);
        let Some(Ok(Value::Map(m))) = fields.into_iter().next().map(Pack::into_value) else {
            panic!("a FAILURE with no metadata");
        };
        let code = match m.get("code") {
            Some(Value::Str(code)) => code.as_str(),
            other => panic!("a FAILURE's code: {other:?}"),
        };
        assert_eq!(code, TRANSIENT, "a kind stopped too often was told that it is at fault: {m:?}");
        assert!(a_driver_retries(code), "a managed transaction's client gives it up at once");
        assert_eq!(m.get("retry_after_ms"), Some(&Value::Int(STORM_REFUSED_MS as i64)), "told no wait, or another: {m:?}");
        assert!(
            STORM_REFUSED_MS > engram_graph::interp::MEMORY_RETRY_AFTER_MS.load(SeqCst),
            "its wait is no longer than any statement's at the ceiling"
        );
        assert!(
            matches!(m.get("message"), Some(Value::Str(why)) if why.contains("three times in a minute") && why.contains("10 s")),
            "{m:?}"
        );
    }

    /// A MANAGED TRANSACTION OUTLASTS THE REFUSAL, with the drivers' own waits and none named to
    /// them: 1 s, then twice as long each time, a fifth more or less, and no retry begun past
    /// 30 s. One begins past the refusal, and another behind it.
    #[test]
    fn a_drivers_retries_outlast_the_refusal() {
        for tenths in [8u64, 10, 12] {
            let (mut at, mut wait) = (0u64, 1_000u64);
            let mut tries = vec![at];
            while at <= 30_000 {
                at += wait * tenths / 10;
                wait *= 2;
                tries.push(at);
            }
            let past = tries.iter().filter(|at| **at >= STORM_REFUSED_MS).count();
            assert!(past >= 2, "a driver's retries end within the refusal: {tries:?} ms");
        }
    }
}

#[cfg(test)]
mod commit_failure_tests {
    use super::*;
    use engram_graph::GraphError;

    #[test]
    fn each_commit_outcome_gets_the_class_a_driver_acts_on() {
        // Retry: the transaction lost a race and published nothing.
        let (code, what) = commit_failure(&GraphError::TxnConflict);
        assert_eq!(code, "Neo.TransientError.Transaction.Outdated");
        assert_eq!(gql_of(code).2, "TRANSIENT_ERROR");
        assert!(what.contains("nothing was published") && what.contains("retry"));
        // The database's own failure, not the client's.
        let durability = GraphError::Store(engram_store::StoreError::Durability("disk full".into()));
        let (code, what) = commit_failure(&durability);
        assert!(!what.contains("nothing was published"), "a start may find it: {what}");
        assert_eq!(code, "Neo.DatabaseError.Transaction.TransactionCommitFailed");
        assert_eq!(gql_of(code).2, "DATABASE_ERROR");
        // A misuse of the transaction stays the client's.
        let (code, _) = commit_failure(&GraphError::Txn("no transaction is open".into()));
        assert_eq!(code, "Neo.ClientError.Transaction.TransactionCommitFailed");
        assert_eq!(gql_of(code).2, "CLIENT_ERROR");
    }
}

#[cfg(test)]
mod growth_report_tests {
    use super::*;

    /// The first eight bytes of `q`'s audit digest, in hex, as the report
    /// writes them.
    fn digest(q: &str) -> String {
        crate::session::statement_digest(q)[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// With a probe registered the report names the cache's share of the
    /// growth; without one it carries no cache figure. The operator's
    /// tally subtracts the share before judging a statement.
    ///
    /// The statement is named by its shape and digest (G9): this test once
    /// asserted `RETURN 1 AS x`, the literal as the client sent it.
    #[test]
    fn the_report_names_the_caches_share_of_the_growth() {
        let mb = |n: usize| n << 20;
        let with = growth_report(
            mb(311),
            Some(mb(290)),
            mb(9448),
            mb(9759),
            513,
            "MATCH (n) RETURN n",
        );
        assert_eq!(
            with.as_str(),
            format!(
                "[bolt] statement grew rss by 311 MB (cache +290 MB) (9448 -> 9759 MB), ended: answered on conn 513: \
                 MATCH (n) RETURN n (digest {})",
                digest("MATCH (n) RETURN n")
            )
        );
        let without = growth_report(mb(40), None, mb(100), mb(140), 7, "RETURN 1\nAS x");
        assert_eq!(
            without.as_str(),
            format!(
                "[bolt] statement grew rss by 40 MB (100 -> 140 MB), ended: answered on conn 7: RETURN ? AS x (digest {})",
                digest("RETURN 1\nAS x")
            )
        );
    }

    /// THE REPORT NAMES THE METER'S PEAK AND WHAT THE RECLAIM LET GO OF
    /// MEANWHILE (ledger L-2056). The growth is the process's net change over
    /// the statement: a reclaim step during it netted the statement's growth
    /// out, and on a loaded server four statements of 4.5 to 7 GB printed no line.
    /// The line says the statement's meter peak and what the reclaim let go
    /// of while it ran, each when it is not nothing, and is otherwise as it
    /// was.
    #[test]
    fn the_report_names_the_meters_peak_and_what_the_reclaim_let_go_of_meanwhile() {
        let mb = |n: usize| n << 20;
        let q = "MATCH (e:Bramble) RETURN e";
        let line = growth_report_held(mb(3), None, mb(18_000), mb(18_003), (4_600 << 20, 2_100 << 20), "answered", 9, q);
        assert_eq!(
            line.as_str(),
            format!(
                "[bolt] statement grew rss by 3 MB (18000 -> 18003 MB), meter peak 4600 MB, reclaim let go of 2100 MB \
                 meanwhile, ended: answered on conn 9: MATCH (e:Bramble) RETURN e (digest {})",
                digest(q)
            )
        );
        let peak_only = growth_report_held(mb(40), None, mb(100), mb(140), (64 << 20, 0), "answered", 7, "RETURN 1");
        assert_eq!(
            peak_only.as_str(),
            format!(
                "[bolt] statement grew rss by 40 MB (100 -> 140 MB), meter peak 64 MB, ended: answered on conn 7: RETURN ? \
                 (digest {})",
                digest("RETURN 1")
            )
        );
        let neither = growth_report_held(mb(40), None, mb(100), mb(140), (0, 0), "answered", 7, "RETURN 1");
        assert_eq!(neither.as_str(), growth_report(mb(40), None, mb(100), mb(140), 7, "RETURN 1").as_str());
    }

    /// BOTH END LINES SAY HOW THE RUN ENDED (ledger L-2438): a statement
    /// refused past its share read, on the growth line and the slow line, as
    /// one that ran long and answered. The words: answered; refused past its
    /// share; stopped, and why, for one a stop cancelled, and cancelled where
    /// no stop is known; and the engine's kind of every other refusal. The
    /// growth line says them after its figures.
    #[test]
    fn both_end_lines_say_how_the_run_ended() {
        use crate::statements::StopReason;
        let ok: Result<(), RunError> = Ok(());
        assert_eq!(run_ended(&ok, None), "answered");
        let refused: Result<(), RunError> = Err(RunError::StatementMemory { held_mb: 3 });
        assert_eq!(run_ended(&refused, None), "refused past its share");
        let cancelled: Result<(), RunError> = Err(RunError::Cancelled);
        assert_eq!(run_ended(&cancelled, Some(StopReason::Timeout)), "stopped: timeout");
        assert_eq!(run_ended(&cancelled, Some(StopReason::Disconnected)), "stopped: client gone");
        assert_eq!(run_ended(&cancelled, None), "error cancelled");
        let pressed: Result<(), RunError> = Err(RunError::MemoryPressure { retry_after_ms: 50 });
        assert_eq!(run_ended(&pressed, None), "error memory pressure");
        let saturated: Result<(), RunError> = Err(RunError::Saturated);
        assert_eq!(run_ended(&saturated, Some(StopReason::Reset)), "error saturated", "a stop named a refusal it did not make");
        for why in [
            StopReason::Timeout,
            StopReason::TxTimeout,
            StopReason::Reset,
            StopReason::Disconnected,
            StopReason::Expired,
            StopReason::Revoked,
            StopReason::Shutdown,
            StopReason::ReadTimeout,
            StopReason::CertificateRevoked,
            StopReason::CertificateExpired,
            StopReason::Terminated,
            StopReason::GraphGone,
        ] {
            let said = why.ended();
            assert!(said.starts_with("stopped: ") && !said.chars().any(char::is_control), "{why:?}: {said:?}");
        }
        let mb = |n: usize| n << 20;
        let line = growth_report_held(mb(3), None, mb(900), mb(903), (40 << 20, 0), "refused past its share", 5, "RETURN 1");
        assert_eq!(
            line.as_str(),
            format!(
                "[bolt] statement grew rss by 3 MB (900 -> 903 MB), meter peak 40 MB, ended: refused past its share on \
                 conn 5: RETURN ? (digest {})",
                digest("RETURN 1")
            )
        );
    }

    /// A STATEMENT WHOSE METER PEAKED PAST THE REPORT'S THRESHOLD WRITES ITS
    /// LINE WHATEVER ITS NET GROWTH (ledger L-2056; the post-RC 3o review
    /// found nothing failing with the condition taken out). The growth is the
    /// process's net change over the statement: a reclaim step during it nets
    /// it out. No net growth with a peak of 40 MB is reported; a growth of 40
    /// MB with no peak is; a growth and a peak of a megabyte each are not.
    #[test]
    fn a_statement_whose_meter_peaked_past_the_threshold_is_reported_whatever_its_net_growth() {
        let mb = |n: usize| n << 20;
        assert!(reports_growth(0, 40 << 20), "a statement whose meter peaked at 40 MB with no net growth was not reported");
        assert!(reports_growth(mb(40), 0), "a statement that grew the resident set by 40 MB was not reported");
        assert!(!reports_growth(mb(1), 1 << 20), "a statement of a megabyte was reported");
    }

    /// The report names the statement by its shape and its audit digest,
    /// never by its text: a literal is user data — a password, an id list —
    /// and a control character in an identifier would forge the log's next
    /// line (remediation gate G9; the posture review's finding that this
    /// report logged 240 raw characters with only `\n` replaced).
    #[test]
    fn a_statement_that_grows_the_resident_set_logs_its_shape_not_its_literals() {
        let mb = |n: usize| n << 20;
        let q = "MATCH (u:User {password: 'hunter2'}) WHERE u.pin = 4242 AND u.id IN [7, 8, 9]\r\n\
                 RETURN u.`a\r\u{1b}[2Kb` AS x";
        let line = growth_report(mb(40), None, mb(100), mb(140), 7, q).to_string();
        for literal in ["hunter2", "4242", "7, 8, 9"] {
            assert!(!line.contains(literal), "the literal {literal:?} reached the line: {line:?}");
        }
        assert!(
            !line.chars().any(char::is_control),
            "a control character reached the line: {line:?}"
        );
        assert_eq!(
            line,
            format!(
                "[bolt] statement grew rss by 40 MB (100 -> 140 MB), ended: answered on conn 7: MATCH (u:User \
                 {{password: ?}}) WHERE u.pin = ? AND u.id IN [?×3] RETURN u.`a\\r\\u{{1b}}[2Kb` AS x \
                 (digest {})",
                digest(q)
            )
        );
    }

    /// The first probe wins and answers every later read.
    #[test]
    fn the_first_probe_registered_answers() {
        set_resident_cache_probe(Box::new(|| 12_345));
        set_resident_cache_probe(Box::new(|| 1));
        assert_eq!(resident_cache_bytes(), Some(12_345));
    }

    /// The report reads the process's memory through the reader the server
    /// registered, the first one, and counts each read. A constant, so no
    /// statement another test of this crate runs beside it is seen to grow.
    #[test]
    fn the_report_reads_the_first_resident_probe_registered_and_counts_each_read() {
        use std::sync::atomic::Ordering::Relaxed;
        set_resident_probe(Box::new(|| Some(3 << 30)));
        set_resident_probe(Box::new(|| None));
        let before = crate::counters::GROWTH_PROBES.load(Relaxed);
        assert_eq!(rss_bytes(), Some(3 << 30));
        assert!(
            crate::counters::GROWTH_PROBES.load(Relaxed) > before,
            "a read of the process's memory was not counted"
        );
        // With a reader registered the report watches a statement.
        assert!(!matches!(GrowthWatch::start(true, true), GrowthWatch::Off));
        assert!(matches!(GrowthWatch::start(false, true), GrowthWatch::Off));
    }
}

#[cfg(test)]
mod paging_tests {
    use super::*;

    fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_struct(tag, &fields, &mut payload).expect("encode");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn n(count: i64) -> Vec<Pack> {
        vec![Pack::Value(Value::Map([("n".to_string(), Value::Int(count))].into_iter().collect()))]
    }

    /// The rows of the session's open stream, as it holds them.
    fn rows_of(s: &BoltServer) -> Vec<Vec<Value>> {
        let stream = s.streams.values().next_back().expect("an open stream");
        stream.rows.rows().as_ref().expect("its rows are held").rows.clone()
    }

    /// The charge a PULL or a DISCARD gives back stands for rows it frees:
    /// were the rows kept, the ledger would give their charge back while
    /// their memory stayed, and a client paging through results would pass
    /// its allowance unseen.
    #[test]
    fn a_partly_pulled_result_frees_the_rows_it_has_sent() {
        for ledger in [false, true] {
            let mut s = BoltServer::new(Graph::new(engram_store::Store::new(), Realm(1), Namespace(1)));
            if ledger {
                s.set_result_ledger(crate::results::ResultLedger::new(0));
            }
            s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
            s.feed(&msg(MSG_HELLO, vec![Pack::Value(Value::Map(BTreeMap::new()))])).expect("hello");
            let none = [("scheme".to_string(), Value::Str("none".into()))].into_iter().collect();
            s.feed(&msg(MSG_LOGON, vec![Pack::Value(Value::Map(none))])).expect("logon");
            let run = vec![
                Pack::Value(Value::Str("UNWIND range(1, 10) AS i RETURN i, 'a row with some text' AS s".into())),
                Pack::Value(Value::Map(BTreeMap::new())),
                Pack::Value(Value::Map(BTreeMap::new())),
            ];
            s.feed(&msg(MSG_RUN, run)).expect("run");
            let whole = rows_of(&s);
            assert_eq!(whole.len(), 10);
            assert!(whole.iter().all(|r| r.len() == 2));

            s.feed(&msg(MSG_PULL, n(4))).expect("pull");
            let rows = rows_of(&s);
            assert!(
                rows[..4].iter().all(Vec::is_empty),
                "the rows a PULL sent are still held (ledger: {ledger}): {:?}",
                &rows[..4]
            );
            assert_eq!(rows[4..], whole[4..], "a PULL touched rows it did not send");

            s.feed(&msg(MSG_DISCARD, n(3))).expect("discard");
            let rows = rows_of(&s);
            assert!(
                rows[..7].iter().all(Vec::is_empty),
                "the rows a DISCARD dropped are still held (ledger: {ledger}): {:?}",
                &rows[4..7]
            );
            assert_eq!(rows[7..], whole[7..], "a DISCARD touched rows it did not drop");
        }
    }

    /// A session that does not authenticate, held to its connection's client
    /// certificate, on a ledger with no allowance (`unpulled_results_mb =
    /// 0`): its result is held for the sweep, which needs the ledger's entry
    /// and the rows, and for nothing else (ledger L-1598). Nothing weighs
    /// it, so it is not sized, a walk over every value at its RUN; and a
    /// PULL that leaves records to come frees the rows it sent without
    /// sizing them, and parts no hold with the writer for them. The sweep
    /// still releases it once a list names the certificate.
    #[test]
    fn with_no_allowance_a_result_held_to_a_certificate_is_held_for_the_sweep_and_sized_for_nothing() {
        let ledger = crate::results::ResultLedger::new(0);
        let mut s = BoltServer::new(Graph::new(engram_store::Store::new(), Realm(1), Namespace(1)));
        s.set_result_ledger(std::sync::Arc::clone(&ledger));
        s.set_results_held_until_written(true);
        s.set_peer_identity(Some(PeerCert {
            subject_dn: "CN=worker".into(),
            san_uris: Vec::new(),
            spki_sha256: [7; 32],
            root_spki_sha256: Some([9; 32]),
            administrative: false,
            not_after_ms: None,
            chain_serials: Vec::new(),
        }));
        s.set_certificate_standing(std::sync::Arc::new(|_: &PeerCert| false), std::sync::Arc::new(|| 1_000));
        s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
        s.feed(&msg(MSG_HELLO, vec![Pack::Value(Value::Map(BTreeMap::new()))])).expect("hello");
        let none = [("scheme".to_string(), Value::Str("none".into()))].into_iter().collect();
        s.feed(&msg(MSG_LOGON, vec![Pack::Value(Value::Map(none))])).expect("logon");
        let run = vec![
            Pack::Value(Value::Str("UNWIND range(1, 10) AS i RETURN i, 'a row with some text' AS s".into())),
            Pack::Value(Value::Map(BTreeMap::new())),
            Pack::Value(Value::Map(BTreeMap::new())),
        ];
        s.feed(&msg(MSG_RUN, run)).expect("run");
        let stream = s.streams.values().next_back().expect("an open stream");
        let hold = stream.hold.as_ref().expect("a result held to a certificate is held for the sweep");
        assert_eq!(hold.bytes(), 0, "a result no allowance weighs was sized");
        assert_eq!(ledger.open(), 1, "the result is not where the sweep finds it");
        let rows = std::sync::Arc::clone(&stream.rows);

        let out = s.feed(&msg(MSG_PULL, n(4))).expect("pull");
        assert_eq!(first_reply(&out).0, MSG_RECORD, "the PULL was not answered with its records");
        assert!(rows_of(&s)[..4].iter().all(Vec::is_empty), "the rows a PULL sent are still held");
        assert!(
            s.take_unwritten_results().is_empty(),
            "a PULL parted a hold that stands for nothing with the writer"
        );

        let lists = |_: &PeerCert| true;
        assert_eq!(
            ledger.sweep_with(&engram_authz::PolicySnapshot::new(), 2_000, Some(&lists)),
            1,
            "the sweep did not release a result held to a certificate the lists name"
        );
        assert!(rows.rows().is_none(), "the sweep kept the rows");
    }

    std::thread_local! {
        /// What the next PULL on this thread runs while it holds a result's
        /// rows ([`while_reading_seam`]).
        static WHILE_READING: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }

    /// Where a PULL holds the rows it reads: an armed [`WHILE_READING`] runs
    /// here, once.
    pub(super) fn while_reading_seam() {
        if let Some(f) = WHILE_READING.with(|w| w.borrow_mut().take()) {
            f();
        }
    }

    /// The memory ceiling governed for one test at a time, put back after:
    /// a governed ceiling gives every held result its charge.
    static GOVERNED: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Governed {
        _held: std::sync::MutexGuard<'static, ()>,
        was: u64,
    }

    impl Governed {
        fn on() -> Governed {
            let _held = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
            let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, std::sync::atomic::Ordering::SeqCst);
            Governed { _held, was }
        }
    }

    impl Drop for Governed {
        fn drop(&mut self) {
            engram_graph::interp::MEMORY_MAX_MB.store(self.was, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// A session of `realm`'s graph, logged on, with `rows` rows of text
    /// open on its stream.
    fn opened(realm: u32, rows: usize) -> BoltServer {
        opened_in(&engram_store::Store::new(), realm, rows)
    }

    /// [`opened`], its graph in `store`.
    fn opened_in(store: &engram_store::Store, realm: u32, rows: usize) -> BoltServer {
        let mut s = BoltServer::new(Graph::new(store.clone(), Realm(realm), Namespace(1)));
        s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
        s.feed(&msg(MSG_HELLO, vec![Pack::Value(Value::Map(BTreeMap::new()))])).expect("hello");
        let none = [("scheme".to_string(), Value::Str("none".into()))].into_iter().collect();
        s.feed(&msg(MSG_LOGON, vec![Pack::Value(Value::Map(none))])).expect("logon");
        let run = vec![
            Pack::Value(Value::Str(format!("UNWIND range(1, {rows}) AS i RETURN i, 'a row with some text in it' AS s"))),
            Pack::Value(Value::Map(BTreeMap::new())),
            Pack::Value(Value::Map(BTreeMap::new())),
        ];
        s.feed(&msg(MSG_RUN, run)).expect("run");
        s
    }

    /// A graph that goes while a PULL encodes its rows sends none of them, and its rows are
    /// not taken in-process either.
    #[test]
    fn rows_whose_graph_went_while_they_were_encoded_are_not_sent() {
        use engram_graph::going::{What, begins};
        let store = engram_store::Store::new();
        let what = |realm| What::Graph(Realm(realm), Namespace(1));

        let mut s = opened_in(&store, 1, 10);
        let out = s.feed(&msg(MSG_PULL, n(4))).expect("pull");
        assert_eq!(first_reply(&out).0, MSG_RECORD, "the premise: a graph that stands is read");
        let of = store.clone();
        WHILE_READING.with(|w| {
            *w.borrow_mut() = Some(Box::new(move || {
                let _going = begins(&of, what(1));
            }));
        });
        let out = s.feed(&msg(MSG_PULL, n(4))).expect("pull");
        assert_eq!(first_reply(&out).0, MSG_FAILURE, "records encoded as their graph went were sent");
        assert!(s.streams.is_empty(), "a result of a graph that went is still held");

        let mut s = opened_in(&store, 2, 10);
        assert!(matches!(s.take_result_or_why(None), Some(Taken::Result(_))), "the premise: a result is taken");
        let mut s = opened_in(&store, 3, 10);
        let _going = begins(&store, what(3));
        match s.take_result_or_why(None) {
            Some(Taken::Released { status, .. }) => assert_eq!(status, "Neo.ClientError.Transaction.Terminated"),
            other => panic!("rows of a graph that went were taken in-process: {other:?}"),
        }
    }

    /// The held result of `realm`'s session, as the memory reclaim weighs it.
    fn held_result(realm: u32) -> engram_graph::stmt_memory::HolderLook {
        engram_graph::stmt_memory::holders()
            .into_iter()
            .find(|h| h.kind == engram_graph::stmt_memory::HolderKind::Result && h.realm == realm)
            .expect("the open result is held, and counted")
    }

    /// A RESULT GIVES BACK WHAT ITS CLIENT PULLED (ledger L-2056's review).
    /// Its charge against the server's memory never moved as its client read
    /// it: a result a driver pages through stood in the pool, on the memory
    /// line and in the reclaim's choice of whom to stop at what it held
    /// before its first read, and could be dropped as the largest holder
    /// with little of it left. Pulled half way, it is counted at about half.
    #[test]
    fn a_result_gives_back_what_its_client_pulled() {
        let _governed = Governed::on();
        let mut s = opened(61, 1000);
        let whole = held_result(61).held;
        s.feed(&msg(MSG_PULL, n(500))).expect("pull");
        let half = held_result(61).held;
        assert!(whole > 0, "the fixture: the result is counted");
        assert!(
            half.abs_diff(whole / 2) <= whole / 10,
            "pulled half way, a result counted at {whole} bytes is counted at {half}"
        );
    }

    /// ROWS DROPPED FOR MEMORY WHILE A READ HELD THEM ARE RELEASED AS IT
    /// ENDS (ledger L-2056's review). A stop that lands while a PULL holds
    /// a result's rows cannot take them: the PULL answered its batch and
    /// kept them, and nothing released them until the client's next
    /// message, which an idle client never sends, their charge counted all
    /// the while. The PULL releases them as it ends, their charge goes with
    /// them, and the next read is told they were dropped.
    #[test]
    fn rows_dropped_for_memory_while_a_read_held_them_are_released_as_it_ends() {
        let _governed = Governed::on();
        let mut s = opened(62, 1000);
        let held = held_result(62);
        let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw = std::sync::Arc::clone(&stopped);
        WHILE_READING.with(|w| {
            *w.borrow_mut() = Some(Box::new(move || {
                saw.store(engram_graph::stmt_memory::stop(held.id).is_some(), std::sync::atomic::Ordering::SeqCst);
            }));
        });
        let out = s.feed(&msg(MSG_PULL, n(10))).expect("pull");
        assert!(stopped.load(std::sync::atomic::Ordering::SeqCst), "the fixture: the stop did not land in the PULL");
        assert_eq!(first_reply(&out).0, MSG_RECORD, "the PULL in which the stop landed was not answered");
        let stream = s.streams.values().next_back().expect("the stream is still open");
        assert!(stream.rows.rows().is_none(), "the rows dropped while the PULL held them outlived it");
        assert_eq!(held_result(62).held, 0, "their charge outlived the PULL that released them");
        let out = s.feed(&msg(MSG_PULL, n(10))).expect("pull");
        let (tag, code, _) = first_reply(&out);
        assert_eq!((tag, code.as_str()), (MSG_FAILURE, "Neo.TransientError.General.MemoryPoolOutOfMemoryError"));
    }

    /// The first reply in `out`: its tag, and its metadata's code and
    /// message.
    fn first_reply(out: &[u8]) -> (u8, String, String) {
        let size = usize::from(u16::from_be_bytes([out[0], out[1]]));
        let Ok(Pack::Struct { tag, fields }) = crate::packstream::Decoder::new(&out[2..2 + size]).decode() else {
            panic!("an undecodable reply: {out:02X?}");
        };
        let meta = match fields.into_iter().next().map(Pack::into_value) {
            Some(Ok(Value::Map(m))) => m,
            _ => BTreeMap::new(),
        };
        let text = |k: &str| match meta.get(k) {
            Some(Value::Str(s)) => s.clone(),
            _ => String::new(),
        };
        (tag, text("code"), text("message"))
    }

    /// A PULL or a DISCARD whose `n` is not an integer is refused by name,
    /// `Neo.ClientError.Request.Invalid`, as Neo4j refuses it (the owner's
    /// decision of 2026-10-17, item 68): a string, a float, a null, a boolean
    /// or a list, an `n` missing from its extras, and extras that are not a
    /// map or are missing. Each was read as -1, every record left: a silent
    /// reinterpretation of what the client sent. Nothing is sent or dropped,
    /// and the stream keeps every row. Each refusal says what it was sent.
    #[test]
    fn a_pull_or_discard_whose_n_is_not_an_integer_is_refused_by_name() {
        let extras = |n: Option<Value>| {
            vec![Pack::Value(Value::Map(n.map(|v| ("n".to_string(), v)).into_iter().collect()))]
        };
        let cases: Vec<(&str, Vec<Pack>, &str)> = vec![
            ("extras that are not a map", vec![Pack::Value(Value::Int(3))], "got extras that are not a map"),
            ("no extras", Vec::new(), "got no extras"),
            ("no n", extras(None), "got none"),
            ("a string", extras(Some(Value::Str("3".into()))), "got a string"),
            ("a float", extras(Some(Value::Float(3.0))), "got a float"),
            ("a null", extras(Some(Value::Null)), "got a null"),
            ("a boolean", extras(Some(Value::Bool(true))), "got a boolean"),
            ("a list", extras(Some(Value::List(vec![Value::Int(3)].into()))), "got a list"),
        ];
        for (what, fields, got) in cases {
            for (tag, name) in [(MSG_PULL, "PULL"), (MSG_DISCARD, "DISCARD")] {
                let case = format!("a {name} with {what}");
                let mut s = BoltServer::new(Graph::new(engram_store::Store::new(), Realm(1), Namespace(1)));
                s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
                s.feed(&msg(MSG_HELLO, vec![Pack::Value(Value::Map(BTreeMap::new()))])).expect("hello");
                let none = [("scheme".to_string(), Value::Str("none".into()))].into_iter().collect();
                s.feed(&msg(MSG_LOGON, vec![Pack::Value(Value::Map(none))])).expect("logon");
                let run = vec![
                    Pack::Value(Value::Str("UNWIND range(1, 5) AS i RETURN i".into())),
                    Pack::Value(Value::Map(BTreeMap::new())),
                    Pack::Value(Value::Map(BTreeMap::new())),
                ];
                s.feed(&msg(MSG_RUN, run)).expect("run");
                let out = s.feed(&msg(tag, fields.clone())).expect("answered");
                let (reply, code, said) = first_reply(&out);
                assert_eq!(reply, MSG_FAILURE, "{case} was read as a count of records: {out:02X?}");
                assert_eq!(code, "Neo.ClientError.Request.Invalid", "{case}");
                assert!(said.contains(name) && said.contains("`n`"), "{case}: the refusal does not name the field: {said}");
                assert!(said.ends_with(got), "{case}: the refusal does not say what it was sent ({got}): {said}");
                assert_eq!(rows_of(&s).iter().filter(|r| !r.is_empty()).count(), 5, "{case}: rows were sent or dropped");
            }
        }
    }
}

/// The FAILURE a statement that ended in a panic is answered with (ledger
/// L-2268).
#[cfg(test)]
mod the_failure_for_a_statement_a_panic_ended {
    use super::*;

    #[test]
    fn no_driver_runs_it_again_and_it_names_no_internals() {
        assert!(!a_driver_retries(PANIC_CODE), "a driver's managed transaction would run the statement again");
        assert!(PANIC_CODE.starts_with("Neo.DatabaseError."));
        for internal in ["panicked", "thread", ".rs", "unwrap", "stack"] {
            assert!(!PANIC_MESSAGE.contains(internal), "the message names `{internal}`");
        }
        assert!(PANIC_MESSAGE.contains("engram_server_connection_panics_total"), "the operator's counter is named");
        assert!(PANIC_MESSAGE.contains("not known"), "it says a write may or may not have taken effect");
    }

    #[test]
    fn it_carries_the_code_on_every_version_and_the_gql_fields_from_5_7() {
        let before = failure_meta((5, 0), PANIC_CODE, PANIC_MESSAGE, None);
        assert_eq!(before.get("code"), Some(&Value::Str(PANIC_CODE.into())));
        assert_eq!(before.get("message"), Some(&Value::Str(PANIC_MESSAGE.into())));
        assert!(!before.contains_key("gql_status") && !before.contains_key("neo4j_code"), "{before:?}");
        assert!(!before.contains_key("retry_after_ms"), "nothing says to run it again: {before:?}");
        let from = failure_meta((5, 7), PANIC_CODE, PANIC_MESSAGE, None);
        assert_eq!(from.get("code"), Some(&Value::Str(PANIC_CODE.into())));
        assert_eq!(from.get("neo4j_code"), Some(&Value::Str(PANIC_CODE.into())));
        assert!(from.contains_key("gql_status") && from.contains_key("diagnostic_record"), "{from:?}");
        let Some(Value::Map(record)) = from.get("diagnostic_record") else {
            panic!("{from:?}");
        };
        assert_eq!(record.get("_classification"), Some(&Value::Str("DATABASE_ERROR".into())));
        // And a refusal that says when to come back still carries it.
        let told = failure_meta((5, 0), "Neo.TransientError.General.MemoryPoolOutOfMemoryError", "later", Some(250));
        assert_eq!(told.get("retry_after_ms"), Some(&Value::Int(250)));
    }
}

#[cfg(test)]
mod a_panic_in_the_type_check {
    use super::*;

    fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_struct(tag, &fields, &mut payload).expect("encode");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        out
    }

    /// The check's panic, put in while it lives and taken out when it is dropped, even by a failing assertion.
    struct Panicking;

    impl Panicking {
        fn on() -> Panicking {
            crate::type_check::panic_in_the_check_for_test(true);
            Panicking
        }
    }

    impl Drop for Panicking {
        fn drop(&mut self) {
            crate::type_check::panic_in_the_check_for_test(false);
        }
    }

    /// REPORT MODE CHANGES NOTHING A CLIENT SEES, EVEN WHEN THE CHECK PANICS (the security session's review of
    /// L-2366): the panic is caught and counted, and the statement runs and answers its rows as it would without the
    /// check, where an uncaught one would end the connection with a DatabaseError.
    #[test]
    fn the_statement_still_answers() {
        let mut s = BoltServer::new(Graph::new(engram_store::Store::new(), Realm(1), Namespace(1)));
        s.set_type_check(Some(std::sync::Arc::new(crate::type_check::TypeCheck::new())));
        s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
        s.feed(&msg(MSG_HELLO, vec![Pack::Value(Value::Map(BTreeMap::new()))])).expect("hello");
        let none = [("scheme".to_string(), Value::Str("none".into()))].into_iter().collect();
        s.feed(&msg(MSG_LOGON, vec![Pack::Value(Value::Map(none))])).expect("logon");
        let failed = crate::type_check::FAILED.load(std::sync::atomic::Ordering::Relaxed);
        let _panicking = Panicking::on();
        let run = vec![
            Pack::Value(Value::Str("WITH 1.7 AS x RETURN [7, 8, 9][x ..] AS r".into())),
            Pack::Value(Value::Map(BTreeMap::new())),
            Pack::Value(Value::Map(BTreeMap::new())),
        ];
        s.feed(&msg(MSG_RUN, run)).expect("the RUN is answered, not the connection ended");
        assert!(
            crate::type_check::FAILED.load(std::sync::atomic::Ordering::Relaxed) > failed,
            "the fixture: the check panicked, and the panic was counted"
        );
        let stream = s.streams.values().next_back().expect("the statement ran: its result is open");
        let rows = stream.rows.rows().as_ref().expect("its rows are held").rows.clone();
        assert_eq!(rows, vec![vec![Value::List(vec![Value::Int(8), Value::Int(9)].into())]], "its answer");
    }
}
