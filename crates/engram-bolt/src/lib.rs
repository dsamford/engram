//! M7 — the wire: PackStream v2 and the sans-io Bolt server.

#![forbid(unsafe_code)]

pub mod client;
pub mod packstream;
pub mod results;
pub mod server;
pub mod serving;
pub mod session;
mod database_names;
mod held_locks;
pub mod statement_log;
pub mod statements;
pub mod type_check;

pub use packstream::{Decoder, Pack, PackError, decode_client_value, decode_value, encode_value};
pub use results::{OpenResult, ResultHold, ResultLedger, ResultRefusal, result_bytes};
pub use serving::{BUILD_ID, BUILD_KEY, SERVING_KEY, ServingHint};
pub use session::{
    AUDIT_UNAVAILABLE, AUTHENTICATION_AT_CAPACITY, AUTHENTICATION_RETRY_AFTER_MS, CONNECTIONS_AT_CAPACITY, AdminCaller, AdminContext, AdminExecutor, AdminRefusal,
    AuditRefused, AuditShare, AuditSink, AuditTicket, BookmarkKey, BookmarkKeyError, BookmarkKeys, CertificateRevoked, Charge, HeldTicket, KEYS_UNAVAILABLE, KeysUnavailable,
    LogonVerdict, MAX_CREDENTIAL_BYTES, NO_CONNECTION, NoAudit, PendingLogon, PolicySource, PrepareKeys, Repeats, ReportKeysUnavailable, RevocationListsServed,
    SOURCE_GROUPS, SessionSecurity, SourceGroup, SourcePeer, TICKET_KINDS, TicketKind, source_prefix, statement_digest,
};
pub use statement_log::{LineHead, StatementForm, StatementLine, log_statement, statement_shape};
pub use server::StatementTiming;
pub use statements::{
    Clock, Deadline, LANE_KEEP_BYTES, LANE_TEXT_BYTES, LaneClass, LaneWatch, ResetWatch, RunningStatement,
    StatementHandle, StatementRegistry, StatementStart, StopReason,
};
pub use server::{
    BoltServer, GraphResolver, MAX_MESSAGE_BYTES, PREAUTH_MAX_MESSAGE_BYTES, PREAUTH_MAX_VALUES, PeerCert,
    ResolveError, SourceResolver, TRACE_MARKER, Taken, TakenResult, WireError,
    GROWTH_BASELINE_MAX_AGE_MICROS, GROWTH_PROBE_AFTER_MICROS, set_elapsed_probe, set_resident_cache_probe,
    set_resident_probe, set_wall_clock_probe, statement_failure_code, FAILURE_CODES, failure_code_slot,
};

/// Production-visible counters (the `engram_log::FSYNCS` pattern): plain
/// global atomics, because the `counted!` trace is thread-local and only
/// tests install one — in the server binary those macros record nothing.
/// The server prints this surface periodically; tests may read it directly.
/// Monotonic, never read by engine logic.
///
/// A count a statement adds to, from whichever engine thread runs it, is a
/// [`PerThreadCount`](crate::counters::PerThreadCount): each thread adds to
/// a part of its own, on a line no other thread writes, and a read adds the
/// parts up (ledger L-1691). A part is given back as its thread ends, and
/// threads share parts only while more than 256 that count are alive at
/// once: a server runs an engine worker a CPU, so on a host of more CPUs
/// than that. They were plain atomics packed on two line
/// pairs, so every statement moved those lines between the cores of every
/// thread that ran one, and on a processor of more than one die each move
/// costs as much as a small statement does. The counts written only at a
/// conflict, a refusal or a marked statement stay plain atomics.
pub mod counters {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    /// How many parts a [`PerThreadCount`] is kept in. A thread takes a part
    /// no living thread holds at its first count and gives it back as it
    /// ends, so threads that count share a part only while more than this
    /// many of them are alive at once. Past that, a thread shares a held part
    /// (given in turn), and its counts move that part's lines between it and
    /// the part's holder. Nothing caps the threads that count: a server runs
    /// an engine worker a CPU (engram-server's `default_workers`), so a host
    /// of more than 256 CPUs, or 256 workers beside the other threads that
    /// count, has threads that share. 256 parts of a line pair are 32 KiB.
    const PARTS: usize = 256;

    /// How many [`PerThreadCount`]s there can be: a part holds one slot of
    /// each, and sixteen fill its line pair.
    const SLOTS: usize = 16;

    /// One thread's part of every [`PerThreadCount`], alone on its line pair
    /// (a processor may fetch lines in adjacent pairs), so that no other
    /// thread's count moves it.
    #[repr(align(128))]
    struct Part([AtomicU64; SLOTS]);

    /// Every thread's part.
    static PARTS_KEPT: [Part; PARTS] = {
        #[allow(clippy::declare_interior_mutable_const)]
        const Z: AtomicU64 = AtomicU64::new(0);
        #[allow(clippy::declare_interior_mutable_const)]
        const P: Part = Part([Z; SLOTS]);
        [P; PARTS]
    };

    /// Which parts the living threads hold, and where a thread that finds
    /// every part held shares one.
    struct Claims {
        /// Part `i` is bit `i % 64` of word `i / 64`, set while a living
        /// thread holds it.
        held: [AtomicU64; PARTS / 64],
        /// The held part the next thread to find none free shares, in turn.
        next_shared: AtomicUsize,
    }

    /// Written only as a thread takes its part and as it ends, never at a
    /// count, and alone on its line pair, so those writes move no line a
    /// count is on.
    static CLAIMS: Alone<Claims> = Alone::new(Claims {
        held: [const { AtomicU64::new(0) }; PARTS / 64],
        next_shared: AtomicUsize::new(0),
    });

    /// A thread that has not counted yet.
    const UNCOUNTED: usize = usize::MAX;

    /// This thread's part: [`UNCOUNTED`] until its first count, then a part
    /// below [`PARTS`] it holds, or `PARTS + i` for a part `i` it shares.
    /// A part it holds is given back as the thread ends; what the thread
    /// added stays in it, so no count goes back.
    struct ThisThreadsPart(Cell<usize>);

    impl Drop for ThisThreadsPart {
        fn drop(&mut self) {
            let at = self.0.get();
            if at < PARTS {
                CLAIMS.held[at / 64].fetch_and(!(1u64 << (at % 64)), Ordering::Relaxed);
            }
        }
    }

    std::thread_local! {
        static THIS_THREADS_PART: ThisThreadsPart = const { ThisThreadsPart(Cell::new(UNCOUNTED)) };
    }

    /// A part no living thread holds, now this one's; or, with every part
    /// held, one to share, in turn (`PARTS` added, so it is not given back).
    fn take_a_part() -> usize {
        for (word, held) in CLAIMS.held.iter().enumerate() {
            let mut now = held.load(Ordering::Relaxed);
            while now != u64::MAX {
                let free = (!now).trailing_zeros() as usize;
                match held.compare_exchange_weak(now, now | 1u64 << free, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => return word * 64 + free,
                    Err(seen) => now = seen,
                }
            }
        }
        PARTS + a_part_to_share()
    }

    /// A held part to share, in turn.
    fn a_part_to_share() -> usize {
        CLAIMS.next_shared.fetch_add(1, Ordering::Relaxed) % PARTS
    }

    /// The part this thread adds to, taken at its first count.
    fn this_threads_part() -> &'static Part {
        let at = THIS_THREADS_PART
            .try_with(|part| {
                if part.0.get() == UNCOUNTED {
                    part.0.set(take_a_part());
                }
                part.0.get()
            })
            // A count as the thread ends, after its part was given back
            // (another thread-local's destructor counting): shared.
            .unwrap_or_else(|_| a_part_to_share());
        &PARTS_KEPT[at % PARTS]
    }

    /// A process-wide count that every statement may add to, from whichever
    /// thread runs it. Each thread adds to a part of its own, alone on its
    /// line pair, so a statement's count writes nothing another thread
    /// writes; a read adds every part up. Read as an atomic is, by
    /// [`PerThreadCount::load`]. A part is a thread's while it lives, and
    /// threads share parts only while more than 256 that count are alive at
    /// once.
    pub struct PerThreadCount(usize);

    impl PerThreadCount {
        /// The count in slot `slot` of every part: one slot a count.
        const fn at(slot: usize) -> PerThreadCount {
            assert!(slot < SLOTS, "a part holds sixteen counts");
            PerThreadCount(slot)
        }

        /// Add `n`, to this thread's part.
        pub fn add(&self, n: u64) {
            self.part_of_this_thread().fetch_add(n, Ordering::Relaxed);
        }

        /// The count: every thread's part added up, each read with `order`.
        /// Two reads in turn never go back, since no part does.
        pub fn load(&self, order: Ordering) -> u64 {
            PARTS_KEPT.iter().fold(0u64, |sum, part| sum.wrapping_add(part.0[self.0].load(order)))
        }

        /// The atomic this thread adds to.
        fn part_of_this_thread(&self) -> &'static AtomicU64 {
            &this_threads_part().0[self.0]
        }
    }

    /// A value alone on its cache line — on two, since a processor may fetch
    /// lines in adjacent pairs. A line one thread polls is kept apart from
    /// any another thread writes, and a line written at every statement from
    /// any other: when threads on different cores write one line, each write
    /// moves it between them, and on a processor of more than one die that
    /// costs as much as a small statement does. The wire's counters and the
    /// server's hand-off keep theirs in it (engram-server re-exports it).
    #[repr(align(128))]
    pub struct Alone<T>(T);

    impl<T> Alone<T> {
        /// `value`, alone on its line pair.
        pub const fn new(value: T) -> Alone<T> {
            Alone(value)
        }
    }

    impl<T> std::ops::Deref for Alone<T> {
        type Target = T;

        fn deref(&self) -> &T {
            &self.0
        }
    }

    /// Autocommit statements re-run after an OCC conflict (one per re-run).
    pub static AUTOCOMMIT_RERUNS: AtomicU64 = AtomicU64::new(0);

    /// Follower replays (ledger L-2349) committed with their seq recorded as
    /// applied.
    pub static FOLLOWER_REPLAYS_APPLIED: AtomicU64 = AtomicU64::new(0);
    /// Follower replays refused at their BEGIN as already applied: a log's
    /// second delivery of a write, which ran nothing.
    pub static FOLLOWER_REPLAYS_ALREADY_APPLIED: AtomicU64 = AtomicU64::new(0);
    /// Statements of a follower's replay answered the conflict because they met
    /// a node or relationship the store has lost (ledger L-2704): the follower
    /// runs its replay again and is answered so again, and stands still.
    pub static FOLLOWER_REPLAYS_ON_A_LOST_ENTITY: AtomicU64 = AtomicU64::new(0);
    /// Results an in-process session took out of its stream as the engine's
    /// own values (`BoltServer::take_result`), instead of having them
    /// encoded for a wire. Process-wide so that a measurement can prove
    /// which path its statements took: an in-process arm counts one per
    /// statement, and an arm over the wire counts none.
    pub static RESULTS_TAKEN_IN_PROCESS: PerThreadCount = PerThreadCount::at(0);

    /// Reads of the process's memory taken for the growth report
    /// (`BoltServer::set_growth_report`), through the reader the server
    /// registered (`set_resident_probe`): none with the report off or no
    /// reader registered; with it gated, one after each statement that ran a
    /// millisecond or more and at most one baseline every hundred
    /// milliseconds; two per statement with it exact
    /// (`BoltServer::set_growth_exact`). Process-wide so a measurement can
    /// prove which it ran with.
    pub static GROWTH_PROBES: PerThreadCount = PerThreadCount::at(1);

    /// Blocks of the unauthenticated sessions' allowance a thread reserved
    /// from the count those sessions share
    /// (`ResultLedger::hold_unauthenticated`, ledger L-1258): one each time a
    /// thread's block runs short — its first result among them — never one a
    /// result, so it adds no shared write a result would pay. None while
    /// there is no allowance (`unpulled_results_mb = 0`). A measurement's arm
    /// identity: an arm with the allowance holds its unauthenticated results
    /// against blocks, and one without reserves none.
    pub static UNAUTHENTICATED_BLOCKS_RESERVED: AtomicU64 = AtomicU64::new(0);

    /// RUN statements whose parse was answered from the shared statement
    /// cache (`BoltServer::set_statement_cache`).
    pub static STATEMENT_CACHE_HITS: PerThreadCount = PerThreadCount::at(2);

    /// RUN statements parsed afresh with a statement cache installed: the
    /// first sighting of a text, or one evicted since.
    pub static STATEMENT_CACHE_MISSES: PerThreadCount = PerThreadCount::at(3);

    /// Statements begun under an authenticated principal's standing
    /// (`StatementRegistry::begin`). A measurement's arm identity: the Bolt
    /// floor's authenticated arm counts one per statement it runs, and an arm
    /// with authentication off counts none (remediation plan V12).
    pub static STATEMENTS_BEGUN_AS_A_PRINCIPAL: PerThreadCount = PerThreadCount::at(4);
    /// Statements that carried the trace marker and were traced, because the
    /// operator permits it. Process-wide rather than a `counted!` alone, since
    /// a traced statement runs inside its own trace and a caller's trace
    /// cannot see what was recorded around it.
    pub static TRACE_MARKER_HONOURED: AtomicU64 = AtomicU64::new(0);
    /// Statements that carried the trace marker and were NOT traced, because
    /// the operator did not permit it — the number that tells an operator who
    /// expected a trace why the log has none (security plan §2.13).
    pub static TRACE_MARKER_IGNORED: AtomicU64 = AtomicU64::new(0);
    /// Successful autocommit WRITE statements bucketed by the attempt that
    /// won: `[1, 2, 3–4, 5–8, 9+]`. The distribution, not just a total —
    /// a healthy hot key wins at 1–2; a retry storm lives in the top bucket.
    pub static WON_AT: [PerThreadCount; 5] = [
        PerThreadCount::at(5),
        PerThreadCount::at(6),
        PerThreadCount::at(7),
        PerThreadCount::at(8),
        PerThreadCount::at(9),
    ];
    /// The most attempts any single statement has needed. Read by every
    /// write that wins and written only by one that needed more than any
    /// before, so alone on its line pair, where no count a conflict adds to
    /// moves it.
    pub static MAX_ATTEMPTS: Alone<AtomicU64> = Alone::new(AtomicU64::new(0));

    /// WHICH key class each OCC conflict named, bucketed:
    /// `[guard, unique-marker, adjacency, membership, entity-record, other]`.
    ///
    /// RC1 of `docs/write-concurrency-ceiling.md` measured 0.88 whole-statement
    /// re-executions per acknowledged write on `rel-hub` but could not say what
    /// they collided ON, and the two candidate fixes are chosen by that answer:
    /// a guard row (`'G'|node`, written by BOTH endpoints of every relationship
    /// create) is a FALSE sharing class that a finer conflict unit would remove,
    /// while a genuine hot-key write is a TRUE conflict that only ordering can
    /// help. Building either without this counter would be guessing.
    ///
    /// Classified from the key body's first byte, after the fixed 13-byte
    /// prefix; the body tags are the graph's own (`guard_row`, the `'U'`
    /// uniqueness marker).
    pub static CONFLICT_CLASS: [AtomicU64; 6] = {
        #[allow(clippy::declare_interior_mutable_const)]
        const Z: AtomicU64 = AtomicU64::new(0);
        [Z, Z, Z, Z, Z, Z]
    };

    /// Bucket one conflicting key by its class. `key` is a full logical key:
    /// realm(4) namespace(4) KIND(1) partition(4), then the body.
    ///
    /// The graph's index partition tags its row families in the body's first
    /// byte — `'G'` guard, `'U'` uniqueness marker, `'O'`/`'I'` adjacency,
    /// `'L'` membership (`guard_row`, `adjacency_row`, `membership_prefix` in
    /// engram-graph) — so those are read from the body. Everything else is
    /// read from the KIND byte, because a node or edge record's body is a
    /// bare id with no tag to read.
    pub fn record_conflict_class(key: &[u8]) {
        const KIND_AT: usize = 8;
        const PREFIX_LEN: usize = 13;
        let bucket = match key.get(PREFIX_LEN) {
            Some(b'G') => 0,
            Some(b'U') => 1,
            Some(b'O') | Some(b'I') => 2,
            Some(b'L') => 3,
            _ => match key.get(KIND_AT) {
                // Kind bytes, from engram-key's `Kind`: a record of an entity
                // rather than one of the index families above.
                Some(1) => 4, // NODE
                Some(2) => 4, // EDGE
                _ => 5,
            },
        };
        CONFLICT_CLASS[bucket].fetch_add(1, Ordering::Relaxed);
    }

    /// The conflict-class counts, in bucket order.
    pub fn conflict_classes() -> [u64; 6] {
        std::array::from_fn(|i| CONFLICT_CLASS[i].load(Ordering::Relaxed))
    }

    /// FAILUREs the protocol sent, by the code each was sent with once the
    /// audit trail's and a statement that took effect's rewrites are made:
    /// slot `i` counts [`crate::FAILURE_CODES`]`[i]`, and the last slot,
    /// `other`, every code the table does not hold
    /// ([`crate::failure_code_slot`]).
    pub static FAILURES_BY_CODE: [AtomicU64; crate::FAILURE_CODES.len() + 1] =
        [const { AtomicU64::new(0) }; crate::FAILURE_CODES.len() + 1];

    /// Count one FAILURE sent with `code`, in its slot of
    /// [`FAILURES_BY_CODE`].
    pub fn count_failure(code: &str) {
        FAILURES_BY_CODE[crate::failure_code_slot(code)].fetch_add(1, Ordering::Relaxed);
    }
    /// Statements that ESCALATED to the FIFO entity lock after a
    /// write-write conflict (W2.2).
    pub static ESCALATIONS: AtomicU64 = AtomicU64::new(0);
    /// Conflicts suffered WHILE escalated — the "escalated re-runs per
    /// success ≤ 1" acceptance gate reads this against ESCALATIONS.
    pub static ESCALATED_LOSSES: AtomicU64 = AtomicU64::new(0);

    /// Record a write statement's success after `reruns` conflict re-runs.
    pub fn record_win(reruns: u32) {
        let bucket = match reruns {
            0 => 0,
            1 => 1,
            2..=3 => 2,
            4..=7 => 3,
            _ => 4,
        };
        WON_AT[bucket].add(1);
        // Read first: an atomic max writes its line even when it keeps what
        // it found, and almost every write needs no more attempts than one
        // before it did.
        let attempts = u64::from(reruns) + 1;
        if attempts > MAX_ATTEMPTS.load(Ordering::Relaxed) {
            MAX_ATTEMPTS.fetch_max(attempts, Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Every count a statement adds to is written, on each thread, on a
        /// line pair no other thread writes (ledger L-1691). The cache's hits
        /// and misses, the in-process results taken, the statements begun as
        /// a principal, the memory reads and the write wins were plain
        /// atomics packed on two line pairs with the most attempts, so each
        /// statement on any engine thread moved the lines every other
        /// thread's statements wrote. Two threads each add to every one of
        /// them, both alive until both have (a part is given back as its
        /// thread ends): the atomics each wrote must be on line pairs the
        /// other thread wrote none of, and every count must read both
        /// additions.
        #[test]
        fn every_count_a_statement_adds_to_is_on_a_line_no_other_thread_writes() {
            let counts: [(&str, &PerThreadCount); 10] = [
                ("STATEMENT_CACHE_HITS", &STATEMENT_CACHE_HITS),
                ("STATEMENT_CACHE_MISSES", &STATEMENT_CACHE_MISSES),
                ("RESULTS_TAKEN_IN_PROCESS", &RESULTS_TAKEN_IN_PROCESS),
                ("STATEMENTS_BEGUN_AS_A_PRINCIPAL", &STATEMENTS_BEGUN_AS_A_PRINCIPAL),
                ("GROWTH_PROBES", &GROWTH_PROBES),
                ("WON_AT[0]", &WON_AT[0]),
                ("WON_AT[1]", &WON_AT[1]),
                ("WON_AT[2]", &WON_AT[2]),
                ("WON_AT[3]", &WON_AT[3]),
                ("WON_AT[4]", &WON_AT[4]),
            ];
            let slots: std::collections::BTreeSet<usize> = counts.iter().map(|(_, c)| c.0).collect();
            assert_eq!(slots.len(), counts.len(), "two counts share a slot of a part");
            assert_eq!((std::mem::size_of::<Part>(), std::mem::align_of::<Part>()), (128, 128), "a part fills one line pair");
            assert_eq!(
                (std::mem::size_of_val(&MAX_ATTEMPTS), std::mem::align_of_val(&MAX_ATTEMPTS)),
                (128, 128),
                "the most attempts, which every write reads, shares its line pair"
            );
            let before: Vec<u64> = counts.iter().map(|(_, c)| c.load(Ordering::Relaxed)).collect();
            let both_counted = std::sync::Barrier::new(2);
            let written = || -> Vec<usize> {
                let at = counts
                    .iter()
                    .map(|(_, c)| {
                        c.add(1);
                        c.part_of_this_thread() as *const AtomicU64 as usize
                    })
                    .collect();
                both_counted.wait();
                at
            };
            let (mine, theirs) = std::thread::scope(|s| {
                let a = s.spawn(written);
                let b = s.spawn(written);
                (a.join().expect("a thread"), b.join().expect("a thread"))
            });
            let line = |at: usize| at / 128;
            for (i, ((name, count), at)) in counts.iter().zip(&mine).enumerate() {
                for ((other, _), theirs_at) in counts.iter().zip(&theirs) {
                    assert_ne!(
                        line(*at),
                        line(*theirs_at),
                        "two threads' statements write {name} and {other} on one line pair: {at:#x} and {theirs_at:#x}"
                    );
                }
                let after = count.load(Ordering::Relaxed);
                assert!(after >= before[i] + 2, "{name} read {after} after two threads each added one to {}", before[i]);
            }
        }

        /// A thread counts in a part of its own while it lives, however many
        /// threads counted and ended before it. Parts went to the threads in
        /// turn at their first count and were never given back, so the
        /// sixty-fifth thread to count, those gone counted too, shared a
        /// part with the first, still counting: a host with more engine
        /// workers than that, or a process that opens and closes databases
        /// beside one it keeps, had two threads' statements on one line
        /// pair again. Forty threads count and stay, as one database's
        /// engine workers do; threads count and end, one at a time, until
        /// as many have counted as there are parts; forty more count and
        /// stay. Each of the eighty counts in a part no other of them does.
        #[test]
        fn a_thread_counts_in_a_part_of_its_own_however_many_counted_and_ended_before_it() {
            const STAYING: usize = 40;
            let count = &RESULTS_TAKEN_IN_PROCESS;
            let counted = || {
                count.add(1);
                count.part_of_this_thread() as *const AtomicU64 as usize
            };
            let all_counted = std::sync::Barrier::new(2 * STAYING + 1);
            let parts: std::collections::BTreeSet<usize> = std::thread::scope(|s| {
                let stay = || {
                    s.spawn(|| {
                        let at = counted();
                        all_counted.wait();
                        at
                    })
                };
                let first: Vec<_> = (0..STAYING).map(|_| stay()).collect();
                for _ in STAYING..PARTS {
                    s.spawn(counted).join().expect("a thread");
                }
                let second: Vec<_> = (0..STAYING).map(|_| stay()).collect();
                all_counted.wait();
                first.into_iter().chain(second).map(|t| t.join().expect("a thread")).collect()
            });
            assert_eq!(
                parts.len(),
                2 * STAYING,
                "{} threads counting at once counted in {} parts, after {} threads counted and ended",
                2 * STAYING,
                parts.len(),
                PARTS - STAYING
            );
        }
    }
}

use engram_observe::{Canary, Gate, Registration, Subsystem};

/// The wire layer, as a registered subsystem.
pub struct BoltWire;

impl Subsystem for BoltWire {
    const NAME: &'static str = "bolt";

    fn register() -> Registration {
        Registration::new()
            // Where a crash falls between an administrative statement's
            // record and the change it describes: the record must be on disk
            // already (remediation plan M29).
            .crash_point("bolt.between_an_administrative_record_and_its_change")
            .sometimes("bolt.refused a non-bolt preamble")
            .sometimes("bolt.declined an unknown manifest version")
            .sometimes("bolt.refused an unoffered manifest pick")
            .sometimes("bolt.ignored a message while failed")
            .sometimes("bolt.hello named a coordinate not served")
            .sometimes("bolt.a pre-5.1 hello authenticated inline")
            .sometimes("bolt.logon refused")
            .sometimes("bolt.a token longer-lived than the maximum was refused")
            .sometimes("bolt.a hello coordinate the principal cannot prove was refused")
            .sometimes("bolt.a session recompiled its policy")
            .sometimes("bolt.an expired token was refused at a statement boundary")
            .sometimes("bolt.a revoked subject was refused at a statement boundary")
            .sometimes("bolt.a session whose client certificate is now revoked was refused")
            .sometimes("bolt.a statement was denied")
            .sometimes("bolt.a bookmark from elsewhere was refused")
            .sometimes("bolt.the audit sink refused a record")
            .sometimes("bolt.an oversized credential was refused unread")
            .sometimes("bolt.a logon was refused because the audit trail is unavailable")
            .sometimes("bolt.a statement was refused because the audit trail is unavailable")
            .sometimes("bolt.explicit transaction opened")
            .sometimes("bolt.rolled back a transaction")
            .sometimes("bolt.logoff rolled back an open transaction")
            .sometimes("bolt.sent a failure")
            .sometimes("bolt.an administrative statement was refused before its executor")
            .sometimes("bolt.an administrative statement was refused by its executor")
            .sometimes("bolt.a bootstrap logon off loopback was refused")
            .sometimes("bolt.a bootstrap logon over plaintext was refused")
            .sometimes("bolt.an administrative session bound no graph")
            .sometimes("bolt.a statement was refused because its realm's keys are unavailable")
            .sometimes("bolt.a read of another namespace was refused")
            .sometimes("bolt.a statement that reached outside its key view was refused")
            .sometimes("bolt.a procedure denied EXECUTE was refused")
            .sometimes("bolt.a tenant session was refused a server-scoped procedure")
            // Ledger L-2348: setting an imported identity is the realm's own administrator's.
            .sometimes("bolt.a session without its realm's tenant_admin role was refused an identity adopt")
            // Ledger L-2349: a follower replay applies once, and only the follower role names one.
            .sometimes("bolt.a follower replay of a seq already applied ran nothing")
            .sometimes("bolt.a follower replay's statement naming another namespace was refused")
            .sometimes("bolt.a follower replay without an identity was refused")
            .sometimes("bolt.a follower replay without the follower role was refused")
            .sometimes("bolt.a session without the follower role was refused a follower procedure")
            .sometimes("bolt.a follower procedure inside a follower replay was refused")
            .sometimes("bolt.a logon whose attributes are past their bound was refused")
            .sometimes("bolt.a logon was handed over to be verified off its session's thread")
            .sometimes("bolt.a logon verified off its session's thread was answered")
            .sometimes("bolt.a logon nothing could verify was refused as transient")
            .sometimes("bolt.a logon was refused while its identity provider is unavailable")
            .sometimes("bolt.a message before authentication was refused at its value cap")
            .sometimes("bolt.a logon past its connection cap was refused")
            .sometimes("bolt.a logon of a new identity past its tenant's subject limit was refused")
            .sometimes("bolt.a logon of an identity of no tenant was refused, naming it as a claim")
            .sometimes("bolt.a result past its principal's allowance was refused")
            .sometimes("bolt.an impersonation request was refused")
            .sometimes("bolt.a db extra naming another database was refused")
            .sometimes("bolt.a write in read access mode was refused")
            .sometimes("bolt.a refused commit rolled its transaction back")
            .sometimes("bolt.a commit whose writes lost a right they were made under was refused")
            .sometimes("bolt.a session whose realm its organisation left was refused at a statement boundary")
            .sometimes("bolt.a statement needing a graph was refused on a session bound to none")
            .sometimes("bolt.an audited column was withheld because its access record was refused")
            // Stopped from outside the thread running it (remediation plan
            // H11): by the watchdog, by the connection's reader, or before it
            // began.
            .sometimes("bolt.a cancelled statement was answered with why")
            // Refused or stopped for memory before anything it wrote took
            // effect, and a result dropped for memory (ledger L-2056).
            .sometimes("bolt.a statement refused or stopped for memory was answered as retryable")
            .sometimes("bolt.a result dropped for memory was answered with what it held")
            // A transaction whose unread result was dropped before its
            // COMMIT commits nothing (ledger L-2056's review).
            .sometimes("bolt.a commit whose unread result was dropped for memory committed nothing")
            .sometimes("bolt.a transaction past its tx_timeout was rolled back")
            .sometimes("bolt.a statement its client left before it began was not run")
            .sometimes("bolt.a statement its client had reset before it began was not run")
            .sometimes("bolt.a RESET stopped its connection's running statement")
            .sometimes("bolt.a disconnect stopped its connection's running statement")
            .sometimes("bolt.the watchdog stopped a running statement")
            .sometimes("bolt.a logon whose session had ended was not verified")
            // A message past its cap, and the failures a driver is told it
            // may retry (remediation plan A1, D6).
            .sometimes("bolt.refused an oversized message")
            .counter("bolt.a message's chunk was copied into it")
            .sometimes("bolt.commit failed")
            .sometimes("bolt.a statement's conflict was reported as retryable")
            .sometimes("bolt.an unavailable provider was reported as retryable")
            // `BEGIN {engram.asOf}` takes only a bookmark this server issued
            // (A6, ledger L-451), and a statement text a call runs is checked
            // before it runs (L-460).
            .sometimes("bolt.a point-in-time transaction opened")
            .sometimes("bolt.a store timestamp offered as a point was refused")
            .sometimes("bolt.a point from elsewhere was refused")
            // No path makes it; the simulation reaches it through the fault
            // hook engram-graph builds for tests that refuses a view taken
            // again.
            .sometimes("bolt.a point-in-time view could not be taken again")
            .sometimes("bolt.a statement text a call runs could not be checked, and was refused")
            .counter("bolt.logons not verified because their session had ended")
            .counter("bolt.administrative statements executed")
            .counter("bolt.a planner hint naming a label its variable does not carry was refused")
            .counter("bolt.a planner hint naming no index was refused")
            .counter("bolt.administrative statements stopped while they ran")
            .counter("bolt.a verdict for no pending logon was ignored")
            .counter("bolt.logons refused while their identity provider is unavailable")
            .counter("bolt.a connection whose client certificate has expired was refused")
            .counter("bolt.audited encrypted column reads recorded")
            .counter("bolt.statements that read another namespace")
            .counter("bolt.file exports of another namespace refused for want of EXPORT")
            .counter("bolt.file exports withdrawn because their record was refused")
            .counter("bolt.statements held to a scope below the graph")
            .counter("bolt.statements held to a write scope below the graph")
            .counter("bolt.statement scopes resolved from the policy")
            .counter("bolt.positions refused as transient: their key cannot be produced now")
            .counter("bolt.connections refused by name")
            .counter("bolt.commits rechecked after a policy change")
            // An explicit transaction's schema statements at its COMMIT (ledger L-2370).
            .counter("bolt.a commit whose schema statements lost the right they were made under was refused")
            .counter("bolt.a commit's schema statements could not be applied")
            .counter("bolt.a follower replay of schema found its seq applied at its commit")
            .counter("bolt.bookmarks withheld from a session bound to no graph")
            .counter("bolt.trace marker honoured")
            .counter("bolt.trace marker ignored: tracing not permitted")
            .counter("bolt.sessions negotiated")
            .counter("bolt.sessions negotiated through the manifest")
            .counter("bolt.manifest offered")
            .counter("bolt.statements run")
            .counter("bolt.statements refused for a parameter they name and were not sent")
            .counter("bolt.statements that grew the resident set")
            .counter("bolt.records streamed")
            .counter("bolt.records encoded as their graph went were not sent")
            .counter("bolt.results taken in-process")
            .counter("bolt.a session's opening was written with its first record")
            .counter("bolt.a result taken in-process was told why the sweep released it")
            .counter("bolt.structures refused where a value belongs")
            .counter("bolt.temporals refused out of their bounds")
            .counter("bolt.record re-chunked past one chunk")
            // The client's, not the server's: a zero-length chunk read while
            // no message has begun is a peer's keep-alive, not a message.
            .counter("bolt.client skipped a keep-alive NOOP chunk")
            // Each read the client makes of its transport: a system call on a
            // socket, so the buffered reader is seen to save them.
            .counter("bolt.client reads of its transport")
            // Counted in server.rs.
            .counter("bolt.a statement its graph moved under was read again at its transaction's snapshot")
            .counter("bolt.a read-only transaction read a view at its snapshot")
            .counter("bolt.exports recorded")
            .counter("bolt.CSV files a statement left unrecorded were recorded by the next")
            .counter("bolt.CSV files opened or refused recorded")
            .counter("bolt.CSV files of another namespace refused for want of IMPORT")
            .counter("bolt.session routed to a namespace")
            .counter("bolt.autocommit statements re-run on conflict")
            .counter("bolt.autocommit statements re-run on a conflict met as they ran")
            .counter("bolt.autocommit escalated to the entity lock")
            // A statement whose writes were published as it ran, refused
            // once it had (ledger L-1920).
            .counter("bolt.statements refused once their writes were published")
            .counter("bolt.stopped statements answered with what of them stands")
            .counter("bolt.administrative statements refused an access outside their executor's views")
            .counter("bolt.logon throttled")
            .counter("bolt.logons whose verification ended without an answer")
            // A result dropped, or an idle transaction rolled back, for
            // memory (ledger L-2056).
            .counter("bolt.rows dropped for memory while a read held them were released as it ended")
            .counter("bolt.a transaction rolled back for memory was answered with what it held")
            .gate(
                Gate::new(
                    "the manifest is answered with the whole offer, and only an offered pick negotiates",
                    Canary::new("d3-the-manifest-offers-a-version-it-does-not-speak"),
                )
                .and_canary(Canary::new("d3-a-split-manifest-pick-negotiates-early")),
            )
            .gate(Gate::new(
                // Proven by engram-server's `the_type_check_refuses_a_statement_before_it_runs`.
                "a type check told to refuse answers a statement whose types cannot fit with a syntax error, and \
                 nothing of it runs, and so it is where nothing is set; a check that fails refuses nothing",
                Canary::new("d3-a-refusing-type-check-lets-a-statement-run"),
            )
            .and_canary(Canary::new("d3-a-type-check-that-fails-refuses-the-statement"))
            .and_canary(Canary::new("d3-the-type-check-is-off-where-nothing-is-set")))
            .gate(
                Gate::new(
                    "an unknown manifest version is passed over, never garbage",
                    Canary::new("d3-an-unknown-manifest-version-is-taken-for-v1"),
                ),
            )
            .gate(
                Gate::new(
                    "version ranges decode",
                    Canary::new("d3-a-version-range-is-read-as-its-top"),
                ),
            )
            .gate(
                Gate::new(
                    "the failure protocol IGNOREs until RESET",
                    Canary::new("d3-a-failed-session-keeps-answering"),
                ),
            )
            .gate(
                Gate::new(
                    "LOGOFF leaves nothing of the previous principal on the connection",
                    Canary::new("d3-logoff-keeps-the-previous-principals-streams-and-transaction"),
                )
                .and_canary(Canary::new("d3-logoff-keeps-the-previous-principals-policy")),
            )
            .gate(
                Gate::new(
                    "a LOGON authenticates only with its credential, a refused one closes its connection, and no \
                     statement runs before one succeeds",
                    Canary::new("d3-a-logon-is-taken-without-its-password"),
                )
                .and_canary(Canary::new("d3-a-statement-runs-before-logon"))
                .and_canary(Canary::new("d3-a-refused-logon-leaves-its-connection-open"))
                .and_canary(Canary::new("d3-a-logon-nothing-could-verify-leaves-its-connection-open")),
            )
            .gate(
                Gate::new(
                    "an autocommit statement that lost a race is run again only while it published nothing: one \
                     whose write met a node newer than its attempt, and a batch of CALL IN TRANSACTIONS, is run \
                     again, and one whose batches committed never is (ledger L-2630, L-2640)",
                    Canary::new("d3-an-autocommit-conflict-met-as-it-ran-is-not-run-again"),
                )
                .and_canary(Canary::new("d3-a-batch-meeting-a-conflict-as-it-ran-is-not-run-again"))
                .and_canary(Canary::new("d3-a-statement-whose-batches-committed-is-run-again-whole")),
            )
            .gate(
                Gate::new(
                    "a statement refused once it took effect is answered as one that took effect, whatever its \
                     refusal's kind, a refusal for memory the engine lifted from a road that wrapped it among \
                     them; and a denial in the graph's own form is on the audit trail once, with its principal \
                     (ledger L-2650)",
                    Canary::new("d3-a-refusal-once-it-took-effect-is-answered-as-one-to-run-again"),
                )
                .and_canary(Canary::new("d3-a-denial-in-the-graphs-own-form-goes-unrecorded")),
            )
            .gate(
                Gate::new(
                    "a session that authenticates is held to 64 KiB a message until its LOGON succeeds, whatever \
                     bound the operator raised the server's to; the raised bound holds from then on (ledger L-2632)",
                    Canary::new("d3-a-raised-message-bound-reaches-a-client-before-its-logon"),
                ),
            )
            .gate(
                Gate::new(
                    "the per-statement trace marker is honoured only when the operator permits it",
                    Canary::new("d3-the-trace-marker-is-honoured-unpermitted"),
                ),
            )
            .gate(
                Gate::new(
                    "a HELLO coordinate is never trusted: an authenticating session binds at LOGON, and only what the principal can prove",
                    Canary::new("g2-a-hello-coordinate-binds-unproven"),
                ),
            )
            .gate(
                Gate::new(
                    "an expired token or a revoked subject cannot start a statement",
                    Canary::new("g2-a-revoked-subject-starts-a-statement"),
                ),
            )
            .gate(
                Gate::new(
                    "nothing describing the server is sent before authentication",
                    Canary::new("d3-hello-sends-the-serving-hint"),
                )
                .and_canary(Canary::new("d3-an-authenticating-hello-tells-the-build-identity")),
            )
            .gate(
                Gate::new(
                    "a bookmark reveals no commit clock and opens in no other realm",
                    Canary::new("g3-a-bookmark-is-the-plain-commit-clock"),
                ),
            )
            .gate(
                Gate::new(
                    "nothing is granted or told off the record: a refused audit record turns its reply into AuditUnavailable",
                    Canary::new("d3-a-logon-whose-record-was-refused-succeeds"),
                )
                .and_canary(Canary::new("d3-an-export-is-off-the-record")),
            )
            .gate(
                Gate::new(
                    "an administrative statement needs TLS, or plaintext from loopback under the development profile, \
                     or a connection the program opened in-process, and a step-up, by a second factor or a \
                     certificate its chain verified to the administrative authority, unless it is the bootstrap \
                     session",
                    Canary::new("d3-an-administrative-statement-runs-over-plaintext"),
                )
                .and_canary(Canary::new("d3-plaintext-loopback-administers-outside-development"))
                .and_canary(Canary::new("d3-an-administrative-statement-needs-no-step-up"))
                .and_canary(Canary::new("d3-an-administrative-root-is-named-by-its-issuer-dn")),
            )
            .gate(
                Gate::new(
                    "every procedure a statement calls, however nested, is decided by its mode and scope, and a DENY EXECUTE bites",
                    Canary::new("g2-a-nested-call-is-not-read"),
                )
                .and_canary(Canary::new("g2-checkpoint-is-a-graphs-procedure"))
                .and_canary(Canary::new("g2-a-deny-of-execute-is-ignored")),
            )
            .gate(
                Gate::new(
                    "a write whose sync failed is told as one nobody knows of until the next start, and never as \
                     taken back",
                    Canary::new("d3-a-write-whose-sync-failed-is-told-as-unwound"),
                )
                .and_canary(Canary::new("d3-a-commit-whose-sync-failed-is-told-as-unpublished")),
            )
            .gate(
                Gate::new(
                    "a statement that fails by its values or its names carries Neo4j's code for the cause, and a \
                     failed function of APOC's one that says so",
                    Canary::new("d3-a-division-by-zero-is-told-as-a-bad-argument"),
                )
                .and_canary(Canary::new("d3-an-overflow-is-told-as-a-bad-argument"))
                .and_canary(Canary::new("d3-a-type-that-does-not-fit-is-told-as-a-bad-argument"))
                .and_canary(Canary::new("d3-a-node-that-is-gone-is-told-as-a-bad-argument"))
                .and_canary(Canary::new("d3-a-failed-function-of-apocs-is-told-by-what-failed-it"))
                .and_canary(Canary::new("d3-a-dropped-constraint-nobody-has-is-told-as-an-index"))
                .and_canary(Canary::new("d3-a-later-argument-of-the-wrong-kind-is-told-as-a-bad-value")),
            )
            .gate(Gate::new(
                "SHOW PROCEDURES tells a session of no procedure its rights refuse it, inside a statement a call runs \
                 included",
                Canary::new("d3-show-procedures-tells-every-session-of-them-all"),
            ))
            .gate(
                Gate::new(
                    "a statement that deletes needs DELETE, whatever it would find to delete",
                    Canary::new("g2-a-deleting-statement-is-not-asked-for-delete"),
                ),
            )
            .gate(
                Gate::new(
                    "a LOGON verified off its session's thread answers nothing, and nothing sent behind it, before its verdict",
                    Canary::new("d3-a-handed-over-logon-is-answered-before-its-verdict"),
                )
                .and_canary(Canary::new("d3-a-handed-over-logon-skips-the-throttles-second-look")),
            )
            .gate(
                Gate::new(
                    "before LOGON succeeds a message is held to 64 KiB and 4,096 values, and after it to the session's cap",
                    Canary::new("g4-a-message-before-logon-has-no-value-cap"),
                )
                .and_canary(Canary::new("g4-a-message-before-logon-is-held-to-the-sessions-cap")),
            )
            .gate(
                Gate::new(
                    "a LOGON past its realm's share of the connections, or its principal's, is refused by name",
                    Canary::new("g4-a-logon-takes-no-connection-hold"),
                ),
            )
            .gate(
                // Gate G4 (remediation plan §2), proven over the wire by
                // engram-server's `no_tenant_can_stall_or_lock_out_another`.
                Gate::new(
                    "no tenant, and no unauthenticated peer, stalls another tenant, locks it out, or makes the server refuse it",
                    Canary::new("g4-a-realm-runs-on-every-worker"),
                )
                .and_canary(Canary::new("g4-a-realm-shares-the-workers-at-workers-less-one"))
                .and_canary(Canary::new("g4-a-token-is-throttled-by-the-source-alone"))
                .and_canary(Canary::new("g4-a-realm-takes-every-connection-slot"))
                .and_canary(Canary::new("g4-logons-are-verified-on-the-engine-worker"))
                .and_canary(Canary::new("g4-a-password-logon-waits-behind-unanswered-introspection")),
            )
            .gate(
                Gate::new(
                    "the bootstrap token opens one session, over loopback only, and over TLS unless the server runs \
                     under the development profile or the program opened the connection in-process",
                    Canary::new("d3-the-bootstrap-token-is-checked-off-loopback"),
                )
                .and_canary(Canary::new("d3-a-plaintext-bootstrap-logon-is-taken-outside-development")),
            )
            .gate(
                Gate::new(
                    "wire values decode identical to interpreter values",
                    Canary::new("d3-packstream-swaps-two-int-widths"),
                ),
            )
            .gate(
                // Gate G1 (remediation plan §2, the posture review's H2),
                // proven over the wire by engram-server's
                // `an_entity_sent_as_a_parameter_is_refused` and in the source
                // by `cargo xtask hygiene`; the executed canary is in
                // xtask/canaries/g1-client-values.toml.
                Gate::new(
                    "nothing a client sends becomes a node, relationship or path value: the server reads every \
                     message with the client-input decoder, which refuses a graph structure at any depth",
                    Canary::new("g1-the-server-decodes-a-clients-entity"),
                ),
            )
            .gate(
                // Proven over a real socket by engram-server's
                // `the_hostile_session_cases_hold_over_a_real_socket` and
                // `hostile_cases_over_a_socket` (remediation plan V13).
                Gate::new(
                    "a connection refused at the wire is counted by its cause and named in the operator's log",
                    Canary::new("d3-the-first-wire-refusals-go-unnamed"),
                ),
            )
            .gate(
                // Remediation plan L1, proven over TLS by engram-server's
                // `bolt_over_tls`; its executed canaries are in
                // xtask/canaries/l1-client-certificates.toml.
                Gate::new(
                    "a client certificate admits its connection only while its chain verifies against the lists \
                     served: a list past its nextUpdate decides nothing, the session ends at the earliest notAfter \
                     on its path — its running statement and its unpulled results with it, whatever it logged on \
                     with — a reloaded list revokes it along that path, a resumed TLS session is held to it as a \
                     new handshake is, a connection refused at the connection cap is held to it before it is told \
                     why, and the boot reports a stale list",
                    Canary::new("d3-a-stale-revocation-list-decides-a-handshake"),
                )
                .and_canary(Canary::new("d3-a-certificate-principal-never-expires"))
                .and_canary(Canary::new("d3-a-reloaded-revocation-list-revokes-nothing"))
                .and_canary(Canary::new("d3-a-resumed-chain-is-admitted-unverified"))
                .and_canary(Canary::new("d3-the-refuser-tells-an-unadmitted-chain-the-server-is-full"))
                .and_canary(Canary::new("d3-an-intermediates-serial-is-left-off-the-path"))
                .and_canary(Canary::new("d3-the-boot-reports-no-stale-revocation-list"))
                .and_canary(Canary::new("d3-a-running-statement-outlives-its-connections-certificate"))
                .and_canary(Canary::new("d3-unpulled-results-outlive-their-connections-certificate"))
                .and_canary(Canary::new("d3-a-pull-past-its-connections-certificate-reads-on")),
            )
            .gate(
                // Remediation plan V12: a figure is quoted for the arm it
                // names. Its executed canaries are in xtask/canaries/harness-a.toml.
                Gate::new(
                    "a Bolt floor's arm runs what it names: an authenticated arm runs every statement as its \
                     principal, a client that cannot log on times nothing, a round with its bookmarks withheld is \
                     handed none, a pair's probe times only the realm it proves, and only the bench builds with a \
                     measurement switch",
                    Canary::new("d3-a-statement-begun-as-a-principal-is-not-counted"),
                )
                .and_canary(Canary::new("d3-the-client-takes-a-refused-logon-as-connected"))
                .and_canary(Canary::new("d3-a-withheld-bookmark-is-handed-out"))
                .and_canary(Canary::new("d3-a-refused-client-counts-as-ready-before-its-refusal"))
                .and_canary(Canary::new("d3-the-external-floor-takes-a-clear-bookmark-as-authenticated"))
                .and_canary(Canary::new("d3-a-one-realm-probe-times-another-realm"))
                .and_canary(Canary::new("d3-any-failure-is-taken-for-the-allowance"))
                .and_canary(Canary::new("d3-a-build-takes-a-measurement-switch-beside-a-fenced-feature")),
            )
            .gate(
                // Gate G3 (remediation plan §2), proven over the wire by
                // engram-server's `a_tenant_observes_nothing_of_another_tenants_activity`
                // and `a_neighbours_long_running_statement_changes_nothing_a_tenant_is_sent`;
                // its executed canaries are in xtask/canaries/g3-non-interference.toml.
                Gate::new(
                    "everything a tenant is sent is independent of what any other tenant does",
                    Canary::new("g3-a-bookmark-is-sealed-from-the-stores-clock"),
                )
                .and_canary(Canary::new("g3-an-algorithms-as-of-is-the-stores-clock"))
                .and_canary(Canary::new("g3-hello-reports-the-sequential-connection-id"))
                .and_canary(Canary::new("g3-a-neighbours-long-statements-take-every-worker")),
            )
            .gate(
                // Gate G5 (remediation plan §2), proven by engram-server's
                // `a_flood_of_failed_logins_cannot_make_the_trail_refuse_another_tenant`,
                // `throttled_logins_are_recorded_once_per_interval_with_their_count`,
                // `admin::tests::denied_statements_naming_another_realm_do_not_use_its_audit_quota` and
                // `audit::tests::a_record_nobody_waits_for_never_takes_the_last_room_its_share_has`;
                // its executed canaries are in xtask/canaries/g5-audit-shares.toml.
                Gate::new(
                    "a flood of auditable refusals fills its own share of the audit trail, never another tenant's",
                    Canary::new("g5-every-share-is-one-queue"),
                )
                .and_canary(Canary::new("g5-every-repetition-is-a-first"))
                .and_canary(Canary::new("g5-a-denial-is-charged-to-the-realm-it-names"))
                .and_canary(Canary::new("g5-a-record-nobody-waits-for-takes-the-last-room")),
            )
            .gate(
                // Proven by engram-server's `a_follower_replay_sees_the_clock_it_names`.
                Gate::new(
                    "a follower replay's statements see the clock its BEGIN names and nothing after the transaction \
                     does; an `at` past the server's clock by more than five minutes is refused, and every refusal \
                     of `engram.follower` names it (ledger L-2666)",
                    Canary::new("d3-a-replays-clock-is-kept-past-its-transaction"),
                )
                .and_canary(Canary::new("d3-a-replays-clock-has-no-bound-ahead"))
                .and_canary(Canary::new("d3-a-refusal-of-the-carrier-does-not-name-it")),
            )
            .gate(
                Gate::new(
                    "a session lists and stops the transactions of its circle, one it stops takes nothing more, and of \
                     any other it is told nothing",
                    Canary::new("d3-a-terminated-transaction-goes-on"),
                )
                .and_canary(Canary::new("d3-a-new-session-waits-for-a-worker-with-nothing-to-answer"))
                .and_canary(Canary::new("g3-a-listing-tells-of-anothers-transaction"))
                .and_canary(Canary::new("g3-an-administrators-share-without-tls"))
                .and_canary(Canary::new("g3-the-operator-is-shown-a-tenants-statement"))
                .and_canary(Canary::new("g3-a-literal-is-told-beside-an-encrypted-property"))
                .and_canary(Canary::new("g3-ids-count-the-transactions"))
                .and_canary(Canary::new("g5-anothers-transaction-is-stopped-off-the-record"))
                .and_canary(Canary::new("g5-a-terminate-that-is-refused-has-stopped"))
                .and_canary(Canary::new("g4-who-asks-what-runs-waits-for-a-worker"))
                .and_canary(Canary::new("g4-a-listing-that-may-run-long-takes-the-setup-worker")),
            )
            .gate(
                Gate::new(
                    "a drop ends the statements and transactions on its graph: none of them commits or answers, and \
                     nothing of the graph stays cached for a session that holds it",
                    Canary::new("d3-a-transaction-on-a-dropped-graph-is-told-that-it-committed"),
                )
                .and_canary(Canary::new("d3-a-dropped-graph-a-session-holds-keeps-its-caches"))
                .and_canary(Canary::new("d3-a-pull-sends-what-its-graph-went-under"))
                .and_canary(Canary::new("d3-a-gone-graphs-rows-are-taken-in-process")),
            )
            .gate(
                Gate::new(
                    "the locks a statement run again waits its turn with go with it, and it waits so no more often \
                     for asking an embedding provider",
                    Canary::new("d3-a-statement-that-ended-keeps-its-turn"),
                )
                .and_canary(Canary::new("d3-an-attempt-that-asked-a-provider-lost-no-turn")),
            )
            .gate(
                Gate::new(
                    "who may not call ai.text.embedBatch may not call ai.text.embed, and is not told of it",
                    Canary::new("d3-a-denied-procedure-is-called-by-its-function"),
                )
                .and_canary(Canary::new("d3-a-function-that-may-not-be-called-is-listed"))
                .and_canary(Canary::new("d3-a-listings-tail-sends-a-text")),
            )
            .gate(Gate::new(
                // Proven by engram-server's `a_follower_replay_applies_once`.
                "a follower's replay that meets an entity the store has lost is told that it stands still on it, by \
                 its kind and internal id, with the code its follower runs again (ledger L-2704)",
                Canary::new("d3-l2704-a-follower-stands-still-and-is-not-told"),
            ))
    }
}

#[cfg(test)]
mod tests {
    use engram_observe::register;

    use super::BoltWire;

    /// Gate G1's rule on the wire, that nothing a client sends becomes a
    /// node, relationship or path value, is a gate of the wire layer, and the
    /// executed entry that breaks it here, the server decoding a client's
    /// message with the full graph mapping
    /// (xtask/canaries/g1-client-values.toml), is that gate's canary
    /// (ledger L-1656).
    #[test]
    fn the_wire_declares_that_nothing_a_client_sends_becomes_an_entity() {
        let registration = register::<BoltWire>();
        let declared: Vec<Vec<&str>> = registration
            .gates()
            .iter()
            .map(|g| g.canaries().iter().map(|c| c.name()).collect())
            .collect();
        assert!(
            declared.iter().any(|names| names[..] == ["g1-the-server-decodes-a-clients-entity"]),
            "no gate of the wire layer declares gate G1's rule, that nothing a client sends becomes an entity, so \
             its executed entry g1-the-server-decodes-a-clients-entity is the canary of no gate: {declared:?}"
        );
    }
}
